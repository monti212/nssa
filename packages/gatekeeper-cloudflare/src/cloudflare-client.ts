/**
 * Typed Cloudflare v4 REST client powered by `@gadgets/gatekeeper-kit/http`
 * (`createOpenAPIClient` + `scopeTo`) and the `gatekeeper-openapi-schema` types in
 * `./openapi/index.d.ts`.
 *
 * Responsibilities:
 * 1. Injects Bearer auth per request (supporting both static tokens and async token resolvers).
 * 2. Enforces bounded body reads (`readTextCapped`) and Cloudflare v4 envelope validation
 *    (`{ success, result, result_info, errors, messages }`).
 * 3. Unwraps single-object `result` envelopes to match the Forge-derived OpenAPI response types
 *    while preserving `{ result, result_info }` on envelope-wrapped list/query/delete operations.
 * 4. Classifies HTTP errors and `success: false` envelopes into `CloudflareUpstreamError`
 *    (Layer-2 remediation metadata + safe telemetry, never leaking raw upstream error messages).
 */

import { createOpenAPIClient, scopeTo, type Client, type OperationOf } from "@gadgets/gatekeeper-kit/http";
import { readTextCapped } from "@gadgets/gatekeeper-kit/response-body";
import { obsContext } from "./observability.js";
import type { Api } from "./openapi/index.js";
import {
  CloudflareUpstreamError,
  classifyCloudflareUpstreamError,
} from "./metadata/remediation.js";
import type { SliceMetadataSpec } from "./metadata/overlay-policy.js";

 export const CF_API_BASE = "https://api.cloudflare.com/client/v4";
 export const CF_API_TIMEOUT_MS = 30_000;

const logger = obsContext.createLogger({ component: "gatekeeper.cloudflare.client" });

export type CloudflareApiClient = Client<Api>;
export { scopeTo };
export type { Api, OperationOf };

export interface CloudflareClientContext {
  readonly slice?: SliceMetadataSpec;
  readonly boundValues?: Readonly<Record<string, string>>;
}

export interface AccessTokenOptions {
  forceRefresh?: boolean;
  staleToken?: string;
}

export type TokenProvider = string | ((options?: AccessTokenOptions) => Promise<string>);

/**
 * Operations in `./openapi/index.d.ts` whose emitted `response` type keeps the
 * `{ result, result_info? }` wrapper (rather than unwrapping `result`).
 *
 * Verified by unit tests against `src/openapi/index.d.ts` so this list cannot drift
 * when `pnpm --filter @gadgets/cloudflare-gatekeeper generate:openapi` runs.
 */
export const RESULT_WRAPPED_ROUTE_PATTERNS = [
  {
    method: "GET",
    template: "/accounts",
    pattern: /^\/accounts$/,
  },
  {
    method: "GET",
    template: "/accounts/{account_id}/workers/scripts",
    pattern: /^\/accounts\/[^/]+\/workers\/scripts$/,
  },
  {
    method: "GET",
    template: "/accounts/{account_id}/workers/scripts/{script_name}/secrets",
    pattern: /^\/accounts\/[^/]+\/workers\/scripts\/[^/]+\/secrets$/,
  },
  {
    method: "GET",
    template: "/accounts/{account_id}/workers/workers/{worker_id}/versions",
    pattern: /^\/accounts\/[^/]+\/workers\/workers\/[^/]+\/versions$/,
  },
] as const satisfies ReadonlyArray<{
  readonly method: string;
  readonly template: string;
  readonly pattern: RegExp;
}>;

export function isResultWrappedRoute(method: string, pathname: string): boolean {
  const upper = method.toUpperCase();
  for (const entry of RESULT_WRAPPED_ROUTE_PATTERNS) {
    if (entry.method === upper && entry.pattern.test(pathname)) {
      return true;
    }
  }
  return false;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripBasePath(url: string, baseUrl: string): string {
  try {
    const parsed = new URL(url);
    const base = new URL(baseUrl);
    const basePath = base.pathname.replace(/\/+$/, "");
    if (basePath && parsed.pathname.startsWith(basePath)) {
      return parsed.pathname.slice(basePath.length) || "/";
    }
    return parsed.pathname;
  } catch {
    return url;
  }
}

function cloneSafeJsonHeaders(source: Headers): Headers {
  const headers = new Headers(source);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.set("content-type", "application/json");
  return headers;
}

/**
 * Creates a typed OpenAPI client for Cloudflare's v4 REST API with envelope unwrapping
 * and Layer-2 error classification. Narrow it per resource with `scopeTo(client, ...)`.
 */
export type CloudflareClientMode = "read" | "write";

export interface CloudflareClientOptions {
  readonly baseUrl?: string;
  readonly maxResponseBytes?: number;
  readonly timeoutMs?: number;
  /**
   * Enforces read-only (`GET`) vs mutating access at runtime.
   * Defaults to `"read"` so session read paths cannot invoke mutations; pass `"write"`
   * only inside approved action `apply` handlers and `applyCreation`.
   */
  readonly mode?: CloudflareClientMode;
  /** Suppresses `cloudflare.api.error` warn logs on expected HTTP 404 probe fallbacks. */
  readonly suppressNotFoundWarn?: boolean;
}

export function createCloudflareClient(
  tokenOrGetter: TokenProvider,
  context?: CloudflareClientContext,
  options?: CloudflareClientOptions,
): CloudflareApiClient {
  const baseUrl = (options?.baseUrl ?? CF_API_BASE).replace(/\/+$/, "");
  const maxResponseBytes = options?.maxResponseBytes;
  const timeoutMs = options?.timeoutMs ?? CF_API_TIMEOUT_MS;
  const mode: CloudflareClientMode = options?.mode ?? "read";
  const suppressNotFoundWarn = options?.suppressNotFoundWarn === true;

  return createOpenAPIClient<Api>({
    baseUrl,
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    fetch: async (request: Request, init?: RequestInit): Promise<Response> => {
      const pathname = stripBasePath(request.url, baseUrl);
      const method = (init?.method ?? request.method).toUpperCase();
      if (mode === "read" && method !== "GET") {
        throw new Error(
          `Read-only Cloudflare API client refused ${method} ${pathname}; pass mode: "write" only inside approved action apply handlers.`,
        );
      }

      const send = async (token: string, req: Request): Promise<Response> => {
         const headers = new Headers(init?.headers ?? req.headers);
         headers.set("Authorization", `Bearer ${token}`);
      const timeoutSignal = AbortSignal.timeout(timeoutMs);
      const signal = AbortSignal.any([
        req.signal,
        ...(init?.signal ? [init.signal] : []),
        timeoutSignal,
      ]);
      return globalThis.fetch(
        new Request(req, { ...init, headers, redirect: "manual", signal }),
      );
       };

      const canRetryAuth = typeof tokenOrGetter === "function";
      const token = canRetryAuth
        ? await tokenOrGetter({ forceRefresh: false })
        : tokenOrGetter;
      const retryClone = canRetryAuth ? request.clone() : undefined;
      let response = await send(token, request);
      if (response.status === 401 && canRetryAuth && retryClone) {
        await response.body?.cancel().catch(() => {});
        const refreshed = await tokenOrGetter({ forceRefresh: true, staleToken: token });
        response = await send(refreshed, retryClone);
      }

      if (!response.ok) {
        let parsedBody: unknown;
        try {
          const text = await readTextCapped(response, maxResponseBytes);
          if (text) parsedBody = JSON.parse(text);
        } catch {
          parsedBody = undefined;
        }
        const classification = classifyCloudflareUpstreamError({
          status: response.status,
          method,
          path: pathname,
          body: parsedBody,
          retryAfterHeader: response.headers.get("Retry-After"),
          ...(context?.slice ? { slice: context.slice } : {}),
          ...(context?.boundValues ? { boundValues: context.boundValues } : {}),
        });
        const err = new CloudflareUpstreamError(method, pathname, classification);
        if (!(suppressNotFoundWarn && response.status === 404)) {
          logger.warn("Cloudflare API request failed", {
            event: "cloudflare.api.error",
            ...err.toSafeTelemetry(),
          });
        }
        throw err;
      }

      if (response.status === 204) {
        return response;
      }

      const text = await readTextCapped(response, maxResponseBytes);
      if (text === "") {
        return new Response(null, { status: response.status, headers: response.headers });
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        // Let createOpenAPIClient report the non-JSON response consistently.
        return new Response(text, { status: response.status, headers: response.headers });
      }

      if (isPlainRecord(parsed) && typeof parsed["success"] === "boolean") {
        if (!parsed["success"]) {
          const classification = classifyCloudflareUpstreamError({
            status: response.status,
            method,
            path: pathname,
            body: parsed,
            retryAfterHeader: response.headers.get("Retry-After"),
            ...(context?.slice ? { slice: context.slice } : {}),
            ...(context?.boundValues ? { boundValues: context.boundValues } : {}),
          });
          const err = new CloudflareUpstreamError(method, pathname, classification);
          logger.warn("Cloudflare API envelope unsuccessful", {
            event: "cloudflare.api.envelope_error",
            ...err.toSafeTelemetry(),
          });
          throw err;
        }

        if (isResultWrappedRoute(method, pathname)) {
          return new Response(JSON.stringify(parsed), {
            status: response.status,
            headers: cloneSafeJsonHeaders(response.headers),
          });
        }

        if ("result" in parsed) {
          return new Response(JSON.stringify(parsed["result"] ?? null), {
            status: response.status,
            headers: cloneSafeJsonHeaders(response.headers),
          });
        }
      }

      return new Response(text, {
        status: response.status,
        headers: cloneSafeJsonHeaders(response.headers),
      });
    },
  });
}

/**
 * Unwraps `{ data }` from a typed OpenAPI call, returning `null` on HTTP 404.
 */
export async function orNullOnNotFound<T>(call: () => Promise<{ data: T }>): Promise<T | null> {
  try {
    return (await call()).data;
  } catch (err) {
    if (err instanceof CloudflareUpstreamError && err.classification.httpStatus === 404) {
      return null;
    }
    throw err;
  }
}
