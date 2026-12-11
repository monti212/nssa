// Shared Cloudflare Platform REST client and observer resource probes.
// Every HTTP failure and `success: false` envelope flows through `classifyCloudflareUpstreamError`
// so raw upstream messages are never leaked to agents or logs.

import {
  ResponseTooLargeError,
  readBytesCapped,
  readTextCapped,
} from "@gadgets/gatekeeper-kit/response-body";
import { parseSubresourceId } from "@gadgets/gatekeeper-kit/subresource-ids";
 import type {
   GatekeeperExecutionOutcomeSpec,
   SliceMetadataSpec,
 } from "./metadata/overlay-policy.js";
 import {
   base64ToUint8Array,
   classifyPreDispatchToActionError,
   inferContentTypeFromFilename,
   isBinaryBlobPart,
   normalizeMediaType,
   previewTextForApproval,
   runMutationWithOutcome,
   uint8ArrayToBase64,
   type MutationErrorAdapter,
 } from "./transport-policy.js";
import { VENDOR_ID } from "./vendor.js";
import { obsContext } from "./observability.js";
import {
  CF_API_BASE,
  createCloudflareClient,
  orNullOnNotFound,
  type AccessTokenOptions,
} from "./cloudflare-client.js";
import {
  CloudflareUpstreamError,
  classifyCloudflareUpstreamError,
} from "./metadata/remediation.js";
import { CF_OPERATIONS } from "./metadata/generated/cf-catalog.js";
import type { WorkerScriptContent, WorkerScriptContentModule } from "./worker-script-types.js";

export { base64ToUint8Array, previewTextForApproval, uint8ArrayToBase64 };
const UPLOAD_BLOB_SPEC =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!
    .blobTransport!;
const DOWNLOAD_BLOB_SPEC =
  CF_OPERATIONS["GET /accounts/{account_id}/workers/scripts/{script_name}"]!.blobTransport!;
const DEFAULT_NON_IDEMPOTENT_OUTCOME_SPEC =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!
    .executionOutcome!;
const DEFAULT_IDEMPOTENT_OUTCOME_SPEC =
  CF_OPERATIONS["PUT /accounts/{account_id}/workers/scripts/{script_name}/secrets"]!
    .executionOutcome!;
const DEFAULT_SCRIPT_FETCH_TIMEOUT_MS = DOWNLOAD_BLOB_SPEC.timeoutMs;
export { CF_API_BASE };
const logger = obsContext.createLogger({
  component: "gatekeeper.cloudflare.platform",
  vendorId: VENDOR_ID,
});

interface CfApiEnvelope<T> {
  success: boolean;
  result?: T;
  result_info?: {
    page?: number;
    per_page?: number;
    total_pages?: number;
    count?: number;
    cursor?: string;
  };
  errors?: Array<{ code?: number; message?: string; error_chain?: unknown }>;
}

export interface CfApiFetchOptions {
  body?: BodyInit;
  headers?: Record<string, string>;
  slice?: SliceMetadataSpec;
  boundValues?: Readonly<Record<string, string>>;
  rawText?: boolean;
   /** Request deadline in milliseconds (defaults to 60s for multipart uploads). */
   timeoutMs?: number;
   /** When true, returns `null` on HTTP 404 instead of throwing `CloudflareUpstreamError`. */
   allowNotFound?: boolean;
 }

const DEFAULT_UPLOAD_TIMEOUT_MS = UPLOAD_BLOB_SPEC.timeoutMs;
/**
 * Performs an authenticated Cloudflare REST v4 call returning `result` from a standard envelope.
 * Throws `CloudflareUpstreamError` on any non-2xx status or `success: false` response, logging
 * only safe numeric error codes and status metadata.
 */
export async function cfApiFetch<T>(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchOptions & { signal?: AbortSignal },
): Promise<T> {
  const send = async (token: string): Promise<Response> => {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      ...init?.headers,
    };
    if (init?.body !== undefined && !(init.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const timeoutSignal = AbortSignal.timeout(init?.timeoutMs ?? DEFAULT_UPLOAD_TIMEOUT_MS);
    const signal = init?.signal
      ? AbortSignal.any([init.signal, timeoutSignal])
      : timeoutSignal;
    return fetch(`${CF_API_BASE}${path}`, {
      method,
      headers,
      body: init?.body,
      redirect: "manual",
      signal,
    });
  };
  const initialToken = await getToken({ forceRefresh: false });
  let resp = await send(initialToken);
  if (resp.status === 401) {
    await resp.body?.cancel().catch(() => {});
    const refreshedToken = await getToken({ forceRefresh: true, staleToken: initialToken });
    resp = await send(refreshedToken);
  }
  if (init?.allowNotFound && resp.status === 404) {
    return null as T;
  }
  if (!resp.ok) {
    let body: unknown;
    try {
      const text = await readTextCapped(resp);
      if (text) body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API request failed", {
      event: "cloudflare.api.error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }
  if (init?.rawText) {
    return (await readTextCapped(resp)) as T;
  }
  const text = await readTextCapped(resp);
  const json = (text ? JSON.parse(text) : {}) as CfApiEnvelope<T>;
  if (!json.success || json.result === undefined) {
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body: json,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API envelope unsuccessful", {
      event: "cloudflare.api.envelope_error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  return json.result;
}
export const MAX_SCRIPT_CONTENT_BYTES = DOWNLOAD_BLOB_SPEC.maxBytes;

export interface CfApiRawBytesResult {
  bytes: Uint8Array;
  contentType: string | null;
}

export interface CfApiFetchRawBytesOptions {
  headers?: Record<string, string>;
  slice?: SliceMetadataSpec;
  boundValues?: Readonly<Record<string, string>>;
  /** Request deadline in milliseconds (defaults to 30s). */
  timeoutMs?: number;
  /** When true, returns `null` on HTTP 404 instead of throwing `CloudflareUpstreamError`. */
  allowNotFound?: boolean;
  /** Maximum response body size in bytes (defaults to `MAX_SCRIPT_CONTENT_BYTES`). */
  maxBytes?: number;
  /** Optional caller abort signal. */
  signal?: AbortSignal;
}

export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init: CfApiFetchRawBytesOptions & { allowNotFound: true },
): Promise<CfApiRawBytesResult | null>;
export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchRawBytesOptions,
): Promise<CfApiRawBytesResult>;
export async function cfApiFetchRawBytes(
  getToken: (options?: AccessTokenOptions) => Promise<string>,
  method: string,
  path: string,
  init?: CfApiFetchRawBytesOptions,
): Promise<CfApiRawBytesResult | null> {
  const maxBytes = init?.maxBytes ?? MAX_SCRIPT_CONTENT_BYTES;
  const send = async (token: string): Promise<Response> => {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      ...init?.headers,
    };
    const timeoutSignal = AbortSignal.timeout(init?.timeoutMs ?? DEFAULT_SCRIPT_FETCH_TIMEOUT_MS);
    const signal = init?.signal
      ? AbortSignal.any([init.signal, timeoutSignal])
      : timeoutSignal;
    return fetch(`${CF_API_BASE}${path}`, {
      method,
      headers,
      redirect: "manual",
      signal,
    });
  };

  const initialToken = await getToken({ forceRefresh: false });
  let resp = await send(initialToken);
  if (resp.status === 401) {
    await resp.body?.cancel().catch(() => {});
    const refreshedToken = await getToken({ forceRefresh: true, staleToken: initialToken });
    resp = await send(refreshedToken);
  }
  if (init?.allowNotFound && resp.status === 404) {
    await resp.body?.cancel().catch(() => {});
    return null;
  }
  if (!resp.ok) {
    let body: unknown;
    try {
      const text = await readTextCapped(resp);
      if (text) body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    const classification = classifyCloudflareUpstreamError({
      status: resp.status,
      method,
      path,
      slice: init?.slice,
      boundValues: init?.boundValues,
      body,
      retryAfterHeader: resp.headers.get("Retry-After"),
    });
    const err = new CloudflareUpstreamError(method, path, classification);
    logger.warn("Cloudflare platform API raw request failed", {
      event: "cloudflare.api.error",
      ...err.toSafeTelemetry(),
    });
    throw err;
  }

  try {
    const bytes = await readBytesCapped(resp, maxBytes);
    return {
      bytes,
      contentType: resp.headers.get("Content-Type"),
    };
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      throw new Error(`Cloudflare script content exceeded ${maxBytes} byte limit`, { cause: err });
    }
    throw err;
  }
}
export async function parseWorkerScriptContent(
  scriptName: string,
  rawContentType: string | null,
  bytes: Uint8Array,
): Promise<WorkerScriptContent> {
  if (bytes.byteLength === 0) {
    return {
      scriptName,
      format: "empty",
      totalBytes: 0,
      modules: [],
    };
  }

  const mediaType = normalizeMediaType(rawContentType);
  if (mediaType === "multipart/form-data" && rawContentType) {
    const formData = await new Response(bytes.slice().buffer, {
      headers: { "content-type": rawContentType },
    }).formData();
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    const modules: WorkerScriptContentModule[] = [];

    for (const [key, value] of formData.entries()) {
      if (typeof value === "string") {
        const partBytes = encoder.encode(value);
        const inferred = inferContentTypeFromFilename(key);
        modules.push({
          filename: key,
          contentType: inferred === "application/octet-stream" ? "text/plain" : inferred,
          sizeBytes: partBytes.byteLength,
          content: value,
          isBinary: false,
        });
        continue;
      }
      const filename = value.name || key;
      const partContentType =
        normalizeMediaType(value.type) || inferContentTypeFromFilename(filename);
      const partBytes = new Uint8Array(await value.arrayBuffer());
      const binary = isBinaryBlobPart(filename, partContentType, DOWNLOAD_BLOB_SPEC.download!);
      if (binary) {
        modules.push({
          filename,
          contentType: partContentType,
          sizeBytes: partBytes.byteLength,
          isBinary: true,
        });
      } else {
        modules.push({
          filename,
          contentType: partContentType,
          sizeBytes: partBytes.byteLength,
          content: decoder.decode(partBytes),
          isBinary: false,
        });
      }
    }

    return {
      scriptName,
      format: "multipart",
      contentType: "multipart/form-data",
      totalBytes: modules.reduce((sum, m) => sum + m.sizeBytes, 0),
      modules,
    };
  }

  const normalizedContentType = mediaType || "application/javascript";
  const content = new TextDecoder().decode(bytes);
  return {
    scriptName,
    format: "javascript",
    contentType: normalizedContentType,
    totalBytes: bytes.byteLength,
    modules: [
      {
        filename: `${scriptName}.js`,
        contentType: normalizedContentType,
        sizeBytes: bytes.byteLength,
        content,
        isBinary: false,
      },
    ],
  };
}
/** Converts raw module bytes into a `WorkerScriptContentModule` applying binary detection. */
export function decodeWorkerModuleBytes(
  filename: string,
  rawContentType: string | undefined,
  bytes: Uint8Array,
): WorkerScriptContentModule {
  const partContentType =
    normalizeMediaType(rawContentType ?? null) || inferContentTypeFromFilename(filename);
  const binary = isBinaryBlobPart(filename, partContentType, DOWNLOAD_BLOB_SPEC.download!);
  if (binary) {
    return {
      filename,
      contentType: partContentType,
      sizeBytes: bytes.byteLength,
      isBinary: true,
    };
  }
  return {
    filename,
    contentType: partContentType,
    sizeBytes: bytes.byteLength,
    content: new TextDecoder().decode(bytes),
    isBinary: false,
  };
}

/**
 * Decodes `GET /accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}?include=modules`
 * base64 modules into `WorkerScriptContent`, enforcing `MAX_SCRIPT_CONTENT_BYTES` across all modules.
 */
export function parseVersionModulesContent(params: {
  scriptName: string;
  versionId: string;
  mainModule?: string;
  modules?: ReadonlyArray<{
    name: string;
    content_type?: string;
    content_base64: string;
  }>;
}): WorkerScriptContent {
  const rawModules = params.modules ?? [];
  if (rawModules.length === 0) {
    return {
      scriptName: params.scriptName,
      versionId: params.versionId,
      ...(params.mainModule ? { mainModule: params.mainModule } : {}),
      format: "empty",
      totalBytes: 0,
      modules: [],
    };
  }
  let totalBytes = 0;
  const modules: WorkerScriptContentModule[] = [];
  for (const mod of rawModules) {
    const estimatedBytes = Math.floor((mod.content_base64.length * 3) / 4);
    if (totalBytes + estimatedBytes > MAX_SCRIPT_CONTENT_BYTES + 4) {
      throw new Error(
        `Cloudflare Worker script content exceeded ${MAX_SCRIPT_CONTENT_BYTES} byte limit.`,
      );
    }
    const bytes = base64ToUint8Array(mod.content_base64);
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_SCRIPT_CONTENT_BYTES) {
      throw new Error(
        `Cloudflare Worker script content exceeded ${MAX_SCRIPT_CONTENT_BYTES} byte limit.`,
      );
    }
    modules.push(decodeWorkerModuleBytes(mod.name, mod.content_type, bytes));
  }
  return {
    scriptName: params.scriptName,
    versionId: params.versionId,
    ...(params.mainModule ? { mainModule: params.mainModule } : {}),
    format: "multipart",
    contentType: "application/json",
    totalBytes,
    modules,
  };
}

 /**
  * Probes whether a collaborator's token can read a single canonical Cloudflare subresource ID.
  * Returns `true` on 2xx, `false` on 403/404, dead/disconnected grant, or unrecognized subresource,
  * and THROWS on post-refresh 401 or 5xx/transport errors so `verifyObserverAccess` always fails
  * closed on indeterminate failures.
  */
class DisconnectedProbeError extends Error {}
export async function probeCloudflareSubresourceAccess(
  tokenOrGetter: string | ((options?: AccessTokenOptions) => Promise<string | null>),
  subresourceId: string,
): Promise<boolean> {
  const parsed = parseSubresourceId(subresourceId);
  if (!parsed || parsed.namespace !== undefined) return false;
  const byName = new Map<string, string>();
  for (const frag of parsed.fragments) {
    byName.set(frag.name, frag.id);
  }
  const accountId = byName.get("account");
  if (!accountId) return false;
  const workerScript = byName.get("worker");
   let refreshClearedCredentials = false;
   const tokenProvider =
     typeof tokenOrGetter === "string"
       ? tokenOrGetter
       : async (options?: AccessTokenOptions): Promise<string> => {
           const t = await tokenOrGetter(options);
           if (!t) {
             if (options?.forceRefresh) refreshClearedCredentials = true;
             throw new DisconnectedProbeError();
           }
           return t;
         };
  const client = createCloudflareClient(tokenProvider, undefined, {
    suppressNotFoundWarn: true,
  });
  try {
    if (workerScript) {
      const settings = await orNullOnNotFound(() =>
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
          path: { account_id: accountId, script_name: workerScript },
        }),
      );
      if (settings === null) {
        // A newly created 0-version Worker (`POST /workers/workers`) has no script
        // deployment yet, so `/workers/scripts/{script_name}/settings` returns 404
        // until v1 is uploaded. Fall back to `/workers/workers/{worker_id}` (which
        // accepts Worker name) before concluding the Worker does not exist.
        await client.get("/accounts/{account_id}/workers/workers/{worker_id}", {
          path: { account_id: accountId, worker_id: workerScript },
        });
      }
    } else if (parsed.fragments.length === 1) {
      await client.get("/accounts/{account_id}", {
        path: { account_id: accountId },
      });
    } else {
      return false;
    }
    return true;
  } catch (err) {
    if (err instanceof DisconnectedProbeError) {
      return false;
    }
     if (err instanceof CloudflareUpstreamError) {
       const status = err.classification.httpStatus;
       if (status === 403 || status === 404) {
         return false;
       }
       if (status === 401 && refreshClearedCredentials) {
         return false;
       }
     }
    logger.warn("Indeterminate Cloudflare collaborator probe error", {
      event: "cloudflare.observer.probe.indeterminate",
      path: subresourceId,
      error: err,
    });
    throw new Error(`Indeterminate Cloudflare observer probe error for ${subresourceId}`, { cause: err });
  }
}

/**
 * Thrown when the bound Cloudflare OAuth connection cannot supply an access token
 * (disconnected grant or transient OAuth refresh outage). Always retryable before dispatch.
 */
export class CloudflareAuthUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CloudflareAuthUnavailableError";
  }
}

function cloudflareMutationErrorAdapter(forbiddenMessage?: string): MutationErrorAdapter {
  return {
    extractUpstreamError: (err) =>
      err instanceof CloudflareUpstreamError
        ? {
            httpStatus: err.classification.httpStatus,
            agentMessage: err.toAgentErrorMessage(),
          }
        : null,
    isAuthUnavailable: (err) => err instanceof CloudflareAuthUnavailableError,
    ...(forbiddenMessage ? { forbiddenMessage } : {}),
    unknownOutcomeFallbackMessage: "Cloudflare did not confirm whether the action succeeded.",
  };
}

/**
 * Classifies errors thrown before a mutating Cloudflare request is sent (for example, pre-flight
 * settings reads). Definitive 4xx refusals (excluding 401/408/429) fail terminally via
 * `ActionApplyError`; auth unavailability, 429 rate limits, 5xx errors, and transient network
 * errors stay retryable since no mutation ran.
 */
export function classifyCloudflarePreDispatchError(
  err: unknown,
  outcomeSpec: GatekeeperExecutionOutcomeSpec = DEFAULT_NON_IDEMPOTENT_OUTCOME_SPEC,
): Error {
  return classifyPreDispatchToActionError(err, outcomeSpec, cloudflareMutationErrorAdapter());
}

/**
 * Runs a non-idempotent mutating Cloudflare API request (`claimBeforeApply: true`)
  * under `./transport-policy.js`'s 3-outcome action contract.
 */
export async function runCloudflareMutation<T>(
  op: () => Promise<T>,
  options?: { forbiddenMessage?: string; outcomeSpec?: GatekeeperExecutionOutcomeSpec },
): Promise<T> {
  return runMutationWithOutcome(
    op,
    options?.outcomeSpec ?? DEFAULT_NON_IDEMPOTENT_OUTCOME_SPEC,
    cloudflareMutationErrorAdapter(options?.forbiddenMessage),
  );
}

/**
 * Runs an idempotent mutating Cloudflare API request (`claimBeforeApply: false`, PUT/DELETE)
  * under `./transport-policy.js`'s 3-outcome action contract.
 */
export async function runCloudflareIdempotentMutation<T>(
  op: () => Promise<T>,
  options?: { forbiddenMessage?: string; outcomeSpec?: GatekeeperExecutionOutcomeSpec },
): Promise<T> {
  return runMutationWithOutcome(
    op,
    options?.outcomeSpec ?? DEFAULT_IDEMPOTENT_OUTCOME_SPEC,
    cloudflareMutationErrorAdapter(options?.forbiddenMessage),
  );
}
