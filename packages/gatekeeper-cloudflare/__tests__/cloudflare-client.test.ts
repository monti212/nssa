import { describe, it, expect, vi, afterEach } from "vitest";
import type { OperationOf } from "@gadgets/gatekeeper-kit/http";
import {
  createCloudflareClient,
  isResultWrappedRoute,
  orNullOnNotFound,
  RESULT_WRAPPED_ROUTE_PATTERNS,
  scopeTo,
  type Api,
} from "../src/cloudflare-client.js";
import { CloudflareUpstreamError } from "../src/metadata/remediation.js";
import { CF_SLICES } from "../src/metadata/generated/cf-catalog.js";

describe("cloudflare-client (OpenAPI typed HTTP client)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("unwraps single-object Cloudflare envelope responses and injects Bearer auth", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      expect(req.url).toBe("https://api.cloudflare.com/client/v4/accounts/acct-1/workers/scripts/edge/settings");
      expect(req.headers.get("authorization")).toBe("Bearer test-token");
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          messages: [],
          result: {
            compatibility_date: "2026-01-01",
            compatibility_flags: ["nodejs_compat"],
            bindings: [{ name: "API_KEY", type: "secret_text" }],
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = scopeTo(createCloudflareClient("test-token"), {
      "/accounts/{account_id}/workers/scripts/{script_name}/settings": {
        account_id: "acct-1",
        script_name: "edge",
      },
    });
    const { data } = await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings");
    expect(data.compatibility_date).toBe("2026-01-01");
    expect(data.compatibility_flags).toEqual(["nodejs_compat"]);
    expect(data.bindings).toEqual([{ name: "API_KEY", type: "secret_text" }]);

    // Compile-time check that OperationOf resolves the emitted OpenAPI shape.
    const _opCheck: OperationOf<Api, "get", "/accounts/{account_id}/workers/scripts/{script_name}/settings">["response"] = data;
    expect(_opCheck.compatibility_date).toBe("2026-01-01");
  });

  it("preserves { result, result_info } for result-wrapped list endpoints", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      expect(req.url).toBe("https://api.cloudflare.com/client/v4/accounts?page=1&per_page=50");
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          messages: [],
          result: [{ id: "acct-1", name: "Primary" }],
          result_info: { page: 1, per_page: 50, total_count: 1, total_pages: 1 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token");
    const { data } = await client.get("/accounts", { query: { page: 1, per_page: 50 } });
    expect(data.result).toEqual([{ id: "acct-1", name: "Primary" }]);
    expect(data.result_info?.total_count).toBe(1);
  });

  it("preserves HTTP status, Cloudflare error code, Layer-2 remediation, and Retry-After without leaking raw messages", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          success: false,
          errors: [{ code: 10023, message: "SECRET-RAW-UPSTREAM-DETAIL-DO-NOT-LEAK" }],
          result: null,
        }),
        { status: 403, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token", {
      slice: CF_SLICES["worker-script"],
      boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
    });
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
      });
      expect.unreachable("expected CloudflareUpstreamError");
    } catch (err) {
      expect(err).toBeInstanceOf(CloudflareUpstreamError);
      const cfErr = err as CloudflareUpstreamError;
      expect(cfErr.classification.httpStatus).toBe(403);
      expect(cfErr.classification.codes).toContain(10023);
      expect(cfErr.classification.kind).toBe("missing_permission");
      expect(cfErr.toAgentErrorMessage()).not.toContain("SECRET-RAW-UPSTREAM-DETAIL-DO-NOT-LEAK");
      expect(cfErr.toAgentErrorMessage()).toContain("dash.cloudflare.com");
    }

    // Verify Retry-After propagation on HTTP 429 rate-limited responses
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({ success: false, errors: [{ code: 971, message: "Rate limited" }] }),
          { status: 429, headers: { "content-type": "application/json", "retry-after": "30" } },
        ),
      ),
    );
    try {
      await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
      });
      expect.unreachable("expected CloudflareUpstreamError on 429");
    } catch (err) {
      expect(err).toBeInstanceOf(CloudflareUpstreamError);
      const cfErr = err as CloudflareUpstreamError;
      expect(cfErr.classification.httpStatus).toBe(429);
      expect(cfErr.classification.retryAfterSeconds).toBe(30);
      expect(cfErr.classification.retryable).toBe(true);
    }
  });

  it("throws CloudflareUpstreamError when Cloudflare returns HTTP 200 with success: false", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          success: false,
          errors: [{ code: 9109, message: "RAW-SECRET-200-ERROR" }],
          result: null,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token");
    await expect(
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "edge" },
      }),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);
  });

  it("returns null from orNullOnNotFound on 404 and rethrows other errors", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.url.endsWith("/missing")) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10007, message: "not found" }], result: null }),
          { status: 404, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ success: false, errors: [{ code: 10000, message: "denied" }], result: null }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const client = createCloudflareClient("test-token");
    const missing = await orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/versions/{version_id}", {
        path: { account_id: "acct-1", script_name: "edge", version_id: "missing" },
      }),
    );
    expect(missing).toBeNull();

    await expect(
      orNullOnNotFound(() =>
        client.get("/accounts/{account_id}/workers/scripts/{script_name}/versions/{version_id}", {
          path: { account_id: "acct-1", script_name: "edge", version_id: "denied" },
        }),
      ),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);
  });

  it("keeps RESULT_WRAPPED_ROUTE_PATTERNS in compile-time and runtime sync with src/openapi/index.d.ts", () => {
    // Compile-time bidirectional drift check against the emitted OpenAPI `Api` type:
    // every route whose emitted `response` type keeps `{ result?: ... }` MUST be listed in
    type WrappedOp<M extends string, Ops> = Ops extends readonly (infer Op)[]
      ? Op extends { path: infer P extends string; response: infer R }
        ? "result" extends keyof R
          ? `${Uppercase<M>} ${P}`
          : never
        : never
      : never;
    type ExpectedWrappedRoutes =
      | WrappedOp<"get", Api["get"]>
      | WrappedOp<"post", Api["post"]>
      | WrappedOp<"put", Api["put"]>
      | WrappedOp<"delete", Api["delete"]>;
    type RouteKey<E> = E extends { readonly method: infer M extends string; readonly template: infer T extends string }
      ? `${M} ${T}`
      : never;
    type ActualWrappedRoutes = RouteKey<(typeof RESULT_WRAPPED_ROUTE_PATTERNS)[number]>;
    type MissingFromPatterns = Exclude<ExpectedWrappedRoutes, ActualWrappedRoutes>;
    type ExtraInPatterns = Exclude<ActualWrappedRoutes, ExpectedWrappedRoutes>;
    const _assertNoMissing: MissingFromPatterns extends never ? true : never = true;
    const _assertNoExtra: ExtraInPatterns extends never ? true : never = true;
    expect(_assertNoMissing).toBe(true);
    expect(_assertNoExtra).toBe(true);

    // Runtime check: every declared route template matches its own compiled RegExp
    // when path parameters are substituted with representative IDs.
    for (const entry of RESULT_WRAPPED_ROUTE_PATTERNS) {
      const samplePath = entry.template.replace(/\{[^}]+\}/g, "sample-id");
      expect(isResultWrappedRoute(entry.method, samplePath)).toBe(true);
    }
    expect(isResultWrappedRoute("GET", "/accounts/acct-1/workers/scripts/edge/settings")).toBe(false);
    expect(isResultWrappedRoute("POST", "/accounts/acct-1/workers/scripts/edge/deployments")).toBe(false);
  });

  it("forces a single token refresh and retries on HTTP 401", async () => {
    const seenAuth: string[] = [];
    const tokenCalls: Array<{ forceRefresh?: boolean; staleToken?: string } | undefined> = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      const auth = headers.get("Authorization") ?? "";
      seenAuth.push(auth);
      if (auth === "Bearer stale-token") {
        return new Response(JSON.stringify({
          success: false,
          errors: [{ code: 10000, message: "Authentication error" }],
        }), { status: 401, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({
        success: true,
        result: { compatibility_date: "2026-04-01", bindings: [] },
      }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const client = scopeTo(
      createCloudflareClient(
        async (opts) => {
          tokenCalls.push(opts);
          return opts?.forceRefresh ? "fresh-token" : "stale-token";
        },
        {
          slice: CF_SLICES["worker-script"],
          boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
        },
      ),
      {
        "/accounts/{account_id}/workers/scripts/{script_name}/settings": {
          account_id: "0123456789abcdef0123456789abcdef",
          script_name: "edge",
        },
      },
    );

    const { data } = await client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings");
    expect(data.compatibility_date).toBe("2026-04-01");
    expect(seenAuth).toEqual(["Bearer stale-token", "Bearer fresh-token"]);
    expect(tokenCalls).toEqual([
      { forceRefresh: false },
      { forceRefresh: true, staleToken: "stale-token" },
    ]);
  });

  it("enforces redirect: manual and aborts hung requests via AbortSignal.timeout even with Request.signal present", async () => {
    let seenRedirect: RequestInit["redirect"];
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        seenRedirect = req.redirect;
        return new Promise<Response>((_resolve, reject) => {
          req.signal.addEventListener("abort", () => {
            reject(req.signal.reason ?? new DOMException("Aborted", "AbortError"));
          });
        });
      }),
    );

    const client = createCloudflareClient("test-token", undefined, { timeoutMs: 25 });
    await expect(client.get("/user")).rejects.toThrow();
    expect(seenRedirect).toBe("manual");
  });

  it("enforces read-only mode by default and allows mutations only in write mode", async () => {
    const fetchMock = vi.fn(async () =>
      Response.json({
        success: true,
        errors: [],
        messages: [],
        result: { enabled: true, previews_enabled: false },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const readClient = createCloudflareClient("test-token");
    await expect(
      readClient.post("/accounts/{account_id}/workers/scripts/{script_name}/subdomain", {
        path: { account_id: "acct-1", script_name: "edge" },
        body: { enabled: true },
      }),
    ).rejects.toThrow(/Read-only Cloudflare API client refused POST/);
    expect(fetchMock).not.toHaveBeenCalled();

    const writeClient = createCloudflareClient("test-token", undefined, { mode: "write" });
    const { data } = await writeClient.post(
      "/accounts/{account_id}/workers/scripts/{script_name}/subdomain",
      {
        path: { account_id: "acct-1", script_name: "edge" },
        body: { enabled: true },
      },
    );
    expect(data.enabled).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("suppresses logger.warn on expected 404 probes when suppressNotFoundWarn is true while logging non-404 failures", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url.endsWith("/settings")) {
          return Response.json(
            { success: false, errors: [{ code: 10007, message: "not found" }], result: null },
            { status: 404 },
          );
        }
        return Response.json(
          { success: false, errors: [{ code: 10000, message: "denied" }], result: null },
          { status: 403 },
        );
      }),
    );

    const quietClient = createCloudflareClient("test-token", undefined, {
      suppressNotFoundWarn: true,
    });
    const missing = await orNullOnNotFound(() =>
      quietClient.get("/accounts/{account_id}/workers/scripts/{script_name}/settings", {
        path: { account_id: "acct-1", script_name: "zero-ver" },
      }),
    );
    expect(missing).toBeNull();
    expect(warnSpy).not.toHaveBeenCalled();

    await expect(
      quietClient.get("/accounts/{account_id}/workers/scripts/{script_name}/subdomain", {
        path: { account_id: "acct-1", script_name: "zero-ver" },
      }),
    ).rejects.toBeInstanceOf(CloudflareUpstreamError);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    warnSpy.mockRestore();
  });
});
