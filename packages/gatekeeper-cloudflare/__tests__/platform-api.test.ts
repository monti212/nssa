import { afterEach, describe, expect, it, vi } from "vitest";
import {
  MAX_SCRIPT_CONTENT_BYTES,
  base64ToUint8Array,
  cfApiFetch,
  cfApiFetchRawBytes,
  parseVersionModulesContent,
  parseWorkerScriptContent,
  previewTextForApproval,
  probeCloudflareSubresourceAccess,
  uint8ArrayToBase64,
} from "../src/platform-api.js";
import { CF_SLICES } from "../src/metadata/generated/cf-catalog.js";
import { CloudflareUpstreamError } from "../src/metadata/remediation.js";

describe("platform-api helpers", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("truncates long approval previews and reports description completeness", () => {
    expect(previewTextForApproval("short", 10)).toEqual({ preview: "short", complete: true });
    const long = previewTextForApproval("a".repeat(20), 10);
    expect(long.complete).toBe(false);
    expect(long.preview).toContain("aaaaaaaaaa");
    expect(long.preview).toContain("truncated 10 characters");
  });

  it("sends FormData bodies without overriding multipart Content-Type boundary", async () => {
    let seenContentType: string | undefined;
    let seenBodyIsFormData = false;
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenContentType = headers["Content-Type"];
      seenBodyIsFormData = init?.body instanceof FormData;
      return new Response(JSON.stringify({
        success: true,
        result: { id: "ver-123", number: 1 },
      }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const fd = new FormData();
    fd.append("metadata", JSON.stringify({ main_module: "index.js" }));
    const res = await cfApiFetch<{ id: string; number: number }>(
      async () => "tok",
      "POST",
      "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge/versions",
      { body: fd, slice: CF_SLICES["worker-script"] },
    );

    expect(res.id).toBe("ver-123");
    expect(seenBodyIsFormData).toBe(true);
    expect(seenContentType).toBeUndefined();
  });

  it("classifies upstream 403/10023 errors into CloudflareUpstreamError without raw message leakage", async () => {
    const CANARY = "SECRET_UPSTREAM_INTERNAL_DETAIL_9911";
    vi.stubGlobal("fetch", vi.fn(async () =>
      new Response(JSON.stringify({
        success: false,
        errors: [{ code: 10023, message: `Internal raw error: ${CANARY}` }],
      }), { status: 403, headers: { "content-type": "application/json" } }),
    ));

    let caught: unknown;
    try {
      await cfApiFetch(async () => "tok", "POST", "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge/versions", {
        slice: CF_SLICES["worker-script"],
        boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
      });
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(CloudflareUpstreamError);
    const err = caught as CloudflareUpstreamError;
    expect(err.classification.kind).toBe("missing_permission");
    expect(err.classification.codes).toContain(10023);
    expect(err.message).not.toContain(CANARY);
    expect(JSON.stringify(err.classification)).not.toContain(CANARY);
  });

  it("fails closed on 5xx/transport errors in probeCloudflareSubresourceAccess and denies 403/404", async () => {
    const sub = "account/0123456789abcdef0123456789abcdef/worker/billing-worker";

    vi.stubGlobal("fetch", vi.fn(async () =>
      new Response(JSON.stringify({ success: true, result: { compatibility_date: "2026-01-01" } }), { status: 200 }),
    ));
    expect(await probeCloudflareSubresourceAccess("tok", sub)).toBe(true);

    vi.stubGlobal("fetch", vi.fn(async () =>
      new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "Forbidden" }] }), { status: 403 }),
    ));
    expect(await probeCloudflareSubresourceAccess("tok", sub)).toBe(false);

    vi.stubGlobal("fetch", vi.fn(async () =>
      new Response("Service Unavailable", { status: 503 }),
    ));
    await expect(probeCloudflareSubresourceAccess("tok", sub)).rejects.toThrow();

    // Unrecognized subresource ID fails closed as denied (false)
    expect(await probeCloudflareSubresourceAccess("tok", "unknown/foo")).toBe(false);
  });

  it("retries cfApiFetch once with forceRefresh/staleToken on HTTP 401", async () => {
    const tokenCalls: Array<{ forceRefresh?: boolean; staleToken?: string } | undefined> = [];
    const seenAuth: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenAuth.push(headers.Authorization ?? "");
      if (headers.Authorization === "Bearer stale-tok") {
        return new Response(JSON.stringify({
          success: false,
          errors: [{ code: 10000, message: "Authentication error" }],
        }), { status: 401, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({
        success: true,
        result: { id: "ver-refreshed" },
      }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const res = await cfApiFetch<{ id: string }>(
      async (opts) => {
        tokenCalls.push(opts);
        return opts?.forceRefresh ? "fresh-tok" : "stale-tok";
      },
      "POST",
      "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge/versions",
      { body: new FormData(), slice: CF_SLICES["worker-script"] },
    );

    expect(res.id).toBe("ver-refreshed");
    expect(seenAuth).toEqual(["Bearer stale-tok", "Bearer fresh-tok"]);
    expect(tokenCalls).toEqual([
      { forceRefresh: false },
      { forceRefresh: true, staleToken: "stale-tok" },
    ]);
  });

  it("retries probeCloudflareSubresourceAccess on 401 and returns false if tokenGetter yields null", async () => {
    const sub = "account/0123456789abcdef0123456789abcdef/worker/billing-worker";
    const seenAuth: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      const auth = headers.get("Authorization") ?? "";
      seenAuth.push(auth);
      if (auth === "Bearer expired-tok") {
        return new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "Auth" }] }), { status: 401 });
      }
      return new Response(JSON.stringify({ success: true, result: { compatibility_date: "2026-01-01" } }), { status: 200 });
    }));

    expect(await probeCloudflareSubresourceAccess(
      async (opts) => (opts?.forceRefresh ? "fresh-tok" : "expired-tok"),
      sub,
    )).toBe(true);
    expect(seenAuth).toEqual(["Bearer expired-tok", "Bearer fresh-tok"]);

    // Grant died on refresh -> returns null -> treated as denied (false), not thrown
    expect(await probeCloudflareSubresourceAccess(
      async (opts) => (opts?.forceRefresh ? null : "expired-tok"),
      sub,
    )).toBe(false);
  });

  it("allows 0-version Workers via /workers/workers/{worker_id} fallback when /settings returns 404", async () => {
    const sub = "account/0123456789abcdef0123456789abcdef/worker/new-zero-version-worker";

    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname.endsWith("/workers/scripts/new-zero-version-worker/settings")) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10007, message: "Script not found" }] }),
          { status: 404 },
        );
      }
      if (url.pathname.endsWith("/workers/workers/new-zero-version-worker")) {
        return new Response(
          JSON.stringify({ success: true, result: { id: "w-1", name: "new-zero-version-worker" } }),
          { status: 200 },
        );
      }
      return new Response("Unexpected", { status: 500 });
    }));
    expect(await probeCloudflareSubresourceAccess("tok", sub)).toBe(true);

    // 5xx on the fallback probe still fails closed by throwing.
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname.endsWith("/workers/scripts/new-zero-version-worker/settings")) {
        return new Response(
          JSON.stringify({ success: false, errors: [{ code: 10007, message: "Script not found" }] }),
          { status: 404 },
        );
      }
      return new Response("Bad Gateway", { status: 502 });
    }));
    await expect(probeCloudflareSubresourceAccess("tok", sub)).rejects.toThrow();
  });

  it("returns false when forceRefresh clears dead credentials, but throws when Cloudflare still returns 401 with a live refreshed token", async () => {
    const sub = "account/0123456789abcdef0123456789abcdef/worker/edge";

    // Case 1: initial token gets 401, forceRefresh sees invalid_grant and returns null -> definite deny (false).
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json(
          { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
          { status: 401 },
        ),
      ),
    );
    const clearedResult = await probeCloudflareSubresourceAccess(
      async (opts) => (opts?.forceRefresh ? null : "expired-token"),
      sub,
    );
    expect(clearedResult).toBe(false);

    // Case 2: initial token gets 401, forceRefresh returns a fresh token, and Cloudflare STILL returns 401 -> indeterminate throw!
    await expect(
      probeCloudflareSubresourceAccess(
        async (opts) => (opts?.forceRefresh ? "fresh-token" : "stale-token"),
        sub,
      ),
    ).rejects.toThrow(/Indeterminate Cloudflare observer probe error/);
  });

  it("enforces redirect: manual and timeoutMs in cfApiFetch", async () => {
    let seenRedirect: RequestInit["redirect"];
    vi.stubGlobal(
      "fetch",
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        seenRedirect = init?.redirect;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
          });
        });
      }),
    );

    await expect(
      cfApiFetch(async () => "tok", "POST", "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge/versions", {
        timeoutMs: 25,
      }),
    ).rejects.toThrow();
    expect(seenRedirect).toBe("manual");
  });
  it("parseWorkerScriptContent parses multipart ES modules (JS, JSON, binary .wasm)", async () => {
    const fd = new FormData();
    fd.append(
      "index.js",
      new File(['export default { fetch() { return new Response("ok"); } };'], "index.js", {
        type: "application/javascript+module",
      }),
    );
    fd.append(
      "config.json",
      new File(['{"env":"prod"}'], "config.json", { type: "application/json" }),
    );
    const wasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    fd.append(
      "helper.wasm",
      new File([wasmBytes], "helper.wasm", { type: "application/wasm" }),
    );

    const encoded = new Response(fd);
    const contentType = encoded.headers.get("content-type");
    const bytes = new Uint8Array(await encoded.arrayBuffer());

    const parsed = await parseWorkerScriptContent("edge-worker", contentType, bytes);
    expect(parsed.scriptName).toBe("edge-worker");
    expect(parsed.format).toBe("multipart");
    expect(parsed.contentType).toBe("multipart/form-data");
    expect(parsed.totalBytes).toBe(58 + 14 + 8);
    expect(parsed.modules).toHaveLength(3);

    expect(parsed.modules[0]).toEqual({
      filename: "index.js",
      contentType: "application/javascript+module",
      sizeBytes: 58,
      content: 'export default { fetch() { return new Response("ok"); } };',
      isBinary: false,
    });
    expect(parsed.modules[1]).toEqual({
      filename: "config.json",
      contentType: "application/json",
      sizeBytes: 14,
      content: '{"env":"prod"}',
      isBinary: false,
    });
    expect(parsed.modules[2]).toEqual({
      filename: "helper.wasm",
      contentType: "application/wasm",
      sizeBytes: 8,
      isBinary: true,
    });
    expect("content" in parsed.modules[2]!).toBe(false);
  });

  it("parseWorkerScriptContent infers module media type when Cloudflare omits filename= in multipart parts", async () => {
    const fd = new FormData();
    fd.append("index.js", 'export default { fetch() { return new Response("live"); } };');
    fd.append("notes", "plain note without extension");
    const encoded = new Response(fd);
    const bytes = new Uint8Array(await encoded.arrayBuffer());
    const parsed = await parseWorkerScriptContent(
      "live-worker",
      encoded.headers.get("content-type"),
      bytes,
    );
    expect(parsed.totalBytes).toBe(60 + 28);
    expect(parsed.modules).toEqual([
      {
        filename: "index.js",
        contentType: "application/javascript+module",
        sizeBytes: 60,
        content: 'export default { fetch() { return new Response("live"); } };',
        isBinary: false,
      },
      {
        filename: "notes",
        contentType: "text/plain",
        sizeBytes: 28,
        content: "plain note without extension",
        isBinary: false,
      },
    ]);
  });

  it("parseWorkerScriptContent parses single-file JS and 0-byte empty body", async () => {
    const jsBytes = new TextEncoder().encode("addEventListener('fetch', () => {});");
    const jsParsed = await parseWorkerScriptContent(
      "legacy-worker",
      "application/javascript; charset=utf-8",
      jsBytes,
    );
    expect(jsParsed).toEqual({
      scriptName: "legacy-worker",
      format: "javascript",
      contentType: "application/javascript",
      totalBytes: jsBytes.byteLength,
      modules: [
        {
          filename: "legacy-worker.js",
          contentType: "application/javascript",
          sizeBytes: jsBytes.byteLength,
          content: "addEventListener('fetch', () => {});",
          isBinary: false,
        },
      ],
    });

    const emptyParsed = await parseWorkerScriptContent(
      "empty-worker",
      "application/javascript",
      new Uint8Array(0),
    );
    expect(emptyParsed).toEqual({
      scriptName: "empty-worker",
      format: "empty",
      totalBytes: 0,
      modules: [],
    });
  });

  it("cfApiFetchRawBytes returns null on 404 when allowNotFound is true", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("Not Found", { status: 404 })),
    );

    const res = await cfApiFetchRawBytes(
      async () => "tok",
      "GET",
      "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge",
      { allowNotFound: true, slice: CF_SLICES["worker-script"] },
    );
    expect(res).toBeNull();
  });

  it("cfApiFetchRawBytes rejects oversized responses exceeding maxBytes without leaking body", async () => {
    expect(MAX_SCRIPT_CONTENT_BYTES).toBe(2 * 1024 * 1024);
    const SECRET = "SECRET_RAW_SCRIPT_LEAK_9911";
    const oversized = new TextEncoder().encode(SECRET + "a".repeat(2048));
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(oversized, {
          status: 200,
          headers: { "content-type": "application/javascript" },
        }),
      ),
    );

    let caught: unknown;
    try {
      await cfApiFetchRawBytes(
        async () => "tok",
        "GET",
        "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge",
        { maxBytes: 1024 },
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toContain("1024 byte limit");
    expect((caught as Error).message).not.toContain(SECRET);
  });

  it("cfApiFetchRawBytes retries once on 401 and classifies non-2xx errors safely", async () => {
    const seenAuth: string[] = [];
    const tokenCalls: Array<{ forceRefresh?: boolean; staleToken?: string } | undefined> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        const headers = new Headers(init?.headers);
        const auth = headers.get("Authorization") ?? "";
        seenAuth.push(auth);
        if (auth === "Bearer stale-tok") {
          return new Response(
            JSON.stringify({ success: false, errors: [{ code: 10000, message: "Auth error" }] }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        }
        return new Response("export default {};", {
          status: 200,
          headers: { "content-type": "application/javascript+module" },
        });
      }),
    );

    const res = await cfApiFetchRawBytes(
      async (opts) => {
        tokenCalls.push(opts);
        return opts?.forceRefresh ? "fresh-tok" : "stale-tok";
      },
      "GET",
      "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge",
      { slice: CF_SLICES["worker-script"] },
    );
    expect(seenAuth).toEqual(["Bearer stale-tok", "Bearer fresh-tok"]);
    expect(tokenCalls).toEqual([
      { forceRefresh: false },
      { forceRefresh: true, staleToken: "stale-tok" },
    ]);
    expect(new TextDecoder().decode(res.bytes)).toBe("export default {};");

    const SECRET = "SECRET_UPSTREAM_RAW_DETAIL_8822";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({ success: false, errors: [{ code: 10023, message: SECRET }] }),
          { status: 403, headers: { "content-type": "application/json" } },
        ),
      ),
    );
    let err: unknown;
    try {
      await cfApiFetchRawBytes(
        async () => "tok",
        "GET",
        "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge",
        {
          slice: CF_SLICES["worker-script"],
          boundValues: { account_id: "0123456789abcdef0123456789abcdef", script_name: "edge" },
        },
      );
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(CloudflareUpstreamError);
    expect((err as CloudflareUpstreamError).classification.kind).toBe("missing_permission");
    expect(JSON.stringify((err as CloudflareUpstreamError).classification)).not.toContain(SECRET);
  });

  it("cfApiFetchRawBytes enforces redirect: manual and timeoutMs", async () => {
    let seenRedirect: RequestInit["redirect"];
    vi.stubGlobal(
      "fetch",
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        seenRedirect = init?.redirect;
        const { promise, reject } = Promise.withResolvers<Response>();
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new DOMException("Aborted", "AbortError"));
        });
        return promise;
      }),
    );

    await expect(
      cfApiFetchRawBytes(
        async () => "tok",
        "GET",
        "/accounts/0123456789abcdef0123456789abcdef/workers/scripts/edge",
        { timeoutMs: 25 },
      ),
    ).rejects.toThrow();
    expect(seenRedirect).toBe("manual");
  });

  it("round-trips binary buffers >64 KiB through uint8ArrayToBase64 and base64ToUint8Array", () => {
    const original = new Uint8Array(70_000);
    for (let i = 0; i < original.length; i++) {
      original[i] = (i * 31 + 7) & 0xff;
    }
    const encoded = uint8ArrayToBase64(original);
    const decoded = base64ToUint8Array(encoded);
    expect(decoded).toEqual(original);
  });

  it("parseVersionModulesContent decodes base64 ES/JSON/binary modules and enforces MAX_SCRIPT_CONTENT_BYTES", () => {
    const jsBytes = new TextEncoder().encode("export default { fetch() { return new Response('v1'); } };");
    const wasmBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const parsed = parseVersionModulesContent({
      scriptName: "edge",
      versionId: "ver-0001",
      mainModule: "index.js",
      modules: [
        {
          name: "index.js",
          content_type: "application/javascript+module",
          content_base64: uint8ArrayToBase64(jsBytes),
        },
        {
          name: "helper.wasm",
          content_type: "application/wasm",
          content_base64: uint8ArrayToBase64(wasmBytes),
        },
      ],
    });
    expect(parsed.versionId).toBe("ver-0001");
    expect(parsed.mainModule).toBe("index.js");
    expect(parsed.format).toBe("multipart");
    expect(parsed.totalBytes).toBe(jsBytes.byteLength + wasmBytes.byteLength);
    expect(parsed.modules).toEqual([
      {
        filename: "index.js",
        contentType: "application/javascript+module",
        sizeBytes: jsBytes.byteLength,
        content: "export default { fetch() { return new Response('v1'); } };",
        isBinary: false,
      },
      {
        filename: "helper.wasm",
        contentType: "application/wasm",
        sizeBytes: wasmBytes.byteLength,
        isBinary: true,
      },
    ]);

    const hugeBase64 = "A".repeat(Math.ceil(((MAX_SCRIPT_CONTENT_BYTES + 128) * 4) / 3));
    expect(() =>
      parseVersionModulesContent({
        scriptName: "edge",
        versionId: "ver-huge",
        modules: [{ name: "index.js", content_type: "application/javascript+module", content_base64: hugeBase64 }],
      }),
    ).toThrow(/exceeded .* byte limit/);
  });
});
