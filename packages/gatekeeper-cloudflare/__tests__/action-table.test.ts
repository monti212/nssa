import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ActionApplyError,
  ActionJournal,
  ActionOutcomeUnknownError,
} from "@gadgets/gatekeeper-kit/actions";
import {
  ActionFileStore,
  type ActionFileStorage,
} from "@gadgets/gatekeeper-kit/action-files";
import type { ActionDescription } from "@gadgets/workshop-shared/gatekeeper";
import { CloudflareAuthUnavailableError } from "../src/platform-api.js";
import {
  DELETE_WORKER_FORBIDDEN_MESSAGE,
  MAX_STORED_MODULE_TOTAL_BYTES,
  MAX_UPLOAD_TOTAL_BYTES,
  WORKER_ACTIONS,
  WORKER_ACTION_DEFINITIONS,
  WORKER_ACTION_POLICY,
  releaseUploadModules,
  validateUploadVersionInput,
  type ProvisionalVersionRecord,
  type StoredWorkerModule,
  type WorkerActionHost,
  type WorkerTaggedAction,
} from "../src/worker-script-actions.js";
import WORKER_SCRIPT_TYPES_CODE from "../src/worker-script-types.txt";

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const SCRIPT_NAME = "billing-worker";
const AUTHORITY = `user:cf-user-1:account:${ACCOUNT_ID}`;

function createMemoryStorage(): ActionFileStorage & { readonly raw: Map<string, unknown> } {
  const raw = new Map<string, unknown>();
  const kv = {
    get<T>(key: string): T | undefined {
      const value = raw.get(key);
      return value === undefined ? undefined : structuredClone(value) as T;
    },
    put<T>(key: string, value: T): void {
      raw.set(key, structuredClone(value));
    },
    delete(key: string): void {
      raw.delete(key);
    },
    *list<T>(options: {
      prefix: string;
      startAfter?: string;
      end?: string;
      limit?: number;
    }): Iterable<[string, T]> {
      const keys = [...raw.keys()].toSorted();
      let count = 0;
      for (const key of keys) {
        if (!key.startsWith(options.prefix)) continue;
        if (options.startAfter !== undefined && key <= options.startAfter) continue;
        if (options.end !== undefined && key >= options.end) continue;
        yield [key, structuredClone(raw.get(key)) as T];
        count++;
        if (options.limit !== undefined && count >= options.limit) break;
      }
    },
  };
  return {
    raw,
    kv,
    transactionSync<T>(cb: () => T): T {
      const snapshot = new Map(raw);
      try {
        return cb();
      } catch (err) {
        raw.clear();
        for (const [k, v] of snapshot) raw.set(k, v);
        throw err;
      }
    },
  };
}

function createHarness(options?: {
  getToken?: WorkerActionHost["getToken"];
  authority?: string;
  scriptName?: string;
}) {
  const storage = createMemoryStorage();
  const journal = new ActionJournal<WorkerTaggedAction>(storage.kv, {
    namespace: "WorkerScriptActions",
  });
  const files = new ActionFileStore(storage, {
    filePrefix: "WorkerFiles:",
    allocationPrefix: "WorkerFileAlloc:",
    maxFileBytes: MAX_UPLOAD_TOTAL_BYTES,
    maxTotalBytes: MAX_STORED_MODULE_TOTAL_BYTES,
  });
  let currentAuthority = options?.authority ?? AUTHORITY;
  const provisionalVersions = new Map<string, ProvisionalVersionRecord>();
  const host: WorkerActionHost = {
    accountId: ACCOUNT_ID,
    scriptName: options?.scriptName ?? SCRIPT_NAME,
    files,
    getToken: options?.getToken ?? (async () => "oauth-token-1"),
    getAuthority: async () => currentAuthority,
    recordProvisionalVersion(id, rec) {
      provisionalVersions.set(id, rec);
    },
    getProvisionalVersion(id) {
      return provisionalVersions.get(id);
    },
    listResolvedProvisionalVersions() {
      const resolved = new Map<string, string>();
      for (const [id, rec] of provisionalVersions) {
        if (rec.status === "resolved" && rec.realVersionId) {
          resolved.set(id, rec.realVersionId);
        }
      }
      return resolved;
    },
  };
  const submitted: Array<{ id: number; description: ActionDescription }> = [];
  const queue = {
    submitAction: async (id: number, description: ActionDescription) => {
      submitted.push({ id, description });
    },
  };
  const bound = WORKER_ACTIONS.bind(journal, host);

  async function applyWithCleanup(id: number, generation = currentAuthority): Promise<void> {
    const record = journal.get(id);
    try {
      await bound.apply(id, { generation });
    } finally {
      const after = journal.get(id);
      if (
        record &&
        (record.action.kind === "uploadVersion" || record.action.kind === "uploadVersionConfig") &&
        (!after || after.state === "applied" || after.state === "failed")
      ) {
        releaseUploadModules(record.action.payload, host);
      }
    }
  }

  return {
    storage,
    journal,
    files,
    host,
    submitted,
    queue,
    bound,
    applyWithCleanup,
    setAuthority(next: string) {
      currentAuthority = next;
    },
  };
}

async function captureUploadPayload(files: ActionFileStore, code = "export default { fetch() { return new Response('ok'); } };") {
  const validated = validateUploadVersionInput({
    mainModule: "index.js",
    modules: [{ filename: "index.js", content: code }],
    keepBindings: true,
  });
  const storedModules: StoredWorkerModule[] = [];
  for (const mod of validated.modules) {
    const file = await files.capture(mod.bytes);
    storedModules.push({
      filename: mod.filename,
      file,
      ...(mod.preview !== undefined ? { preview: mod.preview } : {}),
    });
  }
  return {
    mainModule: validated.mainModule,
    modules: storedModules,
    keepBindings: validated.keepBindings,
  };
}

describe("CloudflareWorkerScriptGatekeeper action table & 3-outcome contract", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("matches the committed action-table.json snapshot", async () => {
    const rows = Object.entries(WORKER_ACTION_DEFINITIONS)
      .toSorted(([a], [b]) => (a < b ? -1 : 1))
      .map(([name, definition]) =>
        JSON.stringify({
          name,
          tag: definition.kind.tag,
          autoApprovable: definition.autoApprovable,
          delivery: definition.delivery,
          claimBeforeApply: definition.claimBeforeApply === true,
          fence:
            WORKER_ACTION_POLICY.fenceOverrides?.[
              name as keyof typeof WORKER_ACTION_DEFINITIONS
            ] ?? WORKER_ACTION_POLICY.fence,
        }),
      );
    await expect(`[\n${rows.map((row) => `  ${row}`).join(",\n")}\n]\n`).toMatchFileSnapshot(
      "./action-table.json",
    );
  });

  it("keeps agent-facing worker-script-types.d.ts free of approval, simulation, and loose types", () => {
    expect(WORKER_SCRIPT_TYPES_CODE).not.toMatch(
      /\b(approval|approve|approver|manual review|human review|simulation|provisional)\b/i,
    );
    expect(WORKER_SCRIPT_TYPES_CODE).not.toMatch(/:\s*(any|unknown|never)\b/);
  });

  it("keeps uploadVersion pending and retains ActionFileStore blobs on pre-dispatch auth failure or 429, then releases blobs on terminal apply", async () => {
    let tokenAvailable = false;
    let rateLimited = true;
    const h = createHarness({
      getToken: async () => {
        if (!tokenAvailable) {
          throw new CloudflareAuthUnavailableError("Cloudflare OAuth refresh temporarily unavailable");
        }
        return "oauth-token-live";
      },
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.endsWith(`/workers/scripts/${SCRIPT_NAME}/settings`)) {
          return Response.json({
            success: true,
            result: { compatibility_date: "2026-01-15", bindings: [] },
          });
        }
        if (url.endsWith(`/workers/scripts/${SCRIPT_NAME}/versions`) && (init?.method ?? "GET") === "POST") {
          if (rateLimited) {
            rateLimited = false;
            return Response.json(
              { success: false, errors: [{ code: 971, message: "Rate limited" }] },
              { status: 429, headers: { "Retry-After": "2" } },
            );
          }
          return Response.json({ success: true, result: { id: "ver-100", number: 1 } });
        }
        throw new Error(`Unexpected fetch: ${url}`);
      }),
    );

    const payload = await captureUploadPayload(h.files);
    const fileRef = payload.modules[0]!.file;
    const actionId = await h.bound.submit(h.queue, "uploadVersion", payload, {
      fence: { generation: AUTHORITY },
    });

    // 1. Pre-dispatch auth outage -> retryable Error, stays pending, module bytes retained.
    await expect(h.applyWithCleanup(actionId)).rejects.toBeInstanceOf(CloudflareAuthUnavailableError);
    expect(h.journal.get(actionId)?.state).toBe("pending");
    expect((await h.files.read(fileRef)).byteLength).toBeGreaterThan(0);

    // 2. Post-auth HTTP 429 -> retryable Error, restored to pending, module bytes still retained.
    tokenAvailable = true;
    await expect(h.applyWithCleanup(actionId)).rejects.toThrow(/Rate limited|429/i);
    expect(h.journal.get(actionId)?.state).toBe("pending");
    expect((await h.files.read(fileRef)).byteLength).toBeGreaterThan(0);

    // 3. Retry succeeds -> applied and ActionFileStore chunks deleted.
    await h.applyWithCleanup(actionId);
    expect(h.journal.wasApplied(actionId)).toBe(true);
    await expect(h.files.read(fileRef)).rejects.toThrow();
  });

  it("classifies uploadVersion 400 as ActionApplyError (not-applied) and 502 as ActionOutcomeUnknownError (unknown, never replayed)", async () => {
    const h400 = createHarness();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.endsWith("/settings")) {
          return Response.json({ success: true, result: { compatibility_date: "2026-01-15", bindings: [] } });
        }
        return Response.json(
          { success: false, errors: [{ code: 10021, message: "Uncaught SyntaxError" }] },
          { status: 400 },
        );
      }),
    );

    const payload400 = await captureUploadPayload(h400.files, "invalid syntax {{{");
    const ref400 = payload400.modules[0]!.file;
    const id400 = await h400.bound.submit(h400.queue, "uploadVersion", payload400, {
      fence: { generation: AUTHORITY },
    });
    await expect(h400.applyWithCleanup(id400)).rejects.toBeInstanceOf(ActionApplyError);
    const failed400 = h400.journal.get(id400);
    expect(failed400?.state).toBe("failed");
    if (failed400?.state === "failed") {
      expect(failed400.outcome).toBeUndefined();
    }
    await expect(h400.files.read(ref400)).rejects.toThrow();

    // Post-dispatch 502 on non-idempotent POST -> ActionOutcomeUnknownError, outcome: "unknown".
    let postCalls = 0;
    const h502 = createHarness();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.endsWith("/settings")) {
          return Response.json({ success: true, result: { compatibility_date: "2026-01-15", bindings: [] } });
        }
        postCalls++;
        return new Response("Bad Gateway", { status: 502 });
      }),
    );

    const payload502 = await captureUploadPayload(h502.files);
    const ref502 = payload502.modules[0]!.file;
    const id502 = await h502.bound.submit(h502.queue, "uploadVersion", payload502, {
      fence: { generation: AUTHORITY },
    });
    await expect(h502.applyWithCleanup(id502)).rejects.toBeInstanceOf(ActionOutcomeUnknownError);
    const failed502 = h502.journal.get(id502);
    expect(failed502?.state).toBe("failed");
    if (failed502?.state === "failed") {
      expect(failed502.outcome).toBe("unknown");
    }
    await expect(h502.files.read(ref502)).rejects.toThrow();

    // Attempting to apply again refuses to re-dispatch the ambiguous mutation.
    await expect(h502.applyWithCleanup(id502)).rejects.toThrow();
    expect(postCalls).toBe(1);
  });

  it("keeps idempotent putSecret and deleteScript retryable across 403/503 so scope elevation can retry the same action", async () => {
    let hasAdminPerm = false;
    let secretServerUp = false;
    const h = createHarness();

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        if (req.url.endsWith("/secrets") && req.method === "PUT") {
          if (!secretServerUp) {
            secretServerUp = true;
            return new Response("Service Unavailable", { status: 503 });
          }
          return Response.json({ success: true, result: { name: "API_TOKEN", type: "secret_text" } });
        }
        if (req.url.endsWith(`/workers/scripts/${SCRIPT_NAME}`) && req.method === "DELETE") {
          if (!hasAdminPerm) {
            return Response.json(
              { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
              { status: 403 },
            );
          }
          return Response.json({ success: true, result: null });
        }
        throw new Error(`Unexpected fetch: ${req.method} ${req.url}`);
      }),
    );

    // putSecret: 503 stays pending (claimBeforeApply: false), retry succeeds.
    const secretId = await h.bound.submit(
      h.queue,
      "putSecret",
      { name: "API_TOKEN", text: "super-secret" },
      { fence: { generation: AUTHORITY } },
    );
    const firstSecretErr = await h.bound.apply(secretId, { generation: AUTHORITY }).catch((e) => e);
    expect(firstSecretErr).toBeInstanceOf(Error);
    expect(firstSecretErr).not.toBeInstanceOf(ActionApplyError);
    expect(firstSecretErr).not.toBeInstanceOf(ActionOutcomeUnknownError);
    expect(h.journal.get(secretId)?.state).toBe("pending");

    await h.bound.apply(secretId, { generation: AUTHORITY });
    expect(h.journal.wasApplied(secretId)).toBe(true);

    // deleteScript: 403 surfaces Workers Admin guidance, stays pending, and succeeds after same-user OAuth elevation!
    const deleteId = await h.bound.submit(h.queue, "deleteScript", undefined, {
      fence: { generation: AUTHORITY },
    });
    await expect(h.bound.apply(deleteId, { generation: AUTHORITY })).rejects.toThrow(
      DELETE_WORKER_FORBIDDEN_MESSAGE,
    );
    expect(h.journal.get(deleteId)?.state).toBe("pending");

    hasAdminPerm = true;
    await h.bound.apply(deleteId, { generation: AUTHORITY });
    expect(h.journal.wasApplied(deleteId)).toBe(true);
  });

  it("rejects apply under a mismatched authority fence and sanitizes approval titles", async () => {
    const h = createHarness();
    const id = await h.bound.submit(
      h.queue,
      "putSecret",
      { name: "LINE_1\nLINE_2\r\n" + "X".repeat(220), text: "secret-val" },
      { fence: { generation: AUTHORITY } },
    );

    const title = h.submitted[0]!.description.title;
    expect(title).not.toMatch(/[\r\n]/);
    expect(title.length).toBeLessThanOrEqual(200);

    // Different Cloudflare account owner -> fence refusal -> terminal failed (undispatched).
    await expect(
      h.bound.apply(id, { generation: `user:cf-user-other:account:${ACCOUNT_ID}` }),
    ).rejects.toThrow(/replaced/i);
    expect(h.journal.get(id)?.state).toBe("failed");
  });

  it("validates explicit non-secret WorkerBindingInput entries and rejects secret bindings or non-JSON values", async () => {
    expect(() =>
      validateUploadVersionInput({
        mainModule: "index.js",
        modules: [{ filename: "index.js", content: "export default {};" }],
        bindings: [
          { name: "API_KEY", type: "secret_text", text: "super-secret" } as unknown as never,
        ],
      }),
    ).toThrow(/putSecret/);

    expect(() =>
      validateUploadVersionInput({
        mainModule: "index.js",
        modules: [{ filename: "index.js", content: "export default {};" }],
        bindings: [{ name: "BAD_JSON", type: "json", json: Number.NaN }],
      }),
    ).toThrow(/cannot contain NaN or Infinity/);

    const validated = validateUploadVersionInput({
      mainModule: "index.js",
      modules: [{ filename: "index.js", content: "export default {};" }],
      bindings: [
        { name: "ENV_NAME", type: "plain_text", text: "staging" },
        { name: "CONFIG", type: "json", json: { retries: 3, flags: ["fast"] } },
        { name: "APP_KV", type: "kv_namespace", namespace_id: "kv-123" },
        { name: "APP_DB", type: "d1", id: "d1-456" },
        { name: "ASSETS_R2", type: "r2_bucket", bucket_name: "my-bucket", jurisdiction: "eu" },
      ],
    });
    expect(validated.bindings).toHaveLength(5);
  });

  it("falls back to POST /workers/workers/{worker_id}/versions for 0-version Workers and supports setSubdomain", async () => {
    const h = createHarness({ scriptName: "zero-ver-worker" });
    let workerVersionUploaded = false;
    let capturedVersionCreateBody: Record<string, unknown> | undefined;
    let capturedSubdomainBody: Record<string, unknown> | undefined;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        const url = new URL(req.url);
        const method = req.method.toUpperCase();

        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/versions") && method === "POST") {
          return Response.json(
            { success: false, errors: [{ code: 10007, message: "workers.api.error.script_not_found" }] },
            { status: 404 },
          );
        }
        if (url.pathname.endsWith("/workers/workers/zero-ver-worker/versions") && method === "POST") {
          capturedVersionCreateBody = (await req.json()) as Record<string, unknown>;
          workerVersionUploaded = true;
          return Response.json({
            success: true,
            result: { id: "ver-zero-0001", number: 1 },
          });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/settings") && method === "GET") {
          if (!workerVersionUploaded) {
            return Response.json(
              { success: false, errors: [{ code: 10007, message: "not found" }] },
              { status: 404 },
            );
          }
          return Response.json({
            success: true,
            result: {
              compatibility_date: "2026-03-01",
              compatibility_flags: [],
              usage_model: "standard",
              bindings: [{ name: "ENV_NAME", type: "plain_text" }],
            },
          });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/secrets") && method === "GET") {
          if (!workerVersionUploaded) {
            return Response.json(
              { success: false, errors: [{ code: 10007, message: "not found" }] },
              { status: 404 },
            );
          }
          return Response.json({ success: true, result: [] });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/deployments") && method === "GET") {
          if (!workerVersionUploaded) {
            return Response.json(
              { success: false, errors: [{ code: 10007, message: "not found" }] },
              { status: 404 },
            );
          }
          return Response.json({ success: true, result: { deployments: [] } });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/deployments") && method === "POST") {
          return Response.json({
            success: true,
            result: {
              id: "dep-zero-1",
              versions: [{ version_id: "ver-zero-0001", percentage: 100 }],
            },
          });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/subdomain") && method === "GET") {
          if (!workerVersionUploaded) {
            return Response.json(
              { success: false, errors: [{ code: 10007, message: "not found" }] },
              { status: 404 },
            );
          }
          return Response.json({
            success: true,
            result: { enabled: false, previews_enabled: false },
          });
        }
        if (url.pathname.endsWith("/workers/workers/zero-ver-worker") && method === "GET") {
          return Response.json({
            success: true,
            result: {
              id: "w-zero",
              name: "zero-ver-worker",
              subdomain: {
                enabled: false,
                previews_enabled: false,
                url: "https://zero-ver-worker.acct.workers.dev",
                preview_url_suffix: "zero-ver-worker.acct.workers.dev",
              },
            },
          });
        }
        if (url.pathname.endsWith("/workers/scripts/zero-ver-worker/subdomain") && method === "POST") {
          if (!workerVersionUploaded) {
            return Response.json(
              { success: false, errors: [{ code: 10007, message: "not found" }] },
              { status: 404 },
            );
          }
          capturedSubdomainBody = (await req.json()) as Record<string, unknown>;
          return Response.json({
            success: true,
            result: {
              enabled: Boolean(capturedSubdomainBody.enabled),
              previews_enabled: Boolean(capturedSubdomainBody.previews_enabled),
            },
          });
        }
        throw new Error(`Unexpected fetch ${method} ${url.pathname}`);
      }),
    );

    // Before first upload, setSubdomain 404 translates into actionable ActionApplyError
    const prematureSubId = await h.bound.submit(
      h.queue,
      "setSubdomain",
      { enabled: true },
      { fence: { generation: AUTHORITY } },
    );
    await expect(
      h.bound.apply(prematureSubId, { generation: AUTHORITY }),
    ).rejects.toThrow(/has no uploaded script version yet/);

    // Upload 0-version Worker with explicit binding -> falls back to POST /workers/workers/{worker_id}/versions
    const file = await h.files.capture(
      new TextEncoder().encode("export default { fetch() { return new Response('zero'); } };"),
    );
    const provId = "prov:ver:00000000-1111-4222-8333-444444444444";
    h.host.recordProvisionalVersion?.(provId, { status: "pending" });

    const uploadId = await h.bound.submit(
      h.queue,
      "uploadVersionConfig",
      {
        mainModule: "index.js",
        modules: [{ filename: "index.js", file }],
        keepBindings: true,
        bindings: [{ name: "ENV_NAME", type: "plain_text", text: "prod" }],
        provisionalVersionId: provId,
      },
      { fence: { generation: AUTHORITY } },
    );
    await h.bound.apply(uploadId, { generation: AUTHORITY });
    expect(workerVersionUploaded).toBe(true);
    expect(capturedVersionCreateBody).toMatchObject({
      main_module: "index.js",
      compatibility_date: "2026-03-01",
      bindings: [{ name: "ENV_NAME", type: "plain_text", text: "prod" }],
    });
    expect(h.host.getProvisionalVersion?.(provId)).toMatchObject({
      status: "resolved",
      realVersionId: "ver-zero-0001",
      wasZeroVersionWorker: true,
    });

    // Enable workers.dev subdomain + preview URLs
    const subId = await h.bound.submit(
      h.queue,
      "setSubdomain",
      { enabled: true, previewsEnabled: true },
      { fence: { generation: AUTHORITY } },
    );
    await h.bound.apply(subId, { generation: AUTHORITY });
    expect(capturedSubdomainBody).toEqual({ enabled: true, previews_enabled: true });
  });

  it("auto-carries OpenAPI-writable settings on uploadVersion, applies settings overrides/null clears, and rejects Worker-level or managed fields", async () => {
    expect(() =>
      validateUploadVersionInput({
        mainModule: "index.js",
        modules: [{ filename: "index.js", content: "export default {}" }],
        settings: { bindings: [] },
      }),
    ).toThrow(/dedicated uploadVersion parameter/i);
    expect(() =>
      validateUploadVersionInput({
        mainModule: "index.js",
        modules: [{ filename: "index.js", content: "export default {}" }],
        settings: { logpush: false },
      }),
    ).toThrow(/read-only or Worker-level/i);

    const h = createHarness();
    const uploadedMetadatas: Array<Record<string, unknown>> = [];
    let uploadNum = 0;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : undefined;
        const url = new URL(req ? req.url : input instanceof URL ? input.href : String(input));
        const method = (init?.method ?? req?.method ?? "GET").toUpperCase();

        if (url.pathname.endsWith(`/workers/scripts/${SCRIPT_NAME}/settings`) && method === "GET") {
          return Response.json({
            success: true,
            result: {
              compatibility_date: "2026-01-15",
              compatibility_flags: ["nodejs_compat"],
              usage_model: "standard",
              placement: { mode: "smart" },
              limits: { cpu_ms: 50 },
              cache_options: { enabled: true },
              logpush: true,
              observability: { enabled: true },
              exports_reconciliation: { status: "ok" },
              bindings: [{ name: "PROD_DB", type: "d1", id: "db-1" }],
            },
          });
        }
        if (url.pathname.endsWith(`/workers/scripts/${SCRIPT_NAME}/versions`) && method === "POST") {
          const body = init?.body ?? (req ? await req.formData() : undefined);
          if (body instanceof FormData) {
            const metaPart = body.get("metadata");
            const metaText = metaPart instanceof Blob ? await metaPart.text() : String(metaPart ?? "{}");
            uploadedMetadatas.push(JSON.parse(metaText) as Record<string, unknown>);
          }
          uploadNum++;
          return Response.json({
            success: true,
            result: { id: `ver-carry-${uploadNum}`, number: uploadNum },
          });
        }
        throw new Error(`Unexpected fetch(${method} ${url.pathname})`);
      }),
    );

    // 1. Code-only uploadVersion auto-carries placement, limits, cache_options, compatibility_*, usage_model
    //    while stripping Worker-level/readOnly fields (logpush, observability, exports_reconciliation).
    const codeOnlyPayload = await captureUploadPayload(h.files, "export default { fetch() { return new Response('v1'); } };");
    const id1 = await h.bound.submit(h.queue, "uploadVersion", codeOnlyPayload, {
      fence: { generation: AUTHORITY },
    });
    await h.bound.apply(id1, { generation: AUTHORITY });

    expect(uploadedMetadatas[0]).toMatchObject({
      main_module: "index.js",
      compatibility_date: "2026-01-15",
      compatibility_flags: ["nodejs_compat"],
      usage_model: "standard",
      placement: { mode: "smart" },
      limits: { cpu_ms: 50 },
      cache_options: { enabled: true },
      keep_bindings: expect.arrayContaining(["secret_text", "secret_key", "plain_text", "json", "d1"]),
    });
    expect(uploadedMetadatas[0]).not.toHaveProperty("logpush");
    expect(uploadedMetadatas[0]).not.toHaveProperty("observability");
    expect(uploadedMetadatas[0]).not.toHaveProperty("exports_reconciliation");

    // 2. Explicit settings overrides + null clear update limits, remove placement, and preserve cache_options.
    const overridePayload = {
      ...(await captureUploadPayload(h.files, "export default { fetch() { return new Response('v2'); } };")),
      settings: { limits: { cpu_ms: 120 }, placement: null },
    };
    const id2 = await h.bound.submit(h.queue, "uploadVersionConfig", overridePayload, {
      fence: { generation: AUTHORITY },
    });
    await h.bound.apply(id2, { generation: AUTHORITY });

    expect(uploadedMetadatas[1]).toMatchObject({
      main_module: "index.js",
      compatibility_date: "2026-01-15",
      limits: { cpu_ms: 120 },
      cache_options: { enabled: true },
    });
    expect(uploadedMetadatas[1]).not.toHaveProperty("placement");
  });

  it("rejects compatibility_date, compatibility_flags, and usage_model inside uploadVersion.settings", () => {
    for (const field of ["compatibility_date", "compatibility_flags", "usage_model"] as const) {
      expect(() =>
        validateUploadVersionInput({
          mainModule: "index.js",
          modules: [{ filename: "index.js", content: "export default {};" }],
          settings: { [field]: field === "compatibility_flags" ? [] : "2026-01-01" },
        }),
      ).toThrow(new RegExp(`cannot override "${field}".*dedicated uploadVersion parameter`, "i"));
    }
  });

  it("renders honest approval-card wording for no-op null settings and empty compatibility flags, and concise provisional rejection errors", async () => {
    const h = createHarness();
    const payload = await captureUploadPayload(h.files);
    const noopCard = WORKER_ACTION_DEFINITIONS.uploadVersion.describe(
      {
        ...payload,
        provisionalVersionId: "prov-noop",
        compatibilityFlags: [],
        settings: { placement: null },
        stateDiff: {
          beforeSnapshotDigest: "digest-1",
          summary: [],
          addedKeys: [],
          removedKeys: [],
          modifiedKeys: [],
          hasDestructiveChange: false,
          omitsInheritedBindings: false,
        },
      },
      h.host,
    );
    const renderedJson = JSON.stringify(noopCard);
    expect(renderedJson).toContain("placement: (already unset)");
    expect(renderedJson).not.toContain("placement: <clear>");
    expect(renderedJson).toContain('"value":"(none)"');
    expect(renderedJson).not.toContain("clear existing flags");

    const clearCard = WORKER_ACTION_DEFINITIONS.uploadVersion.describe(
      {
        ...payload,
        provisionalVersionId: "prov-clear",
        compatibilityFlags: [],
        settings: { placement: null },
        stateDiff: {
          beforeSnapshotDigest: "digest-1",
          summary: [
            '~ compatibility_flags: ["nodejs_compat"] -> []',
            '- placement: {"mode":"smart"}',
          ],
          addedKeys: [],
          removedKeys: ["placement"],
          modifiedKeys: ["compatibility_flags"],
          hasDestructiveChange: true,
          omitsInheritedBindings: false,
        },
      },
      h.host,
    );
    const clearJson = JSON.stringify(clearCard);
    expect(clearJson).toContain("placement: <clear>");
    expect(clearJson).toContain("(none -- clear existing flags)");
    const id = await h.bound.submit(
      h.queue,
      "uploadVersion",
      {
        ...payload,
        provisionalVersionId: "prov-reject-clean",
      },
      { fence: { generation: AUTHORITY } },
    );
    await h.bound.reject(id);
    expect(h.host.getProvisionalVersion?.("prov-reject-clean")).toEqual({
      status: "rejected",
      reason: "rejected before applying",
    });

    const zeroInheritedReplaceCard = await WORKER_ACTION_DEFINITIONS.uploadVersionConfig.describe(
      {
        ...payload,
        provisionalVersionId: "prov-replace-0",
        keepBindings: false,
        bindings: [{ name: "STAGE", type: "plain_text", text: "canary" }],
        escalationReason:
          "Version upload replaces Worker binding table (keepBindings: false), declares 1 explicit binding change(s), changes compatibility_date (2026-04-01); manual approval required.",
        stateDiff: {
          beforeSnapshotDigest: "digest-1",
          summary: ["+ STAGE (plain_text)", "~ module index.js"],
          addedKeys: ["STAGE"],
          removedKeys: [],
          modifiedKeys: ["index.js"],
          hasDestructiveChange: false,
          omitsInheritedBindings: true,
        },
      },
      h.host,
    );
    const zeroInheritedJson = JSON.stringify(zeroInheritedReplaceCard);
    expect(zeroInheritedReplaceCard.description).toContain(
      "Version upload replaces Worker binding table (keepBindings: false), declares 1 explicit binding change(s), changes compatibility_date (2026-04-01); manual approval required.",
    );
    expect(zeroInheritedJson).toContain("NO (replaces binding table with 1 declared binding; 0 inherited entries removed)");
    expect(zeroInheritedJson).not.toContain("NO (bindings cleared)");
    expect(zeroInheritedJson).toContain(
      "MANUAL REVIEW - mutates Worker bindings or runtime config (0% live traffic until deployVersion)",
    );
    expect(zeroInheritedJson).not.toContain("ESCALATED -");

    const deployCard = await WORKER_ACTION_DEFINITIONS.deployVersion.describe(
      {
        versions: [
          { versionId: "f9272e4a-de54-4131-b935-c9bb66b3f7ef", percentage: 80 },
          { versionId: "prov:ver:canary-9999", percentage: 20 },
        ],
      },
      h.host,
    );
    expect(deployCard.description).toContain("f9272e4a@80%, prov:ver:canary-9999@20%");

    const rollbackCard = await WORKER_ACTION_DEFINITIONS.rollbackDeployment.describe(
      {
        versionId: "f9272e4a-de54-4131-b935-c9bb66b3f7ef",
      },
      h.host,
    );
    expect(rollbackCard.description).toContain("f9272e4a");
  });
});
