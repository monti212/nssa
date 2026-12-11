import { describe, expect, it } from "vitest";
import {
  PROVISIONAL_VERSION_PREFIX,
  createProvisionalVersionId,
  isProvisionalVersionId,
} from "../src/state-diff-core.js";
import { CF_OPERATIONS } from "../src/metadata/generated/cf-catalog.js";
import {
  CLOUDFLARE_DYNAMIC_EVALUATORS,
  evaluateCompiledOperationPolicy,
} from "../src/metadata/evaluators.js";
import {
  computeSnapshotDigest,
  computeWorkerStateDiff,
  foldPendingPatches,
  type WorkerLiveSnapshot,
} from "../src/state-diff.js";

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const WORKER_A = "billing-worker";
const RESOURCE_A = `account/${ACCOUNT_ID}/worker/${WORKER_A}`;

const BASE_SNAPSHOT: WorkerLiveSnapshot = {
  accountId: ACCOUNT_ID,
  scriptName: WORKER_A,
  resourceId: RESOURCE_A,
  bindings: [
    { name: "PROD_DB", type: "d1" },
    { name: "CACHE_KV", type: "kv_namespace" },
    { name: "STRIPE_SECRET_KEY", type: "secret_text" },
  ],
  secrets: ["STRIPE_SECRET_KEY"],
  compatibilityDate: "2025-11-01",
  compatibilityFlags: ["nodejs_compat"],
  usageModel: "standard",
  modules: ["index.js"],
  activeDeployment: [{ versionId: "ver-0001", percentage: 100 }],
  versionCount: 1,
};

describe("Cloudflare Worker state diff and snapshot folding", () => {
  it("computes exact structural diffs for keepBindings true vs false, secret ops, and deletions", () => {
    const keepDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(keepDiff.hasDestructiveChange).toBe(false);
    expect(keepDiff.omitsInheritedBindings).toBe(false);
    expect(keepDiff.removedKeys).toEqual([]);

    const dropDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "uploadVersion",
      keepBindings: false,
      bindings: [{ name: "PROD_DB", type: "kv_namespace" }],
      compatibilityFlags: [],
    });
    expect(dropDiff.hasDestructiveChange).toBe(true);
    expect(dropDiff.omitsInheritedBindings).toBe(true);
    expect(dropDiff.removedKeys).toEqual(expect.arrayContaining(["CACHE_KV", "STRIPE_SECRET_KEY"]));
    expect(dropDiff.modifiedKeys).toEqual(
      expect.arrayContaining(["PROD_DB", "compatibility_flags"]),
    );

    const deleteSecretDiff = computeWorkerStateDiff(BASE_SNAPSHOT, {
      kind: "deleteSecret",
      name: "STRIPE_SECRET_KEY",
    });
    expect(deleteSecretDiff.hasDestructiveChange).toBe(true);
    expect(deleteSecretDiff.removedKeys).toEqual(["STRIPE_SECRET_KEY"]);

    const createDiff = computeWorkerStateDiff(
      {
        accountId: ACCOUNT_ID,
        scriptName: "fresh-worker",
        resourceId: `account/${ACCOUNT_ID}/worker/fresh-worker`,
        bindings: [],
        secrets: [],
      },
      { kind: "createWorker", scriptName: "fresh-worker" },
    );
    expect(createDiff.hasDestructiveChange).toBe(false);
    expect(createDiff.addedKeys).toEqual(["fresh-worker"]);
  });

  it("auto-carries live runtime settings cleanly and escalates terraform-plan JSON diffs for settings overrides or non-round-trippable live fields", () => {
    const uploadOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]!;
    const richSnapshot: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      liveSettings: {
        compatibility_date: "2025-11-01",
        compatibility_flags: ["nodejs_compat"],
        usage_model: "standard",
        placement: { mode: "smart" },
        limits: { cpu_ms: 50 },
        cache_options: { enabled: true },
      },
    };

    // 1. Code-only uploadVersion against rich liveSettings -> 0 runtime config changes, stays auto-approvable
    const codeOnlyDiff = computeWorkerStateDiff(richSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(codeOnlyDiff.hasDestructiveChange).toBe(false);
    expect(codeOnlyDiff.removedKeys).toEqual([]);
    expect(codeOnlyDiff.modifiedKeys).toEqual(["index.js"]);
    const codeOnlyEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(codeOnlyEval.autoApprovable).toBe(true);

    // 2. Settings override + null clear -> terraform-plan JSON diff + policy escalation
    const provId = createProvisionalVersionId();
    const overrideDiff = computeWorkerStateDiff(richSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      provisionalVersionId: provId,
      settings: { limits: { cpu_ms: 100 }, placement: null },
      modules: ["index.js"],
    });
    expect(overrideDiff.hasDestructiveChange).toBe(true);
    expect(overrideDiff.removedKeys).toEqual(["placement"]);
    expect(overrideDiff.modifiedKeys).toEqual(["limits", "index.js"]);
    expect(overrideDiff.summary).toEqual(
      expect.arrayContaining([
        'limits: {"cpu_ms":50} -> {"cpu_ms":100}',
        '- placement: {"mode":"smart"}',
      ]),
    );
    const overrideEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, settings: { limits: { cpu_ms: 100 }, placement: null } },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(overrideEval.autoApprovable).toBe(false);
    expect(overrideEval.actionKind?.tag).toBe("worker.version.upload_config");
    expect(overrideEval.escalationReason).toContain("changes limits");
    expect(overrideEval.escalationReason).toContain("clears placement");

    // Simulation fold + digest change when promoted via deployVersion
    const folded = foldPendingPatches(richSnapshot, [
      {
        kind: "uploadVersion",
        keepBindings: true,
        provisionalVersionId: provId,
        settings: { limits: { cpu_ms: 100 }, placement: null },
        modules: ["index.js"],
      },
      {
        kind: "deployVersion",
        versions: [{ versionId: provId, percentage: 100 }],
      },
    ]);
    expect(folded.liveSettings).toMatchObject({
      limits: { cpu_ms: 100 },
      cache_options: { enabled: true },
    });
    expect(folded.liveSettings).not.toHaveProperty("placement");
    expect(computeSnapshotDigest(folded)).not.toBe(computeSnapshotDigest(richSnapshot));

    // 3. Non-round-trippable / future unknown live fields -> destructive removal diff + escalation even on code-only upload
    const unmodeledSnapshot: WorkerLiveSnapshot = {
      ...richSnapshot,
      unmodeledLiveFields: {
        containers: [{ class_name: "MyContainer" }],
        gpu_limits: { max_ms: 500 },
      },
    };
    const unmodeledDiff = computeWorkerStateDiff(unmodeledSnapshot, {
      kind: "uploadVersion",
      keepBindings: true,
      modules: ["index.js"],
    });
    expect(unmodeledDiff.hasDestructiveChange).toBe(true);
    expect(unmodeledDiff.removedKeys).toEqual(["containers", "gpu_limits"]);
    expect(unmodeledDiff.summary).toEqual(
      expect.arrayContaining([
        '- containers: [{"class_name":"MyContainer"}] (live setting not round-trippable on version upload)',
        '- gpu_limits: {"max_ms":500} (live setting not round-trippable on version upload)',
      ]),
    );
    const unmodeledEval = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, unmodeledDroppedKeys: ["containers", "gpu_limits"] },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(unmodeledEval.autoApprovable).toBe(false);
    expect(unmodeledEval.actionKind?.tag).toBe("worker.version.upload_config");
    expect(unmodeledEval.escalationReason).toContain(
      "drops non-round-trippable live setting(s) (containers, gpu_limits)",
    );
  });

  it("folds pending journal mutations onto live snapshots and computes deterministic snapshot digests", () => {
    const provId = createProvisionalVersionId();
    expect(provId.startsWith(PROVISIONAL_VERSION_PREFIX)).toBe(true);
    expect(isProvisionalVersionId(provId)).toBe(true);
    expect(isProvisionalVersionId("ver-real-0001")).toBe(false);

    // Digest is order-independent across bindings, secrets, and compatibility flags
    const reordered: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      bindings: BASE_SNAPSHOT.bindings.toReversed(),
      secrets: [...BASE_SNAPSHOT.secrets],
      compatibilityFlags: ["nodejs_compat"],
      versionCount: 99,
      modules: ["different.js"],
    };
    expect(computeSnapshotDigest(BASE_SNAPSHOT)).toBe(computeSnapshotDigest(reordered));

    // Digest changes when a binding or active deployment changes
    const drifted: WorkerLiveSnapshot = {
      ...BASE_SNAPSHOT,
      bindings: [...BASE_SNAPSHOT.bindings, { name: "NEW_KV", type: "kv_namespace" }],
    };
    expect(computeSnapshotDigest(drifted)).not.toBe(computeSnapshotDigest(BASE_SNAPSHOT));

    // Pending journal fold simulates putSecret -> deleteSecret -> uploadVersion -> deployVersion -> rollbackDeployment
    const folded = foldPendingPatches(BASE_SNAPSHOT, [
      { kind: "putSecret", name: "WEBHOOK_SECRET" },
      { kind: "deleteSecret", name: "STRIPE_SECRET_KEY" },
      { kind: "uploadVersion", keepBindings: true, modules: ["index.js"] },
      { kind: "deployVersion", versions: [{ versionId: provId, percentage: 100 }] },
    ]);
    expect(folded.secrets).toEqual(["WEBHOOK_SECRET"]);
    expect(folded.bindings.map((b) => `${b.name}:${b.type}`)).toEqual([
      "PROD_DB:d1",
      "CACHE_KV:kv_namespace",
      "WEBHOOK_SECRET:secret_text",
    ]);
    expect(folded.activeDeployment).toEqual([{ versionId: provId, percentage: 100 }]);

    const rollbackDiff = computeWorkerStateDiff(folded, {
      kind: "rollbackDeployment",
      versionId: "ver-0001",
    });
    expect(rollbackDiff.summary[0]).toContain(`${provId}@100% -> ver-0001@100%`);
  });
});
