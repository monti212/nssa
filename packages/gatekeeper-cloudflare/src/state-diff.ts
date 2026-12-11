/**
 * Cloudflare Worker live-snapshot model, 7 Worker mutation diff/patch rules, and
 * guarded Worker snapshot canonicalization built on `./state-diff-core.js`.
 */

import {
  PROVISIONAL_VERSION_PREFIX,
  areJsonValuesEqual,
  canonicalizeJsonValue,
  computeCanonicalSnapshotDigest,
  createProvisionalVersionId,
  extractLiveFullReplaceSettings,
  formatVersionRefForDiff,
  isProvisionalVersionId,
  projectAndDiffFullReplaceSettings,
  summarizeStateDiffEntries,
  type FullReplaceProjectionSpec,
  type ProjectedFullReplaceSettings,
  type StateDiffEntry as KitStateDiffEntry,
  type StateDiffOp,
  type TraceStateDiff as KitTraceStateDiff,
} from "./state-diff-core.js";
import { CF_OPERATIONS } from "./metadata/generated/cf-catalog.js";

export {
  PROVISIONAL_VERSION_PREFIX,
  areJsonValuesEqual,
  canonicalizeJsonValue,
  createProvisionalVersionId,
  extractLiveFullReplaceSettings,
  formatVersionRefForDiff,
  isProvisionalVersionId,
  projectAndDiffFullReplaceSettings,
  type FullReplaceProjectionSpec,
  type ProjectedFullReplaceSettings,
  type StateDiffOp,
};

/**
 * Compiled OpenAPI schema intersection (`GET /settings` & `POST /versions`)
 * emitted by `forge-compiler.ts` into `cf-catalog.ts` -- zero hand-maintained field lists.
 */
export const WORKER_UPLOAD_FULL_REPLACE_SPEC: FullReplaceProjectionSpec = (() => {
  const spec =
    CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"]
      ?.stateMapping?.fullReplaceProjection;
  if (!spec) {
    throw new Error(
      "Compiled catalog is missing fullReplaceProjection on POST /accounts/{account_id}/workers/scripts/{script_name}/versions",
    );
  }
  return spec;
})();
export interface WorkerBindingSnapshot {
  readonly name: string;
  readonly type: string;
}

export interface WorkerDeploymentSplitSnapshot {
  readonly versionId: string;
  readonly percentage: number;
}

export interface WorkerSubdomainSnapshot {
  readonly enabled: boolean;
  readonly previewsEnabled: boolean;
  readonly url?: string;
  readonly previewUrlSuffix?: string;
}

export interface WorkerStagedVersionSnapshot {
  readonly versionId: string;
  readonly number?: number;
  readonly bindings: readonly WorkerBindingSnapshot[];
  readonly compatibilityDate?: string;
  readonly compatibilityFlags?: readonly string[];
  readonly usageModel?: string;
  readonly settings?: Readonly<Record<string, unknown>>;
  readonly mainModule?: string;
  readonly modules?: readonly string[];
  readonly message?: string;
  readonly tag?: string;
  readonly alias?: string;
}

export interface WorkerStagedDeploymentSnapshot {
  readonly id: string;
  readonly source: string;
  readonly message?: string;
  readonly versions: readonly WorkerDeploymentSplitSnapshot[];
}

export interface WorkerLiveSnapshot {
  readonly accountId: string;
  readonly scriptName: string;
  readonly resourceId: string;
  readonly bindings: readonly WorkerBindingSnapshot[];
  readonly secrets: readonly string[];
  readonly compatibilityDate?: string;
  readonly compatibilityFlags?: readonly string[];
  readonly usageModel?: string;
  readonly liveSettings?: Readonly<Record<string, unknown>>;
  readonly unmodeledLiveFields?: Readonly<Record<string, unknown>>;
  readonly modules?: readonly string[];
  readonly activeDeployment?: readonly WorkerDeploymentSplitSnapshot[];
  readonly subdomain?: WorkerSubdomainSnapshot;
  readonly versionCount?: number;
  readonly stagedVersions?: Readonly<Record<string, WorkerStagedVersionSnapshot>>;
  readonly stagedDeployments?: readonly WorkerStagedDeploymentSnapshot[];
  readonly deleted?: boolean;
}

export type StateDiffEntityKind =
  | "binding"
  | "secret"
  | "module"
  | "runtime"
  | "deployment"
  | "resource";

export type StateDiffEntry = KitStateDiffEntry<StateDiffEntityKind>;
export type TraceStateDiff = KitTraceStateDiff<StateDiffEntityKind>;
export type WorkerMutationDiffPatch =
  | {
      readonly kind: "uploadVersion";
      readonly keepBindings: boolean;
      readonly bindings?: readonly WorkerBindingSnapshot[];
      readonly compatibilityDate?: string;
      readonly compatibilityFlags?: readonly string[];
      readonly usageModel?: string;
      readonly settings?: Readonly<Record<string, unknown>>;
      readonly mainModule?: string;
      readonly modules?: readonly string[];
      readonly provisionalVersionId?: string;
      readonly message?: string;
      readonly tag?: string;
      readonly alias?: string;
    }
  | {
      readonly kind: "deployVersion";
      readonly versions: readonly WorkerDeploymentSplitSnapshot[];
      readonly message?: string;
    }
  | {
      readonly kind: "rollbackDeployment";
      readonly versionId: string;
      readonly message?: string;
    }
  | {
      readonly kind: "setSubdomain";
      readonly enabled: boolean;
      readonly previewsEnabled?: boolean;
    }
  | {
      readonly kind: "putSecret";
      readonly name: string;
    }
  | {
      readonly kind: "deleteSecret";
      readonly name: string;
    }
  | {
      readonly kind: "deleteScript";
    }
  | {
      readonly kind: "createWorker";
      readonly scriptName: string;
    };


const LEGACY_TOP_LEVEL_SETTING_KEYS = new Set([
  "compatibility_date",
  "compatibility_flags",
  "usage_model",
]);

/**
 * Reconstructs the full normalized `liveSettings` map from a `WorkerLiveSnapshot`,
 * merging any explicit `snapshot.liveSettings` with top-level compatibility/usage fields.
 */
export function buildSnapshotLiveSettings(
  snapshot: WorkerLiveSnapshot,
): Record<string, unknown> {
  const base: Record<string, unknown> = { ...snapshot.liveSettings };
  if (snapshot.compatibilityDate !== undefined && base.compatibility_date === undefined) {
    base.compatibility_date = snapshot.compatibilityDate;
  }
  if (snapshot.compatibilityFlags !== undefined && base.compatibility_flags === undefined) {
    base.compatibility_flags = [...snapshot.compatibilityFlags];
  }
  if (snapshot.usageModel !== undefined && base.usage_model === undefined) {
    base.usage_model = snapshot.usageModel;
  }
  return base;
}

/**
 * Extracts any OpenAPI-writable settings in `liveSettings` beyond the three
 * legacy top-level fields (`compatibility_date`, `compatibility_flags`, `usage_model`).
 */
export function extractExtraRuntimeSettings(
  liveSettings: Readonly<Record<string, unknown>> | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!liveSettings) return out;
  for (const key of Object.keys(liveSettings).toSorted()) {
    if (LEGACY_TOP_LEVEL_SETTING_KEYS.has(key)) continue;
    const val = liveSettings[key];
    if (val !== undefined) {
      out[key] = canonicalizeJsonValue(val);
    }
  }
  return out;
}

/**
 * Projects auto-carried live Worker settings + caller overrides against the
 * compiled OpenAPI `WORKER_UPLOAD_FULL_REPLACE_SPEC` and computes generic
 * `terraform plan`-style diff entries.
 */
export function projectWorkerUploadSettings(
  before: WorkerLiveSnapshot,
  patch: Extract<WorkerMutationDiffPatch, { kind: "uploadVersion" }>,
): ProjectedFullReplaceSettings<StateDiffEntityKind> {
  const callerOverrides: Record<string, unknown> = { ...patch.settings };
  if (patch.compatibilityDate !== undefined) {
    callerOverrides.compatibility_date = patch.compatibilityDate;
  }
  if (patch.compatibilityFlags !== undefined) {
    callerOverrides.compatibility_flags = [...patch.compatibilityFlags];
  }
  if (patch.usageModel !== undefined) {
    callerOverrides.usage_model = patch.usageModel;
  }
  return projectAndDiffFullReplaceSettings<StateDiffEntityKind>({
    spec: WORKER_UPLOAD_FULL_REPLACE_SPEC,
    kind: "runtime",
    liveSettings: buildSnapshotLiveSettings(before),
    unmodeledLiveFields: before.unmodeledLiveFields,
    callerOverrides,
  });
}
/**
 * Computes an exact structural before -> after diff between a fetched live
 *
 * In particular, `uploadVersion({ keepBindings: false })` expands every
 * inherited binding and secret present in `liveSnapshot` into concrete
 * `- <NAME> (<type>)` removals rather than leaving raw request flags opaque.
 */
export function computeWorkerStateDiff(
  before: WorkerLiveSnapshot,
  patch: WorkerMutationDiffPatch,
): TraceStateDiff {
  const changes: StateDiffEntry[] = [];
  let omitsInheritedBindings = false;

  if (patch.kind === "uploadVersion") {
    const existingBindings = new Map<string, string>();
    for (const b of before.bindings) {
      existingBindings.set(b.name, b.type);
    }
    const existingSecrets = new Set(before.secrets);

    if (!patch.keepBindings) {
      omitsInheritedBindings = true;
      const declared = new Map<string, string>();
      for (const b of patch.bindings ?? []) {
        declared.set(b.name, b.type);
      }

      for (const [name, type] of existingBindings.entries()) {
        const nextType = declared.get(name);
        if (nextType === undefined) {
          const isSecret = type === "secret_text" || existingSecrets.has(name);
          changes.push({
            op: "remove",
            kind: isSecret ? "secret" : "binding",
            key: name,
            label: `- ${name} (${type})`,
            destructive: true,
            before: { name, type },
          });
        } else if (nextType !== type) {
          changes.push({
            op: "modify",
            kind: "binding",
            key: name,
            label: `~ ${name} (${type} -> ${nextType})`,
            destructive: true,
            before: { name, type },
            after: { name, type: nextType },
          });
        }
      }

      for (const secretName of existingSecrets) {
        if (!existingBindings.has(secretName) && !declared.has(secretName)) {
          changes.push({
            op: "remove",
            kind: "secret",
            key: secretName,
            label: `- ${secretName} (secret_text)`,
            destructive: true,
            before: { name: secretName, type: "secret_text" },
          });
        }
      }

      for (const [name, type] of declared.entries()) {
        if (!existingBindings.has(name) && !existingSecrets.has(name)) {
          changes.push({
            op: "add",
            kind: type === "secret_text" ? "secret" : "binding",
            key: name,
            label: `+ ${name} (${type})`,
            destructive: false,
            after: { name, type },
          });
        }
      }
    } else if (patch.bindings && patch.bindings.length > 0) {
      for (const b of patch.bindings) {
        const prevType =
          existingBindings.get(b.name) ?? (existingSecrets.has(b.name) ? "secret_text" : undefined);
        if (prevType === undefined) {
          changes.push({
            op: "add",
            kind: b.type === "secret_text" ? "secret" : "binding",
            key: b.name,
            label: `+ ${b.name} (${b.type})`,
            destructive: false,
            after: b,
          });
        } else if (prevType !== b.type) {
          changes.push({
            op: "modify",
            kind: "binding",
            key: b.name,
            label: `~ ${b.name} (${prevType} -> ${b.type})`,
            destructive: true,
            before: { name: b.name, type: prevType },
            after: b,
          });
        } else {
          changes.push({
            op: "modify",
            kind: "binding",
            key: b.name,
            label: `~ ${b.name} (${b.type})`,
            destructive: false,
            before: { name: b.name, type: prevType },
            after: b,
          });
        }
      }
    }

    const settingsProjection = projectWorkerUploadSettings(before, patch);
    changes.push(...settingsProjection.changes);

    if (patch.modules && patch.modules.length > 0) {
      const hasExistingLiveWorker =
        before.modules === undefined &&
        !before.deleted &&
        (before.compatibilityDate !== undefined ||
          before.compatibilityFlags !== undefined ||
          before.usageModel !== undefined ||
          before.bindings.length > 0 ||
          before.secrets.length > 0 ||
          (before.activeDeployment?.length ?? 0) > 0 ||
          before.liveSettings !== undefined);
      const prevModules = new Set(before.modules ?? []);
      const nextModules = new Set(patch.modules);
      for (const mod of nextModules) {
        const isUpdate = prevModules.has(mod) || hasExistingLiveWorker;
        changes.push({
          op: isUpdate ? "modify" : "add",
          kind: "module",
          key: mod,
          label: `${isUpdate ? "~" : "+"} module ${mod}`,
          destructive: false,
          before: isUpdate ? mod : undefined,
          after: mod,
        });
      }
      for (const prevMod of prevModules) {
        if (!nextModules.has(prevMod)) {
          changes.push({
            op: "remove",
            kind: "module",
            key: prevMod,
            label: `- module ${prevMod}`,
            destructive: true,
            before: prevMod,
          });
        }
      }
    }
  } else if (patch.kind === "deployVersion") {
    const prevSummary = (before.activeDeployment ?? [])
      .map((v) => `${formatVersionRefForDiff(v.versionId)}@${v.percentage}%`)
      .join(", ");
    const nextSummary = patch.versions
      .map((v) => `${formatVersionRefForDiff(v.versionId)}@${v.percentage}%`)
      .join(", ");
    changes.push({
      op: "modify",
      kind: "deployment",
      key: "traffic_split",
      label: `traffic_split: ${prevSummary || "<none>"} -> ${nextSummary}`,
      destructive: false,
      before: before.activeDeployment ?? [],
      after: patch.versions,
    });
  } else if (patch.kind === "rollbackDeployment") {
    const prevSummary = (before.activeDeployment ?? [])
      .map((v) => `${formatVersionRefForDiff(v.versionId)}@${v.percentage}%`)
      .join(", ");
    const nextVersions: WorkerDeploymentSplitSnapshot[] = [
      { versionId: patch.versionId, percentage: 100 },
    ];
    const nextSummary = `${formatVersionRefForDiff(patch.versionId)}@100%`;
    changes.push({
      op: "modify",
      kind: "deployment",
      key: "traffic_split",
      label: `traffic_split: ${prevSummary || "<none>"} -> ${nextSummary}`,
      destructive: false,
      before: before.activeDeployment ?? [],
      after: nextVersions,
    });
  } else if (patch.kind === "setSubdomain") {
    const prevEnabled = before.subdomain?.enabled ?? false;
    if (before.subdomain === undefined || prevEnabled !== patch.enabled) {
      changes.push({
        op: "modify",
        kind: "runtime",
        key: "workers_dev_subdomain",
        label: `workers_dev_subdomain: ${String(prevEnabled)} -> ${String(patch.enabled)}`,
        destructive: before.subdomain?.enabled === true && patch.enabled === false,
        before: prevEnabled,
        after: patch.enabled,
      });
    }
    if (patch.previewsEnabled !== undefined) {
      const prevPreviews = before.subdomain?.previewsEnabled ?? false;
      if (before.subdomain === undefined || prevPreviews !== patch.previewsEnabled) {
        changes.push({
          op: "modify",
          kind: "runtime",
          key: "workers_dev_previews",
          label: `workers_dev_previews: ${String(prevPreviews)} -> ${String(patch.previewsEnabled)}`,
          destructive: before.subdomain?.previewsEnabled === true && patch.previewsEnabled === false,
          before: prevPreviews,
          after: patch.previewsEnabled,
        });
      }
    }
  } else if (patch.kind === "putSecret") {
    const exists =
      before.secrets.includes(patch.name) ||
      before.bindings.some((b) => b.name === patch.name && b.type === "secret_text");
    changes.push({
      op: exists ? "modify" : "add",
      kind: "secret",
      key: patch.name,
      label: `${exists ? "~" : "+"} ${patch.name} (secret_text, redacted)`,
      destructive: false,
      before: exists ? "<redacted>" : undefined,
      after: "<redacted>",
    });
  } else if (patch.kind === "deleteSecret") {
    changes.push({
      op: "remove",
      kind: "secret",
      key: patch.name,
      label: `- ${patch.name} (secret_text)`,
      destructive: true,
      before: "<redacted>",
    });
  } else if (patch.kind === "deleteScript") {
    changes.push({
      op: "remove",
      kind: "resource",
      key: before.scriptName,
      label: `- worker ${before.scriptName}`,
      destructive: true,
      before: before.resourceId,
    });
  } else if (patch.kind === "createWorker") {
    changes.push({
      op: "add",
      kind: "resource",
      key: patch.scriptName,
      label: `+ worker ${patch.scriptName}`,
      destructive: false,
      after: patch.scriptName,
    });
  }
  return summarizeStateDiffEntries(changes, { omitsInheritedBindings });
}
/**
 * Pure snapshot reducer applying a single queued `WorkerMutationDiffPatch` onto
 * a `WorkerLiveSnapshot`.
 *
 * Replaces ad-hoc `#simulatePendingBindings()` and `#simulatePendingSecrets()`
 * helpers so both read-after-write simulation (`getSettings` / `listSecrets`)
 * and multi-step staging diffs fold pending journal mutations identically.
 *
 * Note: `uploadVersion` stages an immutable version at 0% live traffic and does
 * NOT mutate live `/settings`, `/secrets`, or `/deployments` on Cloudflare until
 * a subsequent `deployVersion` promotes it, so it only increments `versionCount`.
 */
export function applyMutationPatchToSnapshot(
  snapshot: WorkerLiveSnapshot,
  patch: WorkerMutationDiffPatch,
): WorkerLiveSnapshot {
  if (patch.kind === "putSecret") {
    const nextSecrets = snapshot.secrets.includes(patch.name)
      ? [...snapshot.secrets]
      : [...snapshot.secrets, patch.name];
    const nextBindings = [...snapshot.bindings];
    const existingIdx = nextBindings.findIndex((b) => b.name === patch.name);
    const entry: WorkerBindingSnapshot = { name: patch.name, type: "secret_text" };
    if (existingIdx >= 0) {
      nextBindings[existingIdx] = entry;
    } else {
      nextBindings.push(entry);
    }
    return {
      ...snapshot,
      bindings: nextBindings,
      secrets: nextSecrets,
    };
  }

  if (patch.kind === "deleteSecret") {
    const nextSecrets = snapshot.secrets.filter((s) => s !== patch.name);
    const nextBindings = snapshot.bindings.filter(
      (b) => !(b.name === patch.name && b.type === "secret_text"),
    );
    return {
      ...snapshot,
      bindings: nextBindings,
      secrets: nextSecrets,
    };
  }

  if (patch.kind === "uploadVersion") {
    const nextCount = (snapshot.versionCount ?? 0) + 1;
    let resolvedBindings: WorkerBindingSnapshot[];
    if (patch.keepBindings) {
      const merged = new Map<string, WorkerBindingSnapshot>();
      for (const b of snapshot.bindings) {
        merged.set(b.name, { name: b.name, type: b.type });
      }
      for (const s of snapshot.secrets) {
        if (!merged.has(s)) {
          merged.set(s, { name: s, type: "secret_text" });
        }
      }
      for (const b of patch.bindings ?? []) {
        merged.set(b.name, { name: b.name, type: b.type });
      }
      resolvedBindings = [...merged.values()];
    } else {
      resolvedBindings = [...(patch.bindings ?? [])].map((b) => ({
        name: b.name,
        type: b.type,
      }));
    }
    const nextStagedVersions: Record<string, WorkerStagedVersionSnapshot> = {
      ...snapshot.stagedVersions,
    };
    if (patch.provisionalVersionId) {
      const projectedSettings = projectWorkerUploadSettings(snapshot, patch).outgoingSettings;
      const projectedCompatDate =
        typeof projectedSettings.compatibility_date === "string"
          ? projectedSettings.compatibility_date
          : undefined;
      const projectedCompatFlags = Array.isArray(projectedSettings.compatibility_flags)
        ? (projectedSettings.compatibility_flags as string[])
        : [];
      const projectedUsageModel =
        typeof projectedSettings.usage_model === "string"
          ? projectedSettings.usage_model
          : undefined;
      nextStagedVersions[patch.provisionalVersionId] = {
        versionId: patch.provisionalVersionId,
        number: nextCount,
        bindings: resolvedBindings,
        ...(projectedCompatDate !== undefined ? { compatibilityDate: projectedCompatDate } : {}),
        compatibilityFlags: projectedCompatFlags,
        ...(projectedUsageModel !== undefined ? { usageModel: projectedUsageModel } : {}),
        settings: projectedSettings,
        ...(patch.mainModule ? { mainModule: patch.mainModule } : {}),
        ...(patch.modules ? { modules: [...patch.modules] } : {}),
        ...(patch.message ? { message: patch.message } : {}),
        ...(patch.tag ? { tag: patch.tag } : {}),
        ...(patch.alias ? { alias: patch.alias } : {}),
      };
    }
    return {
      ...snapshot,
      deleted: false,
      versionCount: nextCount,
      stagedVersions: nextStagedVersions,
    };
  }

  if (patch.kind === "deployVersion") {
    const nextSplits = patch.versions.map((v) => ({
      versionId: v.versionId,
      percentage: v.percentage,
    }));
    const prevStagedDeps = snapshot.stagedDeployments ?? [];
    const stagedDep: WorkerStagedDeploymentSnapshot = {
      id: `prov:dep:${prevStagedDeps.length + 1}`,
      source: "gatekeeper-staged",
      ...(patch.message ? { message: patch.message } : {}),
      versions: nextSplits,
    };
    let promoted: WorkerStagedVersionSnapshot | undefined;
    let bestPct = -1;
    for (const split of nextSplits) {
      const candidate = snapshot.stagedVersions?.[split.versionId];
      if (candidate && split.percentage >= bestPct) {
        promoted = candidate;
        bestPct = split.percentage;
      }
    }
    if (!promoted) {
      return {
        ...snapshot,
        activeDeployment: nextSplits,
        stagedDeployments: [stagedDep, ...prevStagedDeps],
      };
    }
    const promotedSecrets = promoted.bindings
      .filter((b) => b.type === "secret_text")
      .map((b) => b.name);
    return {
      ...snapshot,
      bindings: promoted.bindings,
      secrets: promotedSecrets,
      compatibilityDate: promoted.compatibilityDate,
      compatibilityFlags: promoted.compatibilityFlags,
      usageModel: promoted.usageModel,
      ...(promoted.settings !== undefined ? { liveSettings: promoted.settings } : {}),
      unmodeledLiveFields: undefined,
      activeDeployment: nextSplits,
      stagedDeployments: [stagedDep, ...prevStagedDeps],
    };
  }

  if (patch.kind === "rollbackDeployment") {
    const prevStagedDeps = snapshot.stagedDeployments ?? [];
    const stagedDep: WorkerStagedDeploymentSnapshot = {
      id: `prov:dep:${prevStagedDeps.length + 1}`,
      source: "rollback",
      ...(patch.message ? { message: patch.message } : {}),
      versions: [{ versionId: patch.versionId, percentage: 100 }],
    };
    return {
      ...snapshot,
      activeDeployment: [{ versionId: patch.versionId, percentage: 100 }],
      stagedDeployments: [stagedDep, ...prevStagedDeps],
    };
  }

  if (patch.kind === "setSubdomain") {
    const current = snapshot.subdomain ?? { enabled: false, previewsEnabled: false };
    return {
      ...snapshot,
      subdomain: {
        ...current,
        enabled: patch.enabled,
        ...(patch.previewsEnabled !== undefined
          ? { previewsEnabled: patch.previewsEnabled }
          : {}),
      },
    };
  }

  if (patch.kind === "deleteScript") {
    return {
      ...snapshot,
      bindings: [],
      secrets: [],
      activeDeployment: [],
      versionCount: 0,
      stagedVersions: {},
      stagedDeployments: [],
      deleted: true,
      ...(snapshot.subdomain
        ? { subdomain: { ...snapshot.subdomain, enabled: false, previewsEnabled: false } }
        : {}),
    };
  }

  return snapshot;
}

/**
 * Folds an ordered sequence of queued/pending mutation patches onto a fetched
 * live Worker snapshot.
 */
export function foldPendingPatches(
  base: WorkerLiveSnapshot,
  patches: readonly WorkerMutationDiffPatch[],
): WorkerLiveSnapshot {
  let current = base;
  for (const patch of patches) {
    current = applyMutationPatchToSnapshot(current, patch);
  }
  return current;
}

/**
 * Canonical JSON serialization of the live Worker state fields hashed by the
 * pre-apply optimistic lock (`bindings`, `secrets`, `compatibilityDate`,
 * `compatibilityFlags`, `usageModel`, `activeDeployment`).
 *
 * Intentionally excludes volatile `versionCount` and `modules` so uploading a
 * 0%-traffic version in step 1 of an approved `uploadVersion -> deployVersion`
 * batch does not falsely trip the optimistic lock check on step 2.
 */
export function canonicalizeSnapshotForDigest(snapshot: WorkerLiveSnapshot): string {
  const bindings = [...snapshot.bindings]
    .map((b) => ({ name: b.name, type: b.type }))
    .toSorted((a, b) =>
      a.name === b.name ? a.type.localeCompare(b.type) : a.name.localeCompare(b.name),
    );
  const secrets = [...new Set(snapshot.secrets)].toSorted();
  const compatibilityFlags = [...(snapshot.compatibilityFlags ?? [])].toSorted();
  const activeDeployment = [...(snapshot.activeDeployment ?? [])]
    .map((v) => ({ versionId: v.versionId, percentage: v.percentage }))
    .toSorted((a, b) =>
      a.versionId === b.versionId
        ? a.percentage - b.percentage
        : a.versionId.localeCompare(b.versionId),
    );
  const extraLiveSettings = extractExtraRuntimeSettings(snapshot.liveSettings);
  const unmodeledLiveFields = snapshot.unmodeledLiveFields
    ? (canonicalizeJsonValue(snapshot.unmodeledLiveFields) as Record<string, unknown>)
    : {};
  return JSON.stringify({
    accountId: snapshot.accountId,
    scriptName: snapshot.scriptName,
    resourceId: snapshot.resourceId,
    bindings,
    secrets,
    compatibilityDate: snapshot.compatibilityDate ?? null,
    compatibilityFlags,
    usageModel: snapshot.usageModel ?? null,
    ...(Object.keys(extraLiveSettings).length > 0 ? { extraLiveSettings } : {}),
    ...(Object.keys(unmodeledLiveFields).length > 0 ? { unmodeledLiveFields } : {}),
    activeDeployment,
    ...(snapshot.subdomain !== undefined
      ? {
          subdomain: {
            enabled: snapshot.subdomain.enabled,
            previewsEnabled: snapshot.subdomain.previewsEnabled,
          },
        }
      : {}),
  });
}
/**
 * Computes a deterministic SHA-256 digest (`sha256:<64-hex>`) over the
 * canonicalized `WorkerLiveSnapshot` for the pre-apply optimistic lock check.
 */
export function computeSnapshotDigest(snapshot: WorkerLiveSnapshot): string {
  return computeCanonicalSnapshotDigest(snapshot, canonicalizeSnapshotForDigest);
}
