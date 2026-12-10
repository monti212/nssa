/**
 * Capability-scoped Durable Object gatekeeper for a single Cloudflare Worker script.
 *
 * Supports safe two-step deploys (`uploadVersion` at 0% traffic -> `deployVersion` for canary
 * splits or 100% rollout -> `rollbackDeployment`), version & deployment inspection, subdomain
 * status, and approval-gated secret / script lifecycle actions.
 *
 * Runtime policy is derived directly from `@cloudflare/forge` compiled metadata (`CF_SLICES`,
 * `CF_OPERATIONS`, `CF_ACTIONS`) plus the `worker-version-upload` dynamic evaluator:
 * - Code-only 0%-traffic uploads preserving bindings (`worker.version.upload`) are opt-in
 *   auto-approvable.
 * - Uploads that drop bindings or alter runtime config (`worker.version.upload_config`) escalate
 *   to mandatory human review.
 * - Live traffic shifts (`deployVersion`, `rollbackDeployment`), secret mutations, and script
 *   deletion always require human approval. Secret values are NEVER logged or echoed.
 */
import { DurableObject, RpcStub, RpcTarget } from "cloudflare:workers";
import { validateRpc } from "capnweb-validate";
import { ActionJournal } from "@gadgets/gatekeeper-kit/actions";
import { ActionFileStore, type ActionFileReference } from "@gadgets/gatekeeper-kit/action-files";
import { generateNonce } from "@gadgets/gatekeeper-kit/connect-nonce";
import {
  assertLifecycleTransition,
  getOrCreateCreationFence,
  isCreationConflictStatus,
  isCreationForbiddenStatus,
} from "../resource-lifecycle.js";
import { SerialTaskQueue } from "@gadgets/gatekeeper-kit/serial-queue";
import {
  ProvisionalResolutionStore,
  foldPendingSimulationPatches,
} from "../state-diff-core.js";

import type {
  ActionKind,
  ApprovalQueue,
  Gatekeeper,
  GatekeeperUserVerifier,
  GitCache,
  ObservationDescription,
  ResourceDescription,
} from "@gadgets/workshop-shared/gatekeeper";
import {
  DASHBOARD_ORIGIN,
  WORKER_ADMIN_SCOPE,
  WORKER_CREATION_SCOPES,
  WORKER_SCRIPT_SCOPES,
  assertCloudflareAccountId,
  assertCreatableWorkerScriptName,
  assertWorkerScriptName,
  parseWorkerCreationConfiguration,
  workerScriptSubresourceId,
  workerScriptUrl,
} from "../resources.js";
import {
  createCloudflareClient,
  orNullOnNotFound,
  type AccessTokenOptions,
} from "../cloudflare-client.js";
import { CloudflareUpstreamError } from "../metadata/remediation.js";
import {
  cfApiFetchRawBytes,
  decodeWorkerModuleBytes,
  MAX_SCRIPT_CONTENT_BYTES,
  parseVersionModulesContent,
  parseWorkerScriptContent,
} from "../platform-api.js";
import {
  verifyCloudflareSubresourceAccess,
  type CloudflareVerifierApi,
} from "../observer-verifier.js";
import type {
  WorkersDeployment,
  WorkersSecret,
  WorkersVersionItemFull,
  WorkersVersionItemShort,
} from "../openapi/index.d.ts";
import { CF_SLICES } from "../metadata/generated/cf-catalog.js";
import { CLOUDFLARE_DYNAMIC_EVALUATORS, evaluateCompiledOperationPolicy } from "../metadata/evaluators.js";
import { resolvePlatformAuthority, resolvePlatformToken } from "./shared.js";
import {
  WORKER_UPLOAD_FULL_REPLACE_SPEC,
  applyMutationPatchToSnapshot,
  computeSnapshotDigest,
  canonicalizeJsonValue,
  computeWorkerStateDiff,
  createProvisionalVersionId,
  extractExtraRuntimeSettings,
  extractLiveFullReplaceSettings,
  isProvisionalVersionId,
  type TraceStateDiff,
  type WorkerLiveSnapshot,
  type WorkerMutationDiffPatch,
} from "../state-diff.js";
import {
  type CreatedWorkerReceipt,
  FILE_SWEEP_GRACE_MS,
  MAX_STORED_MODULE_TOTAL_BYTES,
  MAX_UPLOAD_TOTAL_BYTES,
  type NormalizedDeployVersionPayload,
  type NormalizedRollbackDeploymentPayload,
  type NormalizedSetSubdomainPayload,
  type NormalizedUploadVersionPayload,
  type ProvisionalVersionRecord,
  type StagedActionStateDiff,
  type StoredWorkerModule,
  UPLOAD_VERSION_OPERATION,
  WORKER_ACTIONS,
  fetchWorkerLiveSnapshotWithSettings,
  fetchWorkerSubdomainSnapshot,
  fileHandlesForAction,
  inferModuleContentType,
  normalizeDeployVersionInput,
  normalizeSetSubdomainInput,
  queuedActionToDiffPatch,
  releaseUploadModules,
  requireBoundHost,
  resolveCreatedWorkerActionFence,
  toStagedActionStateDiff,
  validateCreatedWorkerReceiptReplay,
  validateUploadVersionInput,
  workerClient,
  type WorkerActionHost,
  type WorkerActionMap,
  type WorkerTaggedAction,
} from "../worker-script-actions.js";
import type {
  CloudflareWorkerScriptSession,
  DeleteWorkerScriptResult,
  DeployWorkerVersionInput,
  GetScriptContentInput,
  ListWorkerVersionsInput,
  PutWorkerSecretInput,
  RollbackWorkerInput,
  SetWorkerSubdomainInput,
  SetWorkerSubdomainResult,
  UploadWorkerVersionInput,
  UploadWorkerVersionResult,
  WorkerBindingSummary,
  WorkerDeploymentResult,
  WorkerDeploymentSummary,
  WorkerRollbackResult,
  WorkerScriptContent,
  WorkerScriptContentModule,
  WorkerScriptSettings,
  WorkerSecretChangeResult,
  WorkerSecretMetadata,
  WorkerSubdomainStatus,
  WorkerJsonValue,
  WorkerVersionDetail,
  WorkerVersionSummary,
} from "../worker-script-types.js";
import WORKER_SCRIPT_TYPES_CODE from "../worker-script-types.txt";

export type CloudflareWorkerScriptGatekeeperProps =
  | {
      userObjectId: string;
      accountId: string;
      scriptName: string;
    }
  | {
      creation: {
        scriptName: string;
      };
    };

function isPendingCreation(
  props: CloudflareWorkerScriptGatekeeperProps,
): props is { creation: { scriptName: string } } {
  return "creation" in props;
}

const WORKER_SLICE = CF_SLICES["worker-script"];
const WORKER_LIFECYCLE = WORKER_SLICE.lifecycle!;
const CREATED_WORKER_KEY = WORKER_LIFECYCLE.creation?.receiptStorageKey ?? "createdWorker";
const PROVISIONAL_VERSION_KV_PREFIX = "ProvisionalVersion:";

function extractVersionAnnotations(
  record: unknown,
): { message?: string; tag?: string; alias?: string } {
  if (typeof record !== "object" || record === null) return {};
  const ann =
    "annotations" in record && typeof record.annotations === "object" && record.annotations !== null
      ? (record.annotations as Record<string, unknown>)
      : undefined;
  if (!ann) return {};
  const message =
    typeof ann["workers/message"] === "string" && ann["workers/message"].length > 0
      ? ann["workers/message"]
      : undefined;
  const tag =
    typeof ann["workers/tag"] === "string" && ann["workers/tag"].length > 0
      ? ann["workers/tag"]
      : undefined;
  const alias =
    typeof ann["workers/alias"] === "string" && ann["workers/alias"].length > 0
      ? ann["workers/alias"]
      : undefined;
  return {
    ...(message ? { message } : {}),
    ...(tag ? { tag } : {}),
    ...(alias ? { alias } : {}),
  };
}

function mapVersionSummary(v: WorkersVersionItemShort): WorkerVersionSummary {
  const meta = v.metadata;
  const annotations = extractVersionAnnotations(v);
  return {
    id: v.id ?? "",
    ...(typeof v.number === "number" ? { number: v.number } : {}),
    ...(meta?.created_on ? { createdOn: meta.created_on } : {}),
    ...(meta?.source ? { source: meta.source } : {}),
    ...(meta?.author_email ? { authorEmail: meta.author_email } : {}),
    ...annotations,
    ...(typeof meta?.hasPreview === "boolean" ? { hasPreview: meta.hasPreview } : {}),
  };
}

function mapVersionDetail(v: WorkersVersionItemFull): WorkerVersionDetail {
  const base = mapVersionSummary(v);
  const res = v.resources;
  const bindings: WorkerBindingSummary[] = Array.isArray(res?.bindings)
    ? res.bindings.map((b) => ({ name: b.name ?? "", type: b.type ?? "" }))
    : [];
  const handlers = Array.isArray(res?.script?.handlers) ? res.script.handlers : [];
  const compatibilityFlags = Array.isArray(res?.script_runtime?.compatibility_flags)
    ? res.script_runtime.compatibility_flags
    : [];
  const runtimeSettings: Record<string, WorkerJsonValue> = {};
  if (res?.script_runtime?.limits && typeof res.script_runtime.limits === "object") {
    const normLimits = canonicalizeJsonValue(res.script_runtime.limits);
    if (normLimits !== undefined && typeof normLimits === "object" && normLimits !== null) {
      runtimeSettings["limits"] = normLimits as WorkerJsonValue;
    }
  }
  return {
    ...base,
    ...(res?.script?.etag ? { etag: res.script.etag } : {}),
    handlers,
    ...(res?.script_runtime?.compatibility_date
      ? { compatibilityDate: res.script_runtime.compatibility_date }
      : {}),
    compatibilityFlags,
    ...(res?.script_runtime?.usage_model ? { usageModel: res.script_runtime.usage_model } : {}),
    bindings,
    ...(Object.keys(runtimeSettings).length > 0 ? { runtimeSettings } : {}),
  };
}


@validateRpc()
export class CloudflareWorkerScriptSessionImpl
  extends RpcTarget
  implements CloudflareWorkerScriptSession
{
  readonly #host: WorkerActionHost;
  readonly #journal: ActionJournal<WorkerTaggedAction>;
  readonly #queue: RpcStub<ApprovalQueue>;
  readonly #subresourceId: string | undefined;

  constructor(
    host: WorkerActionHost,
    journal: ActionJournal<WorkerTaggedAction>,
    queue: RpcStub<ApprovalQueue>,
    subresourceId: string | undefined,
  ) {
    super();
    this.#host = host;
    this.#journal = journal;
    this.#queue = queue;
    this.#subresourceId = subresourceId;
  }

  [Symbol.dispose](): void {
    this.#queue[Symbol.dispose]();
  }

  async #authorizeRead(title: string, description: string): Promise<void> {
    requireBoundHost(this.#host);
    const obs: ObservationDescription = {
      title,
      description,
      // Only a Worker awaiting creation has no ID, and it has no provider data
      // either: every read of it returns what this caller queued.
      subresources: this.#subresourceId ? [this.#subresourceId] : [],
    };
    await this.#queue.authorizeObservation(obs);
  }

  #foldPendingSnapshot(baseSnapshot: WorkerLiveSnapshot): WorkerLiveSnapshot {
    return foldPendingSimulationPatches(
      baseSnapshot,
      this.#journal.listPending(),
      (entry) => queuedActionToDiffPatch(entry.action),
      applyMutationPatchToSnapshot,
    );
  }

  async #stageStateDiff(
    patch: WorkerMutationDiffPatch,
    options?: { readonly includeDeployments?: boolean; readonly includeSubdomain?: boolean },
  ): Promise<{
    stateDiff: StagedActionStateDiff;
    traceDiff: TraceStateDiff;
    effectiveBefore: WorkerLiveSnapshot;
  }> {
    const includeDeployments = options?.includeDeployments ?? true;
    const includeSubdomain = options?.includeSubdomain ?? false;
    const isBound = Boolean(this.#host.accountId && this.#host.getToken);
    const liveSnapshot: WorkerLiveSnapshot = isBound
      ? (
          await fetchWorkerLiveSnapshotWithSettings(requireBoundHost(this.#host), {
            includeDeployments,
            includeSubdomain,
          })
        ).snapshot
      : {
          accountId: "",
          scriptName: this.#host.scriptName,
          resourceId: "",
          bindings: [],
          secrets: [],
          ...(includeDeployments ? { activeDeployment: [] } : {}),
          ...(includeSubdomain
            ? { subdomain: { enabled: false, previewsEnabled: false } }
            : {}),
        };
    const pendingEntries = this.#journal.listPending();
    const effectiveBefore = foldPendingSimulationPatches(
      liveSnapshot,
      pendingEntries,
      (entry) => queuedActionToDiffPatch(entry.action),
      applyMutationPatchToSnapshot,
    );
    const diff = computeWorkerStateDiff(effectiveBefore, patch);
    // Only pin beforeSnapshotDigest for the pre-apply optimistic lock when bound to a
    // live Worker; pending-creation Workers have no live Cloudflare state yet. Strip fields
    // not fetched by the action's own verifyStaleDiffGuard options so cross-concern batches compose cleanly.
    const stripUnusedDigestFields = (snap: WorkerLiveSnapshot): WorkerLiveSnapshot => ({
      ...snap,
      ...(includeDeployments ? {} : { activeDeployment: undefined }),
      ...(includeSubdomain ? {} : { subdomain: undefined }),
    });
    const beforeSnapshotDigest = isBound
      ? computeSnapshotDigest(stripUnusedDigestFields(effectiveBefore))
      : undefined;
    const equivalentBeforeDigests: string[] = [];
    if (isBound && pendingEntries.length > 0) {
      const isEquivalentDiff = (candidateDiff: TraceStateDiff): boolean =>
        candidateDiff.hasDestructiveChange === diff.hasDestructiveChange &&
        candidateDiff.omitsInheritedBindings === diff.omitsInheritedBindings &&
        candidateDiff.summary.length === diff.summary.length &&
        candidateDiff.summary.every((line, idx) => line === diff.summary[idx]);
      const candidateSubsets =
        pendingEntries.length <= 4
          ? Array.from({ length: (1 << pendingEntries.length) - 1 }, (_, mask) =>
              pendingEntries.filter((_, bit) => (mask & (1 << bit)) !== 0),
            )
          : Array.from({ length: pendingEntries.length }, (_, prefixLen) =>
              pendingEntries.slice(0, prefixLen),
            );
      for (const subset of candidateSubsets) {
        const candidateBefore = foldPendingSimulationPatches(
          liveSnapshot,
          subset,
          (entry) => queuedActionToDiffPatch(entry.action),
          applyMutationPatchToSnapshot,
        );
        if (isEquivalentDiff(computeWorkerStateDiff(candidateBefore, patch))) {
          equivalentBeforeDigests.push(
            computeSnapshotDigest(stripUnusedDigestFields(candidateBefore)),
          );
        }
      }
    }
    return {
      stateDiff: toStagedActionStateDiff(diff, beforeSnapshotDigest, equivalentBeforeDigests),
      traceDiff: diff,
      effectiveBefore,
    };
  }

  async #computeStagedStateDiff(
    patch: WorkerMutationDiffPatch,
    options?: { readonly includeDeployments?: boolean; readonly includeSubdomain?: boolean },
  ): Promise<StagedActionStateDiff> {
    const { stateDiff } = await this.#stageStateDiff(patch, options);
    return stateDiff;
  }

  async #readStagedUploadContent(
    scriptName: string,
    versionId: string,
    payload: NormalizedUploadVersionPayload,
  ): Promise<WorkerScriptContent> {
    let totalBytes = 0;
    const modules: WorkerScriptContentModule[] = [];
    for (const mod of payload.modules) {
      const bytes = await this.#host.files.read(mod.file);
      totalBytes += bytes.byteLength;
      if (totalBytes > MAX_SCRIPT_CONTENT_BYTES) {
        throw new Error(
          `Cloudflare Worker script content exceeded ${MAX_SCRIPT_CONTENT_BYTES} byte limit.`,
        );
      }
      modules.push(decodeWorkerModuleBytes(mod.filename, inferModuleContentType(mod), bytes));
    }
    return {
      scriptName,
      versionId,
      mainModule: payload.mainModule,
      format: "multipart",
      contentType: "application/json",
      totalBytes,
      modules,
    };
  }

  #simulatePendingSecrets(providerSecrets: WorkerSecretMetadata[]): WorkerSecretMetadata[] {
    const secretTypes = new Map(providerSecrets.map((s) => [s.name, s.type]));
    const folded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: providerSecrets.map((s) => ({ name: s.name, type: s.type })),
      secrets: providerSecrets.map((s) => s.name),
    });
    return folded.secrets.map((name) => ({
      name,
      type: secretTypes.get(name) ?? "secret_text",
    }));
  }

  async getSettings(): Promise<WorkerScriptSettings> {
    const probeClient = workerClient(this.#host, { suppressNotFoundWarn: true });
    const raw = await orNullOnNotFound(() =>
      probeClient.get("/accounts/{account_id}/workers/scripts/{script_name}/settings"),
    );
    if (raw === null) {
      const worker = (
        await workerClient(this.#host).get("/accounts/{account_id}/workers/workers/{worker_id}")
      ).data;
      const folded = this.#foldPendingSnapshot({
        accountId: this.#host.accountId ?? "",
        scriptName: this.#host.scriptName,
        resourceId: this.#subresourceId ?? "",
        bindings: [],
        secrets: [],
      });
      const bindings = folded.bindings.map((b) => ({ name: b.name, type: b.type }));
      const extraRuntimeSettings = extractExtraRuntimeSettings(folded.liveSettings);
      const settings: WorkerScriptSettings = {
        scriptName: this.#host.scriptName,
        ...(folded.compatibilityDate ? { compatibilityDate: folded.compatibilityDate } : {}),
        compatibilityFlags: folded.compatibilityFlags ? [...folded.compatibilityFlags] : [],
        bindings,
        ...(worker.observability?.enabled !== undefined
          ? { observabilityEnabled: worker.observability.enabled }
          : {}),
        ...(worker.logpush !== undefined ? { logpush: worker.logpush } : {}),
        ...(Object.keys(extraRuntimeSettings).length > 0
          ? { runtimeSettings: extraRuntimeSettings as Record<string, never> }
          : {}),
      };
      await this.#authorizeRead(
        `Inspect Worker "${this.#host.scriptName}" settings`,
        `Read settings for newly created Worker "${this.#host.scriptName}" (0 uploaded versions).`,
      );
      return settings;
    }
    const providerBindings: WorkerBindingSummary[] = Array.isArray(raw.bindings)
      ? raw.bindings.map((b) => ({ name: b.name ?? "", type: b.type ?? "" }))
      : [];
    const extracted = extractLiveFullReplaceSettings(
      raw as Record<string, unknown>,
      WORKER_UPLOAD_FULL_REPLACE_SPEC,
    );
    const folded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: providerBindings,
      secrets: providerBindings.filter((b) => b.type === "secret_text").map((b) => b.name),
      ...(raw.compatibility_date ? { compatibilityDate: raw.compatibility_date } : {}),
      ...(Array.isArray(raw.compatibility_flags)
        ? { compatibilityFlags: raw.compatibility_flags }
        : {}),
      ...(Object.keys(extracted.liveSettings).length > 0
        ? { liveSettings: extracted.liveSettings }
        : {}),
      ...(Object.keys(extracted.unmodeledLiveFields).length > 0
        ? { unmodeledLiveFields: extracted.unmodeledLiveFields }
        : {}),
    });
    const bindings = folded.bindings.map((b) => ({ name: b.name, type: b.type }));
    const extraRuntimeSettings = extractExtraRuntimeSettings(folded.liveSettings);
    const settings: WorkerScriptSettings = {
      scriptName: this.#host.scriptName,
      ...(folded.compatibilityDate ? { compatibilityDate: folded.compatibilityDate } : {}),
      compatibilityFlags: folded.compatibilityFlags ? [...folded.compatibilityFlags] : [],
      bindings,
      ...(raw.observability?.enabled !== undefined
        ? { observabilityEnabled: raw.observability.enabled }
        : {}),
      ...(raw.logpush !== undefined ? { logpush: raw.logpush } : {}),
      ...(Object.keys(extraRuntimeSettings).length > 0
        ? { runtimeSettings: extraRuntimeSettings as Record<string, never> }
        : {}),
      ...(folded.unmodeledLiveFields && Object.keys(folded.unmodeledLiveFields).length > 0
        ? { unmodeledLiveFields: folded.unmodeledLiveFields as Record<string, never> }
        : {}),
    };
    await this.#authorizeRead(
      `Inspect Worker "${this.#host.scriptName}" settings`,
      `Read settings and ${bindings.length} binding summary(ies) for Worker "${this.#host.scriptName}".`,
    );
    return settings;
  }

  async getScriptContent(input?: GetScriptContentInput): Promise<WorkerScriptContent> {
    const host = requireBoundHost(this.#host);
    const pendingEntries = this.#journal.listPending();

    if (input?.versionId !== undefined) {
      const requestedId = input.versionId.trim();
      if (!requestedId) {
        throw new Error("versionId must be non-empty when provided.");
      }

      // Check whether requestedId refers to an unapplied staged upload in the pending journal.
      let stagedUpload: NormalizedUploadVersionPayload | undefined;
      let deletedAfter = false;
      for (const entry of pendingEntries) {
        if (
          (entry.action.kind === "uploadVersion" || entry.action.kind === "uploadVersionConfig") &&
          entry.action.payload.provisionalVersionId === requestedId
        ) {
          stagedUpload = entry.action.payload;
          deletedAfter = false;
        } else if (entry.action.kind === "deleteScript" && stagedUpload) {
          deletedAfter = true;
        }
      }
      if (stagedUpload && !deletedAfter) {
        const content = await this.#readStagedUploadContent(
          host.scriptName,
          requestedId,
          stagedUpload,
        );
        await this.#authorizeRead(
          `Inspect staged version ${requestedId.slice(0, 16)} content of Worker "${host.scriptName}"`,
          `Read ${content.modules.length} staged module(s) (${content.totalBytes} bytes) for Worker "${host.scriptName}".`,
        );
        return content;
      }

      let effectiveVersionId = requestedId;
      if (isProvisionalVersionId(requestedId)) {
        const rec = host.getProvisionalVersion?.(requestedId);
        if (rec?.status === "resolved" && rec.realVersionId) {
          effectiveVersionId = rec.realVersionId;
        } else if (rec?.status === "rejected" || rec?.status === "failed") {
          throw new Error(
            `Provisional version "${requestedId}" cannot be read because its staged uploadVersion ${rec.status === "rejected" ? "was rejected before applying" : `failed${rec.reason ? ` (${rec.reason})` : ""}`}.`,
          );
        } else {
          throw new Error(`Provisional version "${requestedId}" was not found.`);
        }
      }

      const ver = (
        await workerClient(this.#host).get(
          "/accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}",
          {
            path: { version_id: effectiveVersionId },
            query: { include: "modules" },
          },
        )
      ).data;
      const content = parseVersionModulesContent({
        scriptName: host.scriptName,
        versionId: requestedId,
        ...(ver.main_module ? { mainModule: ver.main_module } : {}),
        ...(ver.modules ? { modules: ver.modules } : {}),
      });
      await this.#authorizeRead(
        `Inspect version ${effectiveVersionId.slice(0, 8)} content of Worker "${host.scriptName}"`,
        `Read ${content.modules.length} module(s) (${content.totalBytes} bytes) for version ${effectiveVersionId.slice(0, 8)} of Worker "${host.scriptName}".`,
      );
      return content;
    }

    // Default (omitted versionId): fold pending script uploads / deletions before live fetch.
    let latestPending:
      | { readonly kind: "deleted" }
      | { readonly kind: "upload"; readonly payload: NormalizedUploadVersionPayload }
      | undefined;
    for (const entry of pendingEntries) {
      if (entry.action.kind === "uploadVersion" || entry.action.kind === "uploadVersionConfig") {
        latestPending = { kind: "upload", payload: entry.action.payload };
      } else if (entry.action.kind === "deleteScript") {
        latestPending = { kind: "deleted" };
      }
    }
    if (latestPending?.kind === "deleted") {
      await this.#authorizeRead(
        `Inspect Worker "${host.scriptName}" script content`,
        `Read simulated deleted script state (0 bytes) for Worker "${host.scriptName}".`,
      );
      return {
        scriptName: host.scriptName,
        format: "empty",
        totalBytes: 0,
        modules: [],
      };
    }
    if (latestPending?.kind === "upload") {
      const content = await this.#readStagedUploadContent(
        host.scriptName,
        latestPending.payload.provisionalVersionId ?? "staged",
        latestPending.payload,
      );
      await this.#authorizeRead(
        `Inspect Worker "${host.scriptName}" script content`,
        `Read ${content.modules.length} staged module(s) (${content.totalBytes} bytes, format=${content.format}) for Worker "${host.scriptName}".`,
      );
      return content;
    }

    const raw = await cfApiFetchRawBytes(
      host.getToken,
      "GET",
      `/accounts/${encodeURIComponent(host.accountId)}/workers/scripts/${encodeURIComponent(host.scriptName)}`,
      {
        allowNotFound: true,
        slice: CF_SLICES["worker-script"],
        boundValues: {
          account_id: host.accountId,
          script_name: host.scriptName,
        },
      },
    );
    if (raw === null) {
      const resolvedMap = host.listResolvedProvisionalVersions?.();
      const latestResolvedRealId =
        resolvedMap && resolvedMap.size > 0
          ? Array.from(resolvedMap.values()).at(-1)
          : undefined;
      if (latestResolvedRealId) {
        const ver = await orNullOnNotFound(() =>
          workerClient(this.#host, { suppressNotFoundWarn: true }).get(
            "/accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}",
            {
              path: { version_id: latestResolvedRealId },
              query: { include: "modules" },
            },
          ),
        );
        if (ver !== null) {
          const content = parseVersionModulesContent({
            scriptName: host.scriptName,
            versionId: ver.id ?? latestResolvedRealId,
            ...(ver.main_module ? { mainModule: ver.main_module } : {}),
            ...(ver.modules ? { modules: ver.modules } : {}),
          });
          await this.#authorizeRead(
            `Inspect Worker "${host.scriptName}" script content`,
            `Read ${content.modules.length} module(s) (${content.totalBytes} bytes, format=${content.format}) for Worker "${host.scriptName}".`,
          );
          return content;
        }
      }
      await workerClient(this.#host).get("/accounts/{account_id}/workers/workers/{worker_id}");
      await this.#authorizeRead(
        `Inspect Worker "${host.scriptName}" script content`,
        `Read script content for newly created Worker "${host.scriptName}" (0 uploaded versions, 0 bytes).`,
      );
      return {
        scriptName: host.scriptName,
        format: "empty",
        totalBytes: 0,
        modules: [],
      };
    }
    const content = await parseWorkerScriptContent(host.scriptName, raw.contentType, raw.bytes);
    await this.#authorizeRead(
      `Inspect Worker "${host.scriptName}" script content`,
      `Read ${content.modules.length} module(s) (${content.totalBytes} bytes, format=${content.format}) for Worker "${host.scriptName}".`,
    );
    return content;
  }

  async getSubdomain(): Promise<WorkerSubdomainStatus> {
    const host = requireBoundHost(this.#host);
    const baseSubdomain = await fetchWorkerSubdomainSnapshot(host);
    const folded = this.#foldPendingSnapshot({
      accountId: host.accountId,
      scriptName: host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: [],
      secrets: [],
      subdomain: baseSubdomain,
    });
    const sub = folded.subdomain ?? baseSubdomain;
    await this.#authorizeRead(
      `Inspect Worker "${this.#host.scriptName}" subdomain`,
      `Read workers.dev subdomain status (enabled=${String(sub.enabled)}, previewsEnabled=${String(sub.previewsEnabled)}${sub.url ? `, url=${sub.url}` : ""}) for Worker "${this.#host.scriptName}".`,
    );
    return {
      enabled: sub.enabled,
      previewsEnabled: sub.previewsEnabled,
      ...(sub.url ? { url: sub.url } : {}),
      ...(sub.previewUrlSuffix ? { previewUrlSuffix: sub.previewUrlSuffix } : {}),
    };
  }

  async listVersions(input?: ListWorkerVersionsInput): Promise<WorkerVersionSummary[]> {
    const probeClient = workerClient(this.#host, { suppressNotFoundWarn: true });
    const query: { deployable?: boolean; page?: number; per_page?: number } = {};
    if (input?.deployable !== undefined) query.deployable = input.deployable;
    if (input?.page !== undefined) query.page = input.page;
    if (input?.perPage !== undefined) query.per_page = input.perPage;

    const data = await orNullOnNotFound(() =>
      probeClient.get(
        "/accounts/{account_id}/workers/scripts/{script_name}/versions",
        Object.keys(query).length > 0 ? { query } : {},
      ),
    );
    let liveVersions: WorkerVersionSummary[] = [];
    if (data === null) {
      await workerClient(this.#host).get("/accounts/{account_id}/workers/workers/{worker_id}");
    } else {
      const list: WorkersVersionItemShort[] = Array.isArray(data?.items) ? data.items : [];
      liveVersions = list.map(mapVersionSummary);
    }

    const maxNumber = liveVersions.reduce(
      (acc, v) => (typeof v.number === "number" && v.number > acc ? v.number : acc),
      liveVersions.length,
    );
    const folded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: [],
      secrets: [],
      versionCount: maxNumber,
    });
    if (folded.deleted) {
      await this.#authorizeRead(
        `List versions for Worker "${this.#host.scriptName}"`,
        `Listed 0 version(s) for Worker "${this.#host.scriptName}".`,
      );
      return [];
    }
    const stagedSummaries: WorkerVersionSummary[] = Object.values(folded.stagedVersions ?? {})
      .toReversed()
      .map((sv) => ({
        id: sv.versionId,
        number: sv.number,
        source: "gatekeeper-staged",
        ...(sv.message ? { message: sv.message } : {}),
        ...(sv.tag ? { tag: sv.tag } : {}),
        ...(sv.alias ? { alias: sv.alias } : {}),
      }));
    const versions =
      (input?.page === undefined || input.page === 1) && stagedSummaries.length > 0
        ? [...stagedSummaries, ...liveVersions]
        : liveVersions;

    await this.#authorizeRead(
      `List versions for Worker "${this.#host.scriptName}"`,
      `Listed ${versions.length} version(s) for Worker "${this.#host.scriptName}".`,
    );
    return versions;
  }

  async #fetchMaxLiveVersionNumber(): Promise<number> {
    const probeClient = workerClient(this.#host, { suppressNotFoundWarn: true });
    const data = await orNullOnNotFound(() =>
      probeClient.get("/accounts/{account_id}/workers/scripts/{script_name}/versions", {
        query: { page: 1, per_page: 20 },
      }),
    );
    if (data === null) return 0;
    const list: WorkersVersionItemShort[] = Array.isArray(data?.items) ? data.items : [];
    return list.reduce((acc, v) => Math.max(acc, typeof v.number === "number" ? v.number : 0), 0);
  }

  async getVersion(versionId: string): Promise<WorkerVersionDetail> {
    const trimmed = versionId.trim();
    if (!trimmed) throw new Error("versionId must be non-empty.");
    const quickFolded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: [],
      secrets: [],
    });
    if (quickFolded.deleted) {
      throw new Error(
        `Version "${trimmed}" of Worker "${this.#host.scriptName}" cannot be inspected while Worker deletion is staged.`,
      );
    }
    if (quickFolded.stagedVersions?.[trimmed]) {
      const bound = requireBoundHost(this.#host);
      const [live, maxNumber] = await Promise.all([
        fetchWorkerLiveSnapshotWithSettings(bound, {
          includeDeployments: false,
          includeSubdomain: false,
        }),
        this.#fetchMaxLiveVersionNumber(),
      ]);
      const folded = this.#foldPendingSnapshot({
        ...live.snapshot,
        versionCount: maxNumber,
      });
      const staged = folded.stagedVersions?.[trimmed] ?? quickFolded.stagedVersions[trimmed]!;
      const extraRuntimeSettings = extractExtraRuntimeSettings(staged.settings);
      const detail: WorkerVersionDetail = {
        id: staged.versionId,
        number: staged.number,
        source: "gatekeeper-staged",
        ...(staged.message ? { message: staged.message } : {}),
        ...(staged.tag ? { tag: staged.tag } : {}),
        ...(staged.alias ? { alias: staged.alias } : {}),
        handlers: ["fetch"],
        ...(staged.compatibilityDate ? { compatibilityDate: staged.compatibilityDate } : {}),
        compatibilityFlags: staged.compatibilityFlags ? [...staged.compatibilityFlags] : [],
        ...(staged.usageModel ? { usageModel: staged.usageModel } : {}),
        bindings: staged.bindings.map((b) => ({ name: b.name, type: b.type })),
        ...(Object.keys(extraRuntimeSettings).length > 0
          ? { runtimeSettings: extraRuntimeSettings as Record<string, WorkerJsonValue> }
          : {}),
      };
      await this.#authorizeRead(
        `Inspect staged version ${trimmed.slice(0, 16)} of Worker "${this.#host.scriptName}"`,
        `Read staged version metadata, runtime config, and ${detail.bindings.length} binding summary(ies) for Worker "${this.#host.scriptName}".`,
      );
      return detail;
    }

    let effectiveVersionId = trimmed;
    if (isProvisionalVersionId(trimmed)) {
      const rec = this.#host.getProvisionalVersion?.(trimmed);
      if (rec?.status === "resolved" && rec.realVersionId) {
        effectiveVersionId = rec.realVersionId;
      } else if (rec?.status === "rejected" || rec?.status === "failed") {
        throw new Error(
          `Provisional version "${trimmed}" cannot be inspected because its staged uploadVersion ${rec.status === "rejected" ? "was rejected before applying" : `failed${rec.reason ? ` (${rec.reason})` : ""}`}.`,
        );
      } else {
        throw new Error(`Provisional version "${trimmed}" was not found.`);
      }
    }

    const client = workerClient(this.#host);
    const raw: WorkersVersionItemFull | null = await orNullOnNotFound(() =>
      client.get(
        "/accounts/{account_id}/workers/scripts/{script_name}/versions/{version_id}",
        { path: { version_id: effectiveVersionId } },
      ),
    );
    if (raw === null) {
      const ver = (
        await client.get(
          "/accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}",
          { path: { version_id: effectiveVersionId } },
        )
      ).data;
      const bindings: WorkerBindingSummary[] = Array.isArray(ver.bindings)
        ? ver.bindings.map((b) => ({
            name: typeof b.name === "string" ? b.name : "",
            type: typeof b.type === "string" ? b.type : "",
          }))
        : [];
      const annotations = extractVersionAnnotations(ver);
      const runtimeSettings: Record<string, WorkerJsonValue> = {};
      if (ver.limits && typeof ver.limits === "object") {
        const normLimits = canonicalizeJsonValue(ver.limits);
        if (normLimits !== undefined && typeof normLimits === "object" && normLimits !== null) {
          runtimeSettings["limits"] = normLimits as WorkerJsonValue;
        }
      }
      const detail: WorkerVersionDetail = {
        id: ver.id ?? effectiveVersionId,
        ...(typeof ver.number === "number" ? { number: ver.number } : {}),
        ...(ver.created_on ? { createdOn: ver.created_on } : {}),
        ...(ver.source ? { source: ver.source } : {}),
        ...annotations,
        handlers: ["fetch"],
        ...(ver.compatibility_date ? { compatibilityDate: ver.compatibility_date } : {}),
        compatibilityFlags: Array.isArray(ver.compatibility_flags) ? ver.compatibility_flags : [],
        ...(ver.usage_model ? { usageModel: ver.usage_model } : {}),
        bindings,
        ...(Object.keys(runtimeSettings).length > 0 ? { runtimeSettings } : {}),
      };
      await this.#authorizeRead(
        `Inspect version ${effectiveVersionId.slice(0, 8)} of Worker "${this.#host.scriptName}"`,
        `Read version metadata, runtime config, and ${detail.bindings.length} binding summary(ies) for Worker "${this.#host.scriptName}".`,
      );
      return detail;
    }
    const detail = mapVersionDetail(raw);
    await this.#authorizeRead(
      `Inspect version ${effectiveVersionId.slice(0, 8)} of Worker "${this.#host.scriptName}"`,
      `Read version metadata, runtime config, and ${detail.bindings.length} binding summary(ies) for Worker "${this.#host.scriptName}".`,
    );
    return detail;
  }

  async listDeployments(): Promise<WorkerDeploymentSummary[]> {
    const probeClient = workerClient(this.#host, { suppressNotFoundWarn: true });
    const data = await orNullOnNotFound(() =>
      probeClient.get("/accounts/{account_id}/workers/scripts/{script_name}/deployments"),
    );
    let liveDeployments: WorkerDeploymentSummary[] = [];
    if (data === null) {
      await workerClient(this.#host).get("/accounts/{account_id}/workers/workers/{worker_id}");
    } else {
      const list: WorkersDeployment[] = Array.isArray(data?.deployments) ? data.deployments : [];
      liveDeployments = list.map((d) => ({
        id: d.id,
        ...(d.created_on ? { createdOn: d.created_on } : {}),
        ...(d.source ? { source: d.source } : {}),
        ...(d.author_email ? { authorEmail: d.author_email } : {}),
        ...(d.annotations?.["workers/message"]
          ? { message: d.annotations["workers/message"] }
          : {}),
        versions: (d.versions ?? []).map((v) => ({
          versionId: v.version_id,
          percentage: v.percentage,
        })),
      }));
    }

    const folded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: [],
      secrets: [],
      activeDeployment: liveDeployments[0]?.versions ?? [],
    });
    if (folded.deleted) {
      await this.#authorizeRead(
        `List deployments for Worker "${this.#host.scriptName}"`,
        `Listed 0 deployment(s) for Worker "${this.#host.scriptName}".`,
      );
      return [];
    }
    const stagedDeployments: WorkerDeploymentSummary[] = (folded.stagedDeployments ?? []).map(
      (sd) => ({
        id: sd.id,
        source: sd.source,
        ...(sd.message ? { message: sd.message } : {}),
        versions: sd.versions.map((v) => ({
          versionId: v.versionId,
          percentage: v.percentage,
        })),
      }),
    );
    const deployments = [...stagedDeployments, ...liveDeployments];
    await this.#authorizeRead(
      `List deployments for Worker "${this.#host.scriptName}"`,
      `Listed ${deployments.length} deployment(s) for Worker "${this.#host.scriptName}".`,
    );
    return deployments;
  }

  async listSecrets(): Promise<WorkerSecretMetadata[]> {
    const probeClient = workerClient(this.#host, { suppressNotFoundWarn: true });
    const data = await orNullOnNotFound(() =>
      probeClient.get("/accounts/{account_id}/workers/scripts/{script_name}/secrets"),
    );
    if (data === null) {
      await workerClient(this.#host).get("/accounts/{account_id}/workers/workers/{worker_id}");
      const secrets = this.#simulatePendingSecrets([]);
      await this.#authorizeRead(
        `List secret names for Worker "${this.#host.scriptName}"`,
        `Listed ${secrets.length} secret metadata entry(ies) for Worker "${this.#host.scriptName}".`,
      );
      return secrets;
    }
    const list: WorkersSecret[] = Array.isArray(data?.result) ? data.result : [];
    const secrets = this.#simulatePendingSecrets(
      list.map((s) => ({
        name: s.name,
        type: s.type,
      })),
    );
    await this.#authorizeRead(
      `List secret names for Worker "${this.#host.scriptName}"`,
      `Listed ${secrets.length} secret metadata entry(ies) for Worker "${this.#host.scriptName}".`,
    );
    return secrets;
  }

   async #submit<K extends keyof WorkerActionMap>(
     kind: K,
     payload: WorkerActionMap[K],
   ): Promise<void> {
     const generation = await this.#host.getAuthority();
     const bound = WORKER_ACTIONS.bind(this.#journal, this.#host);
     await bound.submit(this.#queue, kind, payload, { fence: { generation } });
   }

  async uploadVersion(input: UploadWorkerVersionInput): Promise<UploadWorkerVersionResult> {
    const validated = validateUploadVersionInput(input);
    const { stateDiff, traceDiff, effectiveBefore } = await this.#stageStateDiff(
      {
        kind: "uploadVersion",
        keepBindings: validated.keepBindings,
        ...(validated.bindings !== undefined
          ? { bindings: validated.bindings.map((b) => ({ name: b.name, type: b.type })) }
          : {}),
        ...(validated.compatibilityDate !== undefined
          ? { compatibilityDate: validated.compatibilityDate }
          : {}),
        ...(validated.compatibilityFlags !== undefined
          ? { compatibilityFlags: validated.compatibilityFlags }
          : {}),
        ...(validated.usageModel !== undefined ? { usageModel: validated.usageModel } : {}),
        ...(validated.settings !== undefined ? { settings: validated.settings } : {}),
        mainModule: validated.mainModule,
        modules: validated.modules.map((m) => m.filename),
        ...(validated.message ? { message: validated.message } : {}),
        ...(validated.tag ? { tag: validated.tag } : {}),
        ...(validated.alias ? { alias: validated.alias } : {}),
      },
      { includeDeployments: false },
    );
    const unmodeledDroppedKeys = effectiveBefore.unmodeledLiveFields
      ? Object.keys(effectiveBefore.unmodeledLiveFields)
          .toSorted()
          .filter((k) => validated.settings?.[k] === undefined)
      : [];
    const isBound = Boolean(this.#host.accountId && this.#host.getToken);
    const runtimeChanges = traceDiff.changes.filter(
      (c) =>
        c.kind === "runtime" &&
        !(
          c.key === "compatibility_flags" &&
          Array.isArray(c.after) &&
          c.after.length === 0 &&
          (!Array.isArray(c.before) || c.before.length === 0)
        ),
    );
    const runtimeChangedKeys = runtimeChanges.map((c) => c.key);
    const clearedRuntimeKeys = runtimeChanges
      .filter(
        (c) =>
          c.op === "remove" ||
          (c.key === "compatibility_flags" &&
            Array.isArray(c.before) &&
            c.before.length > 0 &&
            Array.isArray(c.after) &&
            c.after.length === 0),
      )
      .map((c) => c.key);
    const removedInheritedBindingCount = traceDiff.changes.filter(
      (c) => (c.kind === "binding" || c.kind === "secret") && c.op === "remove",
    ).length;
    const evalResult = evaluateCompiledOperationPolicy(
      UPLOAD_VERSION_OPERATION,
      {
        keepBindings: validated.keepBindings,
        bindings: validated.bindings,
        compatibilityDate: validated.compatibilityDate,
        compatibilityFlags: validated.compatibilityFlags,
        usageModel: validated.usageModel,
        settings: validated.settings,
        ...(isBound
          ? {
              liveRuntimeKnown: true,
              runtimeChangedKeys,
              clearedRuntimeKeys,
              removedInheritedBindingCount,
            }
          : {}),
        ...(unmodeledDroppedKeys.length > 0 ? { unmodeledDroppedKeys } : {}),
      },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );

    const referenced = new Set(
      this.#journal.listPending().flatMap((entry) => fileHandlesForAction(entry.action)),
    );
    this.#host.files.pruneUnreferenced(referenced, Date.now() - FILE_SWEEP_GRACE_MS);

    const provisionalVersionId = createProvisionalVersionId();
    const captured: ActionFileReference[] = [];
    try {
      const storedModules: StoredWorkerModule[] = [];
      for (const mod of validated.modules) {
        const file = await this.#host.files.capture(mod.bytes);
        captured.push(file);
        storedModules.push({
          filename: mod.filename,
          ...(mod.contentType ? { contentType: mod.contentType } : {}),
          file,
          ...(mod.preview !== undefined ? { preview: mod.preview } : {}),
        });
      }
      const payload: NormalizedUploadVersionPayload = {
        mainModule: validated.mainModule,
        modules: storedModules,
        ...(validated.bindings !== undefined ? { bindings: validated.bindings } : {}),
        keepBindings: validated.keepBindings,
        provisionalVersionId,
        stateDiff,
        ...(validated.message ? { message: validated.message } : {}),
        ...(validated.tag ? { tag: validated.tag } : {}),
        ...(validated.alias ? { alias: validated.alias } : {}),
        ...(validated.compatibilityDate ? { compatibilityDate: validated.compatibilityDate } : {}),
        ...(validated.compatibilityFlags !== undefined
          ? { compatibilityFlags: validated.compatibilityFlags }
          : {}),
        ...(validated.usageModel ? { usageModel: validated.usageModel } : {}),
        ...(validated.settings !== undefined ? { settings: validated.settings } : {}),
        ...(evalResult.escalationReason ? { escalationReason: evalResult.escalationReason } : {}),
      };
      await this.#submit(
        evalResult.autoApprovable ? "uploadVersion" : "uploadVersionConfig",
        payload,
      );
       this.#host.recordProvisionalVersion?.(provisionalVersionId, { status: "pending" });
     } catch (err) {
       for (const file of captured) {
         this.#host.files.delete(file);
       }
       throw err;
     }
     return { scriptName: this.#host.scriptName, provisionalVersionId };
   }

  async setSubdomain(input: SetWorkerSubdomainInput): Promise<SetWorkerSubdomainResult> {
    const normalized = normalizeSetSubdomainInput(input);
    const stateDiff = await this.#computeStagedStateDiff(
      {
        kind: "setSubdomain",
        enabled: normalized.enabled,
        ...(normalized.previewsEnabled !== undefined
          ? { previewsEnabled: normalized.previewsEnabled }
          : {}),
      },
      { includeDeployments: false, includeSubdomain: true },
    );
    const payload: NormalizedSetSubdomainPayload = {
      ...normalized,
      stateDiff,
    };
    await this.#submit("setSubdomain", payload);
    const isBound = Boolean(this.#host.accountId && this.#host.getToken);
    const baseSubdomain = isBound
      ? await fetchWorkerSubdomainSnapshot(requireBoundHost(this.#host), { allowNotFound: true })
      : { enabled: false, previewsEnabled: false };
    const folded = this.#foldPendingSnapshot({
      accountId: this.#host.accountId ?? "",
      scriptName: this.#host.scriptName,
      resourceId: this.#subresourceId ?? "",
      bindings: [],
      secrets: [],
      subdomain: baseSubdomain,
    });
    const sub = folded.subdomain ?? {
      enabled: normalized.enabled,
      previewsEnabled: normalized.previewsEnabled ?? baseSubdomain.previewsEnabled,
    };
    // The result carries the live hostname, which came from Cloudflare, so it
    // is a read like any other and must not reach the caller unrecorded.
    if (isBound) {
      await this.#authorizeRead(
        `Inspect Worker "${this.#host.scriptName}" subdomain`,
        `Read workers.dev subdomain status after queueing a change (enabled=${String(sub.enabled)}, previewsEnabled=${String(sub.previewsEnabled)}).`,
      );
    }
    return {
      scriptName: this.#host.scriptName,
      enabled: sub.enabled,
      previewsEnabled: sub.previewsEnabled,
      ...(sub.url ? { url: sub.url } : {}),
      ...(sub.previewUrlSuffix ? { previewUrlSuffix: sub.previewUrlSuffix } : {}),
    };
  }

  async deployVersion(input: DeployWorkerVersionInput): Promise<WorkerDeploymentResult> {
     const normalized = normalizeDeployVersionInput(input);
     for (const split of normalized.versions) {
       if (!isProvisionalVersionId(split.versionId)) continue;
       const rec = this.#host.getProvisionalVersion?.(split.versionId);
       if (rec && (rec.status === "rejected" || rec.status === "failed")) {
         throw new Error(
           `Provisional version "${split.versionId}" cannot be deployed because its staged uploadVersion ${rec.status}.${rec.reason ? ` (${rec.reason})` : ""}`,
         );
       }
     }
     const stateDiff = await this.#computeStagedStateDiff(
       {
         kind: "deployVersion",
         versions: normalized.versions,
       },
       { includeDeployments: true },
     );
     const payload: NormalizedDeployVersionPayload = {
       ...normalized,
       stateDiff,
     };
     await this.#submit("deployVersion", payload);
     return {
       scriptName: this.#host.scriptName,
       versions: normalized.versions,
     };
   }

   async rollbackDeployment(input: RollbackWorkerInput): Promise<WorkerRollbackResult> {
     const versionId = input.versionId.trim();
     if (!versionId) throw new Error("Target versionId must be non-empty.");
     if (isProvisionalVersionId(versionId)) {
       throw new Error(
         `rollbackDeployment targets an existing prior Worker version, not staged upload handle "${versionId}".`,
       );
     }
     const stateDiff = await this.#computeStagedStateDiff(
       {
         kind: "rollbackDeployment",
         versionId,
       },
       { includeDeployments: true },
     );
     const normalized: NormalizedRollbackDeploymentPayload = {
       versionId,
       stateDiff,
       ...(input.message?.trim() ? { message: input.message.trim() } : {}),
     };
     await this.#submit("rollbackDeployment", normalized);
     return {
       scriptName: this.#host.scriptName,
       versionId,
     };
   }

   async putSecret(input: PutWorkerSecretInput): Promise<WorkerSecretChangeResult> {
     const name = input.name.trim();
     if (!name) throw new Error("Worker secret name must be non-empty.");
     const stateDiff = await this.#computeStagedStateDiff(
       {
         kind: "putSecret",
         name,
       },
       { includeDeployments: false },
     );
     await this.#submit("putSecret", { name, text: input.text, stateDiff });
     return { scriptName: this.#host.scriptName, name };
   }

   async deleteSecret(name: string): Promise<WorkerSecretChangeResult> {
     const trimmed = name.trim();
     if (!trimmed) throw new Error("Worker secret name must be non-empty.");
     const stateDiff = await this.#computeStagedStateDiff(
       {
         kind: "deleteSecret",
         name: trimmed,
       },
       { includeDeployments: false },
     );
     await this.#submit("deleteSecret", { name: trimmed, stateDiff });
     return { scriptName: this.#host.scriptName, name: trimmed };
   }

   async deleteScript(): Promise<DeleteWorkerScriptResult> {
     const stateDiff = await this.#computeStagedStateDiff(
       {
         kind: "deleteScript",
       },
       { includeDeployments: true },
     );
     await this.#submit("deleteScript", { stateDiff });
     return { scriptName: this.#host.scriptName };
   }
 }

 @validateRpc()
 export class CloudflareWorkerScriptGatekeeper
   extends DurableObject<Cloudflare.Env, CloudflareWorkerScriptGatekeeperProps>
   implements Gatekeeper<CloudflareWorkerScriptSession>
 {
  readonly #journal: ActionJournal<WorkerTaggedAction>;
  readonly #files: ActionFileStore;
  readonly #provisionalStore: ProvisionalResolutionStore<ProvisionalVersionRecord>;
  #cachedHost: WorkerActionHost | undefined;
  readonly #creationQueue = new SerialTaskQueue();

  constructor(ctx: DurableObjectState<CloudflareWorkerScriptGatekeeperProps>, env: Cloudflare.Env) {
    super(ctx, env);
    this.#journal = new ActionJournal<WorkerTaggedAction>(this.ctx.storage.kv, {
      namespace: "WorkerScriptActions",
    });
    this.#files = new ActionFileStore(this.ctx.storage, {
      filePrefix: "WorkerFiles:",
      allocationPrefix: "WorkerFileAlloc:",
      maxFileBytes: MAX_UPLOAD_TOTAL_BYTES,
      maxTotalBytes: MAX_STORED_MODULE_TOTAL_BYTES,
    });
    this.#provisionalStore = new ProvisionalResolutionStore<ProvisionalVersionRecord>(
      this.ctx.storage.kv,
      PROVISIONAL_VERSION_KV_PREFIX,
    );
  }

  #getOrCreateCreationFence(): string {
    return getOrCreateCreationFence(this.ctx.storage.kv, WORKER_LIFECYCLE, generateNonce);
  }

  #recordProvisionalVersion(provisionalVersionId: string, record: ProvisionalVersionRecord): void {
    this.#provisionalStore.record(provisionalVersionId, record);
  }

  #getProvisionalVersion(provisionalVersionId: string): ProvisionalVersionRecord | undefined {
    return this.#provisionalStore.get(provisionalVersionId);
  }

  #listResolvedProvisionalVersions(): ReadonlyMap<string, string> {
    return this.#provisionalStore.listResolved();
  }

  get #host(): WorkerActionHost {
    if (!this.#cachedHost) {
      const props = this.ctx.props;
      const provisionalOps = {
        recordProvisionalVersion: (id: string, record: ProvisionalVersionRecord) =>
          this.#recordProvisionalVersion(id, record),
        getProvisionalVersion: (id: string) => this.#getProvisionalVersion(id),
        listResolvedProvisionalVersions: () => this.#listResolvedProvisionalVersions(),
      };
      if (isPendingCreation(props)) {
        const scriptName = assertCreatableWorkerScriptName(props.creation.scriptName);
        this.#cachedHost = {
          scriptName,
          files: this.#files,
          getAuthority: async () => this.#getOrCreateCreationFence(),
          ...provisionalOps,
        };
      } else {
        const accountId = assertCloudflareAccountId(props.accountId);
        const scriptName = assertWorkerScriptName(props.scriptName);
        const userObjectId = props.userObjectId;
        this.#cachedHost = {
          accountId,
          scriptName,
          files: this.#files,
          getToken: (opts) => resolvePlatformToken(this.ctx.exports, userObjectId, opts),
          getAuthority: () =>
            resolvePlatformAuthority(this.ctx.exports, userObjectId, accountId),
          ...provisionalOps,
        };
      }
    }
    return this.#cachedHost;
  }
  async describe(): Promise<ResourceDescription> {
    const props = this.ctx.props;
    if (isPendingCreation(props)) {
      const scriptName = assertCreatableWorkerScriptName(props.creation.scriptName);
      return {
        url: `${DASHBOARD_ORIGIN}/workers-and-pages`,
        title: `Cloudflare Worker: ${scriptName}`,
        snippet: `Pending new Cloudflare Worker "${scriptName}" (created when approved).`,
        suggestedBindingName: "cloudflareWorker",
        tsType: "CloudflareWorkerScriptSession",
      };
    }
    const host = requireBoundHost(this.#host);
    return {
      url: workerScriptUrl(host.accountId, host.scriptName),
      title: `Cloudflare Worker: ${host.scriptName}`,
      snippet: `Upload versions, deploy traffic splits, inspect settings/deployments, and manage secrets for Worker "${host.scriptName}".`,
      suggestedBindingName: "cloudflareWorker",
      tsType: "CloudflareWorkerScriptSession",
    };
  }

  async getTypeScriptTypes(): Promise<string> {
    return WORKER_SCRIPT_TYPES_CODE;
  }

  async getAutoApprovableActions(): Promise<ActionKind[]> {
    return WORKER_ACTIONS.bind(this.#journal, this.#host).autoApprovableKinds();
  }

  async startSession(
    approvalQueue: RpcStub<ApprovalQueue>,
  ): Promise<CloudflareWorkerScriptSession> {
    const host = this.#host;
    const subid = host.accountId
      ? workerScriptSubresourceId(host.accountId, host.scriptName)
      : undefined;
    return new CloudflareWorkerScriptSessionImpl(host, this.#journal, approvalQueue.dup(), subid);
  }

  async applyCreation(
    creator: Fetcher<GatekeeperUserVerifier>,
    configuration: string | null,
  ): Promise<{ class: DurableObjectClass<Gatekeeper<any>>; resourceUrl: string }> {
    if (!isPendingCreation(this.ctx.props)) {
      throw new Error("Cloudflare Worker gatekeeper is already bound to a resource.");
    }
    if (!configuration) {
      throw new Error("Choose a Cloudflare account to create the Worker in.");
    }
    const { accountId } = parseWorkerCreationConfiguration(configuration);
    const scriptName = assertCreatableWorkerScriptName(this.ctx.props.creation.scriptName);
    const approverUserObjectId = await (creator as Fetcher<CloudflareVerifierApi>).getUserObjectId();

    const run = async (): Promise<{
      class: DurableObjectClass<Gatekeeper<any>>;
      resourceUrl: string;
    }> => {
      const existingReceipt = this.ctx.storage.kv.get<CreatedWorkerReceipt>(CREATED_WORKER_KEY);
      if (existingReceipt) {
        const verified = validateCreatedWorkerReceiptReplay(
          existingReceipt,
          approverUserObjectId,
          accountId,
        );
        return {
          class: this.ctx.exports.CloudflareWorkerScriptGatekeeper({
            props: {
              userObjectId: verified.userObjectId,
              accountId: verified.accountId,
              scriptName: verified.scriptName,
            },
          }),
          resourceUrl: workerScriptUrl(verified.accountId, verified.scriptName),
        };
      }

      const accountStub = this.ctx.exports.UserAccount.get(
        this.ctx.exports.UserAccount.idFromString(approverUserObjectId),
      );
      const [grantedScopes, authorityId] = await Promise.all([
        accountStub.getGrantedScopes(),
        resolvePlatformAuthority(this.ctx.exports, approverUserObjectId, accountId),
      ]);
       if (!WORKER_CREATION_SCOPES.every((scope) => grantedScopes.includes(scope))) {
         const hasEditor = WORKER_SCRIPT_SCOPES.every((scope) => grantedScopes.includes(scope));
         throw new Error(
           hasEditor
             ? `Creating a Cloudflare Worker requires Workers Admin permission (${WORKER_ADMIN_SCOPE}). Grant Workers Admin on your Cloudflare connection and approve again.`
             : `This Cloudflare connection does not have Workers Admin permission (${WORKER_CREATION_SCOPES.join(", ")}). Grant Workers Admin on your Cloudflare connection and approve again.`,
         );
       }

       const getToken = (opts?: AccessTokenOptions) =>
         resolvePlatformToken(this.ctx.exports, approverUserObjectId, opts);
      const client = createCloudflareClient(
        getToken,
        {
          slice: WORKER_SLICE,
          boundValues: {
            account_id: accountId,
            script_name: scriptName,
            worker_id: scriptName,
          },
        },
        { mode: "write" },
      );

      let created: { id?: string; name?: string } | undefined;
      try {
        const { data } = await client.post("/accounts/{account_id}/workers/workers", {
          path: { account_id: accountId },
          body: { name: scriptName, observability: { enabled: true } },
        });
         created = data;
       } catch (err) {
        if (
          err instanceof CloudflareUpstreamError &&
          isCreationConflictStatus(WORKER_LIFECYCLE, err.classification.httpStatus)
        ) {
          throw new Error(
            `A Cloudflare Worker named "${scriptName}" already exists in account ${accountId}. Connect the existing Worker instead, or request a new Worker with a different name.`,
            { cause: err },
          );
        }
        if (
          err instanceof CloudflareUpstreamError &&
          isCreationForbiddenStatus(WORKER_LIFECYCLE, err.classification.httpStatus)
        ) {
          throw new Error(
            `Cloudflare rejected Worker creation with HTTP 403 (missing Workers Admin permission on the OAuth connection or target Cloudflare account ${accountId}).`,
            { cause: err },
          );
        }
        throw err;
      }
      assertLifecycleTransition(WORKER_LIFECYCLE, "pending-creation", "bound");
      const creationFence = this.#getOrCreateCreationFence();
      const receipt: CreatedWorkerReceipt = {
        userObjectId: approverUserObjectId,
        accountId,
        scriptName,
        authorityId,
        creationFence,
        ...(created?.id ? { workerId: created.id } : {}),
      };
       this.ctx.storage.kv.put(CREATED_WORKER_KEY, receipt);
      return {
        class: this.ctx.exports.CloudflareWorkerScriptGatekeeper({
          props: { userObjectId: approverUserObjectId, accountId, scriptName },
        }),
        resourceUrl: workerScriptUrl(accountId, scriptName),
      };
    };

    return this.#creationQueue.run(run);
  }

  async addObserver(_id: string, _verifier: Fetcher<GatekeeperUserVerifier>): Promise<void> {}

  async removeObserver(_id: string): Promise<void> {}

  async getHistoricalSubresources(): Promise<string[]> {
    return [];
  }

  async verifyObserverAccess(
    observers: { id: string; verifier: Fetcher<GatekeeperUserVerifier> }[],
    subresources: string[],
  ): Promise<{ allowedObserverIds: string[] }> {
    if (isPendingCreation(this.ctx.props)) {
      return { allowedObserverIds: [] };
    }
    const host = requireBoundHost(this.#host);
    const expectedSubid = workerScriptSubresourceId(host.accountId, host.scriptName);
    if (subresources.some((sub) => sub !== expectedSubid)) {
      return { allowedObserverIds: [] };
    }
    return verifyCloudflareSubresourceAccess(observers, subresources);
  }
  async applyAction(action: number, gitcache?: RpcStub<GitCache>): Promise<void> {
    const props = this.ctx.props;
    if (isPendingCreation(props)) {
      requireBoundHost(this.#host);
      return;
    }
    const currentAuthority = await this.#host.getAuthority();
    const record = this.#journal.get(action);
    const receipt = this.ctx.storage.kv.get<CreatedWorkerReceipt>(CREATED_WORKER_KEY);
    const generation = resolveCreatedWorkerActionFence({
      currentAuthority,
      recordFenceGeneration: record?.fence?.generation,
      receipt,
      userObjectId: props.userObjectId,
      accountId: props.accountId,
    });
    try {
      await WORKER_ACTIONS.bind(this.#journal, this.#host).apply(action, {
        ...(gitcache ? { gitCache: gitcache } : {}),
        generation,
      });
    } finally {
      const after = this.#journal.get(action);
      if (
        record &&
        (record.action.kind === "uploadVersion" ||
          record.action.kind === "uploadVersionConfig") &&
        (!after || after.state === "applied" || after.state === "failed")
      ) {
        releaseUploadModules(record.action.payload, this.#host);
      }
    }
  }
   async rejectAction(action: number): Promise<void> {
     await WORKER_ACTIONS.bind(this.#journal, this.#host).reject(action);
   }

  async revertAction(_action: number): Promise<void> {
    throw new Error("Worker script actions cannot be automatically reverted.");
  }
}
