/**
 * Action declarations, payload validators, approval-card builders, and 3-outcome
 * apply handlers for `CloudflareWorkerScriptGatekeeper`.
 *
 * Kept free of `cloudflare:workers` runtime imports so the action table,
 * approval-card rendering, and 3-outcome error classification run directly in
 * fast Node unit tests as well as the `workerd` integration suite.
 */

import {
  ActionApplyError,
  ActionOutcomeUnknownError,
  defineActions,
  type ActionDefinition,
  type ActionSetOptions,
  type TaggedAction,
} from "@gadgets/gatekeeper-kit/actions";
import type {
  ActionFileReference,
  ActionFileStore,
} from "@gadgets/gatekeeper-kit/action-files";
import {
  ActionDescriptionBuilder,
  buildDescription,
  sanitizeTitle,
} from "@gadgets/gatekeeper-kit/action-description";
import {
  resolveCreationActionFence,
  validateCreationReceiptReplay,
} from "./resource-lifecycle.js";
import {
  appendStateDiffApprovalFields,
  assertSnapshotDigestNotStale,
  formatVersionRefForDiff,
  isProvisionalVersionId,
  resolveProvisionalVersionId,
  toStagedActionStateDiff,
  type ProvisionalResolutionBaseRecord,
  type StagedActionStateDiff,
  type TraceStateDiff,
} from "./state-diff-core.js";
import {
  computeUploadPreviewAllowance,
  formatWriteOnlyRedaction,
  inferContentTypeFromFilename,
  inferPreviewSyntaxFromFilename,
  validateUploadBlobPartFilename,
} from "./transport-policy.js";
import {
  createCloudflareClient,
  orNullOnNotFound,
  scopeTo,
  type AccessTokenOptions,
  type CloudflareClientMode,
} from "./cloudflare-client.js";
import { CloudflareUpstreamError } from "./metadata/remediation.js";
import {
  cfApiFetch,
  classifyCloudflarePreDispatchError,
  previewTextForApproval,
  runCloudflareIdempotentMutation,
  runCloudflareMutation,
  uint8ArrayToBase64,
} from "./platform-api.js";
import type {
  WorkersBindingItem,
  WorkersDeploymentInput,
  WorkersSecret,
  WorkersVersionInput,
  WorkersVersionItemFull,
} from "./openapi/index.d.ts";
import {
  CF_OPERATIONS,
  CF_SLICES,
} from "./metadata/generated/cf-catalog.js";
import { resolveActionPolicy } from "./metadata/evaluators.js";
import { VENDOR_ID } from "./vendor.js";
import { workerScriptSubresourceId } from "./resources.js";
import {
  WORKER_UPLOAD_FULL_REPLACE_SPEC,
  areJsonValuesEqual,
  canonicalizeJsonValue,
  computeSnapshotDigest,
  extractExtraRuntimeSettings,
  extractLiveFullReplaceSettings,
  projectAndDiffFullReplaceSettings,
  type WorkerBindingSnapshot,
  type WorkerDeploymentSplitSnapshot,
  type WorkerLiveSnapshot,
  type WorkerMutationDiffPatch,
  type WorkerSubdomainSnapshot,
} from "./state-diff.js";
export { toStagedActionStateDiff, type StagedActionStateDiff, type TraceStateDiff };
import type {
  DeployWorkerVersionInput,
  PutWorkerSecretInput,
  RollbackWorkerInput,
  SetWorkerSubdomainInput,
  UploadWorkerVersionInput,
  WorkerBindingInput,
  WorkerDeploymentVersionSplit,
  WorkerJsonValue,
  WorkerModuleFile,
} from "./worker-script-types.js";

export const PENDING_ACCOUNT_LABEL = "(selected on Worker creation approval)";

export const UPLOAD_VERSION_OPERATION =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"];
const CREATE_WORKER_VERSION_OPERATION =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/workers/{worker_id}/versions"];
const UPLOAD_MULTIPART_SPEC = UPLOAD_VERSION_OPERATION.blobTransport!.upload!;
const DEPLOY_VERSION_OPERATION =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/deployments"];
const SET_SUBDOMAIN_OPERATION =
  CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/subdomain"];
const PUT_SECRET_OPERATION =
  CF_OPERATIONS["PUT /accounts/{account_id}/workers/scripts/{script_name}/secrets"];
const DELETE_SECRET_OPERATION =
  CF_OPERATIONS["DELETE /accounts/{account_id}/workers/scripts/{script_name}/secrets/{secret_name}"];
const DELETE_SCRIPT_OPERATION =
  CF_OPERATIONS["DELETE /accounts/{account_id}/workers/scripts/{script_name}"];
const PUT_SECRET_REDACTION = PUT_SECRET_OPERATION.writeOnlyRedaction!;

export const MAX_UPLOAD_MODULES = UPLOAD_MULTIPART_SPEC.maxParts;
export const MAX_UPLOAD_TOTAL_BYTES = UPLOAD_VERSION_OPERATION.blobTransport!.maxBytes;
export const MAX_STORED_MODULE_TOTAL_BYTES = UPLOAD_MULTIPART_SPEC.maxStoredTotalBytes;
export const FILE_SWEEP_GRACE_MS = UPLOAD_MULTIPART_SPEC.fileSweepGraceMs;
export const MAX_MODULE_PREVIEW_BYTES = UPLOAD_MULTIPART_SPEC.maxPartPreviewBytes;
export const MAX_UPLOAD_PREVIEW_BYTES = UPLOAD_MULTIPART_SPEC.maxTotalPreviewBytes;
export const MAX_UPLOAD_DESCRIPTION_BYTES = UPLOAD_MULTIPART_SPEC.maxDescriptionBytes;
export const DEFAULT_WORKER_COMPATIBILITY_DATE = "2026-03-01";
const COMPATIBILITY_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const DEFAULT_KEEP_BINDING_TYPES = [
  "secret_text",
  "secret_key",
  "plain_text",
  "json",
] as const;
export const DELETE_WORKER_FORBIDDEN_MESSAGE =
  "Deleting a Cloudflare Worker requires Workers Admin permission (workers-scripts.admin) on the Cloudflare account and OAuth connection.";

export interface StoredWorkerModule {
  filename: string;
  contentType?: WorkerModuleFile["contentType"];
  file: ActionFileReference;
  /** Bounded inline preview stored only for small modules rendered verbatim on the approval card. */
  preview?: string;
}

export interface ValidatedUploadVersionInput {
  mainModule: string;
  modules: Array<{
    filename: string;
    bytes: Uint8Array;
    contentType?: WorkerModuleFile["contentType"];
    preview?: string;
  }>;
  bindings?: WorkerBindingInput[];
  keepBindings: boolean;
  message?: string;
  tag?: string;
  alias?: string;
  compatibilityDate?: string;
  compatibilityFlags?: string[];
  usageModel?: "standard" | "bundled" | "unbound";
  settings?: Record<string, WorkerJsonValue>;
}

/** Durable lifecycle record for a staged `uploadVersion` provisional handle (`prov:ver:<uuid>`). */
export interface ProvisionalVersionRecord extends ProvisionalResolutionBaseRecord {
  readonly wasZeroVersionWorker?: boolean;
  readonly initialCompatibilityDate?: string;
  readonly initialCompatibilityFlags?: readonly string[];
  readonly initialUsageModel?: string;
  readonly initialBindings?: readonly WorkerBindingSnapshot[];
  readonly initialLiveSettings?: Readonly<Record<string, unknown>>;
}

export interface NormalizedUploadVersionPayload {
  mainModule: string;
  modules: StoredWorkerModule[];
  bindings?: WorkerBindingInput[];
  keepBindings: boolean;
  message?: string;
  tag?: string;
  alias?: string;
  compatibilityDate?: string;
  compatibilityFlags?: string[];
  usageModel?: "standard" | "bundled" | "unbound";
  settings?: Record<string, WorkerJsonValue>;
  escalationReason?: string;
  provisionalVersionId?: string;
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedDeployVersionPayload {
  versions: WorkerDeploymentVersionSplit[];
  message?: string;
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedRollbackDeploymentPayload extends RollbackWorkerInput {
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedSetSubdomainPayload {
  enabled: boolean;
  previewsEnabled?: boolean;
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedPutSecretPayload extends PutWorkerSecretInput {
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedDeleteSecretPayload {
  name: string;
  stateDiff?: StagedActionStateDiff;
}

export interface NormalizedDeleteScriptPayload {
  stateDiff?: StagedActionStateDiff;
}

export interface WorkerActionHost {
  readonly accountId?: string;
  readonly scriptName: string;
  readonly files: ActionFileStore;
  readonly getToken?: (options?: AccessTokenOptions) => Promise<string>;
  readonly getAuthority: () => Promise<string>;
  readonly recordProvisionalVersion?: (
    provisionalVersionId: string,
    record: ProvisionalVersionRecord,
  ) => void;
  readonly getProvisionalVersion?: (
    provisionalVersionId: string,
  ) => ProvisionalVersionRecord | undefined;
  readonly listResolvedProvisionalVersions?: () => ReadonlyMap<string, string>;
}

export interface BoundWorkerActionHost {
  readonly accountId: string;
  readonly scriptName: string;
  readonly files: ActionFileStore;
  readonly getToken: (options?: AccessTokenOptions) => Promise<string>;
  readonly getAuthority: () => Promise<string>;
  readonly recordProvisionalVersion?: (
    provisionalVersionId: string,
    record: ProvisionalVersionRecord,
  ) => void;
  readonly getProvisionalVersion?: (
    provisionalVersionId: string,
  ) => ProvisionalVersionRecord | undefined;
  readonly listResolvedProvisionalVersions?: () => ReadonlyMap<string, string>;
}

export function requireBoundHost(host: WorkerActionHost): BoundWorkerActionHost {
  if (!host.accountId || !host.getToken) {
    throw new Error(
      `Cloudflare Worker "${host.scriptName}" has not been created yet; this operation becomes available after Worker creation is approved.`,
    );
  }
  return {
    accountId: host.accountId,
    scriptName: host.scriptName,
    files: host.files,
    getToken: host.getToken,
    getAuthority: host.getAuthority,
    ...(host.recordProvisionalVersion
      ? { recordProvisionalVersion: host.recordProvisionalVersion }
      : {}),
    ...(host.getProvisionalVersion ? { getProvisionalVersion: host.getProvisionalVersion } : {}),
    ...(host.listResolvedProvisionalVersions
      ? { listResolvedProvisionalVersions: host.listResolvedProvisionalVersions }
      : {}),
  };
}

/**
 * Durable receipt written after `applyCreation` creates a Worker on Cloudflare
 * so retries remain idempotent and bind the originating authority/fence.
 */
export interface CreatedWorkerReceipt {
  readonly userObjectId: string;
  readonly accountId: string;
  readonly scriptName: string;
  readonly authorityId: string;
  readonly creationFence: string;
  readonly workerId?: string;
}
/**
 * Validates whether a persisted `CreatedWorkerReceipt` can be idempotently
 * replayed for an `applyCreation` retry. Fails closed when a different
 * connection owner or target Cloudflare account attempts to claim the receipt.
 */
export function validateCreatedWorkerReceiptReplay(
  receipt: CreatedWorkerReceipt,
  approverUserObjectId: string,
  accountId: string,
  scriptName?: string,
): CreatedWorkerReceipt {
  const verdict = validateCreationReceiptReplay(
    {
      userObjectId: receipt.userObjectId,
      accountId: receipt.accountId,
      resourceKind: "worker-script",
      resourceId: receipt.scriptName,
      authorityId: receipt.authorityId,
      creationFence: receipt.creationFence,
      createdAt: "",
    },
    approverUserObjectId,
    accountId,
    scriptName,
  );
  if (!verdict.valid) {
    if (verdict.reason === "cross_owner_replay_rejected") {
      throw new Error(
        `Cloudflare Worker "${receipt.scriptName}" was already created under another Cloudflare connection. Ask that connection owner to approve it.`,
      );
    }
    if (verdict.reason === "cross_account_replay_rejected") {
      throw new Error(
        `Cloudflare Worker "${receipt.scriptName}" was already created in Cloudflare account ${receipt.accountId}, not ${accountId}.`,
      );
    }
    throw new Error(
      `Cloudflare Worker "${receipt.scriptName}" does not match target Worker "${scriptName}".`,
    );
  }
  return receipt;
}

/**
 * Resolves the authority fence generation used when applying a queued action:
 * actions staged before `applyCreation` carry `receipt.creationFence` and are
 * bridged only when the bound owner, account, and current OAuth authority still
 * match the creation receipt.
 */
export function resolveCreatedWorkerActionFence(params: {
  readonly currentAuthority: string;
  readonly recordFenceGeneration: string | undefined;
  readonly receipt: CreatedWorkerReceipt | undefined;
  readonly userObjectId: string | undefined;
  readonly accountId: string | undefined;
}): string {
  return resolveCreationActionFence(params);
}

export type WorkerActionMap = {
  uploadVersion: NormalizedUploadVersionPayload;
  uploadVersionConfig: NormalizedUploadVersionPayload;
  deployVersion: NormalizedDeployVersionPayload;
  rollbackDeployment: NormalizedRollbackDeploymentPayload;
  setSubdomain: NormalizedSetSubdomainPayload;
  putSecret: NormalizedPutSecretPayload;
  deleteSecret: NormalizedDeleteSecretPayload;
  deleteScript: NormalizedDeleteScriptPayload | undefined;
};
export const WORKER_SLICE = CF_SLICES["worker-script"];

// The verdicts live in the overlay, which is JSON and cannot hold comments, so
// each `false` names its opt-out rule (write-gatekeeper skill) here.
const UPLOAD_VERSION_POLICY = resolveActionPolicy("worker.version.upload");
const CREATE_WORKER_VERSION_POLICY = resolveActionPolicy("worker.resource.version.create");
// Rule 7: bindings and runtime settings change what the Worker may reach.
const UPLOAD_VERSION_CONFIG_POLICY = resolveActionPolicy("worker.version.upload_config");
// Rule 5: a deployment shifts live traffic.
const DEPLOY_VERSION_POLICY = resolveActionPolicy("worker.deployment.deploy");
// Rule 5: a rollback is a deployment too.
const ROLLBACK_DEPLOYMENT_POLICY = resolveActionPolicy("worker.deployment.rollback");
// Rule 5: this publishes the Worker on its public workers.dev hostname.
const SET_SUBDOMAIN_POLICY = resolveActionPolicy("worker.subdomain.update");
// Rule 5: Cloudflare applies a secret to the live deployment at once.
const PUT_SECRET_POLICY = resolveActionPolicy("worker.secret.put");
// Rule 1: deletes a secret, which cannot be read back to restore it.
const DELETE_SECRET_POLICY = resolveActionPolicy("worker.secret.delete");
// Rule 1: deletes the Worker.
const DELETE_SCRIPT_POLICY = resolveActionPolicy("worker.script.delete");
const DELETE_WORKER_RESOURCE_POLICY = resolveActionPolicy("worker.resource.delete");

export function workerClient(
  host: WorkerActionHost,
  options?: { readonly mode?: CloudflareClientMode; readonly suppressNotFoundWarn?: boolean },
) {
  const bound = requireBoundHost(host);
  const mode = options?.mode ?? "read";
  return scopeTo(
    createCloudflareClient(
      bound.getToken,
      {
        slice: WORKER_SLICE,
        boundValues: {
          account_id: bound.accountId,
          script_name: bound.scriptName,
          worker_id: bound.scriptName,
        },
      },
      {
        mode,
        suppressNotFoundWarn: options?.suppressNotFoundWarn ?? mode === "read",
      },
    ),
    {
      "/accounts/{account_id}/workers/scripts/{script_name}": {
        account_id: bound.accountId,
        script_name: bound.scriptName,
      },
      "/accounts/{account_id}/workers/workers/{worker_id}": {
        account_id: bound.accountId,
        worker_id: bound.scriptName,
      },
    },
  );
}
export function inferModuleContentType(mod: {
  filename: string;
  contentType?: string;
}): string {
  if (mod.contentType) return mod.contentType;
  const inferred = inferContentTypeFromFilename(mod.filename);
  return inferred === "application/octet-stream" ? "application/javascript+module" : inferred;
}

export function validateModuleFilename(raw: string): string {
  return validateUploadBlobPartFilename(raw, UPLOAD_MULTIPART_SPEC);
}

export function validateUploadVersionInput(
  input: UploadWorkerVersionInput,
): ValidatedUploadVersionInput {
  const mainModule = validateModuleFilename(input.mainModule);
  if (!Array.isArray(input.modules) || input.modules.length === 0) {
    throw new Error("Upload must include at least one module in `modules`.");
  }
  if (input.modules.length > MAX_UPLOAD_MODULES) {
    throw new Error(`Upload exceeds maximum module count (${MAX_UPLOAD_MODULES}).`);
  }

  const encoder = new TextEncoder();
  const seen = new Set<string>();
  let totalBytes = 0;
  let previewedBytes = 0;
  const modules: ValidatedUploadVersionInput["modules"] = [];

  for (const mod of input.modules) {
    const filename = validateModuleFilename(mod.filename);
    if (seen.has(filename)) {
      throw new Error(`Duplicate module filename "${filename}".`);
    }
    seen.add(filename);
    if (typeof mod.content !== "string") {
      throw new Error(`Module "${filename}" content must be a string.`);
    }
    const bytes = encoder.encode(mod.content);
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_UPLOAD_TOTAL_BYTES) {
      throw new Error(
        `Total module payload exceeds ${Math.floor(MAX_UPLOAD_TOTAL_BYTES / (1024 * 1024))} MiB limit.`,
      );
    }
    const includePreview = computeUploadPreviewAllowance(
      bytes.byteLength,
      previewedBytes,
      UPLOAD_MULTIPART_SPEC,
    );
    if (includePreview) {
      previewedBytes += bytes.byteLength;
    }
    modules.push({
      filename,
      bytes,
      ...(mod.contentType ? { contentType: mod.contentType } : {}),
      ...(includePreview ? { preview: mod.content } : {}),
    });
  }
  if (!seen.has(mainModule)) {
    throw new Error(`mainModule "${mainModule}" was not found in modules.`);
  }

  const message = input.message?.trim() || undefined;
  if (message && message.length > 1000) {
    throw new Error("Version message must be 1000 characters or fewer.");
  }
  const tag = input.tag?.trim() || undefined;
  if (tag && tag.length > 64) {
    throw new Error("Version tag must be 64 characters or fewer.");
  }
  const alias = input.alias?.trim() || undefined;
  if (alias && alias.length > 63) {
    throw new Error("Version alias must be 63 characters or fewer.");
  }

  const compatibilityDate = input.compatibilityDate?.trim() || undefined;
  if (compatibilityDate && !COMPATIBILITY_DATE_PATTERN.test(compatibilityDate)) {
    throw new Error(
      `Invalid compatibilityDate "${compatibilityDate}". Expected YYYY-MM-DD format.`,
    );
  }
  let compatibilityFlags: string[] | undefined;
  if (input.compatibilityFlags !== undefined) {
    if (!Array.isArray(input.compatibilityFlags)) {
      throw new Error("compatibilityFlags must be an array of strings.");
    }
    compatibilityFlags = input.compatibilityFlags.map((flag) => {
      const trimmed = typeof flag === "string" ? flag.trim() : "";
      if (!trimmed) throw new Error("Compatibility flags must be non-empty strings.");
      return trimmed;
    });
  }
  const settings = validateUploadVersionSettingsInput(input.settings);
  const bindings = validateWorkerBindingInputs(input.bindings);
  return {
    mainModule,
    modules,
    ...(bindings !== undefined ? { bindings } : {}),
    keepBindings: input.keepBindings ?? true,
    ...(message ? { message } : {}),
    ...(tag ? { tag } : {}),
    ...(alias ? { alias } : {}),
    ...(compatibilityDate ? { compatibilityDate } : {}),
    ...(compatibilityFlags !== undefined ? { compatibilityFlags } : {}),
    ...(input.usageModel ? { usageModel: input.usageModel } : {}),
    ...(settings !== undefined ? { settings } : {}),
  };
}

function validateUploadVersionSettingsInput(
  settings: UploadWorkerVersionInput["settings"],
): Record<string, WorkerJsonValue> | undefined {
  if (settings === undefined) return undefined;
  if (typeof settings !== "object" || settings === null || Array.isArray(settings)) {
    throw new Error("uploadVersion settings must be a plain JSON object.");
  }
  const topLevelManaged = new Set([
    ...WORKER_UPLOAD_FULL_REPLACE_SPEC.managedFields,
    "compatibility_date",
    "compatibility_flags",
    "usage_model",
  ]);
  const ignoredSet = new Set(WORKER_UPLOAD_FULL_REPLACE_SPEC.ignoredReadFields);
  const out: Record<string, WorkerJsonValue> = {};
  for (const rawKey of Object.keys(settings).toSorted()) {
    const key = rawKey.trim();
    if (!key) {
      throw new Error("uploadVersion settings keys must be non-empty strings.");
    }
    const val = settings[rawKey];
    if (val === undefined) continue;
    if (topLevelManaged.has(key)) {
      throw new Error(
        `uploadVersion settings cannot override "${key}"; use the dedicated uploadVersion parameter instead.`,
      );
    }
    if (ignoredSet.has(key)) {
      throw new Error(
        `uploadVersion settings field "${key}" is read-only or Worker-level (not writable on version upload).`,
      );
    }
    out[key] = canonicalizeJsonValue(val) as WorkerJsonValue;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function requireBindingString(
  value: unknown,
  bindingName: string,
  field: string,
  allowEmpty = false,
): string {
  if (typeof value !== "string") {
    throw new Error(`Binding "${bindingName}" requires a string "${field}".`);
  }
  const normalized = allowEmpty ? value : value.trim();
  if (!allowEmpty && normalized.length === 0) {
    throw new Error(`Binding "${bindingName}" requires a non-empty "${field}".`);
  }
  return normalized;
}

function optionalBindingString(
  value: unknown,
  bindingName: string,
  field: string,
): string | undefined {
  if (value === undefined) return undefined;
  return requireBindingString(value, bindingName, field);
}

function optionalBindingStringArray(
  value: unknown,
  bindingName: string,
  field: string,
): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) {
    throw new Error(`Binding "${bindingName}" field "${field}" must be an array of strings.`);
  }
  return value.map((item, idx) =>
    requireBindingString(item, bindingName, `${field}[${idx}]`),
  );
}

function validateWorkerJsonValue(
  value: unknown,
  bindingName: string,
  depth = 0,
): WorkerJsonValue {
  if (depth > 32) {
    throw new Error(`Binding "${bindingName}" JSON value exceeds maximum nesting depth (32).`);
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`Binding "${bindingName}" JSON value cannot contain NaN or Infinity.`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => validateWorkerJsonValue(item, bindingName, depth + 1));
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error(`Binding "${bindingName}" JSON value must contain only plain JSON objects.`);
    }
    const out: Record<string, WorkerJsonValue> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = validateWorkerJsonValue(v, bindingName, depth + 1);
    }
    return out;
  }
  throw new Error(
    `Binding "${bindingName}" requires a valid JSON value in "json" (found ${typeof value}).`,
  );
}

export function validateWorkerBindingInputs(
  rawBindings: readonly WorkerBindingInput[] | undefined,
): WorkerBindingInput[] | undefined {
  if (rawBindings === undefined) return undefined;
  if (!Array.isArray(rawBindings)) {
    throw new Error("bindings must be an array of WorkerBindingInput entries.");
  }
  const seen = new Set<string>();
  const out: WorkerBindingInput[] = [];
  for (const raw of rawBindings) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
      throw new Error("Every Worker binding must be an object with 'name' and 'type'.");
    }
    const record = raw as unknown as Record<string, unknown>;
    const name = typeof record["name"] === "string" ? record["name"].trim() : "";
    if (!name) {
      throw new Error("Every Worker binding must specify a non-empty 'name'.");
    }
    if (seen.has(name)) {
      throw new Error(`Duplicate Worker binding name "${name}".`);
    }
    seen.add(name);

    const type = typeof record["type"] === "string" ? record["type"].trim() : "";
    if (type === "secret_text" || type === "secret_key") {
      throw new Error(
        `Binding "${name}" has secret type "${type}". Secret values must never be passed to uploadVersion; use putSecret({ name: "${name}", text: "..." }) instead.`,
      );
    }
    switch (type) {
      case "plain_text":
        out.push({
          name,
          type: "plain_text",
          text: requireBindingString(record["text"], name, "text", true),
        });
        break;
      case "json":
        if (!("json" in record) || record["json"] === undefined) {
          throw new Error(`Binding "${name}" of type "json" requires a "json" field.`);
        }
        out.push({
          name,
          type: "json",
          json: validateWorkerJsonValue(record["json"], name),
        });
        break;
      case "kv_namespace":
        out.push({
          name,
          type: "kv_namespace",
          namespace_id: requireBindingString(record["namespace_id"], name, "namespace_id"),
        });
        break;
      case "d1":
        out.push({
          name,
          type: "d1",
          id: requireBindingString(record["id"], name, "id"),
        });
        break;
      case "r2_bucket": {
        const jurisdiction = optionalBindingString(record["jurisdiction"], name, "jurisdiction");
        if (
          jurisdiction !== undefined &&
          jurisdiction !== "eu" &&
          jurisdiction !== "fedramp" &&
          jurisdiction !== "fedramp-high"
        ) {
          throw new Error(
            `Binding "${name}" R2 jurisdiction must be "eu", "fedramp", or "fedramp-high".`,
          );
        }
        out.push({
          name,
          type: "r2_bucket",
          bucket_name: requireBindingString(record["bucket_name"], name, "bucket_name"),
          ...(jurisdiction ? { jurisdiction } : {}),
        });
        break;
      }
      case "service": {
        const entrypoint = optionalBindingString(record["entrypoint"], name, "entrypoint");
        const environment = optionalBindingString(record["environment"], name, "environment");
        out.push({
          name,
          type: "service",
          service: requireBindingString(record["service"], name, "service"),
          ...(entrypoint ? { entrypoint } : {}),
          ...(environment ? { environment } : {}),
        });
        break;
      }
      case "durable_object_namespace": {
        const class_name = optionalBindingString(record["class_name"], name, "class_name");
        const namespace_id = optionalBindingString(record["namespace_id"], name, "namespace_id");
        const script_name = optionalBindingString(record["script_name"], name, "script_name");
        const environment = optionalBindingString(record["environment"], name, "environment");
        if (!class_name && !namespace_id) {
          throw new Error(
            `Binding "${name}" of type "durable_object_namespace" requires "class_name" or "namespace_id".`,
          );
        }
        out.push({
          name,
          type: "durable_object_namespace",
          ...(class_name ? { class_name } : {}),
          ...(namespace_id ? { namespace_id } : {}),
          ...(script_name ? { script_name } : {}),
          ...(environment ? { environment } : {}),
        });
        break;
      }
      case "queue":
        out.push({
          name,
          type: "queue",
          queue_name: requireBindingString(record["queue_name"], name, "queue_name"),
        });
        break;
      case "ai":
      case "images":
      case "browser":
      case "version_metadata":
      case "assets":
        out.push({ name, type });
        break;
      case "vectorize":
        out.push({
          name,
          type: "vectorize",
          index_name: requireBindingString(record["index_name"], name, "index_name"),
        });
        break;
      case "hyperdrive":
        out.push({
          name,
          type: "hyperdrive",
          id: requireBindingString(record["id"], name, "id"),
        });
        break;
      case "analytics_engine": {
        const dataset = optionalBindingString(record["dataset"], name, "dataset");
        out.push({
          name,
          type: "analytics_engine",
          ...(dataset ? { dataset } : {}),
        });
        break;
      }
      case "workflow": {
        const class_name = optionalBindingString(record["class_name"], name, "class_name");
        const script_name = optionalBindingString(record["script_name"], name, "script_name");
        out.push({
          name,
          type: "workflow",
          workflow_name: requireBindingString(record["workflow_name"], name, "workflow_name"),
          ...(class_name ? { class_name } : {}),
          ...(script_name ? { script_name } : {}),
        });
        break;
      }
      case "send_email": {
        const destination_address = optionalBindingString(
          record["destination_address"],
          name,
          "destination_address",
        );
        const allowed_destination_addresses = optionalBindingStringArray(
          record["allowed_destination_addresses"],
          name,
          "allowed_destination_addresses",
        );
        const allowed_sender_addresses = optionalBindingStringArray(
          record["allowed_sender_addresses"],
          name,
          "allowed_sender_addresses",
        );
        out.push({
          name,
          type: "send_email",
          ...(destination_address ? { destination_address } : {}),
          ...(allowed_destination_addresses ? { allowed_destination_addresses } : {}),
          ...(allowed_sender_addresses ? { allowed_sender_addresses } : {}),
        });
        break;
      }
      case "secrets_store_secret":
        out.push({
          name,
          type: "secrets_store_secret",
          store_id: requireBindingString(record["store_id"], name, "store_id"),
          secret_name: requireBindingString(record["secret_name"], name, "secret_name"),
        });
        break;
      case "mtls_certificate":
        out.push({
          name,
          type: "mtls_certificate",
          certificate_id: requireBindingString(record["certificate_id"], name, "certificate_id"),
        });
        break;
      case "pipelines":
        out.push({
          name,
          type: "pipelines",
          pipeline: requireBindingString(record["pipeline"], name, "pipeline"),
        });
        break;
      case "dispatch_namespace":
        out.push({
          name,
          type: "dispatch_namespace",
          namespace: requireBindingString(record["namespace"], name, "namespace"),
        });
        break;
      case "ratelimit": {
        const simple = record["simple"] as Record<string, unknown> | undefined;
        const limit = simple?.["limit"];
        const period = simple?.["period"];
        if (
          typeof simple !== "object" ||
          simple === null ||
          typeof limit !== "number" ||
          !Number.isFinite(limit) ||
          limit <= 0 ||
          typeof period !== "number" ||
          !Number.isFinite(period) ||
          period <= 0
        ) {
          throw new Error(
            `Binding "${name}" of type "ratelimit" requires positive numeric "simple.limit" and "simple.period".`,
          );
        }
        out.push({
          name,
          type: "ratelimit",
          namespace_id: requireBindingString(record["namespace_id"], name, "namespace_id"),
          simple: { limit, period },
        });
        break;
      }
      default:
        throw new Error(`Unsupported Worker binding type "${type || "(empty)"}" for "${name}".`);
    }
  }
  return out;
}

export function normalizeSetSubdomainInput(
  input: SetWorkerSubdomainInput,
): NormalizedSetSubdomainPayload {
  if (typeof input?.enabled !== "boolean") {
    throw new Error("setSubdomain requires a boolean 'enabled' field.");
  }
  if (input.previewsEnabled !== undefined && typeof input.previewsEnabled !== "boolean") {
    throw new Error("setSubdomain 'previewsEnabled' must be a boolean when provided.");
  }
  return {
    enabled: input.enabled,
    ...(input.previewsEnabled !== undefined ? { previewsEnabled: input.previewsEnabled } : {}),
  };
}
export function normalizeDeployVersionInput(
  input: DeployWorkerVersionInput,
): NormalizedDeployVersionPayload {
  if (!Array.isArray(input.versions) || input.versions.length === 0) {
    throw new Error("deployVersion requires at least one target version split.");
  }
  const seen = new Set<string>();
  let total = 0;
  const versions: WorkerDeploymentVersionSplit[] = [];

  for (const split of input.versions) {
    const versionId = split.versionId?.trim();
    if (!versionId) {
      throw new Error("Every deployment split must specify a non-empty versionId.");
    }
    if (seen.has(versionId)) {
      throw new Error(`Duplicate versionId "${versionId}" in deployment split.`);
    }
    seen.add(versionId);
    if (
      typeof split.percentage !== "number" ||
      !Number.isFinite(split.percentage) ||
      split.percentage <= 0 ||
      split.percentage > 100
    ) {
      throw new Error(
        `Invalid percentage (${String(split.percentage)}) for version "${versionId}". Must be greater than 0 and at most 100.`,
      );
    }
    total += split.percentage;
    versions.push({ versionId, percentage: split.percentage });
  }

  if (Math.abs(total - 100) > 1e-6) {
    throw new Error(`Deployment version percentages must sum to 100 (got ${total}).`);
  }

  const message = input.message?.trim() || undefined;
  if (message && message.length > 1000) {
    throw new Error("Deployment message must be 1000 characters or fewer.");
  }

  return {
    versions,
    ...(message ? { message } : {}),
  };
}

const inferModulePreviewSyntax = inferPreviewSyntaxFromFilename;

export type WorkerTaggedAction = TaggedAction<WorkerActionMap>;

export function fileHandlesForAction(action: WorkerTaggedAction): string[] {
  if (action.kind === "uploadVersion" || action.kind === "uploadVersionConfig") {
    return action.payload.modules.map((mod) => mod.file.handle);
  }
  return [];
}

export function releaseUploadModules(
  payload: NormalizedUploadVersionPayload,
  host: WorkerActionHost,
): void {
  for (const mod of payload.modules) {
    host.files.delete(mod.file);
  }
}
/** Converts any queued `ActionJournal` mutation into a pure `WorkerMutationDiffPatch`. */
export function queuedActionToDiffPatch(action: WorkerTaggedAction): WorkerMutationDiffPatch {
  switch (action.kind) {
    case "uploadVersion":
    case "uploadVersionConfig":
      return {
        kind: "uploadVersion",
        keepBindings: action.payload.keepBindings,
        ...(action.payload.bindings !== undefined
          ? {
              bindings: action.payload.bindings.map((b) => ({
                name: b.name,
                type: b.type,
              })),
            }
          : {}),
        ...(action.payload.compatibilityDate !== undefined
          ? { compatibilityDate: action.payload.compatibilityDate }
          : {}),
        ...(action.payload.compatibilityFlags !== undefined
          ? { compatibilityFlags: action.payload.compatibilityFlags }
          : {}),
        ...(action.payload.usageModel !== undefined
          ? { usageModel: action.payload.usageModel }
          : {}),
        ...(action.payload.settings !== undefined ? { settings: action.payload.settings } : {}),
        mainModule: action.payload.mainModule,
        modules: action.payload.modules.map((m) => m.filename),
        ...(action.payload.provisionalVersionId
          ? { provisionalVersionId: action.payload.provisionalVersionId }
          : {}),
        ...(action.payload.message ? { message: action.payload.message } : {}),
        ...(action.payload.tag ? { tag: action.payload.tag } : {}),
        ...(action.payload.alias ? { alias: action.payload.alias } : {}),
      };
    case "deployVersion":
      return {
        kind: "deployVersion",
        versions: action.payload.versions.map((v) => ({
          versionId: v.versionId,
          percentage: v.percentage,
        })),
        ...(action.payload.message ? { message: action.payload.message } : {}),
      };
    case "rollbackDeployment":
      return {
        kind: "rollbackDeployment",
        versionId: action.payload.versionId,
        ...(action.payload.message ? { message: action.payload.message } : {}),
      };
    case "setSubdomain":
      return {
        kind: "setSubdomain",
        enabled: action.payload.enabled,
        ...(action.payload.previewsEnabled !== undefined
          ? { previewsEnabled: action.payload.previewsEnabled }
          : {}),
      };
    case "putSecret":
      return {
        kind: "putSecret",
        name: action.payload.name,
      };
    case "deleteSecret":
      return {
        kind: "deleteSecret",
        name: action.payload.name,
      };
    case "deleteScript":
      return {
        kind: "deleteScript",
      };
  }
}

type ExistingWorkerSettings = WorkersVersionItemFull["resources"] & Record<string, unknown>;

/**
 * Fetches the live `workers.dev` subdomain & preview URL availability for the bound Worker,
 * combining `/workers/scripts/{script_name}/subdomain` with `/workers/workers/{worker_id}` so
 * 0-version Workers (which 404 on `/scripts/{script_name}/subdomain`) and public `url` /
 * `preview_url_suffix` fields are accurately reported.
 */
export async function fetchWorkerSubdomainSnapshot(
  bound: BoundWorkerActionHost,
  options?: { readonly allowNotFound?: boolean },
): Promise<WorkerSubdomainSnapshot> {
  const client = workerClient(bound, { suppressNotFoundWarn: true });
  const [rawSubdomain, rawWorker] = await Promise.all([
    orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/subdomain"),
    ),
    orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/workers/{worker_id}"),
    ),
  ]);
  if (rawSubdomain === null && rawWorker === null && !options?.allowNotFound) {
    await workerClient(bound).get("/accounts/{account_id}/workers/workers/{worker_id}");
  }
  const workerSubdomain = rawWorker?.subdomain;
  const enabled =
    rawSubdomain !== null
      ? Boolean(rawSubdomain.enabled)
      : Boolean(workerSubdomain?.enabled);
  const previewsEnabled =
    rawSubdomain !== null
      ? Boolean(rawSubdomain.previews_enabled)
      : Boolean(workerSubdomain?.previews_enabled);
  const url =
    typeof workerSubdomain?.url === "string" && workerSubdomain.url.length > 0
      ? workerSubdomain.url
      : undefined;
  const previewUrlSuffix =
    typeof workerSubdomain?.preview_url_suffix === "string" &&
    workerSubdomain.preview_url_suffix.length > 0
      ? workerSubdomain.preview_url_suffix
      : undefined;
  return {
    enabled,
    previewsEnabled,
    ...(url ? { url } : {}),
    ...(previewUrlSuffix ? { previewUrlSuffix } : {}),
  };
}

/**
 * Fetches the live Worker snapshot (`/settings` + `/secrets`, plus `/deployments` when
 * `includeDeployments` is true and subdomain state when `includeSubdomain` is true) for
 * state-diff computation and pre-apply optimistic lock verification.
 * Gracefully handles newly created 0-version Workers whose legacy script endpoints return 404.
 * Secret values are NEVER fetched or included.
 */
export async function fetchWorkerLiveSnapshotWithSettings(
  bound: BoundWorkerActionHost,
  options?: { readonly includeDeployments?: boolean; readonly includeSubdomain?: boolean },
): Promise<{
  readonly snapshot: WorkerLiveSnapshot;
  readonly rawSettings: ExistingWorkerSettings | null;
}> {
  const includeDeployments = options?.includeDeployments ?? true;
  const includeSubdomain = options?.includeSubdomain ?? false;
  const client = workerClient(bound, { suppressNotFoundWarn: true });
  const [rawSettings, rawSecrets, rawDeployments, subdomain] = await Promise.all([
    orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/settings"),
    ) as Promise<ExistingWorkerSettings | null>,
    orNullOnNotFound(() =>
      client.get("/accounts/{account_id}/workers/scripts/{script_name}/secrets"),
    ),
    includeDeployments
      ? orNullOnNotFound(() =>
          client.get("/accounts/{account_id}/workers/scripts/{script_name}/deployments"),
        )
      : Promise.resolve(null),
    includeSubdomain
      ? fetchWorkerSubdomainSnapshot(bound, { allowNotFound: true })
      : Promise.resolve(undefined),
  ]);
  const bindings: WorkerBindingSnapshot[] = Array.isArray(rawSettings?.bindings)
    ? rawSettings.bindings
        .flatMap((b) =>
          typeof b?.name === "string"
            ? [{ name: b.name, type: typeof b.type === "string" ? b.type : "unknown" }]
            : [],
        )
    : [];
  const rawSecretItems = Array.isArray(rawSecrets?.result)
    ? rawSecrets.result
    : Array.isArray(rawSecrets)
      ? (rawSecrets as Array<{ name?: string }>)
      : [];
  const secretSet = new Set<string>();
  for (const item of rawSecretItems) {
    if (typeof item?.name === "string" && item.name.length > 0) {
      secretSet.add(item.name);
    }
  }
  for (const binding of bindings) {
    if (binding.type === "secret_text" && binding.name.length > 0) {
      secretSet.add(binding.name);
    }
  }

  const deploymentList = Array.isArray(rawDeployments?.deployments)
    ? rawDeployments.deployments
    : [];
  const latestVersions = Array.isArray(deploymentList[0]?.versions)
    ? deploymentList[0].versions
    : [];
  const activeDeployment: WorkerDeploymentSplitSnapshot[] = latestVersions
    .filter(
      (v): v is { version_id: string; percentage: number } =>
        typeof v?.version_id === "string" && typeof v?.percentage === "number",
    )
    .map((v) => ({ versionId: v.version_id, percentage: v.percentage }));

  const extractedFullReplace = extractLiveFullReplaceSettings(
    rawSettings,
    WORKER_UPLOAD_FULL_REPLACE_SPEC,
  );
  const constCompatibilityDate =
    typeof extractedFullReplace.liveSettings.compatibility_date === "string"
      ? extractedFullReplace.liveSettings.compatibility_date
      : typeof rawSettings?.compatibility_date === "string" &&
          rawSettings.compatibility_date.length > 0
        ? rawSettings.compatibility_date
        : undefined;
  const compatibilityFlags = Array.isArray(
    extractedFullReplace.liveSettings.compatibility_flags,
  )
    ? (extractedFullReplace.liveSettings.compatibility_flags as string[])
    : Array.isArray(rawSettings?.compatibility_flags)
      ? rawSettings.compatibility_flags.filter(
          (f): f is string => typeof f === "string" && f.length > 0,
        )
      : undefined;
  const usageModel =
    typeof extractedFullReplace.liveSettings.usage_model === "string"
      ? extractedFullReplace.liveSettings.usage_model
      : typeof rawSettings?.usage_model === "string" && rawSettings.usage_model.length > 0
        ? rawSettings.usage_model
        : undefined;
  const snapshot: WorkerLiveSnapshot = {
    accountId: bound.accountId,
    scriptName: bound.scriptName,
    resourceId: workerScriptSubresourceId(bound.accountId, bound.scriptName),
    bindings,
    secrets: [...secretSet].toSorted((a, b) => a.localeCompare(b)),
    ...(constCompatibilityDate !== undefined
      ? { compatibilityDate: constCompatibilityDate }
      : {}),
    ...(compatibilityFlags !== undefined ? { compatibilityFlags } : {}),
    ...(usageModel !== undefined ? { usageModel } : {}),
    ...(Object.keys(extractedFullReplace.liveSettings).length > 0
      ? { liveSettings: extractedFullReplace.liveSettings }
      : {}),
    ...(Object.keys(extractedFullReplace.unmodeledLiveFields).length > 0
      ? { unmodeledLiveFields: extractedFullReplace.unmodeledLiveFields }
      : {}),
    ...(includeDeployments ? { activeDeployment } : {}),
    ...(includeSubdomain && subdomain !== undefined ? { subdomain } : {}),
  };
  return { snapshot, rawSettings };
}

/**
 * Builds equivalent live Worker snapshots accounting for provisional version IDs (`prov:ver:...`)
 * resolved earlier in the same approved batch (including 0-version Worker initial upload defaults).
 */
function buildCloudflareResolvedEquivalentSnapshots(
  bound: BoundWorkerActionHost,
  liveSnapshot: WorkerLiveSnapshot,
): WorkerLiveSnapshot[] {
  const resolvedMap = bound.listResolvedProvisionalVersions?.();
  if (!resolvedMap || resolvedMap.size === 0) return [];

  const reverseMap = new Map<string, string>();
  for (const [provId, realId] of resolvedMap.entries()) {
    reverseMap.set(realId, provId);
  }
  const deploymentNormalized: WorkerLiveSnapshot =
    liveSnapshot.activeDeployment && liveSnapshot.activeDeployment.length > 0
      ? {
          ...liveSnapshot,
          activeDeployment: liveSnapshot.activeDeployment.map((split) => {
            const mapped = reverseMap.get(split.versionId);
            return mapped ? { ...split, versionId: mapped } : split;
          }),
        }
      : liveSnapshot;
  const candidates: WorkerLiveSnapshot[] = [deploymentNormalized];

  for (const provId of resolvedMap.keys()) {
    const rec = bound.getProvisionalVersion?.(provId);
    if (!rec?.wasZeroVersionWorker) continue;
    const matchesCompatDate =
      (deploymentNormalized.compatibilityDate ?? undefined) ===
        (rec.initialCompatibilityDate ?? undefined) ||
      (rec.initialCompatibilityDate === undefined &&
        deploymentNormalized.compatibilityDate === DEFAULT_WORKER_COMPATIBILITY_DATE);
    const liveFlags = [...(deploymentNormalized.compatibilityFlags ?? [])].toSorted().join(",");
    const recFlags = [...(rec.initialCompatibilityFlags ?? [])].toSorted().join(",");
    const matchesUsageModel =
      (deploymentNormalized.usageModel ?? "standard") === (rec.initialUsageModel ?? "standard");
    const expectedExtraSettings = extractExtraRuntimeSettings(rec.initialLiveSettings);
    const liveExtraSettings = extractExtraRuntimeSettings(deploymentNormalized.liveSettings);
    const matchesExtraSettings = areJsonValuesEqual(liveExtraSettings, expectedExtraSettings);
    const expectedBindings = [...(rec.initialBindings ?? [])]
      .map((b) => `${b.name}:${b.type}`)
      .toSorted()
      .join(",");
    const actualBindings = [...deploymentNormalized.bindings]
      .filter((b) => b.type !== "secret_text")
      .map((b) => `${b.name}:${b.type}`)
      .toSorted()
      .join(",");
    if (
      matchesCompatDate &&
      liveFlags === recFlags &&
      matchesUsageModel &&
      matchesExtraSettings &&
      actualBindings === expectedBindings
    ) {
      const preFirstUploadSnapshot: WorkerLiveSnapshot = {
        accountId: deploymentNormalized.accountId,
        scriptName: deploymentNormalized.scriptName,
        resourceId: deploymentNormalized.resourceId,
        bindings: [],
        secrets: deploymentNormalized.secrets,
        ...(deploymentNormalized.activeDeployment !== undefined
          ? { activeDeployment: deploymentNormalized.activeDeployment }
          : {}),
        ...(deploymentNormalized.subdomain !== undefined
          ? { subdomain: deploymentNormalized.subdomain }
          : {}),
      };
      candidates.push(preFirstUploadSnapshot);
      break;
    }
  }

  const postFirstDeployCandidates: WorkerLiveSnapshot[] = [];
  if (deploymentNormalized.compatibilityDate === DEFAULT_WORKER_COMPATIBILITY_DATE) {
    postFirstDeployCandidates.push({ ...deploymentNormalized, compatibilityDate: undefined });
  }
  if (deploymentNormalized.usageModel === "standard") {
    postFirstDeployCandidates.push({ ...deploymentNormalized, usageModel: undefined });
  }
  if (
    deploymentNormalized.compatibilityDate === DEFAULT_WORKER_COMPATIBILITY_DATE &&
    deploymentNormalized.usageModel === "standard"
  ) {
    postFirstDeployCandidates.push({
      ...deploymentNormalized,
      compatibilityDate: undefined,
      usageModel: undefined,
    });
  }
  candidates.push(...postFirstDeployCandidates);
  return candidates;
}

/**
 * Client-side pre-apply optimistic lock check: re-fetches live Worker state
 * before writing and aborts if it changed since the approval card was built.
 */
async function verifyStaleDiffGuard(
  bound: BoundWorkerActionHost,
  stateDiff: StagedActionStateDiff | undefined,
  _actionLabel: string,
  options?: { readonly includeDeployments?: boolean; readonly includeSubdomain?: boolean },
): Promise<ExistingWorkerSettings | null | undefined> {
  if (!stateDiff?.beforeSnapshotDigest) {
    return undefined;
  }
  let fetched: {
    readonly snapshot: WorkerLiveSnapshot;
    readonly rawSettings: ExistingWorkerSettings | null;
  };
  try {
    fetched = await fetchWorkerLiveSnapshotWithSettings(bound, options);
  } catch (err) {
    throw classifyCloudflarePreDispatchError(err);
  }
  assertSnapshotDigestNotStale({
    resourceLabel: `Worker "${bound.scriptName}"`,
    expectedDigest: stateDiff.beforeSnapshotDigest,
    ...(stateDiff.equivalentBeforeDigests
      ? { equivalentExpectedDigests: stateDiff.equivalentBeforeDigests }
      : {}),
    liveSnapshot: fetched.snapshot,
    computeDigest: computeSnapshotDigest,
    buildEquivalentCandidates: (live) => buildCloudflareResolvedEquivalentSnapshots(bound, live),
  });
  return fetched.rawSettings;
}

function formatBindingForApproval(binding: WorkerBindingInput): string {
  switch (binding.type) {
    case "plain_text":
      return `${binding.name} (plain_text = ${JSON.stringify(previewTextForApproval(binding.text, 80).preview)})`;
    case "json":
      return `${binding.name} (json = ${previewTextForApproval(JSON.stringify(binding.json), 80).preview})`;
    case "kv_namespace":
      return `${binding.name} (kv_namespace -> ${binding.namespace_id})`;
    case "d1":
      return `${binding.name} (d1 -> ${binding.id})`;
    case "r2_bucket":
      return `${binding.name} (r2_bucket -> ${binding.bucket_name}${binding.jurisdiction ? ` [${binding.jurisdiction}]` : ""})`;
    case "service":
      return `${binding.name} (service -> ${binding.service}${binding.entrypoint ? `#${binding.entrypoint}` : ""})`;
    case "durable_object_namespace":
      return `${binding.name} (durable_object_namespace -> ${binding.class_name ?? binding.namespace_id ?? "bound"})`;
    case "queue":
      return `${binding.name} (queue -> ${binding.queue_name})`;
    case "vectorize":
      return `${binding.name} (vectorize -> ${binding.index_name})`;
    case "hyperdrive":
      return `${binding.name} (hyperdrive -> ${binding.id})`;
    case "analytics_engine":
      return `${binding.name} (analytics_engine${binding.dataset ? ` -> ${binding.dataset}` : ""})`;
    case "workflow":
      return `${binding.name} (workflow -> ${binding.workflow_name})`;
    case "secrets_store_secret":
      return `${binding.name} (secrets_store_secret -> ${binding.store_id}/${binding.secret_name})`;
    case "mtls_certificate":
      return `${binding.name} (mtls_certificate -> ${binding.certificate_id})`;
    case "pipelines":
      return `${binding.name} (pipelines -> ${binding.pipeline})`;
    case "dispatch_namespace":
      return `${binding.name} (dispatch_namespace -> ${binding.namespace})`;
    case "ratelimit":
      return `${binding.name} (ratelimit -> ${binding.namespace_id} [${binding.simple.limit}/${binding.simple.period}s])`;
    default:
      return `${binding.name} (${binding.type})`;
  }
}
function describeUploadVersion(
  payload: NormalizedUploadVersionPayload,
  host: WorkerActionHost,
  isConfigChange: boolean,
) {
  const moduleSizes = payload.modules.map((m) => m.file.size);
  const totalBytes = moduleSizes.reduce((sum, n) => sum + n, 0);
  const moduleList = payload.modules
    .map((m, idx) => `${m.filename} (${moduleSizes[idx]} B)`)
    .join(", ");

  const removedBindingCount = (payload.stateDiff?.summary ?? []).filter(
    (line) => line.startsWith("- ") && !line.includes(": ") && !line.startsWith("- module "),
  ).length;
  const declaredBindingCount = payload.bindings?.length ?? 0;
  const preserveBindingsLabel = payload.keepBindings
    ? "yes (keep existing bindings & secrets)"
    : removedBindingCount > 0
      ? declaredBindingCount > 0
        ? `NO (replaces ${removedBindingCount} inherited binding/secret entr${removedBindingCount === 1 ? "y" : "ies"} with ${declaredBindingCount} declared binding${declaredBindingCount === 1 ? "" : "s"}; see State diff)`
        : `NO (removes ${removedBindingCount} inherited binding/secret entr${removedBindingCount === 1 ? "y" : "ies"}; see State diff)`
      : declaredBindingCount > 0
        ? `NO (replaces binding table with ${declaredBindingCount} declared binding${declaredBindingCount === 1 ? "" : "s"}; 0 inherited entries removed)`
        : "NO (clears binding table; 0 inherited entries removed)";
  const desc = new ActionDescriptionBuilder(
    isConfigChange
      ? `${payload.escalationReason ?? "Runtime config or bindings changed."} Uploads an immutable version at 0% live traffic.`
      : "Uploads an immutable Worker version at 0% live traffic while preserving existing bindings. Live production traffic is NOT changed until deployVersion is approved.",
    { maxBytes: MAX_UPLOAD_DESCRIPTION_BYTES },
  )
    .inline("Account ID", host.accountId ?? PENDING_ACCOUNT_LABEL)
    .inline("Worker script", host.scriptName)
    .inline("Main module", payload.mainModule)
    .inline("Modules", `${payload.modules.length} (${totalBytes} B total): ${moduleList}`)
    .inline("Preserve bindings", preserveBindingsLabel);

  if (payload.provisionalVersionId) {
    desc.inline("Staged version", payload.provisionalVersionId);
  }
  if (payload.bindings !== undefined) {
    desc.list(
      "Declared bindings",
      payload.bindings.length > 0
        ? payload.bindings.map((b) => formatBindingForApproval(b))
        : ["(none)"],
    );
  }
  appendStateDiffApprovalFields(desc, payload.stateDiff, {
    requiresManualApproval: isConfigChange || Boolean(payload.escalationReason),
    safeOrManualPosture: isConfigChange
      ? "MANUAL REVIEW - mutates Worker bindings or runtime config (0% live traffic until deployVersion)"
      : "AUTO-APPROVABLE - stages immutable 0%-traffic Worker version preserving existing bindings & runtime",
  });
  if (payload.compatibilityDate) {
    desc.inline("Compatibility date", payload.compatibilityDate);
  }
  if (payload.compatibilityFlags !== undefined) {
    const hasFlagDiff =
      payload.stateDiff === undefined ||
      payload.stateDiff.modifiedKeys.includes("compatibility_flags") ||
      payload.stateDiff.removedKeys.includes("compatibility_flags");
    desc.inline(
      "Compatibility flags",
      payload.compatibilityFlags.length > 0
        ? payload.compatibilityFlags.join(", ")
        : hasFlagDiff
          ? "(none -- clear existing flags)"
          : "(none)",
    );
  }
  if (payload.usageModel) {
    desc.inline("Usage model", payload.usageModel);
  }
  if (payload.settings && Object.keys(payload.settings).length > 0) {
    desc.list(
      "Runtime settings overrides",
      Object.keys(payload.settings)
        .toSorted()
        .map((k) => {
          if (payload.settings![k] === null) {
            const hadLiveValue =
              payload.stateDiff === undefined ||
              payload.stateDiff.removedKeys.includes(k) ||
              payload.stateDiff.modifiedKeys.includes(k);
            return hadLiveValue ? `${k}: <clear>` : `${k}: (already unset)`;
          }
          return `${k}: ${JSON.stringify(payload.settings![k])}`;
        }),
    );
  }
  if (payload.message) {
    desc.inline("Message", payload.message);
  }
  if (payload.tag) {
    desc.inline("Tag", payload.tag);
  }
  if (payload.alias) {
    desc.inline("Preview alias", payload.alias);
  }

  for (const mod of payload.modules) {
    if (mod.preview !== undefined) {
      desc.verbatim(mod.filename, mod.preview, inferModulePreviewSyntax(mod.filename));
    } else {
      desc.file(mod.filename, {
        name: mod.filename,
        mediaType: inferModuleContentType(mod),
        size: mod.file.size,
        sha256: mod.file.digest,
        origin: "agent",
      });
    }
  }

  return {
    title: sanitizeTitle(
      isConfigChange
        ? `Upload Worker version (config change) for ${host.scriptName}`
        : `Upload Worker version for ${host.scriptName}`,
    ),
    ...desc.finish(),
    implementsRevert: false,
  };
}

function failProvisionalUpload(
  payload: NormalizedUploadVersionPayload,
  host: WorkerActionHost,
  status: "failed" | "rejected",
  reason: string,
): void {
  if (payload.provisionalVersionId) {
    host.recordProvisionalVersion?.(payload.provisionalVersionId, { status, reason });
  }
}

async function applyUploadVersion(
  payload: NormalizedUploadVersionPayload,
  host: WorkerActionHost,
): Promise<void> {
  const bound = requireBoundHost(host);
  const moduleBlobs: Array<{
    filename: string;
    bytes: Uint8Array;
    contentType: string;
    blob: Blob;
  }> = [];
  try {
    for (const mod of payload.modules) {
      const bytes = await bound.files.read(mod.file);
      const contentType = inferModuleContentType(mod);
      moduleBlobs.push({
        filename: mod.filename,
        bytes,
        contentType,
        blob: new Blob([bytes], { type: contentType }),
      });
    }
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Stored Worker module payload is missing or corrupted.";
    releaseUploadModules(payload, host);
    failProvisionalUpload(payload, host, "failed", message);
    throw new ActionApplyError(message, { cause: err });
  }

  await bound.getToken({ forceRefresh: false });
  let existingSettings: ExistingWorkerSettings | null = null;
  if (payload.stateDiff?.beforeSnapshotDigest) {
    try {
      const checked = await verifyStaleDiffGuard(bound, payload.stateDiff, "uploadVersion", {
        includeDeployments: false,
      });
      existingSettings = checked ?? null;
    } catch (err) {
      if (err instanceof ActionApplyError) {
        releaseUploadModules(payload, host);
        failProvisionalUpload(payload, host, "failed", err.message);
      }
      throw err;
    }
  } else {
    try {
      existingSettings = (await orNullOnNotFound(() =>
        workerClient(bound, { suppressNotFoundWarn: true }).get(
          "/accounts/{account_id}/workers/scripts/{script_name}/settings",
        ),
      )) as ExistingWorkerSettings | null;
    } catch (err) {
      const classified = classifyCloudflarePreDispatchError(err);
      if (classified instanceof ActionApplyError) {
        releaseUploadModules(payload, host);
        failProvisionalUpload(payload, host, "failed", classified.message);
      }
      throw classified;
    }
  }

  const extractedExisting = extractLiveFullReplaceSettings(
    existingSettings,
    WORKER_UPLOAD_FULL_REPLACE_SPEC,
  );
  const callerOverrides: Record<string, unknown> = {
    ...payload.settings,
  };
  if (payload.compatibilityDate !== undefined) {
    callerOverrides.compatibility_date = payload.compatibilityDate;
  }
  if (payload.compatibilityFlags !== undefined) {
    callerOverrides.compatibility_flags = [...payload.compatibilityFlags];
  }
  if (payload.usageModel !== undefined) {
    callerOverrides.usage_model = payload.usageModel;
  }
  const projectedSettings = projectAndDiffFullReplaceSettings({
    spec: WORKER_UPLOAD_FULL_REPLACE_SPEC,
    kind: "runtime",
    liveSettings: extractedExisting.liveSettings,
    unmodeledLiveFields: extractedExisting.unmodeledLiveFields,
    callerOverrides,
  });
  const outgoingSettings: Record<string, unknown> = {
    ...projectedSettings.outgoingSettings,
  };
  if (
    existingSettings === null &&
    outgoingSettings.compatibility_date === undefined &&
    callerOverrides.compatibility_date !== null
  ) {
    outgoingSettings.compatibility_date = DEFAULT_WORKER_COMPATIBILITY_DATE;
  }

  const metadata: Record<string, unknown> = {
    ...outgoingSettings,
    main_module: payload.mainModule,
  };
  if (payload.bindings !== undefined) {
    metadata["bindings"] = payload.bindings;
  }
  if (payload.keepBindings) {
    const keepTypes = new Set<string>(DEFAULT_KEEP_BINDING_TYPES);
    const existingBindings = Array.isArray(existingSettings?.bindings)
      ? existingSettings.bindings
      : [];
    for (const binding of existingBindings) {
      if (binding && typeof binding.type === "string" && binding.type) {
        keepTypes.add(binding.type);
      }
    }
    metadata["keep_bindings"] = Array.from(keepTypes);
  }

  const annotations: Record<string, string> = {};
  if (payload.message) annotations["workers/message"] = payload.message;
  if (payload.tag) annotations["workers/tag"] = payload.tag;
  if (payload.alias) annotations["workers/alias"] = payload.alias;
  if (Object.keys(annotations).length > 0) {
    metadata["annotations"] = annotations;
  }
  const formData = new FormData();
  formData.append(
    "metadata",
    new Blob([JSON.stringify(metadata)], { type: "application/json" }),
    "metadata.json",
  );
  for (const mod of moduleBlobs) {
    formData.append(mod.filename, mod.blob, mod.filename);
  }

  try {
    const uploadResult = await runCloudflareMutation(
      async () => {
        try {
          return await cfApiFetch<{ id?: string; number?: number }>(
            bound.getToken,
            "POST",
            `/accounts/${bound.accountId}/workers/scripts/${encodeURIComponent(bound.scriptName)}/versions`,
            {
              body: formData,
              slice: WORKER_SLICE,
              boundValues: { account_id: bound.accountId, script_name: bound.scriptName },
            },
          );
        } catch (err) {
          if (err instanceof CloudflareUpstreamError && err.classification.httpStatus === 404) {
            // Newly created 0-version Workers (`POST /workers/workers`) have no `/workers/scripts`
            // entry yet (`10007`); create their initial version via the `/workers/workers` API.
            const versionInput: WorkersVersionInput = {
              ...(outgoingSettings as Partial<WorkersVersionInput>),
              main_module: payload.mainModule,
              modules: moduleBlobs.map((m) => ({
                name: m.filename,
                content_type: m.contentType,
                content_base64: uint8ArrayToBase64(m.bytes),
              })),
              ...(payload.bindings !== undefined
                ? { bindings: payload.bindings as WorkersBindingItem[] }
                : {}),
              ...(Object.keys(annotations).length > 0
                ? { annotations: annotations as WorkersVersionInput["annotations"] }
                : {}),
            };
            const client = workerClient(bound, { mode: "write" });
            const created = await client.post("/accounts/{account_id}/workers/workers/{worker_id}/versions", {
              body: versionInput,
            });
            return created.data;
          }
          throw err;
        }
      },
      { outcomeSpec: CREATE_WORKER_VERSION_OPERATION.executionOutcome ?? UPLOAD_VERSION_OPERATION.executionOutcome },
    );
    if (payload.provisionalVersionId) {
      const realVersionId =
        typeof uploadResult?.id === "string" && uploadResult.id.trim().length > 0
          ? uploadResult.id.trim()
          : undefined;
      if (realVersionId) {
        const resolvedCompatDate =
          typeof outgoingSettings.compatibility_date === "string"
            ? outgoingSettings.compatibility_date
            : undefined;
        const resolvedCompatFlags = Array.isArray(outgoingSettings.compatibility_flags)
          ? (outgoingSettings.compatibility_flags as string[])
          : undefined;
        const resolvedUsageModel =
          typeof outgoingSettings.usage_model === "string"
            ? outgoingSettings.usage_model
            : undefined;
        bound.recordProvisionalVersion?.(payload.provisionalVersionId, {
          status: "resolved",
          realVersionId,
          ...(existingSettings === null
            ? {
                wasZeroVersionWorker: true,
                ...(resolvedCompatDate ? { initialCompatibilityDate: resolvedCompatDate } : {}),
                ...(resolvedCompatFlags ? { initialCompatibilityFlags: resolvedCompatFlags } : {}),
                ...(resolvedUsageModel ? { initialUsageModel: resolvedUsageModel } : {}),
                ...(Object.keys(outgoingSettings).length > 0
                  ? { initialLiveSettings: outgoingSettings }
                  : {}),
                initialBindings: (payload.bindings ?? []).map((b) => ({
                  name: b.name,
                  type: b.type,
                })),
              }
            : {}),
        });
      } else {
        // Cloudflare accepted the upload, so the version exists, but without
        // its ID no queued deployment can name it. Reporting the action as
        // applied would strand those deployments behind a handle that never
        // resolves; the catch below fails the handle and they fail with it.
        throw new ActionOutcomeUnknownError(
          "Cloudflare accepted the upload but returned no version ID. List the Worker's versions to find it before uploading again.",
        );
      }
    }
    releaseUploadModules(payload, host);
  } catch (err) {
    if (err instanceof ActionApplyError || err instanceof ActionOutcomeUnknownError) {
      releaseUploadModules(payload, host);
      failProvisionalUpload(payload, host, "failed", err.message);
    }
    throw err;
  }
}

function resolveDeployVersionSplits(
  versions: readonly WorkerDeploymentVersionSplit[],
  host: BoundWorkerActionHost,
): WorkerDeploymentVersionSplit[] {
  return versions.map((v) => ({
    versionId: resolveProvisionalVersionId({
      id: v.versionId,
      resourceLabel: `Worker "${host.scriptName}"`,
      getRecord: (id) => host.getProvisionalVersion?.(id),
    }),
    percentage: v.percentage,
  }));
}

export const WORKER_ACTION_POLICY: ActionSetOptions<WorkerActionHost, WorkerActionMap> = {
  fence: "authority",
  vendorId: VENDOR_ID,
  isResolvedReference: (host, ref) => {
    if (!isProvisionalVersionId(ref)) return true;
    const record = host.getProvisionalVersion?.(ref);
    return record?.status === "resolved" && typeof record.realVersionId === "string";
  },
};

export const WORKER_ACTION_DEFINITIONS: {
  [K in keyof WorkerActionMap]: ActionDefinition<WorkerActionMap[K], WorkerActionHost>;
} = {
  uploadVersion: {
    kind: UPLOAD_VERSION_POLICY.kind,
    autoApprovable:
      UPLOAD_VERSION_POLICY.autoApprovable && CREATE_WORKER_VERSION_POLICY.autoApprovable,
    delivery: UPLOAD_VERSION_POLICY.delivery,
    claimBeforeApply: UPLOAD_VERSION_OPERATION.executionOutcome!.claimBeforeApply,
    provides: (payload) => (payload.provisionalVersionId ? [payload.provisionalVersionId] : []),
    describe: (payload, host) => describeUploadVersion(payload, host, false),
    apply: async (payload, host) => {
      await applyUploadVersion(payload, host);
    },
    reject: async (payload, host) => {
      releaseUploadModules(payload, host);
      failProvisionalUpload(payload, host, "rejected", "rejected before applying");
    },
  },
  uploadVersionConfig: {
    kind: UPLOAD_VERSION_CONFIG_POLICY.kind,
    autoApprovable: UPLOAD_VERSION_CONFIG_POLICY.autoApprovable,
    delivery: UPLOAD_VERSION_CONFIG_POLICY.delivery,
    claimBeforeApply: UPLOAD_VERSION_OPERATION.executionOutcome!.claimBeforeApply,
    provides: (payload) => (payload.provisionalVersionId ? [payload.provisionalVersionId] : []),
    describe: (payload, host) => describeUploadVersion(payload, host, true),
    apply: async (payload, host) => {
      await applyUploadVersion(payload, host);
    },
    reject: async (payload, host) => {
      releaseUploadModules(payload, host);
      failProvisionalUpload(payload, host, "rejected", "rejected before applying");
    },
  },
  deployVersion: {
    kind: DEPLOY_VERSION_POLICY.kind,
    autoApprovable: DEPLOY_VERSION_POLICY.autoApprovable,
    delivery: DEPLOY_VERSION_POLICY.delivery,
    claimBeforeApply: DEPLOY_VERSION_OPERATION.executionOutcome!.claimBeforeApply,
    dependsOn: (payload) =>
      payload.versions.map((v) => v.versionId).filter((id) => isProvisionalVersionId(id)),
    describe: (payload, host) => {
      const splitSummary = payload.versions
        .map((v) => `${v.versionId} -> ${v.percentage}%`)
        .join(", ");
      const proseSplitSummary = payload.versions
        .map((v) => `${formatVersionRefForDiff(v.versionId)}@${v.percentage}%`)
        .join(", ");
      const chainedProvisionalRefs = payload.versions
        .map((v) => v.versionId)
        .filter((id) => isProvisionalVersionId(id))
        .map((ref) => {
          const rec = host.getProvisionalVersion?.(ref);
          return rec?.status === "resolved" && rec.realVersionId
            ? `${ref} -> ${rec.realVersionId}`
            : `${ref} (from staged uploadVersion)`;
        });
      const desc = buildDescription(
        `Creates a new live deployment shifting production traffic (${proseSplitSummary}). Takes effect immediately on approval.`,
      )
        .inline("Account ID", host.accountId ?? PENDING_ACCOUNT_LABEL)
        .inline("Worker script", host.scriptName)
        .inline("Traffic split", splitSummary);
      appendStateDiffApprovalFields(desc, payload.stateDiff, {
        requiresManualApproval: !DEPLOY_VERSION_POLICY.autoApprovable,
        ...(chainedProvisionalRefs.length > 0 ? { chainedProvisionalRefs } : {}),
        safeOrManualPosture:
          "MANUAL REVIEW - shifts live production Worker traffic split immediately on approval",
      });
      if (payload.message) desc.inline("Message", payload.message);
      return {
        title: sanitizeTitle(`Deploy Worker ${host.scriptName}`),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      const resolvedVersions = resolveDeployVersionSplits(payload.versions, bound);
      await bound.getToken({ forceRefresh: false });
      await verifyStaleDiffGuard(bound, payload.stateDiff, "deployVersion", {
        includeDeployments: true,
      });
      const client = workerClient(bound, { mode: "write" });
      const body: WorkersDeploymentInput = {
        strategy: "percentage",
        versions: resolvedVersions.map((v) => ({
          version_id: v.versionId,
          percentage: v.percentage,
        })),
        ...(payload.message ? { annotations: { "workers/message": payload.message } } : {}),
      };
      await runCloudflareMutation(
        () =>
          client.post("/accounts/{account_id}/workers/scripts/{script_name}/deployments", {
            body,
          }),
          { outcomeSpec: DEPLOY_VERSION_OPERATION.executionOutcome },
      );
    },
  },
  rollbackDeployment: {
    kind: ROLLBACK_DEPLOYMENT_POLICY.kind,
    autoApprovable: ROLLBACK_DEPLOYMENT_POLICY.autoApprovable,
    delivery: ROLLBACK_DEPLOYMENT_POLICY.delivery,
    claimBeforeApply: DEPLOY_VERSION_OPERATION.executionOutcome!.claimBeforeApply,
    describe: (payload, host) => {
      const desc = buildDescription(
        `Creates a new 100% deployment rolling production traffic back to Worker version ${formatVersionRefForDiff(payload.versionId)}.`,
      )
        .inline("Worker script", host.scriptName)
        .inline("Target version ID", payload.versionId);
      appendStateDiffApprovalFields(desc, payload.stateDiff, {
        requiresManualApproval: !ROLLBACK_DEPLOYMENT_POLICY.autoApprovable,
        safeOrManualPosture:
          "MANUAL REVIEW - rolls live production Worker traffic back to target version (100%)",
      });
      if (payload.message) desc.inline("Message", payload.message);
      return {
        title: sanitizeTitle(
          `Rollback Worker "${host.scriptName}" to version ${payload.versionId.slice(0, 8)}`,
        ),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      if (isProvisionalVersionId(payload.versionId)) {
        throw new ActionApplyError(
          `rollbackDeployment targets an existing prior Worker version, not staged upload handle "${payload.versionId}".`,
        );
      }
      await bound.getToken({ forceRefresh: false });
      await verifyStaleDiffGuard(bound, payload.stateDiff, "rollbackDeployment", {
        includeDeployments: true,
      });
      const client = workerClient(bound, { mode: "write" });
      const body: WorkersDeploymentInput = {
        strategy: "percentage",
        versions: [{ version_id: payload.versionId, percentage: 100 }],
        ...(payload.message ? { annotations: { "workers/message": payload.message } } : {}),
      };
      await runCloudflareMutation(
        () =>
          client.post("/accounts/{account_id}/workers/scripts/{script_name}/deployments", {
            body,
          }),
          { outcomeSpec: DEPLOY_VERSION_OPERATION.executionOutcome },
      );
    },
  },
  setSubdomain: {
    kind: SET_SUBDOMAIN_POLICY.kind,
    autoApprovable: SET_SUBDOMAIN_POLICY.autoApprovable,
    delivery: SET_SUBDOMAIN_POLICY.delivery,
    claimBeforeApply: SET_SUBDOMAIN_OPERATION.executionOutcome!.claimBeforeApply,
    describe: (payload, host) => {
      const desc = buildDescription(
        payload.enabled
          ? "Enables public workers.dev subdomain routing for the bound Cloudflare Worker script."
          : "Disables public workers.dev subdomain routing for the bound Cloudflare Worker script.",
      )
        .inline("Account ID", host.accountId ?? PENDING_ACCOUNT_LABEL)
        .inline("Worker script", host.scriptName)
        .inline("workers.dev enabled", payload.enabled ? "true (public)" : "false (disabled)");
      if (payload.previewsEnabled !== undefined) {
        desc.inline("Preview URLs enabled", String(payload.previewsEnabled));
      }
      appendStateDiffApprovalFields(desc, payload.stateDiff, {
        requiresManualApproval: !SET_SUBDOMAIN_POLICY.autoApprovable,
        safeOrManualPosture: payload.enabled
          ? "MANUAL REVIEW - exposes public workers.dev routing for this Worker"
          : "DESTRUCTIVE - disables public workers.dev routing for this Worker",
      });
      return {
        title: sanitizeTitle(
          `${payload.enabled ? "Enable" : "Disable"} workers.dev subdomain for "${host.scriptName}"`,
        ),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      await bound.getToken({ forceRefresh: false });
      await verifyStaleDiffGuard(bound, payload.stateDiff, "setSubdomain", {
        includeDeployments: false,
        includeSubdomain: true,
      });
      const client = workerClient(bound, { mode: "write" });
      await runCloudflareIdempotentMutation(
        async () => {
          try {
            await client.post("/accounts/{account_id}/workers/scripts/{script_name}/subdomain", {
              body: {
                enabled: payload.enabled,
                ...(payload.previewsEnabled !== undefined
                  ? { previews_enabled: payload.previewsEnabled }
                  : {}),
              },
            });
          } catch (err) {
            if (err instanceof CloudflareUpstreamError && err.classification.httpStatus === 404) {
              throw new ActionApplyError(
                `Worker "${bound.scriptName}" has no uploaded script version yet. Upload at least one Worker version (uploadVersion) before configuring workers.dev subdomain routing.`,
                { cause: err },
              );
            }
            throw err;
          }
        },
        { outcomeSpec: SET_SUBDOMAIN_OPERATION.executionOutcome },
      );
    },
  },
  putSecret: {
    kind: PUT_SECRET_POLICY.kind,
    autoApprovable: PUT_SECRET_POLICY.autoApprovable,
    delivery: PUT_SECRET_POLICY.delivery,
    claimBeforeApply: PUT_SECRET_OPERATION.executionOutcome!.claimBeforeApply,
    describe: (payload, host) => {
      const desc = buildDescription(
        "Sets or rotates a secret binding on the bound Cloudflare Worker script. The secret value is redacted.",
      )
        .inline("Worker script", host.scriptName)
        .inline("Secret name", payload.name)
        .inline("Secret value", formatWriteOnlyRedaction(payload.text, PUT_SECRET_REDACTION));
      appendStateDiffApprovalFields(desc, payload.stateDiff, {
        requiresManualApproval: !PUT_SECRET_POLICY.autoApprovable,
        safeOrManualPosture:
          "MANUAL REVIEW - writes or rotates encrypted Worker secret binding (value redacted)",
      });
      return {
        title: sanitizeTitle(`Set secret "${payload.name}" on Worker "${host.scriptName}"`),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      await verifyStaleDiffGuard(bound, payload.stateDiff, `putSecret("${payload.name}")`, {
        includeDeployments: false,
      });
      const client = workerClient(bound, { mode: "write" });
      await runCloudflareIdempotentMutation(
        () =>
          client.put("/accounts/{account_id}/workers/scripts/{script_name}/secrets", {
            body: {
              name: payload.name,
              text: payload.text,
              type: "secret_text",
            } as WorkersSecret,
          }),
            { outcomeSpec: PUT_SECRET_OPERATION.executionOutcome },
      );
    },
  },
  deleteSecret: {
    kind: DELETE_SECRET_POLICY.kind,
    autoApprovable: DELETE_SECRET_POLICY.autoApprovable,
    delivery: DELETE_SECRET_POLICY.delivery,
    claimBeforeApply: DELETE_SECRET_OPERATION.executionOutcome!.claimBeforeApply,
    describe: (payload, host) => {
      const desc = buildDescription("Deletes a secret binding from the bound Cloudflare Worker script.")
        .inline("Worker script", host.scriptName)
        .inline("Secret name", payload.name);
      appendStateDiffApprovalFields(desc, payload.stateDiff, {
        requiresManualApproval: !DELETE_SECRET_POLICY.autoApprovable,
      });
      return {
        title: sanitizeTitle(`Delete secret "${payload.name}" from Worker "${host.scriptName}"`),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      await verifyStaleDiffGuard(bound, payload.stateDiff, `deleteSecret("${payload.name}")`, {
        includeDeployments: false,
      });
      const client = workerClient(bound, { mode: "write" });
      await runCloudflareIdempotentMutation(
        () =>
          client.delete("/accounts/{account_id}/workers/scripts/{script_name}/secrets/{secret_name}", {
            path: { secret_name: payload.name },
          }),
            { outcomeSpec: DELETE_SECRET_OPERATION.executionOutcome },
      );
    },
  },
  deleteScript: {
    kind: DELETE_SCRIPT_POLICY.kind,
    autoApprovable:
      DELETE_SCRIPT_POLICY.autoApprovable && DELETE_WORKER_RESOURCE_POLICY.autoApprovable,
    delivery: DELETE_SCRIPT_POLICY.delivery,
    claimBeforeApply: DELETE_SCRIPT_OPERATION.executionOutcome!.claimBeforeApply,
    describe: (payload, host) => {
      const desc = buildDescription(
        "Permanently deletes the bound Cloudflare Worker script from production.",
      )
        .inline("Account ID", host.accountId ?? PENDING_ACCOUNT_LABEL)
        .inline("Worker script", host.scriptName);
      appendStateDiffApprovalFields(desc, payload?.stateDiff, {
        requiresManualApproval: !(
          DELETE_SCRIPT_POLICY.autoApprovable && DELETE_WORKER_RESOURCE_POLICY.autoApprovable
        ),
      });
      return {
        title: sanitizeTitle(`Delete Worker script "${host.scriptName}"`),
        ...desc.finish(),
        implementsRevert: false,
      };
    },
    apply: async (payload, host) => {
      const bound = requireBoundHost(host);
      await verifyStaleDiffGuard(bound, payload?.stateDiff, "deleteScript", {
        includeDeployments: true,
      });
      const client = workerClient(bound, { mode: "write" });
      await runCloudflareIdempotentMutation(
        async () => {
          try {
            await client.delete("/accounts/{account_id}/workers/scripts/{script_name}");
          } catch (err) {
            if (err instanceof CloudflareUpstreamError && err.classification.httpStatus === 404) {
              // Newly created 0-version Workers (`POST /workers/workers`) have no legacy
              // script deployment yet; delete the Worker resource directly by name.
              await client.delete("/accounts/{account_id}/workers/workers/{worker_id}");
              return;
            }
            throw err;
          }
        },
        {
          forbiddenMessage: DELETE_WORKER_FORBIDDEN_MESSAGE,
          outcomeSpec: DELETE_SCRIPT_OPERATION.executionOutcome,
        },
      );
    },
  },
};

export const WORKER_ACTIONS = defineActions<WorkerActionHost, WorkerActionMap>(
  WORKER_ACTION_DEFINITIONS,
  WORKER_ACTION_POLICY,
);
