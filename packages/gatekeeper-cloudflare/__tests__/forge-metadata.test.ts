import { describe, expect, it } from "vitest";
import type { ActionKind } from "@gadgets/workshop-shared/gatekeeper";
import { compileWithForge, renderCompiledCatalogModule } from "../scripts/forge-compiler.js";
import {
  CF_ACTIONS,
  CF_OPERATIONS,
  CF_SLICES,
  FORGE_PROVENANCE,
} from "../src/metadata/generated/cf-catalog.js";
import {
  CLOUDFLARE_DYNAMIC_EVALUATORS,
  escalatePolicyHints,
  evaluateCompiledOperationPolicy,
  resolveActionPolicy,
  resolveActionPolicyHints,
  satisfiesDualScopeOAuth,
} from "../src/metadata/evaluators.js";
import {
  buildSafeDashboardUrl,
  classifyCloudflareUpstreamError,
} from "../src/metadata/remediation.js";
import type { GatekeeperOverlayDocument, MetadataActionKind } from "../src/metadata/overlay-policy.js";

type AssertExact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;
const _METADATA_ACTION_KIND_MATCHES_KERNEL: AssertExact<MetadataActionKind, ActionKind> = true;
void _METADATA_ACTION_KIND_MATCHES_KERNEL;

describe("Forge metadata compiler & runtime safety policy", () => {
  it("records real @cloudflare/forge provenance and covers Observability + Workers Deploy slices", () => {
    expect(FORGE_PROVENANCE.forgePackage).toMatch(/^@cloudflare\/forge@/);
    expect(FORGE_PROVENANCE.totalForgeMethods).toBeGreaterThan(3000);
    expect(FORGE_PROVENANCE.totalConfirmationMethods).toBeGreaterThan(100);
    expect(FORGE_PROVENANCE.totalHiddenMethods).toBeGreaterThan(1000);
    expect(FORGE_PROVENANCE.compiledSlices).toBe(3);
    expect(FORGE_PROVENANCE.overlaidOperations).toBe(22);
    expect(FORGE_PROVENANCE.compiledActions).toBe(11);

    const expectedSlices = [
      "account-observability",
      "worker-observability",
      "worker-script",
    ];
    expect(Object.keys(CF_SLICES).toSorted()).toEqual(expectedSlices.toSorted());

    for (const op of Object.values(CF_OPERATIONS)) {
      expect(op.forgeGroup.length).toBeGreaterThan(0);
      expect(op.forgeMethod.length).toBeGreaterThan(0);
    }
    const getScriptContentOp = CF_OPERATIONS["GET /accounts/{account_id}/workers/scripts/{script_name}"];
    expect(getScriptContentOp).toBeDefined();
    expect(getScriptContentOp.methodName).toBe("getScriptContent");
    expect(getScriptContentOp.access).toBe("read");
    expect(getScriptContentOp.dataExposure).toBe("content");
  });

  it("compiles every Workers Deploy ActionKind with expected approval floors and upstream confirmation clamping", () => {
    const expectedActions: Record<string, { autoApprovable: boolean; delivery: string; forgeConfirm: boolean }> = {
      "worker.script.create": { autoApprovable: false, delivery: "await-decision", forgeConfirm: false },
      "worker.resource.version.create": { autoApprovable: true, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.version.upload": { autoApprovable: true, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.version.upload_config": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.deployment.deploy": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.deployment.rollback": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.subdomain.update": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.secret.put": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: false },
      "worker.secret.delete": { autoApprovable: false, delivery: "continue-with-simulation", forgeConfirm: true },
      "worker.script.delete": { autoApprovable: false, delivery: "await-decision", forgeConfirm: true },
      "worker.resource.delete": { autoApprovable: false, delivery: "await-decision", forgeConfirm: true },
    };

    expect(Object.keys(CF_ACTIONS).toSorted()).toEqual(Object.keys(expectedActions).toSorted());

    for (const [tag, expected] of Object.entries(expectedActions)) {
      const action = CF_ACTIONS[tag]!;
      const resolved = resolveActionPolicy(tag);
      expect(resolved.kind.tag).toBe(tag);
      expect(resolved.autoApprovable, tag).toBe(expected.autoApprovable);
      expect(resolved.delivery, tag).toBe(expected.delivery);
      expect(action.forgeRequiresConfirmation, tag).toBe(expected.forgeConfirm);
      if (expected.forgeConfirm) {
        expect(action.forgeConfirmationText, tag).toBeTruthy();
      }
    }
  });

  it("invokes real @cloudflare/forge parse() for x-gatekeeper delivery, x-forge-require-confirmation clamping, x-forge-sensitive extraction, and ASCII-only codegen", () => {
    const syntheticOpenApi = {
      openapi: "3.0.3",
      info: { title: "Synthetic Cloudflare API", version: "1.0.0" },
      paths: {
        "/accounts/{account_id}/widgets/{widget_id}": {
          put: {
            operationId: "widgets_update",
            summary: "Update a widget",
            "x-forge-require-confirmation": "This mutates a production widget.",
            "x-api-token-group": ["Widgets Write"],
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
              { name: "widget_id", in: "path", required: true, schema: { type: "string" } },
            ],
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      name: { type: "string" },
                      api_secret: { type: "string", "x-forge-sensitive": true },
                    },
                  },
                },
              },
            },
            responses: { "200": { description: "OK" } },
          },
          delete: {
            operationId: "widgets_delete_hidden",
            summary: "Hidden delete endpoint",
            "x-forge-hidden": true,
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
              { name: "widget_id", in: "path", required: true, schema: { type: "string" } },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    };

    const baseOverlay: GatekeeperOverlayDocument = {
      overlay: "test-1.0.0",
      slices: {
        widget: {
          id: "widget",
          title: "Cloudflare Widget",
          boundParams: ["account_id", "widget_id"],
          subresourceFragments: [{ name: "account", param: "account_id" }, { name: "widget", param: "widget_id" }],
          observerStrategy: "per-resource-probe",
          remediation: {
            dashboardPath: "/{account_id}/widgets",
            requiredPermissions: ["Widgets:Edit"],
            enablementSummary: "Enable Widgets in Cloudflare Dashboard.",
            enablementSteps: ["Open Widgets in Cloudflare Dashboard."],
            errorCodes: {},
          },
        },
      },
      operations: {
        "PUT /accounts/{account_id}/widgets/{widget_id}": {
          family: "Widgets",
          slice: "widget",
          methodName: "updateWidget",
          semantics: { access: "write", dataExposure: "none" },
          executionOutcome: {
            claimBeforeApply: false,
            retryableHttpStatuses: [401, 429],
            outcomeUnknownHttpStatuses: [],
            retry5xx: true,
            unknownOnPostDispatchTransportError: false,
            preDispatchRetryableStatuses: [401, 408, 429],
          },
          actionKind: { tag: "widget.update", label: "Update widget" },
          delivery: "continue-with-simulation",
          // Overlay optimistically asks for autoApprovable: true,
          // but upstream x-forge-require-confirmation MUST clamp it to false!
          autoApprovable: true,
          risk: {
            effect: "modify",
            reversibility: "manual",
            blastRadius: "item",
            costImpact: "none",
            permissionChange: false,
            dataExposure: "none",
          },
        },
      },
    };

    const catalog = compileWithForge(syntheticOpenApi, baseOverlay, { forgePackageVersion: "0.4.0-test" });
    expect(catalog.provenance.totalForgeMethods).toBe(2);
    expect(catalog.provenance.totalConfirmationMethods).toBe(1);
    expect(catalog.provenance.totalHiddenMethods).toBe(1);

    const op = catalog.operations["PUT /accounts/{account_id}/widgets/{widget_id}"];
    expect(op).toBeDefined();
    expect(op!.confirmation).toBe("This mutates a production widget.");
    expect(op!.sensitiveFields).toContain("api_secret");
    expect(op!.apiTokenGroups).toEqual(["Widgets Write"]);

    const action = catalog.actions["widget.update"];
    expect(action).toBeDefined();
    expect(action!.forgeRequiresConfirmation).toBe(true);
    expect(action!.clampedByForgeConfirmation).toBe(true);
    expect(action!.autoApprovable).toBe(false);
    expect(action!.delivery).toBe("continue-with-simulation");

    const rendered = renderCompiledCatalogModule(catalog);
    // Pure ASCII required by Workers release bundle validation
    expect([...rendered].every((ch) => ch.charCodeAt(0) <= 0x7f)).toBe(true);

    // Fail-closed x-forge-hidden check: overlaying a hidden operation MUST throw unless quirks.allowHidden is true
    const hiddenOverlay: GatekeeperOverlayDocument = {
      ...baseOverlay,
      operations: {
        "DELETE /accounts/{account_id}/widgets/{widget_id}": {
          family: "Widgets",
          slice: "widget",
          methodName: "deleteWidget",
          semantics: { access: "write", dataExposure: "none" },
          actionKind: { tag: "widget.delete", label: "Delete widget" },
          delivery: "await-decision",
          autoApprovable: false,
          risk: {
            effect: "destructive",
            reversibility: "irreversible",
            blastRadius: "resource",
            costImpact: "none",
            permissionChange: false,
            dataExposure: "none",
          },
        },
      },
    };
    expect(() => compileWithForge(syntheticOpenApi, hiddenOverlay)).toThrow(/x-forge-hidden/);
  });

  it("enforces monotonic policy escalation so runtime logic can never weaken Forge-compiled floors", () => {
    const base = resolveActionPolicyHints("worker.script.delete");
    expect(base.effect).toBe("destructive");
    expect(base.reversibility).toBe("irreversible");

    // Attempt to downgrade via escalation overrides MUST keep the stricter Forge-compiled values
    const attemptedDowngrade = escalatePolicyHints(base, {
      effect: "none",
      reversibility: "automatic",
      blastRadius: "item",
      costImpact: "none",
      permissionChange: false,
      dataExposure: "none",
    });
    expect(attemptedDowngrade).toEqual(base);

    const escalatedAction = resolveActionPolicy("worker.script.delete", {
      autoApprovable: true,
      policyHints: { effect: "none", dataExposure: "public" },
    } as unknown as Parameters<typeof resolveActionPolicy>[1]);
    expect(escalatedAction.autoApprovable).toBe(false);
    expect(escalatedAction.policyHints.effect).toBe("destructive");
    expect(escalatedAction.policyHints.dataExposure).toBe("public");
    // Escalating worker.version.upload with autoApprovable: false clamps autoApprovable to false
    const escalatedUpload = resolveActionPolicy("worker.version.upload", {
      autoApprovable: false,
      policyHints: { effect: "modify", permissionChange: true },
    });
    expect(escalatedUpload.autoApprovable).toBe(false);
    expect(escalatedUpload.policyHints.effect).toBe("modify");
    expect(escalatedUpload.policyHints.permissionChange).toBe(true);
  });

  it("evaluates worker-version-upload dynamic policy and fails closed on unmapped operations", () => {
    const uploadOp = CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"];
    expect(uploadOp).toBeDefined();

    // Code-only upload preserving bindings stays eligible for optional auto-approval
    const codeOnly = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(codeOnly.effectiveAccess).toBe("write");
    expect(codeOnly.autoApprovable).toBe(true);
    expect(codeOnly.delivery).toBe("continue-with-simulation");
    expect(codeOnly.policyHints.permissionChange).toBe(false);
    expect(codeOnly.escalationReason).toBeUndefined();

    // Explicit non-secret bindings escalate to manual review while preserving simulation delivery
    const explicitBindings = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, bindings: [{ name: "APP_KV", type: "kv_namespace", namespace_id: "ns-1" }] },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(explicitBindings.autoApprovable).toBe(false);
    expect(explicitBindings.delivery).toBe("continue-with-simulation");
    expect(explicitBindings.policyHints.permissionChange).toBe(true);
    expect(explicitBindings.escalationReason).toContain("explicit binding");

    // Dropping inherited bindings escalates to manual review + permissionChange
    const dropBindings = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: false },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(dropBindings.autoApprovable).toBe(false);
    expect(dropBindings.delivery).toBe("continue-with-simulation");
    expect(dropBindings.policyHints.effect).toBe("modify");
    expect(dropBindings.policyHints.permissionChange).toBe(true);
    expect(dropBindings.escalationReason).toContain("keepBindings: false");
    // Changing compatibilityDate or compatibilityFlags escalates to manual review
    const compatChange = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, compatibilityDate: "2026-04-01", compatibilityFlags: ["nodejs_compat"] },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(compatChange.autoApprovable).toBe(false);
    expect(compatChange.escalationReason).toContain("compatibility_date");
    expect(compatChange.escalationReason).toContain("compatibility flag");

    // Explicitly clearing compatibilityFlags ([]) also escalates to manual review
    const clearCompatFlags = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, compatibilityFlags: [] },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(clearCompatFlags.autoApprovable).toBe(false);
    expect(clearCompatFlags.escalationReason).toContain("clears compatibility flags");

    // Changing usageModel escalates with costImpact: metered
    const usageChange = evaluateCompiledOperationPolicy(
      uploadOp,
      { keepBindings: true, usageModel: "unbound" },
      CLOUDFLARE_DYNAMIC_EVALUATORS,
    );
    expect(usageChange.autoApprovable).toBe(false);
    expect(usageChange.policyHints.costImpact).toBe("metered");
    expect(usageChange.escalationReason).toContain("usage_model");

    // Unmapped operation MUST fail closed
    const unmapped = evaluateCompiledOperationPolicy(undefined, {}, CLOUDFLARE_DYNAMIC_EVALUATORS);
    expect(unmapped.effectiveAccess).toBe("write");
    expect(unmapped.autoApprovable).toBe(false);
    expect(unmapped.delivery).toBe("await-decision");
    expect(unmapped.policyHints.effect).toBe("destructive");
  });

  it("classifies upstream Worker Script errors deterministically without leaking raw upstream text and validates dashboard URLs", () => {
    const workerSlice = CF_SLICES["worker-script"];
    const accountId = "0123456789abcdef0123456789abcdef";

    const missingPerm = classifyCloudflareUpstreamError({
      status: 403,
      method: "POST",
      path: `/accounts/${accountId}/workers/scripts/edge/versions`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10023, message: "SECRET_RAW_CANARY" }] },
    });
    expect(missingPerm.kind).toBe("missing_permission");
    expect(missingPerm.action).toBe("reconnect_token");
    expect(missingPerm.confidence).toBe("exact-code");
    expect(missingPerm.summary).not.toContain("SECRET_RAW_CANARY");
    expect(missingPerm.dashboardUrl).toBe(`https://dash.cloudflare.com/${accountId}/workers-and-pages`);

    const quotaExceeded = classifyCloudflareUpstreamError({
      status: 400,
      method: "POST",
      path: `/accounts/${accountId}/workers/scripts/edge/versions`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10037, message: "Max scripts reached" }] },
    });
    expect(quotaExceeded.kind).toBe("quota_exceeded");
    expect(quotaExceeded.action).toBe("open_dashboard");
    expect(quotaExceeded.dashboardUrl).toBe(`https://dash.cloudflare.com/${accountId}/workers-and-pages`);

    const notFound = classifyCloudflareUpstreamError({
      status: 404,
      method: "GET",
      path: `/accounts/${accountId}/workers/scripts/missing/settings`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "missing" },
      body: { success: false, errors: [{ code: 10007, message: "Script not found" }] },
    });
    expect(notFound.kind).toBe("resource_not_found");
    expect(notFound.action).toBe("check_input");
    const undeployedVersion = classifyCloudflareUpstreamError({
      status: 400,
      method: "PUT",
      path: `/accounts/${accountId}/workers/scripts/edge/secrets`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10215, message: "SECRET_RAW_CANARY" }] },
    });
    expect(undeployedVersion.kind).toBe("invalid_request");
    expect(undeployedVersion.confidence).toBe("exact-code");
    expect(undeployedVersion.action).toBe("check_input");
    expect(undeployedVersion.summary).toContain("10215");
    expect(undeployedVersion.summary).not.toContain("SECRET_RAW_CANARY");
    expect(undeployedVersion.dashboardUrl).toBe(`https://dash.cloudflare.com/${accountId}/workers-and-pages`);

    const syntaxError = classifyCloudflareUpstreamError({
      status: 400,
      method: "POST",
      path: `/accounts/${accountId}/workers/scripts/edge/versions`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10021, message: "SECRET_SYNTAX_CANARY: Unexpected token" }] },
    });
    expect(syntaxError.kind).toBe("invalid_request");
    expect(syntaxError.confidence).toBe("exact-code");
    expect(syntaxError.action).toBe("check_input");
    expect(syntaxError.summary).toContain("10021");
    expect(syntaxError.summary).not.toContain("SECRET_SYNTAX_CANARY");

    const versionNotFound = classifyCloudflareUpstreamError({
      status: 404,
      method: "GET",
      path: `/accounts/${accountId}/workers/scripts/edge/versions/missing-ver`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 100146, message: "SECRET_VER_CANARY: version missing" }] },
    });
    expect(versionNotFound.kind).toBe("resource_not_found");
    expect(versionNotFound.confidence).toBe("exact-code");
    expect(versionNotFound.action).toBe("check_input");
    expect(versionNotFound.summary).toContain("100146");
    expect(versionNotFound.summary).not.toContain("SECRET_VER_CANARY");

    const secretNotFound = classifyCloudflareUpstreamError({
      status: 404,
      method: "DELETE",
      path: `/accounts/${accountId}/workers/scripts/edge/secrets/MISSING`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10056, message: "SECRET_MISSING_CANARY: secret not found" }] },
    });
    expect(secretNotFound.kind).toBe("resource_not_found");
    expect(secretNotFound.confidence).toBe("exact-code");
    expect(secretNotFound.action).toBe("check_input");
    expect(secretNotFound.summary).toContain("10056");
    expect(secretNotFound.summary).not.toContain("SECRET_MISSING_CANARY");

    const invalidDeployment = classifyCloudflareUpstreamError({
      status: 400,
      method: "POST",
      path: `/accounts/${accountId}/workers/scripts/edge/deployments`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10210, message: "SECRET_DEPLOY_CANARY: invalid version_id" }] },
    });
    expect(invalidDeployment.kind).toBe("invalid_request");
    expect(invalidDeployment.confidence).toBe("exact-code");
    expect(invalidDeployment.action).toBe("check_input");
    expect(invalidDeployment.summary).toContain("10210");
    expect(invalidDeployment.summary).not.toContain("SECRET_DEPLOY_CANARY");

    const conflictError = classifyCloudflareUpstreamError({
      status: 409,
      method: "POST",
      path: `/accounts/${accountId}/workers/workers`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10040, message: "SECRET_CONFLICT_CANARY: already exists" }] },
    });
    expect(conflictError.kind).toBe("invalid_request");
    expect(conflictError.confidence).toBe("exact-code");
    expect(conflictError.summary).toContain("10040");
    expect(conflictError.summary).not.toContain("SECRET_CONFLICT_CANARY");

    const previewLengthError = classifyCloudflareUpstreamError({
      status: 400,
      method: "POST",
      path: `/accounts/${accountId}/workers/workers`,
      slice: workerSlice,
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 100315, message: "SECRET_PREVIEW_CANARY: >54 chars" }] },
    });
    expect(previewLengthError.kind).toBe("invalid_request");
    expect(previewLengthError.confidence).toBe("exact-code");
    expect(previewLengthError.summary).toContain("100315");
    expect(previewLengthError.summary).not.toContain("SECRET_PREVIEW_CANARY");

    const ambiguous = classifyCloudflareUpstreamError({
      status: 403,
      method: "GET",
      path: "/accounts/{accountId}/workers/scripts/edge/settings",
      boundValues: { account_id: accountId, script_name: "edge" },
      body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
    });
    expect(ambiguous.kind).toBe("missing_permission");

    // Dashboard URL sanitizer rejects non-32-hex account_id and traversal
    expect(buildSafeDashboardUrl("/{account_id}/workers-and-pages", { account_id: "../evil" }))
      .toBe("https://dash.cloudflare.com/");
    expect(buildSafeDashboardUrl("/{account_id}/workers-and-pages", { account_id: accountId }))
      .toBe(`https://dash.cloudflare.com/${accountId}/workers-and-pages`);
  });

  it("models coarse vs per-Worker DualScopeSpec (oauthAnyOf) and upstream code 10104 remediation", () => {
    const accountObsDual = CF_SLICES["account-observability"]!.dualScope!;
    const workerObs = CF_SLICES["worker-observability"]!;
    const workerObsDual = workerObs.dualScope!;
    const workerScriptDual = CF_SLICES["worker-script"]!.dualScope!;

    expect(workerObsDual.supportsResourceScopedGrants).toBe(true);
    expect(workerScriptDual.supportsResourceScopedGrants).toBe(true);

    // Account-wide observability requires workers-observability.read; per-Worker metadata_read alone is not enough.
    expect(satisfiesDualScopeOAuth(accountObsDual, ["workers-observability.read"])).toBe(true);
    expect(satisfiesDualScopeOAuth(accountObsDual, ["workers-scripts.metadata_read"])).toBe(false);

    // Per-Worker observability requires both workers-observability.read and workers-scripts.metadata_read.
    expect(
      satisfiesDualScopeOAuth(workerObsDual, [
        "workers-observability.read",
        "workers-scripts.metadata_read",
      ]),
    ).toBe(true);
    expect(satisfiesDualScopeOAuth(workerObsDual, ["workers-observability.read"])).toBe(false);
    expect(satisfiesDualScopeOAuth(workerObsDual, ["workers-scripts.metadata_read"])).toBe(false);
    expect(satisfiesDualScopeOAuth(workerObsDual, ["user-details.read"])).toBe(false);

    // Worker script deploy accepts either Editor (metadata_read + edit) or Admin (+ workers-scripts.admin).
    expect(
      satisfiesDualScopeOAuth(workerScriptDual, [
        "workers-scripts.metadata_read",
        "workers-scripts.edit",
      ]),
    ).toBe(true);
    expect(
      satisfiesDualScopeOAuth(workerScriptDual, [
        "workers-scripts.metadata_read",
        "workers-scripts.edit",
        "workers-scripts.admin",
      ]),
    ).toBe(true);
    expect(satisfiesDualScopeOAuth(workerScriptDual, ["workers-scripts.metadata_read"])).toBe(
      false,
    );

    // Upstream wobs/vega code 10104 maps deterministically to missing_permission -> reconnect_token without leaking raw text.
    const accountId = "0123456789abcdef0123456789abcdef";
    const code10104 = classifyCloudflareUpstreamError({
      status: 403,
      method: "POST",
      path: `/accounts/${accountId}/workers/observability/telemetry/query`,
      slice: workerObs,
      boundValues: { account_id: accountId, worker_name: "edge-api" },
      body: {
        success: false,
        errors: [{ code: 10104, message: "SECRET_10104_CANARY: missing permission" }],
      },
    });
    expect(code10104.kind).toBe("missing_permission");
    expect(code10104.action).toBe("reconnect_token");
    expect(code10104.confidence).toBe("exact-code");
    expect(code10104.matchedCode).toBe(10104);
    expect(code10104.summary).toContain("10104");
    expect(code10104.summary).not.toContain("SECRET_10104_CANARY");
    expect(code10104.steps.join(" ")).toContain("Workers Scripts Metadata Read");
    expect(code10104.dashboardUrl).toBe(
      `https://dash.cloudflare.com/${accountId}/workers/services/view/edge-api/production/observability`,
    );
  });

  it("compiles and validates declarative stateMapping metadata across Worker mutations", () => {
    const uploadOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/versions"];
    expect(uploadOp?.stateMapping).toMatchObject({
      fetch: [
        "GET /accounts/{account_id}/workers/scripts/{script_name}/settings",
        "GET /accounts/{account_id}/workers/scripts/{script_name}/secrets",
      ],
      patch: "uploadVersion",
      provisionalId: {
        prefix: "prov:ver:",
        resultField: "provisionalVersionId",
        responsePath: "result.id",
      },
      staleDiffGuard: true,
      fullReplaceProjection: {
        autoCarryFields: [
          "cache_options",
          "compatibility_date",
          "compatibility_flags",
          "limits",
          "placement",
          "usage_model",
        ],
        managedFields: [
          "annotations",
          "bindings",
          "keep_bindings",
          "main_module",
          "modules",
          "package_dependencies",
        ],
        ignoredReadFields: [
          "exports_reconciliation",
          "logpush",
          "observability",
          "tags",
          "tail_consumers",
        ],
        unreadableWriteFields: ["assets", "containers", "exports", "migrations"],
      },
    });

    const deployOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/scripts/{script_name}/deployments"];
    expect(deployOp?.stateMapping?.dependsOn).toEqual(["versions[].versionId"]);
    expect(deployOp?.stateMapping?.staleDiffGuard).toBe(true);
    expect(CF_ACTIONS["worker.deployment.rollback"]?.stateMapping?.patch).toBe(
      "rollbackDeployment",
    );
    expect(CF_ACTIONS["worker.deployment.rollback"]?.stateMapping?.dependsOn).toEqual([]);
    expect(CF_ACTIONS["worker.secret.delete"]?.stateMapping?.patch).toBe("deleteSecret");
    expect(CF_ACTIONS["worker.script.delete"]?.stateMapping?.patch).toBe("deleteScript");

    // Invalid stateMapping.fetch referencing a non-existent operation must fail closed at compile time
    const badOverlay: GatekeeperOverlayDocument = {
      overlay: "bad-state-mapping",
      slices: {
        widget: {
          id: "widget",
          title: "Widget",
          boundParams: ["account_id", "widget_id"],
          subresourceFragments: [
            { name: "account", param: "account_id" },
            { name: "widget", param: "widget_id" },
          ],
          observerStrategy: "per-resource-probe",
          remediation: {
            dashboardPath: "/{account_id}/widgets/{widget_id}",
            requiredPermissions: ["Widgets:Edit"],
            enablementSummary: "Enable Widgets",
            enablementSteps: ["Open Widgets"],
            errorCodes: {},
          },
        },
      },
      operations: {
        "PUT /accounts/{account_id}/widgets/{widget_id}": {
          family: "Widgets",
          slice: "widget",
          methodName: "updateWidget",
          semantics: { access: "write", dataExposure: "none" },
          actionKind: { tag: "widget.update", label: "Update widget" },
          delivery: "await-decision",
          autoApprovable: false,
          risk: {
            effect: "modify",
            reversibility: "manual",
            blastRadius: "item",
            costImpact: "none",
            permissionChange: false,
            dataExposure: "none",
          },
          executionOutcome: {
            claimBeforeApply: false,
            retryableHttpStatuses: [401, 429],
            outcomeUnknownHttpStatuses: [],
            retry5xx: true,
            unknownOnPostDispatchTransportError: false,
            preDispatchRetryableStatuses: [401, 408, 429],
          },
          stateMapping: {
            fetch: ["GET /accounts/{account_id}/widgets/{widget_id}/missing"],
            patch: "updateWidget",
          },
        },
      },
    };
    const syntheticOpenApi = {
      openapi: "3.0.3",
      info: { title: "Synthetic", version: "1.0.0" },
      paths: {
        "/accounts/{account_id}/widgets/{widget_id}": {
          put: {
            operationId: "widgets_update",
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
              { name: "widget_id", in: "path", required: true, schema: { type: "string" } },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    };
    expect(() => compileWithForge(syntheticOpenApi, badOverlay)).toThrow(
      /stateMapping\.fetch references unknown overlaid operation/,
    );
  });

  it("compiles and validates declarative confinement metadata across observability endpoints", () => {
    const queryOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/observability/telemetry/query"];
    const keysOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/observability/telemetry/keys"];
    const valuesOp =
      CF_OPERATIONS["POST /accounts/{account_id}/workers/observability/telemetry/values"];

    expect(queryOp?.confinement).toEqual({
      scopeField: "$metadata.service",
      boundParam: "worker_name",
      tokenScopeCoarserThanBoundResource: true,
      filterBounds: { maxDepth: 3, maxNodes: 100 },
      fieldAliases: [{ stripPrefix: "source." }],
      filterUnreliable: false,
      postFilter: {
        rowField: "$metadata.service",
        dropPoisonedCount: true,
        logEvent: "observability.scope_filter.ignored",
      },
      modePolicies: {
        traces: "reject-when-scoped",
        calculations: "filter-only-unverifiable",
      },
      redactFilterErrors: true,
    });
    expect(keysOp?.confinement?.filterUnreliable).toBe(true);
    expect(keysOp?.confinement?.fallbackOperation).toBe(queryOp?.key);
    expect(valuesOp?.confinement?.filterUnreliable).toBe(true);
    expect(valuesOp?.confinement?.fallbackOperation).toBe(queryOp?.key);

    const syntheticOpenApi = {
      openapi: "3.0.3",
      info: { title: "Synthetic Confinement", version: "1.0.0" },
      paths: {
        "/accounts/{account_id}/telemetry/keys": {
          post: {
            operationId: "telemetry_keys",
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
        "/accounts/{account_id}/telemetry/values": {
          post: {
            operationId: "telemetry_values",
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
        "/accounts/{account_id}/telemetry/mutate": {
          post: {
            operationId: "telemetry_mutate",
            parameters: [
              { name: "account_id", in: "path", required: true, schema: { type: "string" } },
            ],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    };

    const baseConfinement = {
      scopeField: "$metadata.service",
      boundParam: "worker_name",
      tokenScopeCoarserThanBoundResource: true,
      filterBounds: { maxDepth: 3, maxNodes: 100 },
      fieldAliases: [{ stripPrefix: "source." }],
      postFilter: {
        rowField: "$metadata.service",
        dropPoisonedCount: true,
        logEvent: "observability.scope_filter.ignored",
      },
      modePolicies: { traces: "reject-when-scoped" as const },
      redactFilterErrors: true,
    };

    const makeOverlay = (
      keysConfinement: NonNullable<
        GatekeeperOverlayDocument["operations"][string]["confinement"]
      >,
    ): GatekeeperOverlayDocument => ({
      overlay: "bad-confinement",
      slices: {
        obs: {
          id: "obs",
          title: "Obs",
          boundParams: ["account_id"],
          subresourceFragments: [{ name: "account", param: "account_id" }],
          observerStrategy: "account-or-role-check",
          remediation: {
            dashboardPath: "/{account_id}/obs",
            requiredPermissions: ["Obs:Read"],
            enablementSummary: "Enable Obs",
            enablementSteps: ["Open Obs"],
            errorCodes: {},
          },
        },
      },
      operations: {
        "POST /accounts/{account_id}/telemetry/keys": {
          family: "Obs",
          slice: "obs",
          methodName: "listKeys",
          semantics: { access: "read", dataExposure: "metadata" },
          confinement: keysConfinement,
        },
        "POST /accounts/{account_id}/telemetry/values": {
          family: "Obs",
          slice: "obs",
          methodName: "listValues",
          semantics: { access: "read", dataExposure: "metadata" },
          confinement: {
            ...baseConfinement,
            filterUnreliable: true,
            fallbackOperation: "POST /accounts/{account_id}/telemetry/keys",
          },
        },
        "POST /accounts/{account_id}/telemetry/mutate": {
          family: "Obs",
          slice: "obs",
          methodName: "mutate",
          semantics: { access: "write", dataExposure: "none" },
          actionKind: { tag: "obs.mutate", label: "Mutate" },
          delivery: "await-decision",
          autoApprovable: false,
          risk: {
            effect: "modify",
            reversibility: "manual",
            blastRadius: "account",
            costImpact: "none",
            permissionChange: false,
            dataExposure: "none",
          },
        },
      },
    });

    // 1. filterUnreliable: true without fallbackOperation
    expect(() =>
      compileWithForge(
        syntheticOpenApi,
        makeOverlay({
          ...baseConfinement,
          filterUnreliable: true,
        }),
      ),
    ).toThrow(/declares confinement\.filterUnreliable=true without a fallbackOperation/);

    // 2. fallbackOperation referencing unknown operation
    expect(() =>
      compileWithForge(
        syntheticOpenApi,
        makeOverlay({
          ...baseConfinement,
          filterUnreliable: true,
          fallbackOperation: "POST /accounts/{account_id}/telemetry/missing",
        }),
      ),
    ).toThrow(/confinement\.fallbackOperation references unknown overlaid operation/);

    // 3. fallbackOperation referencing a non-read (write) operation
    expect(() =>
      compileWithForge(
        syntheticOpenApi,
        makeOverlay({
          ...baseConfinement,
          filterUnreliable: true,
          fallbackOperation: "POST /accounts/{account_id}/telemetry/mutate",
        }),
      ),
    ).toThrow(/confinement\.fallbackOperation .* must be a read operation/);

    // 4. fallbackOperation referencing another filterUnreliable operation
    expect(() =>
      compileWithForge(
        syntheticOpenApi,
        makeOverlay({
          ...baseConfinement,
          filterUnreliable: true,
          fallbackOperation: "POST /accounts/{account_id}/telemetry/values",
        }),
      ),
    ).toThrow(/cannot point to another filterUnreliable operation/);

    // 5. Invalid filterBounds
    expect(() =>
      compileWithForge(
        syntheticOpenApi,
        makeOverlay({
          ...baseConfinement,
          filterBounds: { maxDepth: 0, maxNodes: 100 },
          filterUnreliable: false,
        }),
      ),
    ).toThrow(/filterBounds\.maxDepth must be a positive integer/);
  });

  it("keeps worker-version-upload auto-approvable when echoing unchanged runtime settings against live state", () => {
    const evaluator = CLOUDFLARE_DYNAMIC_EVALUATORS["worker-version-upload"]!;

    const unchangedEcho = evaluator({
      keepBindings: true,
      compatibilityDate: "2026-01-01",
      compatibilityFlags: ["nodejs_compat"],
      usageModel: "standard",
      settings: { placement: null, limits: { cpu_ms: 50 } },
      liveRuntimeKnown: true,
      runtimeChangedKeys: [],
      clearedRuntimeKeys: [],
    });
    expect(unchangedEcho).toEqual({});

    const changedLimits = evaluator({
      keepBindings: true,
      compatibilityDate: "2026-01-01",
      settings: { limits: { cpu_ms: 100 } },
      liveRuntimeKnown: true,
      runtimeChangedKeys: ["limits"],
      clearedRuntimeKeys: [],
    });
    expect(changedLimits?.forbidAutoApprove).toBe(true);
    expect(changedLimits?.reason).toContain("changes limits");
    expect(changedLimits?.reason).not.toContain("changes compatibility_date");

    const clearedPlacement = evaluator({
      keepBindings: true,
      settings: { placement: null },
      liveRuntimeKnown: true,
      runtimeChangedKeys: ["placement"],
      clearedRuntimeKeys: ["placement"],
    });
    expect(clearedPlacement?.forbidAutoApprove).toBe(true);
    expect(clearedPlacement?.reason).toContain("clears placement");

    const clearedFlags = evaluator({
      keepBindings: true,
      compatibilityFlags: [],
      liveRuntimeKnown: true,
      runtimeChangedKeys: ["compatibility_flags"],
      clearedRuntimeKeys: ["compatibility_flags"],
    });
    expect(clearedFlags?.forbidAutoApprove).toBe(true);
    expect(clearedFlags?.reason).toContain("clears compatibility flags");

    const replaceZeroInherited = evaluator({
      keepBindings: false,
      bindings: [{ name: "STAGE", type: "plain_text" }],
      liveRuntimeKnown: true,
      removedInheritedBindingCount: 0,
    });
    expect(replaceZeroInherited?.forbidAutoApprove).toBe(true);
    expect(replaceZeroInherited?.reason).toContain("replaces Worker binding table (keepBindings: false)");
    expect(replaceZeroInherited?.reason).not.toContain("drops");

    const dropInherited = evaluator({
      keepBindings: false,
      bindings: [{ name: "STAGE", type: "plain_text" }],
      liveRuntimeKnown: true,
      removedInheritedBindingCount: 2,
    });
    expect(dropInherited?.forbidAutoApprove).toBe(true);
    expect(dropInherited?.reason).toContain("drops 2 inherited Worker binding(s) (keepBindings: false)");
  });
});
