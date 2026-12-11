import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { ALL_CLOUDFLARE_RESOURCES } from "../../src/resources.js";

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const SCRIPT_NAME = "billing-worker";
const WORKER_NAME = "edge-api";

const hooks = env.TEST_HOOKS.getByName("prod-platform");

async function seedOAuthUser(
  label: string,
  scopes: string[] = [
    "offline_access",
    "workers-observability.read",
    "workers-scripts.metadata_read",
    "workers-scripts.edit",
  ],
): Promise<string> {
  const id = env.USER_ACCOUNT.idFromName(`prod-${label}`);
  await runInDurableObject(env.USER_ACCOUNT.get(id), async (_account, state) => {
    state.storage.kv.put("refreshToken", "refresh-prod");
    state.storage.kv.put("accessToken", {
      token: "oauth-prod-token",
      expires: Date.now() + 3_600_000,
    });
    state.storage.kv.put("grantedScopes", scopes);
    state.storage.kv.put("identity", {
      id: `cf-user-${label}`,
      email: "dev@example.com",
      displayName: "dev@example.com",
    });
  });
  return id.toString();
}

describe("Production Cloudflare Gatekeeper DOs (workerd)", () => {
  it("routes all 3 resource URLs through getGatekeeperClassFor with valid types, describe, and fail-closed observer verification", async () => {
    const userObjectId = await seedOAuthUser("inspect-all");
    const res = await hooks.inspectAllProductionGatekeepers(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
      workerName: WORKER_NAME,
    });

    expect(res.entries).toHaveLength(ALL_CLOUDFLARE_RESOURCES.length);
    expect(res.entries.map((e) => e.resourceId)).toEqual(ALL_CLOUDFLARE_RESOURCES.map((r) => r.id));

    for (let i = 0; i < res.entries.length; i++) {
      const entry = res.entries[i]!;
      expect(entry.describedUrl, entry.resourceId).toBe(entry.url);
      expect(entry.title.length, entry.resourceId).toBeGreaterThan(0);
      expect(entry.suggestedBindingName.length, entry.resourceId).toBeGreaterThan(0);
      expect(entry.typesLength, entry.resourceId).toBeGreaterThan(100);
      if (i >= 2) {
        expect(entry.historicalCount, entry.resourceId).toBe(0);
        expect(entry.observerAllowed, entry.resourceId).toEqual(["alice"]);
        expect(entry.observerError, entry.resourceId).toContain("HTTP 503");
      }
    }

    const autoByResource = Object.fromEntries(
      res.entries.map((e) => [e.resourceId, e.autoApprovableTags]),
    );
    expect(autoByResource).toEqual({
      "account-observability": [],
      "worker-observability": [],
      "worker-script": ["worker.version.upload"],
    });
  });

  it("starts all 3 resource configurators and lists accounts using Cloudflare OAuth", async () => {
    const userObjectId = await seedOAuthUser("configurators");
    const res = await hooks.inspectAllConfigurators(userObjectId, ACCOUNT_ID);
    expect(res.frames).toHaveLength(ALL_CLOUDFLARE_RESOURCES.length);
    expect(res.frames.map((f) => f.id)).toEqual(ALL_CLOUDFLARE_RESOURCES.map((r) => r.id));
    for (const frame of res.frames) {
      expect(frame.htmlLength, frame.id).toBeGreaterThan(200);
      expect(frame.accountsCount, frame.id).toBe(1);
    }
  });

  it("elevates Cloudflare OAuth scopes incrementally from Observability to Workers Deploy via staged commitReconnect", async () => {
    const seededOAuthUserObjectId = await seedOAuthUser("oauth-elevate", [
      "offline_access",
      "workers-observability.read",
    ]);

    const res = await hooks.runOAuthScopeElevationScenario("v1", seededOAuthUserObjectId);

    // Legacy workers-observability.read-only grant covers account observability (1),
    // while elevating to worker-script adds workers-scripts.metadata_read + edit and unlocks all 3.
    expect(res.grantedBeforeCount).toBe(1);
    expect(res.observabilityEnsureUrlBefore).toBeNull();
    expect(res.workerEnsureUrlBefore).not.toBeNull();
    expect(res.requestedScopes).toContain("workers-observability.read");
    expect(res.requestedScopes).toContain("workers-scripts.metadata_read");
    expect(res.requestedScopes).toContain("workers-scripts.edit");
    expect(res.grantedAfterCount).toBe(3);
    expect(res.workerEnsureUrlAfter).toBeNull();
  });

  it("executes Workers Deploy reads, Forge dynamic upload escalation, multipart upload, canary deploy, rollback, and redacted secrets end-to-end", async () => {
    const userObjectId = await seedOAuthUser("workers-deploy-e2e");
    const res = await hooks.runWorkersDeployScenario(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
    });

    // Read surface + canonical subresource observation
    expect(res.scriptContentFormat).toBe("multipart");
    expect(res.scriptContentModuleCount).toBe(2);
    expect(res.scriptContentTotalBytes).toBeGreaterThan(0);
    expect(res.scriptContentModules).toEqual([
      expect.objectContaining({
        filename: "index.js",
        contentType: "application/javascript+module",
        isBinary: false,
        content: 'export default { fetch() { return new Response("live"); } };',
      }),
      expect.objectContaining({
        filename: "helper.wasm",
        contentType: "application/wasm",
        sizeBytes: 4,
        isBinary: true,
      }),
    ]);
    expect(res.scriptContentModules[1]?.content).toBeUndefined();
    expect(res.scriptContentObservationDescription).toContain("2 module(s)");
    expect(res.scriptContentObservationDescription).not.toContain('new Response("live")');
    expect(res.settingsCompatibilityDate).toBe("2026-01-15");
    expect(res.settingsBindingCount).toBe(2);
    expect(res.subdomainEnabled).toBe(true);
    expect(res.subdomainPreviewsEnabled).toBe(true);
    expect(res.versionsCount).toBe(1);
    expect(res.versionDetailHandlers).toEqual(["fetch"]);
    expect(res.deploymentsCount).toBe(1);
    expect(res.secretsCount).toBe(1);
    expect(res.readObservationSubresources.length).toBe(7);
    expect(new Set(res.readObservationSubresources)).toEqual(
      new Set([`account/${ACCOUNT_ID}/worker/${SCRIPT_NAME}`]),
    );

    // Forge dynamic evaluator: code-only upload stays auto-approvable & preserves inherited bindings + runtime settings in multipart metadata
    expect(res.codeOnlyUploadTag).toBe("worker.version.upload");
    expect(res.codeOnlyUploadAutoApprovable).toBe(true);
    expect(res.codeOnlyUploadAwaitDecision).toBe(false);
    expect(res.uploadedMetadataKeepBindings).toEqual(
      expect.arrayContaining(["secret_text", "secret_key", "plain_text", "json", "kv_namespace"]),
    );
    expect(res.uploadedMetadataCompatibilityDate).toBe("2026-01-15");
    expect(res.uploadedMetadataCompatibilityFlags).toEqual(["nodejs_compat"]);
    expect(res.uploadedMetadataUsageModel).toBe("standard");
    expect(res.settingsRuntimeSettings).toEqual({
      limits: { cpu_ms: 50 },
      placement: { mode: "smart" },
    });
    expect(res.settingsUnmodeledLiveFields).toBeUndefined();
    expect(res.uploadedMetadataPlacement).toEqual({ mode: "smart" });
    expect(res.uploadedMetadataLimits).toEqual({ cpu_ms: 50 });
    expect(res.uploadedModuleText).toContain("new Response('v3-clear')");

    // Forge dynamic evaluator: dropping bindings or changing compatibility_date escalates to manual review
    expect(res.configChangeUploadTag).toBe("worker.version.upload_config");
    expect(res.configChangeUploadAutoApprovable).toBe(false);
    expect(res.configChangeDescription).toContain("keepBindings: false");
    expect(res.configChangeDescription).toContain("compatibility_date");

    // Explicit compatibilityFlags: [] clears flags and escalates to manual review
    expect(res.clearFlagsUploadTag).toBe("worker.version.upload_config");
    expect(res.clearFlagsUploadAutoApprovable).toBe(false);
    expect(res.clearFlagsMetadataCompatibilityFlags).toEqual([]);

    // Canary split deploy + validation (sum != 100 and 0% split)
    expect(res.invalidSplitError).toContain("sum to 100");
    expect(res.zeroSplitError).toContain("greater than 0");
    expect(res.deployAutoApprovable).toBe(false);
    expect(JSON.parse(res.deploySubmittedBody ?? "null")).toEqual({
      strategy: "percentage",
      versions: [
        { version_id: "ver-0001-existing", percentage: 80 },
        { version_id: "ver-0002-uploaded", percentage: 20 },
      ],
      annotations: { "workers/message": "20% canary rollout" },
    });

    // Rollback to 100% previous version
    expect(res.rollbackAutoApprovable).toBe(false);
    expect(JSON.parse(res.rollbackSubmittedBody ?? "null")).toEqual({
      strategy: "percentage",
      versions: [{ version_id: "ver-0001-existing", percentage: 100 }],
      annotations: { "workers/message": "revert canary" },
    });

    // Secret redaction & Forge-clamped destructive actions
    expect(res.putSecretAutoApprovable).toBe(false);
    expect(res.putSecretLeaked).toBe(false);
    expect(res.deleteSecretAutoApprovable).toBe(false);
    expect(res.deleteScriptAutoApprovable).toBe(false);
  });

  it("reads single-file JS and 0-version empty script content via getScriptContent while enforcing observer access and redacting source from observation descriptions", async () => {
    const userObjectId = await seedOAuthUser("workers-get-script-content");
    const res = await hooks.runGetScriptContentScenario(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
    });

    expect(res.singleFileFormat).toBe("javascript");
    expect(res.singleFileContent).toContain("addEventListener('fetch'");
    expect(res.emptyFormat).toBe("empty");
    expect(res.emptyTotalBytes).toBe(0);
    expect(res.emptyModulesCount).toBe(0);
    expect(res.observerRejected).toBe(true);
    expect(res.observerError).toContain("Observer access denied");
    expect(res.observationLeakedSource).toBe(false);
  });

  it("fails closed in CloudflareVerifier.canAccessSubresources when collaborator token refresh fails transiently", async () => {
    const id = env.USER_ACCOUNT.idFromName("prod-verifier-refresh-fail");
    await runInDurableObject(env.USER_ACCOUNT.get(id), async (_account, state) => {
      state.storage.kv.put("refreshToken", "refresh-expired-access");
      state.storage.kv.put("accessToken", { token: "old-access", expires: Date.now() - 10_000 });
      state.storage.kv.put("grantedScopes", ["offline_access", "workers-scripts.metadata_read"]);
    });

    const res = await hooks.testVerifierRefreshFailure(id.toString(), [
      `account/${ACCOUNT_ID}/worker/${SCRIPT_NAME}`,
    ]);
    expect(res.threw).toBe(true);
    expect(res.errorMessage).toMatch(/503|token/i);
  });

  it("bounds uploadVersion approval card preview size, omits dead return fields, and enforces claimBeforeApply", async () => {
    const userObjectId = await seedOAuthUser("large-upload-claim");
    const res = await hooks.runLargeUploadAndReturnShapeCheck(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
    });
    expect(res.uploadReturnKeys).toEqual(["provisionalVersionId", "scriptName"]);
    expect(res.serializedDescBytes).toBeLessThanOrEqual(28 * 1024);
    expect(res.descriptionIsComplete).toBe(false);
    expect(res.fileFieldsCount).toBe(2);
    expect(res.verbatimFieldsCount).toBe(1);
    expect(res.hasByteSummary).toBe(true);
    expect(res.doubleApplyError).not.toBe("");
    expect(res.uploadCalls).toBe(1);
  });

  it("supports creatable worker-script end-to-end (createResource, creation configurator, pending state, applyCreation, post-bind upload & delete)", async () => {
    const adminScopes = [
      "offline_access",
      "workers-scripts.metadata_read",
      "workers-scripts.edit",
      "workers-scripts.admin",
    ];
    const deployUserId = await seedOAuthUser("create-admin-user", adminScopes);
    const otherDeployUserId = await seedOAuthUser("create-other-admin-user", adminScopes);
    const editorOnlyUserId = await seedOAuthUser("create-editor-only-user", [
      "offline_access",
      "workers-scripts.metadata_read",
      "workers-scripts.edit",
    ]);
    const obsOnlyUserId = await seedOAuthUser("create-obs-only-user", [
      "offline_access",
      "workers-observability.read",
    ]);
    const otherAccountId = "fedcba9876543210fedcba9876543210";
    const newScriptName = "brand-new-worker";

    const res = await hooks.runWorkerCreationScenario(
      deployUserId,
      otherDeployUserId,
      editorOnlyUserId,
      obsOnlyUserId,
      { accountId: ACCOUNT_ID, otherAccountId, scriptName: newScriptName },
    );
    expect(res.invalidNameError).toMatch(/lowercase/i);
    expect(res.unsupportedTypeError).toMatch(/Unsupported creatable/i);
    expect(res.creationConfigHtmlLength).toBeGreaterThan(100);
    expect(res.creationConfigAccountsCount).toBe(1);
    expect(res.adminUserHasAdminAccess).toBe(true);
    expect(res.editorUserHasAdminAccess).toBe(false);
    expect(res.editorElevationUrlReturned).toBe(true);
    expect(res.adminElevationNoop).toBe(true);
    expect(res.adminPublicGrantedPatterns).toEqual([
      "https://dash.cloudflare.com/:accountId/workers/services/view/:scriptName",
    ]);
    expect(res.oauthInvalidScopeHintPresent).toBe(true);
    expect(res.unsupportedCreationConfigError).toMatch(/Unsupported Cloudflare creation configurator/i);
    expect(res.creationAutoApprovable).toBe(false);
    expect(res.creationImplementsRevert).toBe(false);
    expect(res.pendingUrl).toBe("https://dash.cloudflare.com/workers-and-pages");
    expect(res.pendingSnippet).toContain(newScriptName);
    expect(res.pendingReadError).toMatch(/has not been created yet/i);
    expect(res.pendingApplyError).toMatch(/has not been created yet/i);
    expect(res.pendingObserverAllowed).toEqual([]);
    expect(res.queuedUploadAutoApprovable).toBe(true);
    expect(res.queuedUploadMentionsPendingAccount).toBe(true);
    expect(res.missingConfigError).toMatch(/Choose a Cloudflare account/i);
    expect(res.missingScopeError).toMatch(/does not have Workers Admin permission/i);
    expect(res.editorOnlyScopeError).toMatch(/requires Workers Admin permission \(workers-scripts\.admin\)/i);
    expect(res.conflictError).toMatch(/already exists in account/i);
    expect(res.transientCreateError).toMatch(/500|Temporary upstream failure/i);
    expect(res.createApiCallCount).toBe(2);
    expect(res.maxConcurrentCreates).toBe(1);
    expect(res.createdBody).toEqual({ name: newScriptName, observability: { enabled: true } });
    expect(res.concurrentUrlsMatch).toBe(true);
    expect(res.boundResourceUrl).toBe(
      `https://dash.cloudflare.com/${ACCOUNT_ID}/workers/services/view/${newScriptName}`,
    );
    expect(res.idempotentRetryMatched).toBe(true);
    expect(res.differentApproverError).toMatch(/another Cloudflare connection/i);
    expect(res.differentAccountError).toMatch(/already created in Cloudflare account/i);
    expect(res.boundDescribeUrl).toBe(
      `https://dash.cloudflare.com/${ACCOUNT_ID}/workers/services/view/${newScriptName}`,
    );
    expect(res.zeroVersionObserverAllowed).toEqual(["obs-1"]);
    expect(res.zeroVersionSettingsOk).toBe(true);
    expect(res.zeroVersionSubdomainOk).toBe(true);
    expect(res.zeroVersionEmptyListsOk).toBe(true);
    expect(res.deleteWorkerResourceCalls).toBe(1);
    expect(res.uploadCallsAfterBind).toBe(1);
    expect(res.deleteCallsAfterBind).toBe(1);
  });

  it("preserves partial existing OAuth scopes when ensureResources expands access", async () => {
    const partialUserId = await seedOAuthUser("partial-admin-user", [
      "offline_access",
      "workers-observability.read",
      "workers-scripts.admin",
    ]);
    const res = await hooks.testEnsureResourcesPreservesPartialScopes(partialUserId, [
      "https://dash.cloudflare.com/:accountId/workers/services/view/:scriptName",
    ]);
    expect(res.reconnectUrlReturned).toBe(true);
    expect(res.reconnectScopes).toEqual(
      expect.arrayContaining([
        "offline_access",
        "workers-observability.read",
        "workers-scripts.metadata_read",
        "workers-scripts.edit",
        "workers-scripts.admin",
      ]),
    );
  });

  it("enforces HTTP connect hardening, simulates pending secrets, and caches per-Worker collaborator probes", async () => {
    const userObjectId = await seedOAuthUser("review-hardening-owner");
    const collaboratorUserId = await seedOAuthUser("script-collab", [
      "offline_access",
      "workers-scripts.metadata_read",
      "workers-scripts.edit",
    ]);
    const metadataOnlyUserId = await seedOAuthUser("meta-only", [
      "offline_access",
      "workers-scripts.metadata_read",
    ]);
    const res = await hooks.runReviewHardeningScenario(
      userObjectId,
      collaboratorUserId,
      metadataOnlyUserId,
      ACCOUNT_ID,
      SCRIPT_NAME,
    );

    expect(res.postInitStatus).toBe(405);
    expect(res.postInitAllow).toBe("GET");
    expect(res.postOAuthStatus).toBe(405);
    expect(res.badDoidStatus).toBe(400);
    expect(res.shortNonceStatus).toBe(404);
    expect(res.providerErrorStatus).toBe(400);
    expect(res.replayedStateAfterErrorStatus).toBe(400);
    expect(res.crossUserHttpStatus).toBe(409);
    expect(res.crossUserHtmlIncludesDifferentAccount).toBe(true);
    expect(res.previewRedirectUri).toBe("https://cf-gatekeeper.acct.workers.dev/oauth");
    expect(res.previewRelayStatus).toBe(302);
    expect(res.previewRelayLocationOrigin).toBe("https://pr42-cf-gatekeeper.acct.workers.dev");
    expect(res.previewCompleteStatus).toBe(200);
    expect(res.previewExchangedRedirectUri).toBe("https://cf-gatekeeper.acct.workers.dev/oauth");

    expect(res.secretsBefore).toEqual(["EXISTING_SECRET"]);
    expect(res.secretsAfterPutSimulated).toEqual(["EXISTING_SECRET", "NEW_SECRET"]);
    expect(res.settingsBindingsAfterPutSimulated).toEqual([
      "EXISTING_SECRET:secret_text",
      "NEW_SECRET:secret_text",
    ]);
    expect(res.secretsAfterDeleteSimulated).toEqual(["NEW_SECRET"]);
    expect(res.settingsBindingsAfterDeleteSimulated).toEqual(["NEW_SECRET:secret_text"]);
    expect(res.secretsAfterPutRejected).toEqual(["EXISTING_SECRET"]);

    expect(res.allowedProbeResults).toEqual([[true], [true]]);
    expect(res.deniedProbeResults).toEqual([[false], [false]]);
    expect(res.allowedProbeCalls).toBe(1);
    expect(res.deniedProbeCalls).toBe(1);
    expect(res.probeCallsAfterInvalidate).toBe(1);
    expect(res.metadataOnlyProbeResult).toEqual([false]);
    expect(res.metadataOnlyProbeCalls).toBe(0);
  });

  it("renders concrete live state diffs, chains provisional version IDs, strands rejected deploys, and aborts on out-of-band drift", async () => {
    const userObjectId = await seedOAuthUser("gap1-state-diff-chaining");
    const res = await hooks.runGap1StateDiffAndChainingScenario(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
      zeroVersionScriptName: "brand-new-zero-version",
    });

    expect(res.uploadProvisionalId).toMatch(/^prov:ver:/);
    expect(res.uploadDiffSummary).toEqual(
      expect.arrayContaining([
        "- PROD_DB (d1)",
        "- CACHE_KV (kv_namespace)",
        "- STRIPE_SECRET_KEY (secret_text)",
        "compatibility_date: 2025-11-01 -> 2026-04-01",
      ]),
    );
    expect(res.deployMentionsProvisionalRef).toBe(true);
    expect(res.deployDiffSummary[0]).toContain(
      `ver-0001@100% -> ${res.uploadProvisionalId}@100%`,
    );
    expect(res.deployBeforeUploadError).toMatch(/depends on|not applied yet/i);
    expect(res.deployedRealVersionId).toBe("ver-real-9001");

    expect(res.rejectedDeployApplyError).toMatch(/needed|rejected|providing action/i);
    expect(res.rejectedRestageError).toMatch(/rejected/i);

    expect(res.staleDriftError).toMatch(/drifted since/i);
    expect(res.driftUpstreamDeployCalls).toBe(0);

    expect(res.zeroVersionUploadProvisionalId).toMatch(/^prov:ver:/);
    expect(res.zeroVersionUploadApplied).toBe(true);
  });

  it("chains multi-step Code Mode mutations with read-after-write simulation, per-version getScriptContent, explicit bindings, setSubdomain, and 0-version Worker upload->deploy->subdomain", async () => {
    const userObjectId = await seedOAuthUser("sim-and-greenfield");
    const res = await hooks.runSimulationAndGreenfieldLifecycleScenario(userObjectId, {
      accountId: ACCOUNT_ID,
      scriptName: SCRIPT_NAME,
      greenfieldScriptName: "greenfield-zero-ver",
    });

    expect(res.historicalVersionContent).toContain("historical-v1");
    expect(res.stagedActiveContent).toContain("staged-v2");
    expect(res.stagedProvisionalContent).toContain("staged-v2");
    expect(res.echoedUploadActionKind).toBe("worker.version.upload:true");
    expect(res.echoedStagedVersionNumber).toBe(2);
    expect(res.echoedStagedVersionBindingNames).toEqual(
      expect.arrayContaining(["OLD_KV", "API_SECRET"]),
    );
    expect(res.rejectedProvisionalInspectError).toContain("was rejected before applying");
    expect(res.rejectedProvisionalInspectError).not.toContain("rejected: ");
    expect(res.stagedVersionsHasProvisional).toBe(true);
    expect(res.stagedVersionNumber).toBe(2);
    expect(res.stagedVersionMessage).toBe("canary v2");
    expect(res.stagedVersionTag).toBe("v2-canary");
    expect(res.stagedVersionAlias).toBe("canary");
    expect(res.stagedVersionCpuMs).toBe(75);
    expect(res.stagedVersionBindingNames).toEqual(
      expect.arrayContaining(["STAGE_ENV", "NEW_KV"]),
    );
    expect(res.stagedVersionBindingNames).not.toContain("OLD_KV");
    expect(res.stagedPromotedCompatDate).toBe("2026-04-01");
    expect(res.stagedPromotedBindingNames).toEqual(
      expect.arrayContaining(["STAGE_ENV", "NEW_KV", "API_SECRET"]),
    );
    expect(res.stagedPromotedBindingNames).not.toContain("OLD_KV");
    expect(res.stagedDeploymentsHasProvisional).toBe(true);
    expect(res.stagedSubdomainEnabled).toBe(true);
    expect(res.stagedSubdomainPreviewsEnabled).toBe(true);
    expect(res.stagedSubdomainUrl).toBe(`https://${SCRIPT_NAME}.acct.workers.dev`);
    expect(res.simulatedDeletedEmpty).toBe(true);
    expect(res.simulatedDeletedVersionsCount).toBe(0);
    expect(res.simulatedDeletedDeploymentsCount).toBe(0);
    expect(res.simulatedDeletedSubdomainEnabled).toBe(false);

    expect(res.greenfieldInitialZeroStateOk).toBe(true);
    expect(res.greenfieldUploadedViaWorkersEndpoint).toBe(true);
    expect(res.greenfieldPostUploadContent).toContain("greenfield-live");
    expect(res.greenfieldDeployedRealVersionId).toBe("ver-gf-real-1");
    expect(res.greenfieldSubdomainEnabled).toBe(true);
    expect(res.greenfieldOutOfOrderUploadApplied).toBe(true);
    expect(res.greenfieldSecondUploadDiffSummary).toContain("~ module index.js");
    expect(res.greenfieldSecondUploadDiffSummary).not.toContain("+ module index.js");
  });
});
