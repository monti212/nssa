 import { ActionApplyError, ActionOutcomeUnknownError } from "@gadgets/gatekeeper-kit/actions";
 import { describe, expect, it } from "vitest";
 import type {
   GatekeeperBlobDownloadSpec,
   GatekeeperExecutionOutcomeSpec,
   GatekeeperMultipartUploadSpec,
   GatekeeperWriteOnlyRedactionSpec,
 } from "../src/metadata/overlay-policy.js";
 import {
   base64ToUint8Array,
   classifyMutationOutcome,
   classifyPreDispatchOutcome,
   computeUploadPreviewAllowance,
   formatWriteOnlyRedaction,
   isBinaryBlobPart,
   previewTextForApproval,
   redactWriteOnlyPayload,
   runMutationWithOutcome,
   uint8ArrayToBase64,
   validateUploadBlobPartFilename,
 } from "../src/transport-policy.js";

const UPLOAD_SPEC: GatekeeperMultipartUploadSpec = {
  metadataPartName: "metadata",
  metadataFilename: "metadata.json",
  reservedPartNames: ["metadata"],
  maxParts: 100,
  maxStoredTotalBytes: 100 * 1024 * 1024,
  fileSweepGraceMs: 60_000,
  maxPartPreviewBytes: 8 * 1024,
  maxTotalPreviewBytes: 16 * 1024,
  maxDescriptionBytes: 24 * 1024,
  storageStrategy: "action-file-store",
};

const DOWNLOAD_SPEC: GatekeeperBlobDownloadSpec = {
  binaryMediaTypes: ["application/wasm", "application/octet-stream"],
  binaryExtensions: [".wasm"],
  omitBinaryContent: true,
  allowNotFound: true,
};

const NON_IDEMPOTENT_OUTCOME: GatekeeperExecutionOutcomeSpec = {
  claimBeforeApply: false,
  retryableHttpStatuses: [401, 429],
  outcomeUnknownHttpStatuses: [408],
  retry5xx: false,
  unknownOnPostDispatchTransportError: true,
  preDispatchRetryableStatuses: [401, 408, 429],
  timeoutMs: 30_000,
};

const IDEMPOTENT_OUTCOME: GatekeeperExecutionOutcomeSpec = {
  claimBeforeApply: false,
  retryableHttpStatuses: [401, 408, 429],
  outcomeUnknownHttpStatuses: [],
  retry5xx: true,
  unknownOnPostDispatchTransportError: false,
  preDispatchRetryableStatuses: [401, 408, 429],
  timeoutMs: 30_000,
};

describe("transport-policy", () => {
  it("validates upload blob part filenames and rejects traversal or reserved names", () => {
    expect(validateUploadBlobPartFilename("index.mjs", UPLOAD_SPEC)).toBe("index.mjs");
    expect(validateUploadBlobPartFilename("lib/utils.ts", UPLOAD_SPEC)).toBe("lib/utils.ts");

    expect(() => validateUploadBlobPartFilename("", UPLOAD_SPEC)).toThrow("non-empty");
    expect(() => validateUploadBlobPartFilename("/abs.js", UPLOAD_SPEC)).toThrow("relative");
    expect(() => validateUploadBlobPartFilename("\\win.js", UPLOAD_SPEC)).toThrow("relative");
    expect(() => validateUploadBlobPartFilename("../escape.js", UPLOAD_SPEC)).toThrow("invalid path segment");
    expect(() => validateUploadBlobPartFilename("a/./b.js", UPLOAD_SPEC)).toThrow("invalid path segment");
     expect(() => validateUploadBlobPartFilename("METADATA", UPLOAD_SPEC)).toThrow("reserved");
     for (const name of ["index.js\r\nX-Evil: 1", "index.js\u0000.txt", "a\u007fb.js"]) {
       expect(() => validateUploadBlobPartFilename(name, UPLOAD_SPEC)).toThrow(/control characters/i);
     }
     // The metadata part's own name is reserved whether or not reservedPartNames lists it
     const specWithoutReserved: GatekeeperMultipartUploadSpec = {
       ...UPLOAD_SPEC,
       reservedPartNames: [],
     };
     expect(() => validateUploadBlobPartFilename("Metadata", specWithoutReserved)).toThrow(/reserved/i);
  });

  it("computes upload preview allowance within per-part and total budgets", () => {
    expect(computeUploadPreviewAllowance(100, 0, UPLOAD_SPEC)).toBe(true);
    expect(computeUploadPreviewAllowance(8 * 1024, 0, UPLOAD_SPEC)).toBe(true);
    expect(computeUploadPreviewAllowance(8 * 1024 + 1, 0, UPLOAD_SPEC)).toBe(false);
    expect(computeUploadPreviewAllowance(4 * 1024, 12 * 1024, UPLOAD_SPEC)).toBe(true);
    expect(computeUploadPreviewAllowance(4 * 1024 + 1, 12 * 1024, UPLOAD_SPEC)).toBe(false);
    expect(computeUploadPreviewAllowance(-1, 0, UPLOAD_SPEC)).toBe(false);
  });

  it("detects binary vs text/JS/TS/JSON blob parts", () => {
    expect(isBinaryBlobPart("mod.wasm", "application/wasm", DOWNLOAD_SPEC)).toBe(true);
    expect(isBinaryBlobPart("mod.bin", "application/octet-stream", DOWNLOAD_SPEC)).toBe(true);
    expect(isBinaryBlobPart("logo.png", "image/png", DOWNLOAD_SPEC)).toBe(true);
    expect(isBinaryBlobPart("mod.WASM", undefined, DOWNLOAD_SPEC)).toBe(true);

    expect(isBinaryBlobPart("index.mjs", "application/javascript+module", DOWNLOAD_SPEC)).toBe(false);
    expect(isBinaryBlobPart("index.js", "application/javascript", DOWNLOAD_SPEC)).toBe(false);
    expect(isBinaryBlobPart("config.json", "application/json", DOWNLOAD_SPEC)).toBe(false);
    expect(isBinaryBlobPart("notes.txt", "text/plain", DOWNLOAD_SPEC)).toBe(false);
    expect(isBinaryBlobPart("types.ts", "text/typescript", DOWNLOAD_SPEC)).toBe(false);
   });

   it("round-trips base64 byte helpers and truncates approval previews safely across surrogate pairs", () => {
     const bytes = new Uint8Array([1, 2, 3, 254, 255]);
     expect(Array.from(base64ToUint8Array(uint8ArrayToBase64(bytes)))).toEqual(Array.from(bytes));
     expect(previewTextForApproval("abcdef", 4)).toEqual({
       preview: "abcd\n... [truncated 2 characters]",
       complete: false,
     });
     // U+1F600 is two UTF-16 units; cutting at 3 must not split the surrogate pair
     const emoji = previewTextForApproval("ab\u{1F600}cd", 3);
     expect(emoji.complete).toBe(false);
     expect(emoji.preview).toBe("ab\n... [truncated 4 characters]");
   });

  it("redacts write-only secret fields without leaking raw values", () => {
    const lengthOnlySpec: GatekeeperWriteOnlyRedactionSpec = {
      fields: ["text"],
      redactedFormat: "length-only",
      redactInApprovalCard: true,
      redactInLogsAndErrors: true,
      neverReadBack: true,
    };
    const constantSpec: GatekeeperWriteOnlyRedactionSpec = {
      fields: ["text"],
      redactedFormat: "constant",
      redactInApprovalCard: true,
      redactInLogsAndErrors: true,
      neverReadBack: true,
    };

    const secret = "sk_live_canary_value_999";
    expect(formatWriteOnlyRedaction(secret, lengthOnlySpec)).toBe(`[redacted, ${secret.length} chars]`);
    expect(formatWriteOnlyRedaction(secret, constantSpec)).toBe("[redacted]");

    const redacted = redactWriteOnlyPayload({ name: "STRIPE_KEY", text: secret }, lengthOnlySpec);
    expect(redacted.redactedPayload.name).toBe("STRIPE_KEY");
    expect(redacted.redactedPayload.text).toBe(`[redacted, ${secret.length} chars]`);
    expect(redacted.leakedCount).toBe(0);
    expect(redacted.matchedIndexes).toEqual([]);
     expect(JSON.stringify(redacted)).not.toContain(secret);

     // Detects raw and JSON-escaped secret substrings leaked inside nested payloads
     const escapedSecret = 'line1\nkey="a\\b"';
     const leaked = redactWriteOnlyPayload(
       { text: escapedSecret, nested: [{ echo: escapedSecret }] },
       lengthOnlySpec,
     );
     expect(leaked.leaked).toBe(true);
     expect(leaked.leakedCount).toBe(1);
  });

  it("classifies pre-dispatch and post-dispatch mutation outcomes across 3-outcome semantics", () => {
    expect(
      classifyPreDispatchOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 401,
        isAuthUnavailable: false,
        isAbortOrTimeout: false,
      }),
    ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

    expect(
      classifyPreDispatchOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 403,
        isAuthUnavailable: false,
        isAbortOrTimeout: false,
      }),
    ).toMatchObject({ outcome: "failed_pre_dispatch", retryable: false });

    expect(
      classifyPreDispatchOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: undefined,
        isAuthUnavailable: false,
        isAbortOrTimeout: true,
      }),
    ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

    // Pre-dispatch 5xx and 408 stay retryable even on non-idempotent operations (no mutation ran yet)
    expect(
      classifyPreDispatchOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 503,
        isAuthUnavailable: false,
        isAbortOrTimeout: false,
      }),
    ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

    expect(
      classifyPreDispatchOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 408,
        isAuthUnavailable: false,
        isAbortOrTimeout: false,
      }),
    ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

    // Non-idempotent POST 500 -> outcome_unknown, non-retryable
    expect(
      classifyMutationOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 500,
        isAuthUnavailable: false,
        isAlreadyTerminalApply: false,
        isAlreadyOutcomeUnknown: false,
        hasForbiddenMessageOverride: false,
      }),
    ).toMatchObject({ outcome: "outcome_unknown", retryable: false });

    // Non-idempotent POST 408 -> outcome_unknown, non-retryable
    expect(
      classifyMutationOutcome(NON_IDEMPOTENT_OUTCOME, {
        httpStatus: 408,
        isAuthUnavailable: false,
        isAlreadyTerminalApply: false,
        isAlreadyOutcomeUnknown: false,
        hasForbiddenMessageOverride: false,
      }),
    ).toMatchObject({ outcome: "outcome_unknown", retryable: false });

    // Idempotent PUT/DELETE 500 & 408 -> retryable_pre_dispatch, retryable
    expect(
      classifyMutationOutcome(IDEMPOTENT_OUTCOME, {
        httpStatus: 500,
        isAuthUnavailable: false,
        isAlreadyTerminalApply: false,
        isAlreadyOutcomeUnknown: false,
        hasForbiddenMessageOverride: false,
      }),
    ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

    expect(
      classifyMutationOutcome(IDEMPOTENT_OUTCOME, {
        httpStatus: 408,
        isAuthUnavailable: false,
        isAlreadyTerminalApply: false,
        isAlreadyOutcomeUnknown: false,
        hasForbiddenMessageOverride: false,
      }),
     ).toMatchObject({ outcome: "retryable_pre_dispatch", retryable: true });

     // Built-in HTTP 408 -> outcome_unknown rule applies even when 408 is omitted from outcomeUnknownHttpStatuses
     const unlisted408: GatekeeperExecutionOutcomeSpec = {
       idempotent: false,
       claimBeforeApply: true,
       retryableHttpStatuses: [429],
       outcomeUnknownHttpStatuses: [],
       retry5xx: false,
       unknownOnPostDispatchTransportError: true,
       preDispatchRetryableStatuses: [429],
     };
     expect(
       classifyMutationOutcome(unlisted408, {
         httpStatus: 408,
         isAuthUnavailable: false,
         isAlreadyTerminalApply: false,
         isAlreadyOutcomeUnknown: false,
         hasForbiddenMessageOverride: false,
       }).outcome,
     ).toBe("outcome_unknown");
     expect(
       classifyMutationOutcome(unlisted408, {
         httpStatus: 400,
         isAuthUnavailable: false,
         isAlreadyTerminalApply: false,
         isAlreadyOutcomeUnknown: false,
         hasForbiddenMessageOverride: false,
       }).outcome,
     ).toBe("failed_pre_dispatch");
   });

   it("maps 400 to ActionApplyError and 502 to ActionOutcomeUnknownError in runMutationWithOutcome", async () => {
     const adapter = {
       extractUpstreamError: (err: unknown) => {
         const msg = err instanceof Error ? err.message : String(err);
         return msg.includes("400")
           ? { httpStatus: 400, agentMessage: "Bad script syntax" }
           : { httpStatus: 502, agentMessage: "Bad gateway" };
       },
     };
     await expect(
       runMutationWithOutcome(
         async () => {
           throw new Error("upstream 400");
         },
         NON_IDEMPOTENT_OUTCOME,
         adapter,
       ),
     ).rejects.toBeInstanceOf(ActionApplyError);
     await expect(
       runMutationWithOutcome(
         async () => {
           throw new Error("upstream 502");
         },
         NON_IDEMPOTENT_OUTCOME,
         adapter,
       ),
     ).rejects.toBeInstanceOf(ActionOutcomeUnknownError);
   });
 });
