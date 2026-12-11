// The answers an observer's own UserAccount reuses when verifyObserverAccess asks whether it can read
// an account's telemetry: how long each is reused, and that none outlives the grant that learned it.
//
// Each test runs inside the account's own context, as in access-token.test.ts.

import { env, runInDurableObject } from "cloudflare:test";
import { stageCredentials } from "@gadgets/gatekeeper-kit/credential-stage";
import { KvTtlCache } from "@gadgets/gatekeeper-kit/cache";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BILLING_SCOPES } from "../../src/oauth";
import type { UserAccount } from "../worker.js";

const ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
const OTHER_ACCOUNT_ID = "fedcba9876543210fedcba9876543210";
const TELEMETRY_SCOPES = [...BILLING_SCOPES, "workers-observability.read"];
const START = Date.UTC(2026, 7, 14, 12);
const DAY_MS = 24 * 60 * 60_000;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

let accounts = 0;

/** Runs `test` in an account granted telemetry, holding the unexpired access token `access-1`. */
function inAccount<R>(test: (account: UserAccount, state: DurableObjectState) => Promise<R>): Promise<R> {
  return runInDurableObject(env.USER_ACCOUNT.getByName(`telemetry-access-${accounts++}`), (account, state) => {
    state.storage.kv.put("refreshToken", "refresh-1");
    state.storage.kv.put("accessToken", { token: "access-1", expires: START + DAY_MS });
    state.storage.kv.put("grantedScopes", TELEMETRY_SCOPES);
    return test(account, state);
  });
}

/**
 * Stubs Cloudflare: the telemetry API answers each probe with `statusFor(token, accountId, endpoint)`,
 * and the token endpoint with `refresh()`, refusing every refresh by default. Returns the probes the
 * telemetry API was sent, as `<token> <accountId> <endpoint>`.
 */
function cloudflare(
  statusFor: (token: string, accountId: string, endpoint: string) => number | Promise<number> | Response | Promise<Response>,
  refresh = () => Response.json({ error: "invalid_grant" }, { status: 400 }),
): string[] {
  const asked: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    if (init.body instanceof URLSearchParams) return refresh();
    const token = new Headers(init.headers).get("Authorization")!.slice("Bearer ".length);
    const parsed = new URL(url);
    const accountId = parsed.pathname.split("/")[4]!;
    const endpoint = parsed.pathname.split("/").at(-1)!;
    asked.push(`${token} ${accountId} ${endpoint}`);
    const status = await statusFor(token, accountId, endpoint);
    if (status instanceof Response) return status;
    return status === 200
      ? Response.json({
          success: true,
          result: endpoint === "queries"
            ? []
            : [{ key: "$metadata.level", type: "string", lastSeenAt: 1 }],
        })
      : Response.json({ success: false, errors: [{ code: 10000, message: "refused" }] }, { status });
  }));
  return asked;
}

describe("UserAccount.checkTelemetryAccess", () => {
  it("does not reuse a cached verdict from the old keys-only probe", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const asked = cloudflare((_token, _accountId, endpoint) => endpoint === "queries" ? 403 : 200);

    await inAccount(async (account, { storage }) => {
      const oldCache = new KvTtlCache(storage.kv, () => "legacy", { name: "access" });
      await oldCache.cached(ACCOUNT_ID, () => 15 * 60_000, async () => true);
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([false]);
    });
    expect(asked).toEqual([`access-1 ${ACCOUNT_ID} queries`]);
  });

  it.each([
    { role: "account-wide", queries: 200, keys: 200, allowed: true, ttl: 15 * 60_000 },
    { role: "Worker-only", queries: 403, keys: 200, allowed: false, ttl: 15_000 },
    { role: "without live telemetry", queries: 200, keys: 403, allowed: false, ttl: 15_000 },
  ])("requires both checks for an upgraded $role grant", async ({ queries, keys, allowed, ttl }) => {
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const asked = cloudflare((_token, _accountId, endpoint) => endpoint === "queries" ? queries : keys);

    await inAccount(async (account, { storage }) => {
      storage.kv.put("grantedScopes", [...BILLING_SCOPES, "workers-observability.read", "workers-scripts.metadata_read"]);
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([allowed]);
      expect(asked).toEqual(
        queries !== 200
          ? [`access-1 ${ACCOUNT_ID} queries`]
          : [`access-1 ${ACCOUNT_ID} queries`, `access-1 ${ACCOUNT_ID} keys`],
      );

      vi.setSystemTime(START + ttl - 1);
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([allowed]);
      expect(asked).toHaveLength(queries !== 200 ? 1 : 2);

      vi.setSystemTime(START + ttl);
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([allowed]);
      expect(asked).toHaveLength(queries !== 200 ? 2 : 4);
    });
  });

  it("asks afresh once the account is reconnected", async () => {
    // A reconnect may sign in as another Cloudflare user, who must not inherit the first's access.
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const asked = cloudflare(token => token === "access-1" ? 200 : 403);

    await inAccount(async (account, { storage }) => {
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([true]);
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-2",
        accessToken: { token: "access-2", expires: START + DAY_MS },
        grantedScopes: TELEMETRY_SCOPES,
      }, Date.now()));

      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([false]);
    });
    expect(asked).toEqual([
      `access-1 ${ACCOUNT_ID} queries`,
      `access-1 ${ACCOUNT_ID} keys`,
      `access-2 ${ACCOUNT_ID} queries`,
    ]);
  });

  it.each([
    { mode: "cached verification", useCache: true, accountIds: [ACCOUNT_ID, OTHER_ACCOUNT_ID] },
    { mode: "uncached admission", useCache: false, accountIds: [ACCOUNT_ID] },
  ])("rejects a verdict overtaken by reconnect during $mode", async ({ useCache, accountIds }) => {
    // Alice's check is overtaken by a reconnect as Bob, who can read neither.
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const reached = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const asked = cloudflare(async (token, accountId, endpoint) => {
      if (token !== "access-1") return 403;
      if (accountId === ACCOUNT_ID && endpoint === "queries") {
        reached.resolve();
        await release.promise;
      }
      return 200;
    });

    await inAccount(async (account, { storage }) => {
      const check = account.checkTelemetryAccess(accountIds, { useCache });
      await reached.promise;
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-2",
        accessToken: { token: "access-2", expires: START + DAY_MS },
        grantedScopes: TELEMETRY_SCOPES,
      }, Date.now()));
      release.resolve();

      // Its answers come from two principals, so it must not be returned or used for another account.
      await expect(check).rejects.toThrow("reconnected");
      expect(await account.checkTelemetryAccess([OTHER_ACCOUNT_ID])).toEqual([false]);
    });
    expect(asked).not.toContain(`access-1 ${OTHER_ACCOUNT_ID} queries`);
  });

  it("denies once a refresh narrows the grant to billing, whatever it learned before", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const asked = cloudflare(() => 200, () => Response.json({
      access_token: "access-2", refresh_token: "refresh-2", expires_in: 3600, scope: BILLING_SCOPES.join(" "),
    }));

    await inAccount(async (account, { storage }) => {
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([true]);
      storage.kv.put("accessToken", { token: "access-1", expires: 0 });

      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([false]);
      expect(storage.kv.get("grantedScopes")).toEqual(BILLING_SCOPES);
    });
    expect(asked).toEqual([`access-1 ${ACCOUNT_ID} queries`, `access-1 ${ACCOUNT_ID} keys`]);
  });

  it("denies a connection whose grant has died, whatever it learned before", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const asked = cloudflare(() => 200);

    await inAccount(async (account, { storage }) => {
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([true]);
      // The cached token expires, and Cloudflare refuses to refresh it.
      storage.kv.put("accessToken", { token: "access-1", expires: 0 });

      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([false]);
    });
    expect(asked).toHaveLength(2);
  });

  describe.each(["queries", "keys"] as const)("errors from %s", (failedEndpoint) => {
    it.each([
      { name: "5xx", failure: () => 500 },
      { name: "rate limit", failure: () => new Response(null, { status: 429, headers: { "Retry-After": "30" } }) },
      { name: "malformed envelope", failure: () => Response.json({ success: true, result: {} }) },
    ])("fails rather than denies on $name, and asks again next time", async ({ failure }) => {
      vi.useFakeTimers({ toFake: ["Date"], now: START });
      let failed = false;
      const asked = cloudflare((_token, _accountId, endpoint) => {
        if (endpoint !== failedEndpoint || failed) return 200;
        failed = true;
        return failure();
      });

      await inAccount(async account => {
        await expect(account.checkTelemetryAccess([ACCOUNT_ID])).rejects.toThrow();
        expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([true]);
      });
      expect(asked.filter(probe => probe.endsWith(` ${failedEndpoint}`))).toHaveLength(2);
    });
  });
  it("never caches a revoked grant's in-flight telemetry probe under a replacement grant after revoke()", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: START });
    const probeEntered = Promise.withResolvers<void>();
    const releaseProbe = Promise.withResolvers<void>();
    const asked = cloudflare(async (token) => {
      if (token === "access-1") {
        probeEntered.resolve();
        await releaseProbe.promise;
        return 200; // Grant 1 (Alice) had access
      }
      return 403; // Grant 2 (Bob) does NOT have access
    });

    await inAccount(async (account, { storage }) => {
      // Seed initial grant via commitReconnect so grantAuthority is initialized just like production.
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-1",
        accessToken: { token: "access-1", expires: START + DAY_MS },
        grantedScopes: TELEMETRY_SCOPES,
      }, START));

      const aliceCheck = account.checkTelemetryAccess([ACCOUNT_ID]);
      await probeEntered.promise;

      // Revoke calls deleteAll(), resetting KvTtlCache generation back to 0.
      await account.revoke();
      // Replacement grant (Bob) is installed at generation 1 (matching Alice's cache generation!).
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-2",
        accessToken: { token: "access-2", expires: START + DAY_MS },
        grantedScopes: TELEMETRY_SCOPES,
      }, START));

      // Alice's in-flight probe now finishes with 200.
      releaseProbe.resolve();
      await expect(aliceCheck).rejects.toThrow("reconnected");

      // Bob must NOT inherit Alice's cached `true`; Bob must probe with access-2 and be denied.
      expect(await account.checkTelemetryAccess([ACCOUNT_ID])).toEqual([false]);
    });
    // Alice's stale in-flight probe is fenced before touching keys with Bob's replacement token.
    expect(asked).toEqual([
      `access-1 ${ACCOUNT_ID} queries`,
      `access-2 ${ACCOUNT_ID} queries`,
    ]);
  });
});
