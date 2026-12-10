// The refresh path of `UserAccount.getAccessToken`: only a refresh the provider refuses outright
// expires the account, concurrent reads redeem a rotating refresh token once, and a reconnect that
// lands mid-refresh is neither overwritten by the refresh it overtook nor made to wait for it.
//
// Each test runs inside the account's own context: a promise the test resolves would otherwise hand
// the account's continuation to the test's context, which may not touch the account's I/O.

import { env, runInDurableObject } from "cloudflare:test";
import { stageCredentials } from "@gadgets/gatekeeper-kit/credential-stage";
import { afterEach, describe, expect, it, vi } from "vitest";
import { callbackHooks, expiryNotices, type TestExports, type UserAccount } from "../worker.js";
type StoredAccessToken = { token: string; expires: number };

afterEach(() => vi.unstubAllGlobals());

let accounts = 0;

/** Runs `test` in a connected account holding `refresh-1`, whose cached `access-1` expires at `expires`. */
function inAccount<R>(expires: number,
  test: (account: UserAccount, state: DurableObjectState) => Promise<R>): Promise<R> {
  return runInDurableObject(env.USER_ACCOUNT.getByName(`account-${accounts++}`), (account, state) => {
    state.storage.kv.put("refreshToken", "refresh-1");
    state.storage.kv.put<StoredAccessToken>("accessToken", { token: "access-1", expires });
    return test(account, state);
  });
}

/**
 * Stubs the token endpoint, answering with `respond(refreshToken)`; each response waits for
 * `release`, if one is given.
 */
function tokenEndpoint(respond: (refreshToken: string | null) => Response | Promise<Response>,
  release?: Promise<void>) {
  const reached = Promise.withResolvers<void>();
  const fetch = vi.fn(async (_input: string, init: RequestInit) => {
    reached.resolve();
    await release;
    return respond((init.body as URLSearchParams).get("refresh_token"));
  });
  vi.stubGlobal("fetch", fetch);
  return { fetch, reached: reached.promise };
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("Expected a rejection.");
}

describe("UserAccount.getAccessToken", () => {
  it("serves the unexpired cached token through a transient refresh failure", async () => {
    const { fetch } = tokenEndpoint(() => new Response("unavailable", { status: 503 }));

    // Inside the refresh skew, so each read refreshes, but the cached token still works.
    await inAccount(Date.now() + 30_000, async account => {
      expect(await account.getAccessToken()).toBe("access-1");
      // Not expired: the next read tries again rather than giving up on the grant.
      expect(await account.getAccessToken()).toBe("access-1");
    });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("surfaces a transient failure once the cached token has expired", async () => {
    tokenEndpoint(() => new Response("unavailable", { status: 503 }));

    const error = await inAccount(Date.now() - 1000, account => rejection(account.getAccessToken()));

    expect(error).toMatchObject({ name: "OAuthResponseError", httpStatus: 503 });
  });

  it("notifies expiry only when the provider refuses the refresh", async () => {
    const responses = [
      () => new Response("unavailable", { status: 503 }),
      () => Response.json({ error: "invalid_grant" }, { status: 400 }),
    ];
    tokenEndpoint(() => responses.shift()!());

    await inAccount(Date.now() - 1000, async (account, { storage, exports }) => {
      const callback = (label: string) =>
        (exports as unknown as TestExports).TestConnectCallback({ props: { label } });
      storage.kv.put("callback", callback("failed"));
      await rejection(account.getAccessToken());
      storage.kv.put("callback", callback("refused"));
      expect(await account.getAccessToken()).toBeNull();
    });

    // Notices are unawaited, so one sent for the failure would arrive before the refusal's.
    await vi.waitFor(() => expect(expiryNotices).toContain("refused"));
    expect(expiryNotices).toEqual(["refused"]);
  });

  it("redeems the refresh token once for concurrent reads", async () => {
    const release = Promise.withResolvers<void>();
    const { fetch, reached } = tokenEndpoint(() => Response.json({
      access_token: "access-2", refresh_token: "refresh-2", expires_in: 3600,
    }), release.promise);

    await inAccount(Date.now() - 1000, async (account, { storage }) => {
      const reads = [account.getAccessToken(), account.getAccessToken()];
      await reached;
      release.resolve();

      expect(await Promise.all(reads)).toEqual(["access-2", "access-2"]);
      expect(storage.kv.get("refreshToken")).toBe("refresh-2");
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["a new refresh token", "refresh-new"],
    ["the refresh token it overtook", "refresh-1"],
  ])("keeps a reconnect with %s that lands while a refresh is in flight", async (_, refreshToken) => {
    const release = Promise.withResolvers<void>();
    const { reached } = tokenEndpoint(() => Response.json({
      access_token: "access-stale", refresh_token: "refresh-stale", expires_in: 3600, scope: "account:read",
    }), release.promise);
    const grant = {
      refreshToken,
      accessToken: { token: "access-new", expires: Date.now() + 3_600_000 },
      grantedScopes: ["user:read", "offline_access"],
    };

    await inAccount(Date.now() - 1000, async (account, { storage }) => {
      const read = account.getAccessToken();
      await reached;
      await account.commitReconnect(stageCredentials(storage.kv, grant, Date.now()));
      release.resolve();

      expect(await read).toBe("access-new");
      expect(storage.kv.get("refreshToken")).toBe(refreshToken);
      expect(storage.kv.get("accessToken")).toEqual(grant.accessToken);
      expect(storage.kv.get("grantedScopes")).toEqual(grant.grantedScopes);
    });
  });

  it("refreshes a reconnected grant in its own flight, not the one it overtook", async () => {
    const oldGrant = Promise.withResolvers<void>();
    const newGrant = Promise.withResolvers<void>();
    const { fetch, reached } = tokenEndpoint(async refreshToken => {
      await (refreshToken === "refresh-1" ? oldGrant : newGrant).promise;
      return Response.json({
        access_token: `access-from-${refreshToken}`,
        refresh_token: `${refreshToken}-rotated`,
        expires_in: 3600,
      });
    });

    await inAccount(Date.now() - 1000, async (account, { storage }) => {
      const overtaken = account.getAccessToken();
      await reached;
      // Inside the refresh skew, so reads of the reconnected grant have to refresh it.
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-new",
        accessToken: { token: "access-new", expires: Date.now() + 30_000 },
        grantedScopes: ["user:read", "offline_access"],
      }, Date.now()));
      const read = account.getAccessToken();

      oldGrant.resolve();
      expect(await overtaken).toBe("access-new");
      // Settling the overtaken flight must not release the reconnected grant's.
      const joined = account.getAccessToken();
      newGrant.resolve();

      expect(await read).toBe("access-from-refresh-new");
      expect(await joined).toBe("access-from-refresh-new");
      expect(storage.kv.get("refreshToken")).toBe("refresh-new-rotated");
    });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("forces refresh when staleToken matches the unexpired cached token and never falls back to it on 503", async () => {
    const responses = [
      () => new Response("unavailable", { status: 503 }),
      () => Response.json({
        access_token: "access-refreshed",
        refresh_token: "refresh-2",
        expires_in: 3600,
      }),
    ];
    const { fetch } = tokenEndpoint(() => responses.shift()!());

    await inAccount(Date.now() + 3_600_000, async (account, { storage }) => {
      // Even though access-1 is far from expiry, forceRefresh with matching staleToken hits the token endpoint
      // and surfaces a 503 rather than falling back to the rejected access-1 token.
      const err = await rejection(account.getAccessToken({ forceRefresh: true, staleToken: "access-1" }));
      expect(err).toMatchObject({ name: "OAuthResponseError", httpStatus: 503 });

      // Next forced refresh succeeds and stores the new token.
      expect(await account.getAccessToken({ forceRefresh: true, staleToken: "access-1" })).toBe("access-refreshed");
      expect(storage.kv.get("refreshToken")).toBe("refresh-2");

      // A stale caller carrying the old token gets the already-refreshed token without another network call.
      expect(await account.getAccessToken({ forceRefresh: true, staleToken: "access-1" })).toBe("access-refreshed");
    });
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("invalidates cached telemetry access immediately when refresh ends in invalid_grant", async () => {
    const accountId = "0123456789abcdef0123456789abcdef";
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.includes("/oauth2/token")) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }
      return Response.json({ success: true, result: [] });
    }));

    await inAccount(Date.now() + 3_600_000, async (account, { storage }) => {
      storage.kv.put("grantedScopes", ["offline_access", "workers-observability.read"]);
      expect(await account.checkTelemetryAccess([accountId])).toEqual([true]);

      // A forced refresh hits invalid_grant -> grant dies and telemetry cache is cleared.
      expect(await account.getAccessToken({ forceRefresh: true, staleToken: "access-1" })).toBeNull();
      expect(await account.checkTelemetryAccess([accountId])).toEqual([false]);
    });
  });

  it("re-enters getAccessToken when a reconnect installs an already-expired token mid-refresh", async () => {
    const oldGrant = Promise.withResolvers<void>();
    const oldReached = Promise.withResolvers<void>();
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      const body = new URLSearchParams(String(init?.body ?? ""));
      const rt = body.get("refresh_token");
      if (rt === "refresh-1") {
        oldReached.resolve();
        await oldGrant.promise;
        return Response.json({ access_token: "access-old-rotated", refresh_token: "refresh-1b", expires_in: 3600 });
      }
      if (rt === "refresh-new") {
        return Response.json({ access_token: "access-new-fresh", refresh_token: "refresh-new-2", expires_in: 3600 });
      }
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }));

    await inAccount(Date.now() - 1000, async (account, { storage }) => {
      const read = account.getAccessToken();
      await oldReached.promise;
      // Reconnect commits a grant whose access token is already expired (e.g. provider omitted expires_in).
      await account.commitReconnect(stageCredentials(storage.kv, {
        refreshToken: "refresh-new",
        accessToken: { token: "access-new-expired", expires: 0 },
        grantedScopes: ["offline_access"],
      }, Date.now()));
      oldGrant.resolve();

      // Caller must NOT receive the already-expired "access-new-expired" token; it must refresh grant 2.
      expect(await read).toBe("access-new-fresh");
      expect(storage.kv.get("refreshToken")).toBe("refresh-new-2");
    });
  });

  it("returns the replacement grant's token when a reconnect commits while credentialsExpired() is awaiting", async () => {
    const label = "reconnect-during-expiry-notify";
    const notifyEntered = Promise.withResolvers<void>();
    const releaseNotify = Promise.withResolvers<void>();
    callbackHooks.set(label, {
      onCredentialsExpired: async () => {
        notifyEntered.resolve();
        await releaseNotify.promise;
      },
    });
    vi.stubGlobal("fetch", vi.fn(async () =>
      Response.json({ error: "invalid_grant" }, { status: 400 }),
    ));

    try {
      await inAccount(Date.now() - 1000, async (account, { storage, exports }) => {
        const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label } });
        storage.kv.put("callback", callback);

        const read = account.getAccessToken();
        await notifyEntered.promise;
        // Owner finishes reconnecting while the expired notification RPC is still in flight.
        await account.commitReconnect(stageCredentials(storage.kv, {
          refreshToken: "refresh-reconnected",
          accessToken: { token: "access-reconnected", expires: Date.now() + 3_600_000 },
          grantedScopes: ["offline_access"],
        }, Date.now()));
        releaseNotify.resolve();

        expect(await read).toBe("access-reconnected");
      });
    } finally {
      callbackHooks.delete(label);
    }
  });

  it("binds requested scopes to the OAuth flow nonce so a concurrent prepareReconnect cannot inflate them", async () => {
    const exchangeEntered = Promise.withResolvers<void>();
    const releaseExchange = Promise.withResolvers<void>();
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("/oauth2/token")) {
        exchangeEntered.resolve();
        await releaseExchange.promise;
        // RFC 6749 s5.1: provider omits `scope` when identical to what was requested.
        return Response.json({
          access_token: "access-billing-only",
          refresh_token: "refresh-billing-only",
          expires_in: 3600,
        });
      }
      if (url.endsWith("/client/v4/user")) {
        return Response.json({
          success: true,
          result: { id: "cf-user-scope-race", email: "owner@example.com", verified: true },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    }));
    await inAccount(Date.now() + 3_600_000, async (account, { storage, exports }) => {
      const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label: "scope-race" } });
      storage.kv.put("callback", callback);

      // Flow 1 requests billing-only scopes and starts code exchange.
      await account.prepareReconnect("init-billing", ["offline_access", "user-details.read"]);
      const begun = await account.beginOAuthFlow("init-billing");
      expect(begun).not.toBeNull();

      const exchangePromise = account.acceptAuthCode("auth-code-1", begun!.oauthNonce);
      await exchangeEntered.promise;

      // While Flow 1 is exchanging its code, Flow 2 starts a wider-scope reconnect.
      await account.prepareReconnect("init-full", [
        "offline_access",
        "user-details.read",
        "workers-observability.read",
        "workers-scripts.edit",
      ]);
      releaseExchange.resolve();

      const handoff = await exchangePromise;
      expect(handoff).not.toBeNull();
      const stageId = handoff!.ticket.replace(/^reconnect-/, "");
      await account.commitReconnect(stageId);

      // Flow 1 must record only the scopes Flow 1 requested, never Flow 2's wider scopes.
      expect(await account.getGrantedScopes()).toEqual(["offline_access", "user-details.read"]);
    });
  });

  it("discards staged credentials when callback.reconnectComplete throws", async () => {
    const label = "fail-reconnect-complete";
    let capturedStageId: string | undefined;
    callbackHooks.set(label, {
      onReconnectComplete: async (stageId) => {
        capturedStageId = stageId;
        throw new Error("workshop callback unavailable");
      },
    });
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/client/v4/user")) {
        return Response.json({
          success: true,
          result: { id: "cf-user-fail-cb", email: "owner@example.com", verified: true },
        });
      }
      return Response.json({
        access_token: "access-staged",
        refresh_token: "refresh-staged",
        expires_in: 3600,
        scope: "offline_access",
      });
    }));

    try {
      await inAccount(Date.now() + 3_600_000, async (account, { storage, exports }) => {
        const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label } });
        storage.kv.put("callback", callback);

        await account.prepareReconnect("init-fail-cb", ["offline_access"]);
        const begun = await account.beginOAuthFlow("init-fail-cb");
        expect(begun).not.toBeNull();

        await expect(account.acceptAuthCode("auth-code-fail", begun!.oauthNonce))
          .rejects.toThrow("workshop callback unavailable");
        expect(capturedStageId).toBeDefined();

        // Staged credentials must have been discarded so the failed flow's stageId cannot be committed.
        await expect(account.commitReconnect(capturedStageId!))
          .rejects.toThrow("No reconnect is awaiting confirmation");
      });
    } finally {
      callbackHooks.delete(label);
    }
  });

  it("pins Cloudflare user identity on initial connect and rejects cross-user reconnects", async () => {
    let nextIdentity = { id: "cf-user-owner", email: "owner@example.com", verified: true };
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/client/v4/user")) {
        return Response.json({ success: true, result: nextIdentity });
      }
      return Response.json({
        access_token: `access-${nextIdentity.id}`,
        refresh_token: `refresh-${nextIdentity.id}`,
        expires_in: 3600,
        scope: "offline_access user-details.read",
      });
    }));

    const label = "identity-pin-test";
    await runInDurableObject(env.USER_ACCOUNT.getByName("identity-pin-account"), async (account, { storage, exports }) => {
      Object.defineProperty(exports, "GatekeeperUserImpl", { value: Reflect.get(exports, "TestUser") });
      const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label } });
      await account.setCallback(callback, "init-initial-pin", ["offline_access", "user-details.read"]);
      const begun1 = await account.beginOAuthFlow("init-initial-pin");
      expect(begun1).not.toBeNull();
      const handoff1 = await account.acceptAuthCode("code-owner", begun1!.oauthNonce);
      expect(handoff1).not.toBeNull();
      expect(await account.getAuthorityId()).toBe("cf-user:cf-user-owner");

      // Now attempt a reconnect where Cloudflare authorizes a different user account.
      nextIdentity = { id: "cf-user-intruder", email: "intruder@example.com", verified: true };
      await account.prepareReconnect("init-intruder-reconnect", ["offline_access", "user-details.read"]);
      const begun2 = await account.beginOAuthFlow("init-intruder-reconnect");
      expect(begun2).not.toBeNull();
      await expect(account.acceptAuthCode("code-intruder", begun2!.oauthNonce))
        .rejects.toThrow(/pinned to owner@example.com \(cf-user-owner\).*intruder@example.com \(cf-user-intruder\)/);

      // Pinned identity and original refresh token must remain untouched.
      expect(await account.getAuthorityId()).toBe("cf-user:cf-user-owner");
      expect(storage.kv.get("refreshToken")).toBe("refresh-cf-user-owner");
    });
  });

  it("fails closed on transient /user errors during legacy identity backfill", async () => {
    let legacyUserProbes = 0;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/client/v4/user")) {
        const auth = input instanceof Request
          ? input.headers.get("Authorization")
          : new Headers(init?.headers).get("Authorization");
        if (auth === "Bearer access-1") {
          legacyUserProbes++;
          return new Response("upstream unavailable", { status: 503 });
        }
        return Response.json({
          success: true,
          result: { id: "cf-user-intruder", email: "intruder@example.com", verified: true },
        });
      }
      return Response.json({
        access_token: "access-intruder",
        refresh_token: "refresh-intruder",
        expires_in: 3600,
        scope: "offline_access user-details.read",
      });
    }));

    await inAccount(Date.now() + 3_600_000, async (account, { storage, exports }) => {
      const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label: "legacy-transient" } });
      storage.kv.put("callback", callback);

      await account.prepareReconnect("init-legacy-503", ["offline_access", "user-details.read"]);
      const begun = await account.beginOAuthFlow("init-legacy-503");
      expect(begun).not.toBeNull();

      await expect(account.acceptAuthCode("code-intruder", begun!.oauthNonce))
        .rejects.toThrow(/Could not verify the existing Cloudflare connection identity/);

      expect(legacyUserProbes).toBe(1);
      expect(storage.kv.get("identity")).toBeUndefined();
      expect(storage.kv.get("refreshToken")).toBe("refresh-1");
    });
  });

  it("falls through legacy identity backfill when the existing token gets 401 or 403", async () => {
    for (const status of [401, 403] as const) {
      let legacyUserProbes = 0;
      vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.endsWith("/client/v4/user")) {
          const auth = input instanceof Request
            ? input.headers.get("Authorization")
            : new Headers(init?.headers).get("Authorization");
          if (auth === "Bearer access-1") {
            legacyUserProbes++;
            return Response.json(
              { success: false, errors: [{ code: 10000, message: "Authentication error" }] },
              { status },
            );
          }
          return Response.json({
            success: true,
            result: { id: "cf-user-owner", email: "owner@example.com", verified: true },
          });
        }
        return Response.json({
          access_token: "access-reconnected",
          refresh_token: "refresh-reconnected",
          expires_in: 3600,
          scope: "offline_access user-details.read",
        });
      }));

      await inAccount(Date.now() + 3_600_000, async (account, { storage, exports }) => {
        const callback = (exports as unknown as TestExports).TestConnectCallback({ props: { label: `legacy-${status}` } });
        storage.kv.put("callback", callback);

        await account.prepareReconnect(`init-legacy-${status}`, ["offline_access", "user-details.read"]);
        const begun = await account.beginOAuthFlow(`init-legacy-${status}`);
        expect(begun).not.toBeNull();

        const handoff = await account.acceptAuthCode(`code-${status}`, begun!.oauthNonce);
        expect(handoff).not.toBeNull();
        const stageId = handoff!.ticket.replace(/^reconnect-/, "");
        await account.commitReconnect(stageId);

        expect(legacyUserProbes).toBe(1);
        expect(await account.getAuthorityId()).toBe("cf-user:cf-user-owner");
        expect(storage.kv.get("refreshToken")).toBe("refresh-reconnected");
      });
    }
  });
});
