// Thin adapter over the typed OpenAPI Cloudflare client used by OAuth identity and account listing.
// All calls use the user's OAuth access token.

import { VENDOR_ID } from "./vendor.js";
import { obsContext } from "./observability.js";
import { createCloudflareClient, type TokenProvider } from "./cloudflare-client.js";
import { CloudflareUpstreamError } from "./metadata/remediation.js";

 const logger = obsContext.createLogger({
   component: "gatekeeper.cloudflare", vendorId: VENDOR_ID,
 });

export interface CloudflareIdentity {
  /** Cloudflare user id (stable). */
  id: string;
  /** Account email — verified by Cloudflare, so safe to use as a sign-in identity. */
  email: string;
  displayName: string;
}

export interface FetchIdentityOptions {
  /**
   * When true, only auth/permission rejection (HTTP 401/403 or non-5xx auth/permission
   * envelope failure) and responses missing `id`/`email` return `null`. Transient errors
   * (5xx, 429, network failures) rethrow so legacy identity backfill fails closed instead
   * of silently skipping `CloudflareIdentityMismatchError`.
   */
  readonly failClosedOnTransientError?: boolean;
}

function isIdentityTokenRejected(err: unknown): boolean {
  if (!(err instanceof CloudflareUpstreamError)) return false;
  const { httpStatus, kind } = err.classification;
  return (
    httpStatus === 401 ||
    httpStatus === 403 ||
    (httpStatus < 500 && (kind === "authentication_failed" || kind === "missing_permission"))
  );
}

/**
 * Resolve the connected user's identity via the /user API (requires `user-details.read`). We use
 * this rather than an OIDC userinfo endpoint because the dashboard OAuth client isn't permitted the
 * `openid` scope. Returns null if the email is missing.
 */
export async function fetchIdentity(
  token: TokenProvider,
  options?: FetchIdentityOptions,
): Promise<CloudflareIdentity | null> {
  const client = createCloudflareClient(token);
  try {
    const { data: r } = await client.get("/user");
    if (!r || !r.id || !r.email) return null;
    const name = [r.first_name, r.last_name].filter(Boolean).join(" ").trim();
    return {
      id: String(r.id),
      email: r.email,
      displayName: name || r.email.split("@")[0],
    };
  } catch (err) {
    logger.error("cf-gatekeeper GET /user failed", {
      event: "cloudflare.api.get.failed",
      path: "/user",
      error: err,
    });
    if (options?.failClosedOnTransientError && !isIdentityTokenRejected(err)) {
      throw err;
    }
    return null;
  }
}

export interface CloudflareAccount {
  accountId: string;
  accountName: string;
}

// `/accounts` is paginated and defaults to 20 per page, so a single unpaginated GET silently hides
// every account after the first 20 -- they cannot be selected, and a search for one finds nothing.
const ACCOUNTS_PER_PAGE = 50;
// Bounds the walk at 500 accounts. Far past any real user, and a cap is required because the loop is
// driven by the provider's own paging.
const MAX_ACCOUNT_PAGES = 10;

/**
 * List every account the token can access. Requires `account-settings.read`.
 *
 * Deliberately fetches all pages and leaves matching to the caller rather than passing the user's
 * query to the endpoint's `name` parameter: `name` is undocumented as to whether it matches exactly
 * or by substring, and there is no `name.contains` variant, so pushing an exact match server-side
 * would silently break the substring search the configurator offers today.
 */
export async function listAccounts(token: TokenProvider): Promise<CloudflareAccount[]> {
  const client = createCloudflareClient(token);
  const accounts: CloudflareAccount[] = [];
  for (let page = 1; page <= MAX_ACCOUNT_PAGES; page++) {
    let response;
    try {
      response = (await client.get("/accounts", {
        query: { page, per_page: ACCOUNTS_PER_PAGE },
      })).data;
    } catch (err) {
      // A failed page mid-walk returns what was gathered rather than nothing: a partial account
      // list is more useful than none.
      logger.error("cf-gatekeeper GET /accounts failed", {
        event: "cloudflare.api.get.failed",
        path: "/accounts",
        error: err,
      });
      break;
    }
    const result = response?.result;
    if (!Array.isArray(result)) break;
    accounts.push(...result.map(entry => ({ accountId: entry.id, accountName: entry.name })));
    // The provider reports the page size it actually used, which may be lower than requested.
    const perPage = response.result_info?.per_page ?? ACCOUNTS_PER_PAGE;
    if (result.length < perPage) break;
    const total = response.result_info?.total_count;
    if (total !== undefined && accounts.length >= total) break;
    if (page === MAX_ACCOUNT_PAGES) {
      logger.warn("stopped listing Cloudflare accounts at the page cap", {
         event: "cloudflare.accounts.list.truncated",
         accountsListed: accounts.length, totalCount: total,
       });
     }
   }
   return accounts;
 }
