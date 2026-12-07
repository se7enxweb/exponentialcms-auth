/**
 * The site's own account pages (registration, password reset, two-step sign-in, passkeys, sessions) and who a
 * token belongs to. Registration and password reset stay on the site: the package links there and never posts
 * those forms.
 */

import type { ExponentialClient } from '@exponentialcms/client';
import type { AuthorizationServer } from './endpoints.js';
import { AuthError } from './errors.js';

/**
 * The account pages of an Exponential site.
 *
 * @example
 * ```ts
 * import { accountLinks, exponentialServer, type AccountLinks } from '@exponentialcms/auth';
 *
 * const links: AccountLinks = accountLinks(exponentialServer('https://www.example.com'));
 * console.log(links.twoFactor, links.passkeys);
 * ```
 */
export interface AccountLinks {
  /** Registration (user/register). It takes no return address on 6.0.15: call login() again afterwards. */
  register: string;
  /** "Forgot your password?" (user/forgotpassword): the reset link arrives by mail and opens on the site. */
  forgotPassword: string;
  /** Change the password (user/password, signed in). */
  changePassword: string;
  /** Set up or change two-step sign-in (user2fa/setup, sevenx_authentication_2fa). */
  twoFactor: string;
  /** Passkeys (user/passkeys). */
  passkeys: string;
  /** The user's signed-in devices and sessions (user/sessions). */
  sessions: string;
  /** Ends the site's own session (user/logout). Tokens issued to applications stay valid until they expire. */
  logout: string;
}

/**
 * The addresses of the site's account pages.
 *
 * @example
 * ```ts
 * import { accountLinks, exponentialServer } from '@exponentialcms/auth';
 *
 * const links = accountLinks(exponentialServer('https://www.example.com', { siteaccess: 'site' }));
 * links.register;       // 'https://www.example.com/site/user/register'
 * links.forgotPassword; // 'https://www.example.com/site/user/forgotpassword'
 * ```
 */
export function accountLinks(server: Pick<AuthorizationServer, 'kind' | 'siteRoot' | 'siteaccess'>): AccountLinks {
  if (server.kind !== 'exponential' || !server.siteRoot) throw new AuthError('invalid_config', 'Account pages are those of an Exponential site');
  const prefix = server.siteaccess ? `${server.siteRoot}/${server.siteaccess}` : server.siteRoot;
  return {
    register: `${prefix}/user/register`,
    forgotPassword: `${prefix}/user/forgotpassword`,
    changePassword: `${prefix}/user/password`,
    twoFactor: `${prefix}/user2fa/setup`,
    passkeys: `${prefix}/user/passkeys`,
    sessions: `${prefix}/user/sessions`,
    logout: `${prefix}/user/logout`,
  };
}

/**
 * Who a request runs as (GraphQL `currentUser`).
 *
 * @example
 * ```ts
 * import { fetchCurrentUser, type CurrentUser } from '@exponentialcms/auth';
 *
 * const me: CurrentUser = await fetchCurrentUser(api);
 * if (!me.anonymous) console.log(`signed in as ${me.login ?? me.id}`);
 * declare const api: import('@exponentialcms/client').ExponentialClient;
 * ```
 */
export interface CurrentUser {
  id: number;
  login: string | null;
  name: string | null;
  anonymous: boolean;
  /** anonymous, token, apikey, session or console. */
  signedInBy: string;
}

const CURRENT_USER = 'query ExponentialCurrentUser { currentUser { id login name anonymous signedInBy } }';

/**
 * Who the client's credentials belong to, from GraphQL `currentUser` (the stand-in for an OIDC UserInfo endpoint,
 * which the kernel does not offer yet). With a token of a signed-in user `anonymous` is false and `signedInBy` is
 * `token`.
 *
 * @example
 * ```ts
 * import { fetchCurrentUser } from '@exponentialcms/auth';
 *
 * const me = await fetchCurrentUser(api);
 * if (!me.anonymous) console.log(`Signed in as ${me.name ?? me.login}`);
 * declare const api: import('@exponentialcms/client').ExponentialClient;
 * ```
 */
export async function fetchCurrentUser(client: Pick<ExponentialClient, 'request'>): Promise<CurrentUser> {
  const data = await client.request<{ currentUser: CurrentUser }>(CURRENT_USER);
  return data.currentUser;
}
