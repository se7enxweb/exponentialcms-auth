/**
 * The authorization code flow with PKCE: the authorization request, the callback, the code exchange, refresh and
 * revocation. Platform-neutral; `./browser` and `./server` build on these.
 */

import { randomString, timingSafeEqual } from './crypto.js';
import type { AuthorizationServer, ClientConfig, FetchLike } from './endpoints.js';
import { assertSecureUrl, fetchWithoutRedirect } from './endpoints.js';
import { AuthError, OAuthError, scrub } from './errors.js';
import { KernelPieceMissingError, requireKernelPiece } from './kernel.js';
import { createPkcePair } from './pkce.js';

/**
 * The tokens of a signed-in user. `expiresAt` is a time in milliseconds since the epoch.
 *
 * @example
 * ```ts
 * import { redactTokens, type TokenSet } from '@exponentialcms/auth';
 *
 * function signedIn(tokens: TokenSet): void {
 *   console.log('signed in', redactTokens(tokens)); // never log the tokens themselves
 * }
 * ```
 */
export interface TokenSet {
  accessToken: string;
  tokenType: 'Bearer';
  refreshToken?: string;
  /** When the access token expires (from `expires_in` when the answer arrived); unknown when the server did not say. */
  expiresAt?: number;
  /** OpenID Connect providers only (and Exponential once it offers the piece idToken). */
  idToken?: string;
  /** The granted scope, when the server names it. */
  scope?: string;
}

/**
 * What a sign-in keeps between the redirect to the server and the callback. Contains secrets: keep it private.
 *
 * @example
 * ```ts
 * import { createAuthorizationRequest, type AuthTransaction } from '@exponentialcms/auth';
 *
 * const { url, transaction } = await createAuthorizationRequest(server, client);
 * const kept: AuthTransaction = transaction; // keep it private (an encrypted cookie, sessionStorage) until the callback
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface AuthTransaction {
  state: string;
  codeVerifier: string;
  nonce?: string;
  redirectUri: string;
  /** A path on the application, checked with safeRedirectPath when stored and when used. */
  returnTo: string;
  /** Milliseconds since the epoch. */
  createdAt: number;
  /** The scope asked for; with `openid` the callback requires a valid id_token. */
  scope?: string;
}

/**
 * Options of {@link createAuthorizationRequest}.
 *
 * @example
 * ```ts
 * import { createAuthorizationRequest, type AuthorizationRequestOptions } from '@exponentialcms/auth';
 *
 * const options: AuthorizationRequestOptions = { returnTo: '/account', provider: 'google' };
 * const { url } = await createAuthorizationRequest(server, client, options);
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface AuthorizationRequestOptions {
  /** Where the application goes after signing in (a path of the application; anything else gives `/`). */
  returnTo?: string;
  /** Overrides the client's scope for this request. */
  scope?: string;
  /** `login` and `none` need the kernel piece promptLogin, `create` the piece promptCreate. */
  prompt?: 'login' | 'none' | 'consent' | 'create';
  /** Sign in with a social provider of the site (Exponential: user2fa/oauth/<provider>), e.g. `google`. */
  provider?: string;
  /** A login name to fill in (OIDC providers; ignored by Exponential 6.0.15). */
  loginHint?: string;
  /** More parameters (never one of the parameters the flow sets itself). */
  extraParams?: Record<string, string>;
  /** The clock (tests). */
  now?: () => number;
}

/**
 * The authorization request: the address to send the browser to, and the transaction to keep until the callback.
 *
 * @example
 * ```ts
 * import { createAuthorizationRequest, type AuthorizationRequest } from '@exponentialcms/auth';
 *
 * const signIn: AuthorizationRequest = await createAuthorizationRequest(server, client, { returnTo: '/account' });
 * location.assign(signIn.url);
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface AuthorizationRequest {
  url: string;
  transaction: AuthTransaction;
}

const RESERVED = new Set(['response_type', 'response_mode', 'client_id', 'redirect_uri', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'scope', 'prompt', 'idp_hint']);
const PROVIDER = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * How long a transaction may wait for its callback by default: ten minutes.
 *
 * @example
 * ```ts
 * import { TRANSACTION_MAX_AGE_MS, checkTransactionAge } from '@exponentialcms/auth';
 *
 * // throws AuthError 'transaction_expired' when the callback comes more than ten minutes after the redirect
 * checkTransactionAge(transaction, Date.now(), TRANSACTION_MAX_AGE_MS);
 * declare const transaction: import('@exponentialcms/auth').AuthTransaction;
 * ```
 */
export const TRANSACTION_MAX_AGE_MS = 10 * 60 * 1000;

/**
 * A path on this site to return to: absolute paths only, never another host; anything else gives `/`. The same rule
 * as `safeRedirectPath` of `@exponentialcms/client`, kept here so this package has no runtime dependency.
 *
 * @example
 * ```ts
 * import { safeReturnPath } from '@exponentialcms/auth';
 *
 * safeReturnPath('/account?tab=2'); // '/account?tab=2'
 * safeReturnPath('//evil.example'); // '/'
 * ```
 */
export function safeReturnPath(to: string | null | undefined): string {
  // eslint-disable-next-line no-control-regex -- control characters are what is refused here
  if (!to || !to.startsWith('/') || /[\u0000-\u001f\u007f\\]/.test(to)) return '/';
  const base = 'https://same.invalid';
  let url: URL;
  try {
    url = new URL(to, base);
  } catch {
    return '/';
  }
  if (url.origin !== base) return '/';
  const out = url.pathname + url.search + url.hash;
  return out.startsWith('//') || out.startsWith('/\\') ? '/' : out;
}

/**
 * Starts a sign-in: makes `state`, a PKCE pair and (for OpenID Connect) a `nonce`, and returns the authorization
 * address with the transaction to keep (privately) until the callback. On Exponential the address is the site's
 * `oauth/authorize`, where the login form, two-step sign-in, passkeys and consent happen; with `provider` it is the
 * site's social login, which returns to `oauth/authorize`.
 *
 * @example
 * ```ts
 * import { createAuthorizationRequest, exponentialServer } from '@exponentialcms/auth';
 *
 * const server = exponentialServer('https://www.example.com', { siteaccess: 'site' });
 * const { url, transaction } = await createAuthorizationRequest(server, {
 *   clientId: 'my-app',
 *   redirectUri: 'https://app.example.com/callback',
 * }, { returnTo: '/account' });
 * // keep transaction (sessionStorage, an encrypted cookie), then: location.assign(url)
 * ```
 */
export async function createAuthorizationRequest(
  server: AuthorizationServer,
  client: ClientConfig,
  options: AuthorizationRequestOptions = {},
): Promise<AuthorizationRequest> {
  if (!client.clientId) throw new AuthError('invalid_config', 'clientId is required');
  assertSecureUrl(client.redirectUri, 'redirectUri');
  assertSecureUrl(server.authorizationEndpoint, 'The authorization endpoint');
  const exponential = server.kind === 'exponential';
  const scope = options.scope ?? client.scope;
  const scopes = scope ? scope.split(/\s+/).filter(Boolean) : [];
  if (exponential && scopes.includes('openid')) requireKernelPiece(server.pieces, 'idToken', 'The scope openid (an id_token)');
  if (exponential && (options.prompt === 'login' || options.prompt === 'none')) requireKernelPiece(server.pieces, 'promptLogin', `prompt=${options.prompt}`);
  if (exponential && options.prompt === 'create') requireKernelPiece(server.pieces, 'promptCreate', 'prompt=create (registration)');
  if (options.provider !== undefined) {
    if (!PROVIDER.test(options.provider)) throw new AuthError('invalid_config', 'A provider key has letters, digits, _ and - only');
    if (!exponential) throw new AuthError('invalid_config', 'provider is for Exponential sites; use the provider as its own OIDC server instead');
  }
  for (const name of Object.keys(options.extraParams ?? {})) {
    if (RESERVED.has(name)) throw new AuthError('invalid_config', `extraParams cannot set ${name}`);
  }
  const now = options.now ?? Date.now;
  const pkce = await createPkcePair();
  const transaction: AuthTransaction = {
    state: randomString(32),
    codeVerifier: pkce.verifier,
    redirectUri: client.redirectUri,
    returnTo: safeReturnPath(options.returnTo),
    createdAt: now(),
  };
  if (scopes.length > 0) transaction.scope = scopes.join(' ');
  const wantsNonce = !exponential || server.pieces.has('nonce') || scopes.includes('openid');
  if (wantsNonce) transaction.nonce = randomString(32);

  const url = new URL(server.authorizationEndpoint);
  const params = url.searchParams;
  params.set('response_type', 'code');
  params.set('client_id', client.clientId);
  params.set('redirect_uri', client.redirectUri);
  if (scopes.length > 0) params.set('scope', scopes.join(' '));
  params.set('state', transaction.state);
  params.set('code_challenge', pkce.challenge);
  params.set('code_challenge_method', pkce.method);
  if (transaction.nonce) params.set('nonce', transaction.nonce);
  if (options.prompt) params.set('prompt', options.prompt);
  if (options.loginHint) params.set('login_hint', options.loginHint);
  for (const [name, value] of Object.entries(options.extraParams ?? {})) params.set(name, value);

  if (options.provider !== undefined && server.pieces.has('idpHint')) {
    params.set('idp_hint', options.provider);
    return { url: url.toString(), transaction };
  }
  if (options.provider !== undefined) {
    return { url: socialLoginUrl(server, options.provider, url), transaction };
  }
  return { url: url.toString(), transaction };
}

/**
 * The address of the site's social login (sevenx_authentication_2fa, `user2fa/oauth/<provider>`) that returns to
 * `returnTo` afterwards: a path of the site, or the site's own authorization address (then the social sign-in ends
 * with a code for the application).
 *
 * @example
 * ```ts
 * import { exponentialServer, socialLoginUrl } from '@exponentialcms/auth';
 *
 * const server = exponentialServer('https://www.example.com');
 * socialLoginUrl(server, 'google', '/news'); // 'https://www.example.com/user2fa/oauth/google?RedirectURI=%2Fnews'
 * ```
 */
export function socialLoginUrl(server: AuthorizationServer, provider: string, returnTo: string | URL = '/'): string {
  if (server.kind !== 'exponential' || !server.siteRoot) throw new AuthError('invalid_config', 'Social login through the site needs an Exponential server');
  if (!PROVIDER.test(provider)) throw new AuthError('invalid_config', 'A provider key has letters, digits, _ and - only');
  const root = new URL(server.siteRoot);
  let target: string;
  if (returnTo instanceof URL) {
    if (returnTo.origin !== root.origin) throw new AuthError('invalid_config', 'returnTo must be an address of the site');
    // the path below the site root and the siteaccess: the site adds both when it redirects
    let path = returnTo.pathname;
    const rootPath = root.pathname.replace(/\/+$/, '');
    if (rootPath && path.startsWith(rootPath + '/')) path = path.slice(rootPath.length);
    if (server.siteaccess && path.startsWith(`/${server.siteaccess}/`)) path = path.slice(server.siteaccess.length + 1);
    target = path + returnTo.search;
  } else {
    target = safeReturnPath(returnTo);
  }
  const prefix = server.siteaccess ? `${server.siteRoot}/${server.siteaccess}` : server.siteRoot;
  return `${prefix}/user2fa/oauth/${encodeURIComponent(provider)}?RedirectURI=${encodeURIComponent(target)}`;
}

/**
 * The result of {@link parseCallback}.
 *
 * @example
 * ```ts
 * import { parseCallback, type CallbackParams } from '@exponentialcms/auth';
 *
 * const { code }: CallbackParams = parseCallback(location.href, transaction.state);
 * declare const transaction: import('@exponentialcms/auth').AuthTransaction;
 * ```
 */
export interface CallbackParams {
  code: string;
  state: string;
}

/**
 * Reads the callback address: refuses a missing or different `state` (login CSRF), turns `error=` into an
 * OAuthError (only when the state matches), checks `iss` when the server sends it (RFC 9207), and returns the code.
 *
 * @param callbackUrl - The address the server redirected to.
 * @param expectedState - The state of the transaction.
 *
 * @example
 * ```ts
 * import { parseCallback } from '@exponentialcms/auth';
 *
 * const { code } = parseCallback(location.href, transaction.state);
 * declare const transaction: { state: string };
 * ```
 */
export function parseCallback(callbackUrl: string | URL, expectedState: string, server?: Pick<AuthorizationServer, 'issuer'>): CallbackParams {
  let url: URL;
  try {
    url = new URL(String(callbackUrl));
  } catch {
    throw new AuthError('invalid_response', 'The callback address is not an absolute URL');
  }
  const params = url.searchParams;
  const state = params.get('state');
  if (state === null || state === '') throw new AuthError('missing_state', 'The callback has no state');
  if (!expectedState || !timingSafeEqual(state, expectedState)) {
    throw new AuthError('state_mismatch', 'The state of the callback is not the one of this sign-in');
  }
  const iss = params.get('iss');
  if (iss !== null && server?.issuer !== undefined && iss !== server.issuer) {
    throw new AuthError('state_mismatch', 'The callback comes from another issuer');
  }
  const error = params.get('error');
  if (error !== null) {
    throw new OAuthError(scrub(error).slice(0, 64), scrub(params.get('error_description') ?? '') || undefined);
  }
  const code = params.get('code');
  if (!code) throw new AuthError('missing_code', 'The callback has no code');
  return { code, state };
}

/**
 * Throws `transaction_expired` when a transaction is older than `maxAgeMs` (ten minutes by default) or from the
 * future.
 *
 * @example
 * ```ts
 * import { checkTransactionAge } from '@exponentialcms/auth';
 *
 * checkTransactionAge(transaction);
 * declare const transaction: import('@exponentialcms/auth').AuthTransaction;
 * ```
 */
export function checkTransactionAge(transaction: Pick<AuthTransaction, 'createdAt'>, now = Date.now(), maxAgeMs = TRANSACTION_MAX_AGE_MS): void {
  const age = now - transaction.createdAt;
  if (!Number.isFinite(age) || age > maxAgeMs || age < -60_000) {
    throw new AuthError('transaction_expired', 'The sign-in took too long; start again');
  }
}

/**
 * Options of the requests to the token endpoint.
 *
 * @example
 * ```ts
 * import { refreshTokens, type TokenRequestOptions } from '@exponentialcms/auth';
 *
 * const options: TokenRequestOptions = { signal: AbortSignal.timeout(10_000) };
 * const next = await refreshTokens(server, client, refreshToken, options);
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const refreshToken: string;
 * ```
 */
export interface TokenRequestOptions {
  fetch?: FetchLike;
  now?: () => number;
  signal?: AbortSignal;
}

async function postForm(
  endpoint: string,
  body: URLSearchParams,
  options: TokenRequestOptions,
  secrets: (string | undefined)[],
): Promise<Response> {
  assertSecureUrl(endpoint, 'The token endpoint');
  const fetcher = options.fetch ?? globalThis.fetch;
  const init: RequestInit = {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: body.toString(),
  };
  if (options.signal) init.signal = options.signal;
  try {
    return await fetchWithoutRedirect(fetcher, endpoint, init);
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') throw error;
    const message = error instanceof Error ? error.message : String(error);
    throw new AuthError('network', `The token endpoint cannot be reached: ${scrub(message, secrets)}`);
  }
}

function addClient(body: URLSearchParams, client: ClientConfig): void {
  body.set('client_id', client.clientId);
  if (client.clientSecret) body.set('client_secret', client.clientSecret);
}

/**
 * Reads an answer of a token endpoint into a TokenSet, or throws an OAuthError for an error answer (JSON as RFC
 * 6749 section 5.2, or the plain text Exponential 6.0.15 sends). Error texts are scrubbed of credentials.
 *
 * @example
 * ```ts
 * import { readTokenResponse } from '@exponentialcms/auth';
 *
 * const tokens = await readTokenResponse(await fetch(tokenEndpoint, init));
 * declare const tokenEndpoint: string;
 * declare const init: RequestInit;
 * ```
 */
export async function readTokenResponse(response: Response, now: () => number = Date.now, secrets: readonly (string | undefined)[] = []): Promise<TokenSet> {
  const text = await response.text();
  if (!response.ok) {
    throw errorFromBody(text, response.status, secrets);
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new AuthError('invalid_response', 'The token endpoint did not answer JSON');
  }
  if (typeof body !== 'object' || body === null) throw new AuthError('invalid_response', 'The token endpoint did not answer an object');
  const b = body as Record<string, unknown>;
  if (typeof b['error'] === 'string') {
    throw new OAuthError(b['error'], typeof b['error_description'] === 'string' ? scrub(b['error_description'], secrets) : undefined, response.status);
  }
  const accessToken = b['access_token'];
  if (typeof accessToken !== 'string' || !/^[\x21-\x7e]+$/.test(accessToken)) {
    throw new AuthError('invalid_response', 'The token endpoint answered no usable access_token');
  }
  // Exponential 6.0.15 sends no token_type (kernel piece tokenType); its tokens are bearer tokens.
  const tokenType = b['token_type'];
  if (tokenType !== undefined && (typeof tokenType !== 'string' || tokenType.toLowerCase() !== 'bearer')) {
    throw new AuthError('invalid_response', 'The token endpoint answered a token type other than Bearer');
  }
  const tokens: TokenSet = { accessToken, tokenType: 'Bearer' };
  const expiresIn = typeof b['expires_in'] === 'string' ? Number(b['expires_in']) : b['expires_in'];
  if (typeof expiresIn === 'number' && Number.isFinite(expiresIn) && expiresIn > 0) {
    tokens.expiresAt = now() + Math.floor(expiresIn) * 1000;
  }
  if (typeof b['refresh_token'] === 'string' && b['refresh_token'] !== '') tokens.refreshToken = b['refresh_token'];
  if (typeof b['id_token'] === 'string' && b['id_token'] !== '') tokens.idToken = b['id_token'];
  if (typeof b['scope'] === 'string') tokens.scope = b['scope'];
  return tokens;
}

function errorFromBody(text: string, status: number, secrets: readonly (string | undefined)[]): OAuthError {
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    try {
      const body: unknown = JSON.parse(trimmed);
      if (typeof body === 'object' && body !== null && typeof (body as Record<string, unknown>)['error'] === 'string') {
        const b = body as Record<string, unknown>;
        const description = typeof b['error_description'] === 'string' ? scrub(b['error_description'], secrets) : undefined;
        return new OAuthError(String(b['error']).slice(0, 64), description, status);
      }
    } catch {
      // not JSON after all: read as text below
    }
    // JSON without an error member is no OAuth answer
    return new OAuthError(status >= 500 ? 'server_error' : 'invalid_response', `HTTP ${status}`, status, { transient: true });
  }
  // an HTML page (a proxy, a maintenance page, a firewall) is no OAuth answer: it says nothing about the grant
  if (trimmed.startsWith('<')) {
    return new OAuthError(status >= 500 ? 'server_error' : 'invalid_response', `HTTP ${status} (not an OAuth answer)`, status, { transient: true });
  }
  // plain text, as Exponential 6.0.15 answers: "invalid_grant: ..." or a sentence such as
  // "Specified refresh-token does not exist." (400) or "Missing grant_type, client_id parameters." (400)
  const match = /^([a-z_]{3,64})(?::\s*([\s\S]*))?$/.exec(trimmed);
  if (match?.[1]) return new OAuthError(match[1], match[2] ? scrub(match[2], secrets) : undefined, status);
  if (status >= 500) return new OAuthError('server_error', trimmed ? scrub(trimmed, secrets) : `HTTP ${status}`, status);
  if (status === 400 || status === 401) {
    return new OAuthError(status === 401 ? 'invalid_client' : 'invalid_request', trimmed ? scrub(trimmed, secrets) : `HTTP ${status}`, status);
  }
  return new OAuthError('invalid_response', trimmed ? scrub(trimmed, secrets) : `HTTP ${status}`, status, { transient: true });
}

/**
 * Exchanges the code of a callback for tokens (grant `authorization_code`, with the PKCE verifier; a confidential
 * client also sends its secret).
 *
 * @example
 * ```ts
 * import { exchangeCode } from '@exponentialcms/auth';
 *
 * const tokens = await exchangeCode(server, client, { code, transaction });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const code: string;
 * declare const transaction: import('@exponentialcms/auth').AuthTransaction;
 * ```
 */
export async function exchangeCode(
  server: AuthorizationServer,
  client: ClientConfig,
  input: { code: string; transaction: Pick<AuthTransaction, 'codeVerifier' | 'redirectUri'> },
  options: TokenRequestOptions = {},
): Promise<TokenSet> {
  const body = new URLSearchParams();
  body.set('grant_type', 'authorization_code');
  body.set('code', input.code);
  body.set('redirect_uri', input.transaction.redirectUri);
  body.set('code_verifier', input.transaction.codeVerifier);
  addClient(body, client);
  const secrets = [input.code, input.transaction.codeVerifier, client.clientSecret];
  const response = await postForm(server.tokenEndpoint, body, options, secrets);
  try {
    return await readTokenResponse(response, options.now, secrets);
  } catch (error) {
    // Exponential 6.0.15 answers an unknown code with 401 {"error":"invalid_token"} and an expired one with 401
    // {"error":"expired_token"} (kernel piece grantErrors): for the code grant both mean invalid_grant
    if (error instanceof OAuthError && !error.transient && (error.error === 'invalid_token' || error.error === 'expired_token')) {
      throw new OAuthError('invalid_grant', error.description, error.status);
    }
    throw error;
  }
}

/**
 * Gets fresh tokens with a refresh token. Exponential rotates the refresh token on every refresh: always keep the
 * new one (this function keeps the old one only when the server sends none). Use a TokenManager, which makes sure
 * two refreshes never run at once.
 *
 * @example
 * ```ts
 * import { refreshTokens } from '@exponentialcms/auth';
 *
 * const next = await refreshTokens(server, client, tokens.refreshToken ?? '');
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * ```
 */
export async function refreshTokens(server: AuthorizationServer, client: ClientConfig, refreshToken: string, options: TokenRequestOptions = {}): Promise<TokenSet> {
  if (!refreshToken) throw new AuthError('login_required', 'There is no refresh token; sign in again');
  const body = new URLSearchParams();
  body.set('grant_type', 'refresh_token');
  body.set('refresh_token', refreshToken);
  addClient(body, client);
  const secrets = [refreshToken, client.clientSecret];
  const response = await postForm(server.tokenEndpoint, body, options, secrets);
  let tokens: TokenSet;
  try {
    tokens = await readTokenResponse(response, options.now, secrets);
  } catch (error) {
    // Exponential 6.0.15 answers a refresh token it no longer has (rotated, expired, deleted) with HTTP 400 and the
    // plain text "Specified refresh-token does not exist." (ezpOauthUtility::doRefreshToken; kernel piece
    // grantErrors). The parameters are always complete here, so a 400 invalid_request on this grant means the
    // grant is gone: invalid_grant.
    if (error instanceof OAuthError && !error.transient && error.status === 400 && error.error === 'invalid_request') {
      throw new OAuthError('invalid_grant', error.description, error.status);
    }
    throw error;
  }
  if (!tokens.refreshToken) tokens.refreshToken = refreshToken;
  return tokens;
}

/**
 * Revokes a token (RFC 7009). On Exponential this needs the kernel piece revocation and throws
 * KernelPieceMissingError until the site offers it; another server without a revocation endpoint answers `false`.
 *
 * @example
 * ```ts
 * import { revokeToken } from '@exponentialcms/auth';
 *
 * await revokeToken(server, client, tokens.refreshToken ?? '', 'refresh_token');
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * ```
 */
export async function revokeToken(
  server: AuthorizationServer,
  client: ClientConfig,
  token: string,
  hint: 'access_token' | 'refresh_token' = 'refresh_token',
  options: TokenRequestOptions = {},
): Promise<boolean> {
  if (!server.revocationEndpoint) {
    if (server.kind === 'exponential') throw new KernelPieceMissingError('revocation', 'Revoking a token');
    return false;
  }
  if (!token) return false;
  const body = new URLSearchParams();
  body.set('token', token);
  body.set('token_type_hint', hint);
  addClient(body, client);
  const secrets = [token, client.clientSecret];
  const response = await postForm(server.revocationEndpoint, body, options, secrets);
  if (response.ok) return true;
  throw errorFromBody(await response.text(), response.status, secrets);
}

/**
 * Whether the access token expires within `skewSeconds` (default 60). A token without a known expiry is taken as
 * valid until the server answers 401.
 *
 * @example
 * ```ts
 * import { isExpiring } from '@exponentialcms/auth';
 *
 * if (isExpiring(tokens)) await manager.refresh();
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * declare const manager: { refresh(): Promise<unknown> };
 * ```
 */
export function isExpiring(tokens: Pick<TokenSet, 'expiresAt'>, skewSeconds = 60, now = Date.now()): boolean {
  return tokens.expiresAt !== undefined && tokens.expiresAt - skewSeconds * 1000 <= now;
}

/**
 * A copy of a token set that is safe to log: the tokens replaced by `[redacted]`.
 *
 * @example
 * ```ts
 * import { redactTokens } from '@exponentialcms/auth';
 *
 * console.log(redactTokens(tokens)); // { accessToken: '[redacted]', expiresAt: ... }
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * ```
 */
export function redactTokens(tokens: TokenSet): Record<string, unknown> {
  const out: Record<string, unknown> = { accessToken: '[redacted]', tokenType: tokens.tokenType };
  if (tokens.refreshToken !== undefined) out['refreshToken'] = '[redacted]';
  if (tokens.idToken !== undefined) out['idToken'] = '[redacted]';
  if (tokens.expiresAt !== undefined) out['expiresAt'] = tokens.expiresAt;
  if (tokens.scope !== undefined) out['scope'] = tokens.scope;
  return out;
}
