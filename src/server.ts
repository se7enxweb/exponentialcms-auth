/**
 * @exponentialcms/auth/server: the back end for front end (BFF) pattern for server-rendered apps. The server is the
 * OAuth client (with its secret, and PKCE); the browser only holds an encrypted HttpOnly cookie and never sees a
 * token. Handlers take a Web `Request` and answer a Web `Response`, so they run in Next route handlers, Nuxt/Nitro,
 * SvelteKit, Astro, Remix, Hono, Deno and Bun as they are.
 */

import type { AuthStrategy } from '@exponentialcms/client';
import { accountLinks } from './account.js';
import { createCookieSealer, serializeCookie, type CookieSealer } from './cookie.js';
import type { AuthorizationServer, ClientConfig, FetchLike } from './endpoints.js';
import { AuthError, OAuthError } from './errors.js';
import {
  TRANSACTION_MAX_AGE_MS,
  checkTransactionAge,
  createAuthorizationRequest,
  exchangeCode,
  isExpiring,
  parseCallback,
  refreshTokens,
  revokeToken,
  safeReturnPath,
  type AuthTransaction,
  type AuthorizationRequestOptions,
  type TokenSet,
} from './flow.js';
import { KernelPieceMissingError } from './kernel.js';
import { idTokenValidator } from './oidc.js';

export { createCookieSealer, serializeCookie } from './cookie.js';
export type { CookieAttributes, CookieSealer, CookieSealerOptions, OpenedCookie } from './cookie.js';

/** Options of {@link createAuthHandlers}. */
export interface AuthHandlersOptions {
  server: AuthorizationServer;
  /** The server-side client: with its secret (confidential), registered with the callback address as end point. */
  client: ClientConfig;
  /** Cookie secrets, current first (at least 32 characters each). Add a new one in front to rotate; drop the old one after `sessionMaxAgeSeconds`. */
  secrets: readonly string[];
  /** Where the routes live (default `/auth`): `/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/refresh`, `/auth/session`. */
  basePath?: string;
  /** The session cookie (default `__Host-exp-session`; `exp-session` without Secure on localhost). */
  cookieName?: string;
  /** The cookie of a running sign-in (default `__Host-exp-auth-tx`). */
  transactionCookieName?: string;
  /** Secure cookies (default true; false only when the redirect URI is http on localhost). */
  secure?: boolean;
  /** SameSite of the session cookie (default Lax; the sign-in cookie is always Lax, the callback is a top-level navigation). */
  sameSite?: 'Lax' | 'Strict';
  /** The longest a session lives, in seconds (default 30 days, the kernel's RefreshTokenTTL). */
  sessionMaxAgeSeconds?: number;
  /** Where to go after sign-in when no return path was asked for (default `/`). */
  defaultReturnTo?: string;
  /** Where to go after sign-out (default `/`). */
  afterLogoutPath?: string;
  /** After sign-out also end the site's own session (the browser passes the site's logout page). */
  siteLogout?: boolean;
  /** A failed sign-in redirects here with `?auth_error=<code>` (a path of the app); default: a 400 answer. */
  errorPath?: string;
  /** Origins allowed to POST logout and refresh (default: the origin of the redirect URI). */
  allowedOrigins?: readonly string[];
  /** Refresh this many seconds before expiry (default 60). */
  skewSeconds?: number;
  /** Errors of sign-in, refresh and sign-out, for your log. Messages contain no tokens. */
  onError?: (error: unknown, step: 'login' | 'callback' | 'refresh' | 'logout') => void;
  fetch?: FetchLike;
  now?: () => number;
}

/** The session of a request. */
export interface ServerSession {
  /** The tokens (server-side only: never send them to the browser). Undefined when signed out. */
  tokens: TokenSet | undefined;
  /** The `sub` of the validated id_token (OpenID Connect servers). */
  subject?: string;
  /** Set-Cookie values to add to the response (a refreshed or re-sealed session, or a cleared one). */
  setCookie: string[];
}

/** The handlers. */
export interface AuthHandlers {
  /** GET: starts a sign-in (`?returnTo=/path&provider=google`). */
  login(request: Request): Promise<Response>;
  /** GET: the end point registered for the client. */
  callback(request: Request): Promise<Response>;
  /** POST (same origin): signs out. */
  logout(request: Request): Promise<Response>;
  /** POST (same origin): refreshes now. 204, or 401 when the session is gone. */
  refresh(request: Request): Promise<Response>;
  /** GET: `{ authenticated, expiresAt }` as JSON (never a token). */
  session(request: Request): Promise<Response>;
  /** Routes a request below basePath to the handler; undefined for any other path. */
  handle(request: Request): Promise<Response | undefined>;
  /** Next-style route exports: `export const { GET, POST } = handlers.routes;` in `app/auth/[...auth]/route.ts`. */
  routes: { GET(request: Request): Promise<Response>; POST(request: Request): Promise<Response> };
  /** The session of a request, refreshed on the server when near expiry. Add `setCookie` to your response. */
  getSession(request: Request): Promise<ServerSession>;
  /** A client auth strategy for this request's user (refreshes once after a 401); add `cookies()` to your response. */
  clientAuth(request: Request): Promise<{ auth: AuthStrategy; cookies(): string[]; authenticated: boolean; subject?: string }>;
}

interface SessionPayload {
  t: TokenSet;
  s?: string;
}

interface TransactionPayload extends AuthTransaction {
  provider?: string;
}

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };
const MAX_COOKIE = 3900;

function readCookieValue(header: string | null, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

function redirect(location: string, status: 302 | 303, cookies: string[] = [], extra: Record<string, string> = {}): Response {
  const headers = new Headers({ ...NO_STORE, ...extra, Location: location });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(null, { status, headers });
}

function text(status: number, body: string, cookies: string[] = [], extra: Record<string, string> = {}): Response {
  const headers = new Headers({ ...NO_STORE, 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff', ...extra });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(body, { status, headers });
}

function errorCode(error: unknown): string {
  if (error instanceof AuthError) return error.code;
  if (error instanceof OAuthError) return /^[a-z_]{1,64}$/.test(error.error) ? error.error : 'oauth_error';
  if (error instanceof KernelPieceMissingError) return 'kernel_piece_missing';
  return 'error';
}

/**
 * The BFF routes and session helpers.
 *
 * @example
 * ```ts
 * import { exponentialServer } from '@exponentialcms/auth';
 * import { createAuthHandlers } from '@exponentialcms/auth/server';
 *
 * export const auth = createAuthHandlers({
 *   server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
 *   client: {
 *     clientId: process.env['EXP_CLIENT_ID'] ?? '',
 *     clientSecret: process.env['EXP_CLIENT_SECRET'] ?? '',
 *     redirectUri: 'https://app.example.com/auth/callback',
 *   },
 *   secrets: [process.env['AUTH_SECRET'] ?? ''],
 * });
 * // Next (app/auth/[...auth]/route.ts): export const { GET, POST } = auth.routes;
 * ```
 */
export function createAuthHandlers(options: AuthHandlersOptions): AuthHandlers {
  const { server, client } = options;
  const now = options.now ?? Date.now;
  const redirectUrl = new URL(client.redirectUri);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(redirectUrl.hostname);
  const secure = options.secure ?? true;
  if (!secure && !(local && redirectUrl.protocol === 'http:')) {
    throw new AuthError('insecure_transport', 'Cookies without Secure are allowed only for an http://localhost redirect URI');
  }
  if (secure && redirectUrl.protocol !== 'https:' && !local) throw new AuthError('insecure_transport', 'The redirect URI must use https');
  const cookieName = options.cookieName ?? (secure ? '__Host-exp-session' : 'exp-session');
  const txCookieName = options.transactionCookieName ?? (secure ? '__Host-exp-auth-tx' : 'exp-auth-tx');
  const sameSite = options.sameSite ?? 'Lax';
  const sessionMaxAge = options.sessionMaxAgeSeconds ?? 30 * 24 * 3600;
  const basePath = (options.basePath ?? '/auth').replace(/\/+$/, '');
  const allowedOrigins = new Set(options.allowedOrigins ?? [redirectUrl.origin]);
  const sealer: CookieSealer = createCookieSealer({ secrets: options.secrets, now });
  const requestOptions = (): { fetch?: FetchLike; now: () => number } => (options.fetch ? { fetch: options.fetch, now } : { now });
  const validator =
    server.kind === 'oidc' || (server.pieces.has('idToken') && server.pieces.has('jwks'))
      ? idTokenValidator(server, client, options.fetch ? { fetch: options.fetch, now } : { now })
      : undefined;
  const report = (error: unknown, step: 'login' | 'callback' | 'refresh' | 'logout'): void => {
    try {
      options.onError?.(error, step);
    } catch {
      // a failing logger never breaks a sign-in
    }
  };

  const sessionCookie = (value: string): string => serializeCookie(cookieName, value, { maxAge: sessionMaxAge, secure, sameSite });
  const clearSession = (): string => serializeCookie(cookieName, '', { maxAge: 0, secure, sameSite });
  const txCookie = (value: string): string => serializeCookie(txCookieName, value, { maxAge: TRANSACTION_MAX_AGE_MS / 1000, secure, sameSite: 'Lax' });
  const clearTx = (): string => serializeCookie(txCookieName, '', { maxAge: 0, secure, sameSite: 'Lax' });

  const sealSession = async (payload: SessionPayload): Promise<string> => {
    let sealed = await sealer.seal(cookieName, payload, sessionMaxAge);
    if (sealed.length + cookieName.length > MAX_COOKIE && payload.t.idToken) {
      // the id_token is the large part; the session works without it (it only serves as id_token_hint)
      const smaller: SessionPayload = { ...payload, t: { ...payload.t } };
      delete smaller.t.idToken;
      sealed = await sealer.seal(cookieName, smaller, sessionMaxAge);
    }
    if (sealed.length + cookieName.length > MAX_COOKIE) throw new AuthError('invalid_response', 'The session does not fit into a cookie');
    return sealed;
  };

  // single-flight refresh per refresh token, and a short memory of the result: parallel requests of one browser
  // carry the same cookie, and the kernel rotates the refresh token, so only the first may use it
  const refreshing = new Map<string, { promise: Promise<TokenSet>; at: number }>();
  const refreshOnce = (refreshToken: string): Promise<TokenSet> => {
    const nowMs = now();
    for (const [key, entry] of refreshing) if (nowMs - entry.at > 30_000) refreshing.delete(key);
    const existing = refreshing.get(refreshToken);
    if (existing) return existing.promise;
    const promise = refreshTokens(server, client, refreshToken, requestOptions());
    refreshing.set(refreshToken, { promise, at: nowMs });
    promise.catch(() => refreshing.delete(refreshToken));
    return promise;
  };

  const sameOrigin = (request: Request): boolean => {
    const site = request.headers.get('Sec-Fetch-Site');
    if (site !== null) return site === 'same-origin';
    const origin = request.headers.get('Origin');
    return origin !== null && allowedOrigins.has(origin);
  };

  const getSession = async (request: Request): Promise<ServerSession> => {
    const opened = await sealer.open<SessionPayload>(cookieName, readCookieValue(request.headers.get('Cookie'), cookieName));
    if (!opened || typeof opened.value?.t?.accessToken !== 'string') {
      const present = readCookieValue(request.headers.get('Cookie'), cookieName) !== undefined;
      return { tokens: undefined, setCookie: present ? [clearSession()] : [] };
    }
    const payload = opened.value;
    const session: ServerSession = { tokens: payload.t, setCookie: [] };
    if (payload.s !== undefined) session.subject = payload.s;
    let changed = opened.rotated;
    if (payload.t.refreshToken && isExpiring(payload.t, options.skewSeconds ?? 60, now())) {
      try {
        const next = await refreshOnce(payload.t.refreshToken);
        session.tokens = { ...next, refreshToken: next.refreshToken ?? payload.t.refreshToken };
        if (payload.t.idToken && !session.tokens.idToken) session.tokens.idToken = payload.t.idToken;
        changed = true;
      } catch (error) {
        report(error, 'refresh');
        if (error instanceof OAuthError || (error instanceof AuthError && error.code === 'login_required')) {
          return { tokens: undefined, setCookie: [clearSession()] };
        }
        // a network error: keep the session, the access token may still work
      }
    }
    if (changed && session.tokens) {
      const next: SessionPayload = { t: session.tokens };
      if (session.subject !== undefined) next.s = session.subject;
      session.setCookie.push(sessionCookie(await sealSession(next)));
    }
    return session;
  };

  const login = async (request: Request): Promise<Response> => {
    if (request.method !== 'GET' && request.method !== 'HEAD') return text(405, 'Method not allowed', [], { Allow: 'GET' });
    try {
      const url = new URL(request.url);
      const requestOptionsForLogin: AuthorizationRequestOptions = {
        returnTo: safeReturnPath(url.searchParams.get('returnTo') ?? options.defaultReturnTo ?? '/'),
        now,
      };
      const provider = url.searchParams.get('provider');
      if (provider) requestOptionsForLogin.provider = provider;
      const prompt = url.searchParams.get('prompt');
      if (prompt === 'login' || prompt === 'none' || prompt === 'consent' || prompt === 'create') requestOptionsForLogin.prompt = prompt;
      const { url: target, transaction } = await createAuthorizationRequest(server, client, requestOptionsForLogin);
      const payload: TransactionPayload = { ...transaction };
      const sealed = await sealer.seal(txCookieName, payload, TRANSACTION_MAX_AGE_MS / 1000);
      return redirect(target, 302, [txCookie(sealed)]);
    } catch (error) {
      report(error, 'login');
      return fail(error);
    }
  };

  const fail = (error: unknown, cookies: string[] = []): Response => {
    const code = errorCode(error);
    if (options.errorPath) {
      const target = new URL(safeReturnPath(options.errorPath), 'https://same.invalid');
      target.searchParams.set('auth_error', code);
      return redirect(target.pathname + target.search, 302, cookies, { 'Referrer-Policy': 'no-referrer' });
    }
    const status = error instanceof KernelPieceMissingError ? 501 : 400;
    return text(status, `Sign-in failed (${code}). Start again.`, cookies, { 'Referrer-Policy': 'no-referrer' });
  };

  const callback = async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return text(405, 'Method not allowed', [], { Allow: 'GET' });
    const cookies = [clearTx()];
    try {
      const raw = readCookieValue(request.headers.get('Cookie'), txCookieName);
      const opened = await sealer.open<TransactionPayload>(txCookieName, raw);
      if (!opened) throw new AuthError('state_mismatch', 'No sign-in of this browser is waiting (expired, or started elsewhere)');
      const transaction = opened.value;
      checkTransactionAge(transaction, now());
      const { code } = parseCallback(request.url, transaction.state, server);
      const tokens = await exchangeCode(server, client, { code, transaction }, requestOptions());
      const payload: SessionPayload = { t: tokens };
      if (tokens.idToken && validator) {
        const claims = await validator(tokens.idToken, transaction.nonce);
        payload.s = claims.sub;
      }
      cookies.push(sessionCookie(await sealSession(payload)));
      return redirect(safeReturnPath(transaction.returnTo), 302, cookies, { 'Referrer-Policy': 'no-referrer' });
    } catch (error) {
      report(error, 'callback');
      return fail(error, cookies);
    }
  };

  const logout = async (request: Request): Promise<Response> => {
    if (request.method !== 'POST') return text(405, 'Method not allowed', [], { Allow: 'POST' });
    if (!sameOrigin(request)) return text(403, 'Cross-site request refused');
    const opened = await sealer.open<SessionPayload>(cookieName, readCookieValue(request.headers.get('Cookie'), cookieName));
    const tokens = opened?.value?.t;
    if (tokens && (server.revocationEndpoint || server.kind !== 'exponential')) {
      try {
        const token = tokens.refreshToken ?? tokens.accessToken;
        await revokeToken(server, client, token, tokens.refreshToken ? 'refresh_token' : 'access_token', requestOptions());
      } catch (error) {
        report(error, 'logout');
      }
    }
    const cookies = [clearSession()];
    if (options.siteLogout) {
      if (server.endSessionEndpoint) {
        const url = new URL(server.endSessionEndpoint);
        if (tokens?.idToken) url.searchParams.set('id_token_hint', tokens.idToken);
        url.searchParams.set('client_id', client.clientId);
        return redirect(url.toString(), 303, cookies);
      }
      if (server.kind === 'exponential') return redirect(accountLinks(server).logout, 303, cookies);
    }
    return redirect(safeReturnPath(options.afterLogoutPath ?? '/'), 303, cookies);
  };

  const refresh = async (request: Request): Promise<Response> => {
    if (request.method !== 'POST') return text(405, 'Method not allowed', [], { Allow: 'POST' });
    if (!sameOrigin(request)) return text(403, 'Cross-site request refused');
    const opened = await sealer.open<SessionPayload>(cookieName, readCookieValue(request.headers.get('Cookie'), cookieName));
    const tokens = opened?.value?.t;
    if (!tokens?.refreshToken) return text(401, 'Not signed in');
    try {
      const next = await refreshOnce(tokens.refreshToken);
      const payload: SessionPayload = { t: { ...next, refreshToken: next.refreshToken ?? tokens.refreshToken } };
      if (tokens.idToken && !payload.t.idToken) payload.t.idToken = tokens.idToken;
      if (opened?.value.s !== undefined) payload.s = opened.value.s;
      const headers = new Headers(NO_STORE);
      headers.append('Set-Cookie', sessionCookie(await sealSession(payload)));
      return new Response(null, { status: 204, headers });
    } catch (error) {
      report(error, 'refresh');
      if (error instanceof OAuthError || (error instanceof AuthError && error.code === 'login_required')) {
        return text(401, 'Sign in again', [clearSession()]);
      }
      return text(502, 'The refresh failed; try again');
    }
  };

  const session = async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return text(405, 'Method not allowed', [], { Allow: 'GET' });
    const current = await getSession(request);
    const body: Record<string, unknown> = { authenticated: current.tokens !== undefined };
    if (current.tokens?.expiresAt !== undefined) body['expiresAt'] = current.tokens.expiresAt;
    if (current.subject !== undefined) body['subject'] = current.subject;
    const headers = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' });
    for (const cookie of current.setCookie) headers.append('Set-Cookie', cookie);
    return new Response(JSON.stringify(body), { status: 200, headers });
  };

  const handle = async (request: Request): Promise<Response | undefined> => {
    const path = new URL(request.url).pathname.replace(/\/+$/, '');
    switch (path) {
      case `${basePath}/login`:
        return login(request);
      case `${basePath}/callback`:
        return callback(request);
      case `${basePath}/logout`:
        return logout(request);
      case `${basePath}/refresh`:
        return refresh(request);
      case `${basePath}/session`:
        return session(request);
      default:
        return undefined;
    }
  };

  const route = async (request: Request): Promise<Response> => (await handle(request)) ?? text(404, 'Not found');

  return {
    login,
    callback,
    logout,
    refresh,
    session,
    handle,
    routes: { GET: route, POST: route },
    getSession,
    async clientAuth(request) {
      const current = await getSession(request);
      const cookies = [...current.setCookie];
      let tokens = current.tokens;
      let lastRefresh = -Infinity;
      const auth: AuthStrategy = {
        headers: () => (tokens ? { Authorization: `Bearer ${tokens.accessToken}` } : {}),
        onUnauthorized: async () => {
          if (!tokens?.refreshToken) return false;
          if (now() - lastRefresh < 5000) return true;
          try {
            const next = await refreshOnce(tokens.refreshToken);
            tokens = { ...next, refreshToken: next.refreshToken ?? tokens.refreshToken };
            lastRefresh = now();
            const payload: SessionPayload = { t: tokens };
            if (current.subject !== undefined) payload.s = current.subject;
            cookies.push(sessionCookie(await sealSession(payload)));
            return true;
          } catch (error) {
            report(error, 'refresh');
            if (error instanceof OAuthError) {
              tokens = undefined;
              cookies.push(clearSession());
            }
            return false;
          }
        },
      };
      const result: { auth: AuthStrategy; cookies(): string[]; authenticated: boolean; subject?: string } = { auth, cookies: () => [...cookies], authenticated: tokens !== undefined };
      if (current.subject !== undefined) result.subject = current.subject;
      return result;
    },
  };
}

/**
 * Makes a response of a signed-in user private (`Cache-Control: private, no-store`) and adds the session cookies:
 * a page rendered with a user's token must never land in a shared cache.
 *
 * @example
 * ```ts
 * import { withSession } from '@exponentialcms/auth/server';
 *
 * const session = await auth.getSession(request);
 * return withSession(new Response(html, { headers: { 'Content-Type': 'text/html' } }), session);
 * declare const auth: import('@exponentialcms/auth/server').AuthHandlers;
 * declare const request: Request;
 * declare const html: string;
 * ```
 */
export function withSession(response: Response, session: { tokens?: TokenSet | undefined; authenticated?: boolean; setCookie: readonly string[] }): Response {
  const headers = new Headers(response.headers);
  for (const cookie of session.setCookie) headers.append('Set-Cookie', cookie);
  if (session.tokens !== undefined || session.authenticated === true) {
    headers.set('Cache-Control', 'private, no-store');
    headers.delete('Cache-Tag');
    headers.delete('Surrogate-Key');
    headers.delete('Surrogate-Control');
    headers.delete('CDN-Cache-Control');
    const vary = headers.get('Vary');
    if (!vary || !/\bcookie\b/i.test(vary)) headers.set('Vary', vary ? `${vary}, Cookie` : 'Cookie');
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
