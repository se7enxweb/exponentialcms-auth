/**
 * @exponentialcms/auth/server: the back end for front end (BFF) pattern for server-rendered apps. The server is the
 * OAuth client (with its secret, and PKCE); the browser only holds an encrypted HttpOnly cookie and never sees a
 * token. Handlers take a Web `Request` and answer a Web `Response`, so they run in Next route handlers, Nuxt/Nitro,
 * SvelteKit, Astro, Remix, Hono, Deno and Bun as they are.
 */

import type { AuthStrategy } from '@exponentialcms/client';
import { accountLinks } from './account.js';
import { createCookieSealer, serializeCookie, type CookieSealer } from './cookie.js';
import { base64UrlEncode, sha256 } from './crypto.js';
import type { AuthorizationServer, ClientConfig, FetchLike } from './endpoints.js';
import { AuthError, OAuthError, isGrantRefused } from './errors.js';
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
import { idTokenValidator, type IdTokenClaims } from './oidc.js';

export { createCookieSealer, serializeCookie } from './cookie.js';
export type { CookieAttributes, CookieSealer, CookieSealerOptions, OpenedCookie } from './cookie.js';

/**
 * Coordinates refreshes of one grant. The kernel rotates the refresh token on every refresh, so only one refresh
 * per refresh token may reach it; parallel and slightly late requests of the same browser must get that one result.
 * The default ({@link memoryRefreshCoordinator}) does this within one process. With several server instances, give
 * all of them a shared implementation (a lock and a short result cache in Redis or the like: store the result
 * encrypted, it holds tokens), or route each user to one instance (sticky sessions).
 *
 * @example
 * ```ts
 * import type { TokenSet } from '@exponentialcms/auth';
 * import { createAuthHandlers, type AuthHandlersOptions, type RefreshCoordinator } from '@exponentialcms/auth/server';
 *
 * // several server instances: one refresh per grant through a lock in a shared store
 * const shared: RefreshCoordinator = {
 *   run: (key, refresh) => store.withLock(`refresh:${key}`, refresh),
 * };
 * const auth = createAuthHandlers({ ...options, refreshCoordinator: shared });
 * declare const store: { withLock(name: string, run: () => Promise<TokenSet>): Promise<TokenSet> };
 * declare const options: AuthHandlersOptions;
 * ```
 */
export interface RefreshCoordinator {
  /**
   * Runs `refresh` for the grant `key` at most once at a time, and hands callers with the same key the same result
   * for a short time afterwards. `key` is a SHA-256 of the refresh token (base64url), never the token itself.
   */
  run(key: string, refresh: () => Promise<TokenSet>): Promise<TokenSet>;
}

/**
 * The in-process refresh coordinator: one refresh per grant at a time, and its result kept for `resultTtlMs`
 * (default 30 s) for late requests that still carry the old cookie. Failures are not kept.
 *
 * @example
 * ```ts
 * import { createAuthHandlers, memoryRefreshCoordinator } from '@exponentialcms/auth/server';
 *
 * const auth = createAuthHandlers({ ...options, refreshCoordinator: memoryRefreshCoordinator({ resultTtlMs: 10_000 }) });
 * declare const options: import('@exponentialcms/auth/server').AuthHandlersOptions;
 * ```
 */
export function memoryRefreshCoordinator(options: { resultTtlMs?: number; now?: () => number } = {}): RefreshCoordinator {
  const ttl = options.resultTtlMs ?? 30_000;
  const now = options.now ?? Date.now;
  const entries = new Map<string, { promise: Promise<TokenSet>; at: number }>();
  return {
    run(key, refresh) {
      const at = now();
      for (const [k, entry] of entries) if (at - entry.at > ttl) entries.delete(k);
      const existing = entries.get(key);
      if (existing) return existing.promise;
      const promise = refresh();
      entries.set(key, { promise, at });
      promise.catch(() => {
        if (entries.get(key)?.promise === promise) entries.delete(key);
      });
      return promise;
    },
  };
}

/**
 * Options of {@link createAuthHandlers}.
 *
 * @example
 * ```ts
 * import { exponentialServer } from '@exponentialcms/auth';
 * import { createAuthHandlers, type AuthHandlersOptions } from '@exponentialcms/auth/server';
 *
 * const options: AuthHandlersOptions = {
 *   server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
 *   client: {
 *     clientId: 'my-app',
 *     clientSecret: process.env['EXP_CLIENT_SECRET'] ?? '',
 *     redirectUri: 'https://app.example.com/auth/callback',
 *   },
 *   secrets: [process.env['AUTH_SECRET'] ?? ''],
 *   errorPath: '/sign-in-failed',
 *   onError: (error, step) => console.error(`auth step ${step} failed`, error),
 * };
 * export const auth = createAuthHandlers(options);
 * ```
 */
export interface AuthHandlersOptions {
  server: AuthorizationServer;
  /** The server-side client: with its secret (confidential), registered with the callback address as end point. */
  client: ClientConfig;
  /**
   * Cookie secrets, current first. Random values of at least 32 characters (`openssl rand -base64 48`), never a
   * password or a phrase. Add a new one in front to rotate; drop the old one after `absoluteMaxAgeSeconds`.
   */
  secrets: readonly string[];
  /** Where the routes live (default `/auth`): `/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/refresh`, `/auth/session`. */
  basePath?: string;
  /** The session cookie (default `__Host-exp-session`; `exp-session` without Secure on localhost). */
  cookieName?: string;
  /** The prefix of the cookies of running sign-ins, one per sign-in (default `__Host-exp-auth-tx`). */
  transactionCookieName?: string;
  /** Sign-ins that may run at once in one browser (tabs), default 5; a further one clears the others. */
  maxPendingSignIns?: number;
  /** Secure cookies (default true; false only when the redirect URI is http on localhost). */
  secure?: boolean;
  /** SameSite of the session cookie (default Lax; the sign-in cookie is always Lax, the callback is a top-level navigation). */
  sameSite?: 'Lax' | 'Strict';
  /** How long a session lives without use, in seconds (default 30 days, the kernel's RefreshTokenTTL). */
  sessionMaxAgeSeconds?: number;
  /**
   * The longest a session lives from the sign-in, however often it is refreshed, in seconds (default 30 days). The
   * kernel's refresh tokens slide without an end; this puts one on the session.
   */
  absoluteMaxAgeSeconds?: number;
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
  /** Shares refreshes between requests (default: in this process only; see RefreshCoordinator). */
  refreshCoordinator?: RefreshCoordinator;
  /** Errors of sign-in, refresh and sign-out, for your log. Messages contain no tokens. */
  onError?: (error: unknown, step: 'login' | 'callback' | 'refresh' | 'logout') => void;
  fetch?: FetchLike;
  now?: () => number;
}

/**
 * The session of a request.
 *
 * @example
 * ```ts
 * import { withSession, type AuthHandlers, type ServerSession } from '@exponentialcms/auth/server';
 *
 * async function page(auth: AuthHandlers, request: Request): Promise<Response> {
 *   const session: ServerSession = await auth.getSession(request);
 *   return withSession(new Response(session.tokens ? 'Welcome back' : 'Hello'), session);
 * }
 * ```
 */
export interface ServerSession {
  /** The tokens (server-side only: never send them to the browser). Undefined when signed out. */
  tokens: TokenSet | undefined;
  /** The `sub` of the validated id_token (OpenID Connect servers). */
  subject?: string;
  /** When the user signed in, seconds since the epoch. */
  authTime?: number;
  /** Set-Cookie values to add to the response (a refreshed or re-sealed session, or a cleared one). */
  setCookie: string[];
}

/**
 * The handlers.
 *
 * @example
 * ```ts
 * import type { AuthHandlers } from '@exponentialcms/auth/server';
 *
 * // any server with Web Request and Response (Hono, Bun.serve, Deno.serve, a Worker ...)
 * async function serve(auth: AuthHandlers, request: Request): Promise<Response> {
 *   return (await auth.handle(request)) ?? new Response('the application');
 * }
 * ```
 */
export interface AuthHandlers {
  /** GET: starts a sign-in (`?returnTo=/path&provider=google`). */
  login(request: Request): Promise<Response>;
  /** GET: the end point registered for the client. */
  callback(request: Request): Promise<Response>;
  /** POST (same origin): signs out. */
  logout(request: Request): Promise<Response>;
  /** POST (same origin): refreshes now. 204; 401 when the grant is gone; 502 when the site failed (session kept). */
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
  /** The sign-in time, seconds since the epoch: the absolute lifetime counts from it. */
  a: number;
}

type TransactionPayload = AuthTransaction;

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };
const MAX_COOKIE = 3900;
const STATE = /^[A-Za-z0-9_-]{16,128}$/;

function cookieEntries(header: string | null): [string, string][] {
  if (!header) return [];
  const out: [string, string][] = [];
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) out.push([part.slice(0, eq).trim(), part.slice(eq + 1).trim()]);
  }
  return out;
}

function readCookieValue(header: string | null, name: string): string | undefined {
  return cookieEntries(header).find(([n]) => n === name)?.[1];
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

function refused(error: unknown): boolean {
  return isGrantRefused(error) || (error instanceof AuthError && error.code === 'login_required');
}

async function hashOf(prefix: string, value: string, length: number): Promise<string> {
  return base64UrlEncode(await sha256(`${prefix}${value}`)).slice(0, length);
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
  const nowS = (): number => Math.floor(now() / 1000);
  const redirectUrl = new URL(client.redirectUri);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(redirectUrl.hostname);
  const secure = options.secure ?? true;
  if (!secure && !(local && redirectUrl.protocol === 'http:')) {
    throw new AuthError('insecure_transport', 'Cookies without Secure are allowed only for an http://localhost redirect URI');
  }
  if (secure && redirectUrl.protocol !== 'https:' && !local) throw new AuthError('insecure_transport', 'The redirect URI must use https');
  const cookieName = options.cookieName ?? (secure ? '__Host-exp-session' : 'exp-session');
  const txPrefix = options.transactionCookieName ?? (secure ? '__Host-exp-auth-tx' : 'exp-auth-tx');
  const maxPending = Math.max(1, options.maxPendingSignIns ?? 5);
  const sameSite = options.sameSite ?? 'Lax';
  const sessionMaxAge = options.sessionMaxAgeSeconds ?? 30 * 24 * 3600;
  const absoluteMaxAge = options.absoluteMaxAgeSeconds ?? 30 * 24 * 3600;
  const basePath = (options.basePath ?? '/auth').replace(/\/+$/, '');
  const allowedOrigins = new Set(options.allowedOrigins ?? [redirectUrl.origin]);
  const sealer: CookieSealer = createCookieSealer({ secrets: options.secrets, now });
  const coordinator = options.refreshCoordinator ?? memoryRefreshCoordinator({ now });
  const requestOptions = (): { fetch?: FetchLike; now: () => number } => (options.fetch ? { fetch: options.fetch, now } : { now });
  // created on first use: an OAuth-only provider without jwks_uri works as long as no id_token is involved
  let validator: ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) | undefined;
  const getValidator = (): ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) =>
    (validator ??= idTokenValidator(server, client, options.fetch ? { fetch: options.fetch, now } : { now }));
  const report = (error: unknown, step: 'login' | 'callback' | 'refresh' | 'logout'): void => {
    try {
      options.onError?.(error, step);
    } catch {
      // a failing logger never breaks a sign-in
    }
  };

  const remaining = (payload: Pick<SessionPayload, 'a'>): number => Math.min(sessionMaxAge, payload.a + absoluteMaxAge - nowS());
  const sessionCookie = (value: string, maxAge: number): string => serializeCookie(cookieName, value, { maxAge, secure, sameSite });
  const clearSession = (): string => serializeCookie(cookieName, '', { maxAge: 0, secure, sameSite });
  const txName = async (state: string): Promise<string> => `${txPrefix}-${await hashOf('@exponentialcms/auth tx ', state, 16)}`;
  const txCookie = (name: string, value: string): string => serializeCookie(name, value, { maxAge: TRANSACTION_MAX_AGE_MS / 1000, secure, sameSite: 'Lax' });
  const clearTx = (name: string): string => serializeCookie(name, '', { maxAge: 0, secure, sameSite: 'Lax' });

  /** The Set-Cookie of a session, or a clearing one when its absolute lifetime is over. */
  const sessionSetCookie = async (payload: SessionPayload): Promise<string | undefined> => {
    const maxAge = remaining(payload);
    if (maxAge <= 0) return undefined;
    let sealed = await sealer.seal(cookieName, payload, maxAge);
    if (sealed.length + cookieName.length > MAX_COOKIE && payload.t.idToken) {
      // the id_token is the large part; the session works without it (it only serves as id_token_hint)
      const smaller: SessionPayload = { ...payload, t: { ...payload.t } };
      delete smaller.t.idToken;
      sealed = await sealer.seal(cookieName, smaller, maxAge);
    }
    if (sealed.length + cookieName.length > MAX_COOKIE) throw new AuthError('invalid_response', 'The session does not fit into a cookie');
    return sessionCookie(sealed, maxAge);
  };

  const refreshOnce = async (refreshToken: string): Promise<TokenSet> =>
    coordinator.run(await hashOf('@exponentialcms/auth refresh ', refreshToken, 43), () => refreshTokens(server, client, refreshToken, requestOptions()));

  // POST from this app only. Sec-Fetch-Site same-origin is enough; same-site and cross-site requests (an app on
  // another origin of the allow-list) also need an allowed Origin; without Fetch Metadata the Origin decides.
  const sameOrigin = (request: Request): boolean => {
    const site = request.headers.get('Sec-Fetch-Site');
    const origin = request.headers.get('Origin');
    if (site === 'same-origin') return true;
    if (site === 'none') return false;
    return origin !== null && allowedOrigins.has(origin);
  };

  const openSessionWithKey = async (request: Request): Promise<{ payload: SessionPayload; rotated: boolean } | undefined> => {
    const opened = await sealer.open<SessionPayload>(cookieName, readCookieValue(request.headers.get('Cookie'), cookieName));
    const value = opened?.value;
    if (!opened || !value || typeof value.t?.accessToken !== 'string' || typeof value.a !== 'number') return undefined;
    // the absolute lifetime counts from the sign-in, however often the session was refreshed
    if (remaining(value) <= 0) return undefined;
    return { payload: value, rotated: opened.rotated };
  };
  const openSession = async (request: Request): Promise<SessionPayload | undefined> => (await openSessionWithKey(request))?.payload;

  const getSession = async (request: Request): Promise<ServerSession> => {
    const raw = readCookieValue(request.headers.get('Cookie'), cookieName);
    const opened = await openSessionWithKey(request);
    if (!opened) return { tokens: undefined, setCookie: raw !== undefined ? [clearSession()] : [] };
    const payload = opened.payload;
    const session: ServerSession = { tokens: payload.t, authTime: payload.a, setCookie: [] };
    if (payload.s !== undefined) session.subject = payload.s;
    let changed = opened.rotated;
    const used = payload.t.refreshToken;
    if (used && isExpiring(payload.t, options.skewSeconds ?? 60, now())) {
      try {
        const next = await refreshOnce(used);
        session.tokens = { ...next, refreshToken: next.refreshToken ?? used };
        if (payload.t.idToken && !session.tokens.idToken) session.tokens.idToken = payload.t.idToken;
        changed = true;
      } catch (error) {
        report(error, 'refresh');
        // only a refusal of this very grant ends the session; a transient failure keeps it (the access token may
        // still work, and the next request tries again)
        if (refused(error) && payload.t.refreshToken === used) return { tokens: undefined, setCookie: [clearSession()] };
      }
    }
    if (changed && session.tokens) {
      const next: SessionPayload = { t: session.tokens, a: payload.a };
      if (session.subject !== undefined) next.s = session.subject;
      const cookie = await sessionSetCookie(next);
      session.setCookie.push(cookie ?? clearSession());
    }
    return session;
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

  const login = async (request: Request): Promise<Response> => {
    if (request.method !== 'GET' && request.method !== 'HEAD') return text(405, 'Method not allowed', [], { Allow: 'GET' });
    try {
      const url = new URL(request.url);
      const loginOptions: AuthorizationRequestOptions = {
        returnTo: safeReturnPath(url.searchParams.get('returnTo') ?? options.defaultReturnTo ?? '/'),
        now,
      };
      const provider = url.searchParams.get('provider');
      if (provider) loginOptions.provider = provider;
      const prompt = url.searchParams.get('prompt');
      if (prompt === 'login' || prompt === 'none' || prompt === 'consent' || prompt === 'create') loginOptions.prompt = prompt;
      const { url: target, transaction } = await createAuthorizationRequest(server, client, loginOptions);
      const cookies: string[] = [];
      // one cookie per sign-in, so sign-ins in two tabs do not overwrite each other; too many: start over
      const pending = cookieEntries(request.headers.get('Cookie')).filter(([name]) => name.startsWith(`${txPrefix}-`));
      if (pending.length >= maxPending) for (const [name] of pending) cookies.push(clearTx(name));
      const name = await txName(transaction.state);
      const payload: TransactionPayload = { ...transaction };
      cookies.push(txCookie(name, await sealer.seal(name, payload, TRANSACTION_MAX_AGE_MS / 1000)));
      return redirect(target, 302, cookies);
    } catch (error) {
      report(error, 'login');
      return fail(error);
    }
  };

  const callback = async (request: Request): Promise<Response> => {
    if (request.method !== 'GET') return text(405, 'Method not allowed', [], { Allow: 'GET' });
    const cookies: string[] = [];
    try {
      const state = new URL(request.url).searchParams.get('state');
      if (!state || !STATE.test(state)) throw new AuthError('state_mismatch', 'The callback has no usable state');
      const name = await txName(state);
      cookies.push(clearTx(name));
      const opened = await sealer.open<TransactionPayload>(name, readCookieValue(request.headers.get('Cookie'), name));
      if (!opened) throw new AuthError('state_mismatch', 'No sign-in of this browser is waiting (expired, or started elsewhere)');
      const transaction = opened.value;
      checkTransactionAge(transaction, now());
      const { code } = parseCallback(request.url, transaction.state, server);
      const tokens = await exchangeCode(server, client, { code, transaction }, requestOptions());
      const payload: SessionPayload = { t: tokens, a: nowS() };
      const openid = (transaction.scope ?? '').split(/\s+/).includes('openid');
      if (openid && !tokens.idToken) throw new AuthError('id_token_invalid', 'The server sent no id_token for the scope openid');
      if (tokens.idToken) {
        let validate: ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) | undefined;
        try {
          validate = getValidator();
        } catch (error) {
          if (openid) throw error;
        }
        if (validate) {
          const claims = await validate(tokens.idToken, transaction.nonce);
          payload.s = claims.sub;
        } else {
          // not asked for and not verifiable: never kept
          delete payload.t.idToken;
        }
      }
      const cookie = await sessionSetCookie(payload);
      if (cookie) cookies.push(cookie);
      return redirect(safeReturnPath(transaction.returnTo), 302, cookies, { 'Referrer-Policy': 'no-referrer' });
    } catch (error) {
      report(error, 'callback');
      return fail(error, cookies);
    }
  };

  const logout = async (request: Request): Promise<Response> => {
    if (request.method !== 'POST') return text(405, 'Method not allowed', [], { Allow: 'POST' });
    if (!sameOrigin(request)) return text(403, 'Cross-site request refused');
    const payload = await openSession(request);
    const tokens = payload?.t;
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
    const payload = await openSession(request);
    const used = payload?.t.refreshToken;
    if (!payload || !used) return text(401, 'Not signed in');
    try {
      const next = await refreshOnce(used);
      const updated: SessionPayload = { t: { ...next, refreshToken: next.refreshToken ?? used }, a: payload.a };
      if (payload.t.idToken && !updated.t.idToken) updated.t.idToken = payload.t.idToken;
      if (payload.s !== undefined) updated.s = payload.s;
      const cookie = await sessionSetCookie(updated);
      if (!cookie) return text(401, 'Sign in again', [clearSession()]);
      const headers = new Headers(NO_STORE);
      headers.append('Set-Cookie', cookie);
      return new Response(null, { status: 204, headers });
    } catch (error) {
      report(error, 'refresh');
      if (refused(error)) return text(401, 'Sign in again', [clearSession()]);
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
          const used = tokens?.refreshToken;
          if (!tokens || !used) return false;
          if (now() - lastRefresh < 5000) return true;
          try {
            const next = await refreshOnce(used);
            tokens = { ...next, refreshToken: next.refreshToken ?? used };
            lastRefresh = now();
            const payload: SessionPayload = { t: tokens, a: current.authTime ?? nowS() };
            if (current.subject !== undefined) payload.s = current.subject;
            cookies.push((await sessionSetCookie(payload)) ?? clearSession());
            return true;
          } catch (error) {
            report(error, 'refresh');
            // clear only when the grant that was refused is still the one this request holds
            if (refused(error) && tokens?.refreshToken === used) {
              tokens = undefined;
              cookies.push(clearSession());
            }
            return false;
          }
        },
      };
      const result: { auth: AuthStrategy; cookies(): string[]; authenticated: boolean; subject?: string } = {
        auth,
        cookies: () => [...cookies],
        authenticated: tokens !== undefined,
      };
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
 * async function page(request: Request): Promise<Response> {
 *   const session = await auth.getSession(request);
 *   return withSession(new Response(html, { headers: { 'Content-Type': 'text/html' } }), session);
 * }
 * declare const auth: import('@exponentialcms/auth/server').AuthHandlers;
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
