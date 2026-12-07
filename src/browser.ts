/**
 * @exponentialcms/auth/browser: sign-in for single-page apps (a public client: no secret). The browser goes to the
 * site, where the login form, two-step sign-in, passkeys, social login and consent happen, and comes back with a
 * code; the code is exchanged with PKCE for tokens.
 *
 * Tokens stay in memory by default. A server-rendered app should use `@exponentialcms/auth/server` instead, where
 * the browser never sees a token.
 */

import type { AuthStrategy } from '@exponentialcms/client';
import { accountLinks } from './account.js';
import type { AuthorizationServer, ClientConfig, FetchLike } from './endpoints.js';
import { AuthError } from './errors.js';
import {
  TRANSACTION_MAX_AGE_MS,
  checkTransactionAge,
  createAuthorizationRequest,
  exchangeCode,
  parseCallback,
  refreshTokens,
  revokeToken,
  safeReturnPath,
  type AuthTransaction,
  type AuthorizationRequestOptions,
  type TokenSet,
} from './flow.js';
import { KernelPieceMissingError } from './kernel.js';
import { createTokenManager, memoryStorage, type TokenChangeReason, type TokenManager, type TokenStorage } from './manager.js';
import { idTokenValidator, type IdTokenClaims } from './oidc.js';

/**
 * The parts of `window` this module uses (pass a fake in tests).
 *
 * @example
 * ```ts
 * import { createBrowserAuth, type WindowLike } from '@exponentialcms/auth/browser';
 *
 * // a stand-in window for tests: navigation is recorded, not done
 * const visited: string[] = [];
 * const fakeWindow: WindowLike = {
 *   location: { href: 'https://app.example.com/', assign: (url) => void visited.push(url) },
 * };
 * const auth = createBrowserAuth({ server, client, window: fakeWindow });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface WindowLike {
  location: { href: string; assign(url: string): void };
  history?: { state: unknown; replaceState(data: unknown, unused: string, url?: string | URL | null): void };
  sessionStorage?: StorageLike;
  localStorage?: StorageLike;
}

/**
 * The part of the Web Storage API this module uses.
 *
 * @example
 * ```ts
 * import { createBrowserAuth, type StorageLike } from '@exponentialcms/auth/browser';
 *
 * const store: StorageLike = window.sessionStorage;
 * const auth = createBrowserAuth({ server, client, storage: 'session', window: { location, sessionStorage: store } });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  readonly length: number;
  key(index: number): string | null;
}

/**
 * The part of the Web Locks API (`navigator.locks`) used to refresh one tab at a time.
 *
 * @example
 * ```ts
 * import { createBrowserAuth, type LockManagerLike } from '@exponentialcms/auth/browser';
 *
 * // one refresh at a time without the Web Locks API: a queue per lock name
 * const queues = new Map<string, Promise<unknown>>();
 * const locks: LockManagerLike = {
 *   request(name, callback) {
 *     const run = (queues.get(name) ?? Promise.resolve()).then(callback, callback);
 *     queues.set(name, run.catch(() => undefined));
 *     return run;
 *   },
 * };
 * const auth = createBrowserAuth({ server, client, storage: 'session', locks });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

/**
 * Where tokens are kept in the browser.
 *
 * @example
 * ```ts
 * import { createBrowserAuth, type BrowserTokenStorage } from '@exponentialcms/auth/browser';
 *
 * const storage: BrowserTokenStorage = 'session'; // survives a reload of the tab; 'memory' is the default
 * const auth = createBrowserAuth({ server, client, storage });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export type BrowserTokenStorage = 'memory' | 'session' | 'local' | TokenStorage;

/**
 * Options of {@link createBrowserAuth}.
 *
 * @example
 * ```ts
 * import { exponentialServer } from '@exponentialcms/auth';
 * import { createBrowserAuth, type BrowserAuthOptions } from '@exponentialcms/auth/browser';
 *
 * const options: BrowserAuthOptions = {
 *   server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
 *   client: { clientId: 'my-spa', redirectUri: 'https://app.example.com/callback' },
 *   onChange: (tokens) => console.log(tokens ? 'signed in' : 'signed out'),
 * };
 * const auth = createBrowserAuth(options);
 * ```
 */
export interface BrowserAuthOptions {
  server: AuthorizationServer;
  /** A public client: a clientSecret here is refused (it would be readable by anyone). */
  client: ClientConfig;
  /**
   * `memory` (default): lost on reload; the next login() passes the site without a form while the site session
   * lives. `session`: sessionStorage, survives a reload in the tab, readable by any script of the origin. `local`:
   * localStorage, also kept after the browser closes; needs `allowPersistentStorage: true`. Or your own store.
   */
  storage?: BrowserTokenStorage;
  /** Required for `local`: you accept that tokens outlive the tab and are exposed to any XSS on the origin. */
  allowPersistentStorage?: boolean;
  /** The key prefix in Web Storage (default `exp-auth`). */
  storageKey?: string;
  /** The Web Locks API (default `navigator.locks` where the browser has it). */
  locks?: LockManagerLike;
  /** Warnings about the storage choice, given each time an auth is created with session or local storage (default console.warn). */
  onWarning?: (message: string) => void;
  /** Called after sign-in, refresh, sign-out and a refused refresh. */
  onChange?: (tokens: TokenSet | undefined, reason: TokenChangeReason) => void;
  /** Refresh this many seconds before expiry (default 60). */
  skewSeconds?: number;
  /** How long a sign-in may take between redirect and callback (default ten minutes). */
  transactionMaxAgeMs?: number;
  fetch?: FetchLike;
  window?: WindowLike;
  now?: () => number;
}

/**
 * Options of login().
 *
 * @example
 * ```ts
 * import type { BrowserAuth, BrowserLoginOptions } from '@exponentialcms/auth/browser';
 *
 * const options: BrowserLoginOptions = { returnTo: '/account', provider: 'google' };
 * await auth.login(options);
 * declare const auth: BrowserAuth;
 * ```
 */
export type BrowserLoginOptions = Pick<AuthorizationRequestOptions, 'returnTo' | 'scope' | 'prompt' | 'provider' | 'loginHint' | 'extraParams'>;

/**
 * The result of handleRedirectCallback().
 *
 * @example
 * ```ts
 * import type { BrowserAuth, CallbackResult } from '@exponentialcms/auth/browser';
 *
 * if (auth.isCallback()) {
 *   const result: CallbackResult = await auth.handleRedirectCallback();
 *   history.replaceState(null, '', result.returnTo);
 * }
 * declare const auth: BrowserAuth;
 * ```
 */
export interface CallbackResult {
  /** The application path to go to (already checked). */
  returnTo: string;
  tokens: TokenSet;
  /** The validated id_token claims (OpenID Connect servers). */
  claims?: IdTokenClaims;
}

/**
 * Options of logout().
 *
 * @example
 * ```ts
 * import type { BrowserAuth, BrowserLogoutOptions } from '@exponentialcms/auth/browser';
 *
 * const options: BrowserLogoutOptions = { revoke: 'if-supported', siteLogout: true };
 * await auth.logout(options);
 * declare const auth: BrowserAuth;
 * ```
 */
export interface BrowserLogoutOptions {
  /**
   * `if-supported` (default): revoke the refresh token where the server offers revocation; `true`: require it (on
   * Exponential 6.0.15 the local tokens are cleared and then KernelPieceMissingError is thrown); `false`: never.
   */
  revoke?: boolean | 'if-supported';
  /** Also end the site's own session: the browser goes to the site's logout page. */
  siteLogout?: boolean;
}

/**
 * Browser sign-in.
 *
 * @example
 * ```ts
 * import type { BrowserAuth } from '@exponentialcms/auth/browser';
 *
 * async function authorization(auth: BrowserAuth): Promise<Record<string, string>> {
 *   const token = await auth.getAccessToken();
 *   return token ? { Authorization: `Bearer ${token}` } : {};
 * }
 * ```
 */
export interface BrowserAuth {
  /** Sends the browser to the site to sign in. */
  login(options?: BrowserLoginOptions): Promise<void>;
  /** The sign-in address, with the transaction stored (for a popup or a link). */
  buildLoginUrl(options?: BrowserLoginOptions): Promise<string>;
  /** Whether an address is a callback of this app (has state and code or error). */
  isCallback(url?: string): boolean;
  /** Completes the sign-in on the callback page and removes code and state from the address bar. */
  handleRedirectCallback(url?: string): Promise<CallbackResult>;
  /** The current access token (refreshed when near expiry), undefined when signed out. */
  getAccessToken(): Promise<string | undefined>;
  isAuthenticated(): Promise<boolean>;
  /** An auth strategy for createClient({ auth }). */
  authStrategy(): AuthStrategy;
  /** Signs out on this side (and revokes / ends the site session as asked). */
  logout(options?: BrowserLogoutOptions): Promise<void>;
  readonly manager: TokenManager;
}

interface StoredTransaction extends AuthTransaction {
  v: 1;
}

function webStorageTokens(storage: StorageLike, key: string): TokenStorage {
  return {
    get() {
      try {
        const raw = storage.getItem(key);
        if (!raw) return undefined;
        const value: unknown = JSON.parse(raw);
        if (typeof value === 'object' && value !== null && typeof (value as TokenSet).accessToken === 'string') return value as TokenSet;
      } catch {
        // unreadable: treated as signed out
      }
      return undefined;
    },
    set(tokens) {
      try {
        if (tokens) storage.setItem(key, JSON.stringify(tokens));
        else storage.removeItem(key);
      } catch {
        // storage full or blocked: the tokens stay unsaved
      }
    },
  };
}

/**
 * Browser sign-in with the authorization code flow and PKCE.
 *
 * @example
 * ```ts
 * import { exponentialServer } from '@exponentialcms/auth';
 * import { createBrowserAuth } from '@exponentialcms/auth/browser';
 * import { createClient } from '@exponentialcms/client';
 *
 * const auth = createBrowserAuth({
 *   server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
 *   client: { clientId: 'spa', redirectUri: 'https://app.example.com/callback' },
 * });
 * if (auth.isCallback()) history.replaceState(null, '', (await auth.handleRedirectCallback()).returnTo);
 * const api = createClient({ url: 'https://www.example.com', auth: auth.authStrategy() });
 * document.querySelector('#login')?.addEventListener('click', () => void auth.login({ returnTo: '/account' }));
 * ```
 */
export function createBrowserAuth(options: BrowserAuthOptions): BrowserAuth {
  const { server, client } = options;
  if (client.clientSecret) {
    throw new AuthError('invalid_config', 'A browser app is a public client: never put a client secret in browser code');
  }
  const win: WindowLike | undefined = options.window ?? (globalThis as { window?: WindowLike }).window;
  const now = options.now ?? Date.now;
  const prefix = options.storageKey ?? 'exp-auth';
  const warn = options.onWarning ?? ((message: string) => console.warn(message));
  const maxAge = options.transactionMaxAgeMs ?? TRANSACTION_MAX_AGE_MS;

  let tokenStorage: TokenStorage;
  const choice = options.storage ?? 'memory';
  if (choice === 'memory') {
    tokenStorage = memoryStorage();
  } else if (choice === 'session') {
    if (!win?.sessionStorage) throw new AuthError('invalid_config', 'sessionStorage is not available');
    warn('@exponentialcms/auth: tokens in sessionStorage can be read by any script on this origin; keep a strict Content-Security-Policy.');
    tokenStorage = webStorageTokens(win.sessionStorage, `${prefix}:tokens`);
  } else if (choice === 'local') {
    if (!options.allowPersistentStorage) {
      throw new AuthError('invalid_config', 'storage "local" keeps tokens after the browser closes: set allowPersistentStorage: true to accept that');
    }
    if (!win?.localStorage) throw new AuthError('invalid_config', 'localStorage is not available');
    warn('@exponentialcms/auth: tokens in localStorage outlive the tab and can be read by any script on this origin; prefer memory or a server (BFF).');
    tokenStorage = webStorageTokens(win.localStorage, `${prefix}:tokens`);
  } else {
    tokenStorage = choice;
  }

  const requestOptions = (): { fetch?: FetchLike; now: () => number } => (options.fetch ? { fetch: options.fetch, now } : { now });
  const locks = options.locks ?? (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
  // Tabs sharing session or local storage refresh one at a time (Web Locks): the kernel rotates the refresh token,
  // so a second tab must not send the one the first has just used. Inside the lock the storage is read again; when
  // another tab refreshed meanwhile, its tokens are taken instead of refreshing.
  const refresh = async (refreshToken: string): Promise<TokenSet> => {
    const run = async (): Promise<TokenSet> => {
      const stored = await tokenStorage.get();
      if (stored?.refreshToken && stored.refreshToken !== refreshToken) return stored;
      const next = await refreshTokens(server, client, refreshToken, requestOptions());
      // stored while the lock is held, so the next tab in line sees the new refresh token
      if (choice !== 'memory') await tokenStorage.set(next);
      return next;
    };
    if (!locks || choice === 'memory') return run();
    return locks.request(`${prefix}:refresh`, run);
  };
  const managerOptions: Parameters<typeof createTokenManager>[0] = {
    refresh,
    storage: tokenStorage,
    now,
  };
  if (options.skewSeconds !== undefined) managerOptions.skewSeconds = options.skewSeconds;
  if (options.onChange) managerOptions.onChange = options.onChange;
  const manager = createTokenManager(managerOptions);

  // created on first use: an OAuth-only provider without jwks_uri works as long as no id_token is involved
  let validator: ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) | undefined;
  const getValidator = (): ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) =>
    (validator ??= idTokenValidator(server, client, options.fetch ? { fetch: options.fetch, now } : { now }));

  const txStorage = (): StorageLike => {
    if (!win?.sessionStorage) throw new AuthError('invalid_config', 'sessionStorage is needed to keep the sign-in across the redirect');
    return win.sessionStorage;
  };
  const txKey = (state: string): string => `${prefix}:tx:${state}`;

  const pruneTransactions = (storage: StorageLike): void => {
    const stale: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (!key?.startsWith(`${prefix}:tx:`)) continue;
      try {
        const tx = JSON.parse(storage.getItem(key) ?? 'null') as StoredTransaction | null;
        if (!tx || now() - tx.createdAt > maxAge) stale.push(key);
      } catch {
        stale.push(key);
      }
    }
    for (const key of stale) storage.removeItem(key);
  };

  const buildLoginUrl = async (loginOptions: BrowserLoginOptions = {}): Promise<string> => {
    const storage = txStorage();
    pruneTransactions(storage);
    const { url, transaction } = await createAuthorizationRequest(server, client, { ...loginOptions, now });
    const stored: StoredTransaction = { ...transaction, v: 1 };
    storage.setItem(txKey(transaction.state), JSON.stringify(stored));
    return url;
  };

  const currentUrl = (url?: string): URL => {
    const href = url ?? win?.location.href;
    if (!href) throw new AuthError('invalid_config', 'No callback address');
    return new URL(href);
  };

  const cleanAddressBar = (url: URL): void => {
    if (!win?.history || url.href !== win.location.href) return;
    const clean = new URL(url.href);
    // expires_in: Exponential 6.0.15 sends the code's lifetime with it
    for (const name of ['code', 'state', 'error', 'error_description', 'error_uri', 'iss', 'session_state', 'expires_in']) clean.searchParams.delete(name);
    win.history.replaceState(win.history.state, '', clean.pathname + clean.search + clean.hash);
  };

  return {
    manager,
    buildLoginUrl,
    async login(loginOptions = {}) {
      const url = await buildLoginUrl(loginOptions);
      if (!win) throw new AuthError('invalid_config', 'login() needs a window; use buildLoginUrl() elsewhere');
      win.location.assign(url);
    },
    isCallback(url) {
      try {
        const params = currentUrl(url).searchParams;
        return params.has('state') && (params.has('code') || params.has('error'));
      } catch {
        return false;
      }
    },
    async handleRedirectCallback(url) {
      const callback = currentUrl(url);
      try {
        const state = callback.searchParams.get('state');
        if (!state) throw new AuthError('missing_state', 'The callback has no state');
        if (!/^[A-Za-z0-9_-]{16,128}$/.test(state)) throw new AuthError('state_mismatch', 'The state of the callback is not one of this app');
        const storage = txStorage();
        const raw = storage.getItem(txKey(state));
        // one use: a replayed callback finds nothing
        storage.removeItem(txKey(state));
        if (!raw) throw new AuthError('state_mismatch', 'No sign-in of this browser has this state (started elsewhere, or used already)');
        let transaction: StoredTransaction;
        try {
          transaction = JSON.parse(raw) as StoredTransaction;
        } catch {
          throw new AuthError('state_mismatch', 'The stored sign-in cannot be read');
        }
        checkTransactionAge(transaction, now(), maxAge);
        const { code } = parseCallback(callback, transaction.state, server);
        const tokens = await exchangeCode(server, client, { code, transaction }, requestOptions());
        const result: CallbackResult = { returnTo: safeReturnPath(transaction.returnTo), tokens };
        const openid = (transaction.scope ?? '').split(/\s+/).includes('openid');
        if (openid && !tokens.idToken) throw new AuthError('id_token_invalid', 'The server sent no id_token for the scope openid');
        if (tokens.idToken) {
          let validate: ((idToken: string, nonce: string | undefined) => Promise<IdTokenClaims>) | undefined;
          try {
            validate = getValidator();
          } catch (error) {
            if (openid) throw error;
          }
          if (validate) result.claims = await validate(tokens.idToken, transaction.nonce);
          // not asked for and not verifiable: never kept
          else delete tokens.idToken;
        }
        await manager.set(tokens);
        return result;
      } finally {
        cleanAddressBar(callback);
      }
    },
    getAccessToken: () => manager.getAccessToken(),
    async isAuthenticated() {
      const tokens = await manager.getTokens();
      if (!tokens) return false;
      // an expired access token without a refresh token cannot be used any more
      return tokens.refreshToken !== undefined || tokens.expiresAt === undefined || tokens.expiresAt > now();
    },
    authStrategy: () => manager.authStrategy(),
    async logout(logoutOptions = {}) {
      const tokens = await manager.getTokens();
      await manager.clear();
      const revoke = logoutOptions.revoke ?? 'if-supported';
      let missing: KernelPieceMissingError | undefined;
      if (revoke !== false && tokens) {
        const token = tokens.refreshToken ?? tokens.accessToken;
        const hint = tokens.refreshToken ? 'refresh_token' : 'access_token';
        try {
          await revokeToken(server, client, token, hint, requestOptions());
        } catch (error) {
          if (error instanceof KernelPieceMissingError) {
            if (revoke === true) missing = error;
          } else if (revoke === true) {
            throw error;
          }
        }
      }
      if (logoutOptions.siteLogout && win) {
        if (server.endSessionEndpoint) {
          const url = new URL(server.endSessionEndpoint);
          if (tokens?.idToken) url.searchParams.set('id_token_hint', tokens.idToken);
          url.searchParams.set('client_id', client.clientId);
          win.location.assign(url.toString());
        } else if (server.kind === 'exponential') {
          win.location.assign(accountLinks(server).logout);
        }
      }
      if (missing) throw missing;
    },
  };
}
