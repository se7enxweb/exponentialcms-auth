/**
 * Keeps a user's tokens, refreshes them before they expire, and hands the current access token to
 * `@exponentialcms/client`. Refreshes are single-flight within one manager: Exponential rotates the refresh token on
 * every refresh, so two parallel refreshes with the same token would make the second one fail. Several managers
 * sharing one storage (browser tabs) are coordinated by the storage itself: a refresh stores its result only when
 * the stored refresh token is still the one it used, and a refused refresh adopts newer tokens instead of clearing.
 */

import type { AuthStrategy } from '@exponentialcms/client';
import { AuthError, isGrantRefused } from './errors.js';
import { isExpiring, type TokenSet } from './flow.js';

/**
 * Where a TokenManager keeps the tokens (memory by default). Implement it with a secure store on native apps.
 *
 * @example
 * ```ts
 * import { createTokenManager, type TokenSet, type TokenStorage } from '@exponentialcms/auth';
 *
 * // a native app's secure store (Keychain, Keystore) behind three functions
 * const secure: TokenStorage = {
 *   get: async () => {
 *     const raw = await secureStore.get('tokens');
 *     return raw ? (JSON.parse(raw) as TokenSet) : undefined;
 *   },
 *   set: async (tokens) => {
 *     if (tokens) await secureStore.set('tokens', JSON.stringify(tokens));
 *     else await secureStore.remove('tokens');
 *   },
 * };
 * const manager = createTokenManager({ refresh, storage: secure });
 * declare const secureStore: { get(key: string): Promise<string | null>; set(key: string, value: string): Promise<void>; remove(key: string): Promise<void> };
 * declare const refresh: (refreshToken: string) => Promise<TokenSet>;
 * ```
 */
export interface TokenStorage {
  get(): TokenSet | undefined | Promise<TokenSet | undefined>;
  set(tokens: TokenSet | undefined): void | Promise<void>;
}

/**
 * Why the tokens changed.
 *
 * @example
 * ```ts
 * import { createTokenManager, type TokenChangeReason } from '@exponentialcms/auth';
 *
 * const manager = createTokenManager({
 *   refresh,
 *   onChange: (_tokens, reason: TokenChangeReason) => {
 *     if (reason === 'login_required') showSignIn();
 *   },
 * });
 * declare const refresh: (refreshToken: string) => Promise<import('@exponentialcms/auth').TokenSet>;
 * declare function showSignIn(): void;
 * ```
 */
export type TokenChangeReason = 'set' | 'refresh' | 'clear' | 'login_required';

/**
 * Options of {@link createTokenManager}.
 *
 * @example
 * ```ts
 * import { createTokenManager, refreshTokens, type TokenManagerOptions } from '@exponentialcms/auth';
 *
 * const options: TokenManagerOptions = {
 *   refresh: (rt) => refreshTokens(server, client, rt),
 *   skewSeconds: 120, // refresh two minutes before the access token expires
 * };
 * const manager = createTokenManager(options);
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * ```
 */
export interface TokenManagerOptions {
  /** Gets new tokens with a refresh token (e.g. `(rt) => refreshTokens(server, client, rt)`). */
  refresh: (refreshToken: string) => Promise<TokenSet>;
  /** Tokens to start with. */
  initial?: TokenSet;
  /** Where the tokens are kept (default: memory). */
  storage?: TokenStorage;
  /** Refresh this many seconds before the access token expires (default 60: clock skew and slow networks). */
  skewSeconds?: number;
  /** The clock (tests). */
  now?: () => number;
  /** Called after every change (sign-in, refresh, sign-out, a refresh the server refused). */
  onChange?: (tokens: TokenSet | undefined, reason: TokenChangeReason) => void;
}

/**
 * A token store in memory: the default, and the safest choice in a browser.
 *
 * @example
 * ```ts
 * import { createTokenManager, memoryStorage } from '@exponentialcms/auth';
 *
 * const manager = createTokenManager({ refresh, storage: memoryStorage(tokens) });
 * declare const refresh: (refreshToken: string) => Promise<import('@exponentialcms/auth').TokenSet>;
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * ```
 */
export function memoryStorage(initial?: TokenSet): TokenStorage {
  let value = initial;
  return {
    get: () => value,
    set: (tokens) => {
      value = tokens;
    },
  };
}

/**
 * The tokens of one user, with single-flight refresh. Create it with {@link createTokenManager}.
 *
 * @example
 * ```ts
 * import { createTokenManager, refreshTokens, type TokenManager } from '@exponentialcms/auth';
 *
 * const manager: TokenManager = createTokenManager({ refresh: (rt) => refreshTokens(server, client, rt) });
 * await manager.set(tokens);
 * const accessToken = await manager.getAccessToken(); // refreshed first when it expires within a minute
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const tokens: import('@exponentialcms/auth').TokenSet;
 * ```
 */
export class TokenManager {
  private readonly options: TokenManagerOptions;
  private readonly storage: TokenStorage;
  private readonly now: () => number;
  private inflight: Promise<TokenSet> | undefined;
  private lastRefreshAt = -Infinity;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private auto = false;
  /** Bumped by set() and clear(): a refresh started before a sign-in or sign-out never overwrites its result. */
  private generation = 0;

  constructor(options: TokenManagerOptions) {
    this.options = options;
    this.now = options.now ?? Date.now;
    this.storage = options.storage ?? memoryStorage();
    if (options.initial) void this.storage.set(options.initial);
  }

  /** The current tokens, or undefined when nobody is signed in. */
  async getTokens(): Promise<TokenSet | undefined> {
    return this.storage.get();
  }

  /** Stores tokens of a new sign-in. */
  async set(tokens: TokenSet): Promise<void> {
    this.generation += 1;
    await this.storage.set(tokens);
    this.options.onChange?.(tokens, 'set');
    this.reschedule(tokens);
  }

  /** Forgets the tokens (sign-out on this side; revoke them on the server where it can). */
  async clear(reason: TokenChangeReason = 'clear'): Promise<void> {
    this.generation += 1;
    this.stopTimer();
    await this.storage.set(undefined);
    this.options.onChange?.(undefined, reason);
  }

  /**
   * The access token to send, refreshed first when it expires within the skew. Undefined when nobody is signed in.
   * Throws AuthError `login_required` when the server refused the refresh (the user must sign in again).
   */
  async getAccessToken(): Promise<string | undefined> {
    const tokens = await this.storage.get();
    if (!tokens) return undefined;
    if (tokens.refreshToken && isExpiring(tokens, this.options.skewSeconds ?? 60, this.now())) {
      return (await this.refresh()).accessToken;
    }
    return tokens.accessToken;
  }

  /**
   * Refreshes now. Concurrent calls share one request. A refused refresh (`invalid_grant`, `invalid_client`,
   * `unauthorized_client`) clears the tokens and throws AuthError `login_required`, unless the storage meanwhile
   * holds newer tokens (another tab refreshed, or the user signed in again): those are adopted. A transient failure
   * (network, HTTP 5xx) keeps the tokens and throws. A refresh whose result arrives after set() or clear(), or after
   * the stored refresh token changed, does not overwrite the newer state.
   */
  refresh(): Promise<TokenSet> {
    if (this.inflight) return this.inflight;
    const run = (async () => {
      const generation = this.generation;
      const tokens = await this.storage.get();
      const used = tokens?.refreshToken;
      if (!used) {
        throw new AuthError('login_required', 'There is no refresh token; sign in again');
      }
      // the state is still the one this refresh started from
      const unchanged = async (): Promise<{ same: boolean; current: TokenSet | undefined }> => {
        const current = await this.storage.get();
        return { same: this.generation === generation && current?.refreshToken === used, current };
      };
      let next: TokenSet;
      try {
        next = await this.options.refresh(used);
      } catch (error) {
        const refused = isGrantRefused(error) || (error instanceof AuthError && error.code === 'login_required');
        if (!refused) throw error;
        const { same, current } = await unchanged();
        if (!same) {
          if (current) return current;
          throw new AuthError('login_required', 'Signed out while refreshing', { cause: error });
        }
        await this.clear('login_required');
        throw new AuthError('login_required', 'The server refused the refresh; sign in again', { cause: error });
      }
      if (!next.refreshToken) next = { ...next, refreshToken: used };
      const { same: untouched, current } = await unchanged();
      // a refresh function that stored its own result already (the browser's, inside its Web Lock) counts as untouched
      const same = untouched || (this.generation === generation && current?.refreshToken === next.refreshToken);
      if (!same) {
        // a newer sign-in, a sign-out or another tab's refresh came first: keep that
        if (current) return current;
        throw new AuthError('login_required', 'Signed out while refreshing');
      }
      await this.storage.set(next);
      this.lastRefreshAt = this.now();
      this.options.onChange?.(next, 'refresh');
      this.reschedule(next);
      return next;
    })();
    this.inflight = run;
    const done = (): void => {
      if (this.inflight === run) this.inflight = undefined;
    };
    run.then(done, done);
    return run;
  }

  /**
   * What to do after a 401: refresh once and retry. A refresh finished within the last five seconds counts (the
   * request probably went out with the old token), so a burst of 401s causes one refresh, not one each.
   */
  async handleUnauthorized(): Promise<boolean> {
    if (this.inflight) {
      try {
        await this.inflight;
        return true;
      } catch {
        return false;
      }
    }
    if (this.now() - this.lastRefreshAt < 5000) return true;
    try {
      await this.refresh();
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Refreshes automatically shortly before each expiry while a refresh token is there. Returns a function that stops
   * it. Timers do not keep a Node process alive.
   */
  startAutoRefresh(): () => void {
    this.auto = true;
    void Promise.resolve(this.storage.get()).then((tokens) => this.reschedule(tokens));
    return () => {
      this.auto = false;
      this.stopTimer();
    };
  }

  /** An auth strategy for `createClient({ auth })` of `@exponentialcms/client`. */
  authStrategy(): AuthStrategy {
    return tokenAuth(this);
  }

  private stopTimer(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
  }

  private reschedule(tokens: TokenSet | undefined): void {
    this.stopTimer();
    if (!this.auto || !tokens?.refreshToken || tokens.expiresAt === undefined) return;
    const delay = Math.max(1000, tokens.expiresAt - (this.options.skewSeconds ?? 60) * 1000 - this.now());
    const timer = setTimeout(() => {
      this.refresh().catch(() => undefined);
    }, Math.min(delay, 2_147_483_647));
    (timer as { unref?: () => void }).unref?.();
    this.timer = timer;
  }
}

/**
 * A TokenManager.
 *
 * @example
 * ```ts
 * import { createTokenManager, exponentialServer, refreshTokens } from '@exponentialcms/auth';
 * import { createClient } from '@exponentialcms/client';
 *
 * const server = exponentialServer('https://www.example.com');
 * const client = { clientId: 'my-app', redirectUri: 'https://app.example.com/callback' };
 * const manager = createTokenManager({ refresh: (rt) => refreshTokens(server, client, rt) });
 * const api = createClient({ url: 'https://www.example.com', auth: manager.authStrategy() });
 * ```
 */
export function createTokenManager(options: TokenManagerOptions): TokenManager {
  return new TokenManager(options);
}

/**
 * An auth strategy for `@exponentialcms/client` that sends the manager's current access token
 * (`Authorization: Bearer ...`, refreshed before expiry) and refreshes once after a 401. Like `bearerToken()` of
 * the client, with the refresh rules of the manager.
 *
 * @example
 * ```ts
 * import { tokenAuth } from '@exponentialcms/auth';
 * import { createClient } from '@exponentialcms/client';
 *
 * const api = createClient({ url: 'https://www.example.com', auth: tokenAuth(manager) });
 * declare const manager: import('@exponentialcms/auth').TokenManager;
 * ```
 */
export function tokenAuth(manager: Pick<TokenManager, 'getAccessToken' | 'handleUnauthorized'>): AuthStrategy {
  return {
    async headers() {
      const token = await manager.getAccessToken();
      return token ? { Authorization: `Bearer ${token}` } : {};
    },
    onUnauthorized: () => manager.handleUnauthorized(),
  };
}
