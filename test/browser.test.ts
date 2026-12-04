import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthError, KernelPieceMissingError, OAuthError, exponentialServer, type TokenSet } from '../src/index.js';
import { createBrowserAuth, type StorageLike, type WindowLike } from '../src/browser.js';
import { discover } from '../src/oidc.js';
import { fakeProvider } from './helpers/provider.js';

const SITE = 'https://cms.example.com';
const APP = 'https://app.example.com';
const CLIENT = { clientId: 'spa', redirectUri: `${APP}/callback` };

class MemoryStorage implements StorageLike {
  readonly map = new Map<string, string>();
  get length(): number {
    return this.map.size;
  }
  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null;
  }
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
}

interface FakeWindow extends WindowLike {
  assigned: string[];
  replaced: string[];
  sessionStorage: MemoryStorage;
  localStorage: MemoryStorage;
}

function fakeWindow(href = `${APP}/`): FakeWindow {
  const win: FakeWindow = {
    assigned: [],
    replaced: [],
    sessionStorage: new MemoryStorage(),
    localStorage: new MemoryStorage(),
    location: {
      href,
      assign(url: string) {
        win.assigned.push(url);
      },
    },
    history: {
      state: null,
      replaceState(_data: unknown, _unused: string, url?: string | URL | null) {
        win.replaced.push(String(url));
      },
    },
  };
  return win;
}

async function setup(options: { oidc?: boolean } = {}) {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }], oidc: options.oidc ?? false });
  const win = fakeWindow();
  return { provider, win };
}

test('login stores a one-use transaction in sessionStorage and sends the browser to the site', async () => {
  const { provider, win } = await setup();
  const auth = createBrowserAuth({ server: exponentialServer(SITE, { siteaccess: 'site' }), client: CLIENT, window: win, fetch: provider.fetch });
  await auth.login({ returnTo: '/account' });
  assert.equal(win.assigned.length, 1);
  const url = new URL(win.assigned[0] ?? '');
  assert.equal(url.pathname, '/site/oauth/authorize');
  const state = url.searchParams.get('state') ?? '';
  const stored = JSON.parse(win.sessionStorage.getItem(`exp-auth:tx:${state}`) ?? '{}') as { codeVerifier?: string; returnTo?: string };
  assert.equal(stored.returnTo, '/account');
  assert.ok(stored.codeVerifier);
  // the verifier never goes into the address
  assert.ok(!win.assigned[0]?.includes(stored.codeVerifier ?? '###'));
  assert.equal(win.localStorage.length, 0);
});

test('the callback exchanges the code, keeps tokens in memory, cleans the address bar and cannot be replayed', async () => {
  const { provider, win } = await setup();
  const changes: string[] = [];
  const auth = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: win, fetch: provider.fetch, onChange: (_t, r) => changes.push(r) });
  const loginUrl = await auth.buildLoginUrl({ returnTo: '/news?page=2' });
  const callback = await provider.authorizeUrl(loginUrl);
  win.location.href = callback;
  assert.equal(auth.isCallback(), true);
  const result = await auth.handleRedirectCallback();
  assert.equal(result.returnTo, '/news?page=2');
  assert.ok(result.tokens.accessToken.startsWith('at'));
  assert.equal(await auth.isAuthenticated(), true);
  assert.equal(await auth.getAccessToken(), result.tokens.accessToken);
  assert.deepEqual(changes, ['set']);
  assert.deepEqual(win.replaced, ['/callback']);
  assert.equal(win.sessionStorage.length, 0, 'transaction removed; tokens not in sessionStorage by default');
  await assert.rejects(auth.handleRedirectCallback(callback), (e: unknown) => e instanceof AuthError && e.code === 'state_mismatch');
  assert.deepEqual(await auth.authStrategy().headers(), { Authorization: `Bearer ${result.tokens.accessToken}` });
});

test('a callback of a sign-in this browser did not start is refused (login CSRF)', async () => {
  const { provider, win } = await setup();
  const attacker = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: fakeWindow(), fetch: provider.fetch });
  const victim = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: win, fetch: provider.fetch });
  const attackerCallback = await provider.authorizeUrl(await attacker.buildLoginUrl());
  await assert.rejects(victim.handleRedirectCallback(attackerCallback), (e: unknown) => e instanceof AuthError && e.code === 'state_mismatch');
  assert.equal(await victim.isAuthenticated(), false);
  assert.equal(provider.tokenRequests.length, 0, 'the code was not redeemed');
  await assert.rejects(victim.handleRedirectCallback(`${APP}/callback?code=x`), (e: unknown) => e instanceof AuthError && e.code === 'missing_state');
  await assert.rejects(victim.handleRedirectCallback(`${APP}/callback?code=x&state=%3Cscript%3E`), (e: unknown) => e instanceof AuthError && e.code === 'state_mismatch');
});

test('an error answer with the right state becomes an OAuthError; the transaction is gone afterwards', async () => {
  const { provider, win } = await setup();
  const auth = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: win, fetch: provider.fetch });
  const url = new URL(await auth.buildLoginUrl());
  const state = url.searchParams.get('state') ?? '';
  win.location.href = `${APP}/callback?error=access_denied&state=${state}`;
  await assert.rejects(auth.handleRedirectCallback(), (e: unknown) => e instanceof OAuthError && e.error === 'access_denied');
  assert.equal(win.sessionStorage.length, 0);
  assert.deepEqual(win.replaced, ['/callback']);
});

test('an old transaction expires', async () => {
  const { provider, win } = await setup();
  let now = 0;
  const auth = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: win, fetch: provider.fetch, now: () => now });
  const callback = await provider.authorizeUrl(await auth.buildLoginUrl());
  now = 11 * 60_000;
  await assert.rejects(auth.handleRedirectCallback(callback), (e: unknown) => e instanceof AuthError && e.code === 'transaction_expired');
});

test('a malicious return path ends at /', async () => {
  const { provider, win } = await setup();
  const auth = createBrowserAuth({ server: exponentialServer(SITE), client: CLIENT, window: win, fetch: provider.fetch });
  const callback = await provider.authorizeUrl(await auth.buildLoginUrl({ returnTo: '//evil.example/x' }));
  assert.equal((await auth.handleRedirectCallback(callback)).returnTo, '/');
});

test('storage choices: a client secret is refused; session warns; local needs an explicit opt-in and warns', async () => {
  const win = fakeWindow();
  const server = exponentialServer(SITE);
  assert.throws(() => createBrowserAuth({ server, client: { ...CLIENT, clientSecret: 'x' }, window: win }), (e: unknown) => e instanceof AuthError && /public client/.test(e.message));
  assert.throws(() => createBrowserAuth({ server, client: CLIENT, window: win, storage: 'local' }), (e: unknown) => e instanceof AuthError && /allowPersistentStorage/.test(e.message));
  const warnings: string[] = [];
  const local = createBrowserAuth({ server, client: CLIENT, window: win, storage: 'local', allowPersistentStorage: true, onWarning: (m) => warnings.push(m) });
  await local.manager.set({ accessToken: 'a', tokenType: 'Bearer' });
  assert.ok(win.localStorage.getItem('exp-auth:tokens'));
  const session = createBrowserAuth({ server, client: CLIENT, window: win, storage: 'session', onWarning: (m) => warnings.push(m) });
  await session.manager.set({ accessToken: 'b', tokenType: 'Bearer' });
  assert.ok(win.sessionStorage.getItem('exp-auth:tokens'));
  assert.equal(warnings.length, 2);
  assert.match(warnings[0] ?? '', /localStorage/);
  // a custom store
  let kept: TokenSet | undefined;
  const custom = createBrowserAuth({ server, client: CLIENT, window: win, storage: { get: () => kept, set: (t) => { kept = t; } } });
  await custom.manager.set({ accessToken: 'c', tokenType: 'Bearer' });
  assert.equal(kept?.accessToken, 'c');
});

test('logout on 6.0.15: local tokens always cleared; revoke true reports the missing piece; site logout', async () => {
  const { provider, win } = await setup();
  const auth = createBrowserAuth({ server: exponentialServer(SITE, { siteaccess: 'site' }), client: CLIENT, window: win, fetch: provider.fetch });
  await auth.manager.set({ accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r' });
  await auth.logout();
  assert.equal(await auth.isAuthenticated(), false);
  await auth.manager.set({ accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r' });
  await assert.rejects(auth.logout({ revoke: true }), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'revocation');
  assert.equal(await auth.isAuthenticated(), false);
  await auth.logout({ siteLogout: true });
  assert.equal(win.assigned.at(-1), `${SITE}/site/user/logout`);
});

test('OpenID Connect: the id_token is validated with the nonce of the transaction; revocation and end session where offered', async () => {
  const { provider, win } = await setup({ oidc: true });
  const server = await discover(SITE, { fetch: provider.fetch });
  const client = { ...CLIENT, scope: 'openid profile' };
  const auth = createBrowserAuth({ server, client, window: win, fetch: provider.fetch });
  const callback = await provider.authorizeUrl(await auth.buildLoginUrl());
  const result = await auth.handleRedirectCallback(callback);
  assert.equal(result.claims?.sub, '14');
  assert.deepEqual(result.claims?.amr, ['pwd', 'otp']);
  // a token whose nonce was swapped is refused
  provider.claimOverrides = { nonce: 'attacker' };
  const second = await provider.authorizeUrl(await auth.buildLoginUrl());
  await assert.rejects(auth.handleRedirectCallback(second), (e: unknown) => e instanceof AuthError && e.code === 'id_token_invalid');
  await auth.logout({ siteLogout: true });
  assert.equal(provider.revoked.length, 1);
  const end = new URL(win.assigned.at(-1) ?? '');
  assert.equal(end.pathname, '/user/logout');
  assert.equal(end.searchParams.get('client_id'), 'spa');
  assert.ok(end.searchParams.get('id_token_hint'));
});
