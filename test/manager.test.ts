import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createClient, ExponentialHttpError } from '@exponentialcms/client';
import { createMockServer } from '@exponentialcms/mock';
import {
  AuthError,
  OAuthError,
  createAuthorizationRequest,
  createTokenManager,
  exchangeCode,
  exponentialServer,
  fetchCurrentUser,
  parseCallback,
  refreshTokens,
  tokenAuth,
  type TokenSet,
} from '../src/index.js';
import { fakeProvider } from './helpers/provider.js';

const SITE = 'https://cms.example.com';
const CLIENT = { clientId: 'spa', redirectUri: 'https://app.example.com/callback' };

function deferred<T>(): { promise: Promise<T>; resolve(value: T): void; reject(error: unknown): void } {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test('single-flight: ten callers of an expiring token cause one refresh', async () => {
  let now = 0;
  let calls = 0;
  const gate = deferred<TokenSet>();
  const manager = createTokenManager({
    initial: { accessToken: 'old', tokenType: 'Bearer', refreshToken: 'r1', expiresAt: 30_000 },
    refresh: async (rt) => {
      calls += 1;
      assert.equal(rt, 'r1');
      return gate.promise;
    },
    now: () => now,
  });
  now = 0; // expires in 30 s, inside the 60 s skew
  const all = Promise.all(Array.from({ length: 10 }, () => manager.getAccessToken()));
  gate.resolve({ accessToken: 'new', tokenType: 'Bearer', refreshToken: 'r2', expiresAt: 3_600_000 });
  assert.deepEqual(await all, Array(10).fill('new'));
  assert.equal(calls, 1);
  assert.equal((await manager.getTokens())?.refreshToken, 'r2');
});

test('a token far from expiry is used as it is; signed out gives undefined', async () => {
  const manager = createTokenManager({ initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r', expiresAt: 10_000_000 }, refresh: () => Promise.reject(new Error('no')), now: () => 0 });
  assert.equal(await manager.getAccessToken(), 'a');
  await manager.clear();
  assert.equal(await manager.getAccessToken(), undefined);
});

test('a refused refresh clears the tokens and asks for a new sign-in; onChange says why', async () => {
  const reasons: string[] = [];
  const manager = createTokenManager({
    initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r', expiresAt: 0 },
    refresh: () => Promise.reject(new OAuthError('invalid_grant', 'Specified refresh-token has expired.', 400)),
    onChange: (_tokens, reason) => reasons.push(reason),
    now: () => 1000,
  });
  await assert.rejects(manager.getAccessToken(), (e: unknown) => e instanceof AuthError && e.code === 'login_required');
  assert.equal(await manager.getTokens(), undefined);
  assert.deepEqual(reasons, ['login_required']);
});

test('a network error during refresh keeps the tokens', async () => {
  const manager = createTokenManager({
    initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r', expiresAt: 0 },
    refresh: () => Promise.reject(new AuthError('network', 'offline')),
    now: () => 1000,
  });
  await assert.rejects(manager.refresh(), (e: unknown) => e instanceof AuthError && e.code === 'network');
  assert.equal((await manager.getTokens())?.refreshToken, 'r');
});

test('a burst of 401s causes one refresh; without a refresh token the retry is declined', async () => {
  let calls = 0;
  let now = 0;
  const manager = createTokenManager({
    initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r' },
    refresh: async () => {
      calls += 1;
      return { accessToken: `a${calls}`, tokenType: 'Bearer', refreshToken: `r${calls}` };
    },
    now: () => now,
  });
  const results = await Promise.all([manager.handleUnauthorized(), manager.handleUnauthorized(), manager.handleUnauthorized()]);
  assert.deepEqual(results, [true, true, true]);
  assert.equal(await manager.handleUnauthorized(), true); // within five seconds of the refresh
  assert.equal(calls, 1);
  now = 10_000;
  assert.equal(await manager.handleUnauthorized(), true);
  assert.equal(calls, 2);
  const bare = createTokenManager({ initial: { accessToken: 'a', tokenType: 'Bearer' }, refresh: () => Promise.reject(new Error('x')) });
  assert.equal(await bare.handleUnauthorized(), false);
});

test('tokenAuth sends the bearer token, nothing when signed out', async () => {
  const manager = createTokenManager({ initial: { accessToken: 'tok', tokenType: 'Bearer' }, refresh: () => Promise.reject(new Error('x')) });
  const strategy = tokenAuth(manager);
  assert.deepEqual(await strategy.headers(), { Authorization: 'Bearer tok' });
  await manager.clear();
  assert.deepEqual(await strategy.headers(), {});
});

test('startAutoRefresh refreshes before expiry and stops on demand', async () => {
  let calls = 0;
  const manager = createTokenManager({
    initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r', expiresAt: Date.now() + 1200 },
    refresh: async () => {
      calls += 1;
      return { accessToken: 'b', tokenType: 'Bearer', refreshToken: 'r2', expiresAt: Date.now() + 3_600_000 };
    },
    skewSeconds: 0,
  });
  const stop = manager.startAutoRefresh();
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(calls, 1);
  assert.equal(await manager.getAccessToken(), 'b');
  stop();
});

test('with @exponentialcms/client and the mock: a token signs in, a stale token is refreshed once after a 401', async () => {
  const mock = createMockServer();
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }], mock });
  const server = exponentialServer(SITE);
  const { url, transaction } = await createAuthorizationRequest(server, CLIENT);
  const { code } = parseCallback(await provider.authorizeUrl(url), transaction.state);
  const tokens = await exchangeCode(server, CLIENT, { code, transaction }, { fetch: provider.fetch });
  let refreshes = 0;
  // the access token the app holds is stale (unknown to the site); the refresh token is valid
  const manager = createTokenManager({
    initial: { ...tokens, accessToken: 'stale0token' },
    refresh: (rt) => {
      refreshes += 1;
      return refreshTokens(server, CLIENT, rt, { fetch: provider.fetch });
    },
  });
  const api = createClient({ url: SITE, fetch: provider.fetch, auth: manager.authStrategy() });
  const me = await fetchCurrentUser(api);
  assert.equal(me.anonymous, false);
  assert.equal(me.signedInBy, 'token');
  assert.equal(me.id, 14);
  assert.equal(refreshes, 1);
  // anonymous without tokens
  await manager.clear();
  const anon = await fetchCurrentUser(api);
  assert.equal(anon.anonymous, true);
});

test('with the client: a refused refresh ends in a 401 error and cleared tokens', async () => {
  const mock = createMockServer();
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }], mock });
  const server = exponentialServer(SITE);
  const manager = createTokenManager({
    initial: { accessToken: 'stale1token', tokenType: 'Bearer', refreshToken: 'unknown-refresh' },
    refresh: (rt) => refreshTokens(server, CLIENT, rt, { fetch: provider.fetch }),
  });
  const api = createClient({ url: SITE, fetch: provider.fetch, auth: manager.authStrategy(), retry: false });
  await assert.rejects(fetchCurrentUser(api), (e: unknown) => e instanceof ExponentialHttpError && e.status === 401);
  assert.equal(await manager.getTokens(), undefined);
});
