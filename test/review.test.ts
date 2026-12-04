// Findings of the security review: the kernel's real answers, transient failures, refresh races, session lifetime,
// discovery and JWKS rules, parallel sign-ins and Fetch Metadata.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthError,
  OAuthError,
  createAuthorizationRequest,
  createTokenManager,
  exchangeCode,
  exponentialServer,
  isGrantRefused,
  parseCallback,
  readTokenResponse,
  refreshTokens,
  serverFromMetadata,
  type TokenSet,
} from '../src/index.js';
import { createBrowserAuth, type LockManagerLike, type StorageLike } from '../src/browser.js';
import { createAuthHandlers, createCookieSealer, type RefreshCoordinator } from '../src/server.js';
import { createJwksCache, discover, staticKeys, validateIdToken } from '../src/oidc.js';
import { createSigner } from './helpers/jwt.js';
import { KERNEL_ANSWERS, fakeProvider, type FakeProvider } from './helpers/provider.js';

const SITE = 'https://cms.example.com';
const APP = 'https://app.example.com';
const SPA = { clientId: 'spa', redirectUri: `${APP}/callback` };
const BFF = { clientId: 'bff', clientSecret: 'bff-client-secret', redirectUri: `${APP}/auth/callback` };
const SECRET = 'a-cookie-secret-of-at-least-32-characters!!';

const answer = (response: () => Response) => async (): Promise<Response> => response();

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

// --- 1. the kernel's exact answers -------------------------------------------------------------------------------

test('kernel answer: a dead refresh token is 400 text "Specified refresh-token does not exist." and means invalid_grant', async () => {
  await assert.rejects(readTokenResponse(KERNEL_ANSWERS.unknownRefreshToken()), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_request' && e.status === 400 && !e.transient);
  await assert.rejects(refreshTokens(exponentialServer(SITE), SPA, 'rt-dead', { fetch: answer(KERNEL_ANSWERS.unknownRefreshToken) }), (e: unknown) => isGrantRefused(e) && e instanceof OAuthError && e.error === 'invalid_grant' && e.description === 'Specified refresh-token does not exist.');
  await assert.rejects(refreshTokens(exponentialServer(SITE), SPA, 'rt-x', { fetch: answer(() => KERNEL_ANSWERS.invalidGrant('Specified refresh-token has expired.')) }), (e: unknown) => isGrantRefused(e));
  await assert.rejects(refreshTokens(exponentialServer(SITE), SPA, 'rt-x', { fetch: answer(KERNEL_ANSWERS.invalidClient) }), (e: unknown) => isGrantRefused(e) && e instanceof OAuthError && e.error === 'invalid_client');
});

test('kernel answer: an unknown or expired code is 401 JSON invalid_token / expired_token and means invalid_grant', async () => {
  const transaction = { codeVerifier: 'v'.repeat(43), redirectUri: SPA.redirectUri };
  await assert.rejects(exchangeCode(exponentialServer(SITE), SPA, { code: 'c', transaction }, { fetch: answer(KERNEL_ANSWERS.unknownCode) }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant' && e.status === 401);
  await assert.rejects(exchangeCode(exponentialServer(SITE), SPA, { code: 'c', transaction }, { fetch: answer(KERNEL_ANSWERS.expiredCode) }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant');
});

test('the fake answers an expired code as the kernel does', async () => {
  let now = 0;
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [SPA.redirectUri] }], now: () => now, tokenTtl: 60 });
  const server = exponentialServer(SITE);
  const { url, transaction } = await createAuthorizationRequest(server, SPA);
  const { code } = parseCallback(await provider.authorizeUrl(url), transaction.state);
  now = 61_000;
  await assert.rejects(exchangeCode(server, SPA, { code, transaction }, { fetch: provider.fetch }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant');
});

test('transient failures are not refusals: HTTP 5xx, server_error, temporarily_unavailable, HTML and non-OAuth JSON', async () => {
  const cases: (() => Response)[] = [
    () => new Response('', { status: 503 }),
    () => new Response('server_error', { status: 500 }),
    () => new Response('{"error":"temporarily_unavailable"}', { status: 400 }),
    () => new Response('<html><body>Bad gateway</body></html>', { status: 400 }),
    () => new Response('{"message":"blocked"}', { status: 403 }),
    () => new Response('Forbidden by the firewall', { status: 403 }),
  ];
  for (const make of cases) {
    await assert.rejects(refreshTokens(exponentialServer(SITE), SPA, 'rt', { fetch: answer(make) }), (e: unknown) => e instanceof OAuthError && e.transient && !isGrantRefused(e));
  }
});

test('the token manager clears on the kernel\'s dead-token answer and keeps the tokens on a transient one', async () => {
  const server = exponentialServer(SITE);
  let response: () => Response = () => new Response('', { status: 502 });
  const manager = createTokenManager({
    initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r', expiresAt: 0 },
    refresh: (rt) => refreshTokens(server, SPA, rt, { fetch: async () => response() }),
    now: () => 1000,
  });
  await assert.rejects(manager.refresh(), (e: unknown) => e instanceof OAuthError && e.transient);
  assert.equal((await manager.getTokens())?.refreshToken, 'r');
  response = KERNEL_ANSWERS.unknownRefreshToken;
  await assert.rejects(manager.refresh(), (e: unknown) => e instanceof AuthError && e.code === 'login_required');
  assert.equal(await manager.getTokens(), undefined);
});

// --- 2. TokenManager generations ---------------------------------------------------------------------------------

function deferred<T>(): { promise: Promise<T>; resolve(v: T): void; reject(e: unknown): void } {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}

test('a refresh that finishes after a new sign-in does not overwrite it', async () => {
  const gate = deferred<TokenSet>();
  const manager = createTokenManager({ initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r1' }, refresh: () => gate.promise });
  const pending = manager.refresh();
  await manager.set({ accessToken: 'fresh', tokenType: 'Bearer', refreshToken: 'login-rt' });
  gate.resolve({ accessToken: 'late', tokenType: 'Bearer', refreshToken: 'r2' });
  assert.equal((await pending).accessToken, 'fresh');
  assert.equal((await manager.getTokens())?.accessToken, 'fresh');
});

test('a refresh that finishes after a sign-out does not sign the user in again', async () => {
  const gate = deferred<TokenSet>();
  const manager = createTokenManager({ initial: { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r1' }, refresh: () => gate.promise });
  const pending = manager.refresh();
  await manager.clear();
  gate.resolve({ accessToken: 'late', tokenType: 'Bearer', refreshToken: 'r2' });
  await assert.rejects(pending, (e: unknown) => e instanceof AuthError && e.code === 'login_required');
  assert.equal(await manager.getTokens(), undefined);
});

test('a refused refresh adopts newer tokens another tab stored instead of clearing (compare-and-clear)', async () => {
  let stored: TokenSet | undefined = { accessToken: 'a', tokenType: 'Bearer', refreshToken: 'r1' };
  const storage = { get: () => stored, set: (t: TokenSet | undefined) => void (stored = t) };
  const manager = createTokenManager({
    storage,
    refresh: async () => {
      // meanwhile the other tab refreshed and wrote its tokens; our refresh token is now dead
      stored = { accessToken: 'other-tab', tokenType: 'Bearer', refreshToken: 'r2' };
      throw new OAuthError('invalid_grant', 'Specified refresh-token does not exist.', 400);
    },
  });
  assert.equal((await manager.refresh()).accessToken, 'other-tab');
  assert.equal(stored?.refreshToken, 'r2');
});

// --- 4. tabs and instances ---------------------------------------------------------------------------------------

test('browser: refreshes run under a Web Lock and take another tab\'s fresh tokens instead of sending a used refresh token', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [SPA.redirectUri] }] });
  const session = new MemoryStorage();
  const names: string[] = [];
  let queue: Promise<unknown> = Promise.resolve();
  // a lock that serializes like navigator.locks
  const locks: LockManagerLike = {
    request<T>(name: string, callback: () => Promise<T>): Promise<T> {
      names.push(name);
      const run = queue.then(callback, callback);
      queue = run.catch(() => undefined);
      return run;
    },
  };
  const win = { location: { href: APP, assign: () => undefined }, sessionStorage: session };
  const make = () => createBrowserAuth({ server: exponentialServer(SITE), client: SPA, window: win, storage: 'session', fetch: provider.fetch, locks, onWarning: () => undefined });
  const tabA = make();
  const tabB = make();
  const { url, transaction } = await createAuthorizationRequest(exponentialServer(SITE), SPA);
  const { code } = parseCallback(await provider.authorizeUrl(url), transaction.state);
  const tokens = await exchangeCode(exponentialServer(SITE), SPA, { code, transaction }, { fetch: provider.fetch });
  await tabA.manager.set({ ...tokens, expiresAt: 0 });
  const before = provider.tokenRequests.length;
  // both tabs see the expiring token at the same time
  const [a, b] = await Promise.all([tabA.manager.refresh(), tabB.manager.refresh()]);
  assert.equal(b.accessToken, a.accessToken);
  assert.equal(provider.tokenRequests.length - before, 1, 'one refresh request for both tabs');
  assert.deepEqual(names, ['exp-auth:refresh', 'exp-auth:refresh']);
  assert.equal(await tabB.isAuthenticated(), true);
});

test('isAuthenticated is false for an expired access token without a refresh token', async () => {
  let now = 0;
  const auth = createBrowserAuth({ server: exponentialServer(SITE), client: SPA, window: { location: { href: APP, assign: () => undefined } }, now: () => now });
  await auth.manager.set({ accessToken: 'a', tokenType: 'Bearer', expiresAt: 1000 });
  assert.equal(await auth.isAuthenticated(), true);
  now = 2000;
  assert.equal(await auth.isAuthenticated(), false);
});

async function bff(extra: Partial<Parameters<typeof createAuthHandlers>[0]> = {}, providerIn?: FakeProvider) {
  let now = 1_000_000_000;
  const provider = providerIn ?? (await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [BFF.redirectUri] }], now: () => now }));
  const handlers = createAuthHandlers({ server: exponentialServer(SITE), client: BFF, secrets: [SECRET], fetch: provider.fetch, now: () => now, ...extra });
  const signIn = async (): Promise<string> => {
    const login = await handlers.login(new Request(`${APP}/auth/login`));
    const tx = (login.headers.getSetCookie().at(-1) ?? '').split(';')[0] ?? '';
    const callback = await handlers.callback(new Request(await provider.authorizeUrl(login.headers.get('location') ?? ''), { headers: { Cookie: tx } }));
    return (callback.headers.getSetCookie().find((c) => /^__Host-exp-session=v1/.test(c)) ?? '').split(';')[0] ?? '';
  };
  return { handlers, provider, signIn, advance: (ms: number) => (now += ms), now: () => now };
}

test('BFF: refreshes go through the coordinator with a hash of the refresh token, never the token', async () => {
  const keys: string[] = [];
  const coordinator: RefreshCoordinator = { run: (key, refresh) => (keys.push(key), refresh()) };
  const { handlers, provider, signIn } = await bff({ refreshCoordinator: coordinator });
  const cookie = await signIn();
  const ok = await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(ok.status, 204);
  assert.equal(keys.length, 1);
  assert.match(keys[0] ?? '', /^[A-Za-z0-9_-]{43}$/);
  for (const token of provider.refreshTokens.keys()) assert.ok(!(keys[0] ?? '').includes(token));
});

// --- 3. BFF transient vs refused ---------------------------------------------------------------------------------

test('BFF: a transient failure keeps the session (getSession) and /auth/refresh answers 502; the dead-token answer ends it', async () => {
  const { handlers, provider, signIn, advance } = await bff();
  const cookie = await signIn();
  provider.nextTokenAnswer = { status: 503, body: '' };
  advance(3_590_000);
  const kept = await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }));
  assert.ok(kept.tokens);
  assert.deepEqual(kept.setCookie, []);
  provider.nextTokenAnswer = { status: 400, body: '<html>proxy</html>' };
  const r502 = await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(r502.status, 502);
  assert.deepEqual(r502.headers.getSetCookie(), []);
  provider.refreshTokens.clear(); // the kernel no longer has the grant: 400 "Specified refresh-token does not exist."
  const r401 = await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(r401.status, 401);
  assert.match(r401.headers.getSetCookie()[0] ?? '', /Max-Age=0/);
});

// --- 5. absolute session lifetime --------------------------------------------------------------------------------

test('BFF: the session ends after absoluteMaxAgeSeconds however often it was refreshed; cookies never outlive it', async () => {
  const { handlers, signIn, advance } = await bff({ absoluteMaxAgeSeconds: 7200 });
  let cookie = await signIn();
  for (let i = 0; i < 2; i++) {
    advance(3_590_000);
    const session = await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }));
    assert.ok(session.tokens, `refresh ${i}`);
    const set = session.setCookie[0] ?? '';
    const maxAge = Number(/Max-Age=(\d+)/.exec(set)?.[1]);
    assert.ok(maxAge <= 7200 - (i + 1) * 3590 + 1, `Max-Age ${maxAge}`);
    cookie = set.split(';')[0] ?? '';
  }
  advance(30_000);
  const over = await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }));
  assert.equal(over.tokens, undefined);
  assert.match(over.setCookie[0] ?? '', /Max-Age=0/);
});

// --- 6. cookie key id ---------------------------------------------------------------------------------------------

test('the cookie key id is derived with HKDF: stable per secret, different between secrets', async () => {
  const kid = async (secret: string): Promise<string> => (await createCookieSealer({ secrets: [secret] }).seal('n', 1, 60)).split('.')[1] ?? '';
  assert.equal(await kid(SECRET), await kid(SECRET));
  assert.notEqual(await kid(SECRET), await kid(`${SECRET}x`));
  assert.match(await kid(SECRET), /^[A-Za-z0-9_-]{8}$/);
});

// --- 7, 8. discovery ----------------------------------------------------------------------------------------------

test('discovery: http endpoints only when the issuer itself is on localhost; the issuer is compared exactly', async () => {
  const meta = (issuer: string, token: string) => ({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: token });
  assert.throws(() => serverFromMetadata(meta('https://idp.example.com', 'http://localhost:9000/token')), (e: unknown) => e instanceof AuthError && e.code === 'insecure_transport');
  assert.equal(serverFromMetadata(meta('http://localhost:9000', 'http://localhost:9000/token')).tokenEndpoint, 'http://localhost:9000/token');
  const body = { issuer: 'https://idp.example.com/', authorization_endpoint: 'https://idp.example.com/a', token_endpoint: 'https://idp.example.com/t' };
  await assert.rejects(discover('https://idp.example.com', { fetch: async () => new Response(JSON.stringify(body)) }), (e: unknown) => e instanceof AuthError && e.code === 'discovery_invalid');
  assert.equal((await discover('https://idp.example.com/', { fetch: async () => new Response(JSON.stringify(body)) })).issuer, 'https://idp.example.com/');
  assert.throws(() => parseCallback('not a url', 'x'.repeat(43)), (e: unknown) => e instanceof AuthError);
  assert.throws(() => serverFromMetadata({ issuer: 'no url', authorization_endpoint: 'https://a', token_endpoint: 'https://b' }), AuthError);
});

// --- 9. scope in the transaction, lazy validator -------------------------------------------------------------------

test('openid in the request requires an id_token; an OAuth-only provider without jwks_uri works without one', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [SPA.redirectUri] }] });
  // an OAuth 2 server (no OIDC): no jwks_uri, no id_token
  const oauthOnly = serverFromMetadata({ issuer: SITE, authorization_endpoint: `${SITE}/oauth/authorize`, token_endpoint: `${SITE}/api/auth/v1/oauth/token` });
  const win = { location: { href: APP, assign: () => undefined }, sessionStorage: new MemoryStorage() };
  const plain = createBrowserAuth({ server: oauthOnly, client: SPA, window: win, fetch: provider.fetch });
  const result = await plain.handleRedirectCallback(await provider.authorizeUrl(await plain.buildLoginUrl()));
  assert.ok(result.tokens.accessToken);
  const { transaction } = await createAuthorizationRequest(oauthOnly, { ...SPA, scope: 'openid' });
  assert.equal(transaction.scope, 'openid');
  const openid = createBrowserAuth({ server: oauthOnly, client: { ...SPA, scope: 'openid' }, window: win, fetch: provider.fetch });
  await assert.rejects(openid.handleRedirectCallback(await provider.authorizeUrl(await openid.buildLoginUrl())), (e: unknown) => e instanceof AuthError && e.code === 'id_token_invalid');
  // BFF as well
  const bffProvider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [BFF.redirectUri] }] });
  const handlers = createAuthHandlers({ server: oauthOnly, client: { ...BFF, scope: 'openid' }, secrets: [SECRET], fetch: bffProvider.fetch });
  const login = await handlers.login(new Request(`${APP}/auth/login`));
  const tx = (login.headers.getSetCookie()[0] ?? '').split(';')[0] ?? '';
  const callback = await handlers.callback(new Request(await bffProvider.authorizeUrl(login.headers.get('location') ?? ''), { headers: { Cookie: tx } }));
  assert.equal(callback.status, 400);
  assert.match(await callback.text(), /id_token_invalid/);
});

// --- 10. JWKS failures and stale keys ------------------------------------------------------------------------------

test('JWKS: failed fetches count for the cooldown; stale keys serve for a bounded time when a refetch fails', async () => {
  const signer = await createSigner('RS256', 'k1');
  let up = false;
  let fetches = 0;
  let now = 0;
  const fetch = async (): Promise<Response> => {
    fetches += 1;
    if (!up) throw new TypeError('down');
    return new Response(JSON.stringify({ keys: [signer.jwk] }));
  };
  const cache = createJwksCache('https://idp.example.com/jwks', { fetch, now: () => now, cooldownMs: 30_000, maxAgeMs: 3_600_000, staleMaxAgeMs: 7_200_000 });
  const NOW = 1_800_000_000_000;
  const token = await signer.sign({ iss: 'https://idp.example.com', sub: '1', aud: 'app', iat: NOW / 1000, exp: NOW / 1000 + 300 });
  const check = () => validateIdToken(token, { issuer: 'https://idp.example.com', audience: 'app', keys: cache, now: () => NOW });
  await assert.rejects(check(), AuthError);
  await assert.rejects(check(), AuthError);
  assert.equal(fetches, 1, 'no second fetch within the cooldown after a failure');
  up = true;
  now = 31_000;
  await check();
  assert.equal(fetches, 2);
  up = false;
  now += 3_600_001; // keys too old, refetch fails: stale keys still serve
  await check();
  assert.equal(fetches, 3);
  now += 7_200_000;
  await assert.rejects(check(), AuthError);
  await assert.rejects(validateIdToken(token, { issuer: 'https://idp.example.com', audience: 'app', keys: staticKeys([]), now: () => NOW }), AuthError);
});

// --- 11. parallel sign-ins -----------------------------------------------------------------------------------------

test('BFF: two sign-ins in two tabs both complete; too many pending sign-ins start over', async () => {
  const { handlers, provider } = await bff();
  const loginA = await handlers.login(new Request(`${APP}/auth/login?returnTo=/a`));
  const loginB = await handlers.login(new Request(`${APP}/auth/login?returnTo=/b`));
  const jar = [...loginA.headers.getSetCookie(), ...loginB.headers.getSetCookie()].map((c) => c.split(';')[0] ?? '').join('; ');
  const cbB = await handlers.callback(new Request(await provider.authorizeUrl(loginB.headers.get('location') ?? ''), { headers: { Cookie: jar } }));
  const cbA = await handlers.callback(new Request(await provider.authorizeUrl(loginA.headers.get('location') ?? ''), { headers: { Cookie: jar } }));
  assert.equal(cbB.headers.get('location'), '/b');
  assert.equal(cbA.headers.get('location'), '/a');
  const many = Array.from({ length: 5 }, (_, i) => `__Host-exp-auth-tx-${String(i).repeat(16)}=x`).join('; ');
  const sixth = await handlers.login(new Request(`${APP}/auth/login`, { headers: { Cookie: many } }));
  const set = sixth.headers.getSetCookie();
  assert.equal(set.filter((c) => /Max-Age=0/.test(c)).length, 5);
  assert.equal(set.filter((c) => /=v1\./.test(c)).length, 1);
});

// --- 12. Fetch Metadata ---------------------------------------------------------------------------------------------

test('BFF: same-site or cross-site POSTs pass only with an allowed Origin; Sec-Fetch-Site none never', async () => {
  const { handlers, signIn } = await bff({ allowedOrigins: [APP, 'https://shop.example.com'] });
  const cookie = await signIn();
  const post = (headers: Record<string, string>) => handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, ...headers } }));
  assert.equal((await post({ 'Sec-Fetch-Site': 'same-site', Origin: 'https://shop.example.com' })).status, 204);
  assert.equal((await post({ 'Sec-Fetch-Site': 'cross-site', Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post({ 'Sec-Fetch-Site': 'same-site', Origin: 'https://other.example.com' })).status, 403);
  assert.equal((await post({ 'Sec-Fetch-Site': 'none', Origin: APP })).status, 403);
});

// --- 13. reserved parameters ---------------------------------------------------------------------------------------

test('response_mode cannot be set through extraParams', async () => {
  await assert.rejects(createAuthorizationRequest(exponentialServer(SITE), SPA, { extraParams: { response_mode: 'fragment' } }), AuthError);
});
