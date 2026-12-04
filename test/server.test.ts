import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createClient } from '@exponentialcms/client';
import { createMockServer } from '@exponentialcms/mock';
import { AuthError, exponentialServer, fetchCurrentUser } from '../src/index.js';
import { createAuthHandlers, createCookieSealer, serializeCookie, withSession, type AuthHandlersOptions } from '../src/server.js';
import { discover } from '../src/oidc.js';
import { fakeProvider, type FakeProvider } from './helpers/provider.js';

const SITE = 'https://cms.example.com';
const APP = 'https://app.example.com';
const SECRET = 'a-cookie-secret-of-at-least-32-characters!!';
const SECRET2 = 'another-cookie-secret-with-32-characters-or-more';
const CLIENT = { clientId: 'bff', clientSecret: 'bff-client-secret', redirectUri: `${APP}/auth/callback` };

async function setup(extra: Partial<AuthHandlersOptions> = {}, provider?: FakeProvider) {
  let now = 1_000_000;
  const p = provider ?? (await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [CLIENT.redirectUri] }], now: () => now }));
  const errors: unknown[] = [];
  const handlers = createAuthHandlers({
    server: exponentialServer(SITE, { siteaccess: 'site' }),
    client: CLIENT,
    secrets: [SECRET],
    fetch: p.fetch,
    now: () => now,
    onError: (e) => errors.push(e),
    ...extra,
  });
  return { handlers, provider: p, errors, setNow: (value: number) => (now = value), getNow: () => now };
}

function cookiesOf(response: Response): string[] {
  return response.headers.getSetCookie();
}

function cookieHeader(setCookies: string[]): string {
  return setCookies
    .map((c) => c.split(';')[0] ?? '')
    .filter((pair) => !pair.endsWith('='))
    .join('; ');
}

async function signIn(handlers: Awaited<ReturnType<typeof setup>>['handlers'], provider: FakeProvider, returnTo = '/account'): Promise<{ cookie: string; response: Response }> {
  const login = await handlers.login(new Request(`${APP}/auth/login?returnTo=${encodeURIComponent(returnTo)}`));
  const txCookie = cookieHeader(cookiesOf(login));
  const callbackUrl = await provider.authorizeUrl(login.headers.get('location') ?? '');
  const response = await handlers.callback(new Request(callbackUrl, { headers: { Cookie: txCookie } }));
  return { cookie: cookieHeader(cookiesOf(response)), response };
}

test('login: 302 to the authorization endpoint with PKCE, a sealed HttpOnly Secure SameSite=Lax __Host- transaction cookie', async () => {
  const { handlers } = await setup();
  const response = await handlers.login(new Request(`${APP}/auth/login?returnTo=/account`));
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const location = new URL(response.headers.get('location') ?? '');
  assert.equal(location.origin + location.pathname, `${SITE}/site/oauth/authorize`);
  assert.equal(location.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(location.searchParams.has('client_secret'), false);
  const [cookie] = cookiesOf(response);
  assert.match(cookie ?? '', /^__Host-exp-auth-tx-[A-Za-z0-9_-]{16}=v1\./);
  assert.match(cookie ?? '', /; Path=\/; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);
  assert.ok(!(cookie ?? '').includes(location.searchParams.get('state') ?? '###'), 'the state is sealed, not readable');
  assert.equal((await handlers.login(new Request(`${APP}/auth/login`, { method: 'POST' }))).status, 405);
});

test('callback: exchanges the code with secret and verifier, sets the session cookie, clears the transaction, goes to the return path', async () => {
  const { handlers, provider } = await setup();
  const { response, cookie } = await signIn(handlers, provider, '/account?tab=1');
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), '/account?tab=1');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  const set = cookiesOf(response);
  assert.ok(set.some((c) => /^__Host-exp-auth-tx-[A-Za-z0-9_-]{16}=; Path=\/; Max-Age=0/.test(c)));
  const session = set.find((c) => c.startsWith('__Host-exp-session=v1.')) ?? '';
  assert.match(session, /HttpOnly; Secure; SameSite=Lax$/);
  const form = provider.tokenRequests[0]?.form ?? {};
  assert.equal(form['client_secret'], 'bff-client-secret');
  assert.ok(form['code_verifier']);
  // no token anywhere the browser can read
  const [access] = [...provider.accessTokens];
  assert.ok(access && !session.includes(access) && !(response.headers.get('location') ?? '').includes(access));
  const current = await handlers.getSession(new Request(`${APP}/`, { headers: { Cookie: cookie } }));
  assert.equal(current.tokens?.accessToken, access);
  assert.deepEqual(current.setCookie, []);
});

test('callback refuses a missing transaction cookie, another browser\'s state and an open redirect', async () => {
  const { handlers, provider } = await setup();
  const login = await handlers.login(new Request(`${APP}/auth/login`));
  const callbackUrl = await provider.authorizeUrl(login.headers.get('location') ?? '');
  const noCookie = await handlers.callback(new Request(callbackUrl));
  assert.equal(noCookie.status, 400);
  assert.match(await noCookie.text(), /state_mismatch/);
  assert.ok(!cookiesOf(noCookie).some((c) => c.startsWith('__Host-exp-session=v1')));
  // the transaction cookie of another sign-in (login CSRF: the attacker's code in the victim's browser)
  const other = await handlers.login(new Request(`${APP}/auth/login`));
  const mismatch = await handlers.callback(new Request(callbackUrl, { headers: { Cookie: cookieHeader(cookiesOf(other)) } }));
  assert.equal(mismatch.status, 400);
  assert.equal(provider.tokenRequests.length, 0);
  const evil = await signIn(handlers, provider, '//evil.example/steal');
  assert.equal(evil.response.headers.get('location'), '/');
});

test('callback with errorPath redirects with the reason only', async () => {
  const { handlers, provider } = await setup({ errorPath: '/signin-failed' });
  const login = await handlers.login(new Request(`${APP}/auth/login`));
  const callbackUrl = await provider.authorizeUrl(login.headers.get('location') ?? '');
  const response = await handlers.callback(new Request(callbackUrl));
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), '/signin-failed?auth_error=state_mismatch');
});

test('a tampered, foreign or expired session cookie is no session and gets cleared', async () => {
  const { handlers, provider, setNow, getNow } = await setup();
  const { cookie } = await signIn(handlers, provider);
  const value = cookie.split('=')[1] ?? '';
  const tampered = value.slice(0, -2) + (value.endsWith('A') ? 'BB' : 'AA');
  const bad = await handlers.getSession(new Request(APP, { headers: { Cookie: `__Host-exp-session=${tampered}` } }));
  assert.equal(bad.tokens, undefined);
  assert.match(bad.setCookie[0] ?? '', /Max-Age=0/);
  // the transaction cookie's value under the session name: the cookie name is bound into the seal
  const login = await handlers.login(new Request(`${APP}/auth/login`));
  const txValue = (cookiesOf(login)[0] ?? '').split(';')[0]?.split('=')[1] ?? '';
  assert.equal((await handlers.getSession(new Request(APP, { headers: { Cookie: `__Host-exp-session=${txValue}` } }))).tokens, undefined);
  setNow(getNow() + 31 * 24 * 3600 * 1000);
  assert.equal((await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }))).tokens, undefined);
});

test('key rotation: an old secret still opens and the cookie is re-sealed; a dropped secret ends the session', async () => {
  const { handlers, provider } = await setup();
  const { cookie } = await signIn(handlers, provider);
  const rotated = createAuthHandlers({ server: exponentialServer(SITE), client: CLIENT, secrets: [SECRET2, SECRET], fetch: provider.fetch, now: () => 1_000_000 });
  const session = await rotated.getSession(new Request(APP, { headers: { Cookie: cookie } }));
  assert.ok(session.tokens);
  assert.equal(session.setCookie.length, 1);
  const resealed = cookieHeader(session.setCookie);
  const onlyNew = createAuthHandlers({ server: exponentialServer(SITE), client: CLIENT, secrets: [SECRET2], fetch: provider.fetch, now: () => 1_000_000 });
  assert.ok((await onlyNew.getSession(new Request(APP, { headers: { Cookie: resealed } }))).tokens);
  assert.equal((await onlyNew.getSession(new Request(APP, { headers: { Cookie: cookie } }))).tokens, undefined);
  assert.throws(() => createCookieSealer({ secrets: ['short'] }), AuthError);
  assert.throws(() => createCookieSealer({ secrets: [] }), AuthError);
});

test('getSession refreshes on the server near expiry, once for parallel requests, and re-seals the cookie', async () => {
  const { handlers, provider, setNow, getNow } = await setup();
  const { cookie } = await signIn(handlers, provider);
  provider.tokenDelayMs = 20;
  setNow(getNow() + 3_590_000); // within the 60 s skew of the one-hour token
  const before = provider.tokenRequests.length;
  const sessions = await Promise.all(Array.from({ length: 5 }, () => handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }))));
  assert.equal(provider.tokenRequests.length - before, 1);
  const tokens = new Set(sessions.map((s) => s.tokens?.accessToken));
  assert.equal(tokens.size, 1);
  assert.ok(sessions.every((s) => s.setCookie.length === 1));
  // a late request with the old cookie gets the same result instead of replaying the rotated refresh token
  const late = await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }));
  assert.equal(late.tokens?.accessToken, sessions[0]?.tokens?.accessToken);
  assert.equal(provider.tokenRequests.length - before, 1);
});

test('a refused refresh ends the session and clears the cookie', async () => {
  const { handlers, provider, setNow, getNow, errors } = await setup();
  const { cookie } = await signIn(handlers, provider);
  provider.refreshTokens.clear();
  setNow(getNow() + 3_590_000);
  const session = await handlers.getSession(new Request(APP, { headers: { Cookie: cookie } }));
  assert.equal(session.tokens, undefined);
  assert.match(session.setCookie[0] ?? '', /^__Host-exp-session=; Path=\/; Max-Age=0/);
  assert.equal(errors.length, 1);
});

test('logout: POST and same origin only, clears the cookie, no revocation on 6.0.15, optional site logout', async () => {
  const { handlers, provider } = await setup();
  const { cookie } = await signIn(handlers, provider);
  assert.equal((await handlers.logout(new Request(`${APP}/auth/logout`, { headers: { Cookie: cookie } }))).status, 405);
  const cross = await handlers.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: cookie, 'Sec-Fetch-Site': 'cross-site' } }));
  assert.equal(cross.status, 403);
  const noOrigin = await handlers.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: cookie } }));
  assert.equal(noOrigin.status, 403);
  const evilOrigin = await handlers.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: cookie, Origin: 'https://evil.example' } }));
  assert.equal(evilOrigin.status, 403);
  const ok = await handlers.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/');
  assert.match(cookiesOf(ok)[0] ?? '', /Max-Age=0/);
  const { handlers: siteOut } = await setup({ siteLogout: true }, provider);
  const out = await siteOut.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { 'Sec-Fetch-Site': 'same-origin' } }));
  assert.equal(out.headers.get('location'), `${SITE}/site/user/logout`);
});

test('OpenID Connect server: the id_token is validated at the callback, logout revokes', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [CLIENT.redirectUri] }], oidc: true });
  const server = await discover(SITE, { fetch: provider.fetch });
  const handlers = createAuthHandlers({ server, client: { ...CLIENT, scope: 'openid' }, secrets: [SECRET], fetch: provider.fetch });
  const { cookie, response } = await signIn(handlers, provider);
  assert.equal(response.status, 302);
  const info = await handlers.session(new Request(`${APP}/auth/session`, { headers: { Cookie: cookie } }));
  const body = (await info.json()) as Record<string, unknown>;
  assert.equal(body['authenticated'], true);
  assert.equal(body['subject'], '14');
  assert.equal(info.headers.get('cache-control'), 'private, no-store');
  assert.ok(!JSON.stringify(body).includes([...provider.accessTokens][0] ?? '###'));
  provider.claimOverrides = { aud: 'someone-else' };
  const bad = await signIn(handlers, provider);
  assert.equal(bad.response.status, 400);
  assert.match(await bad.response.text(), /id_token_invalid/);
  const out = await handlers.logout(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(out.status, 303);
  assert.equal(provider.revoked.length, 1);
});

test('refresh route: POST same origin, 204 with a new cookie, 401 without a session', async () => {
  const { handlers, provider } = await setup();
  const { cookie } = await signIn(handlers, provider);
  const ok = await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.equal(ok.status, 204);
  assert.equal(cookiesOf(ok).length, 1);
  assert.equal((await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Origin: APP } }))).status, 401);
  assert.equal((await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: 'https://evil.example' } }))).status, 403);
});

test('handle and routes dispatch below basePath only', async () => {
  const { handlers } = await setup();
  assert.equal((await handlers.handle(new Request(`${APP}/auth/login`)))?.status, 302);
  assert.equal(await handlers.handle(new Request(`${APP}/news`)), undefined);
  assert.equal((await handlers.routes.GET(new Request(`${APP}/auth/nothing`))).status, 404);
  const session = await handlers.routes.GET(new Request(`${APP}/auth/session`));
  assert.deepEqual(await session.json(), { authenticated: false });
});

test('clientAuth: the user\'s token for @exponentialcms/client, refreshed once after a 401, with the cookie to set', async () => {
  const mock = createMockServer();
  const provider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [CLIENT.redirectUri] }], mock });
  const { handlers } = await setup({}, provider);
  const { cookie } = await signIn(handlers, provider);
  const first = await handlers.clientAuth(new Request(APP, { headers: { Cookie: cookie } }));
  const api = createClient({ url: SITE, fetch: provider.fetch, auth: first.auth });
  assert.equal((await fetchCurrentUser(api)).signedInBy, 'token');
  assert.deepEqual(first.cookies(), []);
  // the site forgot the access token (expired early): one refresh, one new cookie
  mock.reset();
  const second = await handlers.clientAuth(new Request(APP, { headers: { Cookie: cookie } }));
  const api2 = createClient({ url: SITE, fetch: provider.fetch, auth: second.auth, retry: false });
  assert.equal((await fetchCurrentUser(api2)).anonymous, false);
  assert.equal(second.cookies().length, 1);
});

test('cookie flags: Secure is required except on localhost; names and values are checked', () => {
  assert.throws(() => createAuthHandlers({ server: exponentialServer(SITE), client: CLIENT, secrets: [SECRET], secure: false }), (e: unknown) => e instanceof AuthError && e.code === 'insecure_transport');
  const local = createAuthHandlers({ server: exponentialServer(SITE), client: { ...CLIENT, redirectUri: 'http://localhost:3000/auth/callback' }, secrets: [SECRET], secure: false });
  assert.ok(local);
  assert.throws(() => createAuthHandlers({ server: exponentialServer(SITE), client: { ...CLIENT, redirectUri: 'http://app.example.com/cb' }, secrets: [SECRET] }), AuthError);
  assert.equal(serializeCookie('a', 'b', { maxAge: 10, secure: false, sameSite: 'Strict' }), 'a=b; Path=/; Max-Age=10; HttpOnly; SameSite=Strict');
  assert.throws(() => serializeCookie('a;b', 'x', { maxAge: 1, secure: true, sameSite: 'Lax' }), AuthError);
  assert.throws(() => serializeCookie('a', 'x;y', { maxAge: 1, secure: true, sameSite: 'Lax' }), AuthError);
});

test('localhost without Secure uses cookie names without the __Host- prefix', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: ['http://localhost:3000/auth/callback'] }] });
  const handlers = createAuthHandlers({ server: exponentialServer(SITE), client: { ...CLIENT, redirectUri: 'http://localhost:3000/auth/callback' }, secrets: [SECRET], secure: false, fetch: provider.fetch });
  const login = await handlers.login(new Request('http://localhost:3000/auth/login'));
  const [cookie] = cookiesOf(login);
  assert.match(cookie ?? '', /^exp-auth-tx-[A-Za-z0-9_-]{16}=v1\..*; HttpOnly; SameSite=Lax$/);
});

test('withSession makes a signed-in response private and drops CDN tags', async () => {
  const response = new Response('x', { headers: { 'Cache-Control': 'public, max-age=60', 'Cache-Tag': 'n2', 'Surrogate-Key': 'n2' } });
  const out = withSession(response, { tokens: { accessToken: 'a', tokenType: 'Bearer' }, setCookie: ['a=b'] });
  assert.equal(out.headers.get('cache-control'), 'private, no-store');
  assert.equal(out.headers.get('cache-tag'), null);
  assert.equal(out.headers.get('surrogate-key'), null);
  assert.equal(out.headers.get('vary'), 'Cookie');
  assert.deepEqual(out.headers.getSetCookie(), ['a=b']);
  const anon = withSession(new Response('x', { headers: { 'Cache-Control': 'public' } }), { tokens: undefined, setCookie: [] });
  assert.equal(anon.headers.get('cache-control'), 'public');
});

test('onError gets errors without tokens or secrets in their messages', async () => {
  const { handlers, provider, errors } = await setup();
  const { cookie } = await signIn(handlers, provider);
  provider.refreshTokens.clear();
  await handlers.refresh(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
  assert.ok(errors.length > 0);
  for (const error of errors) {
    const message = error instanceof Error ? error.message : String(error);
    assert.ok(!message.includes('bff-client-secret'));
    for (const token of provider.accessTokens) assert.ok(!message.includes(token));
  }
});
