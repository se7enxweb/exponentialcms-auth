// Runtime cases of @exponentialcms/auth: run by exponentialcms-ci's runtime matrix in Node.js, Bun, Deno and workerd
// against its echo server. They use the built package and nothing but each runtime's own fetch, Request, Response,
// Headers, URL, AbortSignal and Web Crypto (crypto.subtle). The echo server has no OAuth token endpoint: the token
// exchange and the BFF sign-in use a token endpoint written with the runtime's own Request and Response, and real HTTP
// is used for discovery and for a token request that times out.
/* global fetch, AbortSignal, Request, Response, URL, URLSearchParams */
import {
  AuthError,
  OAuthError,
  base64UrlDecode,
  base64UrlEncode,
  createAuthorizationRequest,
  createPkcePair,
  detectKernelPieces,
  exchangeCode,
  exponentialServer,
  isGrantRefused,
  parseCallback,
  pkceChallenge,
  randomString,
  refreshTokens,
} from '../../dist/esm/index.js';
import { createAuthHandlers, createCookieSealer } from '../../dist/esm/server.js';
import { discover } from '../../dist/esm/oidc.js';

const SITE = 'https://cms.example.com';
const APP = 'https://app.example.com';
const CLIENT = { clientId: 'bff', clientSecret: 'bff-client-secret', redirectUri: `${APP}/auth/callback` };
const SECRET = 'a-cookie-secret-of-at-least-32-characters!!';
const OLD_SECRET = 'an-older-cookie-secret-with-32-characters-or-more';

/** Set-Cookie values of a response (getSetCookie where the runtime has it). */
function setCookies(response) {
  if (typeof response.headers.getSetCookie === 'function') return response.headers.getSetCookie();
  const joined = response.headers.get('set-cookie');
  return joined ? joined.split(/,(?=\s*[^;=\s]+=)/).map((c) => c.trim()) : [];
}

/** The Cookie header a browser would send back for these Set-Cookie values. */
function cookieHeader(values) {
  return values.map((c) => c.split(';')[0] ?? '').filter((pair) => !pair.endsWith('=')).join('; ');
}

/**
 * A token endpoint of an Exponential site, written with the runtime's own Request and Response: it reads the form
 * body, checks client and PKCE like the site does, and rotates the refresh token on every refresh. Codes and refresh
 * tokens are single use.
 */
function tokenEndpoint() {
  const codes = new Map(); // code -> code_challenge
  const refreshTokens = new Set();
  const requests = [];
  let n = 0;
  return {
    requests,
    issueCode(challenge) {
      const code = `code-${++n}`;
      codes.set(code, challenge);
      return code;
    },
    async fetch(input, init) {
      const request = new Request(input, init);
      const form = new URLSearchParams(await request.text());
      requests.push({ url: request.url, method: request.method, contentType: request.headers.get('content-type'), form: Object.fromEntries(form) });
      if (form.get('client_id') !== CLIENT.clientId) return new Response('invalid_client', { status: 401 });
      const grant = form.get('grant_type');
      if (grant === 'authorization_code') {
        const challenge = codes.get(form.get('code') ?? '');
        codes.delete(form.get('code') ?? '');
        if (!challenge || (await pkceChallenge(form.get('code_verifier') ?? '')) !== challenge) {
          return new Response(JSON.stringify({ error: 'invalid_token' }), { status: 401, headers: { 'Content-Type': 'application/json' } });
        }
      } else if (grant === 'refresh_token') {
        // Exponential 6.0.15 answers a refresh token it no longer has with this plain text
        if (!refreshTokens.delete(form.get('refresh_token') ?? '')) return new Response('Specified refresh-token does not exist.', { status: 400 });
      } else {
        return new Response('unsupported_grant_type', { status: 400 });
      }
      const refreshToken = `rt-${++n}`;
      refreshTokens.add(refreshToken);
      // like 6.0.15: no token_type, expires_in in seconds
      return new Response(JSON.stringify({ access_token: `at-${n}`, refresh_token: refreshToken, expires_in: 3600 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
      });
    },
  };
}

export default [
  {
    name: 'PKCE with Web Crypto: the RFC 7636 test vector, a fresh pair, base64url both ways',
    async run({ assert }) {
      assert.equal(await pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
      const pair = await createPkcePair();
      assert.equal(pair.method, 'S256');
      assert.equal(pair.challenge, await pkceChallenge(pair.verifier));
      assert.match(randomString(), /^[A-Za-z0-9_-]{43}$/);
      assert.equal(base64UrlEncode(new Uint8Array([251, 255])), '-_8');
      assert.deepEqual([...base64UrlDecode('-_8')], [251, 255]);
    },
  },
  {
    name: 'sealed cookies (AES-GCM, HKDF): open, key rotation, tampering and a moved value are refused',
    async run({ assert }) {
      const old = createCookieSealer({ secrets: [OLD_SECRET] });
      const sealer = createCookieSealer({ secrets: [SECRET, OLD_SECRET] });
      const sealed = await sealer.seal('__Host-prefs', { theme: 'dark' }, 3600);
      assert.match(sealed, /^v1\./);
      const opened = await sealer.open('__Host-prefs', sealed);
      assert.deepEqual(opened?.value, { theme: 'dark' });
      assert.equal(opened?.rotated, false);
      const fromOld = await sealer.open('__Host-prefs', await old.seal('__Host-prefs', { theme: 'light' }, 3600));
      assert.equal(fromOld?.rotated, true, 'a value sealed with the older secret opens and says so');
      assert.equal(await sealer.open('__Host-other', sealed), undefined, 'the cookie name is bound in');
      const tampered = sealed.slice(0, -2) + (sealed.endsWith('AA') ? 'BB' : 'AA');
      assert.equal(await sealer.open('__Host-prefs', tampered), undefined);
      assert.equal(await createCookieSealer({ secrets: [OLD_SECRET] }).open('__Host-prefs', sealed), undefined);
    },
  },
  {
    name: 'code exchange and refresh: form POSTs read by the runtime\'s Request; a rotated refresh token is refused for good',
    async run({ assert }) {
      const endpoint = tokenEndpoint();
      const server = exponentialServer(SITE, { siteaccess: 'site' });
      const client = { clientId: CLIENT.clientId, redirectUri: CLIENT.redirectUri };
      const { url, transaction } = await createAuthorizationRequest(server, client, { returnTo: '/account' });
      const authorize = new URL(url);
      assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');
      const code = endpoint.issueCode(authorize.searchParams.get('code_challenge'));
      const callback = parseCallback(`${CLIENT.redirectUri}?code=${code}&state=${transaction.state}`, transaction.state);
      const tokens = await exchangeCode(server, client, { code: callback.code, transaction }, { fetch: endpoint.fetch });
      assert.equal(tokens.tokenType, 'Bearer');
      assert.ok(tokens.accessToken && tokens.refreshToken);
      assert.equal(endpoint.requests[0]?.method, 'POST');
      assert.match(endpoint.requests[0]?.contentType ?? '', /^application\/x-www-form-urlencoded/);
      assert.equal(endpoint.requests[0]?.url, `${SITE}/api/auth/v1/oauth/token`);
      const next = await refreshTokens(server, client, tokens.refreshToken, { fetch: endpoint.fetch });
      assert.ok(next.refreshToken && next.refreshToken !== tokens.refreshToken, 'the refresh token rotates');
      const error = await assert.rejects(() => refreshTokens(server, client, tokens.refreshToken, { fetch: endpoint.fetch }));
      assert.ok(error instanceof OAuthError && error.error === 'invalid_grant', `${error?.name}: ${error?.message}`);
      assert.ok(isGrantRefused(error));
    },
  },
  {
    name: 'real HTTP: discovery with the runtime\'s fetch, passed in and by default (a site without a discovery document)',
    async run({ base, assert }) {
      // the request must really reach the server (detectKernelPieces answers the empty set on any failure)
      const statuses = [];
      const recording = async (input, init) => {
        const response = await fetch(input, init);
        statuses.push(response.status);
        return response;
      };
      const passed = await detectKernelPieces(base, { fetch: recording });
      assert.deepEqual(statuses, [404]);
      assert.equal(passed.pieces.size, 0);
      assert.equal(passed.metadata, undefined);
      const byDefault = await detectKernelPieces(base);
      assert.equal(byDefault.pieces.size, 0);
      // a 404, read as such: not a failure of the request itself (a runtime refusing the request options)
      await assert.rejects(() => discover(base, { fetch }), (e) => e instanceof AuthError && e.code === 'discovery_invalid' && /HTTP 404/.test(e.message));
    },
  },
  {
    name: 'real HTTP: a token request that hangs ends when its AbortSignal fires',
    async run({ base, assert }) {
      const server = exponentialServer(base, { tokenPath: '/slow?ms=3000' });
      const started = Date.now();
      await assert.rejects(
        () => refreshTokens(server, { clientId: 'app', redirectUri: `${base}/callback` }, 'rt-1', { fetch, signal: AbortSignal.timeout(150) }),
        // the signal ended it (an AbortError or TimeoutError, or the network error that carries it), not a refused request
        (e) => ['AbortError', 'TimeoutError'].includes(e?.name) || (e instanceof AuthError && e.code === 'network' && /abort|timed? ?out/i.test(e.message)),
      );
      assert.ok(Date.now() - started < 2500, 'the signal did not stop the request in time');
    },
  },
  {
    name: 'BFF: login, callback, session, refresh and logout as Request -> Response handlers with sealed HttpOnly cookies',
    async run({ assert }) {
      const endpoint = tokenEndpoint();
      const auth = createAuthHandlers({
        server: exponentialServer(SITE, { siteaccess: 'site' }),
        client: CLIENT,
        secrets: [SECRET],
        fetch: endpoint.fetch,
      });
      const login = await auth.handle(new Request(`${APP}/auth/login?returnTo=/account`));
      assert.equal(login?.status, 302);
      const location = new URL(login.headers.get('location') ?? '');
      assert.equal(location.origin + location.pathname, `${SITE}/site/oauth/authorize`);
      const txCookies = setCookies(login);
      assert.match(txCookies[0] ?? '', /^__Host-exp-auth-tx-[A-Za-z0-9_-]{16}=v1\..*; HttpOnly; Secure; SameSite=Lax$/);
      // the site's login form signs the user in and redirects back with a code
      const code = endpoint.issueCode(location.searchParams.get('code_challenge'));
      const callback = await auth.handle(
        new Request(`${APP}/auth/callback?code=${code}&state=${location.searchParams.get('state')}`, { headers: { Cookie: cookieHeader(txCookies) } }),
      );
      assert.equal(callback?.status, 302, `callback answered ${callback?.status}`);
      assert.equal(callback.headers.get('location'), '/account');
      assert.equal(endpoint.requests[0]?.form.client_secret, CLIENT.clientSecret);
      const sessionCookie = setCookies(callback).find((c) => c.startsWith('__Host-exp-session=v1.')) ?? '';
      assert.match(sessionCookie, /HttpOnly; Secure; SameSite=Lax$/);
      assert.ok(!sessionCookie.includes('at-') && !sessionCookie.includes('rt-'), 'no token readable in the cookie');
      const cookie = cookieHeader([sessionCookie]);

      const session = await auth.handle(new Request(`${APP}/auth/session`, { headers: { Cookie: cookie } }));
      assert.equal(session?.headers.get('cache-control'), 'private, no-store');
      const body = await session.json();
      assert.equal(body.authenticated, true);
      assert.equal(JSON.stringify(body).includes('at-'), false, 'the session answer carries no token');

      const crossSite = await auth.handle(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: 'https://evil.example' } }));
      assert.equal(crossSite?.status, 403);
      const refreshed = await auth.handle(new Request(`${APP}/auth/refresh`, { method: 'POST', headers: { Cookie: cookie, Origin: APP } }));
      assert.equal(refreshed?.status, 204);
      const renewed = cookieHeader(setCookies(refreshed).filter((c) => c.startsWith('__Host-exp-session=')));
      assert.ok(renewed && renewed !== cookie, 'the refresh re-seals the session');

      const logout = await auth.handle(new Request(`${APP}/auth/logout`, { method: 'POST', headers: { Cookie: renewed, Origin: APP } }));
      assert.ok(logout && logout.status >= 300 && logout.status < 400, `logout answered ${logout?.status}`);
      assert.ok(setCookies(logout).some((c) => /^__Host-exp-session=; .*Max-Age=0/.test(c)), 'logout clears the session cookie');
      assert.equal(await auth.handle(new Request(`${APP}/other`)), undefined);
    },
  },
];
