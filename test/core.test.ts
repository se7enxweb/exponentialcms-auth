import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthError,
  KernelPieceMissingError,
  OAuthError,
  accountLinks,
  base64UrlDecode,
  base64UrlEncode,
  checkTransactionAge,
  createAuthorizationRequest,
  createPkcePair,
  detectKernelPieces,
  discoverExponential,
  exchangeCode,
  exponentialServer,
  isExpiring,
  parseCallback,
  piecesFromMetadata,
  pkceChallenge,
  randomString,
  readTokenResponse,
  redactTokens,
  refreshTokens,
  requireKernelPiece,
  revokeToken,
  safeReturnPath,
  serverFromMetadata,
  socialLoginUrl,
  timingSafeEqual,
  type ProviderMetadata,
} from '../src/index.js';
import { fakeProvider } from './helpers/provider.js';

const SITE = 'https://cms.example.com';
const CLIENT = { clientId: 'spa', redirectUri: 'https://app.example.com/callback' };

test('PKCE challenge matches the RFC 7636 appendix B example', async () => {
  assert.equal(await pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  await assert.rejects(pkceChallenge('short'), TypeError);
  const pair = await createPkcePair();
  assert.equal(pair.method, 'S256');
  assert.equal(pair.verifier.length, 43);
  assert.equal(pair.challenge, await pkceChallenge(pair.verifier));
});

test('random strings are base64url, 256 bits, unique; ranges are checked', () => {
  const a = randomString();
  const b = randomString();
  assert.match(a, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(a, b);
  assert.throws(() => randomString(8), RangeError);
});

test('base64url round trip and refusal of other alphabets', () => {
  const bytes = new Uint8Array([0, 251, 255, 1, 2]);
  assert.deepEqual(base64UrlDecode(base64UrlEncode(bytes)), bytes);
  assert.equal(base64UrlEncode(new Uint8Array([251, 255])), '-_8');
  assert.throws(() => base64UrlDecode('a+b/'), TypeError);
});

test('timingSafeEqual compares exactly', () => {
  assert.equal(timingSafeEqual('abc', 'abc'), true);
  assert.equal(timingSafeEqual('abc', 'abd'), false);
  assert.equal(timingSafeEqual('abc', 'abcd'), false);
});

test('exponentialServer: the endpoints of 6.0.15, with and without a siteaccess in the address', () => {
  const plain = exponentialServer(SITE);
  assert.equal(plain.kind, 'exponential');
  assert.equal(plain.authorizationEndpoint, `${SITE}/oauth/authorize`);
  assert.equal(plain.tokenEndpoint, `${SITE}/api/auth/v1/oauth/token`);
  assert.equal(plain.revocationEndpoint, undefined);
  assert.equal(plain.pieces.size, 0);
  const sa = exponentialServer(`${SITE}/`, { siteaccess: 'site' });
  assert.equal(sa.authorizationEndpoint, `${SITE}/site/oauth/authorize`);
  assert.equal(sa.tokenEndpoint, `${SITE}/api/auth/v1/oauth/token`);
  const sub = exponentialServer(`${SITE}/cms/index.php`);
  assert.equal(sub.tokenEndpoint, `${SITE}/cms/index.php/api/auth/v1/oauth/token`);
});

test('exponentialServer: https only (http on localhost), safe siteaccess names, endpoints of declared pieces', () => {
  assert.throws(() => exponentialServer('http://cms.example.com'), (e: unknown) => e instanceof AuthError && e.code === 'insecure_transport');
  assert.equal(exponentialServer('http://localhost:8080').tokenEndpoint, 'http://localhost:8080/api/auth/v1/oauth/token');
  assert.throws(() => exponentialServer(SITE, { siteaccess: '../admin' }), AuthError);
  assert.throws(() => exponentialServer('https://user:pw@cms.example.com'), AuthError);
  const later = exponentialServer(SITE, { pieces: ['revocation', 'userinfo', 'jwks', 'idToken', 'endSession'] });
  assert.equal(later.revocationEndpoint, `${SITE}/api/auth/v1/oauth/revoke`);
  assert.equal(later.userinfoEndpoint, `${SITE}/api/auth/v1/oauth/userinfo`);
  assert.equal(later.jwksUri, `${SITE}/api/auth/v1/oauth/jwks`);
  assert.equal(later.endSessionEndpoint, `${SITE}/user/logout`);
  assert.equal(later.issuer, SITE);
});

test('kernel pieces: the error names the piece and the proposed signature; requireKernelPiece guards', () => {
  const error = new KernelPieceMissingError('revocation', 'Revoking a token');
  assert.equal(error.piece, 'revocation');
  assert.match(error.signature, /oauth\/revoke/);
  assert.match(error.message, /Revoking a token is not available until the Exponential kernel offers revocation/);
  assert.throws(() => requireKernelPiece(new Set(), ['revocation'], 'x'), KernelPieceMissingError);
  assert.doesNotThrow(() => requireKernelPiece(new Set(['revocation'] as const), 'revocation', 'x'));
});

test('detectKernelPieces: a site without discovery (6.0.15) gives an empty set, also on network errors', async () => {
  const provider = await fakeProvider({ clients: [] });
  const none = await detectKernelPieces(SITE, { fetch: provider.fetch });
  assert.equal(none.pieces.size, 0);
  assert.equal(none.metadata, undefined);
  const broken = await detectKernelPieces(SITE, { fetch: async () => { throw new TypeError('offline'); } });
  assert.equal(broken.pieces.size, 0);
});

test('detectKernelPieces and discoverExponential read a discovery document once the kernel has one', async () => {
  const provider = await fakeProvider({ clients: [], oidc: true });
  const { pieces } = await detectKernelPieces(SITE, { fetch: provider.fetch });
  for (const piece of ['discovery', 'jwks', 'idToken', 'nonce', 'revocation', 'userinfo', 'endSession', 'promptLogin'] as const) {
    assert.ok(pieces.has(piece), piece);
  }
  assert.equal(pieces.has('promptCreate'), false);
  const server = await discoverExponential(SITE, { fetch: provider.fetch, siteaccess: 'site' });
  assert.equal(server.kind, 'exponential');
  assert.equal(server.revocationEndpoint, `${SITE}/api/auth/v1/oauth/revoke`);
  assert.equal(server.siteaccess, 'site');
  const plain = await discoverExponential(SITE, { fetch: (await fakeProvider({ clients: [] })).fetch });
  assert.equal(plain.pieces.size, 0);
  assert.equal(plain.authorizationEndpoint, `${SITE}/oauth/authorize`);
});

test('discoverExponential refuses a discovery document of another issuer', async () => {
  const provider = await fakeProvider({ clients: [], oidc: true });
  const evil = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const response = await provider.fetch(input, init);
    if (!String(input instanceof Request ? input.url : input).includes('openid-configuration')) return response;
    return new Response(JSON.stringify({ ...provider.metadata(), issuer: 'https://evil.example' }), { status: 200 });
  };
  await assert.rejects(discoverExponential(SITE, { fetch: evil }), (e: unknown) => e instanceof AuthError && e.code === 'discovery_invalid');
});

test('serverFromMetadata refuses http endpoints and maps the pieces', () => {
  const meta: ProviderMetadata = { issuer: SITE, authorization_endpoint: `${SITE}/a`, token_endpoint: 'http://cms.example.com/t' };
  assert.throws(() => serverFromMetadata(meta), (e: unknown) => e instanceof AuthError && e.code === 'insecure_transport');
  const pieces = piecesFromMetadata({ issuer: SITE, authorization_endpoint: `${SITE}/a`, token_endpoint: `${SITE}/t`, prompt_values_supported: ['create'], exponential_social_providers: [] });
  assert.ok(pieces.has('promptCreate'));
  assert.ok(pieces.has('idpHint'));
  assert.equal(pieces.has('idToken'), false);
});

test('createAuthorizationRequest: code, PKCE S256, state, the exact redirect URI; no nonce on 6.0.15', async () => {
  const server = exponentialServer(SITE, { siteaccess: 'site' });
  const { url, transaction } = await createAuthorizationRequest(server, CLIENT, { returnTo: '/account?tab=2', now: () => 1000 });
  const u = new URL(url);
  assert.equal(u.origin + u.pathname, `${SITE}/site/oauth/authorize`);
  assert.equal(u.searchParams.get('response_type'), 'code');
  assert.equal(u.searchParams.get('client_id'), 'spa');
  assert.equal(u.searchParams.get('redirect_uri'), CLIENT.redirectUri);
  assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(u.searchParams.get('code_challenge'), await pkceChallenge(transaction.codeVerifier));
  assert.equal(u.searchParams.get('state'), transaction.state);
  assert.equal(u.searchParams.has('nonce'), false);
  assert.equal(u.searchParams.has('code_verifier'), false);
  assert.equal(transaction.returnTo, '/account?tab=2');
  assert.equal(transaction.createdAt, 1000);
});

test('return paths: open redirects are refused everywhere', async () => {
  for (const evil of ['https://evil.example', '//evil.example', '/\\evil.example', '/..//evil.example', 'javascript:alert(1)', '/\u0000x', 'evil']) {
    assert.equal(safeReturnPath(evil), '/', evil);
  }
  assert.equal(safeReturnPath('/a/../b?c=1#d'), '/b?c=1#d');
  const { transaction } = await createAuthorizationRequest(exponentialServer(SITE), CLIENT, { returnTo: '//evil.example' });
  assert.equal(transaction.returnTo, '/');
});

test('createAuthorizationRequest guards what 6.0.15 lacks: openid, prompt=login/none, prompt=create', async () => {
  const server = exponentialServer(SITE);
  await assert.rejects(createAuthorizationRequest(server, { ...CLIENT, scope: 'openid' }), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'idToken');
  await assert.rejects(createAuthorizationRequest(server, CLIENT, { prompt: 'none' }), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'promptLogin');
  await assert.rejects(createAuthorizationRequest(server, CLIENT, { prompt: 'create' }), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'promptCreate');
  const later = exponentialServer(SITE, { pieces: ['idToken', 'nonce', 'jwks'] });
  const { url, transaction } = await createAuthorizationRequest(later, { ...CLIENT, scope: 'openid profile' });
  assert.equal(new URL(url).searchParams.get('nonce'), transaction.nonce);
  assert.equal(new URL(url).searchParams.get('scope'), 'openid profile');
});

test('createAuthorizationRequest refuses bad configuration and reserved extra parameters', async () => {
  const server = exponentialServer(SITE);
  await assert.rejects(createAuthorizationRequest(server, { ...CLIENT, redirectUri: 'http://app.example.com/cb' }), AuthError);
  await assert.rejects(createAuthorizationRequest(server, { ...CLIENT, clientId: '' }), AuthError);
  await assert.rejects(createAuthorizationRequest(server, CLIENT, { extraParams: { state: 'mine' } }), AuthError);
  await assert.rejects(createAuthorizationRequest(server, CLIENT, { provider: '../x' }), AuthError);
  const { url } = await createAuthorizationRequest(server, CLIENT, { extraParams: { ui_locales: 'de' }, loginHint: 'jane' });
  assert.equal(new URL(url).searchParams.get('ui_locales'), 'de');
});

test('social login goes through the site and returns to oauth/authorize (path without the siteaccess)', async () => {
  const server = exponentialServer(SITE, { siteaccess: 'site' });
  const { url, transaction } = await createAuthorizationRequest(server, CLIENT, { provider: 'google' });
  const u = new URL(url);
  assert.equal(u.origin + u.pathname, `${SITE}/site/user2fa/oauth/google`);
  const back = u.searchParams.get('RedirectURI') ?? '';
  assert.ok(back.startsWith('/oauth/authorize?'), back);
  assert.equal(new URLSearchParams(back.split('?')[1]).get('state'), transaction.state);
  assert.equal(socialLoginUrl(exponentialServer(SITE), 'meta', '/news'), `${SITE}/user2fa/oauth/meta?RedirectURI=%2Fnews`);
  assert.equal(socialLoginUrl(exponentialServer(SITE), 'meta', '//evil'), `${SITE}/user2fa/oauth/meta?RedirectURI=%2F`);
  assert.throws(() => socialLoginUrl(exponentialServer(SITE), 'x', new URL('https://evil.example/oauth/authorize')), AuthError);
  const hinted = exponentialServer(SITE, { pieces: ['idpHint'] });
  const withHint = await createAuthorizationRequest(hinted, CLIENT, { provider: 'google' });
  assert.equal(new URL(withHint.url).searchParams.get('idp_hint'), 'google');
});

test('parseCallback: state is required and must match; errors count only with the right state; iss is checked', () => {
  const state = randomString();
  assert.deepEqual(parseCallback(`https://app.example.com/callback?code=abc&state=${state}`, state), { code: 'abc', state });
  assert.throws(() => parseCallback('https://app.example.com/callback?code=abc', state), (e: unknown) => e instanceof AuthError && e.code === 'missing_state');
  assert.throws(() => parseCallback(`https://app.example.com/callback?code=abc&state=${randomString()}`, state), (e: unknown) => e instanceof AuthError && e.code === 'state_mismatch');
  assert.throws(() => parseCallback(`https://app.example.com/callback?error=access_denied&state=other`, state), (e: unknown) => e instanceof AuthError && e.code === 'state_mismatch');
  assert.throws(() => parseCallback(`https://app.example.com/callback?error=access_denied&error_description=No&state=${state}`, state), (e: unknown) => e instanceof OAuthError && e.error === 'access_denied' && e.description === 'No');
  assert.throws(() => parseCallback(`https://app.example.com/callback?state=${state}`, state), (e: unknown) => e instanceof AuthError && e.code === 'missing_code');
  assert.throws(() => parseCallback(`https://app.example.com/callback?code=a&state=${state}&iss=https://evil.example`, state, { issuer: SITE }), AuthError);
  assert.throws(() => parseCallback(`https://app.example.com/callback?code=a&state=${state}`, ''), AuthError);
});

test('checkTransactionAge: ten minutes by default, refuses the future', () => {
  assert.doesNotThrow(() => checkTransactionAge({ createdAt: 0 }, 60_000));
  assert.throws(() => checkTransactionAge({ createdAt: 0 }, 11 * 60_000), (e: unknown) => e instanceof AuthError && e.code === 'transaction_expired');
  assert.throws(() => checkTransactionAge({ createdAt: 10 * 60_000 }, 0), AuthError);
});

test('readTokenResponse: the 6.0.15 answer (no token_type), expiry, and refusal of other token types', async () => {
  const ok = await readTokenResponse(new Response('{"access_token":"at1","refresh_token":"rt1","expires_in":3600}'), () => 1000);
  assert.deepEqual(ok, { accessToken: 'at1', tokenType: 'Bearer', refreshToken: 'rt1', expiresAt: 1000 + 3_600_000 });
  const oidc = await readTokenResponse(new Response('{"access_token":"a","token_type":"bearer","id_token":"x.y.z","scope":"openid","expires_in":"60"}'), () => 0);
  assert.equal(oidc.idToken, 'x.y.z');
  assert.equal(oidc.expiresAt, 60_000);
  await assert.rejects(readTokenResponse(new Response('{"access_token":"a","token_type":"mac"}')), AuthError);
  await assert.rejects(readTokenResponse(new Response('{"refresh_token":"r"}')), AuthError);
  await assert.rejects(readTokenResponse(new Response('<html>')), AuthError);
});

test('readTokenResponse: plain-text errors of 6.0.15 and JSON errors of RFC 6749', async () => {
  await assert.rejects(readTokenResponse(new Response('invalid_grant: Specified refresh-token has expired.', { status: 400 })), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant' && e.description === 'Specified refresh-token has expired.' && e.status === 400);
  await assert.rejects(readTokenResponse(new Response('invalid_client', { status: 400 })), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_client');
  await assert.rejects(readTokenResponse(new Response('{"error":"invalid_grant","error_description":"gone"}', { status: 400 })), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant');
  await assert.rejects(readTokenResponse(new Response('Missing grant_type, client_id parameters.', { status: 400 })), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_request');
  await assert.rejects(readTokenResponse(new Response('', { status: 500 })), (e: unknown) => e instanceof OAuthError && e.error === 'server_error');
});

test('error messages never carry the tokens, codes or secrets of the request', async () => {
  const secret = 'rt_supersecretvalue123';
  await assert.rejects(
    readTokenResponse(new Response(`invalid_grant: token ${secret} refresh_token=${secret}`, { status: 400 }), Date.now, [secret]),
    (e: unknown) => e instanceof OAuthError && !e.message.includes(secret),
  );
  const failing = async (): Promise<Response> => {
    throw new TypeError(`connect failed for refresh_token=${secret}`);
  };
  await assert.rejects(refreshTokens(exponentialServer(SITE), CLIENT, secret, { fetch: failing }), (e: unknown) => e instanceof AuthError && e.code === 'network' && !e.message.includes(secret));
  const redacted = JSON.stringify(redactTokens({ accessToken: secret, tokenType: 'Bearer', refreshToken: secret, idToken: secret, expiresAt: 5 }));
  assert.ok(!redacted.includes(secret));
  assert.match(redacted, /"expiresAt":5/);
});

test('exchangeCode and refreshTokens against the fake of the 6.0.15 token endpoint', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }] });
  const server = exponentialServer(SITE);
  const { url, transaction } = await createAuthorizationRequest(server, CLIENT);
  const callback = await provider.authorizeUrl(url);
  const { code } = parseCallback(callback, transaction.state);
  const tokens = await exchangeCode(server, CLIENT, { code, transaction }, { fetch: provider.fetch });
  assert.ok(tokens.accessToken.startsWith('at'));
  assert.ok(tokens.refreshToken?.startsWith('rt'));
  const form = provider.tokenRequests[0]?.form ?? {};
  assert.equal(form['grant_type'], 'authorization_code');
  assert.equal(form['code_verifier'], transaction.codeVerifier);
  assert.equal(form['client_secret'], undefined);
  // the code is single use
  await assert.rejects(exchangeCode(server, CLIENT, { code, transaction }, { fetch: provider.fetch }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant');
  // rotation: the new refresh token works once, the old one no longer
  const next = await refreshTokens(server, CLIENT, tokens.refreshToken ?? '', { fetch: provider.fetch });
  assert.notEqual(next.refreshToken, tokens.refreshToken);
  await assert.rejects(refreshTokens(server, CLIENT, tokens.refreshToken ?? '', { fetch: provider.fetch }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant');
  await assert.rejects(refreshTokens(server, CLIENT, '', { fetch: provider.fetch }), (e: unknown) => e instanceof AuthError && e.code === 'login_required');
});

test('PKCE binds the code: another verifier is refused', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }] });
  const server = exponentialServer(SITE);
  const { url, transaction } = await createAuthorizationRequest(server, CLIENT);
  const { code } = parseCallback(await provider.authorizeUrl(url), transaction.state);
  const other = await createPkcePair();
  await assert.rejects(
    exchangeCode(server, CLIENT, { code, transaction: { ...transaction, codeVerifier: other.verifier } }, { fetch: provider.fetch }),
    (e: unknown) => e instanceof OAuthError && e.error === 'invalid_grant',
  );
});

test('a confidential client sends its secret; a wrong secret is invalid_client', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 's3cret-value', redirectUris: ['https://app.example.com/auth/callback'] }] });
  const server = exponentialServer(SITE);
  const client = { clientId: 'bff', clientSecret: 's3cret-value', redirectUri: 'https://app.example.com/auth/callback' };
  const { url, transaction } = await createAuthorizationRequest(server, client);
  const { code } = parseCallback(await provider.authorizeUrl(url), transaction.state);
  const tokens = await exchangeCode(server, client, { code, transaction }, { fetch: provider.fetch });
  assert.equal(provider.tokenRequests[0]?.form?.['client_secret'], 's3cret-value');
  await assert.rejects(refreshTokens(server, { ...client, clientSecret: 'wrong' }, tokens.refreshToken ?? '', { fetch: provider.fetch }), (e: unknown) => e instanceof OAuthError && e.error === 'invalid_client' && !e.message.includes('wrong'));
});

test('the fake, like the kernel, never redirects to an unregistered redirect URI', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'spa', redirectUris: [CLIENT.redirectUri] }] });
  const { url } = await createAuthorizationRequest(exponentialServer(SITE), { ...CLIENT, redirectUri: 'https://evil.example/cb' });
  const response = await provider.fetch(url);
  assert.equal(response.status, 400);
  assert.equal(response.headers.get('location'), null);
});

test('revokeToken: KernelPieceMissingError on 6.0.15, false on a server without revocation, true where offered', async () => {
  await assert.rejects(revokeToken(exponentialServer(SITE), CLIENT, 'rt'), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'revocation');
  const other = serverFromMetadata({ issuer: 'https://idp.example', authorization_endpoint: 'https://idp.example/a', token_endpoint: 'https://idp.example/t' });
  assert.equal(await revokeToken(other, CLIENT, 'rt'), false);
  const provider = await fakeProvider({ clients: [], oidc: true });
  const server = await discoverExponential(SITE, { fetch: provider.fetch });
  assert.equal(await revokeToken(server, CLIENT, 'rt-x', 'refresh_token', { fetch: provider.fetch }), true);
  assert.deepEqual(provider.revoked, ['rt-x']);
});

test('isExpiring uses the skew and treats an unknown expiry as valid', () => {
  assert.equal(isExpiring({ expiresAt: 100_000 }, 60, 30_000), false);
  assert.equal(isExpiring({ expiresAt: 100_000 }, 60, 50_000), true);
  assert.equal(isExpiring({}, 60, 0), false);
});

test('accountLinks: the site pages for registration, password reset, 2FA, passkeys and sessions', () => {
  const links = accountLinks(exponentialServer(SITE, { siteaccess: 'site' }));
  assert.equal(links.register, `${SITE}/site/user/register`);
  assert.equal(links.forgotPassword, `${SITE}/site/user/forgotpassword`);
  assert.equal(links.twoFactor, `${SITE}/site/user2fa/setup`);
  assert.equal(links.passkeys, `${SITE}/site/user/passkeys`);
  assert.equal(links.sessions, `${SITE}/site/user/sessions`);
  assert.equal(links.logout, `${SITE}/site/user/logout`);
  assert.throws(() => accountLinks(serverFromMetadata({ issuer: 'https://i.example', authorization_endpoint: 'https://i.example/a', token_endpoint: 'https://i.example/t' })), AuthError);
});
