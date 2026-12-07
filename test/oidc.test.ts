import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AuthError, KernelPieceMissingError, OAuthError, detectKernelPieces, exponentialServer, refreshTokens } from '../src/index.js';
import { createJwksCache, decodeJwt, discover, fetchUserInfo, idTokenValidator, staticKeys, validateIdToken, type ValidateIdTokenOptions } from '../src/oidc.js';
import { createSigner, unsignedJwt } from './helpers/jwt.js';
import { fakeProvider } from './helpers/provider.js';

const ISS = 'https://idp.example.com';
const NOW = 1_800_000_000_000;
const nowS = NOW / 1000;

function claims(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { iss: ISS, sub: '42', aud: 'app', iat: nowS - 10, exp: nowS + 300, nonce: 'n-123', ...extra };
}

const rejectsInvalid = (promise: Promise<unknown>, pattern?: RegExp): Promise<void> =>
  assert.rejects(promise, (e: unknown) => e instanceof AuthError && e.code === 'id_token_invalid' && (!pattern || pattern.test(e.message)));

test('validateIdToken accepts RS256, PS256 and ES256 signatures and returns the claims', async () => {
  for (const alg of ['RS256', 'PS256', 'ES256'] as const) {
    const signer = await createSigner(alg, `k-${alg}`);
    const token = await signer.sign(claims({ amr: ['pwd', 'otp'] }));
    const result = await validateIdToken(token, { issuer: ISS, audience: 'app', nonce: 'n-123', keys: staticKeys([signer.jwk]), now: () => NOW });
    assert.equal(result.sub, '42', alg);
    assert.deepEqual(result.amr, ['pwd', 'otp']);
  }
});

test('validateIdToken refuses alg none, HMAC, unknown algorithms and crit headers', async () => {
  const signer = await createSigner('RS256', 'k1');
  const base: ValidateIdTokenOptions = { issuer: ISS, audience: 'app', keys: staticKeys([signer.jwk]), now: () => NOW };
  await rejectsInvalid(validateIdToken(unsignedJwt({ alg: 'none' }, claims()), base), /not accepted/);
  await rejectsInvalid(validateIdToken(`${unsignedJwt({ alg: 'none' }, claims()).split('.').slice(0, 2).join('.')}.`, base));
  await rejectsInvalid(validateIdToken(unsignedJwt({ alg: 'HS256', kid: 'k1' }, claims()), base), /not accepted/);
  await rejectsInvalid(validateIdToken(await signer.sign(claims()), { ...base, algorithms: ['ES256'] }), /not accepted/);
  await rejectsInvalid(validateIdToken(await signer.sign(claims(), { crit: ['exp'] }), base), /critical/);
  await rejectsInvalid(validateIdToken('a.b', base));
  await rejectsInvalid(validateIdToken('!!.??.**', base));
});

test('validateIdToken refuses a forged signature, a key of another issuer and changed claims', async () => {
  const signer = await createSigner('RS256', 'k1');
  const other = await createSigner('RS256', 'k1');
  const base: ValidateIdTokenOptions = { issuer: ISS, audience: 'app', keys: staticKeys([signer.jwk]), now: () => NOW };
  await rejectsInvalid(validateIdToken(await other.sign(claims()), base), /signature/);
  const token = await signer.sign(claims());
  const [h, , s] = token.split('.');
  const forgedPayload = Buffer.from(JSON.stringify(claims({ sub: 'admin' }))).toString('base64url');
  await rejectsInvalid(validateIdToken(`${h}.${forgedPayload}.${s}`, base), /signature/);
  await rejectsInvalid(validateIdToken(await signer.sign(claims(), { kid: 'unknown' }), base), /No key/);
});

test('validateIdToken checks iss, aud, azp, exp, iat, nbf, nonce, sub and auth_time', async () => {
  const signer = await createSigner('ES256', 'k1');
  const base: ValidateIdTokenOptions = { issuer: ISS, audience: 'app', nonce: 'n-123', keys: staticKeys([signer.jwk]), now: () => NOW };
  const sign = (extra: Record<string, unknown>): Promise<string> => signer.sign(claims(extra));
  await rejectsInvalid(validateIdToken(await sign({ iss: 'https://evil.example' }), base), /issuer/);
  await rejectsInvalid(validateIdToken(await sign({ aud: 'other' }), base), /another client/);
  await rejectsInvalid(validateIdToken(await sign({ aud: ['app', 'other'] }), base), /several audiences/);
  assert.equal((await validateIdToken(await sign({ aud: ['app', 'other'], azp: 'app' }), base)).sub, '42');
  await rejectsInvalid(validateIdToken(await sign({ azp: 'other' }), base), /authorized for another/);
  await rejectsInvalid(validateIdToken(await sign({ exp: nowS - 61 }), base), /expired/);
  assert.equal((await validateIdToken(await sign({ exp: nowS - 30 }), base)).sub, '42'); // within the 60 s tolerance
  await rejectsInvalid(validateIdToken(await sign({ iat: nowS + 120 }), base), /future/);
  await rejectsInvalid(validateIdToken(await sign({ nbf: nowS + 120 }), base), /not valid yet/);
  await rejectsInvalid(validateIdToken(await sign({ nonce: 'other' }), base), /nonce/);
  await rejectsInvalid(validateIdToken(await sign({ nonce: undefined }), base), /nonce/);
  await rejectsInvalid(validateIdToken(await sign({ sub: '' }), base), /subject/);
  await rejectsInvalid(validateIdToken(await sign({ exp: undefined }), base), /exp or iat/);
  await rejectsInvalid(validateIdToken(await sign({ auth_time: nowS - 3600 }), { ...base, maxAgeSeconds: 600 }), /too old/);
  await rejectsInvalid(validateIdToken(await sign({}), { ...base, maxAgeSeconds: 600 }), /auth_time/);
});

test('error messages of id_token checks never contain the token', async () => {
  const signer = await createSigner('RS256', 'k1');
  const token = await signer.sign(claims({ aud: 'x' }));
  await assert.rejects(validateIdToken(token, { issuer: ISS, audience: 'app', keys: staticKeys([signer.jwk]), now: () => NOW }), (e: unknown) => e instanceof Error && !e.message.includes(token.split('.')[1] ?? '###'));
});

test('decodeJwt reads header and payload without verifying', async () => {
  const signer = await createSigner('RS256', 'k9');
  const decoded = decodeJwt(await signer.sign(claims()));
  assert.equal(decoded.header.kid, 'k9');
  assert.equal(decoded.payload['sub'], '42');
});

test('createJwksCache: fetched once, refetched for an unknown kid at most once per cooldown', async () => {
  const k1 = await createSigner('RS256', 'k1');
  const k2 = await createSigner('RS256', 'k2');
  let keys = [k1.jwk];
  let fetches = 0;
  let now = 0;
  const fetch = async (): Promise<Response> => {
    fetches += 1;
    return new Response(JSON.stringify({ keys }), { status: 200 });
  };
  const cache = createJwksCache(`${ISS}/jwks`, { fetch, now: () => now, cooldownMs: 30_000 });
  const opts = (token: string): Promise<unknown> => validateIdToken(token, { issuer: ISS, audience: 'app', keys: cache, now: () => NOW });
  await opts(await k1.sign(claims()));
  await opts(await k1.sign(claims()));
  assert.equal(fetches, 1);
  // key rotation: k2 appears at the provider
  keys = [k1.jwk, k2.jwk];
  now = 31_000;
  await opts(await k2.sign(claims()));
  assert.equal(fetches, 2);
  // made-up kids within the cooldown do not refetch
  await rejectsInvalid(validateIdToken(await k2.sign(claims(), { kid: 'nope' }), { issuer: ISS, audience: 'app', keys: cache, now: () => NOW }));
  assert.equal(fetches, 2);
  assert.throws(() => createJwksCache('http://idp.example.com/jwks'), AuthError);
});

test('discover: the issuer must match, endpoints must be https', async () => {
  const meta = { issuer: ISS, authorization_endpoint: `${ISS}/auth`, token_endpoint: `${ISS}/token`, jwks_uri: `${ISS}/jwks`, userinfo_endpoint: `${ISS}/me` };
  const answer = (body: unknown, status = 200) => async (): Promise<Response> => new Response(JSON.stringify(body), { status });
  const server = await discover(ISS, { fetch: answer(meta) });
  assert.equal(server.kind, 'oidc');
  assert.equal(server.tokenEndpoint, `${ISS}/token`);
  assert.equal(server.jwksUri, `${ISS}/jwks`);
  await assert.rejects(discover(ISS, { fetch: answer({ ...meta, issuer: 'https://evil.example' }) }), (e: unknown) => e instanceof AuthError && e.code === 'discovery_invalid');
  await assert.rejects(discover(ISS, { fetch: answer({ ...meta, token_endpoint: 'http://idp.example.com/token' }) }), (e: unknown) => e instanceof AuthError && e.code === 'insecure_transport');
  await assert.rejects(discover(ISS, { fetch: answer({}, 404) }), AuthError);
  await assert.rejects(discover('http://idp.example.com'), AuthError);
});

test('idTokenValidator and fetchUserInfo are guarded on Exponential 6.0.15 and work once the pieces exist', async () => {
  const bare = exponentialServer('https://cms.example.com');
  assert.throws(() => idTokenValidator(bare, { clientId: 'app' }), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'jwks');
  await assert.rejects(fetchUserInfo(bare, 'at'), (e: unknown) => e instanceof KernelPieceMissingError && e.piece === 'userinfo');
  const provider = await fakeProvider({ clients: [], oidc: true });
  const server = await discover('https://cms.example.com', { fetch: provider.fetch });
  provider.accessTokens.add('at-1');
  const info = await fetchUserInfo(server, 'at-1', { fetch: provider.fetch, expectedSub: '14' });
  assert.equal(info.sub, '14');
  await assert.rejects(fetchUserInfo(server, 'at-1', { fetch: provider.fetch, expectedSub: '99' }), AuthError);
  await assert.rejects(fetchUserInfo(server, 'nope', { fetch: provider.fetch }), (e: unknown) => e instanceof OAuthError && e.status === 401);
});

test('no request follows a redirect, in a form every runtime accepts: redirect "manual", and a 3xx answer is refused', async () => {
  // workerd refuses redirect: 'error' ("does not make sense at the edge"), so the package sends 'manual' and refuses
  // the redirect itself
  const modes: (string | undefined)[] = [];
  const redirecting = async (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    modes.push(init?.redirect);
    return new Response(null, { status: 302, headers: { Location: 'https://elsewhere.example/' } });
  };
  const server = exponentialServer('https://cms.example.com');
  const client = { clientId: 'app', redirectUri: 'https://app.example.com/callback' };
  await assert.rejects(() => refreshTokens(server, client, 'rt-1', { fetch: redirecting }), (e) => e instanceof AuthError && e.code === 'network');
  await assert.rejects(() => discover('https://id.example.com', { fetch: redirecting }), (e) => e instanceof AuthError && e.code === 'network');
  await assert.rejects(
    () => fetchUserInfo({ ...server, kind: 'oidc', userinfoEndpoint: 'https://cms.example.com/userinfo' }, 'at-1', { fetch: redirecting }),
    (e) => e instanceof AuthError && e.code === 'network',
  );
  await assert.rejects(() => createJwksCache('https://id.example.com/jwks', { fetch: redirecting }).getKey('k1', 'RS256'), (e) => e instanceof AuthError);
  assert.equal((await detectKernelPieces('https://cms.example.com', { fetch: redirecting })).pieces.size, 0);
  assert.ok(modes.length >= 5);
  assert.ok(modes.every((m) => m === 'manual'), `redirect modes: ${JSON.stringify(modes)}`);
});
