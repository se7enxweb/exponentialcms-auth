/**
 * OpenID Connect: discovery, JWKS, id_token validation and UserInfo. Works with any provider (Google, Microsoft
 * Entra, Keycloak, Auth0 ...) and with Exponential once the kernel offers the pieces discovery, jwks and idToken.
 * Signatures are checked with Web Crypto: RS256, PS256 and ES256. `none` and HMAC algorithms are never accepted.
 */

import { base64UrlDecode, timingSafeEqual, utf8, webCrypto } from './crypto.js';
import { assertSecureUrl, fetchWithoutRedirect, serverFromMetadata, type AuthorizationServer, type ClientConfig, type FetchLike } from './endpoints.js';
import { AuthError, OAuthError, scrub } from './errors.js';
import { isMetadata, requireKernelPiece } from './kernel.js';

export { serverFromMetadata };

/**
 * The signature algorithms this package verifies.
 *
 * @example
 * ```ts
 * import { validateIdToken, type JwsAlgorithm } from '@exponentialcms/auth/oidc';
 *
 * const algorithms: JwsAlgorithm[] = ['ES256']; // this provider signs with ES256 only
 * const claims = await validateIdToken(idToken, { issuer: 'https://id.example.com', audience: 'my-app', keys, algorithms });
 * declare const idToken: string;
 * declare const keys: import('@exponentialcms/auth/oidc').KeySource;
 * ```
 */
export type JwsAlgorithm = 'RS256' | 'PS256' | 'ES256';

const SUPPORTED: readonly JwsAlgorithm[] = ['RS256', 'PS256', 'ES256'];

/**
 * A public key of a JWKS.
 *
 * @example
 * ```ts
 * import { staticKeys, type Jwk } from '@exponentialcms/auth/oidc';
 *
 * const key: Jwk = { kty: 'EC', kid: 'k1', alg: 'ES256', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' };
 * const keys = staticKeys([key]);
 * ```
 */
export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  [extra: string]: unknown;
}

/**
 * The claims of an id_token.
 *
 * @example
 * ```ts
 * import type { IdTokenClaims } from '@exponentialcms/auth/oidc';
 *
 * function usedSecondFactor(claims: IdTokenClaims): boolean {
 *   return claims.amr?.includes('otp') ?? false;
 * }
 * ```
 */
export interface IdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nbf?: number;
  nonce?: string;
  azp?: string;
  auth_time?: number;
  /** How the user signed in, e.g. `["pwd","otp"]` (proposed for Exponential: the second step shows here). */
  amr?: string[];
  acr?: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  preferred_username?: string;
  [claim: string]: unknown;
}

/**
 * A decoded (not verified) JWT.
 *
 * @example
 * ```ts
 * import { decodeJwt, type DecodedJwt } from '@exponentialcms/auth/oidc';
 *
 * const { header }: DecodedJwt = decodeJwt(idToken); // not verified: for logging and key lookup only
 * console.log(header.alg, header.kid);
 * declare const idToken: string;
 * ```
 */
export interface DecodedJwt {
  header: { alg?: string; kid?: string; typ?: string; crit?: unknown; [name: string]: unknown };
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
}

function fail(message: string): AuthError {
  return new AuthError('id_token_invalid', message);
}

/**
 * Splits and decodes a JWT without verifying it. Use {@link validateIdToken} for anything you trust.
 *
 * @example
 * ```ts
 * import { decodeJwt } from '@exponentialcms/auth/oidc';
 *
 * const { header, payload } = decodeJwt(tokens.idToken ?? '');
 * declare const tokens: { idToken?: string };
 * ```
 */
export function decodeJwt(token: string): DecodedJwt {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => p === '')) throw fail('An id_token has three parts');
  const [h, p, s] = parts as [string, string, string];
  let header: unknown;
  let payload: unknown;
  let signature: Uint8Array;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecode(h)));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(p)));
    signature = base64UrlDecode(s);
  } catch {
    throw fail('The id_token is not a well-formed JWT');
  }
  if (typeof header !== 'object' || header === null || typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    throw fail('The id_token is not a well-formed JWT');
  }
  return { header: header as DecodedJwt['header'], payload: payload as Record<string, unknown>, signingInput: `${h}.${p}`, signature };
}

/**
 * Gives the public key for a `kid` and algorithm.
 *
 * @example
 * ```ts
 * import { createJwksCache, staticKeys, type KeySource } from '@exponentialcms/auth/oidc';
 *
 * const keys: KeySource = createJwksCache('https://id.example.com/.well-known/jwks.json');
 * const pinned: KeySource = staticKeys([jwk]); // tests, or a provider whose keys you pin
 * declare const jwk: import('@exponentialcms/auth/oidc').Jwk;
 * ```
 */
export interface KeySource {
  getKey(kid: string | undefined, alg: JwsAlgorithm): Promise<Jwk>;
}

function fits(key: Jwk, alg: JwsAlgorithm): boolean {
  if (key.use !== undefined && key.use !== 'sig') return false;
  if (key.alg !== undefined && key.alg !== alg) return false;
  if (alg === 'ES256') return key.kty === 'EC' && key.crv === 'P-256' && typeof key.x === 'string' && typeof key.y === 'string';
  return key.kty === 'RSA' && typeof key.n === 'string' && typeof key.e === 'string';
}

function pick(keys: readonly Jwk[], kid: string | undefined, alg: JwsAlgorithm): Jwk | undefined {
  const candidates = keys.filter((k) => fits(k, alg));
  if (kid !== undefined) return candidates.find((k) => k.kid === kid);
  return candidates.length === 1 ? candidates[0] : undefined;
}

/**
 * Fixed keys (tests, or a provider whose keys you pin).
 *
 * @example
 * ```ts
 * import { staticKeys } from '@exponentialcms/auth/oidc';
 *
 * const keys = staticKeys([{ kty: 'RSA', kid: 'k1', n: '...', e: 'AQAB' }]);
 * ```
 */
export function staticKeys(keys: readonly Jwk[]): KeySource {
  return {
    async getKey(kid, alg) {
      const key = pick(keys, kid, alg);
      if (!key) throw fail('No key of the issuer fits the id_token');
      return key;
    },
  };
}

/**
 * Options of {@link createJwksCache}.
 *
 * @example
 * ```ts
 * import { createJwksCache, type JwksCacheOptions } from '@exponentialcms/auth/oidc';
 *
 * const options: JwksCacheOptions = { cooldownMs: 60_000, maxAgeMs: 6 * 60 * 60 * 1000 };
 * const keys = createJwksCache('https://id.example.com/.well-known/jwks.json', options);
 * ```
 */
export interface JwksCacheOptions {
  fetch?: FetchLike;
  /** A refetch for an unknown kid happens at most once in this time (default 30 s): a flood of tokens with made-up kids cannot hammer the provider. */
  cooldownMs?: number;
  /** Keys are refetched after this time anyway (default 1 hour). */
  maxAgeMs?: number;
  /**
   * When a refetch fails, keys older than maxAgeMs are still used for this long (default 24 hours), so a provider's
   * short outage does not stop sign-ins; after that the keys count as unknown.
   */
  staleMaxAgeMs?: number;
  now?: () => number;
}

/**
 * The keys of a JWKS address, fetched on first use, kept, and refetched when a token names an unknown `kid`
 * (key rotation), at most once per cooldown.
 *
 * @example
 * ```ts
 * import { createJwksCache } from '@exponentialcms/auth/oidc';
 *
 * const keys = createJwksCache('https://accounts.google.com/.well-known/jwks.json');
 * ```
 */
export function createJwksCache(jwksUri: string, options: JwksCacheOptions = {}): KeySource {
  assertSecureUrl(jwksUri, 'jwks_uri');
  const now = options.now ?? Date.now;
  const cooldown = options.cooldownMs ?? 30_000;
  const maxAge = options.maxAgeMs ?? 3_600_000;
  const staleMaxAge = options.staleMaxAgeMs ?? 86_400_000;
  let keys: Jwk[] | undefined;
  let fetchedAt = -Infinity;
  // every attempt counts for the cooldown, failed ones too: a provider that is down is not asked on every token
  let attemptedAt = -Infinity;
  let lastError: unknown;
  let inflight: Promise<Jwk[]> | undefined;
  const load = (): Promise<Jwk[]> => {
    if (inflight) return inflight;
    attemptedAt = now();
    inflight = (async () => {
      const fetcher = options.fetch ?? globalThis.fetch;
      let response: Response;
      try {
        response = await fetchWithoutRedirect(fetcher, jwksUri, { headers: { Accept: 'application/json' } });
      } catch (error) {
        throw new AuthError('network', `The JWKS cannot be fetched: ${scrub(error instanceof Error ? error.message : String(error))}`);
      }
      if (!response.ok) throw new AuthError('invalid_response', `The JWKS answered HTTP ${response.status}`);
      const body: unknown = await response.json().catch(() => undefined);
      const list = typeof body === 'object' && body !== null ? (body as { keys?: unknown }).keys : undefined;
      if (!Array.isArray(list)) throw new AuthError('invalid_response', 'The JWKS has no keys');
      keys = list.filter((k): k is Jwk => typeof k === 'object' && k !== null && typeof (k as Jwk).kty === 'string');
      fetchedAt = now();
      lastError = undefined;
      return keys;
    })();
    const done = (): void => {
      inflight = undefined;
    };
    inflight.then(done, (error: unknown) => {
      lastError = error;
      done();
    });
    return inflight;
  };
  const mayFetch = (): boolean => inflight !== undefined || now() - attemptedAt >= cooldown;
  return {
    async getKey(kid, alg) {
      if (!keys) {
        if (!mayFetch()) throw lastError instanceof AuthError ? lastError : new AuthError('network', 'The JWKS is not available');
        await load();
      } else if (now() - fetchedAt > maxAge && mayFetch()) {
        try {
          await load();
        } catch (error) {
          // stale keys stay usable for a bounded time
          if (now() - fetchedAt > maxAge + staleMaxAge) throw error;
        }
      }
      if (keys && now() - fetchedAt > maxAge + staleMaxAge) throw fail('The keys of the issuer are too old and cannot be refreshed');
      let key = pick(keys ?? [], kid, alg);
      if (!key && mayFetch()) {
        try {
          await load();
        } catch {
          // a failed refetch for an unknown kid: the token cannot be checked
        }
        key = pick(keys ?? [], kid, alg);
      }
      if (!key) throw fail('No key of the issuer fits the id_token');
      return key;
    },
  };
}

async function verifySignature(alg: JwsAlgorithm, jwk: Jwk, signingInput: string, signature: Uint8Array): Promise<boolean> {
  const subtle = webCrypto().subtle;
  const clean: JsonWebKey =
    alg === 'ES256'
      ? { kty: 'EC', crv: jwk.crv as string, x: jwk.x as string, y: jwk.y as string, ext: true }
      : { kty: 'RSA', n: jwk.n as string, e: jwk.e as string, ext: true };
  const sig = new Uint8Array(signature);
  const data = utf8(signingInput);
  try {
    if (alg === 'RS256') {
      const key = await subtle.importKey('jwk', clean, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      return await subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
    }
    if (alg === 'PS256') {
      const key = await subtle.importKey('jwk', clean, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
      return await subtle.verify({ name: 'RSA-PSS', saltLength: 32 }, key, sig, data);
    }
    const key = await subtle.importKey('jwk', clean, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, data);
  } catch {
    return false;
  }
}

/**
 * Options of {@link validateIdToken}.
 *
 * @example
 * ```ts
 * import { createJwksCache, validateIdToken, type ValidateIdTokenOptions } from '@exponentialcms/auth/oidc';
 *
 * const options: ValidateIdTokenOptions = {
 *   issuer: 'https://id.example.com',
 *   audience: 'my-app',
 *   nonce, // the nonce of the sign-in transaction
 *   keys: createJwksCache('https://id.example.com/.well-known/jwks.json'),
 *   maxAgeSeconds: 300, // a sign-in at most five minutes old
 * };
 * const claims = await validateIdToken(idToken, options);
 * declare const nonce: string;
 * declare const idToken: string;
 * ```
 */
export interface ValidateIdTokenOptions {
  /** The issuer, exactly as in the discovery document. */
  issuer: string;
  /** The client id of the application. */
  audience: string;
  /** The nonce of the sign-in transaction; required whenever the request sent one. */
  nonce?: string;
  /** The keys: createJwksCache(jwks_uri) or staticKeys([...]). */
  keys: KeySource;
  /** Accepted algorithms (default RS256, PS256, ES256). */
  algorithms?: readonly JwsAlgorithm[];
  /** Allowed clock difference in seconds (default 60). */
  clockToleranceSeconds?: number;
  /** Refuse a sign-in older than this (needs auth_time). */
  maxAgeSeconds?: number;
  /** The clock, milliseconds (tests). */
  now?: () => number;
}

/**
 * Validates an id_token: the signature with a key of the issuer (by `kid`, algorithm from the allow-list), then
 * `iss`, `aud` (and `azp` when there are several audiences), `exp`, `iat`, `nbf`, `nonce` and optionally
 * `auth_time`. Returns the claims; throws AuthError `id_token_invalid` with a reason that contains no token.
 *
 * @example
 * ```ts
 * import { createJwksCache, validateIdToken } from '@exponentialcms/auth/oidc';
 *
 * const claims = await validateIdToken(tokens.idToken ?? '', {
 *   issuer: 'https://accounts.google.com',
 *   audience: 'my-client-id',
 *   nonce: transaction.nonce,
 *   keys: createJwksCache('https://www.googleapis.com/oauth2/v3/certs'),
 * });
 * declare const tokens: { idToken?: string };
 * declare const transaction: { nonce: string };
 * ```
 */
export async function validateIdToken(idToken: string, options: ValidateIdTokenOptions): Promise<IdTokenClaims> {
  const decoded = decodeJwt(idToken);
  const alg = decoded.header.alg;
  const allowed = options.algorithms ?? SUPPORTED;
  if (typeof alg !== 'string' || !(SUPPORTED as readonly string[]).includes(alg) || !(allowed as readonly string[]).includes(alg)) {
    throw fail(`The id_token algorithm ${typeof alg === 'string' ? alg.slice(0, 16) : '(none)'} is not accepted`);
  }
  if (decoded.header.crit !== undefined) throw fail('The id_token has critical header parameters this package does not understand');
  const kid = typeof decoded.header.kid === 'string' ? decoded.header.kid : undefined;
  const key = await options.keys.getKey(kid, alg as JwsAlgorithm);
  if (!(await verifySignature(alg as JwsAlgorithm, key, decoded.signingInput, decoded.signature))) {
    throw fail('The id_token signature is not valid');
  }
  const c = decoded.payload;
  const now = Math.floor((options.now ?? Date.now)() / 1000);
  const tolerance = options.clockToleranceSeconds ?? 60;
  if (c['iss'] !== options.issuer) throw fail('The id_token comes from another issuer');
  if (typeof c['sub'] !== 'string' || c['sub'] === '') throw fail('The id_token has no subject');
  const aud = c['aud'];
  const audiences = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud.filter((a): a is string => typeof a === 'string') : [];
  if (!audiences.includes(options.audience)) throw fail('The id_token is for another client');
  if (audiences.length > 1 && c['azp'] !== options.audience) throw fail('The id_token has several audiences and is not authorized for this client');
  if (c['azp'] !== undefined && c['azp'] !== options.audience) throw fail('The id_token is authorized for another client');
  const num = (name: string): number | undefined => (typeof c[name] === 'number' && Number.isFinite(c[name]) ? (c[name] as number) : undefined);
  const exp = num('exp');
  const iat = num('iat');
  if (exp === undefined || iat === undefined) throw fail('The id_token lacks exp or iat');
  if (exp + tolerance <= now) throw fail('The id_token has expired');
  if (iat - tolerance > now) throw fail('The id_token was issued in the future');
  const nbf = num('nbf');
  if (nbf !== undefined && nbf - tolerance > now) throw fail('The id_token is not valid yet');
  if (options.nonce !== undefined) {
    if (typeof c['nonce'] !== 'string' || !timingSafeEqual(c['nonce'], options.nonce)) throw fail('The id_token nonce is not the one of this sign-in');
  }
  if (options.maxAgeSeconds !== undefined) {
    const authTime = num('auth_time');
    if (authTime === undefined) throw fail('The id_token lacks auth_time');
    if (authTime + options.maxAgeSeconds + tolerance < now) throw fail('The sign-in is too old');
  }
  return c as IdTokenClaims;
}

/**
 * Options of {@link discover}.
 *
 * @example
 * ```ts
 * import { discover, type DiscoverOptions } from '@exponentialcms/auth/oidc';
 *
 * const options: DiscoverOptions = { signal: AbortSignal.timeout(5_000) };
 * const server = await discover('https://accounts.google.com', options);
 * ```
 */
export interface DiscoverOptions {
  fetch?: FetchLike;
  signal?: AbortSignal;
}

/**
 * Reads a provider's discovery document (`<issuer>/.well-known/openid-configuration`) and returns its endpoints.
 * The document's `issuer` must be the issuer asked for (OpenID Connect Discovery section 4.3), and every endpoint
 * https.
 *
 * @example
 * ```ts
 * import { discover } from '@exponentialcms/auth/oidc';
 *
 * const google = await discover('https://accounts.google.com');
 * google.authorizationEndpoint; // 'https://accounts.google.com/o/oauth2/v2/auth'
 * ```
 */
export async function discover(issuer: string, options: DiscoverOptions = {}): Promise<AuthorizationServer> {
  assertSecureUrl(issuer, 'The issuer');
  const base = issuer.replace(/\/+$/, '');
  const fetcher = options.fetch ?? globalThis.fetch;
  let response: Response;
  try {
    const init: RequestInit = { headers: { Accept: 'application/json' } };
    if (options.signal) init.signal = options.signal;
    response = await fetchWithoutRedirect(fetcher, `${base}/.well-known/openid-configuration`, init);
  } catch (error) {
    throw new AuthError('network', `The discovery document cannot be fetched: ${scrub(error instanceof Error ? error.message : String(error))}`);
  }
  if (!response.ok) throw new AuthError('discovery_invalid', `The discovery document answered HTTP ${response.status}`);
  const body: unknown = await response.json().catch(() => undefined);
  if (!isMetadata(body)) throw new AuthError('discovery_invalid', 'The discovery document lacks issuer, authorization_endpoint or token_endpoint');
  // exactly the issuer asked for (OpenID Connect Discovery section 4.3): no normalizing of slashes or case
  if (body.issuer !== issuer) throw new AuthError('discovery_invalid', 'The discovery document names another issuer');
  return serverFromMetadata(body, 'oidc');
}

/**
 * A validator bound to a server and a client: `(idToken, nonce) => claims`, with a JWKS cache. On Exponential it
 * needs the kernel pieces jwks and idToken.
 *
 * @example
 * ```ts
 * import { discover, idTokenValidator } from '@exponentialcms/auth/oidc';
 *
 * const server = await discover('https://login.example.com');
 * const validate = idTokenValidator(server, { clientId: 'app' });
 * const claims = await validate(tokens.idToken ?? '', transaction.nonce);
 * declare const tokens: { idToken?: string };
 * declare const transaction: { nonce?: string };
 * ```
 */
export function idTokenValidator(
  server: AuthorizationServer,
  client: Pick<ClientConfig, 'clientId'>,
  options: Omit<ValidateIdTokenOptions, 'issuer' | 'audience' | 'nonce' | 'keys'> & { keys?: KeySource; fetch?: FetchLike } = {},
): (idToken: string, nonce: string | undefined) => Promise<IdTokenClaims> {
  if (server.kind === 'exponential') requireKernelPiece(server.pieces, ['jwks', 'idToken'], 'Validating an id_token of the site');
  if (!server.issuer) throw new AuthError('invalid_config', 'The server has no issuer');
  const issuer = server.issuer;
  let keys = options.keys;
  if (!keys) {
    if (!server.jwksUri) throw new AuthError('invalid_config', 'The server has no jwks_uri');
    const cacheOptions: JwksCacheOptions = {};
    if (options.fetch) cacheOptions.fetch = options.fetch;
    if (options.now) cacheOptions.now = options.now;
    keys = createJwksCache(server.jwksUri, cacheOptions);
  }
  const source = keys;
  return (idToken, nonce) => {
    const validateOptions: ValidateIdTokenOptions = { ...options, issuer, audience: client.clientId, keys: source };
    if (nonce !== undefined) validateOptions.nonce = nonce;
    return validateIdToken(idToken, validateOptions);
  };
}

/**
 * The claims of the UserInfo endpoint for an access token. With `expectedSub` (the `sub` of the validated
 * id_token) a different subject is refused (OpenID Connect Core section 5.3.2). On Exponential it needs the kernel
 * piece userinfo; until then use `fetchCurrentUser` of the main entry.
 *
 * @example
 * ```ts
 * import { fetchUserInfo } from '@exponentialcms/auth/oidc';
 *
 * const info = await fetchUserInfo(server, tokens.accessToken, { expectedSub: claims.sub });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const tokens: { accessToken: string };
 * declare const claims: { sub: string };
 * ```
 */
export async function fetchUserInfo(
  server: AuthorizationServer,
  accessToken: string,
  options: { fetch?: FetchLike; expectedSub?: string; signal?: AbortSignal } = {},
): Promise<Record<string, unknown> & { sub: string }> {
  if (server.kind === 'exponential') requireKernelPiece(server.pieces, 'userinfo', 'The UserInfo endpoint');
  if (!server.userinfoEndpoint) throw new AuthError('invalid_config', 'The server has no userinfo_endpoint');
  assertSecureUrl(server.userinfoEndpoint, 'userinfo_endpoint');
  const fetcher = options.fetch ?? globalThis.fetch;
  const init: RequestInit = { headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' } };
  if (options.signal) init.signal = options.signal;
  let response: Response;
  try {
    response = await fetchWithoutRedirect(fetcher, server.userinfoEndpoint, init);
  } catch (error) {
    throw new AuthError('network', `The UserInfo endpoint cannot be reached: ${scrub(error instanceof Error ? error.message : String(error), [accessToken])}`);
  }
  if (response.status === 401) throw new OAuthError('invalid_token', 'The access token was refused', 401);
  if (!response.ok) throw new AuthError('invalid_response', `The UserInfo endpoint answered HTTP ${response.status}`);
  const body: unknown = await response.json().catch(() => undefined);
  if (typeof body !== 'object' || body === null || typeof (body as { sub?: unknown }).sub !== 'string') {
    throw new AuthError('invalid_response', 'The UserInfo answer has no sub');
  }
  const info = body as Record<string, unknown> & { sub: string };
  if (options.expectedSub !== undefined && info.sub !== options.expectedSub) {
    throw new AuthError('invalid_response', 'The UserInfo answer is about another user');
  }
  return info;
}
