/**
 * PKCE (RFC 7636): a verifier kept by the application and its S256 challenge sent to the authorization endpoint.
 * Exponential requires it for public clients (rest.ini [OAuthSettings] RequirePkceForPublicClients) and refuses
 * `plain` by default; this package sends S256 only, also for confidential clients.
 */

import { base64UrlEncode, randomString, sha256 } from './crypto.js';

/**
 * A PKCE verifier and its challenge.
 *
 * @example
 * ```ts
 * import { createPkcePair, type PkcePair } from '@exponentialcms/auth';
 *
 * const pair: PkcePair = await createPkcePair();
 * console.log(pair.method); // 'S256'
 * ```
 */
export interface PkcePair {
  verifier: string;
  challenge: string;
  method: 'S256';
}

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

/**
 * The S256 challenge of a verifier: base64url(SHA-256(verifier)).
 *
 * @example
 * ```ts
 * import { pkceChallenge } from '@exponentialcms/auth';
 *
 * await pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'); // 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
 * ```
 */
export async function pkceChallenge(verifier: string): Promise<string> {
  if (!VERIFIER.test(verifier)) throw new TypeError('A PKCE verifier has 43 to 128 characters of A-Z a-z 0-9 - . _ ~');
  return base64UrlEncode(await sha256(verifier));
}

/**
 * A fresh PKCE pair: a 43-character verifier (32 random bytes) and its S256 challenge.
 *
 * @example
 * ```ts
 * import { createPkcePair } from '@exponentialcms/auth';
 *
 * const { verifier, challenge } = await createPkcePair();
 * ```
 */
export async function createPkcePair(): Promise<PkcePair> {
  const verifier = randomString(32);
  return { verifier, challenge: await pkceChallenge(verifier), method: 'S256' };
}
