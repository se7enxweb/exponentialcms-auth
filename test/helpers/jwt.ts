import { base64UrlEncode } from '../../src/crypto.js';
import type { Jwk, JwsAlgorithm } from '../../src/oidc.js';

export interface Signer {
  alg: JwsAlgorithm;
  kid: string;
  jwk: Jwk;
  sign(payload: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
}

const encoder = new TextEncoder();

function part(value: unknown): string {
  return base64UrlEncode(encoder.encode(JSON.stringify(value)));
}

export async function createSigner(alg: JwsAlgorithm, kid: string): Promise<Signer> {
  const subtle = globalThis.crypto.subtle;
  let pair: CryptoKeyPair;
  let signParams: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  if (alg === 'ES256') {
    pair = (await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    signParams = { name: 'ECDSA', hash: 'SHA-256' };
  } else if (alg === 'PS256') {
    pair = (await subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    signParams = { name: 'RSA-PSS', saltLength: 32 };
  } else {
    pair = (await subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    signParams = 'RSASSA-PKCS1-v1_5';
  }
  const exported = (await subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  const jwk: Jwk = { kty: exported.kty ?? '', kid, alg, use: 'sig' };
  for (const name of ['n', 'e', 'crv', 'x', 'y'] as const) {
    const value = exported[name];
    if (typeof value === 'string') jwk[name] = value;
  }
  return {
    alg,
    kid,
    jwk,
    async sign(payload, header = {}) {
      const input = `${part({ alg, kid, typ: 'JWT', ...header })}.${part(payload)}`;
      const signature = await subtle.sign(signParams, pair.privateKey, encoder.encode(input));
      return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
    },
  };
}

/** A JWT with any header and payload and a made-up signature (for alg none / HS256 refusals). */
export function unsignedJwt(header: Record<string, unknown>, payload: Record<string, unknown>, signature = 'c2ln'): string {
  return `${part(header)}.${part(payload)}.${signature}`;
}
