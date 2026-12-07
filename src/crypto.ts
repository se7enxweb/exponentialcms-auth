/**
 * Small Web Crypto helpers shared by the subpaths: base64url, random values, SHA-256 and a constant-time compare.
 * Web Crypto is `globalThis.crypto` in every browser and in Node 20 and later; nothing else is needed.
 */

/** The Web Crypto of the platform; throws a clear error where there is none. */
export function webCrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || typeof c.getRandomValues !== 'function' || !c.subtle) {
    throw new Error('@exponentialcms/auth needs Web Crypto (globalThis.crypto): Node 20 or later, or a browser on https');
  }
  return c;
}

/**
 * Encodes bytes as base64url without padding (RFC 4648 section 5).
 *
 * @example
 * ```ts
 * import { base64UrlEncode } from '@exponentialcms/auth';
 *
 * base64UrlEncode(new Uint8Array([251, 255])); // '-_8'
 * ```
 */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i] ?? 0);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decodes base64url (with or without padding). Throws a TypeError on characters outside the alphabet.
 *
 * @example
 * ```ts
 * import { base64UrlDecode } from '@exponentialcms/auth';
 *
 * base64UrlDecode('-_8'); // Uint8Array [251, 255]
 * ```
 */
export function base64UrlDecode(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(text)) throw new TypeError('not base64url');
  const base64 = text.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new TypeError('not base64url');
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/**
 * A random string of `bytes` random bytes, base64url encoded (32 bytes give 43 characters): for `state`, `nonce`
 * and PKCE verifiers.
 *
 * @example
 * ```ts
 * import { randomString } from '@exponentialcms/auth';
 *
 * const state = randomString(); // 43 characters, 256 bits
 * ```
 */
export function randomString(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 16 || bytes > 96) throw new RangeError('randomString takes 16 to 96 bytes');
  const buffer = new Uint8Array(bytes);
  webCrypto().getRandomValues(buffer);
  return base64UrlEncode(buffer);
}

/** UTF-8 bytes of a string. */
export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(text);
}

/**
 * The SHA-256 of a string (UTF-8), as bytes.
 *
 * @example
 * ```ts
 * import { sha256 } from '@exponentialcms/auth';
 *
 * const digest = await sha256('hello'); // 32 bytes
 * ```
 */
export async function sha256(text: string): Promise<Uint8Array> {
  return new Uint8Array(await webCrypto().subtle.digest('SHA-256', utf8(text)));
}

/**
 * Compares two strings in constant time for strings of the same length (the length itself is not secret here:
 * states and verifiers have fixed lengths).
 *
 * @example
 * ```ts
 * import { timingSafeEqual } from '@exponentialcms/auth';
 *
 * timingSafeEqual(storedState, receivedState);
 * declare const storedState: string;
 * declare const receivedState: string;
 * ```
 */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
