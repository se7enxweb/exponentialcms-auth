/**
 * Sealed cookies: AES-256-GCM with a key derived by HKDF-SHA-256 from a secret, the cookie name as additional data
 * (a value cannot be moved to another cookie), an absolute expiry inside the sealed payload, and key rotation (seal
 * with the first secret, open with any).
 */

import { base64UrlDecode, base64UrlEncode, utf8, webCrypto } from './crypto.js';
import { AuthError } from './errors.js';

/**
 * Options of {@link createCookieSealer}.
 *
 * @example
 * ```ts
 * import { createCookieSealer, type CookieSealerOptions } from '@exponentialcms/auth/server';
 *
 * // rotation: the new secret in front seals; the old one still opens the cookies sealed with it
 * const options: CookieSealerOptions = { secrets: [currentSecret, previousSecret] };
 * const sealer = createCookieSealer(options);
 * declare const currentSecret: string;
 * declare const previousSecret: string;
 * ```
 */
export interface CookieSealerOptions {
  /**
   * The current secret first, then older ones still accepted. Each a random value of at least 32 characters
   * (`openssl rand -base64 48`), never a password or a phrase: HKDF does not slow down guessing, so a secret must
   * be unguessable by itself.
   */
  secrets: readonly string[];
  now?: () => number;
}

/**
 * What {@link CookieSealer.open} returns.
 *
 * @example
 * ```ts
 * import type { CookieSealer, OpenedCookie } from '@exponentialcms/auth/server';
 *
 * const opened: OpenedCookie<{ theme: string }> | undefined = await sealer.open<{ theme: string }>('__Host-prefs', cookieValue);
 * if (opened?.rotated) console.log('sealed with an older secret: seal it again');
 * declare const sealer: CookieSealer;
 * declare const cookieValue: string | undefined;
 * ```
 */
export interface OpenedCookie<T> {
  value: T;
  /** Sealed with an older secret: seal it again with the current one. */
  rotated: boolean;
  /** Seconds since the epoch. */
  expiresAt: number;
}

/**
 * Seals and opens cookie values.
 *
 * @example
 * ```ts
 * import { createCookieSealer, serializeCookie, type CookieSealer } from '@exponentialcms/auth/server';
 *
 * const sealer: CookieSealer = createCookieSealer({ secrets: [secret] });
 * const sealed = await sealer.seal('__Host-prefs', { theme: 'dark' }, 86_400);
 * const header = serializeCookie('__Host-prefs', sealed, { maxAge: 86_400, secure: true, sameSite: 'Lax' });
 * declare const secret: string; // from the server's environment, at least 32 random characters
 * ```
 */
export interface CookieSealer {
  seal(name: string, value: unknown, maxAgeSeconds: number): Promise<string>;
  open<T>(name: string, sealed: string | undefined): Promise<OpenedCookie<T> | undefined>;
}

interface Key {
  id: string;
  key: CryptoKey;
}

/**
 * A sealer for cookie values.
 *
 * @example
 * ```ts
 * import { createCookieSealer } from '@exponentialcms/auth/server';
 *
 * const sealer = createCookieSealer({ secrets: [process.env['AUTH_SECRET'] ?? ''] });
 * const value = await sealer.seal('__Host-exp-session', { hello: 'world' }, 3600);
 * const opened = await sealer.open<{ hello: string }>('__Host-exp-session', value);
 * ```
 */
export function createCookieSealer(options: CookieSealerOptions): CookieSealer {
  if (options.secrets.length === 0) throw new AuthError('invalid_config', 'At least one cookie secret is needed');
  for (const secret of options.secrets) {
    if (typeof secret !== 'string' || secret.length < 32) throw new AuthError('invalid_config', 'A cookie secret has at least 32 characters');
  }
  const now = options.now ?? Date.now;
  let keys: Promise<Key[]> | undefined;
  const derive = async (secret: string): Promise<Key> => {
    const subtle = webCrypto().subtle;
    const base = await subtle.importKey('raw', utf8(secret), 'HKDF', false, ['deriveKey', 'deriveBits']);
    const key = await subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: utf8('@exponentialcms/auth cookie'), info: utf8('v1') },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    // the key id names the secret in the cookie: derived with HKDF as well (info "kid"), so it reveals nothing that
    // helps guessing a weak secret faster than the key itself would
    const idBits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: utf8('@exponentialcms/auth cookie'), info: utf8('kid') }, base, 48);
    const id = base64UrlEncode(new Uint8Array(idBits));
    return { id, key };
  };
  const allKeys = (): Promise<Key[]> => (keys ??= Promise.all(options.secrets.map(derive)));

  return {
    async seal(name, value, maxAgeSeconds) {
      const [current] = await allKeys();
      if (!current) throw new AuthError('invalid_config', 'No cookie secret');
      const iat = Math.floor(now() / 1000);
      const payload = utf8(JSON.stringify({ v: value, iat, exp: iat + Math.max(1, Math.floor(maxAgeSeconds)) }));
      const iv = new Uint8Array(12);
      webCrypto().getRandomValues(iv);
      const encrypted = await webCrypto().subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(name) }, current.key, payload);
      return `v1.${current.id}.${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(encrypted))}`;
    },
    async open<T>(name: string, sealed: string | undefined): Promise<OpenedCookie<T> | undefined> {
      if (!sealed || sealed.length > 8192) return undefined;
      const parts = sealed.split('.');
      if (parts.length !== 4 || parts[0] !== 'v1') return undefined;
      const [, id, ivText, dataText] = parts as [string, string, string, string];
      const list = await allKeys();
      const index = list.findIndex((k) => k.id === id);
      const entry = list[index];
      if (!entry) return undefined;
      let plain: ArrayBuffer;
      try {
        const iv = new Uint8Array(base64UrlDecode(ivText));
        const data = new Uint8Array(base64UrlDecode(dataText));
        plain = await webCrypto().subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(name) }, entry.key, data);
      } catch {
        return undefined;
      }
      let payload: unknown;
      try {
        payload = JSON.parse(new TextDecoder().decode(plain));
      } catch {
        return undefined;
      }
      if (typeof payload !== 'object' || payload === null) return undefined;
      const p = payload as { v?: unknown; exp?: unknown };
      if (typeof p.exp !== 'number' || p.exp <= Math.floor(now() / 1000)) return undefined;
      return { value: p.v as T, rotated: index > 0, expiresAt: p.exp };
    },
  };
}

/**
 * Attributes of a Set-Cookie header.
 *
 * @example
 * ```ts
 * import { serializeCookie, type CookieAttributes } from '@exponentialcms/auth/server';
 *
 * const attributes: CookieAttributes = { maxAge: 0, secure: true, sameSite: 'Lax' };
 * const clear = serializeCookie('__Host-prefs', '', attributes); // Max-Age=0 deletes the cookie
 * ```
 */
export interface CookieAttributes {
  maxAge: number;
  secure: boolean;
  sameSite: 'Lax' | 'Strict';
  path?: string;
}

/**
 * A Set-Cookie header value: always HttpOnly, with Path, SameSite and Max-Age (`maxAge: 0` deletes the cookie).
 *
 * @example
 * ```ts
 * import { serializeCookie } from '@exponentialcms/auth/server';
 *
 * serializeCookie('__Host-exp-session', 'v1....', { maxAge: 3600, secure: true, sameSite: 'Lax' });
 * // '__Host-exp-session=v1....; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax'
 * ```
 */
export function serializeCookie(name: string, value: string, attributes: CookieAttributes): string {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) throw new AuthError('invalid_config', 'Invalid cookie name');
  if (!/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(value)) throw new AuthError('invalid_config', 'Invalid cookie value');
  const parts = [`${name}=${value}`, `Path=${attributes.path ?? '/'}`, `Max-Age=${Math.max(0, Math.floor(attributes.maxAge))}`, 'HttpOnly'];
  if (attributes.secure) parts.push('Secure');
  parts.push(`SameSite=${attributes.sameSite}`);
  return parts.join('; ');
}
