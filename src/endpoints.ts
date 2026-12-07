/**
 * Where the authorization server answers: an Exponential site (its oauth/authorize view and REST token endpoint)
 * or any OAuth / OpenID Connect provider described by a discovery document.
 */

import { AuthError } from './errors.js';
import { detectKernelPieces, isMetadata, piecesFromMetadata, type KernelPieceName, type KernelPieces, type ProviderMetadata } from './kernel.js';

/**
 * The fetch this package calls (the platform's by default).
 *
 * @example
 * ```ts
 * import { refreshTokens, type FetchLike } from '@exponentialcms/auth';
 *
 * const logged: FetchLike = (input, init) => {
 *   console.log('token request', init?.method);
 *   return fetch(input, init);
 * };
 * const tokens = await refreshTokens(server, client, refreshToken, { fetch: logged });
 * declare const server: import('@exponentialcms/auth').AuthorizationServer;
 * declare const client: import('@exponentialcms/auth').ClientConfig;
 * declare const refreshToken: string;
 * ```
 */
export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/**
 * Fetches without ever following a redirect, in every runtime: the request goes out with `redirect: 'manual'` (workerd
 * refuses `redirect: 'error'`), and a redirect answer (3xx, or a browser's opaque redirect) is refused like a network
 * error. Token, discovery, JWKS and UserInfo requests use it, so a token or a code is never replayed to another
 * address. Internal: not part of the public API.
 */
export async function fetchWithoutRedirect(fetcher: FetchLike, url: string, init: RequestInit): Promise<Response> {
  const response = await fetcher(url, { ...init, redirect: 'manual' });
  if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
    await response.body?.cancel().catch(() => undefined);
    throw new TypeError(`a redirect was refused (HTTP ${response.status})`);
  }
  return response;
}

/**
 * The endpoints of an authorization server.
 *
 * @example
 * ```ts
 * import { exponentialServer, type AuthorizationServer } from '@exponentialcms/auth';
 *
 * const server: AuthorizationServer = exponentialServer('https://www.example.com', { siteaccess: 'site' });
 * console.log(server.authorizationEndpoint, server.tokenEndpoint);
 * ```
 */
export interface AuthorizationServer {
  /** `exponential`: an Exponential site; features it lacks throw KernelPieceMissingError. */
  kind: 'exponential' | 'oidc';
  /** The issuer (OIDC). Set for an Exponential site once it offers id tokens. */
  issuer?: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  revocationEndpoint?: string;
  userinfoEndpoint?: string;
  endSessionEndpoint?: string;
  jwksUri?: string;
  /** The kernel pieces an Exponential site offers (empty on 6.0.15). */
  pieces: KernelPieces;
  /** The site's root (scheme, host and path of the installation), for the account pages. Exponential only. */
  siteRoot?: string;
  /** The siteaccess in the address (`/site/oauth/authorize`), when the site matches siteaccesses by URI. */
  siteaccess?: string;
  /** The discovery document, when the server was discovered. */
  metadata?: ProviderMetadata;
}

/**
 * The application as the authorization server knows it (registered at Setup > oAuth admin on Exponential).
 *
 * @example
 * ```ts
 * import type { ClientConfig } from '@exponentialcms/auth';
 *
 * // a public client (single-page or native app): no secret
 * const spa: ClientConfig = { clientId: 'my-spa', redirectUri: 'https://app.example.com/callback' };
 * // a confidential client (a server, BFF): the secret comes from the server's environment, never from browser code
 * const bff: ClientConfig = {
 *   clientId: 'my-app',
 *   clientSecret: process.env['EXP_CLIENT_SECRET'] ?? '',
 *   redirectUri: 'https://app.example.com/auth/callback',
 * };
 * ```
 */
export interface ClientConfig {
  clientId: string;
  /** Only for a confidential client on a server (BFF): never in code that runs in a browser or an app. */
  clientSecret?: string;
  /** Exactly the end point registered for the client. */
  redirectUri: string;
  /** Space-separated scopes to ask for (optional on Exponential, where tokens act with the user's policies). */
  scope?: string;
}

/**
 * Options of {@link exponentialServer}.
 *
 * @example
 * ```ts
 * import { exponentialServer, type ExponentialServerOptions } from '@exponentialcms/auth';
 *
 * const options: ExponentialServerOptions = { siteaccess: 'site', pieces: ['revocation'] };
 * const server = exponentialServer('https://www.example.com', options);
 * ```
 */
export interface ExponentialServerOptions {
  /** The siteaccess in the address, for sites that match siteaccesses by URI (`/site/oauth/authorize`). */
  siteaccess?: string;
  /** The pieces the site offers beyond 6.0.15 (from detectKernelPieces, or declared by hand). */
  pieces?: Iterable<KernelPieceName>;
  /** The path of the authorization view below the site root (default `/oauth/authorize`). */
  authorizePath?: string;
  /** The path of the token endpoint below the site root (default `/api/auth/v1/oauth/token`). */
  tokenPath?: string;
}

/**
 * Throws an AuthError unless `url` is https, or http on localhost (development). Tokens and codes never travel in
 * clear text.
 *
 * @example
 * ```ts
 * import { assertSecureUrl } from '@exponentialcms/auth';
 *
 * assertSecureUrl('https://www.example.com', 'site'); // ok
 * assertSecureUrl('http://www.example.com', 'site');  // throws
 * ```
 */
export function assertSecureUrl(url: string, what: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new AuthError('invalid_config', `${what} is not an absolute URL`);
  }
  const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && local)) {
    throw new AuthError('insecure_transport', `${what} must use https (http only on localhost)`);
  }
  if (parsed.username || parsed.password) throw new AuthError('invalid_config', `${what} must not carry credentials`);
  return parsed;
}

const SITEACCESS = /^[A-Za-z0-9_-]+$/;

/**
 * The endpoints of an Exponential site, as 6.0.15 has them: `oauth/authorize` (the web form, with 2FA and social
 * login) and `POST /api/auth/v1/oauth/token`. Endpoints of proposed kernel pieces are filled in only for the
 * pieces passed in `options.pieces`.
 *
 * @param site - The site's root, e.g. `https://www.example.com` (or `https://www.example.com/index.php`).
 *
 * @example
 * ```ts
 * import { exponentialServer } from '@exponentialcms/auth';
 *
 * const server = exponentialServer('https://www.example.com', { siteaccess: 'site' });
 * server.authorizationEndpoint; // 'https://www.example.com/site/oauth/authorize'
 * server.tokenEndpoint;         // 'https://www.example.com/api/auth/v1/oauth/token'
 * ```
 */
export function exponentialServer(site: string, options: ExponentialServerOptions = {}): AuthorizationServer {
  const url = assertSecureUrl(site, 'The site address');
  const root = `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
  if (options.siteaccess !== undefined && !SITEACCESS.test(options.siteaccess)) {
    throw new AuthError('invalid_config', 'A siteaccess name has letters, digits, _ and - only');
  }
  const prefix = options.siteaccess ? `${root}/${options.siteaccess}` : root;
  const pieces = new Set<KernelPieceName>(options.pieces ?? []);
  const server: AuthorizationServer = {
    kind: 'exponential',
    authorizationEndpoint: `${prefix}${options.authorizePath ?? '/oauth/authorize'}`,
    tokenEndpoint: `${root}${options.tokenPath ?? '/api/auth/v1/oauth/token'}`,
    pieces,
    siteRoot: root,
  };
  if (options.siteaccess) server.siteaccess = options.siteaccess;
  if (pieces.has('revocation')) server.revocationEndpoint = `${root}/api/auth/v1/oauth/revoke`;
  if (pieces.has('userinfo')) server.userinfoEndpoint = `${root}/api/auth/v1/oauth/userinfo`;
  if (pieces.has('jwks')) server.jwksUri = `${root}/api/auth/v1/oauth/jwks`;
  if (pieces.has('endSession')) server.endSessionEndpoint = `${prefix}/user/logout`;
  if (pieces.has('idToken')) server.issuer = root;
  return server;
}

/**
 * Builds the server from a discovery document. Checks that every endpoint is https (or localhost).
 *
 * @example
 * ```ts
 * import { serverFromMetadata } from '@exponentialcms/auth';
 *
 * const server = serverFromMetadata(metadata);
 * declare const metadata: import('@exponentialcms/auth').ProviderMetadata;
 * ```
 */
export function serverFromMetadata(metadata: ProviderMetadata, kind: AuthorizationServer['kind'] = 'oidc'): AuthorizationServer {
  if (!isMetadata(metadata)) throw new AuthError('discovery_invalid', 'The discovery document lacks issuer, authorization_endpoint or token_endpoint');
  const issuerUrl = assertSecureUrl(metadata.issuer, 'issuer');
  // http is accepted for localhost only, and only when the issuer itself is on localhost: a document of a real
  // provider that points an endpoint at http://localhost is refused
  const issuerLocal = issuerUrl.protocol === 'http:';
  const check = (value: string | undefined, name: string): string | undefined => {
    if (value === undefined) return undefined;
    if (typeof value !== 'string') throw new AuthError('discovery_invalid', `${name} is not a string`);
    const parsed = assertSecureUrl(value, name);
    if (parsed.protocol === 'http:' && !issuerLocal) throw new AuthError('insecure_transport', `${name} must use https`);
    return value;
  };
  const server: AuthorizationServer = {
    kind,
    issuer: metadata.issuer,
    authorizationEndpoint: check(metadata.authorization_endpoint, 'authorization_endpoint') ?? '',
    tokenEndpoint: check(metadata.token_endpoint, 'token_endpoint') ?? '',
    pieces: kind === 'exponential' ? piecesFromMetadata(metadata) : new Set<KernelPieceName>(),
    metadata,
  };
  const optional: [keyof AuthorizationServer, string | undefined, string][] = [
    ['revocationEndpoint', metadata.revocation_endpoint, 'revocation_endpoint'],
    ['userinfoEndpoint', metadata.userinfo_endpoint, 'userinfo_endpoint'],
    ['endSessionEndpoint', metadata.end_session_endpoint, 'end_session_endpoint'],
    ['jwksUri', metadata.jwks_uri, 'jwks_uri'],
  ];
  for (const [key, value, name] of optional) {
    const checked = check(value, name);
    if (checked !== undefined) (server as unknown as Record<string, unknown>)[key] = checked;
  }
  return server;
}

/**
 * The endpoints of an Exponential site, discovered: with a discovery document (a kernel that offers the piece
 * `discovery`) its endpoints and pieces; without one (6.0.15) the fixed endpoints of {@link exponentialServer}.
 *
 * @example
 * ```ts
 * import { discoverExponential } from '@exponentialcms/auth';
 *
 * const server = await discoverExponential('https://www.example.com', { siteaccess: 'site' });
 * server.pieces.has('revocation'); // false on 6.0.15
 * ```
 */
export async function discoverExponential(site: string, options: ExponentialServerOptions & { fetch?: FetchLike } = {}): Promise<AuthorizationServer> {
  const base = exponentialServer(site, options);
  const fetchOptions: { fetch?: FetchLike } = {};
  if (options.fetch) fetchOptions.fetch = options.fetch;
  const { metadata } = await detectKernelPieces(base.siteRoot ?? site, fetchOptions);
  if (!metadata) return base;
  // the issuer must be the site exactly (OpenID Connect Discovery section 4.3): no normalizing of slashes or case
  if (metadata.issuer !== (base.siteRoot ?? site)) {
    throw new AuthError('discovery_invalid', 'The issuer of the discovery document is not the site');
  }
  const discovered = serverFromMetadata(metadata, 'exponential');
  for (const piece of options.pieces ?? []) (discovered.pieces as Set<KernelPieceName>).add(piece);
  if (base.siteRoot) discovered.siteRoot = base.siteRoot;
  if (base.siteaccess) discovered.siteaccess = base.siteaccess;
  return discovered;
}
