/**
 * The pieces of an OAuth / OpenID Connect provider that Exponential 6.0.15 does not offer yet (docs/design.md,
 * "Missing kernel pieces"). A feature that needs one throws {@link KernelPieceMissingError} naming the piece until
 * the site offers it: {@link detectKernelPieces} reads the site's discovery document, or the application declares
 * the pieces it knows the site has.
 */

import { fetchWithoutRedirect, type FetchLike } from './endpoints.js';

/**
 * The missing pieces, with the endpoint or signature proposed for each.
 *
 * @example
 * ```ts
 * import { KERNEL_PIECES } from '@exponentialcms/auth';
 *
 * console.log(KERNEL_PIECES.revocation); // the endpoint proposed for token revocation (RFC 7009)
 * ```
 */
export const KERNEL_PIECES = {
  // Priority: without these two a stolen refresh token keeps working for RefreshTokenTTL (sliding, 30 days by
  // default) and a logout revokes nothing on the server.
  revocation: 'POST /api/auth/v1/oauth/revoke with token, token_type_hint, client_id[, client_secret] -> 200 (RFC 7009)',
  refreshReuseDetection: 'a refresh token used twice revokes the whole grant (token family)',
  grantErrors:
    'ezpOauthUtility::doRefreshToken answers an unknown refresh token with invalidGrant() (400 invalid_grant, today 400 text "Specified refresh-token does not exist."); the code grant answers an unknown or expired code with invalid_grant (today 401 invalid_token / expired_token)',
  discovery: 'GET /.well-known/openid-configuration (and /.well-known/oauth-authorization-server, RFC 8414)',
  jwks: 'GET /api/auth/v1/oauth/jwks -> { keys: JWK[] } with kid',
  idToken: 'token answer adds id_token (JWS: iss, sub, aud, exp, iat, auth_time, nonce, amr) for scope=openid',
  nonce: 'oauth/authorize accepts nonce, stores it with the code, returns it in the id_token',
  tokenType: 'token answer adds "token_type": "Bearer" and the granted "scope" (RFC 6749 section 5.1)',
  jsonErrors: 'token endpoint errors as application/json { error, error_description } (RFC 6749 section 5.2)',
  userinfo: 'GET /api/auth/v1/oauth/userinfo (Bearer) -> the id_token claims',
  endSession: 'GET /user/logout?post_logout_redirect_uri=&state=&id_token_hint= (OIDC RP-Initiated Logout)',
  scopedTokens: 'access tokens carry the granted scopes and the API enforces them as for API keys',
  promptLogin: 'oauth/authorize honours prompt=login, prompt=none (login_required, consent_required) and max_age',
  promptCreate: 'oauth/authorize?prompt=create opens user/register and returns to the authorization afterwards',
  idpHint: 'oauth/authorize?idp_hint=<provider>, and GET /api/auth/v1/oauth/providers listing the social providers',
  tokenExchange: 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange (RFC 8693) for an external id_token',
  dynamicRegistration: 'POST /api/auth/v1/oauth/register (RFC 7591), behind a policy',
} as const;

/**
 * The name of a missing kernel piece.
 *
 * @example
 * ```ts
 * import type { KernelPieceName } from '@exponentialcms/auth';
 *
 * const firstNeeded: KernelPieceName[] = ['revocation', 'refreshReuseDetection'];
 * ```
 */
export type KernelPieceName = keyof typeof KERNEL_PIECES;

/**
 * The pieces a site offers.
 *
 * @example
 * ```ts
 * import { detectKernelPieces, type KernelPieces } from '@exponentialcms/auth';
 *
 * const pieces: KernelPieces = (await detectKernelPieces('https://www.example.com')).pieces;
 * if (pieces.has('revocation')) console.log('a sign-out revokes the refresh token');
 * ```
 */
export type KernelPieces = ReadonlySet<KernelPieceName>;

/**
 * A feature needs a kernel piece the site does not offer yet. `piece` is its name, `signature` the proposed API.
 *
 * @example
 * ```ts
 * import { KernelPieceMissingError } from '@exponentialcms/auth';
 *
 * try { await auth.logout({ revoke: true }); }
 * catch (error) { if (error instanceof KernelPieceMissingError) console.log(error.piece); } // 'revocation'
 * declare const auth: { logout(o: { revoke: boolean }): Promise<void> };
 * ```
 */
export class KernelPieceMissingError extends Error {
  readonly piece: KernelPieceName;
  readonly signature: string;

  constructor(piece: KernelPieceName, feature: string) {
    super(`${feature} is not available until the Exponential kernel offers ${piece}: ${KERNEL_PIECES[piece]}`);
    this.name = 'KernelPieceMissingError';
    this.piece = piece;
    this.signature = KERNEL_PIECES[piece];
  }
}

/**
 * Throws {@link KernelPieceMissingError} unless every named piece is in `available`.
 *
 * @example
 * ```ts
 * import { requireKernelPiece } from '@exponentialcms/auth';
 *
 * requireKernelPiece(server.pieces, 'revocation', 'Revoking a token');
 * declare const server: { pieces: ReadonlySet<'revocation'> };
 * ```
 */
export function requireKernelPiece(available: KernelPieces | undefined, pieces: KernelPieceName | readonly KernelPieceName[], feature: string): void {
  for (const piece of typeof pieces === 'string' ? [pieces] : pieces) {
    if (!available?.has(piece)) throw new KernelPieceMissingError(piece, feature);
  }
}

/**
 * The fields of a discovery document this package reads (OpenID Connect Discovery 1.0, RFC 8414).
 *
 * @example
 * ```ts
 * import { serverFromMetadata, type ProviderMetadata } from '@exponentialcms/auth';
 *
 * const metadata: ProviderMetadata = {
 *   issuer: 'https://id.example.com',
 *   authorization_endpoint: 'https://id.example.com/authorize',
 *   token_endpoint: 'https://id.example.com/token',
 * };
 * const server = serverFromMetadata(metadata);
 * ```
 */
export interface ProviderMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri?: string;
  userinfo_endpoint?: string;
  revocation_endpoint?: string;
  end_session_endpoint?: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  response_types_supported?: string[];
  grant_types_supported?: string[];
  code_challenge_methods_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  prompt_values_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  /** Proposed for Exponential: the social providers of the site (key and display name). */
  exponential_social_providers?: { key: string; name: string }[];
  [extra: string]: unknown;
}

/**
 * The kernel pieces a discovery document shows. `tokenType`, `jsonErrors`, `grantErrors`, `refreshReuseDetection`
 * and `scopedTokens` cannot be seen in it and are never reported; the package works without them.
 *
 * @example
 * ```ts
 * import { piecesFromMetadata } from '@exponentialcms/auth';
 *
 * const pieces = piecesFromMetadata(metadata);
 * declare const metadata: import('@exponentialcms/auth').ProviderMetadata;
 * ```
 */
export function piecesFromMetadata(metadata: ProviderMetadata): Set<KernelPieceName> {
  const found = new Set<KernelPieceName>(['discovery']);
  const has = (list: unknown, value: string): boolean => Array.isArray(list) && list.includes(value);
  if (typeof metadata.jwks_uri === 'string') found.add('jwks');
  if (has(metadata.scopes_supported, 'openid') && typeof metadata.jwks_uri === 'string') {
    found.add('idToken');
    found.add('nonce');
  }
  if (typeof metadata.revocation_endpoint === 'string') found.add('revocation');
  if (typeof metadata.userinfo_endpoint === 'string') found.add('userinfo');
  if (typeof metadata.end_session_endpoint === 'string') found.add('endSession');
  if (typeof metadata.registration_endpoint === 'string') found.add('dynamicRegistration');
  if (has(metadata.prompt_values_supported, 'login') && has(metadata.prompt_values_supported, 'none')) found.add('promptLogin');
  if (has(metadata.prompt_values_supported, 'create')) found.add('promptCreate');
  if (Array.isArray(metadata.exponential_social_providers)) found.add('idpHint');
  if (has(metadata.grant_types_supported, 'urn:ietf:params:oauth:grant-type:token-exchange')) found.add('tokenExchange');
  return found;
}

/**
 * Reads the site's discovery document and returns the kernel pieces it offers, with the document. A site without
 * one (every Exponential up to 6.0.15) answers an empty set and `metadata: undefined`.
 *
 * Fallback: a network error, a timeout, an HTTP error or an unreadable document also answer the empty set, so a site
 * that is down looks like 6.0.15 and features are guarded rather than broken. Detection only decides which
 * features the package offers; it is never a security decision. Where it matters (or to avoid the request), declare
 * the pieces yourself: `exponentialServer(site, { pieces: [...] })`.
 *
 * @param site - The site's address, e.g. `https://www.example.com`.
 *
 * @example
 * ```ts
 * import { detectKernelPieces } from '@exponentialcms/auth';
 *
 * const { pieces } = await detectKernelPieces('https://www.example.com'); // today: Set(0) {}
 * ```
 */
export async function detectKernelPieces(
  site: string,
  options: { fetch?: FetchLike; signal?: AbortSignal } = {},
): Promise<{ pieces: Set<KernelPieceName>; metadata: ProviderMetadata | undefined }> {
  const fetcher = options.fetch ?? globalThis.fetch;
  const url = `${site.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  try {
    const init: RequestInit = { headers: { Accept: 'application/json' } };
    if (options.signal) init.signal = options.signal;
    const response = await fetchWithoutRedirect(fetcher, url, init);
    if (!response.ok) return { pieces: new Set(), metadata: undefined };
    const body: unknown = await response.json();
    if (!isMetadata(body)) return { pieces: new Set(), metadata: undefined };
    return { pieces: piecesFromMetadata(body), metadata: body };
  } catch {
    return { pieces: new Set(), metadata: undefined };
  }
}

/**
 * Whether a value has the required fields of a discovery document.
 *
 * @example
 * ```ts
 * import { isMetadata } from '@exponentialcms/auth';
 *
 * const body: unknown = await (await fetch('https://id.example.com/.well-known/openid-configuration')).json();
 * if (isMetadata(body)) console.log(body.token_endpoint);
 * ```
 */
export function isMetadata(value: unknown): value is ProviderMetadata {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v['issuer'] === 'string' && typeof v['authorization_endpoint'] === 'string' && typeof v['token_endpoint'] === 'string';
}
