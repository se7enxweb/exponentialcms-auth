/**
 * @exponentialcms/auth: sign users of an Exponential site (or any OpenID Connect provider) into applications.
 * Authorization code + PKCE with the site's own web form doing login and two-step sign-in, refresh tokens with
 * single-flight refresh, and an auth strategy for `@exponentialcms/client`.
 *
 *   import { createAuthorizationRequest, exponentialServer } from '@exponentialcms/auth';
 *   const server = exponentialServer('https://www.example.com', { siteaccess: 'site' });
 *   const { url, transaction } = await createAuthorizationRequest(server, { clientId: 'app', redirectUri: 'https://app.example.com/callback' });
 *
 * Browser apps: `@exponentialcms/auth/browser`. Server-rendered apps (BFF, HttpOnly cookie): `@exponentialcms/auth/server`.
 * External OpenID Connect providers and id_token validation: `@exponentialcms/auth/oidc`.
 */

export { base64UrlDecode, base64UrlEncode, randomString, sha256, timingSafeEqual } from './crypto.js';
export { AuthError, OAuthError, isGrantRefused } from './errors.js';
export type { AuthErrorCode } from './errors.js';
export {
  KERNEL_PIECES,
  KernelPieceMissingError,
  detectKernelPieces,
  isMetadata,
  piecesFromMetadata,
  requireKernelPiece,
} from './kernel.js';
export type { KernelPieceName, KernelPieces, ProviderMetadata } from './kernel.js';
export { assertSecureUrl, discoverExponential, exponentialServer, serverFromMetadata } from './endpoints.js';
export type { AuthorizationServer, ClientConfig, ExponentialServerOptions, FetchLike } from './endpoints.js';
export { createPkcePair, pkceChallenge } from './pkce.js';
export type { PkcePair } from './pkce.js';
export {
  TRANSACTION_MAX_AGE_MS,
  checkTransactionAge,
  createAuthorizationRequest,
  exchangeCode,
  isExpiring,
  parseCallback,
  readTokenResponse,
  redactTokens,
  refreshTokens,
  revokeToken,
  safeReturnPath,
  socialLoginUrl,
} from './flow.js';
export type { AuthTransaction, AuthorizationRequest, AuthorizationRequestOptions, CallbackParams, TokenRequestOptions, TokenSet } from './flow.js';
export { TokenManager, createTokenManager, memoryStorage, tokenAuth } from './manager.js';
export type { TokenChangeReason, TokenManagerOptions, TokenStorage } from './manager.js';
export { accountLinks, fetchCurrentUser } from './account.js';
export type { AccountLinks, CurrentUser } from './account.js';
