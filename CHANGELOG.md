# Changelog

## 1.0.0 (not released yet)

- Added: `exponentialServer()` and `discoverExponential()`: the endpoints of an Exponential site (`oauth/authorize`,
  `POST /api/auth/v1/oauth/token`), with the siteaccess in the address where the site matches by URI.
- Added: `createAuthorizationRequest()`: authorization code with PKCE S256 and 256-bit state always, a nonce for
  OpenID Connect, a checked return path, and social login through the site (`user2fa/oauth/<provider>`).
- Added: `parseCallback()`, `checkTransactionAge()`, `exchangeCode()`, `refreshTokens()`, `revokeToken()` and
  `readTokenResponse()`, which reads the plain-text errors and the answer without `token_type` of Exponential 6.0.15
  as well as RFC 6749 JSON.
- Added: `createTokenManager()` and `tokenAuth()`: single-flight refresh before expiry, one refresh for a burst of
  401s, automatic refresh, and an auth strategy for `@exponentialcms/client`.
- Added: `accountLinks()` (register, password reset, two-step sign-in, passkeys, sessions, logout) and
  `fetchCurrentUser()` (GraphQL `currentUser`).
- Added: `KERNEL_PIECES`, `KernelPieceMissingError`, `requireKernelPiece()` and `detectKernelPieces()`: features
  that need a piece the kernel lacks (`id_token`, JWKS, revocation, UserInfo, prompt, idp_hint ...) say so by name.
- Added: `@exponentialcms/auth/browser`: `createBrowserAuth()` with the redirect flow, one-use transactions in
  sessionStorage, a cleaned address bar, memory storage by default and warned opt-ins for session and local storage.
- Added: `@exponentialcms/auth/server`: `createAuthHandlers()` with login, callback, logout, refresh and session
  routes as Web handlers, an AES-256-GCM HttpOnly `__Host-` cookie with key rotation, same-origin POST for logout
  and refresh, server-side refresh, `clientAuth()` and `withSession()`.
- Added: `@exponentialcms/auth/oidc`: `discover()`, `createJwksCache()`, `validateIdToken()` (RS256, PS256, ES256;
  iss, aud, azp, exp, iat, nbf, nonce, auth_time), `idTokenValidator()`, `fetchUserInfo()` and `decodeJwt()`.
- Added: `@exponentialcms/auth/sveltekit`: `exponentialAuthHandle()`.
- Added: `docs/design.md` with what the kernel offers, the flows, the threat model and the missing kernel pieces with
  proposed endpoints; `docs/guide.md`.
