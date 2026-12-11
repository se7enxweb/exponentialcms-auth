# Changelog

## 1.0.3 (2026-12-10)

- Updated: Published from GitHub Actions with npm provenance: the package page on npmjs.com links the commit
  and the workflow run that built this version. The code is the same as in 1.0.2.

## 1.0.2 (2026-12-09)

The first release on npm. The GitHub tag v1.0.0 marks an earlier state of this work and was never published
to npm; everything since the start of the package is listed here.

- Updated: The license expression is `MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later`, in that order everywhere.
  LICENSING.md explains the choice, the texts are in the root (LICENSE-*) and in LICENSES/ with REUSE.toml, so
  GitHub and npm both detect the licenses.
- Added: CONTRIBUTING.md, and the release workflow: a tag `v<version>` on main publishes the package to npm with
  provenance after the release gates (metadata, license, docs, npm pack contents, publint, Are the types wrong?).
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
- Added: `isGrantRefused()` and `OAuthError.transient`: only a refusal of the grant ends a session; HTTP 5xx,
  `server_error`, `temporarily_unavailable` and non-OAuth answers keep it.
- Added: The kernel's real answers are read as such: a dead refresh token (400, `Specified refresh-token does not
  exist.`) and an unknown or expired code (401 `invalid_token` / `expired_token`) mean `invalid_grant` (kernel piece
  `grantErrors`).
- Added: Refresh coordination: a generation check in `TokenManager` (a late refresh never overwrites a sign-in or a
  sign-out), compare-and-clear on refusals, Web Locks between browser tabs, and `RefreshCoordinator` /
  `memoryRefreshCoordinator()` for the BFF.
- Added: An absolute session lifetime in the BFF (`absoluteMaxAgeSeconds`, 30 days), one transaction cookie per
  sign-in (`maxPendingSignIns`), Fetch Metadata with an Origin allow-list, an HKDF-derived cookie key id, and a
  bounded use of stale JWKS keys when the provider is down.
- Added: `npm run docs:api` writes docs/api-reference.md from the TSDoc of every entry point (`.`, `./browser`,
  `./server`, `./oidc`, `./sveltekit`); every export has a summary and an example, and `npm run docs:check`
  type-checks every TypeScript block of the README, the guides and the reference against the built package.
- Updated: The README follows the shared standard: install with the peer dependency, quick starts, configuration and
  error tables, a runtime compatibility table, and security notes on tokens, the sealed session cookie and its
  secrets, and what must never reach a browser bundle.
- Added: Runtime cases (test/runtime/cases.mjs) run PKCE, the sealed cookie, the token exchange and refresh, discovery
  over real HTTP and the whole BFF sign-in in Node.js, Bun, Deno and workerd; CI runs them on every push.
- Updated: Token, discovery, JWKS and UserInfo requests go out with `redirect: 'manual'` and refuse a redirect answer
  themselves. They used `redirect: 'error'`, which Cloudflare Workers (workerd) refuses, so the token exchange,
  refresh and the BFF sign-in failed there; found by the new runtime cases, covered by a unit test.
- Updated: The discovery contract test accepts an http token endpoint for a local http site (a development
  container), as the package itself does; every other site must still answer https.
- Added: `docs/design.md` with what the kernel offers, the flows, the threat model and the missing kernel pieces with
  proposed endpoints; `docs/guide.md`.
