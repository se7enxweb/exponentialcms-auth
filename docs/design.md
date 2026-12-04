# @exponentialcms/auth: design

Status: 1.0.0, not published yet. Written before the code (phase 1), updated where the build taught us something.

This package signs users of an Exponential site into applications built on the TypeScript SDK: browser single-page
applications, native and desktop apps, and server-rendered frameworks (Next, Nuxt, SvelteKit, Astro, Remix ...). It
also signs users in with any external OpenID Connect provider, using the same primitives.

The one rule that shapes everything: **the second sign-in step (2FA) happens only on the site's own web form, never
over REST or SOAP** (owner rule). The SDK never asks for, carries or sends a one-time code, a recovery code or a
passkey assertion. It sends the user to the site, where the login form, the 2FA page, passkeys and social login all
run as they do for any visitor, and it gets tokens back through the OAuth authorization code flow.

## 1. What the kernel offers today (Exponential 6.0.15)

Read from the kernel source (`kernel/private/modules/oauth`, `kernel/private/rest/classes/{oauth,controllers,auth}`,
`settings/rest.ini [OAuthSettings]`, `extension/sevenx_authentication_2fa`, `kernel/user`, the GraphQL schema
builder) and the guides `doc/eng-us/guides/rest-api-v1-and-v2.md`, `two-factor-login.md`, `api-keys.md` and
`doc/eng-us/bc/6.0/oauth-{pkce,token-hardening,authorize-policy}.md`. Checked over HTTPS against a 6.0.15 site
(GET of the discovery addresses only).

### 1.1 Exponential as an OAuth 2 provider

| Piece | Today | Notes |
|---|---|---|
| Client registration | **yes**, by an administrator at `oauthadmin/list` | client id, optional secret (none = public client), end point(s). No dynamic registration. |
| Authorization endpoint | **yes**, `GET /<siteaccess>/oauth/authorize` (a module view) | `response_type=code` (and the legacy `token`), `client_id`, `redirect_uri`, `scope`, `state`. The redirect URI is checked against the client before any redirect (no open redirector); later errors go to the client with `state`. |
| Sign-in on the authorization endpoint | **yes**, the site's own login form | A user who is not signed in gets `user/login.tpl` with the authorize URL as the redirect target; the login handler chain then runs, including `sevenxUser2fa` (2FA, recovery codes), passkeys and social login. This is the path the SDK relies on for 2FA. |
| Consent | **yes**, once per client and user | Authorize / Deny form; remembered in `ezprest_authorized_clients`; an authorized client is not asked again. Needs the policy `oauth/authorize` (`AuthorizeRequiresPolicy=enabled`). |
| PKCE (RFC 7636) | **yes** | `S256` (and `plain` only with `AllowPlainPkce`); required for public clients by default (`RequirePkceForPublicClients=enabled`). |
| `state` | **yes** | Returned unchanged with the code and with errors. |
| Token endpoint | **yes**, `POST /api/auth/v1/oauth/token` | Grants `authorization_code`, `refresh_token`, and `password` only for clients in `PasswordGrantClients[]`. Public clients send no secret. Answer: `{access_token, refresh_token, expires_in}`; **no `token_type`, no `scope`, no `id_token`**. |
| Token endpoint errors | partly | HTTP 400/401 with a **plain-text** body such as `invalid_client` or `invalid_grant: Specified refresh-token has expired.`, not the JSON object of RFC 6749 section 5.2. The SDK reads both forms. |
| Refresh tokens | **yes** | Rotated on every refresh (the old one is deleted), sliding lifetime `RefreshTokenTTL` (30 days), bound to the client, refused for disabled or locked users. **No reuse detection** (a replayed old refresh token just fails, the family is not revoked). |
| Access tokens | **yes**, opaque, `TokenTTL` (1 hour) | Sent as `Authorization: Bearer <token>`; not taken from the query string by default. |
| Scopes | **declared only** | `scope` is stored with the code but the issued token does not carry it; tokens act with the user's full policies. API keys have real scopes (`[ApiKeySettings] Scopes[]`). |
| Revocation (RFC 7009) | **no** | Administrators can remove a client authorization in `oauthadmin`; there is no endpoint for a client or a user. |
| OIDC discovery `/.well-known/openid-configuration` | **no** | 404 on the 6.0.15 site checked. `/.well-known/oauth-authorization-server` (RFC 8414): 404. |
| JWKS, `id_token`, `nonce` | **no** | Tokens are opaque; there is no signing key. |
| UserInfo | **no** (REST) / **partly** (GraphQL) | GraphQL `currentUser { id login name anonymous signedInBy }` answers who a token belongs to. No e-mail, no `sub` claim. |
| End session / logout | **web only** | `GET /user/logout` ends the site session; issued tokens stay valid until they expire. |
| CORS for the token endpoint | **yes**, off by default | `rest.ini [CorsSettings] Cors=enabled` with `AllowedOrigins[]`; needed for a browser app on another origin that calls the token endpoint itself. |

### 1.2 Accounts on the site

| Piece | Today | How the SDK uses it |
|---|---|---|
| Login | `user/login` (web form, POST `Login`/`Password`, `UserRedirectURI`) | Never posted by the SDK. The authorization endpoint renders the form itself. |
| 2FA | `sevenx_authentication_2fa`: TOTP, e-mail codes, recovery codes, `Enforce2FA`, `EnforcedGroups[]`, grace period; setup at `/user2fa/setup` | Runs inside the web sign-in of `oauth/authorize`. The SDK links to `/user2fa/setup` for "manage two-step sign-in". |
| 2FA on other paths | `[OtherSignInPaths] Guard[]` can make REST/SOAP/WebDAV refuse a password alone; the password grant then wants `X-Exp-OTP`/`otp` or an app password | **Not used.** The SDK does not implement the password grant (owner rule: no second factor over an API). |
| Passkeys, "verify it's you" | `user/passkeys`, web only | Part of the web sign-in; the SDK links to the page. |
| Social login | `user2fa/oauth/<provider>` then `user2fa/callback` (Google, Facebook, TwitterX, Instagram, Meta, ID.me), configured in `sevenxauthentication2fa.ini [SocialLogin]` and one block per provider; takes `RedirectURI` (a safe path) | The SDK sends the user to `user2fa/oauth/<provider>?RedirectURI=<the authorize path>`: the provider signs the user into the site, the site returns to `oauth/authorize`, which hands the code to the app. Providers are a fixed list in INI; no API lists them. |
| Registration | `user/register` (web form, content-object based, optional activation by mail) | The SDK links to it. It takes no return address, so after registering the user starts the sign-in again. |
| Forgotten password | `user/forgotpassword` (mail with a hash key), reset at `user/forgotpassword/<HashKey>` | The SDK links to it. No API (and none is wanted: the mail link must open on the site). |
| Session cookie, form token | `eZSESSID...` cookie, `ezformtoken` on POST forms | Not touched by the SDK: a cross-site application never rides the site's session. |
| Personal API keys | `expk_<id>_<secret>`, scopes, made at `apikey/list` | Server-to-server only; already in `@exponentialcms/client` (`apiKey()`), out of scope here. |
| Sessions list | `user/sessions`, `user/security` | Linked as account pages. |

### 1.3 The client today

`@exponentialcms/client` has `AuthStrategy { headers(), onUnauthorized?() }`, `anonymous()`, `apiKey(key)` and
`bearerToken(token | () => token, refresh?)`. This package produces strategies for it; it never re-implements the
GraphQL transport.

## 2. The flows the SDK uses

### 2.1 Browser single-page app and native apps: Authorization Code + PKCE (public client)

1. `login()` makes a random `state` (32 bytes), a PKCE verifier (32 bytes, base64url) and its S256 challenge, and
   (for OIDC servers) a `nonce`. They are kept **in `sessionStorage` of the app's own origin** for the time of the
   redirect (one transaction per `state`, ten minutes). The return path is checked with `safeRedirectPath`.
2. The browser goes to `<site>/<siteaccess>/oauth/authorize?response_type=code&client_id&redirect_uri&state&code_challenge&code_challenge_method=S256[&scope]`.
3. The site does everything a person sees: login form, 2FA, passkeys, social login, consent.
4. The site redirects to `redirect_uri?code&state`. `handleRedirectCallback()` finds the transaction by `state`
   (unknown or reused state is refused), removes it at once (one use), refuses an `error=` answer with an
   `OAuthError`, exchanges the code at the token endpoint with the verifier, and removes `code` and `state` from the
   address bar (`history.replaceState`) so they never reach the history, a bookmark or a `Referer`.
5. Tokens go to the chosen storage (2.4). The app gets a client auth strategy from the token manager.

Native and desktop apps use the same core functions (`createAuthorizationRequest`, `parseCallback`,
`exchangeCode`) with the system browser and a claimed `https` redirect or a loopback address (RFC 8252); never an
embedded web view, which would let the app read the password and the 2FA code.

### 2.2 Refresh

- A `TokenManager` keeps the token set and refreshes `skewSeconds` (default 60) before `expiresAt`. Refreshes are
  **single-flight per manager**: concurrent callers share one request, which matters because the kernel rotates the refresh token
  and a second parallel refresh with the old token would fail (and with reuse detection would log the user out).
- After a 401 the client strategy forces one refresh and retries once (`onUnauthorized`).
- `invalid_grant` on refresh means the grant is gone (expired, user disabled, client deauthorized): the manager
  clears the tokens and reports `login_required`.
- Optional automatic refresh (`startAutoRefresh`) for long-lived pages; timers are `unref`'d on Node.

### 2.3 Server-rendered frameworks: back end for front end (BFF)

The browser never sees a token. The framework's server is a **confidential client** (it has the client secret, and
uses PKCE too).

- `GET /auth/login?returnTo=/path` makes state, verifier and nonce, stores them with the return path in a
  **transaction cookie** of its own (named after a hash of the state, so parallel sign-ins in two tabs both work; at most five; encrypted, HttpOnly, `SameSite=Lax`, ten minutes, `__Host-` prefix and so `Path=/`), and
  redirects to the authorization endpoint. `Lax` is needed because the callback is a top-level navigation from the
  site.
- `GET /auth/callback` checks the state against the transaction cookie in constant time, exchanges the code (secret +
  verifier), sets the **session cookie** (AES-256-GCM, key from HKDF-SHA-256 of a secret of at least 32 characters,
  HttpOnly, Secure, `SameSite=Lax`, `__Host-` prefix by default), clears the transaction cookie, and redirects to the
  safe return path. Answers carry `Cache-Control: no-store`.
- `POST /auth/refresh` refreshes on demand; `getSession(request)` refreshes on the server when the access token is
  near expiry and returns the `Set-Cookie` header to add.
- `POST /auth/logout` (POST only, same-origin check with `Origin` / `Sec-Fetch-Site`) clears the cookie, revokes the
  tokens when the server offers revocation, and optionally sends the browser to the site's `/user/logout`.
- **Key rotation**: `secrets: [current, ...previous]`. A cookie is sealed with the first, opened with any; a cookie
  opened with an older key is re-sealed with the current one on the next answer.
- The cookie payload carries `iat` and an absolute `exp`; an expired or tampered cookie is treated as no session.
- A SvelteKit hook adapts the request, `locals` and the response (structural types, no
  framework import).

### 2.4 Token storage per platform

| Platform | Default | Choices and warnings |
|---|---|---|
| Server (BFF) | encrypted HttpOnly cookie | Recommended for every SSR app. |
| Browser SPA | `memory` | `memory`: lost on reload; the next `login()` passes the site silently when the site session lives and the client is already authorized (no consent page). `session` (`sessionStorage`): survives reload in the tab, readable by any script on the origin (XSS). `local` (`localStorage`): also shared between tabs and kept after closing the browser, the widest exposure: allowed only with `allowPersistentStorage: true`; both give a warning each time an auth is created with them. Tabs that share storage refresh under a Web Lock and store the result inside it. Custom storage objects are accepted. |
| Native apps | the platform's secure store (Keychain, Keystore) | The package gives a `TokenStorage` interface; Expo, Electron and Tauri adapters plug their secure store in. |

### 2.5 Registration, password reset, account pages

No safe kernel APIs exist, and for password reset none should: the mail link must open on the site. `accountLinks()`
returns the site's own pages: `user/register`, `user/forgotpassword`, `user/password`, `user2fa/setup`,
`user/passkeys`, `user/sessions`, `user/logout`. After registration the app calls `login()` again; a
`prompt=create` (OIDC Prompt Create) on the authorization endpoint is a proposed kernel piece.

### 2.6 Social and external providers

- **Through Exponential** (the site keeps one account per person and its 2FA): `login({ provider: 'google' })` sends
  the browser to `user2fa/oauth/google?RedirectURI=<authorize path and query>`. Works today where social login is
  enabled; an `idp_hint` parameter on `oauth/authorize` and a list of the enabled providers are proposed kernel
  pieces.
- **Directly with an external OIDC provider** (Google, Microsoft Entra, Keycloak, Auth0 ...): the `./oidc` subpath
  discovers the provider, runs the same authorization code + PKCE + nonce flow and validates the `id_token`
  (signature through JWKS, `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce`, allowed algorithms). The resulting
  identity is the application's concern; it does not sign the user into Exponential (that would need token exchange,
  proposed below).

### 2.7 Who is signed in

Today: GraphQL `currentUser { id login name anonymous signedInBy }` with the access token (`fetchCurrentUser`). Once
the kernel offers OIDC: the validated `id_token` and the UserInfo endpoint.

## 3. Threat model

| Threat | Defence |
|---|---|
| Login CSRF / mix-up of callbacks | `state` of 32 random bytes per transaction, compared in constant time, one use, ten-minute lifetime; the transaction is bound to the browser (sessionStorage or the encrypted transaction cookie). |
| Code interception (custom schemes, logs, Referer) | PKCE S256 always (also for confidential clients); `plain` is never sent. The code and state are removed from the address bar after the callback. |
| Code injection / token substitution | Code bound to the verifier; for OIDC the `nonce` in the `id_token` must equal the transaction's. |
| Open redirect through the return path | Every `returnTo` goes through `safeRedirectPath` (same-site absolute paths only) when stored and again when used. The kernel already refuses unregistered `redirect_uri`s. |
| Redirect URI allow-list | Registered per client in `oauthadmin`; the SDK sends exactly the configured `redirectUri` in both the authorize and the token request (the kernel checks it there too). |
| Token theft by XSS (SPA) | `memory` by default; persistent storage needs an explicit opt-in and warns; BFF recommended for anything server-rendered. Tokens never in URLs (`Authorization` header only; `AllowTokenInQuery` stays off). |
| Token leaks in logs and errors | Error messages never contain tokens, codes, verifiers or secrets (tested); `TokenSet` has a `toJSON`-safe redaction helper `redactTokens`. |
| Cookie theft / tampering | AES-256-GCM with the cookie name as additional data, HttpOnly, Secure, SameSite=Lax, `__Host-` prefix, absolute expiry inside the payload, key rotation. |
| CSRF on logout and refresh | POST only; `Sec-Fetch-Site: same-origin`, or an allowed `Origin` for same-site, cross-site or no Fetch Metadata; `SameSite=Lax` keeps the session cookie off cross-site POSTs. |
| Refresh token replay | The kernel rotates on refresh. The SDK refreshes once per grant per manager, per browser (Web Locks) and per BFF coordinator (in-process by default; shared or sticky sessions across instances), so the app does not replay a rotated token itself. A refresh never overwrites a newer sign-in or a sign-out (generation check), and a refused refresh adopts newer stored tokens before clearing. Reuse detection on the server is a proposed kernel piece, a priority. |
| Stolen refresh token | On 6.0.15 it works for `RefreshTokenTTL`, sliding with every refresh, and logout revokes nothing. The BFF ends its sessions `absoluteMaxAgeSeconds` after the sign-in. Real defence needs the kernel pieces `revocation` and `refreshReuseDetection`. |
| Transient failures read as refusals | Only `invalid_grant`, `invalid_client`, `unauthorized_client` (and the kernel's 400 `Specified refresh-token does not exist.` on the refresh grant) end a session; HTTP 5xx, `server_error`, `temporarily_unavailable`, HTML and other non-OAuth answers keep it. |
| Clock skew | Refresh 60 s early; `id_token` checks allow 60 s tolerance (configurable); `expires_in` is turned into an absolute time when the answer arrives. |
| Replay of the callback | Transaction removed on first use; a second callback with the same `state` is refused. |
| id_token forgery | Signature checked with a key of the issuer's JWKS (by `kid`), `alg` from an allow-list (RS256, PS256, ES256; never `none` or HMAC with a public key), `iss` exact, `aud` contains the client, `azp` when several audiences. Unknown `kid` refetches the JWKS at most once per cooldown. |
| Discovery spoofing | The discovery document's `issuer` must equal the issuer asked for; `https` only (except `localhost` for development). |
| Logout that does not log out | Local tokens and cookies are always cleared; server-side revocation is used where offered. Missing in the kernel today: a stolen access token lives until `TokenTTL`, a stolen refresh token for `RefreshTokenTTL` (sliding). Documented. |
| 2FA bypass through an API | The SDK has no password grant and never sends codes; all second factors stay on the web form. |

## 4. Missing kernel pieces (proposed; the kernel is not changed by this package)

Each is a named `KernelPieceName` in the package; a feature that needs one throws `KernelPieceMissingError` until
`detectKernelPieces(site)` finds it (from the discovery document) or the app declares it.

| Piece | Proposed endpoint / signature | Why |
|---|---|---|
| `discovery` | `GET /.well-known/openid-configuration` (and `/.well-known/oauth-authorization-server`, RFC 8414) answering `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `revocation_endpoint`, `end_session_endpoint`, `response_types_supported: ["code"]`, `grant_types_supported`, `code_challenge_methods_supported: ["S256"]`, `scopes_supported`, `id_token_signing_alg_values_supported: ["RS256","ES256"]`, `token_endpoint_auth_methods_supported: ["client_secret_post","none"]` | Lets every OIDC library talk to Exponential without configuration. |
| `jwks` | `GET /api/auth/v1/oauth/jwks` → `{ keys: [JWK...] }` with `kid`, rotated keys kept until their tokens expire; private key in `settings/override` or a key file | Needed to verify `id_token`s (and later JWT access tokens). |
| `idToken` | Token answer adds `id_token` (JWS) when the request had `scope=openid`: claims `iss`, `sub` (the user's content object id, or a stable pairwise id), `aud`, `exp`, `iat`, `auth_time`, `nonce` (from the authorize request, stored with the code), `amr` (`["pwd"]`, `["pwd","otp"]`, `["hwk"]` for passkeys), `acr`, `name`, `preferred_username`, `email`/`email_verified` with scope `email` | Who signed in, and how (the `amr` tells an app that 2FA happened, without any second factor touching the API). |
| `nonce` | `oauth/authorize` accepts `nonce`, stores it with the code (`ezprest_authcode.nonce`), returns it in the `id_token` | Binds the `id_token` to the browser transaction. |
| `tokenType` | Token answer adds `"token_type": "Bearer"` and `scope` (the granted scope) | RFC 6749 section 5.1; libraries require `token_type`. |
| `jsonErrors` | Token endpoint errors as `application/json` `{ "error": "...", "error_description": "..." }` with `Cache-Control: no-store` (RFC 6749 section 5.2) | Today plain text; the SDK parses both. |
| `revocation` (**priority**) | `POST /api/auth/v1/oauth/revoke` with `token`, `token_type_hint`, `client_id` (+ secret) → `200` always (RFC 7009); revoking a refresh token also deletes its access tokens | Real logout. |
| `grantErrors` | `ezpOauthUtility::doRefreshToken` answers an unknown refresh token with `invalidGrant()` (today: 400, plain text `Specified refresh-token does not exist.`); the code grant answers an unknown or expired code with `invalid_grant` (today: 401 JSON `invalid_token` / `expired_token`) | RFC 6749 section 5.2; the SDK maps both today. |
| `refreshReuseDetection` (**priority**) | A refresh token used twice revokes the whole grant (token family id column on `ezprest_token`) | OAuth 2.1 / BCP for public clients; with revocation, the only defence against a stolen refresh token. |
| `userinfo` | `GET /api/auth/v1/oauth/userinfo` (Bearer) → the `id_token` claims | Standard profile lookup; GraphQL `currentUser` is the stopgap. |
| `endSession` | `GET /user/logout?post_logout_redirect_uri=&state=&id_token_hint=` (OIDC RP-Initiated Logout), the redirect checked against the client's registered addresses | Lets an app end the site session and come back. |
| `scopedTokens` | Tokens carry the granted scopes and the REST/GraphQL layers enforce them as for API keys (`graphql:read`, `graphql:write` ...) | Least privilege for third-party apps. |
| `promptLogin` | `oauth/authorize` honours `prompt=login` (sign in again even with a session), `prompt=none` (answer `login_required` / `consent_required` without UI), `max_age` | Re-authentication before sensitive actions and silent checks. |
| `promptCreate` | `oauth/authorize?prompt=create` opens `user/register` and returns to the authorization afterwards; `user/register` and `user/forgotpassword` accept a safe `RedirectURI` | Registration that ends signed in. |
| `idpHint` | `oauth/authorize?idp_hint=<provider>` starts `user2fa/oauth/<provider>` directly; `GET /api/auth/v1/oauth/providers` (or a discovery field) lists the enabled social providers with display names | Dynamic social provider buttons without INI knowledge in the app. |
| `tokenExchange` | `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) accepting an `id_token` of a trusted external issuer for a site token | Sign in to Exponential with an external OIDC identity the app already has. |
| `dynamicRegistration` | `POST /api/auth/v1/oauth/register` (RFC 7591), behind a policy | Self-service clients for developers; optional. |

## 5. Package shape

| Subpath | What |
|---|---|
| `@exponentialcms/auth` | PKCE, random values, authorization request and callback parsing, code exchange, refresh, token types, `TokenManager` (single-flight refresh, auto refresh), `tokenAuth()` (an `AuthStrategy` for `@exponentialcms/client`), `exponentialServer()`, `accountLinks()`, `socialLoginUrl()`, `fetchCurrentUser()`, errors, kernel pieces. |
| `./browser` | `createBrowserAuth()`: redirect login, callback handling, storage choices with warnings, logout. |
| `./server` | `createAuthHandlers()`: login, callback, refresh, logout and session as Web `Request` → `Response`; `sealCookie` / `openCookie` (AES-GCM, key rotation). |
| `./oidc` | `discover()`, `createJwksCache()`, `validateIdToken()`, `fetchUserInfo()`, `decodeJwt()`. |
| `./sveltekit` | `exponentialAuthHandle()`: routes `/auth/*`, fills `locals`, keeps signed-in pages private. |

Next route handlers, Nuxt/Nitro (`toWebRequest`), Astro, Remix, Hono, Deno and Bun take Web `Request` and `Response`
already: `handlers.routes` / `handlers.handle()` serve them as they are, so no wrapper was written for them (it
would add nothing). SvelteKit gets one because its `handle` hook also fills `locals` and adjusts the response.

### Learned while building

- `oauth/authorize` sends `expires_in` with the code in the callback address; the browser flow removes it from the
  address bar together with `code` and `state`.
- The kernel's error answers are `text/plain` (`invalid_grant: ...`), and a missing parameter reads
  `Missing grant_type, client_id parameters.`; both are mapped to `OAuthError`.

No runtime dependencies: Web Crypto (`globalThis.crypto`, Node 20+, every browser) does SHA-256, HKDF, AES-GCM and
signature checks.
