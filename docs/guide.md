# Guide: signing users in with @exponentialcms/auth

This guide covers the whole package. It starts with registering the app on the site, then walks through every flow,
the settings, and what to do when something goes wrong. The design and the threat model are in `design.md`.

## 1. How it works

Your app never shows a password field. It sends the user to the Exponential site. The site's own pages then do all of
this:

- the login form (`user/login`),
- two-step sign-in (`sevenx_authentication_2fa`: authenticator app, e-mail codes, recovery codes, enforced groups),
- passkeys,
- social login (Google, Facebook, X, Instagram, Meta, ID.me, as configured on the site),
- the consent page, which is asked once per app and user.

Then the site redirects back to your app with a one-time code. The app exchanges the code for an access token and a
refresh token. PKCE binds the code to the browser that started the sign-in.

This matters for one rule: **a second factor is never sent over an API.** The kernel can guard REST with a one-time
code (`[OtherSignInPaths] Guard[]=rest`), but this package does not use that path at all. It has no password grant.

## 2. Setting up the site

1. **Register the app** at *Setup > oAuth admin* (`/oauthadmin/list`). Note the client id.
   - Single-page app, mobile or desktop app: **no secret** (a public client). The site then requires PKCE
     (`rest.ini [OAuthSettings] RequirePkceForPublicClients=enabled`, the default).
   - Server-rendered app (BFF): **with a secret**. Keep the secret in the server's environment only.
   - End point: the exact callback address, e.g. `https://app.example.com/callback` or
     `https://app.example.com/auth/callback`.
2. **Policy**: users who may sign in to apps need *OAuth / Authorize* (`oauth/authorize`), optionally limited by
   siteaccess (`php bin/php/addoauthauthorizepolicy.php --apply` grants it to the usual roles).
3. **CORS**, only for a browser app on another origin that calls the token endpoint itself: in
   `settings/override/rest.ini.append.php`:

   ```ini
   [CorsSettings]
   Cors=enabled
   AllowedOrigins[]=https://app.example.com
   ```

   Keep `AllowCredentials=disabled`: the app sends a bearer token, never the site's cookie.
4. **Lifetimes**: `TokenTTL` (access token, 1 hour) and `RefreshTokenTTL` (30 days, counted from the last refresh).
   Set `sessionMaxAgeSeconds` of the BFF to no more than `RefreshTokenTTL`. Because the kernel's refresh tokens slide
   without an end, the BFF also ends every session `absoluteMaxAgeSeconds` after the sign-in (30 days by default),
   however often it was refreshed.
5. **What logout cannot do yet**: the kernel has no revocation endpoint and no refresh reuse detection. Logout clears
   the app's tokens and cookie, but a refresh token copied by an attacker keeps working for `RefreshTokenTTL`, sliding
   with every refresh. Keep `RefreshTokenTTL` short where that matters, and disable the user or remove the client's
   authorization in *oAuth admin* to end every grant at once.
6. **Two-step sign-in** is set up on the site as `doc/eng-us/guides/two-factor-login.md` explains. Nothing changes in
   the app: an enforced user simply sees the code page during the sign-in.

## 3. The endpoints

```ts
import { exponentialServer, discoverExponential } from '@exponentialcms/auth';

const server = exponentialServer('https://www.example.com', { siteaccess: 'site' });
// authorization: https://www.example.com/site/oauth/authorize (a module view: the siteaccess is in the address
//                when the site matches siteaccesses by URI; leave siteaccess out for host matching)
// token:         https://www.example.com/api/auth/v1/oauth/token

const later = await discoverExponential('https://www.example.com', { siteaccess: 'site' });
// reads /.well-known/openid-configuration once the kernel offers it; on 6.0.15 the same as above
```

`server.pieces` holds the kernel pieces the site offers. It is empty on 6.0.15. A feature that needs a missing piece
throws `KernelPieceMissingError`, with the piece's name and the proposed signature.

## 4. Single-page apps

```ts
import { createBrowserAuth } from '@exponentialcms/auth/browser';

const auth = createBrowserAuth({
  server,
  client: { clientId: 'my-spa', redirectUri: 'https://app.example.com/callback' },
  storage: 'memory', // the default
  onChange: (tokens, reason) => render(tokens !== undefined, reason),
});
declare function render(signedIn: boolean, reason: string): void;
```

- `login({ returnTo, provider, scope, loginHint, extraParams })` stores the transaction in `sessionStorage` and
  sends the browser to the site.
- `buildLoginUrl()` does the same without navigating, for a popup or a plain link.
- On the callback page, `isCallback()` and `handleRedirectCallback()` check the state, exchange the code and remove
  `code`, `state` and `expires_in` from the address bar. The result's `returnTo` is already a safe path.
- `getAccessToken()` refreshes when the token is about to expire, and `authStrategy()` is what `createClient` takes.
- `logout({ revoke, siteLogout })` always clears the local tokens. With `siteLogout: true` the browser also passes
  the site's `user/logout`, which ends the site's session.

### Storage

| Choice | Survives | Exposure |
|---|---|---|
| `memory` (default) | nothing: a reload needs `login()` again; while the site session lives and the app is already authorized, that is a quick redirect without any form | smallest |
| `session` | reloads of the tab | any script on the origin (warned) |
| `local` (`allowPersistentStorage: true`) | closing the browser; shared by tabs | any script on the origin, for longest (warned) |
| your `TokenStorage` | as you decide | as you decide |

For anything that renders on a server, use the BFF (section 6). There the browser holds no token at all.

## 5. Native and desktop apps

Use the core functions with the system browser. Never use an embedded web view, because the app could read the
password and the code typed into it.

```ts
import { createAuthorizationRequest, exchangeCode, parseCallback, createTokenManager, refreshTokens } from '@exponentialcms/auth';

const { url, transaction } = await createAuthorizationRequest(server, client);
await openSystemBrowser(url);                       // Expo: WebBrowser.openAuthSessionAsync; Electron: shell.openExternal
const callback = await waitForRedirect();           // a claimed https link or a loopback address (RFC 8252)
const { code } = parseCallback(callback, transaction.state);
const tokens = await exchangeCode(server, client, { code, transaction });

const manager = createTokenManager({
  initial: tokens,
  refresh: (rt) => refreshTokens(server, client, rt),
  storage: secureStoreAdapter,                      // Keychain / Keystore, see TokenStorage
});
manager.startAutoRefresh();

declare function openSystemBrowser(url: string): Promise<void>;
declare function waitForRedirect(): Promise<string>;
declare const secureStoreAdapter: import('@exponentialcms/auth').TokenStorage;
```

## 6. Server-rendered apps (BFF)

```ts
import { createAuthHandlers } from '@exponentialcms/auth/server';

export const auth = createAuthHandlers({
  server,
  client: {
    clientId: process.env['EXP_CLIENT_ID'] ?? '',
    clientSecret: process.env['EXP_CLIENT_SECRET'] ?? '',
    redirectUri: 'https://app.example.com/auth/callback',
  },
  secrets: [process.env['AUTH_SECRET'] ?? '', process.env['AUTH_SECRET_PREVIOUS'] ?? ''].filter(Boolean),
  basePath: '/auth',
  siteLogout: false,
  errorPath: '/signin-failed',     // optional: failed sign-ins land here with ?auth_error=<code>
  onError: (error, step) => log.warn({ step, error: String(error) }),
});
declare const log: { warn(entry: object): void };
```

| Route | Method | What it does |
|---|---|---|
| `/auth/login?returnTo=/path&provider=google` | GET | Sets the sealed transaction cookie and redirects to the site |
| `/auth/callback` | GET | Checks the state, exchanges the code (secret + PKCE), sets the session cookie, redirects to the return path |
| `/auth/logout` | POST, same origin | Revokes where possible, clears the cookie, redirects (to the site's logout with `siteLogout`) |
| `/auth/refresh` | POST, same origin | Refreshes now: 204; 401 when the grant is gone; 502 when the site failed (the session is kept) |
| `/auth/session` | GET | `{ "authenticated": true, "expiresAt": ... }`, never a token |

In your pages, use `auth.clientAuth(request)`, which gives a strategy for `createClient` and the cookies to set. Use
`auth.getSession(request)` when you need the tokens on the server. Pass the response through `withSession()`: a page
rendered for a user becomes `private, no-store`, and its CDN tag headers are removed.

**Secrets and rotation.** Each secret must be a random value of at least 32 characters (`openssl rand -base64 48`),
never a password or a phrase: the key is derived with HKDF, which does not slow down guessing. To rotate:

1. Put the new secret first and keep the old one second. Cookies sealed with the old secret still open, and they are
   re-sealed with the new one on the next response.
2. After `sessionMaxAgeSeconds`, remove the old secret.

Removing a secret signs out everyone whose cookie still uses it.

**Refreshes and several instances.** The kernel rotates the refresh token on every refresh, so only one refresh
per grant may reach it. Within one process the default `memoryRefreshCoordinator()` runs one refresh per grant and
hands its result to parallel requests and to requests that arrive within 30 seconds with the old cookie. That is
one refresh per grant **per process**, not across processes. With several instances, either:

- route each user to one instance (sticky sessions), or
- pass `refreshCoordinator` with a shared implementation: a lock per key and a short result cache in Redis or the
  like. The key is a SHA-256 of the refresh token, never the token. The cached result holds tokens, so store it
  encrypted.

Without either, two instances can refresh the same session at once. The second then gets the kernel's dead-token
answer, and that request signs the user out.

**Parallel sign-ins.** Each sign-in has its own transaction cookie (`__Host-exp-auth-tx-<hash of the state>`), so
sign-ins started in two tabs both complete. After `maxPendingSignIns` (5), a new sign-in clears the others.

**Cross-origin POSTs.** Logout and refresh accept `Sec-Fetch-Site: same-origin`. A `same-site` or `cross-site`
request is accepted only with an `Origin` from `allowedOrigins`. Without Fetch Metadata headers, the `Origin` decides.

### Framework notes

- **Next (App Router)**: `app/auth/[...auth]/route.ts` with `export const { GET, POST } = auth.routes;`. In server
  components you cannot set cookies. Read the session in a route handler or in middleware, which can set them.
- **Nuxt / Nitro**: `server/routes/auth/[...].ts` with `defineEventHandler((event) => auth.routes.GET(toWebRequest(event)))`.
- **SvelteKit**: `export const handle = exponentialAuthHandle(auth);`. Then use `event.locals.auth` (`authenticated`,
  `subject`, `auth`).
- **Astro, Remix, Hono, Deno, Bun**: `const res = await auth.handle(request); if (res) return res;`

## 7. Social login

Through the site, which gives one account per person with the site's 2FA:

```ts
await auth.login({ provider: 'google' });   // browser
// BFF: link to /auth/login?provider=google
```

The browser goes to the site's `user2fa/oauth/google` with `RedirectURI=/oauth/authorize?...`. When the provider has
signed the user in, the site continues the authorization and hands the code to your app. Social login must be
enabled on the site (`sevenxauthentication2fa.ini [SocialLogin] Enabled=enabled`, plus a block per provider). The
site does not publish its list of providers yet (kernel piece `idpHint`), so the app has to know the provider keys.

Directly with an external provider (the identity then belongs to your app, not to Exponential):

```ts
import { discover } from '@exponentialcms/auth/oidc';
import { createBrowserAuth } from '@exponentialcms/auth/browser';

const google = await discover('https://accounts.google.com');
const googleAuth = createBrowserAuth({
  server: google,
  client: { clientId: 'my-google-client-id', redirectUri: 'https://app.example.com/callback', scope: 'openid email profile' },
});
// handleRedirectCallback() validates the id_token (signature, iss, aud, exp, nonce) and returns its claims
```

## 8. Registration, password reset, account pages

```ts
import { accountLinks } from '@exponentialcms/auth';

const links = accountLinks(server);
// links.register, links.forgotPassword, links.changePassword, links.twoFactor, links.passkeys, links.sessions, links.logout
```

These are the site's own forms. The password reset mail must open on the site, which is why there is no API for it.
After registration, call `login()` again. A registration that ends signed in needs the kernel piece `promptCreate`.

## 9. Who is signed in

```ts
import { fetchCurrentUser } from '@exponentialcms/auth';

const me = await fetchCurrentUser(api); // { id, login, name, anonymous, signedInBy: 'token' }
```

Once the kernel issues `id_token`s, the validated claims also say *how* the user signed in. For example,
`amr: ["pwd","otp"]` means the second step happened.

## 10. Kernel pieces

```ts
import { detectKernelPieces, exponentialServer, KernelPieceMissingError } from '@exponentialcms/auth';

// a site that cannot be reached answers the empty set too, like 6.0.15: detection only guards features
const { pieces } = await detectKernelPieces('https://www.example.com');
const server = exponentialServer('https://www.example.com', { pieces }); // or declare them by hand
try {
  await auth.logout({ revoke: true });
} catch (error) {
  if (error instanceof KernelPieceMissingError) console.info(`${error.piece}: ${error.signature}`);
}
```

## 11. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The site shows an empty 400 page instead of the login | The `redirect_uri` is not the end point registered for the client, or the client id is wrong. The site does not redirect then, which is on purpose. |
| `error=invalid_request` "code_challenge required" | A public client without PKCE. This package always sends PKCE, so check for a proxy that drops parameters. |
| `error=access_denied` without a consent page | The user lacks the policy `oauth/authorize` for this siteaccess. |
| `state_mismatch` on the callback | The sign-in was started in another browser or tab, took more than ten minutes, or the callback was opened twice. With the BFF: the transaction cookie was blocked, for example because the callback host is not the app's host. |
| `OAuthError invalid_client` | Wrong or missing secret (BFF), or the client was removed. |
| `OAuthError invalid_grant` on refresh | The refresh token expired (`RefreshTokenTTL`), was already used (rotation), or the user was disabled or locked. Exponential 6.0.15 answers a refresh token it no longer has with HTTP 400 and the text `Specified refresh-token does not exist.`; the package reads that as `invalid_grant`. The user signs in again. |
| `/auth/refresh` answers 502 | The site failed (HTTP 5xx, a proxy page, a network error). The session is kept; try again. |
| The browser app gets a CORS error at the token endpoint | `rest.ini [CorsSettings]` is off or lacks the app's origin. |
| `KernelPieceMissingError` | The feature needs a kernel piece the site lacks. Its message names the piece and the proposed endpoint. |
| Two-step sign-in is not asked | The login handler `sevenxUser2fa` must come before `standard` (`site.ini [UserSettings] LoginHandler[]`). |
