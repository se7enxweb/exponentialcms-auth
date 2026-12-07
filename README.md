# @exponentialcms/auth

[![CI](https://github.com/se7enxweb/exponentialcms-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/se7enxweb/exponentialcms-auth/actions/workflows/ci.yml)
[![License: MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later](https://img.shields.io/badge/license-MIT%20OR%20LGPL--2.1--or--later%20OR%20GPL--2.0--or--later-blue.svg)](LICENSING.md)

Sign the users of an [Exponential](https://github.com/se7enxweb/exponential) site into your app, or sign them in with
any OpenID Connect provider. For developers of single-page apps, native and desktop apps and server-rendered apps
(Next, Nuxt, SvelteKit, Astro, Remix, Hono ...). The package uses the authorization code flow with PKCE: the site's
own web form handles login, **two-step sign-in**, passkeys, social login and consent, and the package never sends a
password or a one-time code over an API. It gets tokens back, refreshes them one at a time (per manager, per browser
with Web Locks, per BFF coordinator), and passes them to `@exponentialcms/client`.

- `@exponentialcms/auth`: PKCE, authorization requests, callbacks, code exchange, refresh, a `TokenManager`, an
  auth strategy for the client, the site's account pages, `fetchCurrentUser`, and the guarded kernel pieces.
- `@exponentialcms/auth/browser`: the redirect flow for single-page apps. Tokens stay in memory by default.
- `@exponentialcms/auth/server`: a back end for front end (BFF) for server-rendered apps. It provides login, callback,
  logout, refresh and session routes as Web `Request` to `Response` handlers. The session lives in an encrypted
  HttpOnly cookie, with key rotation.
- `@exponentialcms/auth/oidc`: discovery, JWKS and `id_token` validation (RS256, PS256, ES256), plus UserInfo. It
  works with external providers, and with Exponential once the site offers OpenID Connect.
- `@exponentialcms/auth/sveltekit`: one `handle` hook.

## Install

> Not on npm yet: until the first release, install it from GitHub:
> `npm i github:se7enxweb/exponentialcms-auth @exponentialcms/client`.

```sh
npm i @exponentialcms/auth @exponentialcms/client
```

- Peer dependency: `@exponentialcms/client` `^1.0.0` (the auth strategy plugs into its `createClient({ auth })`).
- No runtime dependencies. Web Crypto (`globalThis.crypto`: Node.js 20 or later, Bun, Deno, workerd, every current
  browser on https) does the cryptography.
- The site: Exponential 6.0.15 or later (main) with its OAuth 2 provider, which is on by default
  (`rest.ini [OAuthSettings]`; the app is registered at **Setup > oAuth admin**). See
  [docs/guide.md](docs/guide.md#2-setting-up-the-site).

### What works on Exponential 6.0.15

| Works today | Guarded (`KernelPieceMissingError`) until the site offers it |
|---|---|
| Authorization code + PKCE at `oauth/authorize`, with the login form, 2FA, passkeys and consent of the site | `id_token`, `nonce`, JWKS, discovery (`scope=openid`) |
| `POST /api/auth/v1/oauth/token`: code and refresh grants, rotating refresh tokens, plain-text errors | Token revocation and refresh reuse detection (logout clears local tokens; on the server nothing is revoked) |
| Social login through the site (`user2fa/oauth/<provider>`, back to `oauth/authorize`) | `prompt=login`, `prompt=none`, `prompt=create`, `idp_hint` |
| Who is signed in: GraphQL `currentUser` | UserInfo endpoint, RP-initiated logout |
| Links to register, reset the password, set up 2FA, passkeys, sessions | |

`docs/design.md` lists every missing piece with the endpoint proposed for it; `detectKernelPieces(site)` finds the
ones a site offers.

## Quick start

### A single-page app

Register the app in the site's administration at **Setup > oAuth admin**. Leave the secret empty, which makes it a
public client, and set the end point to `https://app.example.com/callback`. If the app runs on another origin, turn
on `rest.ini [CorsSettings]` for it.

```ts
import { exponentialServer } from '@exponentialcms/auth';
import { createBrowserAuth } from '@exponentialcms/auth/browser';
import { createClient } from '@exponentialcms/client';

const auth = createBrowserAuth({
  server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
  client: { clientId: 'my-spa', redirectUri: 'https://app.example.com/callback' },
});

if (auth.isCallback()) {
  const { returnTo } = await auth.handleRedirectCallback(); // removes code and state from the address bar
  history.replaceState(null, '', returnTo);
}

const api = createClient({ url: 'https://www.example.com', auth: auth.authStrategy() });
const me = await api.request('{ currentUser { name } }');

document.querySelector('#login')?.addEventListener('click', () => void auth.login({ returnTo: '/account' }));
document.querySelector('#google')?.addEventListener('click', () => void auth.login({ provider: 'google' }));
document.querySelector('#logout')?.addEventListener('click', () => void auth.logout({ siteLogout: true }));
```

### A server-rendered app (BFF)

```ts
// auth.ts (server only)
import { exponentialServer } from '@exponentialcms/auth';
import { createAuthHandlers } from '@exponentialcms/auth/server';

export const auth = createAuthHandlers({
  server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
  client: {
    clientId: process.env['EXP_CLIENT_ID'] ?? '',
    clientSecret: process.env['EXP_CLIENT_SECRET'] ?? '',
    redirectUri: 'https://app.example.com/auth/callback',
  },
  // random, at least 32 characters (openssl rand -base64 48); a new one goes in front
  secrets: [process.env['AUTH_SECRET'] ?? ''],
});
```

- **Next** (`app/auth/[...auth]/route.ts`): `export const { GET, POST } = auth.routes;`
- **Nuxt / Nitro** (`server/routes/auth/[...].ts`):
  `export default defineEventHandler((e) => auth.routes.GET(toWebRequest(e)));`. `routes.GET` and `routes.POST` are
  the same router; each route checks its own method.
- **SvelteKit** (`src/hooks.server.ts`): `export const handle = exponentialAuthHandle(auth);` from
  `@exponentialcms/auth/sveltekit`, then `locals.auth.auth` in load functions.
- **Astro, Remix, Hono, Deno, Bun, Workers**: `await auth.handle(request)` answers below `/auth`, and returns
  `undefined` for any other path.

In a page or an endpoint:

```ts
import type { AuthHandlers } from '@exponentialcms/auth/server';
import { withSession } from '@exponentialcms/auth/server';
import { createClient } from '@exponentialcms/client';

export async function page(auth: AuthHandlers, request: Request): Promise<Response> {
  const { auth: strategy, cookies, authenticated } = await auth.clientAuth(request);
  const api = createClient({ url: 'https://www.example.com', auth: strategy });
  const html = await render(api);
  return withSession(new Response(html), { authenticated, setCookie: cookies() }); // private, no-store for users
}
declare function render(api: import('@exponentialcms/client').ExponentialClient): Promise<string>;
```

Sign in with a link to `/auth/login?returnTo=/account`. Sign out with a form that POSTs to `/auth/logout`.

## API reference

The full reference, generated from the TSDoc of the source with an example for every export, is
[docs/api-reference.md](docs/api-reference.md). The main exports:

| Export | What it does |
|---|---|
| `exponentialServer(site, { siteaccess, pieces })` | The endpoints of an Exponential site |
| `discoverExponential(site)` | The same, from the site's discovery document once it has one |
| `createAuthorizationRequest(server, client, options)` | The authorization address and the transaction to keep (state, PKCE verifier, nonce, return path) |
| `parseCallback(url, state)` | Checks the state and returns the code; `error=` becomes an `OAuthError` |
| `exchangeCode`, `refreshTokens`, `revokeToken` | Token endpoint calls (plain-text and JSON errors) |
| `createTokenManager({ refresh })`, `tokenAuth(manager)` | Single-flight refresh, auto refresh, an `AuthStrategy` for the client |
| `accountLinks(server)`, `socialLoginUrl(server, provider, returnTo)` | The site's own pages |
| `fetchCurrentUser(client)` | GraphQL `currentUser` |
| `detectKernelPieces(site)`, `KERNEL_PIECES`, `KernelPieceMissingError` | What the site offers, and the guard |
| `isGrantRefused(error)` | Whether an error ends the grant (refusal) or is transient |
| `createPkcePair`, `pkceChallenge`, `randomString`, `safeReturnPath`, `redactTokens` | Building blocks |
| `./browser` `createBrowserAuth(options)` | `login`, `handleRedirectCallback`, `getAccessToken`, `authStrategy`, `logout` |
| `./server` `createAuthHandlers(options)` | `login`, `callback`, `logout`, `refresh`, `session`, `handle`, `routes`, `getSession`, `clientAuth` |
| `./server` `withSession`, `createCookieSealer`, `serializeCookie` | Response and cookie helpers |
| `./server` `memoryRefreshCoordinator`, `RefreshCoordinator` | One refresh per grant; plug in a shared one for several instances |
| `./oidc` `discover`, `createJwksCache`, `validateIdToken`, `idTokenValidator`, `fetchUserInfo`, `decodeJwt` | OpenID Connect |
| `./sveltekit` `exponentialAuthHandle(handlers)` | The SvelteKit hook |

## Configuration

`createBrowserAuth(options)` (`@exponentialcms/auth/browser`):

| Option | Type | Default | Description |
|---|---|---|---|
| `server` | `AuthorizationServer` | required | `exponentialServer(...)`, `discoverExponential(...)` or `discover(issuer)` |
| `client` | `ClientConfig` | required | `{ clientId, redirectUri, scope? }`; a `clientSecret` is refused |
| `storage` | `'memory' \| 'session' \| 'local' \| TokenStorage` | `'memory'` | Where tokens are kept; `session` and `local` warn |
| `allowPersistentStorage` | `boolean` | `false` | Required for `local` |
| `storageKey` | `string` | `'exp-auth'` | Key prefix in Web Storage |
| `locks` | `LockManagerLike` | `navigator.locks` | One refresh at a time across tabs |
| `skewSeconds` | `number` | `60` | Refresh this long before expiry |
| `transactionMaxAgeMs` | `number` | `600000` (ten minutes) | How long a sign-in may take |
| `onChange`, `onWarning` | functions | none, `console.warn` | Token changes; storage warnings |
| `fetch`, `window`, `now` | | the platform's | For tests and unusual runtimes |

`createAuthHandlers(options)` (`@exponentialcms/auth/server`):

| Option | Type | Default | Description |
|---|---|---|---|
| `server` | `AuthorizationServer` | required | The authorization server |
| `client` | `ClientConfig` | required | A confidential client: `clientId`, `clientSecret`, `redirectUri` (the callback route) |
| `secrets` | `string[]` | required | Cookie secrets, current first, each at least 32 random characters |
| `basePath` | `string` | `'/auth'` | Where the routes live |
| `cookieName` | `string` | `'__Host-exp-session'` | `exp-session` without Secure on localhost |
| `transactionCookieName` | `string` | `'__Host-exp-auth-tx'` | Prefix of the cookies of running sign-ins |
| `maxPendingSignIns` | `number` | `5` | Sign-ins that may run at once in one browser |
| `secure` | `boolean` | `true` | `false` only for http on localhost |
| `sameSite` | `'Lax' \| 'Strict'` | `'Lax'` | Of the session cookie |
| `sessionMaxAgeSeconds` | `number` | 30 days | Idle lifetime (the kernel's `RefreshTokenTTL`) |
| `absoluteMaxAgeSeconds` | `number` | 30 days | Lifetime from the sign-in, however often refreshed |
| `defaultReturnTo`, `afterLogoutPath` | `string` | `'/'` | Where to go after sign-in and sign-out |
| `siteLogout` | `boolean` | `false` | Also end the site's own session on sign-out |
| `errorPath` | `string` | none (a 400 answer) | A failed sign-in redirects here with `?auth_error=<code>` |
| `allowedOrigins` | `string[]` | the redirect URI's origin | Origins allowed to POST logout and refresh |
| `skewSeconds` | `number` | `60` | Refresh this long before expiry |
| `refreshCoordinator` | `RefreshCoordinator` | in-process | Share refreshes between server instances |
| `onError` | `(error, step) => void` | none | Errors for your log (no tokens in them) |
| `fetch`, `now` | | the platform's | For tests and unusual runtimes |

`exponentialServer(site, options)`: `siteaccess` (none), `pieces` (none: the 6.0.15 set), `authorizePath`
(`/oauth/authorize`), `tokenPath` (`/api/auth/v1/oauth/token`). `createTokenManager(options)`: `refresh` (required),
`initial`, `storage` (memory), `skewSeconds` (60), `onChange`. More options in [docs/guide.md](docs/guide.md) and the
[API reference](docs/api-reference.md).

## Errors

Messages never contain a token, a code, a verifier or a secret: they are safe to log.

| Error | `code` / field | When |
|---|---|---|
| `AuthError` | `state_mismatch`, `missing_code`, `missing_state` | The callback does not belong to the sign-in this browser started |
| `AuthError` | `transaction_expired` | The callback came more than `transactionMaxAgeMs` (ten minutes) after the redirect |
| `AuthError` | `login_required` | No refresh token, or the server refused the refresh: sign in again |
| `AuthError` | `invalid_response` | The token endpoint answered something that is no token answer |
| `AuthError` | `invalid_config` | A wrong option (a secret in browser code, a short cookie secret, a relative URL ...) |
| `AuthError` | `insecure_transport` | An endpoint or redirect URI that is not https (http only on localhost) |
| `AuthError` | `id_token_invalid` | An `id_token` that does not validate (signature, `iss`, `aud`, `exp`, `nonce` ...) |
| `AuthError` | `discovery_invalid` | A discovery document without the required fields |
| `AuthError` | `network` | The token endpoint cannot be reached |
| `OAuthError` | `error`, `description`, `status`, `transient` | The server answered with an OAuth error (`access_denied`, `invalid_grant`, `invalid_client` ...); `transient` for `server_error`, `temporarily_unavailable`, HTTP 5xx |
| `KernelPieceMissingError` | `piece`, `signature` | A feature needs a piece the site does not offer yet (`revocation`, `idToken` ...) |

`isGrantRefused(error)` tells a refusal that ends the grant from a transient failure that keeps it. The BFF routes
answer with status codes instead of throwing: `/auth/refresh` 204, 401 when the grant is gone, 502 when the site
failed (the session is kept); a failed sign-in answers 400 or redirects to `errorPath?auth_error=<code>`.

## Runtime compatibility

| Runtime | Supported | Tested in CI |
|---|---|---|
| Node.js | 20, 22, 24 | yes (unit tests, docs; runtime cases on 22) |
| Bun | 1.x | yes (runtime cases, Bun 1.4) |
| Deno | 2.x | yes (runtime cases, Deno 2.9) |
| Cloudflare Workers (workerd) | current | yes (runtime cases in workerd through Miniflare) |
| Vercel / Netlify edge, Deno Deploy | current | not tested in CI (the same Web `Request`, `Response`, `fetch` and Web Crypto as workerd and Deno) |
| Browsers (`./browser`) | current Chrome, Firefox, Safari, Edge | not tested in CI (standard Web Crypto, Web Storage and Web Locks only; the unit tests drive it with a stand-in window) |
| TypeScript | 5.x (built with 5.9) | yes |
| Module formats | ESM and CommonJS, both typed | yes (publint, arethetypeswrong) |
| Exponential | 6.0.15 or later (main), OAuth 2 provider (on by default) | not tested in CI against a site (the token endpoint's answers are covered by unit tests) |

The runtime cases ([test/runtime/cases.mjs](test/runtime/cases.mjs)) run PKCE and Web Crypto, the token exchange
and refresh, the sealed session cookie and the whole BFF sign-in (login, callback, session, refresh, logout) with
each runtime's own `fetch`, `Request`, `Response`, `Headers` and `crypto.subtle`.

## Security

- **Two-step sign-in only on the web form.** The package has no password grant and never sends a second factor.
- **What may reach a browser bundle.** `@exponentialcms/auth` and `@exponentialcms/auth/browser` are made for the
  browser and hold no secret. `@exponentialcms/auth/server` is server code: it holds the **client secret** and the
  **cookie secrets** (`AUTH_SECRET`), which must come from the server's environment and never be imported into, or
  bundled with, code that runs in a browser. `createBrowserAuth` refuses a client with a secret.
- **Access and refresh tokens.** In a single-page app they live in memory by default. Choosing `session` storage
  gives a warning each time the auth is created; `local` storage needs `allowPersistentStorage: true` and warns
  too: any script on the origin can read Web Storage, so keep a strict Content-Security-Policy. With the BFF the
  browser never sees a token at all: `/auth/session` answers `{ authenticated, expiresAt }` only.
- **State and PKCE every time.** The state has 256 random bits, is compared in constant time, is used once and
  expires after ten minutes. PKCE always uses S256, also for confidential clients.
- **Return paths** go through `safeReturnPath` when stored and when used. An address on another host, `//host` or
  `/\host` ends at `/`.
- **No tokens in URLs or logs.** Code and state are removed from the address bar. Error messages and `onError` are
  scrubbed. `redactTokens` gives you a copy that is safe to log.
- **Cookies.** The session cookie is sealed with AES-256-GCM (a key derived with HKDF-SHA-256 from the secret), with
  the cookie name bound in. It is HttpOnly, Secure, SameSite=Lax and carries the `__Host-` prefix. Its expiry is
  sealed inside. Cookie secrets are random values of at least 32 characters (`openssl rand -base64 48`), never a
  password; rotate by adding a new one in front and drop the old one after `absoluteMaxAgeSeconds`. Logout and
  refresh accept POST only, and only from the same origin.
- **Shared caches.** `withSession` makes a signed-in response `private, no-store` and removes CDN tag headers.
- **`id_token`s** are checked for signature (by `kid`, with an allow-list of algorithms; never `none` or HMAC),
  `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` and optionally `auth_time`. The JWKS is refetched for an unknown
  `kid` at most once per cooldown.
- **Logout on 6.0.15 revokes nothing.** It clears the local tokens or the cookie only. The site has no revocation
  endpoint and no refresh reuse detection yet, so a **stolen refresh token keeps working for `RefreshTokenTTL`**
  (30 days by default, sliding: every refresh starts it again), and a stolen access token until `TokenTTL` (one
  hour). The BFF puts an absolute end on its own sessions (`absoluteMaxAgeSeconds`, 30 days by default), but cannot
  end a token that was copied out of it. The kernel pieces `revocation` and `refreshReuseDetection` come first.
- **Failures.** Only a refusal of the grant (`invalid_grant`, `invalid_client`, `unauthorized_client`, and the
  kernel's `Specified refresh-token does not exist.`) ends a session. A network error, HTTP 5xx or a page that is not
  an OAuth answer keeps it; `/auth/refresh` then answers 502.

The design and the threat model are in [docs/design.md](docs/design.md).

## Related packages

- [@exponentialcms/client](https://github.com/se7enxweb/exponentialcms-client): the GraphQL client the auth strategy
  plugs into (`createClient({ auth })`).
- [@exponentialcms/realtime](https://github.com/se7enxweb/exponentialcms-realtime): live updates over a signed-in
  connection.
- [@exponentialcms/mock](https://github.com/se7enxweb/exponentialcms-mock): a mock site with the site's OAuth 2
  server (`oauth` option: the login form, the code grant with PKCE, rotating refresh tokens), for sign-in tests.
- Framework packages such as [@exponentialcms/next](https://github.com/se7enxweb/exponentialcms-next),
  [@exponentialcms/nuxt](https://github.com/se7enxweb/exponentialcms-nuxt) and
  [@exponentialcms/sveltekit](https://github.com/se7enxweb/exponentialcms-sveltekit): mount the BFF handlers of
  `@exponentialcms/auth/server` in their routes as shown above.

## Documentation

- [docs/guide.md](docs/guide.md): setting up the site, every flow, the settings, troubleshooting.
- [docs/design.md](docs/design.md): the design, the threat model and the missing kernel pieces.
- [docs/api-reference.md](docs/api-reference.md): every export, generated from the source.
- Exponential: [doc.exponential.earth](https://doc.exponential.earth/) and
  [github.com/se7enxweb/exponential](https://github.com/se7enxweb/exponential).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Available under the MIT License, the GNU Lesser General Public License v2.1 or later, or the GNU General Public
License v2.0 or later, at your choice: `MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later`.

Copyright (c) 2026 7x (se7enx.com); Copyright (C) Exponential Foundation and 7x. See [LICENSING.md](LICENSING.md)
and the license texts [LICENSE-MIT](LICENSE-MIT), [LICENSE-LGPL-2.1-or-later](LICENSE-LGPL-2.1-or-later) and
[LICENSE-GPL-2.0-or-later](LICENSE-GPL-2.0-or-later).
