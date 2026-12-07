# @exponentialcms/auth

[![CI](https://github.com/se7enxweb/exponentialcms-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/se7enxweb/exponentialcms-auth/actions/workflows/ci.yml)

Sign the users of an [Exponential](https://github.com/se7enxweb/exponential) site into your app. Or sign them in
with any OpenID Connect provider. The SDK uses the authorization code flow with PKCE. The site's own web form handles
login, **two-step sign-in**, passkeys, social login and consent. The SDK never sends a password or a one-time code
over an API. It gets tokens back, refreshes them one at a time (per manager, per browser with Web Locks, per BFF
coordinator), and passes them to `@exponentialcms/client`.

- `@exponentialcms/auth`: PKCE, authorization requests, callbacks, code exchange, refresh, a `TokenManager`, an
  auth strategy for the client, the site's account pages, `fetchCurrentUser`, and the guarded kernel pieces.
- `@exponentialcms/auth/browser`: the redirect flow for single-page apps. Tokens stay in memory by default.
- `@exponentialcms/auth/server`: a back end for front end (BFF) for server-rendered apps. It provides login, callback,
  logout, refresh and session routes as Web `Request` to `Response` handlers. The session lives in an encrypted
  HttpOnly cookie, with key rotation.
- `@exponentialcms/auth/oidc`: discovery, JWKS and `id_token` validation (RS256, PS256, ES256), plus UserInfo. It
  works with external providers, and with Exponential once the kernel offers OpenID Connect.
- `@exponentialcms/auth/sveltekit`: one `handle` hook.

> Status: 1.0.0, not published yet. Peer: `@exponentialcms/client`. No runtime dependencies; Web Crypto (Node 20+,
> every browser) does the cryptography.

```sh
npm install @exponentialcms/auth @exponentialcms/client
```

## What works on Exponential 6.0.15

| Works today | Guarded (`KernelPieceMissingError`) until the kernel offers it |
|---|---|
| Authorization code + PKCE at `oauth/authorize`, with the login form, 2FA, passkeys and consent of the site | `id_token`, `nonce`, JWKS, discovery (`scope=openid`) |
| `POST /api/auth/v1/oauth/token`: code and refresh grants, rotating refresh tokens, plain-text errors | Token revocation and refresh reuse detection (logout clears local tokens; on the server nothing is revoked) |
| Social login through the site (`user2fa/oauth/<provider>`, back to `oauth/authorize`) | `prompt=login`, `prompt=none`, `prompt=create`, `idp_hint` |
| Who is signed in: GraphQL `currentUser` | UserInfo endpoint, RP-initiated logout |
| Links to register, reset the password, set up 2FA, passkeys, sessions | |

`docs/design.md` lists every missing piece with the endpoint proposed for it.

## Quick start: a single-page app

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
loginButton.onclick = () => auth.login({ returnTo: '/account' });
googleButton.onclick = () => auth.login({ provider: 'google' });
logoutButton.onclick = () => auth.logout({ siteLogout: true });
```

## Quick start: a server-rendered app (BFF)

```ts
// auth.ts (server only)
import { exponentialServer } from '@exponentialcms/auth';
import { createAuthHandlers } from '@exponentialcms/auth/server';

export const auth = createAuthHandlers({
  server: exponentialServer('https://www.example.com', { siteaccess: 'site' }),
  client: {
    clientId: process.env.EXP_CLIENT_ID!,
    clientSecret: process.env.EXP_CLIENT_SECRET!,
    redirectUri: 'https://app.example.com/auth/callback',
  },
  secrets: [process.env.AUTH_SECRET!], // random, at least 32 characters (openssl rand -base64 48); a new one goes in front
});
```

- **Next** (`app/auth/[...auth]/route.ts`): `export const { GET, POST } = auth.routes;`
- **Nuxt / Nitro** (`server/routes/auth/[...].ts`):
  `export default defineEventHandler((e) => auth.routes.GET(toWebRequest(e)));`. `routes.GET` and `routes.POST` are
  the same router; each route checks its own method.
- **SvelteKit** (`src/hooks.server.ts`): `export const handle = exponentialAuthHandle(auth);` from
  `@exponentialcms/auth/sveltekit`, then `locals.auth.auth` in load functions.
- **Astro, Remix, Hono, Deno, Bun**: `await auth.handle(request)` answers below `/auth`, and returns `undefined` for any
  other path.

In a page or an endpoint:

```ts
import { withSession } from '@exponentialcms/auth/server';
import { createClient } from '@exponentialcms/client';

const { auth: strategy, cookies, authenticated } = await auth.clientAuth(request);
const api = createClient({ url: 'https://www.example.com', auth: strategy });
const html = await render(api);
return withSession(new Response(html), { authenticated, setCookie: cookies() }); // private, no-store for users
```

Sign in with a link to `/auth/login?returnTo=/account`. Sign out with a form that POSTs to `/auth/logout`.

## API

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
| `detectKernelPieces(site)`, `KERNEL_PIECES`, `KernelPieceMissingError` | What the kernel offers, and the guard |
| `isGrantRefused(error)` | Whether an error ends the grant (refusal) or is transient |
| `createPkcePair`, `pkceChallenge`, `randomString`, `safeReturnPath`, `redactTokens` | Building blocks |
| `./browser` `createBrowserAuth(options)` | `login`, `handleRedirectCallback`, `getAccessToken`, `authStrategy`, `logout` |
| `./server` `createAuthHandlers(options)` | `login`, `callback`, `logout`, `refresh`, `session`, `handle`, `routes`, `getSession`, `clientAuth` |
| `./server` `withSession`, `createCookieSealer`, `serializeCookie` | Response and cookie helpers |
| `./server` `memoryRefreshCoordinator`, `RefreshCoordinator` | One refresh per grant; plug in a shared one for several instances |
| `./oidc` `discover`, `createJwksCache`, `validateIdToken`, `idTokenValidator`, `fetchUserInfo`, `decodeJwt` | OpenID Connect |
| `./sveltekit` `exponentialAuthHandle(handlers)` | The SvelteKit hook |

## Security notes

- **Two-step sign-in only on the web form.** The SDK has no password grant and never sends a second factor.
- **State and PKCE every time.** The state has 256 random bits, is compared in constant time, is used once and
  expires after ten minutes. PKCE always uses S256, also for confidential clients.
- **Return paths** go through `safeReturnPath` when stored and when used. An address on another host, `//host` or
  `/\host` ends at `/`.
- **No tokens in URLs or logs.** Code and state are removed from the address bar. Error messages and `onError` are
  scrubbed. `redactTokens` gives you a copy that is safe to log.
- **Browser storage.** The default is memory. Choosing `session` storage gives a warning each time the auth is
  created. `local` storage needs `allowPersistentStorage: true` and gives a warning too. A client secret in browser
  code is refused. Tabs that share storage refresh one at a time under a Web Lock.
- **Cookies.** The session cookie uses AES-256-GCM, with the cookie name bound in. It is HttpOnly, Secure,
  SameSite=Lax and carries the `__Host-` prefix. Its expiry is sealed inside. Logout and refresh accept POST only, and
  only from the same origin.
- **Shared caches.** `withSession` makes a signed-in response `private, no-store` and removes CDN tag headers.
- **`id_token`s** are checked for signature (by `kid`, with an allow-list of algorithms; never `none` or HMAC),
  `iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` and optionally `auth_time`. The JWKS is refetched for an unknown
  `kid` at most once per cooldown.
- **Logout on 6.0.15 revokes nothing.** It clears the local tokens or the cookie only. The kernel has no revocation
  endpoint and no refresh reuse detection yet, so a **stolen refresh token keeps working for `RefreshTokenTTL`**
  (30 days by default, sliding: every refresh starts it again), and a stolen access token until `TokenTTL` (one
  hour). The BFF puts an absolute end on its own sessions (`absoluteMaxAgeSeconds`, 30 days by default), but cannot
  end a token that was copied out of it. The kernel pieces `revocation` and `refreshReuseDetection` come first.
- **Failures.** Only a refusal of the grant (`invalid_grant`, `invalid_client`, `unauthorized_client`, and the
  kernel's `Specified refresh-token does not exist.`) ends a session. A network error, HTTP 5xx or a page that is not
  an OAuth answer keeps it; `/auth/refresh` then answers 502.

More in `docs/guide.md`. The design and threat model are in `docs/design.md`.

## License

Available under the MIT License, the GNU Lesser General Public License v2.1 or later, or the GNU General Public
License v2.0 or later, at your choice: `MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later`.

Copyright (c) 2026 7x (se7enx.com); Copyright (C) Exponential Foundation and 7x. See [LICENSING.md](LICENSING.md)
and the license texts [LICENSE-MIT](LICENSE-MIT), [LICENSE-LGPL-2.1-or-later](LICENSE-LGPL-2.1-or-later) and
[LICENSE-GPL-2.0-or-later](LICENSE-GPL-2.0-or-later).
