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

## Other clients

The same contract, generated for other platforms. The contract itself is described in the
[headless guides](https://github.com/se7enxweb/exponential/tree/main/doc/eng-us/headless) and on
[eZpedia](https://ezpedia.exponential.earth/en/exp/headless).

Every client, integration, library and tool with its registry, version and status, and every platform app of the Exponential app, in one list: [exponentialcms-clients](https://github.com/se7enxweb/exponentialcms-clients).

- **TypeScript**: typed client for browsers, Node.js and edge runtimes. `npm install @exponentialcms/client-typescript` from [npm](https://www.npmjs.com/package/@exponentialcms/client-typescript), source [exponentialcms-client-typescript](https://github.com/se7enxweb/exponentialcms-client-typescript).
- **Dart and Flutter**: client for Dart and Flutter apps on every Flutter platform. `dart pub add exponentialcms_client` from [pub.dev](https://pub.dev/packages/exponentialcms_client), source [exponentialcms-client-dart](https://github.com/se7enxweb/exponentialcms-client-dart).
- **PHP**: client for PHP applications. `composer require se7enxweb/exponentialcms-client-php` from [Packagist](https://packagist.org/packages/se7enxweb/exponentialcms-client-php), source [exponentialcms-client-php](https://github.com/se7enxweb/exponentialcms-client-php).
- **Python**: client for Python, also from PyQt and PyGObject applications. `pip install exponentialcms-client` from [PyPI](https://pypi.org/project/exponentialcms-client/), source [exponentialcms-client-python](https://github.com/se7enxweb/exponentialcms-client-python).
- **Swift and Objective-C**: Swift package for Linux and Apple platforms, with an Objective-C bridge and SwiftUI examples. `.package(url: "https://github.com/se7enxweb/exponentialcms-client-swift.git", from: "0.0.3")` from [Swift Package Index](https://swiftpackageindex.com/se7enxweb/exponentialcms-client-swift), source [exponentialcms-client-swift](https://github.com/se7enxweb/exponentialcms-client-swift).
- **.NET (C#)**: client for .NET 8 and .NET Standard 2.0 (.NET Framework 4.6.2+, Unity, MAUI). `dotnet add package ExponentialCMS.Client` from [NuGet](https://www.nuget.org/packages/ExponentialCMS.Client), source [exponentialcms-client-dotnet](https://github.com/se7enxweb/exponentialcms-client-dotnet).
- **PowerShell**: module on the .NET client for Windows PowerShell 5.1 and PowerShell 7. `Install-Module ExponentialCMS` from [PowerShell Gallery](https://www.powershellgallery.com/packages/ExponentialCMS), source [exponentialcms-powershell](https://github.com/se7enxweb/exponentialcms-powershell).
- **Rust**: async client on reqwest and Tokio, with an optional blocking feature ([docs.rs](https://docs.rs/exponentialcms-client/0.0.1/exponentialcms_client/)). `cargo add exponentialcms-client` from [crates.io](https://crates.io/crates/exponentialcms-client), source [exponentialcms-client-rust](https://github.com/se7enxweb/exponentialcms-client-rust).
- **Go**: client on the standard library's net/http. `go get github.com/se7enxweb/exponentialcms-client-go@v0.0.2` from [pkg.go.dev](https://pkg.go.dev/github.com/se7enxweb/exponentialcms-client-go), source [exponentialcms-client-go](https://github.com/se7enxweb/exponentialcms-client-go).
- **Zig**: native client on std.http.Client and std.json for Zig 0.17 and 0.16. `zig fetch --save git+https://github.com/se7enxweb/exponentialcms-client-zig#v0.0.2` from [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-zig/releases), source [exponentialcms-client-zig](https://github.com/se7enxweb/exponentialcms-client-zig).
- **WebAssembly (WASI)**: WASI 0.2 component built from the Rust client on wasi-http, for wasmtime, jco (Node.js and browsers), Spin and wasmCloud. `wkg oci pull ghcr.io/se7enxweb/exponentialcms-client-wasm:0.0.2` from [GitHub Container Registry](https://github.com/se7enxweb/exponentialcms-client-wasm/pkgs/container/exponentialcms-client-wasm), source [exponentialcms-client-wasm](https://github.com/se7enxweb/exponentialcms-client-wasm).
- **Kotlin and Java**: client for Android (API 24+) and the JVM (11+). `implementation("earth.exponential:exponentialcms-client:0.0.3")` from [Maven Central](https://central.sonatype.com/artifact/earth.exponential/exponentialcms-client), source [exponentialcms-client-kotlin](https://github.com/se7enxweb/exponentialcms-client-kotlin).
- **Java**: pure Java client for Java 11+ on java.net.http and Jackson, synchronous and CompletableFuture, with a JPMS module. `implementation("earth.exponential:exponentialcms-client-java:0.0.2")` from [Maven Central](https://central.sonatype.com/artifact/earth.exponential/exponentialcms-client-java), source [exponentialcms-client-java](https://github.com/se7enxweb/exponentialcms-client-java).
- **Ruby**: client for Ruby 3.1+ on Faraday 2. `gem install exponentialcms-client` from [RubyGems](https://rubygems.org/gems/exponentialcms-client), source [exponentialcms-client-ruby](https://github.com/se7enxweb/exponentialcms-client-ruby).
- **CFML**: components for Lucee 5.4 and 6, Adobe ColdFusion 2021 to 2025 and BoxLang on cfhttp, also a ColdBox and CommandBox module. Source on GitHub; the ForgeBox release is pending, source [exponentialcms-client-cfml](https://github.com/se7enxweb/exponentialcms-client-cfml).
- **Elixir and Erlang**: client on Req and Finch with Telemetry events, and the module exponentialcms for Erlang and rebar3. `{:exponentialcms_client, "~> 0.0.2"}` from [Hex](https://hex.pm/packages/exponentialcms_client), source [exponentialcms-client-elixir](https://github.com/se7enxweb/exponentialcms-client-elixir).
- **Lua**: client for Lua 5.1 to 5.4 and LuaJIT, on OpenResty (lua-resty-http), LuaSocket and Neovim. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-lua/releases), source [exponentialcms-client-lua](https://github.com/se7enxweb/exponentialcms-client-lua).
- **Perl**: CPAN distribution for Perl 5.16 and later, on HTTP::Tiny, LWP or Mojo::UserAgent. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-perl/releases), source [exponentialcms-client-perl](https://github.com/se7enxweb/exponentialcms-client-perl).
- **Tcl**: package for Tcl 8.6 and 9, on the http and tls packages. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-tcl/releases), source [exponentialcms-client-tcl](https://github.com/se7enxweb/exponentialcms-client-tcl).
- **R**: R package on httr2, with content lists as data frames (tibbles when installed). From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-r/releases), source [exponentialcms-client-r](https://github.com/se7enxweb/exponentialcms-client-r).
- **Julia**: Julia package ExponentialCMS on HTTP.jl and JSON3, with typed results. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-julia/releases), source [exponentialcms-client-julia](https://github.com/se7enxweb/exponentialcms-client-julia).
- **D**: DUB package on Phobos (std.net.curl, std.json) for DMD and LDC on Linux, macOS and Windows. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-d/releases), source [exponentialcms-client-d](https://github.com/se7enxweb/exponentialcms-client-d).
- **Pascal**: client for Free Pascal 3.2+ and Delphi, with a Lazarus package; fphttpclient and fpjson. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-pascal/releases), source [exponentialcms-client-pascal](https://github.com/se7enxweb/exponentialcms-client-pascal).
- **Nim**: client on std/httpclient and std/json for Nim 2.2 and 2.0. `requires "https://github.com/se7enxweb/exponentialcms-client-nim#v0.0.2"` from [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-nim/releases), source [exponentialcms-client-nim](https://github.com/se7enxweb/exponentialcms-client-nim).
- **Crystal**: shard on HTTP::Client and JSON::Serializable for Crystal 1.10+, no dependencies. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-crystal/releases), source [exponentialcms-client-crystal](https://github.com/se7enxweb/exponentialcms-client-crystal).
- **Ada**: Alire crate for Ada 2012 and later on the Ada Web Server client (HTTP and HTTPS) and GNATCOLL.JSON. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-ada/releases), source [exponentialcms-client-ada](https://github.com/se7enxweb/exponentialcms-client-ada).
- **C++/Qt**: library for KDE and other Qt 5 and Qt 6 applications, built with CMake. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-qt/releases), source [exponentialcms-client-qt](https://github.com/se7enxweb/exponentialcms-client-qt).
- **Vala/GObject**: library for GNOME applications, built with Meson. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-vala/releases), source [exponentialcms-client-vala](https://github.com/se7enxweb/exponentialcms-client-vala).
- **Haiku**: native C++ on the Network Kit, with a HaikuPorts recipe. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-haiku/releases), source [exponentialcms-client-haiku](https://github.com/se7enxweb/exponentialcms-client-haiku).
- **Amiga**: C89 library for AmigaOS 3.x with HTTPS through AmiSSL, also AmigaOS 4.x and MorphOS, as LHA archives. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-amiga/releases), source [exponentialcms-client-amiga](https://github.com/se7enxweb/exponentialcms-client-amiga).
- **C++/WinRT**: header-only client for Windows 10 1809+ desktop and packaged apps, with a vcpkg port. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-cppwinrt/releases), source [exponentialcms-client-cppwinrt](https://github.com/se7enxweb/exponentialcms-client-cppwinrt).
- **C++**: standard C++17 library on libcurl and nlohmann/json for Linux, macOS and Windows, with a CMake package, pkg-config, a vcpkg port and a Conan recipe. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-cpp/releases), source [exponentialcms-client-cpp](https://github.com/se7enxweb/exponentialcms-client-cpp).
- **C for Windows**: WinHTTP client from Windows 7 SP1 to 11, with a legacy build for Windows 2000 to Vista. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-win32/releases), source [exponentialcms-client-win32](https://github.com/se7enxweb/exponentialcms-client-win32).
- **C for DOS**: client for 32-bit DOS with DJGPP and Watt-32, TLS through Mbed TLS. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-dos/releases), source [exponentialcms-client-dos](https://github.com/se7enxweb/exponentialcms-client-dos).
- **C for POSIX and embedded systems**: libexponentialcms for Linux, the BSDs, macOS and illumos (libcurl or Mbed TLS) and for ESP-IDF, Zephyr and FreeRTOS with lwIP, with expcat and the curses reader expread; the canonical copy of the shared C core. From [GitHub releases](https://exponential.gateway.scarf.sh/exponentialcms-client-c/releases), source [exponentialcms-client-c](https://github.com/se7enxweb/exponentialcms-client-c).
- **COBOL**: batch programs on fixed-length records generated from the contract: GnuCOBOL 3.x on libexponentialcms (Linux, the BSDs, macOS, Windows) and a z/OS Enterprise COBOL set on the Client Web Enablement Toolkit (HWTHTTP, HWTJSON). From [GitHub releases](https://github.com/se7enxweb/exponentialcms-client-cobol/releases), source [exponentialcms-client-cobol](https://github.com/se7enxweb/exponentialcms-client-cobol).
- **OCaml**: client on cohttp-lwt-unix and Yojson, records and variants for every schema, results with the API's problem details. Source on GitHub; the opam release is pending, source [exponentialcms-client-ocaml](https://github.com/se7enxweb/exponentialcms-client-ocaml).
- **Haskell**: client on http-client and http-client-tls with aeson records, errors as values with the API's problem details, and a replaceable transport for tests. Source on GitHub; the Hackage release is pending, source [exponentialcms-client-haskell](https://github.com/se7enxweb/exponentialcms-client-haskell).
- **F#**: records, Async and Task functions with Result errors, on top of the .NET client ExponentialCMS.Client. Source on GitHub; the NuGet release is pending, source [exponentialcms-client-fsharp](https://github.com/se7enxweb/exponentialcms-client-fsharp).
- **Scala**: client for Scala 3 and 2.13 on sttp client 4 and circe, for any sttp backend (JDK HTTP client, Futures, cats-effect, ZIO). `libraryDependencies += "earth.exponential" %% "exponentialcms-client-scala" % "0.0.2"` from [Maven Central](https://central.sonatype.com/artifact/earth.exponential/exponentialcms-client-scala_3), source [exponentialcms-client-scala](https://github.com/se7enxweb/exponentialcms-client-scala).
- **Clojure**: data-oriented client on hato (the JDK's HttpClient) and jsonista, with the contract as data, for Clojure 1.11+ on JDK 11+. Source on GitHub; the Clojars release is pending, source [exponentialcms-client-clojure](https://github.com/se7enxweb/exponentialcms-client-clojure).
- **Flutter example**: a reader app built on the Dart client, source [exponentialcms-example-flutter](https://github.com/se7enxweb/exponentialcms-example-flutter).
- **Swift server example**: a Vapor web server that renders a site and serves JSON for apps, built on the Swift client, source [exponential-swift-server](https://github.com/se7enxweb/exponential-swift-server).

### Framework integrations

- **React**: React bindings for the Exponential CMS: provider, query hook, rich text and image components. `npm install @exponentialcms/react` from [npm](https://www.npmjs.com/package/@exponentialcms/react), source [exponentialcms-react](https://github.com/se7enxweb/exponentialcms-react).
- **Next.js**: Next.js App Router integration for the Exponential CMS: revalidation by cache tags and draft previews. `npm install @exponentialcms/next` from [npm](https://www.npmjs.com/package/@exponentialcms/next), source [exponentialcms-next](https://github.com/se7enxweb/exponentialcms-next).
- **React Router and Remix**: React Router 7 (framework mode) and Remix integration for the Exponential CMS: queries in loaders with the purge tags of the page, header merging for routes, the webhook action and the draft preview loaders. `npm install @exponentialcms/react-router` from [npm](https://www.npmjs.com/package/@exponentialcms/react-router), source [exponentialcms-react-router](https://github.com/se7enxweb/exponentialcms-react-router).
- **Vue**: Vue 3 integration for the Exponential CMS: a plugin that provides the client, a query composable that follows reactive variables and drops stale answers, and rich text and image components built with render functions. `npm install @exponentialcms/vue` from [npm](https://www.npmjs.com/package/@exponentialcms/vue), source [exponentialcms-vue](https://github.com/se7enxweb/exponentialcms-vue).
- **Nuxt**: Nuxt integration for the Exponential CMS: query composable on useAsyncData and a tag index for the Nitro cache. `npm install @exponentialcms/nuxt` from [npm](https://www.npmjs.com/package/@exponentialcms/nuxt), source [exponentialcms-nuxt](https://github.com/se7enxweb/exponentialcms-nuxt).
- **Angular**: Angular integration for the Exponential CMS: the client as a provider, queries that hydrate through TransferState, the page's purge tags. `npm install @exponentialcms/angular` from [npm](https://www.npmjs.com/package/@exponentialcms/angular), source [exponentialcms-angular](https://github.com/se7enxweb/exponentialcms-angular).
- **SvelteKit**: SvelteKit integration for the Exponential CMS: queries in load functions with the page's purge tags, the webhook route and draft previews. `npm install @exponentialcms/sveltekit` from [npm](https://www.npmjs.com/package/@exponentialcms/sveltekit), source [exponentialcms-sveltekit](https://github.com/se7enxweb/exponentialcms-sveltekit).
- **Astro**: Astro integration for the Exponential CMS: content loader, webhook endpoint and cache tag header. `npm install @exponentialcms/astro` from [npm](https://www.npmjs.com/package/@exponentialcms/astro), source [exponentialcms-astro](https://github.com/se7enxweb/exponentialcms-astro).
- **SolidJS and SolidStart**: SolidJS and SolidStart integration for the Exponential CMS: a query resource that aborts stale requests and exposes cache tags, webhook and preview routes, cache-tag headers for server functions, and safe rich text and image helpers. `npm install @exponentialcms/solid` from [npm](https://www.npmjs.com/package/@exponentialcms/solid), source [exponentialcms-solid](https://github.com/se7enxweb/exponentialcms-solid).
- **Qwik City**: Qwik City integration for the Exponential CMS: queries in routeLoader$ with the purge tags of the page, the webhook end point as onPost and the draft preview routes as onGet. `npm install @exponentialcms/qwik` from [npm](https://www.npmjs.com/package/@exponentialcms/qwik), source [exponentialcms-qwik](https://github.com/se7enxweb/exponentialcms-qwik).
- **Lit**: Lit integration for the Exponential CMS: a reactive controller for queries that aborts on disconnect and drops stale answers, and rich text and image templates. `npm install @exponentialcms/lit` from [npm](https://www.npmjs.com/package/@exponentialcms/lit), source [exponentialcms-lit](https://github.com/se7enxweb/exponentialcms-lit).
- **Ember**: Ember integration for the Exponential CMS: plain-function template helpers for rich text and images, a deduplicating, tag-invalidated store for route model hooks, and live invalidation over subscriptions. `npm install @exponentialcms/ember` from [npm](https://www.npmjs.com/package/@exponentialcms/ember), source [exponentialcms-ember](https://github.com/se7enxweb/exponentialcms-ember).
- **Gatsby**: Gatsby 5 source plugin for the Exponential CMS: ExponentialContent nodes from a cursor walk that deletes nothing when it fails, explicit base types, and incremental builds through the plugin cache. `npm install @exponentialcms/gatsby` from [npm](https://www.npmjs.com/package/@exponentialcms/gatsby), source [exponentialcms-gatsby](https://github.com/se7enxweb/exponentialcms-gatsby).
- **Eleventy**: Eleventy 3 integration for the Exponential CMS: rich text and image filters, an async shortcode, global data, and collections for _data files built on a cursor walk that fails the build instead of publishing a partial site. `npm install @exponentialcms/eleventy` from [npm](https://www.npmjs.com/package/@exponentialcms/eleventy), source [exponentialcms-eleventy](https://github.com/se7enxweb/exponentialcms-eleventy).
- **Docusaurus**: Docusaurus 3 integration for the Exponential CMS: a plugin that loads content into global data, and an exporter that writes Markdown docs with escaped frontmatter and MDX-safe bodies, removing only files it wrote, after a complete walk. `npm install @exponentialcms/docusaurus` from [npm](https://www.npmjs.com/package/@exponentialcms/docusaurus), source [exponentialcms-docusaurus](https://github.com/se7enxweb/exponentialcms-docusaurus).
- **VitePress**: VitePress integration for the Exponential CMS: data loaders for *.data.ts files and dynamic route paths with rich text as Markdown that VitePress's Vue compiler cannot misread, built on a cursor walk that fails the build when incomplete. `npm install @exponentialcms/vitepress` from [npm](https://www.npmjs.com/package/@exponentialcms/vitepress), source [exponentialcms-vitepress](https://github.com/se7enxweb/exponentialcms-vitepress).
- **Deno Fresh**: Fresh 2 (Deno) integration for the Exponential CMS: a middleware with a query function on ctx.state that tags responses with the purge tags of every answer, the webhook handler and the draft preview handlers. `npm install @exponentialcms/deno-fresh` from [npm](https://www.npmjs.com/package/@exponentialcms/deno-fresh), source [exponentialcms-deno-fresh](https://github.com/se7enxweb/exponentialcms-deno-fresh).
- **Web components**: Framework-free custom elements for the Exponential CMS: <exp-node> fills a template with the text of a node, <exp-richtext> renders rich text safely and <exp-image> renders an image alias. `npm install @exponentialcms/web-components` from [npm](https://www.npmjs.com/package/@exponentialcms/web-components), source [exponentialcms-web-components](https://github.com/se7enxweb/exponentialcms-web-components).
- **Expo and React Native**: Expo and React Native bindings for the Exponential CMS: native rich text, image sources and secure-store auth. `npm install @exponentialcms/expo` from [npm](https://www.npmjs.com/package/@exponentialcms/expo), source [exponentialcms-expo](https://github.com/se7enxweb/exponentialcms-expo).
- **Electron**: Electron integration for the Exponential CMS: the client and its API key stay in the main process, renderers run named operations of an allow-list over IPC, and the key is stored encrypted with safeStorage. `npm install @exponentialcms/electron` from [npm](https://www.npmjs.com/package/@exponentialcms/electron), source [exponentialcms-electron](https://github.com/se7enxweb/exponentialcms-electron).
- **Tauri**: Tauri integration for the Exponential CMS: the web view's client sends requests through a Tauri command that adds the API key from the OS keyring on the Rust side, so the key never reaches the web view. `npm install @exponentialcms/tauri` from [npm](https://www.npmjs.com/package/@exponentialcms/tauri), source [exponentialcms-tauri](https://github.com/se7enxweb/exponentialcms-tauri).
- **Edge runtimes**: Edge runtime integration for the Exponential CMS (Cloudflare Workers, Vercel and Netlify edge functions, Deno Deploy): the webhook fetch handler, query answers cached in the Cache API by purge tag, and tag purges for Cloudflare and Netlify. `npm install @exponentialcms/edge` from [npm](https://www.npmjs.com/package/@exponentialcms/edge), source [exponentialcms-edge](https://github.com/se7enxweb/exponentialcms-edge).
- **Node servers**: Node server integration for the Exponential CMS: the webhook route that drops cached pages on content changes, draft previews and CDN cache tags for Express, Fastify, Hono and NestJS, on shared raw-body and Web Request helpers. `npm install @exponentialcms/node` from [npm](https://www.npmjs.com/package/@exponentialcms/node), source [exponentialcms-node](https://github.com/se7enxweb/exponentialcms-node).

### Libraries and tooling

- **GraphQL client**: Typed, dependency-free TypeScript client for the Exponential CMS GraphQL API. `npm install @exponentialcms/client` from [npm](https://www.npmjs.com/package/@exponentialcms/client), source [exponentialcms-client](https://github.com/se7enxweb/exponentialcms-client).
- **Feature-set API client**: The typed client of the Exponential feature sets, generated from the kernel's reference OpenAPI document. `npm install @exponentialcms/api` from [npm](https://www.npmjs.com/package/@exponentialcms/api), source [exponentialcms-api](https://github.com/se7enxweb/exponentialcms-api).
- **Code generator**: TypeScript types for the content classes of an Exponential CMS siteaccess. `npm install @exponentialcms/codegen` from [npm](https://www.npmjs.com/package/@exponentialcms/codegen), source [exponentialcms-codegen](https://github.com/se7enxweb/exponentialcms-codegen).
- **Field types**: Field value types and mutation value formats of the Exponential CMS GraphQL API. `npm install @exponentialcms/datatypes` from [npm](https://www.npmjs.com/package/@exponentialcms/datatypes), source [exponentialcms-datatypes](https://github.com/se7enxweb/exponentialcms-datatypes).
- **Query builder**: A typed query builder for the Exponential CMS GraphQL API. `npm install @exponentialcms/query` from [npm](https://www.npmjs.com/package/@exponentialcms/query), source [exponentialcms-query](https://github.com/se7enxweb/exponentialcms-query).
- **Mutations**: Typed mutations of the Exponential CMS GraphQL API. `npm install @exponentialcms/write` from [npm](https://www.npmjs.com/package/@exponentialcms/write), source [exponentialcms-write](https://github.com/se7enxweb/exponentialcms-write).
- **Rich text**: The rich text of the Exponential CMS as a typed tree, rendered to HTML, text or Markdown. `npm install @exponentialcms/richtext` from [npm](https://www.npmjs.com/package/@exponentialcms/richtext), source [exponentialcms-richtext](https://github.com/se7enxweb/exponentialcms-richtext).
- **Forms**: Forms of an Exponential site (information collection) for any front end: per-class form definitions, Zod and Valibot schemas generated from the content classes, validation by the kernel's own rules, submit with typed errors, a honeypot and idempotency keys, and adapters for React, Vue, Solid and Qwik. `npm install @exponentialcms/forms` from [npm](https://www.npmjs.com/package/@exponentialcms/forms), source [exponentialcms-forms](https://github.com/se7enxweb/exponentialcms-forms).
- **Sign-in (OAuth and OpenID Connect)** (this repo): Sign users of an Exponential site, or any OpenID Connect provider, into apps: authorization code with PKCE where the site's own web form does login and two-step sign-in, single-flight token refresh, a browser redirect flow, a back end for front end with an encrypted HttpOnly cookie, and id_token validation with JWKS. `npm install @exponentialcms/auth` from [npm](https://www.npmjs.com/package/@exponentialcms/auth), source [exponentialcms-auth](https://github.com/se7enxweb/exponentialcms-auth).
- **Live updates**: Live updates for front ends of an Exponential site: one shared SSE or WebSocket connection per tab or per browser, resumed with Last-Event-ID, and cache-tag invalidation that refetches exactly the queries an event made stale, with adapters for React, Vue, TanStack Query, SWR, Next.js, Nuxt and SvelteKit and a server relay for back ends fo. `npm install @exponentialcms/realtime` from [npm](https://www.npmjs.com/package/@exponentialcms/realtime), source [exponentialcms-realtime](https://github.com/se7enxweb/exponentialcms-realtime).
- **Commerce**: The shop of an Exponential site for any front end: exact money with the kernel's rounding, VAT per country, prices of ezprice and ezmultiprice fields, a basket, checkout, order and business-customer client over the proposed shop API, a back end for front end that keeps the basket token on the server and never trusts client totals, and Rea. `npm install @exponentialcms/commerce` from [npm](https://www.npmjs.com/package/@exponentialcms/commerce), source [exponentialcms-commerce](https://github.com/se7enxweb/exponentialcms-commerce).
- **Exponential Layouts**: Exponential Layouts (the page builder of the Exponential CMS) in React, Vue, Svelte and Astro: a typed layout, zone and block model, a block registry, zone linking and cache tags; and a click-to-edit overlay that writes drafts, updates the preview over postMessage without a reload, and publishes with a separate Publish button. `npm install @exponentialcms/layouts` from [npm](https://www.npmjs.com/package/@exponentialcms/layouts), source [exponentialcms-layouts](https://github.com/se7enxweb/exponentialcms-layouts).
- **Mock API**: An in-memory mock of Exponential's GraphQL API for unit and end-to-end tests: real GraphQL execution against the site's schema, fixture and generated content, mutations, cache tags, persisted queries, keys, faults, subscriptions and signed webhooks, with a fetch and an HTTP server. `npm install @exponentialcms/mock` from [npm](https://www.npmjs.com/package/@exponentialcms/mock), source [exponentialcms-mock](https://github.com/se7enxweb/exponentialcms-mock).
- **Developer tools**: Developer tools for the Exponential CMS TypeScript SDK, without a browser extension: a client middleware that records each request (cache tags, schema hash, request id, cache state, rate limit, error codes), an overlay element for development, and the exponential-devtools command line. `npm install @exponentialcms/devtools` from [npm](https://www.npmjs.com/package/@exponentialcms/devtools), source [exponentialcms-devtools](https://github.com/se7enxweb/exponentialcms-devtools).
- **AI agent tools**: Typed tools for AI agents on the Exponential CMS: read tools, Exponential Tron's tools and their types, adapters for the Vercel AI SDK, LangChain.js and Mastra. `npm install @exponentialcms/ai-tools` from [npm](https://www.npmjs.com/package/@exponentialcms/ai-tools), source [exponentialcms-ai-tools](https://github.com/se7enxweb/exponentialcms-ai-tools).
- **Shared CI**: the shared CI of the @exponentialcms TypeScript packages: the reusable package workflow, the cross-repository version and type sync check, and the internal pin updates, source [exponentialcms-ci](https://github.com/se7enxweb/exponentialcms-ci).

### Tools

- **Command line and shells**: `exp`, the content tree as a file system, with an interactive shell and completion for bash, zsh and fish. `pipx install exponentialcms-cli` from [PyPI](https://pypi.org/project/exponentialcms-cli/), source [exponentialcms-cli](https://github.com/se7enxweb/exponentialcms-cli).
- **DuckDB extension**: table functions exp_children, exp_search, exp_content, exp_resolve and exp_classes, with filter pushdown, paging and secrets. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-duckdb/releases), source [exponentialcms-duckdb](https://github.com/se7enxweb/exponentialcms-duckdb).
- **PostgreSQL foreign data wrapper**: foreign tables exp_locations, exp_content and exp_search, IMPORT FOREIGN SCHEMA per content class, qual and LIMIT pushdown. From [GitHub releases](https://github.com/se7enxweb/exponentialcms-pg-fdw/releases), source [exponentialcms-pg-fdw](https://github.com/se7enxweb/exponentialcms-pg-fdw).
- **Exponential Edge (Swift web front end)**: a Vapor server in front of one Exponential installation or a cluster: SSR with Leaf, static pages renewed by the publish webhook, API and GraphQL routes, image aliases, preview, Valkey/Redis cache, failover between backend nodes. `docker pull ghcr.io/se7enxweb/exponential-edge:0.1.0` from [GitHub Container Registry](https://github.com/se7enxweb/exponential-edge/pkgs/container/exponential-edge), source [exponential-edge](https://github.com/se7enxweb/exponential-edge).
- **The Exponential app**: read, edit and administer any Exponential site; eight apps from one specification: Flutter, the web (PWA), SwiftUI, WinUI 3, Qt for KDE, GTK for GNOME, Jetpack Compose and Haiku. From [GitHub releases](https://github.com/se7enxweb/exponential-app/releases), source [exponential-app](https://github.com/se7enxweb/exponential-app).
- **fork-exponential**: forks the official Exponential repositories into a GitHub organization or user account, keeps the forks in sync and reports how far each is ahead or behind; a PHP 8.0 to 8.6 command line tool. From [Packagist](https://packagist.org/packages/se7enxweb/fork-exponential), source [fork-exponential](https://github.com/se7enxweb/fork-exponential).

<img referrerpolicy="no-referrer-when-downgrade" src="https://static.scarf.sh/a.png?x-pxid=869297bb-1dda-405a-a9e2-5536a4422dde" alt="" />

## License

Available under the MIT License, the GNU Lesser General Public License v2.1 or later, or the GNU General Public
License v2.0 or later, at your choice: `MIT OR LGPL-2.1-or-later OR GPL-2.0-or-later`.

Copyright (c) 2026 7x (se7enx.com); Copyright (C) Exponential Foundation and 7x. See [LICENSING.md](LICENSING.md)
and the license texts [LICENSE-MIT](LICENSE-MIT), [LICENSE-LGPL-2.1-or-later](LICENSE-LGPL-2.1-or-later) and
[LICENSE-GPL-2.0-or-later](LICENSE-GPL-2.0-or-later).
