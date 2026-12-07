// Ambient names the documentation's code blocks may use without setting them up first (scripts/check-doc-blocks.mjs
// type-checks every block with this file). Each stands for something your own application has.
import type { ExponentialClient } from '@exponentialcms/client';
import type { AuthorizationServer, ClientConfig } from '@exponentialcms/auth';
import type { BrowserAuth } from '@exponentialcms/auth/browser';

declare global {
  /** The browser sign-in of a single-page app, as `createBrowserAuth({ server, client })` makes it. */
  const auth: BrowserAuth;
  /** The site's endpoints, as `exponentialServer('https://www.example.com', { siteaccess: 'site' })` makes them. */
  const server: AuthorizationServer;
  /** Your app as the site knows it (Setup > oAuth admin): `{ clientId, redirectUri }`. */
  const client: ClientConfig;
  /** A client of your site, as `createClient({ url, auth })` makes it. */
  const api: ExponentialClient;
  /** The Web Request a route of your framework received. */
  const request: Request;
}

export {};
