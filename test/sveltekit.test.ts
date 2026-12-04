import { test } from 'node:test';
import assert from 'node:assert/strict';
import { exponentialServer } from '../src/index.js';
import { createAuthHandlers } from '../src/server.js';
import { exponentialAuthHandle, type AuthLocals } from '../src/sveltekit.js';
import { fakeProvider } from './helpers/provider.js';

const APP = 'https://app.example.com';
const CLIENT = { clientId: 'bff', clientSecret: 'bff-client-secret', redirectUri: `${APP}/auth/callback` };

test('the SvelteKit hook serves /auth/*, fills locals and keeps signed-in pages out of shared caches', async () => {
  const provider = await fakeProvider({ clients: [{ clientId: 'bff', secret: 'bff-client-secret', redirectUris: [CLIENT.redirectUri] }] });
  const handlers = createAuthHandlers({ server: exponentialServer('https://cms.example.com'), client: CLIENT, secrets: ['a-cookie-secret-of-at-least-32-characters!!'], fetch: provider.fetch });
  const handle = exponentialAuthHandle(handlers);
  let resolved = 0;
  const resolve = (): Response => {
    resolved += 1;
    return new Response('page', { headers: { 'Cache-Control': 'public, max-age=60' } });
  };

  const login = await handle({ event: { request: new Request(`${APP}/auth/login?returnTo=/me`), locals: {} }, resolve });
  assert.equal(login.status, 302);
  assert.equal(resolved, 0);

  const anonLocals: Record<string, unknown> = {};
  const anon = await handle({ event: { request: new Request(`${APP}/`), locals: anonLocals }, resolve });
  assert.equal(anon.headers.get('cache-control'), 'public, max-age=60');
  assert.equal((anonLocals['auth'] as AuthLocals).authenticated, false);
  assert.deepEqual(await (anonLocals['auth'] as AuthLocals).auth.headers(), {});

  const tx = (login.headers.getSetCookie()[0] ?? '').split(';')[0] ?? '';
  const callbackUrl = await provider.authorizeUrl(login.headers.get('location') ?? '');
  const callback = await handle({ event: { request: new Request(callbackUrl, { headers: { Cookie: tx } }), locals: {} }, resolve });
  assert.equal(callback.headers.get('location'), '/me');
  const session = callback.headers.getSetCookie().find((c) => c.startsWith('__Host-exp-session=v1')) ?? '';

  const locals: Record<string, unknown> = {};
  const page = await handle({ event: { request: new Request(`${APP}/me`, { headers: { Cookie: session.split(';')[0] ?? '' } }), locals }, resolve });
  assert.equal(page.headers.get('cache-control'), 'private, no-store');
  const auth = locals['auth'] as AuthLocals;
  assert.equal(auth.authenticated, true);
  assert.match((await auth.auth.headers())['Authorization'] ?? '', /^Bearer at/);
});
