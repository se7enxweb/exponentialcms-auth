/**
 * @exponentialcms/auth/sveltekit: one `handle` hook that serves the sign-in routes and puts the session into
 * `event.locals`. Structural types only: the package does not import SvelteKit.
 */

import type { AuthStrategy } from '@exponentialcms/client';
import { withSession, type AuthHandlers } from './server.js';

/** The part of SvelteKit's RequestEvent the hook uses. */
export interface AuthHandleEventLike {
  request: Request;
  locals: object;
}

/** What the hook puts into `event.locals[localsKey]`. */
export interface AuthLocals {
  authenticated: boolean;
  /** The `sub` of the validated id_token, when the server sends one. */
  subject?: string;
  /** For `createClient({ auth })` in load functions and endpoints: the user's token, refreshed once after a 401. */
  auth: AuthStrategy;
}

/**
 * A SvelteKit handle hook: `/auth/*` goes to the handlers; every other request gets `event.locals.auth` and, for a
 * signed-in user, a private (never shared-cached) response with the refreshed session cookie.
 *
 * @example
 * ```ts
 * // src/hooks.server.ts
 * import { exponentialAuthHandle } from '@exponentialcms/auth/sveltekit';
 * import { auth } from '$lib/server/auth';
 *
 * export const handle = exponentialAuthHandle(auth);
 * ```
 */
export function exponentialAuthHandle<E extends AuthHandleEventLike>(
  handlers: Pick<AuthHandlers, 'handle' | 'clientAuth'>,
  options: { localsKey?: string } = {},
): (input: { event: E; resolve: (event: E) => Response | Promise<Response> }) => Promise<Response> {
  const key = options.localsKey ?? 'auth';
  return async ({ event, resolve }) => {
    const routed = await handlers.handle(event.request);
    if (routed) return routed;
    const session = await handlers.clientAuth(event.request);
    const locals: AuthLocals = { authenticated: session.authenticated, auth: session.auth };
    if (session.subject !== undefined) locals.subject = session.subject;
    (event.locals as Record<string, unknown>)[key] = locals;
    const response = await resolve(event);
    const cookies = session.cookies();
    if (!session.authenticated && cookies.length === 0) return response;
    return withSession(response, { authenticated: session.authenticated, setCookie: cookies });
  };
}
