/**
 * Errors of the package. Messages never contain a token, a code, a verifier or a secret: they are safe to log.
 */

/**
 * Why the package refused a step of a sign-in.
 *
 * @example
 * ```ts
 * import { AuthError, type AuthErrorCode } from '@exponentialcms/auth';
 *
 * function reason(error: unknown): AuthErrorCode | undefined {
 *   return error instanceof AuthError ? error.code : undefined;
 * }
 * ```
 */
export type AuthErrorCode =
  | 'state_mismatch'
  | 'missing_code'
  | 'missing_state'
  | 'transaction_expired'
  | 'login_required'
  | 'invalid_response'
  | 'invalid_config'
  | 'insecure_transport'
  | 'id_token_invalid'
  | 'discovery_invalid'
  | 'network';

/**
 * A step of the sign-in failed on this side (state mismatch, a callback without a code, a bad answer of the server,
 * an `id_token` that does not validate). `code` names the reason.
 *
 * @example
 * ```ts
 * import { AuthError } from '@exponentialcms/auth';
 *
 * try { await auth.handleRedirectCallback(); }
 * catch (error) { if (error instanceof AuthError && error.code === 'state_mismatch') showStartAgain(); }
 * declare function showStartAgain(): void;
 * ```
 */
export class AuthError extends Error {
  readonly code: AuthErrorCode;

  constructor(code: AuthErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AuthError';
    this.code = code;
  }
}

/**
 * The authorization server answered with an OAuth error (RFC 6749 sections 4.1.2.1 and 5.2): `error` is the code
 * (`access_denied`, `invalid_grant`, `invalid_client` ...), `description` the server's text when it sent one.
 * Exponential's token endpoint answers in plain text (`invalid_grant: Specified refresh-token has expired.`); both
 * forms are read.
 *
 * @example
 * ```ts
 * import { OAuthError } from '@exponentialcms/auth';
 *
 * try { await manager.refresh(); }
 * catch (error) { if (error instanceof OAuthError && error.error === 'invalid_grant') await auth.login(); }
 * declare const manager: { refresh(): Promise<unknown> };
 * declare const auth: { login(): Promise<void> };
 * ```
 */
export class OAuthError extends Error {
  readonly error: string;
  readonly description: string | undefined;
  readonly status: number | undefined;
  /**
   * The failure may go away by itself (`server_error`, `temporarily_unavailable`, HTTP 5xx, or an answer that is
   * not an OAuth answer at all, such as a proxy's HTML page): keep the tokens and try again later.
   */
  readonly transient: boolean;

  constructor(error: string, description?: string, status?: number, options: { transient?: boolean } = {}) {
    super(description ? `${error}: ${description}` : error);
    this.name = 'OAuthError';
    this.error = error;
    this.description = description;
    this.status = status;
    this.transient =
      options.transient ?? (error === 'server_error' || error === 'temporarily_unavailable' || (status !== undefined && status >= 500));
  }
}

const REFUSALS = new Set(['invalid_grant', 'invalid_client', 'unauthorized_client']);

/**
 * Whether an error means the server refused the grant for good (`invalid_grant`, `invalid_client`,
 * `unauthorized_client`, and not transient): only then are tokens or a session thrown away. Network errors, HTTP
 * 5xx, `server_error`, `temporarily_unavailable` and answers that are no OAuth answers keep them.
 *
 * @example
 * ```ts
 * import { isGrantRefused } from '@exponentialcms/auth';
 *
 * try { await manager.refresh(); }
 * catch (error) { if (isGrantRefused(error)) showSignIn(); else retryLater(); }
 * declare const manager: { refresh(): Promise<unknown> };
 * declare function showSignIn(): void;
 * declare function retryLater(): void;
 * ```
 */
export function isGrantRefused(error: unknown): boolean {
  return error instanceof OAuthError && !error.transient && REFUSALS.has(error.error);
}

/** Removes anything that looks like a credential from a text before it goes into an error message. */
export function scrub(text: string, secrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of secrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join('[redacted]');
  }
  return out
    .replace(/\b(access_token|refresh_token|id_token|code|code_verifier|client_secret|password)=[^&\s"]+/gi, '$1=[redacted]')
    .replace(/"(access_token|refresh_token|id_token|code_verifier|client_secret)"\s*:\s*"[^"]*"/gi, '"$1":"[redacted]"')
    .slice(0, 300);
}
