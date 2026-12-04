/**
 * A fake of Exponential's OAuth layer as 6.0.15 has it (oauth/authorize, POST /api/auth/v1/oauth/token with
 * plain-text errors, no token_type, rotating refresh tokens, PKCE required for public clients), with an optional
 * OpenID Connect mode (discovery, JWKS, id_token with nonce, revocation, userinfo) that stands for the proposed
 * kernel pieces and for external providers. The user is taken as signed in and consenting: what the site's web
 * form (login, 2FA) does is outside the SDK.
 */

import type { MockServer } from '@exponentialcms/mock';
import { base64UrlEncode, sha256 } from '../../src/crypto.js';
import { createSigner, type Signer } from './jwt.js';

/** The token endpoint's answers of Exponential 6.0.15, byte for byte as the kernel writes them. */
export const KERNEL_ANSWERS = {
  /** ezpOauthInvalidRequestException("Specified refresh-token does not exist."): ezpRestOauthErrorStatus, body = message. */
  unknownRefreshToken: (): Response => new Response('Specified refresh-token does not exist.', { status: 400 }),
  /** ezpOauthInvalidTokenException: ezpOauthRequired, 401, JSON body and a WWW-Authenticate challenge. */
  unknownCode: (): Response =>
    new Response('{"error":"invalid_token","error_description":"Specified authorization code does not exist."}', {
      status: 401,
      headers: {
        'Content-Type': 'application/json; charset=UTF-8',
        'WWW-Authenticate': "OAuth realm='Exponential REST', error='invalid_token', error_description='Specified authorization code does not exist.'",
      },
    }),
  /** ezpOauthExpiredTokenException. */
  expiredCode: (): Response =>
    new Response('{"error":"expired_token","error_description":"Authorization code expired on 2026-12-04 10:00:00"}', {
      status: 401,
      headers: { 'Content-Type': 'application/json; charset=UTF-8', 'WWW-Authenticate': "OAuth realm='Exponential REST', error='expired_token'" },
    }),
  /** invalidGrant(): "invalid_grant: <reason>". */
  invalidGrant: (reason: string): Response => new Response(`invalid_grant: ${reason}`, { status: 400 }),
  /** INVALID_CLIENT as the message of ezpOauthInvalidRequestException. */
  invalidClient: (): Response => new Response('invalid_client', { status: 400 }),
};

export interface FakeClient {
  clientId: string;
  secret?: string;
  redirectUris: string[];
}

export interface FakeProviderOptions {
  origin?: string;
  clients: FakeClient[];
  userId?: number;
  tokenTtl?: number;
  oidc?: boolean;
  now?: () => number;
  mock?: MockServer;
}

interface Grant {
  clientId: string;
  userId: number;
  challenge?: string;
  redirectUri: string;
  nonce?: string;
  scope?: string;
  expiresAt?: number;
}

export interface RecordedCall {
  method: string;
  path: string;
  form?: Record<string, string>;
}

export class FakeProvider {
  readonly origin: string;
  readonly calls: RecordedCall[] = [];
  readonly codes = new Map<string, Grant>();
  readonly refreshTokens = new Map<string, Grant & { access: string }>();
  readonly accessTokens = new Set<string>();
  readonly revoked: string[] = [];
  signer: Signer | undefined;
  tokenDelayMs = 0;
  /** The next token answer is replaced by this (status, body). */
  nextTokenAnswer: { status: number; body: string } | undefined;
  /** Tamper with the next id_token's claims. */
  claimOverrides: Record<string, unknown> = {};
  private readonly options: FakeProviderOptions;
  private counter = 0;

  constructor(options: FakeProviderOptions) {
    this.options = options;
    this.origin = options.origin ?? 'https://cms.example.com';
  }

  async init(): Promise<this> {
    if (this.options.oidc) this.signer = await createSigner('RS256', 'k1');
    return this;
  }

  private now(): number {
    return (this.options.now ?? Date.now)();
  }

  private token(prefix: string): string {
    this.counter += 1;
    return `${prefix}${this.counter}x${Math.random().toString(36).slice(2, 12)}`;
  }

  get tokenRequests(): RecordedCall[] {
    return this.calls.filter((c) => c.path === '/api/auth/v1/oauth/token');
  }

  readonly fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(request.url);
    if (url.origin !== this.origin) throw new TypeError(`fetch failed: unknown host ${url.origin}`);
    const call: RecordedCall = { method: request.method, path: url.pathname };
    if (request.method === 'POST' && (request.headers.get('content-type') ?? '').includes('application/x-www-form-urlencoded')) {
      call.form = Object.fromEntries(new URLSearchParams(await request.clone().text()));
    }
    this.calls.push(call);
    if (url.pathname.endsWith('/api/graphql') && this.options.mock) return this.options.mock.fetch(request);
    if (/^(\/[A-Za-z0-9_-]+)?\/oauth\/authorize$/.test(url.pathname) && request.method === 'GET') return this.authorize(url);
    if (url.pathname === '/api/auth/v1/oauth/token' && request.method === 'POST') return this.tokenEndpoint(call.form ?? {});
    if (this.options.oidc) {
      if (url.pathname === '/.well-known/openid-configuration') return this.json(200, this.metadata());
      if (url.pathname === '/api/auth/v1/oauth/jwks') return this.json(200, { keys: this.signer ? [this.signer.jwk] : [] });
      if (url.pathname === '/api/auth/v1/oauth/revoke' && request.method === 'POST') {
        const token = call.form?.['token'] ?? '';
        this.revoked.push(token);
        this.refreshTokens.delete(token);
        this.accessTokens.delete(token);
        return new Response(null, { status: 200 });
      }
      if (url.pathname === '/api/auth/v1/oauth/userinfo') {
        const auth = request.headers.get('authorization') ?? '';
        const token = /^Bearer (.+)$/.exec(auth)?.[1];
        if (!token || !this.accessTokens.has(token)) return new Response('', { status: 401 });
        return this.json(200, { sub: String(this.options.userId ?? 14), name: 'Administrator User' });
      }
    }
    return new Response('Not found', { status: 404 });
  };

  metadata(): Record<string, unknown> {
    return {
      issuer: this.origin,
      authorization_endpoint: `${this.origin}/oauth/authorize`,
      token_endpoint: `${this.origin}/api/auth/v1/oauth/token`,
      jwks_uri: `${this.origin}/api/auth/v1/oauth/jwks`,
      userinfo_endpoint: `${this.origin}/api/auth/v1/oauth/userinfo`,
      revocation_endpoint: `${this.origin}/api/auth/v1/oauth/revoke`,
      end_session_endpoint: `${this.origin}/user/logout`,
      scopes_supported: ['openid', 'profile'],
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      id_token_signing_alg_values_supported: ['RS256'],
      prompt_values_supported: ['login', 'none'],
    };
  }

  private json(status: number, body: unknown): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  }

  private plain(status: number, body: string): Response {
    return new Response(body, { status, headers: { 'Content-Type': 'text/plain' } });
  }

  private authorize(url: URL): Response {
    const p = url.searchParams;
    const client = this.options.clients.find((c) => c.clientId === p.get('client_id'));
    const redirectUri = p.get('redirect_uri') ?? '';
    // as the kernel: no redirect before the end point is known to be the client's
    if (!client || !client.redirectUris.includes(redirectUri)) return new Response(null, { status: 400 });
    const back = (params: Record<string, string>): Response => {
      const target = new URL(redirectUri);
      for (const [k, v] of Object.entries(params)) target.searchParams.set(k, v);
      const state = p.get('state');
      if (state !== null) target.searchParams.set('state', state);
      return new Response(null, { status: 302, headers: { Location: target.toString() } });
    };
    if (p.get('response_type') !== 'code') return back({ error: 'unsupported_response_type' });
    const challenge = p.get('code_challenge');
    const method = p.get('code_challenge_method');
    if (challenge !== null && method !== 'S256') return back({ error: 'invalid_request', error_description: 'code_challenge_method' });
    if (challenge === null && !client.secret) return back({ error: 'invalid_request', error_description: 'code_challenge required' });
    const code = this.token('code');
    const grant: Grant = { clientId: client.clientId, userId: this.options.userId ?? 14, redirectUri };
    if (challenge !== null) grant.challenge = challenge;
    const nonce = p.get('nonce');
    if (nonce !== null) grant.nonce = nonce;
    const scope = p.get('scope');
    if (scope !== null) grant.scope = scope;
    grant.expiresAt = this.now() + (this.options.tokenTtl ?? 3600) * 1000;
    this.codes.set(code, grant);
    return back({ code, expires_in: String(this.options.tokenTtl ?? 3600) });
  }

  private authenticate(form: Record<string, string>): FakeClient | undefined {
    const client = this.options.clients.find((c) => c.clientId === form['client_id']);
    if (!client) return undefined;
    if (client.secret !== undefined && form['client_secret'] !== client.secret) return undefined;
    return client;
  }

  private async tokenEndpoint(form: Record<string, string>): Promise<Response> {
    if (this.tokenDelayMs > 0) await new Promise((r) => setTimeout(r, this.tokenDelayMs));
    if (this.nextTokenAnswer) {
      const answer = this.nextTokenAnswer;
      this.nextTokenAnswer = undefined;
      return this.plain(answer.status, answer.body);
    }
    const missing = ['grant_type', 'client_id'].filter((n) => !(n in form));
    if (missing.length > 0) return this.plain(400, `Missing ${missing.join(', ')} parameter.`);
    const client = this.authenticate(form);
    if (!client) return KERNEL_ANSWERS.invalidClient();
    if (form['grant_type'] === 'authorization_code') {
      const grant = this.codes.get(form['code'] ?? '');
      this.codes.delete(form['code'] ?? '');
      // as ezpOauthUtility::doRefreshTokenWithAuthorizationCode: an unknown code is ezpOauthInvalidTokenException
      // (401 JSON invalid_token), a code of another client invalidGrant() (400 text), an expired one
      // ezpOauthExpiredTokenException (401 JSON expired_token)
      if (!grant) return KERNEL_ANSWERS.unknownCode();
      if (grant.clientId !== client.clientId) return this.plain(400, 'invalid_grant: Specified authorization code does not exist.');
      if (grant.expiresAt !== undefined && grant.expiresAt < this.now()) return KERNEL_ANSWERS.expiredCode();
      if (grant.redirectUri !== form['redirect_uri']) return this.plain(400, 'invalid_request');
      if (grant.challenge !== undefined) {
        const verifier = form['code_verifier'] ?? '';
        const computed = base64UrlEncode(await sha256(verifier));
        if (computed !== grant.challenge) return this.plain(400, 'invalid_grant: code_verifier does not match');
      }
      return this.issue(grant);
    }
    if (form['grant_type'] === 'refresh_token') {
      const old = this.refreshTokens.get(form['refresh_token'] ?? '');
      // as ezpOauthUtility::doRefreshToken: an unknown refresh token is ezpOauthInvalidRequestException (400, the
      // sentence as plain text), one of another client invalidGrant() (400 text)
      if (!old) return KERNEL_ANSWERS.unknownRefreshToken();
      if (old.clientId !== client.clientId) return this.plain(400, 'invalid_grant: Specified refresh-token does not exist.');
      this.refreshTokens.delete(form['refresh_token'] ?? '');
      this.accessTokens.delete(old.access);
      const grant: Grant = { clientId: old.clientId, userId: old.userId, redirectUri: old.redirectUri };
      return this.issue(grant, false);
    }
    return this.plain(400, 'unsupported_grant_type');
  }

  private async issue(grant: Grant, withIdToken = true): Promise<Response> {
    const access = this.token('at');
    const refresh = this.token('rt');
    this.accessTokens.add(access);
    this.refreshTokens.set(refresh, { ...grant, access });
    this.options.mock?.addKey({ key: access, scopes: ['graphql:read', 'graphql:write'], userId: grant.userId });
    const body: Record<string, unknown> = { access_token: access, refresh_token: refresh, expires_in: this.options.tokenTtl ?? 3600 };
    if (this.options.oidc) {
      body['token_type'] = 'Bearer';
      if (withIdToken && this.signer && (grant.scope ?? '').split(' ').includes('openid')) {
        const iat = Math.floor(this.now() / 1000);
        const claims: Record<string, unknown> = { iss: this.origin, sub: String(grant.userId), aud: grant.clientId, iat, exp: iat + 300, auth_time: iat, amr: ['pwd', 'otp'] };
        if (grant.nonce !== undefined) claims['nonce'] = grant.nonce;
        body['id_token'] = await this.signer.sign({ ...claims, ...this.claimOverrides });
        this.claimOverrides = {};
      }
    }
    return this.json(200, body);
  }

  /** Follows an authorization address like a browser whose user is signed in and consents; returns the callback address. */
  async authorizeUrl(url: string): Promise<string> {
    const response = await this.fetch(url);
    const location = response.headers.get('location');
    if (response.status !== 302 || !location) throw new Error(`authorize answered ${response.status}`);
    return location;
  }
}

export async function fakeProvider(options: FakeProviderOptions): Promise<FakeProvider> {
  return new FakeProvider(options).init();
}
