/**
 * Authenticated scanning: log in and keep the session so checks reach logged-in
 * surface. The HTTP client's cookie jar does the session persistence; this just
 * performs the login request and verifies it worked.
 */
import type { HttpClient } from '../core/http-client.js';
import { logger } from '../util/logger.js';

export interface LoginSpec {
  url: string;
  method: string;
  type: 'form' | 'json';
  data: string;
  username: string;
  password: string;
  verifyUrl?: string;
  successMatch?: string;
  failureMatch?: string;
  protectedUrl?: string;
}

export interface LoginResult {
  ok: boolean;
  detail: string;
}

function renderBody(spec: LoginSpec): { body: string; contentType: string } {
  const body = spec.data
    .replace(/\{username\}/g, encodeForType(spec.type, spec.username))
    .replace(/\{password\}/g, encodeForType(spec.type, spec.password));
  return {
    body,
    contentType: spec.type === 'json' ? 'application/json' : 'application/x-www-form-urlencoded',
  };
}

function encodeForType(type: 'form' | 'json', value: string): string {
  if (type === 'json') return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return encodeURIComponent(value);
}

/** Perform the login and verify it. Cookies are captured by the client's jar. */
export async function login(http: HttpClient, spec: LoginSpec): Promise<LoginResult> {
  const { body, contentType } = renderBody(spec);
  const res = await http.fetch(spec.url, {
    method: spec.method,
    headers: { 'content-type': contentType },
    body,
  });

  const cookies = http.jar.names(spec.url);
  if (res.status === 0) return { ok: false, detail: `login request failed (${res.statusText})` };

  // Verify against a protected/verify page when provided, else trust the cookie.
  const verifyUrl = spec.verifyUrl ?? spec.protectedUrl;
  if (verifyUrl) {
    const v = await http.fetch(verifyUrl);
    const body = v.body;
    if (spec.failureMatch && new RegExp(spec.failureMatch, 'i').test(body)) {
      return { ok: false, detail: `failureMatch "${spec.failureMatch}" present on verify page` };
    }
    if (spec.successMatch) {
      const ok = new RegExp(spec.successMatch, 'i').test(body);
      return { ok, detail: ok ? `verified via successMatch; cookies: ${cookies.join(', ') || 'none'}` : `successMatch "${spec.successMatch}" not found` };
    }
    // No explicit matcher: logged-in if the protected page is 200 and not a login redirect.
    const ok = v.status === 200 && !/login|sign ?in|unauthorized/i.test(body.slice(0, 500));
    return { ok, detail: ok ? `protected page reachable; cookies: ${cookies.join(', ') || 'none'}` : `protected page returned ${v.status}` };
  }

  const ok = cookies.length > 0;
  return { ok, detail: ok ? `session cookie set: ${cookies.join(', ')}` : 'no session cookie set after login' };
}

/** Authenticate and log the outcome; returns whether a session is established. */
export async function authenticate(http: HttpClient, spec: LoginSpec): Promise<boolean> {
  logger.info(`Authenticating as "${spec.username}" at ${spec.url} ...`);
  const result = await login(http, spec);
  if (result.ok) logger.success(`Authenticated: ${result.detail}`);
  else logger.warn(`Authentication failed: ${result.detail} — continuing unauthenticated`);
  return result.ok;
}
