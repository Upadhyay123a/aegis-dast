import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import { startComplexApp } from './fixtures/complex-app.js';
import { scan } from '../src/index.js';

let server: Server;
let base: string;

beforeAll(async () => {
  const s = await startComplexApp(0);
  server = s.server;
  base = s.url;
});
afterAll(() => server.close());

function authedScan(extra: Record<string, unknown> = {}) {
  return scan({
    target: base,
    scope: ['127.0.0.1'],
    ai: 'none',
    active: true,
    authorized: true,
    login: {
      url: `${base}/login`,
      data: 'user={username}&pass={password}',
      username: 'alice',
      password: 'alicepw',
      verifyUrl: `${base}/dashboard`,
      successMatch: 'logged in as',
    },
    ...extra,
  });
}

describe('authenticated scanning + access control + IDOR + 2FA bypass', () => {
  it('reaches logged-in surface and finds broken access control', async () => {
    const result = await authedScan();
    const rules = new Set(result.findings.map((f) => f.ruleId));
    expect(rules.has('access-control')).toBe(true);
    const ac = result.findings.find((f) => f.ruleId === 'access-control');
    expect(ac!.evidence.url).toContain('/secret-report');
  });

  it('detects IDOR by tampering the account id', async () => {
    const result = await authedScan();
    const idor = result.findings.find((f) => f.ruleId === 'idor');
    expect(idor).toBeTruthy();
    expect(idor!.evidence.param).toBe('id');
    expect(idor!.evidence.snippet).toMatch(/1002|bob/);
  });

  it('finds 2FA forced-browse bypass and missing OTP rate limiting', async () => {
    const result = await authedScan({
      mfa: {
        protectedUrl: `${base}/dashboard`,
        otpUrl: `${base}/verify-2fa`,
        otpData: 'otp={otp}',
        successMatch: 'logged in as',
      },
    });
    const mfa = result.findings.filter((f) => f.ruleId === 'mfa-bypass');
    const titles = mfa.map((f) => f.title).join(' | ');
    expect(mfa.length).toBeGreaterThanOrEqual(2);
    expect(titles).toMatch(/forced browsing/i);
    expect(titles).toMatch(/rate limiting/i);
  });

  it('does not run access-control/idor without a login (no false positives unauth)', async () => {
    const result = await scan({ target: base, scope: ['127.0.0.1'], ai: 'none', active: true, authorized: true });
    const rules = new Set(result.findings.map((f) => f.ruleId));
    expect(rules.has('access-control')).toBe(false);
    expect(rules.has('idor')).toBe(false);
  });
});
