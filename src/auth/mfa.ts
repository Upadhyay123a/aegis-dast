/**
 * Two-factor / MFA bypass testing.
 *
 * Runs after the first (password) factor has established a session. Tests the
 * ways modern 2FA is commonly defeated — all non-destructive:
 *  1. Forced browsing: is the 2FA-gated resource reachable without completing 2FA?
 *  2. Weak / default OTP: do trivial codes (000000, 123456, …) succeed?
 *  3. Missing rate limiting: can OTPs be brute-forced without any lockout?
 */
import type { HttpClient } from '../core/http-client.js';
import { makeFinding } from '../checks/context.js';
import type { Finding } from '../types.js';
import { truncate } from '../util/text.js';

export interface MfaSpec {
  protectedUrl: string;
  otpUrl?: string;
  otpData?: string;
  otpType: 'form' | 'json';
  successMatch?: string;
}

const PROMPT_MARKERS = /one[- ]?time|two[- ]?factor|\b2fa\b|otp|verify|enter code|authentication code|verification code|sign ?in|log ?in/i;
const LOCKOUT_MARKERS = /too many|locked|blocked|rate.?limit|slow down|try again later/i;
const TRIVIAL_OTPS = ['000000', '123456', '111111', '654321', '000001', '123123', '111111', '202020'];

function looksAuthenticated(body: string, spec: MfaSpec): boolean {
  if (spec.successMatch) return new RegExp(spec.successMatch, 'i').test(body);
  // Heuristic: the protected content is shown and it is not a 2FA/login prompt.
  return body.length > 0 && !PROMPT_MARKERS.test(body.slice(0, 600));
}

async function submitOtp(http: HttpClient, spec: MfaSpec, code: string) {
  const body = (spec.otpData ?? 'otp={otp}').replace(/\{otp\}/g, code);
  return http.fetch(spec.otpUrl!, {
    method: 'POST',
    headers: { 'content-type': spec.otpType === 'json' ? 'application/json' : 'application/x-www-form-urlencoded' },
    body,
  });
}

export async function runMfaChecks(http: HttpClient, spec: MfaSpec): Promise<Finding[]> {
  const findings: Finding[] = [];

  // 1) Forced browsing: reach the gated resource with only the first factor.
  const forced = await http.fetch(spec.protectedUrl);
  const forcedBypass = forced.status === 200 && looksAuthenticated(forced.body, spec);
  if (forcedBypass) {
    findings.push(
      makeFinding({
        ruleId: 'mfa-bypass',
        title: '2FA bypass via forced browsing (second factor not enforced)',
        severity: 'critical',
        confidence: 'firm',
        kind: 'active',
        description:
          `After only the password step, ${spec.protectedUrl} returned the protected content without ever completing ` +
          '2FA. The second factor is enforced in the UI flow but not server-side, so it can be skipped entirely.',
        remediation:
          'Enforce 2FA server-side: mark the session as "pending 2FA" after the password step and reject every ' +
          'protected request until the second factor is verified.',
        references: ['CWE-287', 'CWE-306', 'A07:2021-Identification and Authentication Failures'],
        evidence: { url: spec.protectedUrl, method: 'GET', responseStatus: forced.status, snippet: truncate(forced.body.replace(/\s+/g, ' '), 140) },
      }),
    );
  }

  // 2 & 3) OTP weak-code and rate-limiting tests.
  if (spec.otpUrl && spec.otpData) {
    // Weak/default codes — skip if forced browsing already bypassed 2FA (we
    // couldn't attribute a "success" to the code itself in that case).
    for (const code of forcedBypass ? [] : TRIVIAL_OTPS) {
      const res = await submitOtp(http, spec, code);
      if (res.status === 0) continue;
      const after = await http.fetch(spec.protectedUrl);
      if (looksAuthenticated(after.body, spec) && !PROMPT_MARKERS.test(after.body.slice(0, 600))) {
        findings.push(
          makeFinding({
            ruleId: 'mfa-bypass',
            title: `Weak/default OTP accepted (${code})`,
            severity: 'critical',
            confidence: 'firm',
            kind: 'active',
            description: `The OTP endpoint accepted the trivial code "${code}", granting full access. Predictable codes make 2FA worthless.`,
            remediation: 'Use cryptographically random, single-use, short-lived OTPs; never ship default/static codes.',
            references: ['CWE-1392', 'CWE-287'],
            evidence: { url: spec.otpUrl, method: 'POST', payload: code, responseStatus: res.status, snippet: truncate(after.body.replace(/\s+/g, ' '), 120) },
          }),
        );
        return findings; // already fully bypassed
      }
    }

    // Rate limiting: many wrong codes without a lockout.
    let blocked = false;
    const attempts = 15;
    for (let i = 0; i < attempts; i++) {
      const code = String(100000 + Math.floor(Math.random() * 899999));
      const res = await submitOtp(http, spec, code);
      if (res.status === 429 || LOCKOUT_MARKERS.test(res.body)) {
        blocked = true;
        break;
      }
    }
    if (!blocked) {
      findings.push(
        makeFinding({
          ruleId: 'mfa-bypass',
          title: 'OTP endpoint has no rate limiting (brute-forceable 2FA)',
          severity: 'high',
          confidence: 'firm',
          kind: 'active',
          description: `Submitted ${attempts} wrong OTPs with no lockout or throttling, so a 6-digit code can be brute-forced (1,000,000 guesses).`,
          remediation: 'Rate-limit and lock the OTP endpoint after a few failures, expire codes quickly, and alert on repeated failures.',
          references: ['CWE-307', 'CWE-287', 'A07:2021-Identification and Authentication Failures'],
          evidence: { url: spec.otpUrl, method: 'POST', responseStatus: 200, snippet: `${attempts} wrong codes accepted without lockout` },
        }),
      );
    }
  }

  return findings;
}
