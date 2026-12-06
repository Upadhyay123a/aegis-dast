/**
 * Broken access control & IDOR — only meaningful during an authenticated scan.
 *
 * - access-control: re-requests an authenticated page WITHOUT the session; if a
 *   clearly logged-in page is still served, authentication is not enforced.
 * - idor: tampers numeric id-like parameters as the logged-in user; if a
 *   neighbouring id returns a different, valid resource, access to other users'
 *   objects is not authorized.
 */
import type { Check, CheckContext } from '../context.js';
import { makeFinding } from '../context.js';
import type { Finding, HttpExchange } from '../../types.js';
import { injectionPoints } from './inject.js';
import { truncate } from '../../util/text.js';

const AUTHED_MARKERS = /log\s?out|sign\s?out|my account|dashboard|logged in as|welcome back|balance|account number|my profile/i;
const ERROR_MARKERS = /not found|no such|forbidden|unauthori[sz]ed|access denied|error|invalid/i;
const ID_PARAM = /^(id|uid|user_?id|account_?id|acct|order_?id|doc_?id|file_?id|invoice|pid|record_?id|num|no)$/i;

function similarity(a: HttpExchange, b: HttpExchange): number {
  const la = a.body.length;
  const lb = b.body.length;
  const max = Math.max(la, lb);
  return max === 0 ? 1 : Math.min(la, lb) / max;
}

export const accessControlCheck: Check = {
  id: 'access-control',
  title: 'Broken access control',
  kind: 'active',
  description: 'Detects authenticated pages that are reachable without a session.',

  async run(ctx: CheckContext): Promise<Finding[]> {
    if (!ctx.config.login) return []; // needs an authenticated baseline
    const authed = ctx.baseline;
    if (authed.status !== 200 || !AUTHED_MARKERS.test(authed.body)) return [];

    const anon = await ctx.http.fetch(ctx.endpoint.url, { noCookies: true });
    if (anon.status === 200 && similarity(authed, anon) >= 0.9 && AUTHED_MARKERS.test(anon.body)) {
      return [
        makeFinding({
          ruleId: 'access-control',
          title: 'Broken access control — authenticated page served without a session',
          severity: 'high',
          confidence: 'firm',
          kind: 'active',
          description:
            `${ctx.endpoint.url} returns the same logged-in content with no session cookie, so the resource is not ` +
            'protected by authentication. Anyone can read it directly.',
          remediation:
            'Enforce server-side authentication and authorization on every sensitive endpoint, not just in the UI. ' +
            'Deny by default and verify the session on each request.',
          references: ['CWE-862', 'A01:2021-Broken Access Control'],
          evidence: { url: ctx.endpoint.url, method: 'GET', responseStatus: anon.status, snippet: truncate(anon.body.replace(/\s+/g, ' '), 140) },
        }),
      ];
    }
    return [];
  },
};

export const idorCheck: Check = {
  id: 'idor',
  title: 'Insecure direct object reference (IDOR)',
  kind: 'active',
  description: 'Tampers id-like parameters to reach other users’ objects.',

  async run(ctx: CheckContext): Promise<Finding[]> {
    if (!ctx.config.login) return [];
    const findings: Finding[] = [];

    for (const point of injectionPoints(ctx.endpoint)) {
      if (point.param.location !== 'query' || !ID_PARAM.test(point.param.name)) continue;
      const n = Number.parseInt(point.param.value, 10);
      if (!Number.isFinite(n)) continue;

      const original = await point.send(ctx.http, String(n));
      if (original.status !== 200 || !original.body) continue;

      for (const other of [n - 1, n + 1, n + 2]) {
        if (other < 0 || other === n) continue;
        const res = await point.send(ctx.http, String(other));
        if (res.status !== 200 || !res.body) continue;
        const differs = res.body !== original.body;
        const valid = !ERROR_MARKERS.test(res.body.slice(0, 200)) && res.body.length > 40;
        const structural = similarity(res, original) >= 0.5;
        if (differs && valid && structural) {
          const w = point.describe();
          findings.push(
            makeFinding({
              ruleId: 'idor',
              title: `Insecure direct object reference via "${w.param}"`,
              severity: 'high',
              confidence: 'tentative',
              kind: 'active',
              description:
                `Changing "${w.param}" from ${n} to ${other} returned a different, valid resource while logged in as ` +
                'one user, indicating missing per-object authorization (IDOR). Other users’ data is reachable.',
              remediation:
                'Enforce object-level authorization: check that the current user owns/may access the requested id on ' +
                'every request. Prefer unguessable identifiers and server-side scoping.',
              references: ['CWE-639', 'A01:2021-Broken Access Control', 'https://owasp.org/www-project-api-security/'],
              evidence: { url: w.url, method: w.method, param: w.param, payload: String(other), responseStatus: res.status, snippet: truncate(res.body.replace(/\s+/g, ' '), 140) },
            }),
          );
          break;
        }
      }
    }
    return findings;
  },
};
