/**
 * Admin / sensitive-surface discovery.
 *
 * Probes a curated list of admin panels, management consoles and exposed
 * developer tooling, and follows `Disallow` entries in robots.txt (which often
 * point straight at hidden admin areas). Runs once per origin with a soft-404
 * baseline to avoid noise.
 */
import type { Check, CheckContext } from '../context.js';
import { makeFinding } from '../context.js';
import type { Finding, Severity } from '../../types.js';
import { truncate } from '../../util/text.js';

function origin(url: string): string | undefined {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return undefined;
  }
}
function isRoot(url: string): boolean {
  try {
    return new URL(url).pathname === '/';
  } catch {
    return false;
  }
}

interface Target {
  path: string;
  name: string;
  sev: Severity;
  sig?: RegExp;
}

const TARGETS: Target[] = [
  // High-risk exposed tooling (unauthenticated access is dangerous).
  { path: '/actuator/env', name: 'Spring Boot Actuator env (secrets)', sev: 'critical', sig: /propertySources|activeProfiles|systemProperties/i },
  { path: '/actuator/heapdump', name: 'Spring Boot heap dump', sev: 'critical' },
  { path: '/actuator', name: 'Spring Boot Actuator', sev: 'high', sig: /_links|actuator|health/i },
  { path: '/phpmyadmin/', name: 'phpMyAdmin', sev: 'high', sig: /phpMyAdmin/i },
  { path: '/adminer.php', name: 'Adminer DB console', sev: 'high', sig: /Adminer|Login - Adminer/i },
  { path: '/h2-console/', name: 'H2 database console', sev: 'high', sig: /H2 Console|jdbc:h2/i },
  { path: '/jolokia/', name: 'Jolokia JMX', sev: 'high', sig: /"agent"|jolokia|"request"/i },
  { path: '/_profiler/', name: 'Symfony profiler', sev: 'high', sig: /Symfony Profiler/i },
  { path: '/swagger-ui/index.html', name: 'Swagger UI', sev: 'medium', sig: /swagger|openapi/i },
  { path: '/v3/api-docs', name: 'OpenAPI docs', sev: 'medium', sig: /"openapi"|"paths"/i },
  { path: '/metrics', name: 'Prometheus metrics', sev: 'medium', sig: /# HELP|# TYPE/i },
  { path: '/.well-known/security.txt', name: 'security.txt', sev: 'info' },
  // Admin panels (reachability is the signal; auth still required).
  { path: '/admin', name: 'Admin panel', sev: 'low' },
  { path: '/administrator/', name: 'Admin panel', sev: 'low' },
  { path: '/wp-admin/', name: 'WordPress admin', sev: 'low' },
  { path: '/wp-login.php', name: 'WordPress login', sev: 'low', sig: /wp-login|WordPress/i },
  { path: '/admin/login', name: 'Admin login', sev: 'low' },
  { path: '/manage', name: 'Management console', sev: 'low' },
  { path: '/dashboard', name: 'Dashboard', sev: 'low' },
];

export const adminDiscoveryCheck: Check = {
  id: 'admin-discovery',
  title: 'Admin / sensitive surface discovery',
  kind: 'active',
  description: 'Finds admin panels, exposed dev tooling, and robots.txt-hidden paths.',

  async run(ctx: CheckContext): Promise<Finding[]> {
    const base = origin(ctx.endpoint.url);
    if (!base || !isRoot(ctx.endpoint.url)) return [];

    const ctrl = await ctx.http.fetch(`${base}/aegis-404-${Date.now()}`);
    const softLen = ctrl.status === 200 ? ctrl.body.length : -1;
    const findings: Finding[] = [];

    const probe = async (path: string, name: string, sev: Severity, sig?: RegExp) => {
      const res = await ctx.http.fetch(base + path);
      if (res.status !== 200 && res.status !== 401 && res.status !== 403) return;
      // 401/403 still prove the surface exists; 200 must beat the soft-404 baseline.
      if (res.status === 200) {
        if (softLen >= 0 && Math.abs(res.body.length - softLen) < 32) return;
        if (sig && !sig.test(res.body)) return;
      }
      const gated = res.status === 401 || res.status === 403;
      findings.push(
        makeFinding({
          ruleId: this.id,
          title: `${name} ${gated ? 'present (auth-gated)' : 'exposed'}: ${path}`,
          severity: gated ? 'info' : sev,
          confidence: res.status === 200 ? 'firm' : 'tentative',
          kind: 'active',
          description: `${name} is reachable at ${path} (HTTP ${res.status}). ${
            gated ? 'It exists but requires auth.' : 'It is accessible and may expose sensitive functionality or data.'
          }`,
          remediation:
            'Restrict admin/management/dev endpoints to trusted networks, require strong authentication, and disable ' +
            'actuator/console/profiler tooling in production.',
          references: ['CWE-668', 'CWE-16'],
          evidence: { url: base + path, method: 'GET', responseStatus: res.status, snippet: truncate(res.body.replace(/\s+/g, ' '), 140) },
        }),
      );
    };

    for (const t of TARGETS) await probe(t.path, t.name, t.sev, t.sig);

    // robots.txt Disallow entries frequently reveal admin areas.
    const robots = await ctx.http.fetch(`${base}/robots.txt`);
    if (robots.status === 200) {
      const disallow = [...robots.body.matchAll(/Disallow:\s*(\S+)/gi)].map((m) => m[1]).filter(Boolean).slice(0, 10);
      for (const p of disallow) {
        if (!p || p === '/' || !p.startsWith('/')) continue;
        await probe(p, 'robots.txt-hidden path', 'low');
      }
    }

    return findings;
  },
};
