/**
 * Scan engine — orchestrates the full pipeline:
 *   scope + auth gate -> crawl -> run checks per endpoint -> AI verify -> score.
 */
import pLimit from 'p-limit';
import type { Config } from '../config.js';
import type {
  AttackSurface,
  Endpoint,
  Finding,
  HttpExchange,
  ScanResult,
  Severity,
} from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import { Scope } from './scope.js';
import { HttpClient } from './http-client.js';
import { Crawler } from '../crawler/crawler.js';
import { BrowserCrawler } from '../crawler/browser-crawler.js';
import { selectChecks } from '../checks/registry.js';
import type { Check, CheckContext } from '../checks/context.js';
import { createProvider } from '../ai/factory.js';
import { verifyFindings } from '../ai/verifier.js';
import { runExploits } from '../exploit/registry.js';
import { authenticate, type LoginSpec } from '../auth/authenticator.js';
import { runMfaChecks, type MfaSpec } from '../auth/mfa.js';
import { logger } from '../util/logger.js';

export interface EngineHooks {
  onPhase?: (phase: string, detail?: string) => void;
}

export class Engine {
  private readonly scope: Scope;
  private readonly http: HttpClient;

  constructor(
    private readonly config: Config,
    private readonly hooks: EngineHooks = {},
  ) {
    this.scope = new Scope(config.scope, config.target);
    this.http = new HttpClient(config, this.scope);
  }

  async run(): Promise<ScanResult> {
    const start = Date.now();
    const startedAt = new Date().toISOString();

    // --- Safety gate ---
    if (this.config.active && !this.config.authorized) {
      logger.warn(
        'Active scanning requested without authorization — running PASSIVE checks only. ' +
          'Pass --i-have-authorization to enable active checks (only on systems you may test).',
      );
    }
    logger.info(`Scope: ${this.scope.describe().join(', ')}`);

    // --- AI provider ---
    const ai = await createProvider(this.config);

    // --- Authenticated session (optional) ---
    if (this.config.login) {
      this.hooks.onPhase?.('auth');
      await authenticate(this.http, this.config.login as LoginSpec);
    }

    // --- Crawl (HTTP by default; headless browser for JS-heavy apps) ---
    this.hooks.onPhase?.('crawl', this.config.target);
    logger.info(`Crawling ${this.config.target} ...`);
    let surface: AttackSurface | undefined;
    const browserFindings: Finding[] = [];
    if (this.config.browser) {
      try {
        logger.info('Using headless browser (Playwright) for JS-rendered crawling');
        const bc = new BrowserCrawler(this.config, this.scope);
        surface = await bc.crawl(); // throws if Playwright or its browsers are missing
        if (this.config.active && this.config.authorized) {
          browserFindings.push(...(await bc.confirmDomXss(surface)));
        }
      } catch (err) {
        logger.warn(
          `Browser crawling unavailable (${(err as Error).message}); using HTTP crawler. ` +
            'Install with: npm i playwright && npx playwright install chromium',
        );
        surface = undefined;
      }
    }
    if (!surface) {
      const crawler = new Crawler(this.config, this.scope, this.http);
      surface = await crawler.crawl();
    }
    logger.success(`Discovered ${surface.endpoints.length} endpoint(s)`);

    // --- Run checks ---
    this.hooks.onPhase?.('scan');
    const checks = selectChecks(this.config);
    logger.info(
      `Running ${checks.length} check(s): ${checks.map((c) => c.id).join(', ') || '(none)'}`,
    );
    const rawFindings = [...browserFindings, ...(await this.runChecks(surface, checks, ai))];

    // --- MFA / 2FA bypass tests (standalone, needs mfa config + active) ---
    if (this.config.mfa && this.config.active && this.config.authorized) {
      this.hooks.onPhase?.('mfa');
      logger.info('Testing 2FA/MFA bypass ...');
      const mfaFindings = await runMfaChecks(this.http, this.config.mfa as MfaSpec);
      rawFindings.push(...mfaFindings);
    }

    const deduped = this.config.aggregate ? aggregate(dedupe(rawFindings)) : dedupe(rawFindings);
    logger.success(`Collected ${deduped.length} candidate finding(s)`);

    // --- AI verification (false-positive reduction) ---
    this.hooks.onPhase?.('verify');
    const { kept, suppressed } = await verifyFindings(deduped, ai, this.config);

    // --- Post-exploitation (prove impact) ---
    if (this.config.active && this.config.authorized && this.config.exploit) {
      this.hooks.onPhase?.('exploit');
      logger.info('Exploitation: escalating confirmed findings to prove impact ...');
      await runExploits(kept, this.config, this.http);
    }

    // --- Score & assemble ---
    const findings = sortFindings(kept);
    const finishedAt = new Date().toISOString();
    const result: ScanResult = {
      target: this.config.target,
      startedAt,
      finishedAt,
      durationMs: Date.now() - start,
      requestCount: this.http.requestCount,
      aiProvider: ai.enabled ? `${ai.name}:${ai.model}` : 'none',
      findings,
      stats: {
        endpoints: surface.endpoints.length,
        bySeverity: countBySeverity(findings),
        suppressedFalsePositives: suppressed,
      },
    };
    return result;
  }

  private async runChecks(
    surface: AttackSurface,
    checks: Check[],
    ai: CheckContext['ai'],
  ): Promise<Finding[]> {
    const limit = pLimit(this.config.concurrency);
    const all: Finding[] = [];

    await Promise.all(
      surface.endpoints.map((endpoint) =>
        limit(async () => {
          const baseline = await this.baselineFor(endpoint);
          const ctx: CheckContext = { config: this.config, http: this.http, ai, endpoint, baseline };
          for (const check of checks) {
            try {
              const found = await check.run(ctx);
              all.push(...found);
            } catch (err) {
              logger.debug(`check ${check.id} failed on ${endpoint.url}: ${(err as Error).message}`);
            }
          }
        }),
      ),
    );

    return all;
  }

  private async baselineFor(endpoint: Endpoint): Promise<HttpExchange> {
    if (endpoint.exchange) return endpoint.exchange;
    return this.http.fetch(endpoint.url);
  }
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Map<string, Finding>();
  for (const f of findings) {
    if (!seen.has(f.id)) seen.set(f.id, f);
  }
  return [...seen.values()];
}

/**
 * Merge findings that share the same rule, title and evidence snippet (i.e. the
 * same site-wide issue seen on many URLs) into a single representative finding
 * that records how many locations are affected. Findings whose evidence differs
 * (e.g. distinct reflected-XSS points) are left untouched.
 */
function aggregate(findings: Finding[]): Finding[] {
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.title}|${f.evidence.snippet ?? ''}`;
    const list = groups.get(key);
    if (list) list.push(f);
    else groups.set(key, [f]);
  }

  const out: Finding[] = [];
  for (const group of groups.values()) {
    const rep = group[0]!;
    if (group.length > 1) {
      const examples = group.slice(0, 3).map((f) => f.evidence.url);
      const more = group.length - examples.length;
      rep.description +=
        ` Affects ${group.length} locations: ${examples.join(', ')}${more > 0 ? `, +${more} more` : ''}.`;
    }
    out.push(rep);
  }
  return out;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sev = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sev !== 0) return sev;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

/** Returns true if any finding meets/exceeds the fail-on threshold. */
export function shouldFail(result: ScanResult, failOn: Config['failOn']): boolean {
  if (failOn === 'never') return false;
  const threshold = SEVERITY_ORDER[failOn as Severity];
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
}
