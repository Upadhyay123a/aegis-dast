/**
 * Playwright-based crawler for JavaScript-heavy apps (SPAs), plus real DOM-XSS
 * confirmation by executing payloads in a headless browser.
 *
 * Playwright is an OPTIONAL dependency, imported lazily. If it (or its browsers)
 * is not installed, the engine falls back to the HTTP crawler. Install with:
 *   npm i playwright && npx playwright install chromium
 */
import type { Config } from '../config.js';
import type { AttackSurface, Endpoint, Finding, FormTarget, Param } from '../types.js';
import { makeFinding } from '../checks/context.js';
import { Scope } from '../core/scope.js';
import { marker, snippetAround } from '../util/text.js';
import { logger } from '../util/logger.js';

export class BrowserUnavailableError extends Error {}

/** True if Playwright can be loaded in this environment. */
export async function browserAvailable(): Promise<boolean> {
  try {
    const name = 'playwright';
    await import(name);
    return true;
  } catch {
    return false;
  }
}

export class BrowserCrawler {
  constructor(
    private readonly config: Config,
    private readonly scope: Scope,
  ) {}

  private async launch(): Promise<any> {
    let pw: any;
    try {
      // Indirect specifier so tsc doesn't require the optional dep at build time.
      const name = 'playwright';
      pw = await import(name);
    } catch (err) {
      throw new BrowserUnavailableError((err as Error).message);
    }
    return pw.chromium.launch({ headless: true });
  }

  /** Crawl the target in a real browser, discovering JS-rendered links/forms. */
  async crawl(): Promise<AttackSurface> {
    const startedAt = new Date().toISOString();
    const browser = await this.launch();
    const context = await browser.newContext({ userAgent: this.config.userAgent, ignoreHTTPSErrors: true });
    const endpoints = new Map<string, Endpoint>();
    let requests = 0;

    try {
      const seen = new Set<string>();
      const queue: Array<{ url: string; depth: number }> = [{ url: this.config.target, depth: 0 }];

      while (queue.length && endpoints.size < this.config.maxUrls) {
        const { url, depth } = queue.shift()!;
        const norm = stripHash(url);
        if (seen.has(norm) || !this.scope.allows(url)) continue;
        seen.add(norm);

        const page = await context.newPage();
        try {
          requests += 1;
          await page.goto(url, { waitUntil: 'networkidle', timeout: this.config.timeoutMs });
          endpoints.set(url, { url, method: 'GET', params: queryParams(url), forms: [] });

          const links: string[] = await page.$$eval('a[href]', (els: any[]) => els.map((e) => e.href));
          const forms = await extractForms(page);
          const ep = endpoints.get(url)!;
          ep.forms = forms.map((fm) => ({ ...fm, action: fm.action || url }));

          if (depth < this.config.maxDepth) {
            for (const link of links) {
              const n = stripHash(link);
              if (!seen.has(n) && this.scope.allows(link) && endpoints.size < this.config.maxUrls) {
                queue.push({ url: link, depth: depth + 1 });
              }
            }
          }
        } catch (err) {
          logger.debug(`browser crawl ${url}: ${(err as Error).message}`);
        } finally {
          await page.close();
        }
      }
    } finally {
      await context.close();
      await browser.close();
    }

    return {
      seed: this.config.target,
      endpoints: [...endpoints.values()],
      startedAt,
      finishedAt: new Date().toISOString(),
      requestCount: requests,
    };
  }

  /**
   * Confirm DOM-based/reflected XSS by actually executing a payload in the
   * browser. A real hit sets `window.__aegisXss`, which plain HTTP checks can
   * never observe.
   */
  async confirmDomXss(surface: AttackSurface): Promise<Finding[]> {
    const browser = await this.launch();
    const context = await browser.newContext({ userAgent: this.config.userAgent, ignoreHTTPSErrors: true });
    const findings: Finding[] = [];

    try {
      for (const ep of surface.endpoints) {
        const params = ep.params.filter((p) => p.location === 'query');
        for (const param of params) {
          const token = marker('dom');
          const payload = `"><img src=x onerror="window.__aegisXss='${token}'">`;
          const target = setQuery(ep.url, param.name, payload);
          if (!target || !this.scope.allows(target)) continue;

          const page = await context.newPage();
          try {
            await page.goto(target, { waitUntil: 'networkidle', timeout: this.config.timeoutMs });
            const hit = await page.evaluate((t: string) => (globalThis as any).__aegisXss === t, token);
            if (hit) {
              findings.push(
                makeFinding({
                  ruleId: 'xss-dom-confirmed',
                  title: 'Cross-site scripting confirmed in a real browser',
                  severity: 'high',
                  confidence: 'confirmed',
                  kind: 'active',
                  description:
                    `Injecting into "${param.name}" caused JavaScript to execute in a headless browser ` +
                    '(an onerror handler ran). This is a confirmed, exploitable XSS — not just a reflection.',
                  remediation:
                    'Context-aware output encoding, a strict CSP, and safe DOM APIs (textContent, not innerHTML). ' +
                    'Sanitize untrusted data before it reaches HTML/JS sinks.',
                  references: ['CWE-79', 'A03:2021-Injection', 'https://owasp.org/www-community/attacks/xss/'],
                  evidence: {
                    url: ep.url,
                    method: 'GET',
                    param: param.name,
                    payload,
                    snippet: snippetAround(target, token) ?? 'onerror executed',
                  },
                }),
              );
            }
          } catch (err) {
            logger.debug(`dom-xss ${target}: ${(err as Error).message}`);
          } finally {
            await page.close();
          }
        }
      }
    } finally {
      await context.close();
      await browser.close();
    }
    return findings;
  }
}

async function extractForms(page: any): Promise<FormTarget[]> {
  return page.$$eval('form', (forms: any[]) =>
    forms.map((f) => {
      const method = String(f.method || 'GET').toUpperCase();
      const params = Array.from(f.querySelectorAll('input[name],textarea[name],select[name]')).map((i: any) => ({
        name: i.name,
        value: i.value || 'test',
        location: method === 'POST' ? 'body' : 'query',
      }));
      return { action: f.action || '', method, params };
    }),
  ) as Promise<FormTarget[]>;
}

function queryParams(url: string): Param[] {
  try {
    const u = new URL(url);
    return [...u.searchParams.entries()].map(([name, value]) => ({ name, value, location: 'query' as const }));
  } catch {
    return [];
  }
}

function setQuery(url: string, name: string, value: string): string | undefined {
  try {
    const u = new URL(url);
    u.searchParams.set(name, value);
    return u.toString();
  } catch {
    return undefined;
  }
}

function stripHash(url: string): string {
  try {
    const u = new URL(url);
    u.hash = '';
    return u.toString();
  } catch {
    return url;
  }
}
