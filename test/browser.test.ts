import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { Server } from 'node:http';
import { startVulnServer } from './fixtures/vuln-server.js';
import { scan } from '../src/index.js';
import { browserAvailable } from '../src/crawler/browser-crawler.js';

let server: Server;
let baseUrl: string;

beforeAll(async () => {
  const s = await startVulnServer(0);
  server = s.server;
  baseUrl = s.url;
});
afterAll(() => server.close());

describe('browser crawler (optional, with graceful fallback)', () => {
  it('browserAvailable() resolves to a boolean', async () => {
    expect(typeof (await browserAvailable())).toBe('boolean');
  });

  it('falls back to the HTTP crawler when the browser is unavailable', async () => {
    // Playwright (or its browsers) is not installed in CI/local test env, so a
    // --browser scan must transparently fall back and still produce results.
    const result = await scan({ target: baseUrl, scope: ['127.0.0.1'], ai: 'none', browser: true });
    expect(result.stats.endpoints).toBeGreaterThan(0);
    expect(result.findings.length).toBeGreaterThan(0);
  });
});
