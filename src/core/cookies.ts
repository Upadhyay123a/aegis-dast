/**
 * Minimal per-host cookie jar so the scanner can hold a logged-in session across
 * requests. Scoped by host (path/domain nuances intentionally simplified for a
 * black-box scanner). Cookies set by responses are automatically replayed on
 * later in-scope requests by the HTTP client.
 */
export class CookieJar {
  private readonly byHost = new Map<string, Map<string, string>>();

  private host(url: string): string | undefined {
    try {
      return new URL(url).host.toLowerCase();
    } catch {
      return undefined;
    }
  }

  /** Parse a (possibly multi-cookie) Set-Cookie header value and store it. */
  setFromResponse(url: string, setCookie: string | undefined): void {
    if (!setCookie) return;
    const host = this.host(url);
    if (!host) return;
    const jar = this.byHost.get(host) ?? new Map<string, string>();
    // undici joins multiple Set-Cookie values with ", "; split on cookie boundaries.
    for (const cookie of setCookie.split(/,(?=\s*[A-Za-z0-9_.-]+=)/)) {
      const pair = cookie.split(';')[0]?.trim();
      if (!pair) continue;
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      // A cookie with an empty/"deleted" value clears it.
      if (value === '' || /^deleted$/i.test(value)) jar.delete(name);
      else jar.set(name, value);
    }
    this.byHost.set(host, jar);
  }

  /** Build a Cookie header value for the given URL, or undefined if none. */
  header(url: string): string | undefined {
    const host = this.host(url);
    if (!host) return undefined;
    const jar = this.byHost.get(host);
    if (!jar || jar.size === 0) return undefined;
    return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  /** Seed a cookie manually (e.g. from a --auth-cookie flag). */
  set(url: string, name: string, value: string): void {
    const host = this.host(url);
    if (!host) return;
    const jar = this.byHost.get(host) ?? new Map<string, string>();
    jar.set(name, value);
    this.byHost.set(host, jar);
  }

  names(url: string): string[] {
    const host = this.host(url);
    const jar = host ? this.byHost.get(host) : undefined;
    return jar ? [...jar.keys()] : [];
  }
}
