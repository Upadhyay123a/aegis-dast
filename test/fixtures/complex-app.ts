/**
 * A stateful, intentionally-vulnerable app for testing AUTHENTICATED scanning,
 * broken access control, IDOR and 2FA bypass. FOR LOCAL TESTING ONLY.
 *
 * Vulns modelled:
 *  - /dashboard is reachable with only the password factor (2FA not enforced).
 *  - /verify-2fa has a weak static code and no rate limiting.
 *  - /account?id= returns any user's record (IDOR).
 *  - /secret-report needs no session at all (broken access control).
 *  - /settings is correctly protected (control: no false positive).
 */
import { createServer, type Server, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';

interface Session {
  user: string;
  mfaDone: boolean;
}

const USERS: Record<string, { password: string; id: number }> = {
  alice: { password: 'alicepw', id: 1001 },
  bob: { password: 'bobpw', id: 1002 },
};
const ACCOUNTS: Record<number, string> = {
  1001: 'Account number 1001, balance $5000, owner alice',
  1002: 'Account number 1002, balance $3000, owner bob',
};

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => resolve(data));
    req.on('error', () => resolve(''));
  });
}

function sidFrom(req: IncomingMessage): string | undefined {
  const m = (req.headers.cookie ?? '').match(/(?:^|;\s*)sid=([^;]+)/);
  return m?.[1];
}

export function createComplexApp(): Server {
  const sessions = new Map<string, Session>();

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = url.pathname;
      const session = (() => {
        const sid = sidFrom(req);
        return sid ? sessions.get(sid) : undefined;
      })();
      const html = (s: string) => {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.end(`<!doctype html><html><body>${s}</body></html>`);
      };
      const redirect = (to: string) => {
        res.statusCode = 302;
        res.setHeader('Location', to);
        res.end('');
      };

      if (path === '/') {
        res.statusCode = 200;
        return html(`<h1>Bank App</h1><nav>
          <a href="/login">Login</a>
          <a href="/dashboard">Dashboard</a>
          <a href="/account?id=1001">My account</a>
          <a href="/secret-report">Report</a>
          <a href="/settings">Settings</a></nav>`);
      }

      if (path === '/login' && req.method === 'GET') {
        res.statusCode = 200;
        return html('<h1>Login</h1><form action="/login" method="post"><input name="user"><input name="pass"></form>');
      }

      if (path === '/login' && req.method === 'POST') {
        const body = await readBody(req);
        const p = new URLSearchParams(body);
        const user = p.get('user') ?? '';
        const pass = p.get('pass') ?? '';
        if (USERS[user] && USERS[user]!.password === pass) {
          const sid = randomUUID();
          sessions.set(sid, { user, mfaDone: false });
          res.statusCode = 200;
          res.setHeader('Set-Cookie', `sid=${sid}; Path=/`);
          return html('<h1>Enter your 2FA code</h1><p>A one-time verification code is required.</p>');
        }
        res.statusCode = 200;
        return html('<h1>Invalid credentials</h1>');
      }

      if (path === '/verify-2fa' && req.method === 'POST') {
        const body = await readBody(req);
        const otp = new URLSearchParams(body).get('otp') ?? '';
        if (!session) {
          res.statusCode = 403;
          return html('no session');
        }
        // VULN: weak static code, and no rate limiting / lockout on failures.
        if (otp === '123456') {
          session.mfaDone = true;
          res.statusCode = 200;
          return html('<h1>2FA verified</h1>');
        }
        res.statusCode = 200;
        return html('<h1>Invalid code</h1><p>Please try again.</p>');
      }

      if (path === '/dashboard') {
        if (!session) return redirect('/login');
        // VULN: does NOT require session.mfaDone (forced-browse 2FA bypass).
        res.statusCode = 200;
        return html(`<h1>Dashboard</h1><p>Welcome ${session.user}! You are logged in as ${session.user}.</p><a href="/logout">logout</a>`);
      }

      if (path === '/account') {
        if (!session) return redirect('/login');
        const id = Number.parseInt(url.searchParams.get('id') ?? '', 10);
        // VULN: IDOR — returns any account without ownership checks.
        res.statusCode = 200;
        return html(`<h1>My account</h1><p>${ACCOUNTS[id] ?? 'No such account'}</p>`);
      }

      if (path === '/secret-report') {
        // VULN: broken access control — sensitive page with no auth check.
        res.statusCode = 200;
        return html('<h1>Dashboard report</h1><p>Confidential: total balance across accounts is $8000.</p>');
      }

      if (path === '/settings') {
        // Correctly protected (control: must not be flagged by access-control).
        if (!session) return redirect('/login');
        res.statusCode = 200;
        return html('<h1>Settings</h1><p>Account settings for ' + session.user + '.</p>');
      }

      res.statusCode = 404;
      return html('Not found');
    } catch {
      try {
        if (!res.headersSent) res.statusCode = 500;
        res.end('error');
      } catch {
        /* gone */
      }
    }
  });
}

export function startComplexApp(port = 0): Promise<{ server: Server; port: number; url: string }> {
  const server = createComplexApp();
  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const actual = typeof addr === 'object' && addr ? addr.port : port;
      resolve({ server, port: actual, url: `http://127.0.0.1:${actual}` });
    });
  });
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));
if (isMain) {
  const port = Number.parseInt(process.env.PORT ?? '3100', 10);
  startComplexApp(port).then(({ url }) => console.log(`Complex vulnerable app at ${url} (local testing only)`));
}
