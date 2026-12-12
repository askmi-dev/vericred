/**
 * #49: Content-Security-Policy for the admin console and admin routes.
 *
 * The console pages render server data in the browser. Escaping is the first
 * line of defence (console-escape.test.ts); the CSP is the second: even if a
 * value slips through unescaped, an injected <script> or on*= handler must
 * not run. Inline scripts of the pages themselves get a per-response nonce.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, rmSync, writeFileSync } from 'fs';
import { addScriptNonce, consoleCsp, ADMIN_CSP, REFERRER_POLICY } from '../csp.js';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';

describe('addScriptNonce', () => {
  it('adds the nonce to every script tag, inline and external, any case', () => {
    const html = '<head><script src="/assets/a.js"></script><SCRIPT id="cfg">x=1</SCRIPT></head><body><script>y()</script></body>';
    const out = addScriptNonce(html, 'abc123');
    expect(out.match(/<script\b/gi)).toHaveLength(3);
    expect(out.match(/<script nonce="abc123"/gi)).toHaveLength(3);
  });

  it('does not touch text that only contains the word script', () => {
    expect(addScriptNonce('<p>javascript and <scripted></p>', 'n')).toBe('<p>javascript and <scripted></p>');
  });
});

describe('consoleCsp', () => {
  const csp = consoleCsp('N0nce');
  const directive = (name: string) => csp.split(';').map(s => s.trim()).find(s => s.startsWith(name + ' ')) ?? '';

  it('allows only same-origin scripts plus this response nonce, no inline handlers or eval', () => {
    expect(directive('script-src')).toBe("script-src 'self' 'nonce-N0nce'");
  });

  it('forbids framing, plugins, base rewriting and foreign form targets', () => {
    expect(directive('frame-ancestors')).toBe("frame-ancestors 'none'");
    expect(directive('object-src')).toBe("object-src 'none'");
    expect(directive('base-uri')).toBe("base-uri 'none'");
    expect(directive('form-action')).toBe("form-action 'self'");
  });

  it('keeps network access to the same origin', () => {
    expect(directive('connect-src')).toBe("connect-src 'self'");
    expect(directive('default-src')).toBe("default-src 'self'");
  });
});

describe('ADMIN_CSP (server-rendered admin HTML such as /admin/login)', () => {
  it('allows no script at all', () => {
    expect(ADMIN_CSP).toContain("script-src 'none'");
    expect(ADMIN_CSP).toContain("frame-ancestors 'none'");
  });
});

const PORT = 3542;
const SERVER = `http://localhost:${PORT}`;
const tempDir = './src/middleware/__tests__/temp-data-csp';
const distDir = `${tempDir}/dist`;

describe('console and admin responses carry the security headers', () => {
  let adminKey: string;

  beforeAll(async () => {
    rmSync(tempDir, { recursive: true, force: true });
    mkdirSync(`${distDir}/console/monitor`, { recursive: true });
    writeFileSync(`${distDir}/console/monitor/index.html`,
      '<!DOCTYPE html><html><head><script src="/assets/t.js"></script><script id="cfg">a=1</script></head>'
      + '<body><script>boot()</script></body></html>');
    writeFileSync(`${tempDir}/holders.json`, '[]');
    writeFileSync(`${tempDir}/vericred.config.json`, JSON.stringify({
      issuer: { name: 'CSP Test', url: SERVER, did: `did:web:csp.example` },
      credential: { type: 'AgeCredential', expiresInDays: 30 },
      templateOptions: { ageThresholds: [18], jurisdiction: 'EU' },
      dataSource: { type: 'json', path: `${tempDir}/holders.json` },
      fieldMappings: { dateOfBirth: 'dateOfBirth' },
    }));
    process.env['DATA_DIR'] = tempDir;
    process.env['PORT'] = String(PORT);
    process.env['ISSUER_URL'] = SERVER;
    process.env['FRONTEND_DIST_PATH'] = distDir;
    process.env['ENABLE_HOSTED_VERIFIER'] = 'false';
    const { loadSecrets } = await import('../../config/secrets.js');
    adminKey = loadSecrets().adminApiKey;
    await import('../../server.js');
    await new Promise(r => setTimeout(r, 500));
  }, 30000);

  afterAll(() => {
    delete process.env['FRONTEND_DIST_PATH'];
    // The server keeps a file lock open; Windows needs the retrying helper.
    removeTestDir(tempDir);
  });

  async function getMonitor() {
    const res = await fetch(`${SERVER}/console/monitor`, { headers: { Authorization: `Bearer ${adminKey}` }, redirect: 'manual' });
    return { res, body: await res.text() };
  }

  it('serves a console page with a nonce CSP that matches every script tag', async () => {
    const { res, body } = await getMonitor();
    expect(res.status).toBe(200);
    const csp = res.headers.get('content-security-policy') ?? '';
    const nonce = /'nonce-([^']+)'/.exec(csp)?.[1];
    expect(nonce).toBeTruthy();
    expect(nonce!.length).toBeGreaterThanOrEqual(22); // >= 128 bit, base64
    expect(body.match(/<script\b/g)).toHaveLength(3);
    // Count by plain string split: a base64 nonce can contain '+', which a RegExp would misread.
    expect(body.split(`<script nonce="${nonce}"`).length - 1).toBe(3);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('cache-control')).toContain('no-store');
  });

  it('uses a fresh nonce for every response', async () => {
    const a = (await getMonitor()).res.headers.get('content-security-policy');
    const b = (await getMonitor()).res.headers.get('content-security-policy');
    expect(a).not.toBe(b);
  });

  it('serves the same headers for the /index.html form of the console URL', async () => {
    const res = await fetch(`${SERVER}/console/monitor/index.html`, { headers: { Authorization: `Bearer ${adminKey}` } });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toMatch(/'nonce-/);
  });

  it('sends a script-free CSP and nosniff on /admin/login', async () => {
    const res = await fetch(`${SERVER}/admin/login`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toBe(ADMIN_CSP);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    // no-referrer would make browsers send Origin: null on the login POST,
    // which the login CSRF check rejects (found in a real-browser run).
    expect(res.headers.get('referrer-policy')).toBe(REFERRER_POLICY);
    expect(REFERRER_POLICY).toBe('same-origin');
  });

  it('accepts a login POST whose Origin is the server itself (form flow)', async () => {
    const page = await fetch(`${SERVER}/admin/login`);
    const pre = /admin_pre=([^;]+)/.exec(page.headers.get('set-cookie') ?? '')?.[1];
    const csrf = /name="csrf" value="([^"]+)"/.exec(await page.text())?.[1];
    const res = await fetch(`${SERVER}/admin/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: `admin_pre=${pre}`, Origin: SERVER },
      body: new URLSearchParams({ apiKey: adminKey, csrf: csrf! }).toString(),
    });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/console/dashboard');
  });
});
