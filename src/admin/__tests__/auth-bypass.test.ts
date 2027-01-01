import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync } from 'fs';
import { loadSecrets } from '../../config/secrets.js';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';
import { sessionCookieFrom } from './session-cookie.js';

// Own directory: test files run in parallel and a DATA_DIR has one writer (#44).
const DATA_DIR = './src/admin/__tests__/temp-data-auth-bypass';

describe('Auth Bypass Protection', () => {

  const getCsrfData = async () => {
    const res = await fetch(`${serverUrl}/admin/login`);
    const html = await res.text();
    const cookie = res.headers.get('set-cookie');
    const adminPre = cookie?.match(/admin_pre=([^;]+)/)?.[1] ?? '';
    const csrfToken = html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    return { adminPre, csrfToken };
  };

  let serverUrl: string;
  const adminApiKey = loadSecrets().adminApiKey;

  beforeAll(async () => {
    // Set a custom port to avoid conflict
    removeTestDir(DATA_DIR);
    mkdirSync(DATA_DIR, { recursive: true });
    process.env['DATA_DIR'] = DATA_DIR;
    process.env['PORT'] = '3511';
    serverUrl = 'http://localhost:3511';

    // Import server to spin up the instance
    await import('../../server.js');

    // Small delay to ensure server started listening
    await new Promise(resolve => setTimeout(resolve, 500));
  });

  afterAll(() => removeTestDir(DATA_DIR));

  it('blocks unauthorized access to /console/dashboard', async () => {
    const res = await fetch(`${serverUrl}/console/dashboard`, {
      redirect: 'manual',
      headers: {
        'Accept': 'text/html'
      }
    });

    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/admin/login');
  });

  it('blocks unauthorized access to /console/dashboard/index.html', async () => {
    const res = await fetch(`${serverUrl}/console/dashboard/index.html`, {
      redirect: 'manual',
      headers: {
        'Accept': 'text/html'
      }
    });

    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/admin/login');
  });

  it('blocks unauthorized direct access to /console/security/index.html', async () => {
    const res = await fetch(`${serverUrl}/console/security/index.html`, {
      redirect: 'manual',
      headers: {
        'Accept': 'text/html'
      }
    });

    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/admin/login');
  });

  it('blocks unauthorized access to /console/legacy/blockchain', async () => {
    const res = await fetch(`${serverUrl}/console/legacy/blockchain`, {
      redirect: 'manual',
      headers: {
        'Accept': 'text/html'
      }
    });

    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/admin/login');
  });

  it('blocks unauthorized API requests to /console/dashboard with JSON accept', async () => {
    const res = await fetch(`${serverUrl}/console/dashboard`, {
      headers: {
        'Accept': 'application/json'
      }
    });

    expect(res.status).toBe(401);
    const data = await res.json() as Record<string, string>;
    expect(data).toEqual({ error: 'unauthorized' });
  });

  it('allows access to public landing page', async () => {
    const res = await fetch(`${serverUrl}/`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('VeriCred');
  });

  it('redirects legacy /admin entrypoint and login success into the premium console', async () => {
    const { adminPre, csrfToken } = await getCsrfData();
    const loginRes = await fetch(`${serverUrl}/admin/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Cookie': `admin_pre=${adminPre}`
      },
      body: new URLSearchParams({ apiKey: adminApiKey, csrf: csrfToken }).toString(),
      redirect: 'manual'
    });

    expect(loginRes.status).toBe(302);
    expect(loginRes.headers.get('location')).toBe('/console/dashboard');
    const cookieHeader = loginRes.headers.get('set-cookie');
    const cookiePart = sessionCookieFrom(cookieHeader);

    const adminRes = await fetch(`${serverUrl}/admin`, {
      redirect: 'manual',
      headers: {
        'Accept': 'text/html',
        'Cookie': cookiePart
      }
    });

    expect(adminRes.status).toBe(302);
    expect(adminRes.headers.get('location')).toBe('/console/dashboard');
  });

  it('clears the admin session on logout and returns to login', async () => {
    const { adminPre, csrfToken } = await getCsrfData();
    const loginRes = await fetch(`${serverUrl}/admin/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Cookie': `admin_pre=${adminPre}`
      },
      body: new URLSearchParams({ apiKey: adminApiKey, csrf: csrfToken }).toString(),
      redirect: 'manual'
    });
    const cookieHeader = loginRes.headers.get('set-cookie');
    const cookiePart = sessionCookieFrom(cookieHeader);

    const logoutRes = await fetch(`${serverUrl}/admin/logout`, {
      redirect: 'manual',
      headers: { 'Cookie': cookiePart }
    });

    expect(logoutRes.status).toBe(302);
    expect(logoutRes.headers.get('location')).toBe('/admin/login');
    expect(logoutRes.headers.get('set-cookie')).toContain('Max-Age=0');
  });
});
