import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync } from 'fs';
import { loadSecrets } from '../../config/secrets.js';
import { removeTestDir } from '../../__tests__/remove-test-dir.js';
import { sessionCookieFrom } from './session-cookie.js';

// Own directory: test files run in parallel and a DATA_DIR has one writer (#44).
const DATA_DIR = './src/admin/__tests__/temp-data-pii';

describe('Administrative PII-Masking E2E Integration', () => {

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
    // Set a custom port to avoid conflicts
    removeTestDir(DATA_DIR);
    mkdirSync(DATA_DIR, { recursive: true });
    process.env['DATA_DIR'] = DATA_DIR;
    process.env['PORT'] = '3530';
    serverUrl = 'http://localhost:3530';

    // Import server to spin up the instance
    await import('../../server.js');

    // Wait for server to start
    await new Promise(resolve => setTimeout(resolve, 500));
  });

  afterAll(() => {
    // Clean up environment variables
    delete process.env['PII_ADMIN_MODE'];
    removeTestDir(DATA_DIR);
  });

  it('blocks unauthorized access to administrative JSON APIs', async () => {
    const resHolders = await fetch(`${serverUrl}/admin/api/holders`, {
      headers: { 'Accept': 'application/json' }
    });
    expect(resHolders.status).toBe(401);

    const resCreds = await fetch(`${serverUrl}/admin/api/credentials`, {
      headers: { 'Accept': 'application/json' }
    });
    expect(resCreds.status).toBe(401);
  });

  it('serves masked data by default when logged in', async () => {
    // Set environment mode to default (unset/false)
    process.env['PII_ADMIN_MODE'] = 'false';

    // Log in via POST /admin/login to get session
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
    const setCookie = loginRes.headers.get('set-cookie');
    expect(setCookie).toBeTruthy();
    const cookiePart = sessionCookieFrom(setCookie);

    // Fetch holders API with session
    const holdersRes = await fetch(`${serverUrl}/admin/api/holders`, {
      headers: {
        'Accept': 'application/json',
        'Cookie': cookiePart
      }
    });

    expect(holdersRes.status).toBe(200);
    const holders = await holdersRes.json() as any[];
    expect(holders.length).toBeGreaterThan(0);

    // Verify first holder is masked
    const firstHolder = holders[0];
    expect(firstHolder.firstName).toContain('***');
    expect(firstHolder.lastName).toContain('***');
    expect(firstHolder.email).toContain('***@');
    if (firstHolder.dateOfBirth) {
      expect(firstHolder.dateOfBirth).toBe('****-**-**');
    }
    expect(firstHolder.defaultPassword).toBeUndefined();
    expect(firstHolder.customPassword).toBeUndefined();

    // Fetch credentials API with session
    const credsRes = await fetch(`${serverUrl}/admin/api/credentials`, {
      headers: {
        'Accept': 'application/json',
        'Cookie': cookiePart
      }
    });

    expect(credsRes.status).toBe(200);
    const credentials = await credsRes.json() as any[];
    if (credentials.length > 0) {
      expect(credentials[0].holderEmail).toContain('***@');
    }
  });

  it('serves unmasked, full data when PII_ADMIN_MODE is set to true', async () => {
    // Enable admin mode
    process.env['PII_ADMIN_MODE'] = 'true';

    // Log in via POST /admin/login to get session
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
    const setCookie = loginRes.headers.get('set-cookie');
    expect(setCookie).toBeTruthy();
    const cookiePart = sessionCookieFrom(setCookie);

    // Fetch holders API
    const holdersRes = await fetch(`${serverUrl}/admin/api/holders`, {
      headers: {
        'Accept': 'application/json',
        'Cookie': cookiePart
      }
    });

    expect(holdersRes.status).toBe(200);
    const holders = await holdersRes.json() as any[];
    expect(holders.length).toBeGreaterThan(0);

    // Verify first holder is NOT masked
    const firstHolder = holders[0];
    expect(firstHolder.firstName).not.toContain('***');
    expect(firstHolder.lastName).not.toContain('***');
    expect(firstHolder.email).not.toContain('***');
    expect(firstHolder.dateOfBirth).not.toBe('****-**-**');

    // Fetch credentials API
    const credsRes = await fetch(`${serverUrl}/admin/api/credentials`, {
      headers: {
        'Accept': 'application/json',
        'Cookie': cookiePart
      }
    });

    expect(credsRes.status).toBe(200);
    const credentials = await credsRes.json() as any[];
    if (credentials.length > 0) {
      expect(credentials[0].holderEmail).not.toContain('***');
    }
  });
});
