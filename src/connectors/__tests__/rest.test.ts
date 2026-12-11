import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { loadRestConnector } from '../rest.js';
import { SourceUnavailableError } from '../errors.js';

describe('REST API Connector', () => {
  const pseudonymSecret = 'test_pseudonym_secret_32_bytes_long_!!!';

  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('correctly formats url and sends fetch request with authorization headers', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        id: 'user_123',
        name: 'Jane Doe',
        email: 'jane@example.com',
      }),
    });
    vi.stubGlobal('fetch', mockFetch);

    const connector = loadRestConnector(
      {
        endpoint: 'https://api.example.com/students/{id}/details',
        authHeader: 'Bearer my_secret_token_abc123',
      },
      pseudonymSecret
    );

    const result = await connector.lookup('jane@example.com');

    expect(mockFetch).toHaveBeenCalledWith(
      'https://api.example.com/students/jane%40example.com/details',
      {
        headers: {
          'Accept': 'application/json',
          'Authorization': 'Bearer my_secret_token_abc123',
        },
      }
    );

    expect(result).not.toBeNull();
    expect(result?.['email']).toBe('jane@example.com');
    expect(result?.['name']).toBe('Jane Doe');
    expect(result?.['id']).toBe('user_123');
    expect(result?.['defaultPassword']).toBeDefined();
    expect(result?.['_source']).toBe('rest');
  });

  it('returns null only for 404 (holder not found)', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }));
    const connector = loadRestConnector({ endpoint: 'https://api.example.com/students/{id}' }, pseudonymSecret);
    expect(await connector.lookup('non_existent')).toBeNull();
  });

  // #68: an outage or auth failure must not look like "holder not found".
  it.each([401, 403, 500, 502, 503])('throws SourceUnavailableError for HTTP %i', async (status) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status }));
    const connector = loadRestConnector({ endpoint: 'https://api.example.com/students/{id}' }, pseudonymSecret);
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(connector.lookup('someone')).rejects.toMatchObject({
      name: 'SourceUnavailableError',
      connectorType: 'rest',
      reason: `HTTP_${status}`,
    });
    consoleSpy.mockRestore();
  });

  it('throws SourceUnavailableError on network failure and logs neither URL nor token', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fetch failed: https://api.example.com/students/err_id')));
    const connector = loadRestConnector(
      { endpoint: 'https://api.example.com/students/{id}', authHeader: 'Bearer my_secret_token_abc123' },
      pseudonymSecret
    );
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(connector.lookup('err_id')).rejects.toBeInstanceOf(SourceUnavailableError);
    const logged = consoleSpy.mock.calls.flat().join(' ');
    expect(logged).toContain('TypeError');
    expect(logged).not.toContain('api.example.com');
    expect(logged).not.toContain('my_secret_token');
    consoleSpy.mockRestore();
  });

  it('throws SourceUnavailableError when a 200 response is not a JSON object', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => [] }));
    const connector = loadRestConnector({ endpoint: 'https://api.example.com/students/{id}' }, pseudonymSecret);
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(connector.lookup('someone')).rejects.toMatchObject({ reason: 'INVALID_BODY' });
    consoleSpy.mockRestore();
  });
});
