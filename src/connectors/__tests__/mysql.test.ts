import { describe, it, expect, vi, beforeEach } from 'vitest';
import { loadMySQLConnector } from '../mysql.js';
import { SourceUnavailableError } from '../errors.js';

const mockExecute = vi.fn();

vi.mock('mysql2/promise', () => {
  return {
    createPool: () => ({
      execute: mockExecute,
    }),
  };
});

describe('MySQL Connector', () => {
  const pseudonymSecret = 'test_pseudonym_secret_32_bytes_long_!!!';

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('correctly retrieves and maps a holder record from MySQL pool', async () => {
    mockExecute.mockResolvedValueOnce([
      [
        {
          id: 'holder_45',
          email: 'alice@example.com',
          name: 'Alice Cooper',
          age: 32,
        }
      ],
      null // second value in tuple is schema fields
    ]);

    const connector = loadMySQLConnector(
      {
        connectionString: 'mysql://localhost:3306/mydb',
        table: 'users',
        identifierColumn: 'email',
      },
      pseudonymSecret
    );

    const result = await connector.lookup('alice@example.com');

    expect(mockExecute).toHaveBeenCalledWith(
      'SELECT * FROM users WHERE email = ? LIMIT 1',
      ['alice@example.com']
    );

    expect(result).not.toBeNull();
    expect(result?.['email']).toBe('alice@example.com');
    expect(result?.['name']).toBe('Alice Cooper');
    expect(result?.['id']).toBe('holder_45');
    expect(result?.['defaultPassword']).toBeDefined();
    expect(result?.['_source']).toBe('mysql');
  });

  it('returns null if the execution returns zero rows', async () => {
    mockExecute.mockResolvedValueOnce([[], null]);

    const connector = loadMySQLConnector(
      {
        connectionString: 'mysql://localhost:3306/mydb',
        table: 'users',
        identifierColumn: 'email',
      },
      pseudonymSecret
    );

    const result = await connector.lookup('not_found@example.com');
    expect(result).toBeNull();
  });

  // #68: an outage must not look like "holder not found".
  it('throws SourceUnavailableError on execution failure and logs no driver message', async () => {
    mockExecute.mockRejectedValueOnce(Object.assign(new Error("Access denied for user 'app'@'10.0.0.5'"), { code: 'ER_ACCESS_DENIED_ERROR' }));

    const connector = loadMySQLConnector(
      {
        connectionString: 'mysql://localhost:3306/mydb',
        table: 'users',
        identifierColumn: 'email',
      },
      pseudonymSecret
    );

    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(connector.lookup('error@example.com')).rejects.toMatchObject({
      name: 'SourceUnavailableError',
      connectorType: 'mysql',
      reason: 'ER_ACCESS_DENIED_ERROR',
    });
    const logged = consoleSpy.mock.calls.flat().join(' ');
    expect(logged).toContain('ER_ACCESS_DENIED_ERROR');
    expect(logged).not.toContain('10.0.0.5');
    expect(logged).not.toContain('error@example.com');
    consoleSpy.mockRestore();
  });

  it('getSchema throws instead of returning placeholder columns when the source is down', async () => {
    mockExecute.mockRejectedValueOnce(new Error('Connection lost'));
    const connector = loadMySQLConnector(
      { connectionString: 'mysql://localhost:3306/mydb', table: 'users', identifierColumn: 'email' },
      pseudonymSecret
    );
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    await expect(connector.getSchema()).rejects.toBeInstanceOf(SourceUnavailableError);
    consoleSpy.mockRestore();
  });
});
