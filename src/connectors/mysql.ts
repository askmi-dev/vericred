/**
 * MySQL connector — same interface as Postgres.
 * Install: npm install mysql2
 */
import { deriveHolderPassword } from '../config/secrets.js';
import type { Connector } from './index.js';
import { SourceUnavailableError, sourceErrorReason } from './errors.js';

export interface MySQLConfig {
  connectionString: string;
  table: string;
  identifierColumn: string;
}

async function getConnection(connectionString: string) {
  const mysql = await import('mysql2/promise') as { createPool: (opts: { uri: string }) => { execute: (sql: string, params: unknown[]) => Promise<[Record<string, unknown>[], unknown]> } };
  return mysql.createPool({ uri: connectionString });
}

export function loadMySQLConnector(
  config: MySQLConfig,
  pseudonymSecret: string
): Connector {
  let poolPromise: ReturnType<typeof getConnection> | null = null;

  const getConn = () => {
    if (!poolPromise) poolPromise = getConnection(config.connectionString);
    return poolPromise;
  };

  return {
    lookup: async (identifier: string) => {
      try {
        const pool = await getConn();
        const [rows] = await pool.execute(
          `SELECT * FROM ${config.table} WHERE ${config.identifierColumn} = ? LIMIT 1`,
          [identifier]
        );
        const data = rows as Record<string, unknown>[];
        if (data.length === 0) return null;

        const row = data[0];
        const id = String(row['id'] ?? identifier);
        return { ...row, id, defaultPassword: deriveHolderPassword(id, pseudonymSecret), _source: 'mysql' };
      } catch (err) {
        // #68: an outage is not "holder not found".
        const reason = sourceErrorReason(err);
        console.error(`[connector:mysql] lookup failed: ${reason}`);
        throw new SourceUnavailableError('mysql', reason);
      }
    },
    getSchema: async () => {
      try {
        const pool = await getConn();
        const [rows] = await pool.execute(`DESCRIBE ${config.table}`, []);
        const data = rows as Array<{ Field: string }>;
        return data.map(r => r.Field);
      } catch (err) {
        // #68: no placeholder columns when the source is down.
        const reason = sourceErrorReason(err);
        console.error(`[connector:mysql] getSchema failed: ${reason}`);
        throw new SourceUnavailableError('mysql', reason);
      }
    }
  };
}
