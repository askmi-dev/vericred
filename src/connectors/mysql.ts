/**
 * MySQL connector — same interface as Postgres.
 * Install: npm install mysql2
 */
import { deriveHolderPassword } from '../config/secrets.js';
import type { Connector } from './index.js';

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
        // A source outage must not look like "holder not found": issuance stops
        // with a server error instead (issue #68, fail-closed rule in AGENTS.md).
        console.error('[connector:mysql] Query failed:', err);
        throw err instanceof Error ? err : new Error(String(err));
      }
    },
    getSchema: async () => {
      try {
        const pool = await getConn();
        const [rows] = await pool.execute(`DESCRIBE ${config.table}`, []);
        const data = rows as Array<{ Field: string }>;
        return data.map(r => r.Field);
      } catch (err) {
        console.error('[connector:mysql] getSchema failed:', err);
        return ['id', 'email', 'firstName', 'lastName']; // fallback
      }
    }
  };
}
