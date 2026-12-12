/**
 * REST API connector — calls an existing org endpoint to fetch holder data by identifier.
 * Config: { endpoint: "https://api.uni.example.com/students/{id}", authHeader: "Bearer TOKEN" }
 */
import { deriveHolderPassword } from '../config/secrets.js';
import type { Connector } from './index.js';
import { SourceUnavailableError, sourceErrorReason } from './errors.js';

export interface RestConfig {
  endpoint: string;    // use {id} as placeholder, e.g. https://api.example.com/users/{id}
  authHeader?: string; // optional Authorization header value
}

export function loadRestConnector(
  config: RestConfig,
  pseudonymSecret: string
): Connector {
  return {
    lookup: async (identifier: string) => {
      const url = config.endpoint.replace('{id}', encodeURIComponent(identifier));
      const headers: Record<string, string> = { 'Accept': 'application/json' };
      if (config.authHeader) headers['Authorization'] = config.authHeader;

      let row: Record<string, unknown>;
      try {
        const res = await fetch(url, { headers });
        // #68: only 404 means "no such holder". Any other error status
        // (401, 403, 5xx, ...) is the source failing, not a missing holder.
        if (res.status === 404) return null;
        if (!res.ok) throw Object.assign(new Error('rest source error'), { code: `HTTP_${res.status}` });
        row = await res.json() as Record<string, unknown>;
        if (!row || typeof row !== 'object' || Array.isArray(row)) {
          throw Object.assign(new Error('rest source returned no object'), { code: 'INVALID_BODY' });
        }
      } catch (err) {
        const reason = sourceErrorReason(err);
        console.error(`[connector:rest] lookup failed: ${reason}`);
        throw new SourceUnavailableError('rest', reason);
      }

      const id = String(row['id'] ?? identifier);
      return { ...row, id, defaultPassword: deriveHolderPassword(id, pseudonymSecret), _source: 'rest' };
    },
    getSchema: () => {
      // REST introspection is difficult without a valid sample.
      // We return standard fields that are likely present in most identity APIs.
      return ['id', 'email', 'firstName', 'lastName', 'region', 'role'];
    }
  };
}
