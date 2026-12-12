/**
 * #68: a holder source that is down must never look like "holder not found".
 *
 * Connectors return `null` only when the source answered and has no such
 * holder. When the source cannot be reached or answers with an error, they
 * throw SourceUnavailableError, and the offer route answers 503 without
 * holder data (fail closed, AGENTS.md).
 */
export class SourceUnavailableError extends Error {
  constructor(
    readonly connectorType: string,
    readonly reason: string,
  ) {
    super(`[connector:${connectorType}] source unavailable (${reason})`);
    this.name = 'SourceUnavailableError';
  }
}

/**
 * Short, log-safe reason for a source error. Driver messages can contain
 * hosts, user names or SQL, so only an error code or class name is kept.
 */
export function sourceErrorReason(err: unknown): string {
  if (err && typeof err === 'object') {
    const code = (err as { code?: unknown }).code;
    if (typeof code === 'string' && /^[A-Za-z0-9_]{1,40}$/.test(code)) return code;
    const name = (err as { name?: unknown }).name;
    if (typeof name === 'string' && /^[A-Za-z0-9_]{1,40}$/.test(name)) return name;
  }
  return 'unknown_error';
}
