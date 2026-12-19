import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [miTch] = process.argv.slice(2);
const file = (path) => pathToFileURL(resolve(miTch, path)).href;
registerHooks({
  resolve(spec, ctx, next) {
    if (spec === '@askmi/revocation-statuslist') return next(file('src/packages/revocation-statuslist/src/index.ts'), ctx);
    if (ctx.parentURL?.includes('/revocation-statuslist/src/') && spec.endsWith('.js')) {
      return next(spec.slice(0, -3) + '.ts', ctx);
    }
    return next(spec, ctx);
  },
});
const { SDJWTStatusResolver } = await import(file('src/packages/shared-crypto/src/status-resolver.ts'));
const { status, issuer, publicJwk } = JSON.parse(readFileSync(0, 'utf8'));
const uri = new URL(status.status_list.uri);
if (uri.origin !== 'http://localhost:3541' || !/^\/status\/[^/]+$/.test(uri.pathname) || uri.search || uri.hash) {
  throw new Error('Only the fixture’s loopback status endpoint is allowed');
}
const key = await crypto.subtle.importKey('jwk', publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const calls = [];
const checker = new SDJWTStatusResolver({
  statusListMode: 'live',
  resolveStatusListKey: async (issuerId) => issuerId === issuer ? key : null,
  fetchFn: async (url, opts) => {
    if (url !== uri.href) throw new Error('Unexpected URI');
    calls.push({ method: opts?.method ?? 'GET', bodyAbsent: opts?.body == null });
    return fetch(url, { ...opts, redirect: 'error' });
  },
});
const result = await checker.checkStatus(status);
console.log(JSON.stringify({ decision: result.decision, reason: result.reason, revoked: result.revoked, calls }));
