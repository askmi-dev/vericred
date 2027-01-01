// Restart sign-off against a DEPLOYED staging gateway (#31, step 2 of
// docs/PERSISTENCE_READINESS.md "Railway staging sign-off"). Synthetic data only.
//
// verify-persistence.mjs owns its processes and data directory; this script owns
// neither. It talks HTTP to a running deployment, and the restarts are done by
// RESTART_CMD or by the operator. Setup: see "Running the restart sign-off".
//
//   STAGING_URL        public https origin of the staging service
//   STAGING_ADMIN_KEY  its admin API key (never written to the evidence file)
//   DEPLOYED_SHA       full commit SHA Railway shows for the running deployment
//   RESTART_CMD        optional, e.g. railway restart --service … --environment staging --yes
//   CHANGE_SOURCE_CMD  optional, sets organization to "Changed Org" in holders.json
//   EVIDENCE_FILE      optional, default ./staging-signoff.json
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { generateKeyPair, exportJWK, SignJWT, importJWK, jwtVerify, calculateJwkThumbprint } from 'jose';

const HOLDER_ID = 'staging-signoff-synthetic';
const APPROVED = { organization: 'Approved Org', membership_type: 'premium' };
const GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
// c_nonce and access token live 300 s. Past that, a rejection proves expiry, not replay protection.
const NONCE_WINDOW_MS = 290_000;
const RESTART_TIMEOUT_MS = 180_000;

const { STAGING_URL, STAGING_ADMIN_KEY: adminKey, DEPLOYED_SHA, RESTART_CMD, CHANGE_SOURCE_CMD } = process.env;
assert(STAGING_URL && adminKey, 'STAGING_URL and STAGING_ADMIN_KEY are required');
assert.match(DEPLOYED_SHA ?? '', /^[0-9a-f]{40}$/, 'DEPLOYED_SHA must be the full SHA of the running deployment');
const url = new URL(STAGING_URL).origin;
const { hostname, protocol } = new URL(url);
assert(!/prod/i.test(hostname), `Refusing to run: ${hostname} looks like production`);
assert(protocol === 'https:' || hostname === '127.0.0.1', 'STAGING_URL must use https');

const evidence = {
  issue: 31, target: url, operatorStatedSha: DEPLOYED_SHA,
  startedAt: new Date().toISOString(), restarts: [], checks: [], result: 'incomplete',
};
const passed = (check) => { evidence.checks.push({ check, at: new Date().toISOString() }); console.log(`PASS  ${check}`); };

async function request(path, { body, token } = {}) {
  const res = await fetch(`${url}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body && JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(10_000),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}
const stats = async () => {
  const res = await request('/admin/api/stats', { token: adminKey });
  assert.equal(res.status, 200, 'Admin API refused the key');
  return { total: res.body.totalRestarts, session: res.body.sessions[0]?.sessionId };
};
const issuerJwk = async () => (await request('/.well-known/did.json')).body.verificationMethod[0].publicKeyJwk;

async function run(command, instruction) {
  if (command) {
    const res = spawnSync(command, { shell: true, stdio: 'inherit', timeout: RESTART_TIMEOUT_MS });
    assert.equal(res.status, 0, `Command failed: ${instruction}`);
    return;
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  await rl.question(`\nNOW: ${instruction}, then press Enter. `);
  rl.close();
}

// A restart counts only if the volume's runtime log gained an entry. A lost
// volume resets that log, so it fails here instead of passing as a restart.
async function restart(label) {
  const before = await stats();
  const from = Date.now();
  await run(RESTART_CMD, `restart the STAGING service (${label})`);
  while (Date.now() - from < RESTART_TIMEOUT_MS) {
    const now = await stats().catch(() => undefined);
    if (now && now.session !== before.session) {
      assert(now.total > before.total, 'Runtime log was reset: DATA_DIR did not survive the restart');
      evidence.restarts.push({ label, requestedAt: new Date(from).toISOString(), readyAfterMs: Date.now() - from, startsRecorded: now.total - before.total });
      return;
    }
    await delay(1000);
  }
  throw new Error(`No restart observed: ${label}`);
}

async function offer() {
  const res = await request('/offer', { body: { holderId: HOLDER_ID, credentialType: 'MembershipCredential' }, token: adminKey });
  assert.equal(res.status, 200, `Offer failed: ${res.body.error ?? res.status}`);
  const consent = `/consent/${res.body.consent_url.split('/consent/')[1]}`;
  const { claims } = (await request(`${consent}/claims`)).body;
  return { consent, claims: JSON.stringify(claims) };
}

try {
  const meta = await request('/.well-known/openid-credential-issuer');
  // A Railway environment duplicated from production can inherit its ISSUER_URL.
  assert.equal(meta.body.credential_issuer, url, 'ISSUER_URL does not match STAGING_URL');
  const holders = await request('/admin/api/holders', { token: adminKey });
  assert.equal(holders.status, 200, 'Admin API refused the key');
  assert.equal(holders.body.length, 1, 'Refusing to run: staging must hold exactly the one synthetic holder');
  const keyBefore = await calculateJwkThumbprint(await issuerJwk());

  const first = await offer();
  assert(first.claims.includes(APPROVED.organization), 'holders.json is not in its initial synthetic state');
  const approved = await request(`${first.consent}/decide`, { body: { approved: true } });
  assert.equal(approved.status, 200);
  const code = approved.body.offer.grants[GRANT]['pre-authorized_code'];
  passed('target is staging with one synthetic holder; offer approved');

  await run(CHANGE_SOURCE_CMD, 'set organization to "Changed Org" in holders.json on the staging volume');
  await restart('offer pending');
  assert((await offer()).claims.includes('Changed Org'), 'The source was not changed; the snapshot check would prove nothing');
  const redeem = { grant_type: GRANT, 'pre-authorized_code': code };
  const minted = await request('/token', { body: redeem });
  assert.equal(minted.status, 200, 'Pending offer was lost in the restart');
  const mintedAt = Date.now();
  const token = minted.body.access_token;
  passed('offer approved before the restart was redeemed after it');

  await restart('token redeemed');
  const codeReplay = await request('/token', { body: redeem });
  assert.deepEqual([codeReplay.status, codeReplay.body.error], [400, 'invalid_grant']);
  passed('consumed code rejected after restart');

  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const jwk = await exportJWK(publicKey);
  const jwt = await new SignJWT({ nonce: minted.body.c_nonce })
    .setProtectedHeader({ typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk }).setAudience(url).setIssuedAt().sign(privateKey);
  const credentialRequest = { body: { format: 'dc+sd-jwt', proof: { proof_type: 'jwt', jwt } }, token };
  const issued = await request('/credentials', credentialRequest);
  assert.equal(issued.status, 200, `Issuance failed: ${issued.body.error ?? issued.status}`);
  const [credential, ...disclosures] = issued.body.credential.split('~');
  const { payload } = await jwtVerify(credential, await importJWK(await issuerJwk(), 'ES256'));
  assert.equal(await calculateJwkThumbprint(payload.cnf.jwk), await calculateJwkThumbprint(jwk));
  const claims = Object.fromEntries(disclosures.filter(Boolean)
    .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString()).slice(1)));
  assert.deepEqual(claims, APPROVED);
  evidence.credentialId = payload.jti; // joins the provenance record on the volume
  passed('saved token issued exactly the approved claims, bound to the holder key');

  await restart('credential issued');
  const proofReplay = await request('/credentials', credentialRequest);
  assert.equal(proofReplay.status, 400);
  assert.equal(proofReplay.body.credential, undefined);
  evidence.proofReplayAfterMs = Date.now() - mintedAt;
  assert(evidence.proofReplayAfterMs < NONCE_WINDOW_MS, 'INCONCLUSIVE: nonce had expired anyway; repeat with faster restarts');
  passed('used proof rejected after restart, inside its lifetime');
  assert.equal(await calculateJwkThumbprint(await issuerJwk()), keyBefore);
  evidence.issuerKeyThumbprint = keyBefore;
  passed('issuer key unchanged across all restarts');
  evidence.result = 'passed';
} catch (err) {
  evidence.result = 'failed';
  // Assertion diffs can quote response values; keep only the first line.
  evidence.failure = String(err.message).split('\n')[0];
  console.error(`FAIL  ${evidence.failure}`);
  process.exitCode = 1;
} finally {
  evidence.finishedAt = new Date().toISOString();
  const file = process.env.EVIDENCE_FILE ?? 'staging-signoff.json';
  writeFileSync(file, `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`\n${evidence.result.toUpperCase()}: evidence in ${file} (no codes, tokens, keys or holder data)`);
}
