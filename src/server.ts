import express from 'express';
import rateLimit from 'express-rate-limit';
import path from 'path';
import { isPathWithinRoot } from './util/path-containment.js';
import { loadConfig } from './config/loader.js';
import { noteMetadataRequest, observedOrigin, getIssuerUrlStatus, startupIssuerUrlWarning } from './config/issuer-url-check.js';
import { checkStatusListStore, cleanUpStatusListTempFiles, lockStatusListStore, StatusListUnavailableError } from './revocation/statuslist.js';
import { loadSecrets } from './config/secrets.js';
import { getKeyProvider } from './keys/provider.js';
import { createDidRouter } from './did/publisher.js';
import { createMetadataRouter } from './oid4vci/metadata.js';
import { createTokenRouter } from './oid4vci/token.js';
import { createCredentialRouter } from './oid4vci/issuer.js';
import { createOfferRouter } from './oid4vci/offer.js';
import { createAdminRouter } from './admin/router.js';
import { createRevocationRouter } from './revocation/router.js';
import { createConsentRouter } from './oid4vci/consent.js';
import { requireAdmin } from './middleware/auth.js';
import { generateHolders } from './connectors/generator.js';
import { logStartup, markProcessStart } from './admin/runtime.js';
import { buildConnector } from './connectors/index.js';
import { getTemplate, listTemplates } from './credentials/registry.js';
import { vctConfigErrors } from './credentials/vct.js';
import { adminSecurityHeaders, sendConsolePage } from './middleware/csp.js';

// Register all built-in templates (side-effect imports)
import './credentials/templates/age.js';
import './credentials/templates/employee.js';
import './credentials/templates/membership.js';

try {
  const explicitEnv = { ...process.env };
  process.loadEnvFile();
  for (const [key, value] of Object.entries(explicitEnv)) {
    if (value !== undefined) process.env[key] = value;
  }
} catch {
  // Ignore error if .env file is missing
}

const hostedVerifierEnabled = process.env.ENABLE_HOSTED_VERIFIER === 'true';
if (hostedVerifierEnabled && process.env.NODE_ENV === 'production'
    && process.env.ENABLE_HOSTED_VERIFIER_CONFIRM !== 'yes') {
  throw new Error('Hosted verifier disabled in production: ENABLE_HOSTED_VERIFIER_CONFIRM=yes required. Resolve verifier security backlog before re-enabling.');
}

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const config = loadConfig();
const secrets = loadSecrets();
const dataPath = config.dataSource.path ?? './data/holders.json';

// --- Startup: fail-fast template validation ---
{
  let startupOk = true;
  console.log('[startup] Validating credential template config...');

  // 1. Check configured type exists
  let template;
  try {
    template = getTemplate(config.credential.type);
  } catch (e) {
    console.error('[startup] FATAL: ' + (e as Error).message);
    console.error('[startup] Available types: ' + listTemplates().map(t => t.id).join(', '));
    startupOk = false;
  }

  // 2. Check vct overrides for every template, independent of the default
  // type: an invalid or mistyped one would otherwise be burned into credentials.
  const vctErrors = vctConfigErrors(config, listTemplates().map(t => t.id));
  if (vctErrors.length > 0) {
    console.error('[startup] FATAL: vct configuration errors:');
    for (const err of vctErrors) console.error('  - ' + err);
    startupOk = false;
  }

  if (template) {
    // 2b. Check field mappings cover required fields
    const mappingErrors = template.validateMappings(config.fieldMappings);
    if (mappingErrors.length > 0) {
      console.error('[startup] FATAL: Field mapping errors for ' + config.credential.type + ':');
      for (const err of mappingErrors) console.error('  - ' + err);
      startupOk = false;
    }

    // 3. Check templateOptions (if template supports it)
    if (template.validateOptions) {
      const optErrors = template.validateOptions(config.templateOptions ?? {});
      if (optErrors.length > 0) {
        console.error('[startup] FATAL: templateOptions errors for ' + config.credential.type + ':');
        for (const err of optErrors) console.error('  - ' + err);
        startupOk = false;
      }
    }

    if (startupOk) {
      console.log('[startup] Template "' + config.credential.type + '" OK');
    }
  }

  const isUnconfigured = config.issuer.name === 'VeriCred Issuer' && config.issuer.did.includes('localhost');

  if (!startupOk && !isUnconfigured) {
    console.error('[startup] Configuration errors found. Refusing to start.');
    process.exit(1);
  } else if (!startupOk && isUnconfigured) {
    console.warn('[startup] WARNING: Gateway is unconfigured. Redirecting to setup wizard.');
  }
}

// --- Startup: revocation store integrity (#44) ---
// Independent of configuration state: a lost, corrupt or foreign revocation
// store must never be replaced by a fresh list that reads every credential
// as valid. Refuse to start; the files stay untouched for restore. The writer
// lock comes first, so a second process never reads or creates the store.
try {
  lockStatusListStore();
  checkStatusListStore();
  cleanUpStatusListTempFiles();
} catch (e) {
  if (!(e instanceof StatusListUnavailableError)) throw e;
  console.error('[startup] FATAL: ' + e.message);
  console.error('[startup] Revocation store cannot be used safely. Refusing to start.');
  process.exit(1);
}

// Startup
markProcessStart();
const sessionId = logStartup(5);

// Synthetic holders only in DEMO_MODE - never in production
if (process.env['DEMO_MODE'] === 'true' && process.env['NODE_ENV'] === 'production') {
  // #32: hard misconfiguration. Refuse to start rather than issue unbound
  // credentials (or seed synthetic holders) in a production deployment.
  console.error('[startup] FATAL: DEMO_MODE=true is incompatible with NODE_ENV=production. ' +
    'DEMO_MODE disables holder binding and generates synthetic holders; a production gateway must have both off. ' +
    'Remove DEMO_MODE (or set it to false) and restart.');
  process.exit(1);
}
if (process.env['DEMO_MODE'] === 'true') {
  generateHolders(5, secrets.pseudonymSecret, sessionId, dataPath);
  console.log('  [DEMO_MODE] Synthetic holders generated. Set DEMO_MODE=false for production.');
} else {
  console.log('  [INFO] DEMO_MODE not set - no synthetic holders generated.');
}

// Data connector
const connector = buildConnector(config);
const lookup = (id: string) => connector.lookup(id);

// Public routes (wallet-facing)
app.use(createDidRouter());
// Advisory: does the URL wallets fetch metadata from match issuer.url?
app.get('/.well-known/openid-credential-issuer', (req, _res, next) => {
  noteMetadataRequest(loadConfig().issuer.url, observedOrigin(req.headers, req.protocol));
  next();
});
app.use(createMetadataRouter());
app.use(createTokenRouter());
// Bearer-token authenticated (lookupAccessToken), but still unauthenticated
// at the network level -- rate-limit to bound brute-forcing access tokens
// and repeated proof-verification attempts.
app.use('/credentials', rateLimit({ windowMs: 15 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false }));
app.use(createCredentialRouter(secrets.pseudonymSecret));
if (hostedVerifierEnabled) {
  const { createOid4vpRouter } = await import('./oid4vp/router.js');
  app.use(createOid4vpRouter());
}

// Public, unauthenticated consent surface (GET .../claims, POST .../decide,
// and the page shell below) -- rate-limited since there's no auth gate.
app.use('/consent', rateLimit({ windowMs: 15 * 60 * 1000, max: 60, standardHeaders: true, legacyHeaders: false }));
app.use(createConsentRouter());

// :id is constrained to the exact format createConsentRecord generates
// (32 hex chars); it is never read below -- the file served is a static
// SPA shell regardless of :id -- but the constraint rejects malformed ids
// with a plain 404 up front instead of reaching sendFile at all.
//
// FRONTEND_DIST_PATH (deploy-time server config, not request data) is
// resolved and then verified to be PROJECT_ROOT itself or a real
// descendant of it before use (see util/path-containment.ts for why a
// plain startsWith check -- CodeQL's own documented path-injection fix --
// isn't actually sufficient here).
const PROJECT_ROOT = path.resolve('.');
app.get('/consent/:id([0-9a-f]{32})', (_req, res) => {
  const envDistPath = process.env.FRONTEND_DIST_PATH;
  const resolvedDistPath = path.resolve(envDistPath || 'stitch-out/dist');
  if (!isPathWithinRoot(resolvedDistPath, PROJECT_ROOT)) {
    res.status(500).json({ error: 'invalid_frontend_dist_path' });
    return;
  }
  res.sendFile('consent/index.html', { root: resolvedDistPath });
});

// Security headers for everything under /admin and /console (#49): a
// script-free CSP, nosniff, no framing. Console pages replace the CSP with a
// per-response nonce CSP in sendConsolePage.
app.use(['/admin', '/console'], adminSecurityHeaders);

// Console routes (Admin only)
app.use('/console', requireAdmin);

app.get('/console', (_req, res) => {
  res.redirect('/console/dashboard');
});

app.get('/console/:page(dashboard|holders|schema|monitor|logo|security|setup|revoke)', (req, res) => {
  const page = req.params.page;
  const distPath = process.env.FRONTEND_DIST_PATH || 'stitch-out/dist';

  // Check if setup is needed
  if (page !== 'setup') {
    const config = loadConfig();
    const isUnconfigured = config.issuer.name === 'VeriCred Issuer' && config.issuer.did.includes('localhost');
    if (isUnconfigured) {
      res.redirect('/console/setup');
      return;
    }
  }

  void sendConsolePage(res, path.resolve(path.join(distPath, `console/${page}/index.html`)));
});

app.get('/console/:page(dashboard|holders|schema|monitor|logo|security|setup|revoke)/index.html', (req, res) => {
  const page = req.params.page;
  const distPath = process.env.FRONTEND_DIST_PATH || 'stitch-out/dist';

  if (page !== 'setup') {
    const config = loadConfig();
    const isUnconfigured = config.issuer.name === 'VeriCred Issuer' && config.issuer.did.includes('localhost');
    if (isUnconfigured) {
      res.redirect('/console/setup');
      return;
    }
  }

  void sendConsolePage(res, path.resolve(path.join(distPath, `console/${page}/index.html`)));
});

// Dev routes (Development only)
if (process.env['NODE_ENV'] === 'development') {
  const distPath = process.env.FRONTEND_DIST_PATH || 'stitch-out/dist';
  app.get('/dev', (_req, res) => {
    res.redirect('/dev/navigator');
  });
  app.get('/dev/navigator', (_req, res) => {
    res.sendFile(path.resolve(path.join(distPath, 'dev/navigator/index.html')));
  });
  app.get('/dev/navigator/index.html', (_req, res) => {
    res.sendFile(path.resolve(path.join(distPath, 'dev/navigator/index.html')));
  });
} else {
  app.use('/dev', (_req, res) => {
    res.status(404).send('Not Found');
  });
}

// Protected routes (admin only)
app.use('/offer', rateLimit({ windowMs: 15 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false }));
app.use('/offer', requireAdmin);
app.use(createOfferRouter(lookup));
app.use(createRevocationRouter());
app.use(createAdminRouter(connector));

// Public static files fallback
const distPath = process.env.FRONTEND_DIST_PATH || 'stitch-out/dist';
app.use(express.static(path.resolve(distPath)));

// Health (public, no PII)
// Stays 200 / status ok on an issuer URL mismatch: it is a config warning, not
// a liveness failure, and platform healthchecks must not restart-loop on it.
app.get('/health', (_req, res) => res.json({
  status: 'ok',
  issuer: config.issuer.did,
  issuerUrl: getIssuerUrlStatus(loadConfig().issuer.url),
}));

// Public Info (for white-label landing page)
app.get('/api/info', (_req, res) => {
  const cfg = loadConfig();
  const isConfigured = cfg.issuer.name !== 'VeriCred Issuer' && !cfg.issuer.did.includes('localhost');
  res.json({
    issuerName: cfg.issuer.name,
    issuerDid: cfg.issuer.did,
    isConfigured,
    supportedTemplates: listTemplates().map(t => ({ id: t.id, name: t.id.replace('Credential', '') }))
  });
});

const PORT = process.env['PORT'] ?? 3100;
export const SERVER_STARTED_AT = new Date();

await getKeyProvider().getActiveKey();

app.listen(PORT, () => {
  console.log('');
  console.log('VeriCred running at ' + config.issuer.url);
  console.log('  Admin:    ' + config.issuer.url + '/admin');
  console.log('  DID:      ' + config.issuer.url + '/.well-known/did.json');
  console.log('  Metadata: ' + config.issuer.url + '/.well-known/openid-credential-issuer');
  console.log('');
  const urlWarning = startupIssuerUrlWarning(config.issuer.url);
  if (urlWarning) console.warn(urlWarning);
});
