import type { Router } from 'express';
import { Router as createRouter } from 'express';
import { loadConfig } from '../config/loader.js';
import { listTemplates, getTemplate } from '../credentials/registry.js';
import { resolveVct } from '../credentials/vct.js';
import { PROOF_SIGNING_ALGS } from './proof.js';
import { PRE_AUTHORIZED_CODE_GRANT } from './token.js';

/** Copies per batch request unless config.credential.batchSize says otherwise. */
export const DEFAULT_BATCH_SIZE = 10;

/** vct resolution errors already logged (see the metadata route). */
const loggedVctErrors = new Set<string>();

// Templates must be registered before metadata is served
import '../credentials/templates/age.js';
import '../credentials/templates/employee.js';
import '../credentials/templates/membership.js';

/**
 * OID4VCI Issuer Metadata
 * draft-ietf-oauth-openid4vci — /.well-known/openid-credential-issuer
 *
 * credential_configurations_supported: one entry per registered template,
 * using the configured credential type as the credential_configuration_id.
 *
 * Wallets read this to know:
 *   - which credential types are available
 *   - which format to request (dc+sd-jwt)
 *   - which proof types and algorithms are supported
 *   - which binding methods are supported (jwk thumbprint)
 */
export function createMetadataRouter(): Router {
  const router = createRouter();

  router.get('/.well-known/openid-credential-issuer', (_req, res) => {
    const config = loadConfig();
    const base = config.issuer.url;
    const fmt = config.credential.format ?? 'dc+sd-jwt';

    // Build one credential_configuration per registered template.
    // Only the configured type is "active" (i.e. actually issuable right now),
    // but wallets see all supported types so they can request the right one.
    const credentialConfigurations: Record<string, unknown> = {};

    for (const t of listTemplates()) {
      // OID4VCI 1.0: vct is REQUIRED for dc+sd-jwt. A template whose vct
      // override is invalid is left out, so no wallet can request it.
      let vct: string;
      try {
        vct = resolveVct(config, t.id);
      } catch (e) {
        // Logged once per message, not on every wallet fetch of the metadata.
        const msg = (e as Error).message;
        if (!loggedVctErrors.has(msg)) {
          loggedVctErrors.add(msg);
          console.error('[metadata] template left out:', msg);
        }
        continue;
      }
      credentialConfigurations[t.id] = {
        /**
         * Format identifier per OID4VCI draft-13+.
         * "dc+sd-jwt" = SD-JWT-based Verifiable Credential (draft-ietf-oauth-sd-jwt-vc).
         * Some wallets may still expect "vc+sd-jwt" (older drafts) — check your target wallet.
         */
        format: fmt,

        /** Credential type (Collision-Resistant Name), as issued in the vct claim. */
        vct,

        /**
         * Scope value a wallet can request at /token.
         * Matches credential_configuration_id by convention.
         */
        scope: t.id,

        /**
         * Binding methods: jwk = holder public key embedded in proof header.
         * The issued credential embeds that public key as cnf.jwk.
         */
        cryptographic_binding_methods_supported: ['jwk'],

        /** Signing algorithm used for the issuer JWT (ES256 / P-256). */
        credential_signing_alg_values_supported: ['ES256'],

        /**
         * Proof types supported for holder proof-of-possession.
         * proof_type: "jwt" with openid4vci-proof+jwt header typ.
         */
        proof_types_supported: {
          jwt: {
            proof_signing_alg_values_supported: [...PROOF_SIGNING_ALGS],
          },
        },

        /** Claim names that will appear in the credential (via selective disclosure). */
        claims: Object.fromEntries(
          [...t.requiredFields, ...listTemplates().find(x => x.id === t.id)?.requiredFields ?? []].map(
            f => [f, { mandatory: t.requiredFields.includes(f) }]
          )
        ),

        display: [
          {
            name: (() => {
              try { return getTemplate(t.id).displayName; } catch { return t.id; }
            })(),
            locale: 'en',
          },
        ],
      };
    }

    res.json({
      issuer: base,
      credential_issuer: base,
      credential_endpoint: `${base}/credentials`,
      token_endpoint: `${base}/token`,
      nonce_endpoint: `${base}/nonce`,

      display: [
        { name: config.issuer.name, locale: 'en' },
      ],

      credential_configurations_supported: credentialConfigurations,

      /**
       * OID4VCI 1.0 batch issuance: one request with N holder proofs returns
       * N copies, each bound to its own key. Wallets present a fresh copy
       * per verifier, so presentations can't be linked to each other.
       */
      batch_credential_issuance: { batch_size: config.credential.batchSize ?? DEFAULT_BATCH_SIZE },
    });
  });

  /**
   * OAuth 2.0 Authorization Server Metadata (RFC 8414). The issuer is its own
   * authorization server, and OID4VCI 1.0 wallets read the token endpoint
   * here, not from the issuer metadata. Lists only what /token accepts.
   * response_types_supported is left out: there is no authorization endpoint,
   * and OID4VCI 1.0 section 12.2.4 allows that for pre-authorized-code-only servers.
   */
  router.get('/.well-known/oauth-authorization-server', (_req, res) => {
    const base = loadConfig().issuer.url;
    res.json({
      issuer: base,
      token_endpoint: `${base}/token`,
      grant_types_supported: [PRE_AUTHORIZED_CODE_GRANT],
      token_endpoint_auth_methods_supported: ['none'],
      'pre-authorized_grant_anonymous_access_supported': true,
    });
  });

  return router;
}
