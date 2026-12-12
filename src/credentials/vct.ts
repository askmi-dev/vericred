/**
 * Verifiable Credential Type (`vct`) for SD-JWT VCs (#45).
 *
 * SD-JWT VC draft-11 requires `vct` to be a Collision-Resistant Name
 * (RFC 7515 §2); OID4VCI 1.0 requires it in issuer metadata. It is kept
 * separate from the internal template ID, which stays the
 * credential_configuration_id and the input to the pairwise pseudonym.
 *
 * Default: urn:vericred:<issuer-host>:<templateId>. A URN gives verifiers
 * nothing to fetch, so presenting a credential never makes a verifier
 * contact the issuer (no verification tracking via Type Metadata lookups).
 * The host scopes the name to the operator's domain; a port is
 * percent-encoded (as in did:web) so it stays one URN segment.
 * Operators can set their own value per template via credential.vct, e.g.
 * an ecosystem-defined type.
 *
 * The value is burned into every credential: changing the issuer host or an
 * override changes the vct of NEW credentials only.
 */

type VctConfig = {
  issuer?: { url: string };
  credential: { vct?: Record<string, string> };
};

/**
 * Collision-resistant forms only (RFC 7515 §2: a name in a namespace the
 * operator controls): urn:<nid>:<nss>, https://<host>/..., did:<method>:<id>.
 * Other schemes (http:, mailto:, ad-hoc `Age:v1`) are refused.
 */
function isCollisionResistantName(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || /\s/.test(value)) return false;
  if (/^urn:[a-z0-9][a-z0-9-]{0,31}:[^:]/i.test(value)) return true;
  if (/^did:[a-z0-9]+:[^:]/.test(value)) return true;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.hostname.length > 0 && /^https:\/\//i.test(value);
  } catch {
    return false;
  }
}

const OVERRIDE_RULE = 'must be a urn:, https:// or did: name';

/**
 * Startup check. Reports overrides that are not collision-resistant names and
 * overrides for template IDs that do not exist: a typo there would otherwise
 * be ignored silently and the default vct burned in instead.
 */
export function vctConfigErrors(
  config: Pick<VctConfig, 'credential'>,
  knownTemplateIds: readonly string[],
): string[] {
  const errors: string[] = [];
  for (const [templateId, value] of Object.entries(config.credential.vct ?? {})) {
    if (!knownTemplateIds.includes(templateId)) {
      errors.push(`credential.vct.${templateId}: no such template (known: ${knownTemplateIds.join(', ')})`);
    }
    if (!isCollisionResistantName(value)) {
      errors.push(`credential.vct.${templateId} ${OVERRIDE_RULE}, got ${JSON.stringify(value)}`);
    }
  }
  return errors;
}

/** The `vct` to issue for a template. Throws on an invalid override (fail closed). */
export function resolveVct(config: VctConfig, templateId: string): string {
  const override = config.credential.vct?.[templateId];
  if (override !== undefined) {
    if (!isCollisionResistantName(override)) {
      throw new Error(`credential.vct.${templateId} ${OVERRIDE_RULE}`);
    }
    return override;
  }
  if (!config.issuer?.url) throw new Error('issuer.url is required to derive a vct');
  const host = new URL(config.issuer.url).host.toLowerCase();
  return `urn:vericred:${encodeURIComponent(host)}:${templateId}`;
}
