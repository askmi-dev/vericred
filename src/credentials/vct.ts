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

function isAbsoluteUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || /\s/.test(value)) return false;
  try {
    return new URL(value).protocol.length > 1;
  } catch {
    return false;
  }
}

/** Startup check: every configured override must be an absolute URI. */
export function vctConfigErrors(config: Pick<VctConfig, 'credential'>): string[] {
  return Object.entries(config.credential.vct ?? {})
    .filter(([, value]) => !isAbsoluteUri(value))
    .map(([templateId, value]) => `credential.vct.${templateId} must be an absolute URI (e.g. a URN), got ${JSON.stringify(value)}`);
}

/** The `vct` to issue for a template. Throws on an invalid override (fail closed). */
export function resolveVct(config: VctConfig, templateId: string): string {
  const override = config.credential.vct?.[templateId];
  if (override !== undefined) {
    if (!isAbsoluteUri(override)) {
      throw new Error(`credential.vct.${templateId} must be an absolute URI (e.g. a URN)`);
    }
    return override;
  }
  if (!config.issuer?.url) throw new Error('issuer.url is required to derive a vct');
  const host = new URL(config.issuer.url).host.toLowerCase();
  return `urn:vericred:${encodeURIComponent(host)}:${templateId}`;
}
