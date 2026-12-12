/**
 * vct resolution (#45): a Collision-Resistant Name (RFC 7515 §2) per template,
 * separate from the internal template ID / credential_configuration_id.
 * Default: urn:vericred:<issuer-host>:<templateId>. A URN gives verifiers
 * nothing to fetch, so verifications cannot be observed by the issuer.
 */
import { describe, it, expect } from 'vitest';
import { resolveVct, vctConfigErrors } from '../vct.js';

const issuer = (url: string) => ({ issuer: { url } });

describe('resolveVct', () => {
  it('derives a URN from the issuer host and template ID', () => {
    expect(resolveVct({ ...issuer('https://issuer.example.de'), credential: {} }, 'AgeCredential'))
      .toBe('urn:vericred:issuer.example.de:AgeCredential');
  });

  it('percent-encodes a port so the host stays one URN segment', () => {
    expect(resolveVct({ ...issuer('http://localhost:3541'), credential: {} }, 'AgeCredential'))
      .toBe('urn:vericred:localhost%3A3541:AgeCredential');
  });

  it('ignores path, query and case differences of the issuer URL host', () => {
    expect(resolveVct({ ...issuer('https://Issuer.Example.de/base?x=1'), credential: {} }, 'AgeCredential'))
      .toBe('urn:vericred:issuer.example.de:AgeCredential');
  });

  it('uses a per-template override from config', () => {
    const config = { ...issuer('https://issuer.example.de'), credential: { vct: { AgeCredential: 'urn:eu:example:age:1' } } };
    expect(resolveVct(config, 'AgeCredential')).toBe('urn:eu:example:age:1');
    expect(resolveVct(config, 'EmployeeCredential')).toBe('urn:vericred:issuer.example.de:EmployeeCredential');
  });

  it('refuses an override that is not an absolute URI (fail closed)', () => {
    const config = { ...issuer('https://issuer.example.de'), credential: { vct: { AgeCredential: 'AgeCredential' } } };
    expect(() => resolveVct(config, 'AgeCredential')).toThrow(/vct/);
  });
});

describe('resolveVct: collision-resistant schemes only', () => {
  it.each(['Age:v1', 'x:1', 'http://types.example/age', 'mailto:a@b.example'])(
    'refuses %s as an override (not a collision-resistant name)',
    (value) => {
      const config = { ...issuer('https://issuer.example.de'), credential: { vct: { AgeCredential: value } } };
      expect(() => resolveVct(config, 'AgeCredential')).toThrow(/vct/);
    },
  );

  it.each(['urn:eu:example:age:1', 'https://types.example/age', 'did:web:types.example'])(
    'accepts %s as an override',
    (value) => {
      const config = { ...issuer('https://issuer.example.de'), credential: { vct: { AgeCredential: value } } };
      expect(resolveVct(config, 'AgeCredential')).toBe(value);
    },
  );
});

describe('vctConfigErrors (startup check)', () => {
  const known = ['A', 'B', 'AgeCredential'];

  it('reports every invalid override and accepts valid ones', () => {
    expect(vctConfigErrors({ credential: { vct: { A: 'urn:x:a', B: 'https://types.example/b' } } }, known)).toEqual([]);
    expect(vctConfigErrors({ credential: { vct: { A: 'plain', B: '' } } }, known)).toHaveLength(2);
    expect(vctConfigErrors({ credential: {} }, known)).toEqual([]);
  });

  it('reports an override for a template ID that does not exist (typo would be ignored silently)', () => {
    const errors = vctConfigErrors({ credential: { vct: { Agecredential: 'urn:eu:example:age:1' } } }, known);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(/Agecredential/);
    expect(errors[0]).toMatch(/AgeCredential/); // lists the known IDs
  });

  it('reports a non collision-resistant scheme', () => {
    expect(vctConfigErrors({ credential: { vct: { A: 'Age:v1' } } }, known)).toHaveLength(1);
  });
});
