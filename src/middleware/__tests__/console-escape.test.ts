/**
 * #49: the shared escapeHtml of the admin console
 * (stitch-out/public/assets/console-escape.js), and a guard that every
 * console page uses it for server data put into innerHTML.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'fs';
import path from 'path';

const SCRIPT = 'stitch-out/public/assets/console-escape.js';
const PAGES = 'stitch-out/src/pages/console';

function loadEscape(): (v: unknown) => string {
  const win: Record<string, unknown> = {};
  new Function('window', readFileSync(SCRIPT, 'utf-8'))(win);
  return win['escapeHtml'] as (v: unknown) => string;
}

describe('console escapeHtml', () => {
  const escapeHtml = loadEscape();

  it.each([
    ['<img src=x onerror=alert(1)>', '&lt;img src=x onerror=alert(1)&gt;'],
    ['"><script>alert(1)</script>', '&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;'],
    ["' onmouseover='x", '&#39; onmouseover=&#39;x'],
    ['a & b', 'a &amp; b'],
    ['`${x}`', '&#96;${x}&#96;'],
  ])('escapes %s', (input, expected) => {
    expect(escapeHtml(input)).toBe(expected);
  });

  it('renders null and undefined as empty, numbers as text', () => {
    expect(escapeHtml(null)).toBe('');
    expect(escapeHtml(undefined)).toBe('');
    expect(escapeHtml(42)).toBe('42');
  });
});

describe('console pages', () => {
  const pages = readdirSync(PAGES).filter(f => f.endsWith('.astro'));

  it('load the shared escape script through the admin layout', () => {
    const layout = readFileSync('stitch-out/src/layouts/AdminLayout.astro', 'utf-8');
    expect(layout).toContain('src="/assets/console-escape.js"');
  });

  it('define no private escapeHtml copies', () => {
    for (const f of pages) {
      expect(readFileSync(path.join(PAGES, f), 'utf-8'), f).not.toMatch(/function\s+escapeHtml\s*\(/);
    }
  });

  /**
   * Every ${...} inside a template literal that is assigned to innerHTML
   * must be escapeHtml(...) or a value listed as computed by the page itself.
   * A new unescaped interpolation fails here and has to be justified.
   */
  it('interpolate server data into innerHTML only through escapeHtml', () => {
    // Local values the pages compute from fixed strings, never from server data.
    const pageComputed = new Set([
      'statusBadge', 'revokeBtn', 'revokeButton', 'connectorDot', 'cardClass', 'badgeColor',
      'statusIcon', 'statusColor', 'optionsHtml', 'color', 'icon', 'selected',
      "type === 'postgres' ? 'postgres://user:pass@localhost:5432/db' : 'mysql://user:pass@localhost:3306/db'",
      "t.id === activeTemplateId ? 'selected' : ''",
      "r === current ? 'selected' : ''",
      "hasPw ? 'text-emerald-500' : 'text-slate-600'", "hasPw ? 'Custom PW' : 'Default'",
      // holders.astro escapes these into locals first (const id = escapeHtml(h.id) ...),
      // credentialCount is Number(...), date an ISO string built by the page.
      'id', 'id.slice(-8)', 'email', 'firstName', 'lastName', 'region', 'credentialCount', 'date',
      // schema.astro: counters written via textContent, not innerHTML.
      'mappedCount', 'totalRequired',
    ]);
    const offenders: string[] = [];
    for (const f of pages) {
      const src = readFileSync(path.join(PAGES, f), 'utf-8');
      for (const m of src.matchAll(/\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g)) {
        const expr = m[1]!.trim();
        if (/^escapeHtml\(/.test(expr) || pageComputed.has(expr)) continue;
        // Interpolations outside innerHTML templates (toasts, fetch URLs, textContent) are out of scope.
        const before = src.slice(0, m.index);
        const lastAssign = before.lastIndexOf('innerHTML');
        const lastEnd = Math.max(before.lastIndexOf('`;'), before.lastIndexOf("').join"), before.lastIndexOf('`).join'), before.lastIndexOf('}).join'));
        if (lastAssign === -1 || lastEnd > lastAssign) continue;
        offenders.push(`${f}: \${${expr}}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});
