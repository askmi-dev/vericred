/**
 * Content-Security-Policy for the admin console and admin routes (#49).
 *
 * Escaping in the console pages (stitch-out/public/assets/console-escape.js)
 * is the first line of defence against injected markup. This CSP is the
 * second: an injected <script> or on*= handler does not run, because only
 * same-origin script files and inline scripts carrying this response's nonce
 * are allowed.
 *
 * Deliberate allowances, each a known limit:
 * - style-src 'unsafe-inline': the Tailwind runtime compiler and the pages
 *   inject <style> elements and style attributes. CSS injection is a much
 *   smaller risk than script injection, but it is not zero.
 * - fonts.googleapis.com / fonts.gstatic.com: the console layout loads Google
 *   Fonts. That lets Google see admin page views (IP address). Self-hosting
 *   the fonts would remove both this allowance and that data flow.
 */
import { randomBytes } from 'crypto';
import { readFile } from 'fs/promises';
import type { Request, Response, NextFunction } from 'express';

/**
 * same-origin, not no-referrer: with no-referrer Chrome sends `Origin: null`
 * on the login form POST, and the login CSRF origin check rejects it (403).
 * same-origin keeps Origin/Referer for our own requests and sends nothing
 * to other sites.
 */
export const REFERRER_POLICY = 'same-origin';

/** CSP for console pages, which run their own scripts. */
export function consoleCsp(nonce: string): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** CSP for server-rendered admin HTML (e.g. /admin/login) and admin JSON: no script at all. */
export const ADMIN_CSP = [
  "default-src 'none'",
  "script-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src 'self'",
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');

/** Give every <script> tag of a trusted page the response nonce. */
export function addScriptNonce(html: string, nonce: string): string {
  return html.replace(/<script\b/gi, `<script nonce="${nonce}"`);
}

/** Baseline headers for /admin and /console; console pages replace the CSP with a nonce CSP. */
export function adminSecurityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('Content-Security-Policy', ADMIN_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', REFERRER_POLICY);
  next();
}

/**
 * Send a built console page with a fresh nonce (128 bit) on every script tag
 * and the matching CSP. The page is not cached: a cached copy would carry a
 * stale nonce.
 */
export async function sendConsolePage(res: Response, filePath: string): Promise<void> {
  let html: string;
  try {
    html = await readFile(filePath, 'utf-8');
  } catch {
    res.status(404).send('Not Found');
    return;
  }
  const nonce = randomBytes(16).toString('base64');
  res.setHeader('Content-Security-Policy', consoleCsp(nonce));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', REFERRER_POLICY);
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(addScriptNonce(html, nonce));
}
