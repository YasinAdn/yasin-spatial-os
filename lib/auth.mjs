/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Stateless Admin Auth & Same-Origin CSRF Guard
   Constant-time SHA-256 compare · HMAC-SHA256 HttpOnly Cookie
   Fail-closed when ADMIN_PASSWORD is not configured
   ═══════════════════════════════════════════════════════════════ */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const COOKIE_NAME = 'ya_admin_session';
const SESSION_TTL_SEC = 12 * 60 * 60; // 12 hours

function loadEnvFile(filePath) {
  try {
    if (!fs.existsSync(filePath)) return;
    const content = fs.readFileSync(filePath, 'utf8');
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      if (!key || process.env[key]) continue;
      let val = line.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      process.env[key] = val;
    }
  } catch {
    // Ignore read errors on read-only serverless filesystems
  }
}

if (!process.env.ADMIN_PASSWORD) {
  loadEnvFile(path.join(ROOT, '.env.local'));
  loadEnvFile(path.join(ROOT, '.env'));
}

function getAdminSecret() {
  const pw = process.env.ADMIN_PASSWORD;
  return typeof pw === 'string' && pw.length > 0 ? pw : null;
}

export function isAdminConfigured() {
  return Boolean(getAdminSecret());
}

function deriveSigningKey() {
  const secret = getAdminSecret();
  if (!secret) return null;
  const scope = process.env.DATABASE_URL || 'local';
  return crypto
    .createHmac('sha256', secret)
    .update(`ya-os-admin-v1:${scope}`)
    .digest();
}

export function verifyAdminPassword(candidate) {
  const secret = getAdminSecret();
  if (!secret || typeof candidate !== 'string' || !candidate.length) return false;
  const a = crypto.createHash('sha256').update(candidate, 'utf8').digest();
  const b = crypto.createHash('sha256').update(secret, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

function isSecureRequest(req) {
  const proto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  if (req?.socket?.encrypted) return true;
  return false;
}

function signPayload(encodedPayload, key) {
  return crypto.createHmac('sha256', key).update(encodedPayload).digest('base64url');
}

export function issueAdminCookie(req) {
  const key = deriveSigningKey();
  if (!key) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    role: 'admin',
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SEC,
  })).toString('base64url');
  const sig = signPayload(payload, key);
  const secure = isSecureRequest(req) ? '; Secure' : '';
  return `${COOKIE_NAME}=${payload}.${sig}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_SEC}${secure}`;
}

export function clearAdminCookie(req) {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
}

export function isAdminRequest(req) {
  const key = deriveSigningKey();
  if (!key) return false;
  const cookies = parseCookies(req?.headers?.cookie);
  const token = cookies[COOKIE_NAME];
  if (!token || typeof token !== 'string') return false;
  const dot = token.indexOf('.');
  if (dot <= 0) return false;
  const payload = token.slice(0, dot);
  const providedSig = token.slice(dot + 1);
  if (!payload || !providedSig) return false;

  const expectedSig = signPayload(payload, key);
  const bufA = Buffer.from(providedSig, 'utf8');
  const bufB = Buffer.from(expectedSig, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) return false;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    const nowSec = Math.floor(Date.now() / 1000);
    return parsed?.v === 1 && parsed?.role === 'admin' && Number(parsed?.exp) > nowSec;
  } catch {
    return false;
  }
}

export function verifySameOrigin(req) {
  const headers = req?.headers || {};
  const secFetchSite = String(headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite === 'cross-site') {
    return { ok: false, error: 'Cross-site request rejected (CSRF guard).' };
  }

  const origin = headers.origin;
  if (!origin) {
    // Allow same-origin requests without Origin header and non-browser CLI clients
    return { ok: true };
  }

  const reqHost = String(headers['x-forwarded-host'] || headers.host || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (!reqHost) return { ok: true };

  try {
    const originHost = new URL(String(origin)).host.toLowerCase();
    if (originHost !== reqHost) {
      return { ok: false, error: 'Origin mismatch rejected (CSRF guard).' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: 'Invalid Origin header rejected (CSRF guard).' };
  }
}
