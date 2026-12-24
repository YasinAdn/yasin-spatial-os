/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Live Domain Security & DNS Auditor + Neon Inbox
   Strict SSRF guard · Real DNS/TLS/Header Grading · Neon Postgres
   Supports both local server.mjs and Vercel Serverless API
   ═══════════════════════════════════════════════════════════════ */

import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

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

if (!process.env.DATABASE_URL) {
  loadEnvFile(path.join(ROOT, '.env.local'));
  loadEnvFile(path.join(ROOT, '.env'));
}

let sqlClient = null;
let sqlChecked = false;
let schemaReadyPromise = null;
const memAudits = [];
const memMessages = [];
let memMsgSeq = 1;

async function getSql() {
  if (sqlChecked) return sqlClient;
  sqlChecked = true;
  if (!process.env.DATABASE_URL) {
    sqlClient = null;
    return null;
  }
  try {
    const mod = await import('@neondatabase/serverless');
    sqlClient = mod.neon(process.env.DATABASE_URL);
    return sqlClient;
  } catch {
    sqlClient = null;
    return null;
  }
}

async function ensureExtraTables(sql) {
  if (schemaReadyPromise) return schemaReadyPromise;
  schemaReadyPromise = (async () => {
    await sql`
      CREATE TABLE IF NOT EXISTS soc_audits (
        id BIGSERIAL PRIMARY KEY,
        domain TEXT NOT NULL,
        grade TEXT NOT NULL,
        score INT NOT NULL,
        ipv4 TEXT,
        tls_protocol TEXT,
        tls_issuer TEXT,
        tls_days_left INT,
        has_spf BOOLEAN NOT NULL DEFAULT FALSE,
        has_dmarc BOOLEAN NOT NULL DEFAULT FALSE,
        latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_soc_audits_created_at ON soc_audits (created_at DESC)`;
    await sql`
      CREATE TABLE IF NOT EXISTS soc_messages (
        id BIGSERIAL PRIMARY KEY,
        sender_name TEXT NOT NULL,
        sender_email TEXT,
        topic TEXT NOT NULL,
        message TEXT NOT NULL,
        ip TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_soc_messages_created_at ON soc_messages (created_at DESC)`;
  })().catch((err) => {
    schemaReadyPromise = null;
    throw err;
  });
  return schemaReadyPromise;
}

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function sanitizeDomain(input) {
  let d = String(input || '').trim().toLowerCase();
  if (!d) return { ok: false, error: 'Enter a domain name (e.g. cloudflare.com).' };
  d = d.replace(/^https?:\/\//i, '');
  d = d.split('/')[0].split('?')[0].split('#')[0].trim();
  if (d.includes('@')) d = d.split('@').pop();
  if (d.includes(':') && !d.startsWith('[')) d = d.split(':')[0];
  d = d.replace(/\.+$/, '');

  if (d === 'localhost' || d.endsWith('.localhost') || d.endsWith('.local') || d.endsWith('.internal')) {
    return { ok: false, error: 'Blocked: local or internal hostnames cannot be audited (SSRF guard).' };
  }
  if (net.isIP(d) !== 0) {
    return { ok: false, error: 'Enter a public domain hostname rather than a raw IP address.' };
  }
  if (d.length > 253 || !HOSTNAME_RE.test(d)) {
    return { ok: false, error: 'Invalid domain format. Example: cloudflare.com' };
  }
  return { ok: true, domain: d };
}

export function isPrivateOrReservedIp(rawIp) {
  let ip = String(rawIp || '').trim().toLowerCase();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (ip.startsWith('fe80') || ip.startsWith('ff')) return true;
    return false;
  }

  return true;
}

function withTimeout(promise, ms, fallback = null) {
  let timer;
  return Promise.race([
    promise.catch(() => fallback),
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(fallback), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

function inspectTls(domain) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (obj) => {
      if (settled) return;
      settled = true;
      resolve(obj);
    };

    const socket = tls.connect({
      host: domain,
      port: 443,
      servername: domain,
      rejectUnauthorized: false,
      timeout: 4500,
    });

    const timer = setTimeout(() => {
      socket.destroy();
      finish({ available: false, error: 'TLS handshake timeout' });
    }, 4800);

    socket.once('secureConnect', () => {
      clearTimeout(timer);
      try {
        const cert = socket.getPeerCertificate(false) || {};
        const cipher = socket.getCipher() || {};
        const protocol = socket.getProtocol() || 'Unknown';
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
        const daysLeft = validTo ? Math.floor((validTo.getTime() - Date.now()) / 86400000) : null;
        const sanRaw = cert.subjectaltname ? String(cert.subjectaltname) : '';
        const sanCount = sanRaw ? sanRaw.split(',').length : 0;

        finish({
          available: true,
          valid: Boolean(socket.authorized),
          authError: socket.authorized ? null : (socket.authorizationError || null),
          protocol,
          cipher: cipher.name || 'Unknown',
          subject: cert.subject?.CN || domain,
          issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown CA',
          validFrom: validFrom ? validFrom.toISOString().slice(0, 10) : '—',
          validTo: validTo ? validTo.toISOString().slice(0, 10) : '—',
          daysLeft,
          sanCount,
        });
      } catch (err) {
        finish({ available: false, error: err.message });
      } finally {
        socket.end();
      }
    });

    socket.once('error', (err) => {
      clearTimeout(timer);
      finish({ available: false, error: err.message });
    });

    socket.once('timeout', () => {
      clearTimeout(timer);
      socket.destroy();
      finish({ available: false, error: 'TLS socket timeout' });
    });
  });
}

async function fetchSecurityHeaders(domain, tlsProtocol) {
  const url = `https://${domain}/`;
  const t0 = performance.now();
  let res = null;

  const tryFetch = async (method) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      return await fetch(url, {
        method,
        redirect: 'follow',
        signal: controller.signal,
        headers: { 'User-Agent': 'YA-OS-NetCheck/3.0 (+https://yasin-spatial-os.vercel.app)' },
      });
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    res = await tryFetch('HEAD');
    if (res.status === 405 || res.status === 501) {
      res = await tryFetch('GET');
    }
  } catch (err) {
    return {
      ok: false,
      latencyMs: Number((performance.now() - t0).toFixed(1)),
      statusCode: 0,
      server: '—',
      score: 0,
      grade: 'F',
      checks: [],
      error: err.message || 'HTTPS request failed',
    };
  }

  const latencyMs = Number((performance.now() - t0).toFixed(1));
  const h = res.headers;
  const hsts = h.get('strict-transport-security') || '';
  const csp = h.get('content-security-policy') || '';
  const xcto = h.get('x-content-type-options') || '';
  const xfo = h.get('x-frame-options') || '';
  const refPol = h.get('referrer-policy') || '';
  const permPol = h.get('permissions-policy') || '';
  const coop = h.get('cross-origin-opener-policy') || '';
  const hasFrameAncestors = /frame-ancestors/i.test(csp);
  const isTls13 = String(tlsProtocol || '').includes('1.3');

  const checks = [
    { key: 'Strict-Transport-Security', points: 20, pass: Boolean(hsts), value: hsts ? hsts.slice(0, 96) : 'Missing' },
    { key: 'Content-Security-Policy', points: 20, pass: Boolean(csp), value: csp ? `${csp.slice(0, 88)}${csp.length > 88 ? '…' : ''}` : 'Missing' },
    { key: 'X-Content-Type-Options', points: 15, pass: xcto.toLowerCase().includes('nosniff'), value: xcto || 'Missing' },
    { key: 'X-Frame-Options / frame-ancestors', points: 15, pass: Boolean(xfo) || hasFrameAncestors, value: xfo || (hasFrameAncestors ? 'CSP frame-ancestors' : 'Missing') },
    { key: 'Referrer-Policy', points: 10, pass: Boolean(refPol), value: refPol || 'Missing' },
    { key: 'Permissions-Policy', points: 10, pass: Boolean(permPol), value: permPol ? `${permPol.slice(0, 88)}${permPol.length > 88 ? '…' : ''}` : 'Missing' },
    { key: 'TLS 1.3 / Cross-Origin-Opener-Policy', points: 10, pass: isTls13 || Boolean(coop), value: isTls13 ? `TLSv1.3${coop ? ` · ${coop}` : ''}` : (coop || `TLS: ${tlsProtocol || 'Unknown'}`) },
  ];

  const score = checks.reduce((sum, c) => sum + (c.pass ? c.points : 0), 0);
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    ok: true,
    latencyMs,
    statusCode: res.status,
    server: h.get('server') || h.get('x-powered-by') || 'Hidden / Edge',
    score,
    grade,
    checks,
  };
}

function formatAuditRow(row) {
  return {
    id: row.id,
    domain: row.domain,
    grade: row.grade,
    score: Number(row.score || 0),
    ipv4: row.ipv4 || '—',
    tlsProtocol: row.tls_protocol || '—',
    tlsIssuer: row.tls_issuer || '—',
    tlsDaysLeft: row.tls_days_left !== null && row.tls_days_left !== undefined ? Number(row.tls_days_left) : null,
    hasSpf: Boolean(row.has_spf),
    hasDmarc: Boolean(row.has_dmarc),
    latencyMs: Number(Number(row.latency_ms || 0).toFixed(1)),
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
  };
}

export async function getRecentAudits(limit = 8) {
  const safeLimit = Math.max(1, Math.min(20, Number(limit) || 8));
  const sql = await getSql();
  if (!sql) return { storage: 'memory', recentAudits: memAudits.slice(0, safeLimit) };
  await ensureExtraTables(sql);
  const rows = await sql`SELECT * FROM soc_audits ORDER BY id DESC LIMIT ${safeLimit}`;
  return { storage: 'neon', recentAudits: rows.map(formatAuditRow) };
}

export async function auditDomain(rawDomain) {
  const check = sanitizeDomain(rawDomain);
  if (!check.ok) return check;
  const domain = check.domain;

  // Resolve A & AAAA first for strict SSRF validation
  const [aRecs, aaaaRecs] = await Promise.all([
    withTimeout(dns.resolve4(domain), 4000, []),
    withTimeout(dns.resolve6(domain), 4000, []),
  ]);

  const allIps = [...(Array.isArray(aRecs) ? aRecs : []), ...(Array.isArray(aaaaRecs) ? aaaaRecs : [])];
  if (!allIps.length) {
    return { ok: false, error: `DNS lookup returned no A/AAAA records for "${domain}".` };
  }
  if (allIps.some((ip) => isPrivateOrReservedIp(ip))) {
    return { ok: false, error: 'Blocked: private or internal IP addresses cannot be audited (SSRF guard).' };
  }

  // Run remaining DNS records + TLS inspection in parallel
  const [mxRecs, nsRecs, txtRecs, dmarcRecs, tlsInfo] = await Promise.all([
    withTimeout(dns.resolveMx(domain), 4000, []),
    withTimeout(dns.resolveNs(domain), 4000, []),
    withTimeout(dns.resolveTxt(domain), 4000, []),
    withTimeout(dns.resolveTxt(`_dmarc.${domain}`), 4000, []),
    inspectTls(domain),
  ]);

  const hdrInfo = await fetchSecurityHeaders(domain, tlsInfo.protocol);

  const flatTxt = (Array.isArray(txtRecs) ? txtRecs : []).map((chunks) => chunks.join(''));
  const flatDmarc = (Array.isArray(dmarcRecs) ? dmarcRecs : []).map((chunks) => chunks.join(''));
  const spfRecord = flatTxt.find((t) => /^v=spf1\b/i.test(t)) || null;
  const dmarcRecord = flatDmarc.find((t) => /^v=dmarc1\b/i.test(t)) || null;
  const mxList = (Array.isArray(mxRecs) ? mxRecs : [])
    .sort((x, y) => x.priority - y.priority)
    .map((m) => `${m.priority} ${m.exchange}`);

  const auditRecord = {
    domain,
    grade: hdrInfo.grade,
    score: hdrInfo.score,
    ipv4: aRecs[0] || allIps[0] || '—',
    tlsProtocol: tlsInfo.available ? tlsInfo.protocol : 'N/A',
    tlsIssuer: tlsInfo.available ? tlsInfo.issuer : 'Unavailable',
    tlsDaysLeft: tlsInfo.available ? tlsInfo.daysLeft : null,
    hasSpf: Boolean(spfRecord),
    hasDmarc: Boolean(dmarcRecord),
    latencyMs: hdrInfo.latencyMs,
    createdAt: new Date().toISOString(),
  };

  const sql = await getSql();
  let storage = 'memory';
  let recentAudits = [];

  if (sql) {
    storage = 'neon';
    await ensureExtraTables(sql);
    await sql`
      INSERT INTO soc_audits (
        domain, grade, score, ipv4, tls_protocol, tls_issuer,
        tls_days_left, has_spf, has_dmarc, latency_ms
      ) VALUES (
        ${auditRecord.domain}, ${auditRecord.grade}, ${auditRecord.score},
        ${auditRecord.ipv4}, ${auditRecord.tlsProtocol}, ${auditRecord.tlsIssuer},
        ${auditRecord.tlsDaysLeft}, ${auditRecord.hasSpf}, ${auditRecord.hasDmarc},
        ${auditRecord.latencyMs}
      )
    `;
    const rows = await sql`SELECT * FROM soc_audits ORDER BY id DESC LIMIT 8`;
    recentAudits = rows.map(formatAuditRow);
  } else {
    memAudits.unshift({ id: memAudits.length + 1, ...auditRecord });
    if (memAudits.length > 20) memAudits.pop();
    recentAudits = memAudits.slice(0, 8);
  }

  return {
    ok: true,
    storage,
    domain,
    checkedAt: auditRecord.createdAt,
    score: hdrInfo.score,
    grade: hdrInfo.grade,
    latencyMs: hdrInfo.latencyMs,
    httpStatus: hdrInfo.statusCode,
    server: hdrInfo.server,
    dns: {
      a: Array.isArray(aRecs) ? aRecs.slice(0, 8) : [],
      aaaa: Array.isArray(aaaaRecs) ? aaaaRecs.slice(0, 6) : [],
      mx: mxList.slice(0, 6),
      ns: (Array.isArray(nsRecs) ? nsRecs : []).slice(0, 6),
      txt: flatTxt.slice(0, 6),
      spf: spfRecord,
      dmarc: dmarcRecord,
      hasSpf: Boolean(spfRecord),
      hasDmarc: Boolean(dmarcRecord),
    },
    tls: tlsInfo,
    headers: hdrInfo.checks,
    recentAudits,
  };
}

export async function saveContactMessage({ name, email = '', topic, message, ip = '127.0.0.1' }) {
  const safeName = String(name || '').trim().slice(0, 80);
  const safeEmail = String(email || '').trim().slice(0, 120);
  const safeTopic = String(topic || '').trim().slice(0, 100);
  const safeMsg = String(message || '').trim().slice(0, 2000);
  const safeIp = String(ip || '127.0.0.1').slice(0, 64);

  if (!safeName || !safeTopic || !safeMsg) {
    return { ok: false, error: 'Name, topic, and message are required.' };
  }
  if (safeEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(safeEmail)) {
    return { ok: false, error: 'Please provide a valid email address or leave it blank.' };
  }

  const sql = await getSql();
  if (!sql) {
    const id = memMsgSeq++;
    const createdAt = new Date().toISOString();
    memMessages.unshift({ id, safeName, safeEmail, safeTopic, safeMsg, safeIp, createdAt });
    return {
      ok: true,
      storage: 'memory',
      receiptId: `MSG-${String(id).padStart(4, '0')}`,
      createdAt,
    };
  }

  await ensureExtraTables(sql);
  const inserted = await sql`
    INSERT INTO soc_messages (sender_name, sender_email, topic, message, ip)
    VALUES (${safeName}, ${safeEmail || null}, ${safeTopic}, ${safeMsg}, ${safeIp})
    RETURNING id, created_at
  `;
  const row = inserted[0];
  return {
    ok: true,
    storage: 'neon',
    receiptId: `MSG-${String(row.id).padStart(4, '0')}`,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
  };
}
