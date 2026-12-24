/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Shared Edge Sensor & Neon Postgres Persistence
   Zero fake traffic · Real IP/Geo/Headers · Manual + Auto Bans
   Supports both local server.mjs (SSE) and Vercel Serverless API
   ═══════════════════════════════════════════════════════════════ */

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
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

const HONEYPOT_PATHS = [
  '/.env', '/.env.local', '/.env.production', '/.env.backup', '/.git', '/.svn',
  '/.htaccess', '/.aws', '/backup.sql', '/dump.sql', '/database.sql', '/db.sql',
  '/config.php', '/config.json', '/secrets.json', '/wp-login.php', '/wp-admin',
  '/wp-config.php', '/phpmyadmin', '/admin.php', '/admin/login', '/login.php',
  '/xmlrpc.php', '/cgi-bin', '/etc/passwd', '/actuator', '/server-status',
  '/console', '/debug', '/graphql', '/api/debug', '/api/v1/users',
];

const SCANNER_RE = /(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|nuclei|wpscan|acunetix|zgrab|burp|hydra|metasploit|feroxbuster|ffuf|dirb|dirsearch|wfuzz|whatweb|dalfox|xsstrike|commix|havij|skipfish|wapiti|arachni|nessus|openvas|shodan|censys|httpx|subfinder|amass)/i;
const BOT_RE = /(curl|wget|python-requests|python-urllib|httpx|scrapy|go-http-client|java\/|libwww|crawler|spider|headless|bot\/|ahrefs|semrush|bingbot|googlebot)/i;
const SQLI_RE = /(\bunion\b[\s\S]*\bselect\b|'\s*or\s*1\s*=\s*1|\bor\s+1\s*=\s*1|\bdrop\s+table\b|\bsleep\s*\(|\bbenchmark\s*\()/i;
const XSS_RE = /(<script|javascript:|onerror\s*=|onload\s*=|<svg\s+onload)/i;
const TRAVERSAL_RE = /(\.\.[/\\]|%2e%2e)/i;

const STATIC_PREFIXES = ['/css/', '/js/', '/assets/'];
const STATIC_EXACT = new Set(['/', '/index.html', '/favicon.svg', '/curl.txt', '/robots.txt', '/.well-known/security.txt']);

const SAFE_HEADERS_ALLOWLIST = new Set([
  'host',
  'user-agent',
  'accept',
  'accept-language',
  'accept-encoding',
  'content-type',
  'content-length',
  'origin',
  'referer',
  'connection',
  'cache-control',
  'sec-fetch-mode',
  'sec-fetch-site',
  'sec-fetch-dest',
  'x-forwarded-for',
  'x-real-ip',
  'x-vercel-forwarded-for',
  'x-vercel-ip-city',
  'x-vercel-ip-country',
  'x-vercel-ip-as-number',
  'x-probe-agent',
  'cf-connecting-ip',
]);

const startedAt = Date.now();
const geoCache = new Map();

// Neon lazy client + one-time schema bootstrap
let sqlClient = null;
let sqlChecked = false;
let schemaReadyPromise = null;

// In-memory fallback state (used ONLY when DATABASE_URL is absent)
const mem = {
  mode: 'ips',
  eventSeq: 1,
  totalRequests: 0,
  totalAttacks: 0,
  totalBlocked: 0,
  surgeUntil: 0,
  breakdown: { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 },
  events: [],
  blocks: new Map(), // ip -> { ip, reason, rule, manual, createdAt, expiresAt }
  hits: [],          // { ip, bucket, blocked, ts }
};

export function isStaticPath(pathname) {
  if (STATIC_EXACT.has(pathname)) return true;
  return STATIC_PREFIXES.some((p) => pathname.startsWith(p));
}

export function normalizeIp(raw) {
  if (!raw) return '127.0.0.1';
  const ip = String(raw).split(',')[0].trim();
  if (ip === '::1') return '127.0.0.1';
  if (ip.startsWith('::ffff:')) return ip.slice(7);
  return ip;
}

export function isValidIp(ip) {
  return net.isIP(ip) !== 0;
}

export function getClientIp(req) {
  const h = req.headers || {};
  return normalizeIp(
    h['cf-connecting-ip'] ||
    h['x-vercel-forwarded-for'] ||
    h['x-forwarded-for'] ||
    h['x-real-ip'] ||
    req.socket?.remoteAddress ||
    '127.0.0.1'
  );
}

function isPrivateIp(ip) {
  return (
    ip === '127.0.0.1' ||
    ip === 'localhost' ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip.startsWith('fe80:') ||
    ip.startsWith('fc') ||
    ip.startsWith('fd')
  );
}

export function extractSafeHeaders(req) {
  const out = {};
  const headers = req.headers || {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (!SAFE_HEADERS_ALLOWLIST.has(lk)) continue;
    const strVal = Array.isArray(v) ? v.join(', ') : String(v ?? '');
    out[lk] = strVal.slice(0, 260);
  }
  return out;
}

function getGeoSync(req, ip) {
  const h = req.headers || {};
  if (h['x-vercel-ip-country'] || h['x-vercel-ip-city']) {
    const lat = Number(h['x-vercel-ip-latitude']);
    const lon = Number(h['x-vercel-ip-longitude']);
    const geo = {
      city: decodeURIComponent(String(h['x-vercel-ip-city'] || 'Edge Region')),
      cc: String(h['x-vercel-ip-country'] || 'EXT').toUpperCase(),
      lat: Number.isFinite(lat) ? lat : 24.8607,
      lon: Number.isFinite(lon) ? lon : 67.0011,
      asn: h['x-vercel-ip-as-number'] ? `AS${h['x-vercel-ip-as-number']}` : 'VERCEL-EDGE',
    };
    geoCache.set(ip, geo);
    return geo;
  }

  if (geoCache.has(ip)) return geoCache.get(ip);

  if (isPrivateIp(ip)) {
    const localGeo = { city: 'Localhost / LAN', cc: 'LOC', lat: 24.8607, lon: 67.0011, asn: 'LOOPBACK' };
    geoCache.set(ip, localGeo);
    return localGeo;
  }

  const fallback = { city: 'External Host', cc: 'EXT', lat: 50.11, lon: 8.68, asn: 'PUBLIC-IP' };
  geoCache.set(ip, fallback);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2000);
  fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,city,countryCode,lat,lon,as`, {
    signal: controller.signal,
  })
    .then((r) => r.json())
    .then((d) => {
      if (d && d.status === 'success') {
        geoCache.set(ip, {
          city: d.city || 'Unknown',
          cc: d.countryCode || 'EXT',
          lat: typeof d.lat === 'number' ? d.lat : 24.86,
          lon: typeof d.lon === 'number' ? d.lon : 67.01,
          asn: (d.as || 'PUBLIC-IP').split(' ')[0],
        });
      }
    })
    .catch(() => {})
    .finally(() => clearTimeout(timer));

  return fallback;
}

function formatTime(dateObj) {
  const hh = String(dateObj.getHours()).padStart(2, '0');
  const mm = String(dateObj.getMinutes()).padStart(2, '0');
  const ss = String(dateObj.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function elapsedMs(startNs) {
  if (typeof startNs === 'bigint') {
    return Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(2));
  }
  return Number(Math.max(0.1, performance.now() - (startNs || performance.now())).toFixed(2));
}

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
  } catch (err) {
    console.warn('YA//OS sensor: @neondatabase/serverless unavailable, falling back to memory.', err.message);
    sqlClient = null;
    return null;
  }
}

async function ensureSchema(sql) {
  if (schemaReadyPromise) return schemaReadyPromise;
  schemaReadyPromise = (async () => {
    await Promise.all([
      sql`
        CREATE TABLE IF NOT EXISTS soc_state (
          id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
          mode TEXT NOT NULL DEFAULT 'ips' CHECK (mode IN ('ips', 'ids', 'zerotrust')),
          total_requests BIGINT NOT NULL DEFAULT 0,
          total_attacks BIGINT NOT NULL DEFAULT 0,
          total_blocked BIGINT NOT NULL DEFAULT 0,
          ping_count BIGINT NOT NULL DEFAULT 0,
          bots_count BIGINT NOT NULL DEFAULT 0,
          probes_count BIGINT NOT NULL DEFAULT 0,
          dos_count BIGINT NOT NULL DEFAULT 0,
          ddos_count BIGINT NOT NULL DEFAULT 0,
          surge_until TIMESTAMPTZ,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `,
      sql`
        CREATE TABLE IF NOT EXISTS soc_events (
          id BIGSERIAL PRIMARY KEY,
          event_code TEXT NOT NULL,
          label TEXT NOT NULL,
          category TEXT NOT NULL,
          severity TEXT NOT NULL,
          mitre TEXT NOT NULL,
          ip TEXT NOT NULL,
          geo JSONB NOT NULL DEFAULT '{}'::jsonb,
          method TEXT NOT NULL,
          path TEXT NOT NULL,
          user_agent TEXT NOT NULL DEFAULT '—',
          headers JSONB NOT NULL DEFAULT '{}'::jsonb,
          status_code INT NOT NULL,
          blocked BOOLEAN NOT NULL DEFAULT FALSE,
          status_label TEXT NOT NULL,
          action TEXT NOT NULL,
          rule TEXT NOT NULL,
          response_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `,
      sql`
        CREATE TABLE IF NOT EXISTS soc_blocks (
          ip TEXT PRIMARY KEY,
          reason TEXT NOT NULL,
          rule TEXT NOT NULL,
          manual BOOLEAN NOT NULL DEFAULT FALSE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          expires_at TIMESTAMPTZ
        )
      `,
      sql`
        CREATE TABLE IF NOT EXISTS soc_hits (
          id BIGSERIAL PRIMARY KEY,
          ip TEXT NOT NULL,
          bucket TEXT NOT NULL,
          blocked BOOLEAN NOT NULL DEFAULT FALSE,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `,
    ]);
    await Promise.all([
      sql`INSERT INTO soc_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING`,
      sql`CREATE INDEX IF NOT EXISTS idx_soc_events_created_at ON soc_events (created_at DESC)`,
      sql`CREATE INDEX IF NOT EXISTS idx_soc_hits_lookup ON soc_hits (ip, bucket, created_at DESC)`,
      sql`CREATE INDEX IF NOT EXISTS idx_soc_hits_recent ON soc_hits (created_at DESC)`,
    ]);
  })().catch((err) => {
    schemaReadyPromise = null;
    throw err;
  });
  return schemaReadyPromise;
}

function formatDbEvent(row) {
  const created = row.created_at ? new Date(row.created_at) : new Date();
  return {
    id: `EVT-${String(row.id).padStart(4, '0')}`,
    ts: created.getTime(),
    time: formatTime(created),
    code: row.event_code,
    label: row.label,
    category: row.category,
    severity: row.severity,
    mitre: row.mitre,
    ip: row.ip,
    geo: typeof row.geo === 'string' ? JSON.parse(row.geo || '{}') : (row.geo || {}),
    method: row.method,
    path: row.path,
    ua: row.user_agent || '—',
    headers: typeof row.headers === 'string' ? JSON.parse(row.headers || '{}') : (row.headers || {}),
    statusCode: Number(row.status_code || 200),
    blocked: Boolean(row.blocked),
    statusLabel: row.status_label,
    action: row.action,
    rule: row.rule,
    responseMs: Number(Number(row.response_ms || 0).toFixed(2)),
  };
}

function formatDbBlock(row, nowMs) {
  const expiresMs = row.expires_at ? new Date(row.expires_at).getTime() : null;
  const ttlSec = row.manual || !expiresMs ? null : Math.max(0, Math.ceil((expiresMs - nowMs) / 1000));
  return {
    ip: row.ip,
    reason: row.reason,
    rule: row.rule,
    manual: Boolean(row.manual),
    createdAt: row.created_at ? new Date(row.created_at).getTime() : nowMs,
    expiresAt: expiresMs,
    ttlSec,
  };
}

function buildSeriesFromHits(hitRows, nowMs) {
  const inboundSeries = new Array(60).fill(0);
  const blockedSeries = new Array(60).fill(0);
  const nowSec = Math.floor(nowMs / 1000);
  for (const h of hitRows) {
    const ts = h.ts ?? (h.created_at ? new Date(h.created_at).getTime() : 0);
    const secAgo = nowSec - Math.floor(ts / 1000);
    if (secAgo >= 0 && secAgo < 60) {
      const idx = 59 - secAgo;
      inboundSeries[idx]++;
      if (h.blocked) blockedSeries[idx]++;
    }
  }
  return { inboundSeries, blockedSeries };
}

function cleanMem(nowMs) {
  for (const [ip, b] of mem.blocks.entries()) {
    if (!b.manual && b.expiresAt && b.expiresAt <= nowMs) {
      mem.blocks.delete(ip);
    }
  }
  const cutoff = nowMs - 90000;
  if (mem.hits.length > 0) {
    mem.hits = mem.hits.filter((h) => h.ts >= cutoff);
  }
}

function getMemSnapshot(activeConnections = 1) {
  const nowMs = Date.now();
  cleanMem(nowMs);
  const { inboundSeries, blockedSeries } = buildSeriesFromHits(mem.hits, nowMs);
  const activeBlocks = [...mem.blocks.values()]
    .sort((a, b) => Number(b.manual) - Number(a.manual) || b.createdAt - a.createdAt)
    .slice(0, 30)
    .map((b) => ({
      ...b,
      ttlSec: b.manual || !b.expiresAt ? null : Math.max(0, Math.ceil((b.expiresAt - nowMs) / 1000)),
    }));
  const meanResponseMs = mem.events.length
    ? Number((mem.events.slice(0, 40).reduce((s, e) => s + e.responseMs, 0) / Math.min(40, mem.events.length)).toFixed(2))
    : 0;
  return {
    online: true,
    storage: 'memory',
    node: 'KHI-CORE-01',
    mode: mem.mode,
    uptimeSec: Math.floor((nowMs - startedAt) / 1000),
    activeConnections,
    totalRequests: mem.totalRequests,
    totalAttacks: mem.totalAttacks,
    totalBlocked: mem.totalBlocked,
    reqPerSec: inboundSeries[59] || 0,
    blockedPerSec: blockedSeries[59] || 0,
    meanResponseMs,
    surgeActive: nowMs < mem.surgeUntil,
    breakdown: { ...mem.breakdown },
    activeBlocks,
    events: mem.events.slice(0, 40),
    inboundSeries,
    blockedSeries,
  };
}

export async function getSnapshot(activeConnections = 1) {
  const sql = await getSql();
  if (!sql) return getMemSnapshot(activeConnections);

  await ensureSchema(sql);
  const nowMs = Date.now();

  await Promise.all([
    sql`DELETE FROM soc_blocks WHERE manual = FALSE AND expires_at IS NOT NULL AND expires_at <= NOW()`,
    sql`DELETE FROM soc_hits WHERE bucket NOT LIKE 'rl:%' AND created_at < NOW() - INTERVAL '90 seconds'`,
    sql`DELETE FROM soc_hits WHERE bucket LIKE 'rl:%' AND created_at < NOW() - INTERVAL '1 hour'`,
  ]);

  const [stateRows, eventRows, blockRows, hitRows] = await Promise.all([
    sql`SELECT * FROM soc_state WHERE id = 1`,
    sql`SELECT * FROM soc_events ORDER BY id DESC LIMIT 40`,
    sql`SELECT * FROM soc_blocks ORDER BY manual DESC, created_at DESC LIMIT 30`,
    sql`SELECT blocked, created_at FROM soc_hits WHERE bucket NOT LIKE 'rl:%' AND created_at >= NOW() - INTERVAL '60 seconds'`,
  ]);

  const st = stateRows[0] || {
    mode: 'ips',
    total_requests: 0,
    total_attacks: 0,
    total_blocked: 0,
    ping_count: 0,
    bots_count: 0,
    probes_count: 0,
    dos_count: 0,
    ddos_count: 0,
    surge_until: null,
  };

  const events = eventRows.map(formatDbEvent);
  const activeBlocks = blockRows.map((r) => formatDbBlock(r, nowMs));
  const { inboundSeries, blockedSeries } = buildSeriesFromHits(hitRows, nowMs);
  const meanResponseMs = events.length
    ? Number((events.reduce((s, e) => s + e.responseMs, 0) / events.length).toFixed(2))
    : 0;
  const surgeUntilMs = st.surge_until ? new Date(st.surge_until).getTime() : 0;

  return {
    online: true,
    storage: 'neon',
    node: 'KHI-CORE-01',
    mode: st.mode || 'ips',
    uptimeSec: Math.floor((nowMs - startedAt) / 1000),
    activeConnections,
    totalRequests: Number(st.total_requests || 0),
    totalAttacks: Number(st.total_attacks || 0),
    totalBlocked: Number(st.total_blocked || 0),
    reqPerSec: inboundSeries[59] || 0,
    blockedPerSec: blockedSeries[59] || 0,
    meanResponseMs,
    surgeActive: nowMs < surgeUntilMs,
    breakdown: {
      ping: Number(st.ping_count || 0),
      bots: Number(st.bots_count || 0),
      probes: Number(st.probes_count || 0),
      dos: Number(st.dos_count || 0),
      ddos: Number(st.ddos_count || 0),
    },
    activeBlocks,
    events,
    inboundSeries,
    blockedSeries,
  };
}

export async function setDefenseMode(mode) {
  if (!['ips', 'ids', 'zerotrust'].includes(mode)) {
    return { ok: false, error: 'Invalid defense mode' };
  }
  const sql = await getSql();
  if (!sql) {
    mem.mode = mode;
    return { ok: true, mode, storage: 'memory', activeBlocks: getMemSnapshot().activeBlocks };
  }
  await ensureSchema(sql);
  await sql`UPDATE soc_state SET mode = ${mode}, updated_at = NOW() WHERE id = 1`;
  const blockRows = await sql`SELECT * FROM soc_blocks ORDER BY manual DESC, created_at DESC LIMIT 30`;
  const nowMs = Date.now();
  return {
    ok: true,
    mode,
    storage: 'neon',
    activeBlocks: blockRows.map((r) => formatDbBlock(r, nowMs)),
  };
}

export async function banIp(rawIp, reason = 'Manual SOC Block') {
  const ip = normalizeIp(rawIp);
  if (!rawIp || !isValidIp(ip)) {
    return { ok: false, error: 'Enter a valid IPv4 or IPv6 address' };
  }
  const safeReason = String(reason || 'Manual SOC Block').trim().slice(0, 80) || 'Manual SOC Block';
  const rule = `ip access-list extended EDGE_IN · deny ip host ${ip} any (MANUAL)`;
  const nowMs = Date.now();

  const sql = await getSql();
  if (!sql) {
    mem.blocks.set(ip, { ip, reason: safeReason, rule, manual: true, createdAt: nowMs, expiresAt: null });
    return { ok: true, ip, storage: 'memory', activeBlocks: getMemSnapshot().activeBlocks };
  }
  await ensureSchema(sql);
  await sql`
    INSERT INTO soc_blocks (ip, reason, rule, manual, created_at, expires_at)
    VALUES (${ip}, ${safeReason}, ${rule}, TRUE, NOW(), NULL)
    ON CONFLICT (ip) DO UPDATE SET
      reason = EXCLUDED.reason,
      rule = EXCLUDED.rule,
      manual = TRUE,
      expires_at = NULL
  `;
  const blockRows = await sql`SELECT * FROM soc_blocks ORDER BY manual DESC, created_at DESC LIMIT 30`;
  return {
    ok: true,
    ip,
    storage: 'neon',
    activeBlocks: blockRows.map((r) => formatDbBlock(r, nowMs)),
  };
}

export async function unbanIp(rawIp) {
  const ip = normalizeIp(rawIp);
  if (!rawIp || !isValidIp(ip)) {
    return { ok: false, error: 'Invalid IP address' };
  }
  const nowMs = Date.now();
  const sql = await getSql();
  if (!sql) {
    mem.blocks.delete(ip);
    return { ok: true, ip, storage: 'memory', activeBlocks: getMemSnapshot().activeBlocks };
  }
  await ensureSchema(sql);
  await sql`DELETE FROM soc_blocks WHERE ip = ${ip}`;
  const blockRows = await sql`SELECT * FROM soc_blocks ORDER BY manual DESC, created_at DESC LIMIT 30`;
  return {
    ok: true,
    ip,
    storage: 'neon',
    activeBlocks: blockRows.map((r) => formatDbBlock(r, nowMs)),
  };
}

export async function clearTelemetry() {
  const sql = await getSql();
  if (!sql) {
    mem.totalRequests = 0;
    mem.totalAttacks = 0;
    mem.totalBlocked = 0;
    mem.surgeUntil = 0;
    mem.breakdown = { ping: 0, bots: 0, probes: 0, dos: 0, ddos: 0 };
    mem.events = [];
    mem.blocks.clear();
    mem.hits = [];
    return getMemSnapshot(1);
  }
  await ensureSchema(sql);
  await sql`
    UPDATE soc_state SET
      total_requests = 0,
      total_attacks = 0,
      total_blocked = 0,
      ping_count = 0,
      bots_count = 0,
      probes_count = 0,
      dos_count = 0,
      ddos_count = 0,
      surge_until = NULL,
      updated_at = NOW()
    WHERE id = 1
  `;
  await sql`DELETE FROM soc_events`;
  await sql`DELETE FROM soc_blocks`;
  await sql`DELETE FROM soc_hits`;
  return getSnapshot(1);
}

async function persistRecord(sql, {
  ip,
  geo,
  method,
  reqPath,
  ua,
  headers,
  code,
  label,
  category,
  severity,
  mitre,
  statusCode,
  action,
  rule,
  blocked,
  statusLabel,
  responseMs,
  blockReason,
  surgeMs = 0,
  hitId = null,
}) {
  const isAttack = category !== 'ping' || code === 'PING_FLOOD';
  const now = new Date();
  const safePath = String(reqPath || '/').slice(0, 128);
  const safeUa = String(ua || '—').slice(0, 120);

  if (!sql) {
    const ev = {
      id: `EVT-${String(mem.eventSeq++).padStart(4, '0')}`,
      ts: now.getTime(),
      time: formatTime(now),
      code,
      label,
      category,
      severity,
      mitre,
      ip,
      geo,
      method,
      path: safePath,
      ua: safeUa,
      headers,
      statusCode,
      blocked,
      statusLabel,
      action,
      rule,
      responseMs,
    };
    mem.events.unshift(ev);
    if (mem.events.length > 50) mem.events.pop();
    if (category === 'ping') mem.breakdown.ping++;
    else if (category === 'bots') mem.breakdown.bots++;
    else if (category === 'probes') mem.breakdown.probes++;
    else if (category === 'dos') mem.breakdown.dos++;
    else if (category === 'ddos') mem.breakdown.ddos++;
    if (isAttack) mem.totalAttacks++;
    if (blocked) {
      mem.totalBlocked++;
      if (mem.hits.length) mem.hits[mem.hits.length - 1].blocked = true;
    }
    if (surgeMs > 0) mem.surgeUntil = now.getTime() + surgeMs;
    if (blockReason && blocked) {
      const existing = mem.blocks.get(ip);
      if (!existing || !existing.manual) {
        mem.blocks.set(ip, {
          ip,
          reason: blockReason,
          rule,
          manual: false,
          createdAt: now.getTime(),
          expiresAt: now.getTime() + 60000,
        });
      }
    }
    return ev;
  }

  const pingInc = category === 'ping' ? 1 : 0;
  const botsInc = category === 'bots' ? 1 : 0;
  const probesInc = category === 'probes' ? 1 : 0;
  const dosInc = category === 'dos' ? 1 : 0;
  const ddosInc = category === 'ddos' ? 1 : 0;
  const atkInc = isAttack ? 1 : 0;
  const blkInc = blocked ? 1 : 0;

  const queries = [
    sql`
      INSERT INTO soc_events (
        event_code, label, category, severity, mitre, ip, geo,
        method, path, user_agent, headers, status_code, blocked,
        status_label, action, rule, response_ms
      ) VALUES (
        ${code}, ${label}, ${category}, ${severity}, ${mitre}, ${ip}, ${JSON.stringify(geo)}::jsonb,
        ${method}, ${safePath}, ${safeUa}, ${JSON.stringify(headers)}::jsonb, ${statusCode}, ${blocked},
        ${statusLabel}, ${action}, ${rule}, ${responseMs}
      )
      RETURNING *
    `,
    surgeMs > 0
      ? sql`
          UPDATE soc_state SET
            total_attacks = total_attacks + ${atkInc},
            total_blocked = total_blocked + ${blkInc},
            ping_count = ping_count + ${pingInc},
            bots_count = bots_count + ${botsInc},
            probes_count = probes_count + ${probesInc},
            dos_count = dos_count + ${dosInc},
            ddos_count = ddos_count + ${ddosInc},
            surge_until = GREATEST(COALESCE(surge_until, NOW()), NOW() + make_interval(secs => ${Math.ceil(surgeMs / 1000)})),
            updated_at = NOW()
          WHERE id = 1
        `
      : sql`
          UPDATE soc_state SET
            total_attacks = total_attacks + ${atkInc},
            total_blocked = total_blocked + ${blkInc},
            ping_count = ping_count + ${pingInc},
            bots_count = bots_count + ${botsInc},
            probes_count = probes_count + ${probesInc},
            dos_count = dos_count + ${dosInc},
            ddos_count = ddos_count + ${ddosInc},
            updated_at = NOW()
          WHERE id = 1
        `,
  ];

  if (blocked && hitId !== null && hitId !== undefined) {
    queries.push(sql`UPDATE soc_hits SET blocked = TRUE WHERE id = ${hitId}`);
  }
  if (blockReason && blocked) {
    queries.push(sql`
      INSERT INTO soc_blocks (ip, reason, rule, manual, created_at, expires_at)
      VALUES (${ip}, ${blockReason}, ${rule}, FALSE, NOW(), NOW() + INTERVAL '60 seconds')
      ON CONFLICT (ip) DO UPDATE SET
        reason = EXCLUDED.reason,
        rule = EXCLUDED.rule,
        expires_at = EXCLUDED.expires_at
      WHERE soc_blocks.manual = FALSE
    `);
  }

  const [inserted] = await Promise.all(queries);
  return formatDbEvent(inserted[0]);
}

function isProtectedAdminPath(pathname) {
  return (
    pathname === '/api/admin' ||
    pathname === '/api/ban' ||
    pathname === '/api/defense-mode' ||
    pathname.startsWith('/api/telemetry/')
  );
}

export async function inspectAndRecord(req, {
  pathname,
  rawUrl,
  decodedUrl,
  method = 'GET',
  isStatic = false,
  startNs = process.hrtime.bigint(),
  forcedHoneypot = false,
  activeConnections = 1,
}) {
  const sql = await getSql();
  if (sql) await ensureSchema(sql);

  const nowMs = Date.now();
  const ip = getClientIp(req);
  const geo = getGeoSync(req, ip);
  const safeHeaders = extractSafeHeaders(req);
  const ua = String(req.headers?.['user-agent'] || '');
  const probeUa = (pathname === '/api/probe' || forcedHoneypot) && req.headers?.['x-probe-agent']
    ? String(req.headers['x-probe-agent'])
    : ua;
  const lowerPath = String(pathname || '/').toLowerCase();

  const bucket = pathname === '/api/ping' ? 'ping' : (isStatic ? 'static' : 'dyn');
  let mode = mem.mode;
  let existingBlock = null;
  let hitId = null;
  let dynCount = 0;
  let staticCount = 0;
  let pingCount = 0;
  let distinctOffenders = 1;

  if (sql) {
    const [stRows, blkRows, hitIns, cntRows] = await Promise.all([
      sql`SELECT mode FROM soc_state WHERE id = 1`,
      !isStatic && !isProtectedAdminPath(pathname)
        ? sql`SELECT * FROM soc_blocks WHERE ip = ${ip} AND (manual = TRUE OR expires_at IS NULL OR expires_at > NOW()) LIMIT 1`
        : Promise.resolve([]),
      sql`INSERT INTO soc_hits (ip, bucket, blocked) VALUES (${ip}, ${bucket}, FALSE) RETURNING id`,
      sql`
        SELECT
          COUNT(*) FILTER (WHERE ip = ${ip} AND bucket = 'dyn') AS dyn_cnt,
          COUNT(*) FILTER (WHERE ip = ${ip} AND bucket = 'static') AS static_cnt,
          COUNT(*) FILTER (WHERE ip = ${ip} AND bucket = 'ping') AS ping_cnt,
          COUNT(DISTINCT ip) FILTER (WHERE bucket != 'static' AND bucket NOT LIKE 'rl:%') AS active_ips
        FROM soc_hits
        WHERE created_at >= NOW() - INTERVAL '5 seconds'
      `,
      sql`UPDATE soc_state SET total_requests = total_requests + 1, updated_at = NOW() WHERE id = 1`,
    ]);
    mode = stRows[0]?.mode || 'ips';
    existingBlock = blkRows[0] || null;
    hitId = hitIns?.[0]?.id ?? null;
    dynCount = Number(cntRows[0]?.dyn_cnt || 0) + (bucket === 'dyn' ? 1 : 0);
    staticCount = Number(cntRows[0]?.static_cnt || 0) + (bucket === 'static' ? 1 : 0);
    pingCount = Number(cntRows[0]?.ping_cnt || 0) + (bucket === 'ping' ? 1 : 0);
    distinctOffenders = Math.max(1, Number(cntRows[0]?.active_ips || 1));
  } else {
    cleanMem(nowMs);
    mode = mem.mode;
    if (!isStatic && !isProtectedAdminPath(pathname)) {
      existingBlock = mem.blocks.get(ip) || null;
    }
    mem.totalRequests++;
    mem.hits.push({ ip, bucket, blocked: false, ts: nowMs });
    const recent = mem.hits.filter((h) => nowMs - h.ts <= 5000);
    dynCount = recent.filter((h) => h.ip === ip && h.bucket === 'dyn').length;
    staticCount = recent.filter((h) => h.ip === ip && h.bucket === 'static').length;
    pingCount = recent.filter((h) => h.ip === ip && h.bucket === 'ping').length;
    distinctOffenders = new Set(recent.filter((h) => h.bucket !== 'static').map((h) => h.ip)).size || 1;
  }

  const shouldEnforceBlock = mode !== 'ids';

  // 0) Active Manual/Auto IP Block check (never blocks static/admin endpoints)
  if (existingBlock && shouldEnforceBlock && pathname !== '/api/ping') {
    const isManual = Boolean(existingBlock.manual);
    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code: 'IP_BANNED',
      label: isManual ? 'Blocked IP (Manual Ban)' : 'Blocked IP (Active ACL)',
      category: 'probes',
      severity: 'high',
      mitre: 'T1595',
      statusCode: 403,
      action: isManual ? 'Dropped by Manual Ban (403)' : 'Dropped by Active ACL (403)',
      rule: existingBlock.rule,
      blocked: true,
      statusLabel: isManual ? 'BANNED' : 'BLOCKED',
      responseMs: elapsedMs(startNs),
      hitId,
    });
    return {
      handled: true,
      statusCode: 403,
      event: ev,
      body: { ok: false, status: 'banned', event: ev },
      snapshot: null,
    };
  }

  const hasSqli = SQLI_RE.test(decodedUrl);
  const hasXss = XSS_RE.test(decodedUrl);
  const hasTraversal = TRAVERSAL_RE.test(decodedUrl);
  const isHoneypot = forcedHoneypot || HONEYPOT_PATHS.some((h) => lowerPath === h || lowerPath.startsWith(h + '/'));
  const isScanner = SCANNER_RE.test(probeUa);
  const isBot = !isScanner && BOT_RE.test(probeUa);

  const dynLimit = mode === 'zerotrust' ? 6 : 12;
  const staticLimit = mode === 'zerotrust' ? 45 : 80;
  const isRateExceeded = (!isStatic && dynCount > dynLimit) || (isStatic && staticCount > staticLimit);
  const isDemoProbe = /[?&]demo=1\b/.test(rawUrl || '');

  // 1) Ping endpoint & Ping Flood
  if (pathname === '/api/ping') {
    if (pingCount > 8) {
      const isDdos = distinctOffenders >= 2;
      const blocked = shouldEnforceBlock;
      const rule = `cisco-asa# police icmp-echo 8/5s · deny host ${ip} (60s TTL)`;
      const ev = await persistRecord(sql, {
        ip,
        geo,
        method,
        reqPath: rawUrl,
        ua: probeUa,
        headers: safeHeaders,
        code: isDdos ? 'DDOS_SURGE' : 'PING_FLOOD',
        label: isDdos ? 'Distributed Ping Flood' : 'ICMP/HTTP Ping Flood',
        category: isDdos ? 'ddos' : 'dos',
        severity: isDdos ? 'critical' : 'high',
        mitre: 'T1498',
        statusCode: blocked ? 429 : 200,
        action: blocked ? 'Rate Limited (429)' : 'IDS Alert Logged',
        rule,
        blocked,
        statusLabel: blocked ? (mode === 'zerotrust' ? 'ZT-DROP' : 'BLOCKED') : 'LOGGED',
        responseMs: elapsedMs(startNs),
        blockReason: blocked ? (isDdos ? 'DDOS_SURGE' : 'PING_FLOOD') : null,
        surgeMs: isDdos ? 8000 : 0,
        hitId,
      });
      return {
        handled: true,
        statusCode: blocked ? 429 : 200,
        event: ev,
        body: { ok: !blocked, event: ev, node: 'KHI-CORE-01', ts: nowMs },
      };
    }

    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code: 'PING_PROBE',
      label: 'ICMP/HTTP Echo Ping',
      category: 'ping',
      severity: 'info',
      mitre: 'T1018',
      statusCode: 200,
      action: 'Echo Reply Sent',
      rule: `permit icmp host ${ip} any echo-reply`,
      blocked: false,
      statusLabel: 'ECHO OK',
      responseMs: elapsedMs(startNs),
      hitId,
    });
    return {
      handled: true,
      statusCode: 200,
      event: ev,
      body: { ok: true, node: 'KHI-CORE-01', ip, ts: nowMs, eventId: ev.id, event: ev },
    };
  }

  // 2) Rate Limit -> DoS / DDoS
  if (isRateExceeded) {
    const isDdos = distinctOffenders >= 2;
    const blocked = shouldEnforceBlock;
    const rateVal = isStatic ? staticCount : dynCount;
    const limitVal = isStatic ? staticLimit : dynLimit;
    const rule = `policy-map EDGE_DDOS · host ${ip} (${rateVal} req/5s > ${limitVal}) · exceed-action drop`;
    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code: isDdos ? 'DDOS_SURGE' : 'DOS_FLOOD',
      label: isDdos ? 'Distributed DoS Surge' : 'HTTP DoS Flood',
      category: isDdos ? 'ddos' : 'dos',
      severity: 'critical',
      mitre: isDdos ? 'T1498' : 'T1499',
      statusCode: blocked ? 429 : 200,
      action: blocked ? `Rate Limited (${rateVal}/5s)` : 'IDS Flood Logged',
      rule,
      blocked,
      statusLabel: blocked ? (mode === 'zerotrust' ? 'ZT-DROP' : 'BLOCKED') : 'LOGGED',
      responseMs: elapsedMs(startNs),
      blockReason: blocked ? (isDdos ? 'DDOS_SURGE' : 'DOS_FLOOD') : null,
      surgeMs: (isDdos || dynCount >= dynLimit + 4) ? 8000 : 0,
      hitId,
    });
    return {
      handled: true,
      statusCode: blocked ? 429 : 200,
      event: ev,
      body: { ok: !blocked, status: blocked ? 'blocked' : 'logged', event: ev },
    };
  }

  // 3) Exploit Payloads & Honeypot Paths
  if (hasTraversal || hasSqli || hasXss || isHoneypot) {
    const blocked = shouldEnforceBlock;
    let code = 'HONEYPOT_PROBE';
    let label = 'Honeypot / Recon Path';
    let severity = 'high';
    let mitre = 'T1595.003';
    let rule = `waf-policy[EDGE] · honeypot match "${pathname}" · deny 403`;

    if (hasTraversal) {
      code = 'PATH_TRAVERSAL';
      label = 'Path Traversal Attempt';
      severity = 'critical';
      mitre = 'T1083';
      rule = `acl-path-guard · match "../" in URI · deny host ${ip}`;
    } else if (hasSqli) {
      code = 'SQLI_PROBE';
      label = 'SQL Injection Probe';
      severity = 'critical';
      mitre = 'T1190';
      rule = `waf-policy[BANK-API] · SecRule ARGS "@detectSQLi" "id:942100,deny,status:403"`;
    } else if (hasXss) {
      code = 'XSS_PROBE';
      label = 'XSS Payload Probe';
      severity = 'high';
      mitre = 'T1190';
      rule = `waf-policy[BANK-API] · SecRule ARGS "@detectXSS" "id:941100,deny,status:403"`;
    }

    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code,
      label,
      category: 'probes',
      severity,
      mitre,
      statusCode: blocked ? 403 : 200,
      action: blocked ? 'WAF Blocked (403)' : 'IDS Probe Logged',
      rule,
      blocked,
      statusLabel: blocked ? (mode === 'zerotrust' ? 'ZT-DROP' : 'BLOCKED') : 'LOGGED',
      responseMs: elapsedMs(startNs),
      blockReason: blocked ? code : null,
      hitId,
    });
    if (!isDemoProbe) {
      try {
        const { recordCanaryCapture } = await import('./ctf.mjs');
        await recordCanaryCapture({
          handle: isHoneypot ? `path:${pathname.slice(0, 32)}` : `${code.toLowerCase()}:${pathname.slice(0, 24)}`,
          stage: isHoneypot ? 'path_honeypot' : 'payload_probe',
          ip,
          geo,
          ua: probeUa,
          headers: safeHeaders,
        });
      } catch {}
    }
    return {
      handled: true,
      statusCode: blocked ? 403 : 200,
      event: ev,
      body: { ok: !blocked, status: blocked ? 'blocked' : 'logged', event: ev },
    };
  }

  // 4) Malicious Security Scanner Bots
  if (isScanner) {
    const blocked = shouldEnforceBlock;
    const rule = `bot-guard · match UA "${probeUa.slice(0, 32)}" · action drop (403)`;
    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code: 'SCANNER_BOT',
      label: 'Automated Scanner Bot',
      category: 'bots',
      severity: 'critical',
      mitre: 'T1595',
      statusCode: blocked ? 403 : 200,
      action: blocked ? 'Bot Dropped (403)' : 'IDS Bot Logged',
      rule,
      blocked,
      statusLabel: blocked ? (mode === 'zerotrust' ? 'ZT-DROP' : 'BLOCKED') : 'LOGGED',
      responseMs: elapsedMs(startNs),
      blockReason: blocked ? 'SCANNER_BOT' : null,
      hitId,
    });
    if (!isDemoProbe) {
      try {
        const toolName = (probeUa.match(SCANNER_RE)?.[0] || 'scanner').toLowerCase();
        const { recordCanaryCapture } = await import('./ctf.mjs');
        await recordCanaryCapture({
          handle: `tool:${toolName}`,
          stage: 'scanner_tool',
          ip,
          geo,
          ua: probeUa,
          headers: safeHeaders,
        });
      } catch {}
    }
    return {
      handled: true,
      statusCode: blocked ? 403 : 200,
      event: ev,
      body: { ok: !blocked, status: blocked ? 'blocked' : 'logged', event: ev },
    };
  }

  // 5) Generic CLI / Automation Bots
  if (isBot && (!isStatic || pathname === '/curl.txt')) {
    const blocked = mode === 'zerotrust';
    const rule = `bot-filter · UA signature "${probeUa.slice(0, 28)}" · ${blocked ? 'deny' : 'log'}`;
    const ev = await persistRecord(sql, {
      ip,
      geo,
      method,
      reqPath: rawUrl,
      ua: probeUa,
      headers: safeHeaders,
      code: pathname === '/curl.txt' ? 'BOT_CLI_FETCH' : 'BOT_TRAFFIC',
      label: pathname === '/curl.txt' ? 'CLI Curl Banner Fetch' : 'Automated Bot / Scraper',
      category: 'bots',
      severity: 'medium',
      mitre: 'T1595.002',
      statusCode: blocked ? 403 : 200,
      action: blocked ? 'Zero-Trust Drop (403)' : 'Bot Fingerprinted',
      rule,
      blocked,
      statusLabel: blocked ? 'ZT-DROP' : 'LOGGED',
      responseMs: elapsedMs(startNs),
      hitId,
    });
    if (blocked) {
      return {
        handled: true,
        statusCode: 403,
        event: ev,
        body: { ok: false, status: 'blocked', event: ev },
      };
    }
    if (pathname === '/api/probe') {
      return {
        handled: true,
        statusCode: 200,
        event: ev,
        body: { ok: true, node: 'KHI-CORE-01', mode, ip, event: ev },
      };
    }
    return { handled: false, event: ev };
  }

  // 6) Clean /api/probe response
  if (pathname === '/api/probe') {
    return {
      handled: true,
      statusCode: 200,
      event: null,
      body: {
        ok: true,
        node: 'KHI-CORE-01',
        mode,
        ip,
        note: 'Probe received cleanly (no attack signature triggered)',
      },
    };
  }

  return { handled: false, event: null };
}

export async function recordCustomSocEvent(req, {
  code,
  label,
  category = 'probes',
  severity = 'high',
  mitre = 'T1078',
  path: reqPath = '/api/vault-auth',
  statusCode = 200,
  blocked = false,
  statusLabel = 'CAPTURED',
  action = 'Silent Honeypot Capture',
  rule = 'honeypot[KHI-VAULT]',
  surgeMs = 0,
}) {
  const startNs = process.hrtime.bigint();
  const sql = await getSql();
  if (sql) await ensureSchema(sql);
  const ip = getClientIp(req);
  const geo = getGeoSync(req, ip);
  const safeHeaders = extractSafeHeaders(req);
  const ua = String(req?.headers?.['user-agent'] || '—');
  const method = req?.method || 'POST';

  if (sql) {
    await sql`UPDATE soc_state SET total_requests = total_requests + 1, updated_at = NOW() WHERE id = 1`;
  } else {
    mem.totalRequests++;
    mem.hits.push({ ip, bucket: 'dyn', blocked: Boolean(blocked), ts: Date.now() });
  }

  const ev = await persistRecord(sql, {
    ip,
    geo,
    method,
    reqPath,
    ua,
    headers: safeHeaders,
    code,
    label,
    category,
    severity,
    mitre,
    statusCode,
    action,
    rule,
    blocked,
    statusLabel,
    responseMs: elapsedMs(startNs),
    surgeMs,
  });

  return { event: ev, ip, geo, ua, headers: safeHeaders };
}

export async function readBodyJson(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body || '{}'); } catch { return {}; }
  }
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      if (data.length < 8192) data += chunk;
    });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}
