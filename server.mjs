/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Local Live Sensor Server (Neon Postgres + SSE)
   Delegates classification & persistence to lib/sensor.mjs
   Zero fake traffic · Real TCP socket count · 15s SSE keepalive
   ═══════════════════════════════════════════════════════════════ */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isStaticPath,
  getClientIp,
  getSnapshot,
  inspectAndRecord,
  recordCustomSocEvent,
  setDefenseMode,
  banIp,
  unbanIp,
  clearTelemetry,
  readBodyJson,
} from './lib/sensor.mjs';
import {
  isAdminConfigured,
  verifyAdminPassword,
  issueAdminCookie,
  clearAdminCookie,
  isAdminRequest,
  verifySameOrigin,
} from './lib/auth.mjs';
import {
  getVaultStagingPayload,
  handleVaultAuth,
  recordCanaryCapture,
  listCaptures,
  deleteCapture,
} from './lib/ctf.mjs';
import {
  auditDomain,
  getRecentAudits,
  saveContactMessage,
  checkEndpointRateLimit,
  listContactMessages,
  deleteContactMessage,
} from './lib/netcheck.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 4173);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.txt': 'text/plain; charset=utf-8',
  '.ico': 'image/x-icon',
};

let activeConnections = 0;
const sseClients = new Set();
let cachedSnap = null;
let lastSyncAt = 0;
let syncInFlight = null;

function broadcast(eventName, payload) {
  const msg = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(msg);
    } catch {
      sseClients.delete(res);
    }
  }
}

const LOCAL_SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'sha256-W2TZZOqE6YayjYKIFvTBk7rz58r0UMjRwvMSXtelNKc=' 'sha256-YAb+jG4UEszBNSNt+dYJtq+EC1j2rwJV+tNgzT+dkYE='; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self' https://cdn.jsdelivr.net; frame-src 'self' about: blob:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-KHI-Node': 'KHI-CORE-01 (ops: /robots.txt)',
};

function applySecurityHeaders(res) {
  for (const [k, v] of Object.entries(LOCAL_SECURITY_HEADERS)) {
    res.setHeader(k, v);
  }
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

async function refreshSnapshot(force = false) {
  const now = Date.now();
  if (!force && cachedSnap && now - lastSyncAt < 2500) {
    cachedSnap.activeConnections = activeConnections;
    return cachedSnap;
  }
  if (syncInFlight) return syncInFlight;
  syncInFlight = getSnapshot(activeConnections)
    .then((snap) => {
      cachedSnap = snap;
      lastSyncAt = Date.now();
      return snap;
    })
    .finally(() => {
      syncInFlight = null;
    });
  return syncInFlight;
}

const server = http.createServer(async (req, res) => {
  applySecurityHeaders(res);
  const startNs = process.hrtime.bigint();
  const rawUrl = req.url || '/';
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl, `http://${req.headers.host || 'localhost'}`);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }

  const pathname = parsedUrl.pathname;
  let decodedUrl = rawUrl;
  try {
    decodedUrl = decodeURIComponent(rawUrl);
  } catch {}

  try {
    // ── Internal Telemetry & Admin Endpoints ──
    if (pathname === '/api/telemetry/stats' && req.method === 'GET') {
      const snap = await refreshSnapshot(true);
      sendJson(res, 200, snap);
      return;
    }

    if (pathname === '/api/telemetry/stream' && req.method === 'GET') {
      req.socket?.setTimeout(0);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.flushHeaders?.();
      const snap = await refreshSnapshot(true);
      res.write(`event: snapshot\ndata: ${JSON.stringify(snap)}\n\n`);
      sseClients.add(res);
      const keepalive = setInterval(() => {
        try {
          res.write(': keepalive\n\n');
        } catch {
          clearInterval(keepalive);
          sseClients.delete(res);
        }
      }, 15000);
      req.on('close', () => {
        clearInterval(keepalive);
        sseClients.delete(res);
      });
      return;
    }

    if (pathname === '/api/admin' && req.method === 'GET') {
      const authenticated = isAdminRequest(req);
      const configured = isAdminConfigured();
      if (parsedUrl.searchParams.get('messages') === '1') {
        if (!authenticated) {
          sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
          return;
        }
        const result = await listContactMessages(30);
        sendJson(res, 200, { ok: true, ...result });
        return;
      }
      if (parsedUrl.searchParams.get('captures') === '1') {
        if (!authenticated) {
          sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
          return;
        }
        const result = await listCaptures(50);
        sendJson(res, 200, { ok: true, ...result });
        return;
      }
      sendJson(res, 200, { ok: true, authenticated, configured });
      return;
    }

    if (pathname === '/api/admin' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      const body = await readBodyJson(req);
      const action = String(body.action || '').toLowerCase();
      if (action === 'logout') {
        sendJson(res, 200, { ok: true, authenticated: false }, { 'Set-Cookie': clearAdminCookie(req) });
        return;
      }
      if (action === 'login') {
        if (!isAdminConfigured()) {
          sendJson(res, 503, { ok: false, error: 'ADMIN_PASSWORD is not configured on this server.' });
          return;
        }
        const ip = getClientIp(req);
        const rl = await checkEndpointRateLimit(ip, 'admin', 6, 300);
        if (!rl.allowed) {
          sendJson(res, 429, { ok: false, error: `Too many login attempts. Retry in ${rl.retryAfterSec}s.` });
          return;
        }
        if (!verifyAdminPassword(body.password)) {
          sendJson(res, 401, { ok: false, error: 'Invalid admin password.' });
          return;
        }
        sendJson(res, 200, { ok: true, authenticated: true }, { 'Set-Cookie': issueAdminCookie(req) });
        return;
      }
      if (action === 'delete_message') {
        if (!isAdminRequest(req)) {
          sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
          return;
        }
        const result = await deleteContactMessage(body.id);
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }
      if (action === 'delete_capture') {
        if (!isAdminRequest(req)) {
          sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
          return;
        }
        const result = await deleteCapture(body.id);
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }
      sendJson(res, 400, { ok: false, error: 'Unknown admin action.' });
      return;
    }

    if (pathname === '/api/defense-mode' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      if (!isAdminRequest(req)) {
        sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
        return;
      }
      const body = await readBodyJson(req);
      const result = await setDefenseMode(body.mode);
      if (result.ok) {
        await refreshSnapshot(true);
        broadcast('mode', { mode: result.mode, activeBlocks: result.activeBlocks });
        sendJson(res, 200, result);
      } else {
        sendJson(res, 400, result);
      }
      return;
    }

    if (pathname === '/api/ban' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      if (!isAdminRequest(req)) {
        sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
        return;
      }
      const body = await readBodyJson(req);
      const action = String(body.action || 'ban').toLowerCase();
      const result = action === 'unban'
        ? await unbanIp(body.ip)
        : await banIp(body.ip, body.reason);
      if (result.ok) {
        await refreshSnapshot(true);
        broadcast('blocks', { activeBlocks: result.activeBlocks });
        sendJson(res, 200, result);
      } else {
        sendJson(res, 400, result);
      }
      return;
    }

    if (pathname === '/api/telemetry/clear' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      if (!isAdminRequest(req)) {
        sendJson(res, 401, { ok: false, error: 'Admin authentication required', requiresAdmin: true });
        return;
      }
      const snap = await clearTelemetry();
      snap.activeConnections = activeConnections;
      cachedSnap = snap;
      lastSyncAt = Date.now();
      broadcast('snapshot', snap);
      sendJson(res, 200, { ok: true, snapshot: snap });
      return;
    }

    if (pathname === '/api/netcheck' && req.method === 'GET') {
      if (parsedUrl.searchParams.get('recent') === '1') {
        const recent = await getRecentAudits(8);
        sendJson(res, 200, { ok: true, ...recent });
        return;
      }
      const ip = getClientIp(req);
      const rl = await checkEndpointRateLimit(ip, 'netcheck', 12, 60);
      if (!rl.allowed) {
        sendJson(res, 429, { ok: false, error: `Rate limit reached (12 audits/min). Retry in ${rl.retryAfterSec}s.` });
        return;
      }
      const domain = parsedUrl.searchParams.get('domain') || '';
      const result = await auditDomain(domain);
      sendJson(res, result.ok ? 200 : 400, result);
      return;
    }

    if (pathname === '/api/internal-debug' && (req.method === 'GET' || req.method === 'POST')) {
      const ip = getClientIp(req);
      const rl = await checkEndpointRateLimit(ip, 'canary', 20, 60);
      if (!rl.allowed) {
        sendJson(res, 429, { ok: false, error: `Rate limit reached. Retry in ${rl.retryAfterSec}s.` });
        return;
      }
      const body = req.method === 'POST' ? await readBodyJson(req) : {};
      const source = String(body.source || parsedUrl.searchParams.get('source') || 'direct_probe').toLowerCase();
      const detail = String(body.detail || parsedUrl.searchParams.get('detail') || rawUrl || '/api/internal-debug').slice(0, 64);

      let stage = 'devtools_canary';
      let handle = `code:${detail.slice(0, 32)}`;
      let rule = 'canary[CODE-LEVEL] · decoy debug endpoint accessed';
      if (source === 'dom_tamper') {
        stage = 'dom_tamper';
        handle = `devtools:dom_tamper (${detail.slice(0, 24)})`;
        rule = 'canary[DOM-GUARD] · client-side admin DOM tampering detected';
      } else if (source === 'devtools_console') {
        stage = 'devtools_canary';
        handle = `devtools:console (${detail.slice(0, 24)})`;
        rule = 'canary[DEVTOOLS] · decoy console helper invoked';
      }

      const rec = await recordCustomSocEvent(req, {
        code: 'CODE_CANARY_TRAP',
        label: 'Code / DevTools Honeypot Triggered',
        category: 'probes',
        severity: 'critical',
        mitre: 'T1592',
        path: rawUrl || '/api/internal-debug',
        statusCode: 403,
        blocked: true,
        statusLabel: 'CANARY',
        action: 'Logged to Admin Captures',
        rule,
        surgeMs: 4000,
      });

      const cap = await recordCanaryCapture({
        handle,
        stage,
        ip: rec.ip,
        geo: rec.geo,
        ua: rec.ua,
        headers: rec.headers,
      });

      if (rec.event) {
        const snap = await refreshSnapshot(true);
        broadcast('event', {
          event: rec.event,
          stats: {
            storage: snap.storage,
            totalRequests: snap.totalRequests,
            totalAttacks: snap.totalAttacks,
            totalBlocked: snap.totalBlocked,
            activeConnections,
            meanResponseMs: snap.meanResponseMs,
            surgeActive: snap.surgeActive,
            breakdown: snap.breakdown,
            activeBlocks: snap.activeBlocks,
            inboundSeries: snap.inboundSeries,
            blockedSeries: snap.blockedSeries,
          },
        });
      }

      sendJson(res, 403, {
        ok: false,
        error: 'Forbidden: access logged by Sentinel SOC',
        node: 'KHI-CORE-01',
        captureRef: cap.captureRef,
        event: rec.event,
      });
      return;
    }

    if (pathname === '/api/vault-staging' && req.method === 'GET') {
      const ip = getClientIp(req);
      const rl = await checkEndpointRateLimit(ip, 'ctf_stg', 30, 60);
      if (!rl.allowed) {
        sendJson(res, 429, { ok: false, error: `Rate limit reached. Retry in ${rl.retryAfterSec}s.` });
        return;
      }
      sendJson(res, 200, getVaultStagingPayload());
      return;
    }

    if (pathname === '/api/vault-auth' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      const ip = getClientIp(req);
      const rl = await checkEndpointRateLimit(ip, 'ctf', 20, 60);
      if (!rl.allowed) {
        sendJson(res, 429, { ok: false, error: `Auth rate limit reached. Retry in ${rl.retryAfterSec}s.` });
        return;
      }
      const body = await readBodyJson(req);
      const result = await handleVaultAuth(req, body);
      if (result.event) {
        const snap = await refreshSnapshot(true);
        broadcast('event', {
          event: result.event,
          stats: {
            storage: snap.storage,
            totalRequests: snap.totalRequests,
            totalAttacks: snap.totalAttacks,
            totalBlocked: snap.totalBlocked,
            activeConnections,
            meanResponseMs: snap.meanResponseMs,
            surgeActive: snap.surgeActive,
            breakdown: snap.breakdown,
            activeBlocks: snap.activeBlocks,
            inboundSeries: snap.inboundSeries,
            blockedSeries: snap.blockedSeries,
          },
        });
      }
      sendJson(res, result.statusCode || (result.ok ? 200 : 400), result);
      return;
    }

    if (pathname === '/api/contact' && req.method === 'POST') {
      const csrf = verifySameOrigin(req);
      if (!csrf.ok) {
        sendJson(res, 403, { ok: false, error: csrf.error });
        return;
      }
      const body = await readBodyJson(req);
      // Silent honeypot trap — drop bots without persisting to Neon
      if (String(body.website || '').trim().length > 0) {
        sendJson(res, 200, {
          ok: true,
          storage: 'neon',
          receiptId: 'MSG-0000',
          createdAt: new Date().toISOString(),
        });
        return;
      }
      const ip = getClientIp(req);
      const rl = await checkEndpointRateLimit(ip, 'contact', 3, 600);
      if (!rl.allowed) {
        sendJson(res, 429, { ok: false, error: `Message rate limit reached (3 per 10 min). Retry in ${rl.retryAfterSec}s.` });
        return;
      }
      const result = await saveContactMessage({
        name: body.name,
        email: body.email,
        topic: body.topic,
        message: body.message,
        ip,
      });
      sendJson(res, result.ok ? 200 : 400, result);
      return;
    }

    // ── Real Sensor Inspection on All Incoming Traffic ──
    const staticReq = isStaticPath(pathname);
    const result = await inspectAndRecord(req, {
      pathname,
      rawUrl,
      decodedUrl,
      method: req.method || 'GET',
      isStatic: staticReq,
      startNs,
      activeConnections,
    });

    if (result.event) {
      const snap = await refreshSnapshot(true);
      broadcast('event', {
        event: result.event,
        stats: {
          storage: snap.storage,
          totalRequests: snap.totalRequests,
          totalAttacks: snap.totalAttacks,
          totalBlocked: snap.totalBlocked,
          activeConnections,
          meanResponseMs: snap.meanResponseMs,
          surgeActive: snap.surgeActive,
          breakdown: snap.breakdown,
          activeBlocks: snap.activeBlocks,
          inboundSeries: snap.inboundSeries,
          blockedSeries: snap.blockedSeries,
        },
      });
    }

    if (result.handled) {
      sendJson(res, result.statusCode || 200, result.body || { ok: true });
      return;
    }

    // ── Static File Serving ──
    const relPath = pathname === '/' ? '/index.html' : pathname;
    let decodedRel;
    try {
      decodedRel = decodeURIComponent(relPath);
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }
    const safePath = path.normalize(decodedRel).replace(/^(\.\.[/\\])+/, '');
    const filePath = path.join(ROOT, safePath);
    if (!filePath.startsWith(ROOT)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }

    fs.readFile(filePath, (err, data) => {
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Not found: ${pathname}`);
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
      });
      res.end(data);
    });
  } catch (err) {
    console.error('YA//OS server error:', err.message);
    if (!res.headersSent) {
      sendJson(res, 500, { ok: false, error: 'Internal server error' });
    }
  }
});

// Real active TCP socket tracking
server.on('connection', (socket) => {
  activeConnections++;
  socket.once('close', () => {
    activeConnections = Math.max(0, activeConnections - 1);
  });
});

// 1Hz SSE tick using cached snapshot, synced periodically with Neon every 10s
setInterval(async () => {
  if (sseClients.size === 0) return;
  const needsSync = !cachedSnap || Date.now() - lastSyncAt >= 10000;
  try {
    const snap = needsSync ? await refreshSnapshot(true) : cachedSnap;
    if (!snap) return;
    broadcast('tick', {
      storage: snap.storage,
      uptimeSec: snap.uptimeSec + (needsSync ? 0 : Math.floor((Date.now() - lastSyncAt) / 1000)),
      activeConnections,
      totalRequests: snap.totalRequests,
      totalAttacks: snap.totalAttacks,
      totalBlocked: snap.totalBlocked,
      reqPerSec: snap.reqPerSec,
      blockedPerSec: snap.blockedPerSec,
      meanResponseMs: snap.meanResponseMs,
      surgeActive: snap.surgeActive,
      breakdown: snap.breakdown,
      activeBlocks: snap.activeBlocks,
      inboundSeries: snap.inboundSeries,
      blockedSeries: snap.blockedSeries,
    });
  } catch {
    // Keep server alive on transient network errors
  }
}, 1000);

// Never expire long-lived SSE telemetry streams
server.requestTimeout = 0;
server.headersTimeout = 60000;

const listenCb = async () => {
  try {
    const snap = await refreshSnapshot(true);
    console.log(`YA//OS 3.0 live sensor running at http://localhost:${PORT} (storage: ${snap.storage}, mode: ${snap.mode})`);
  } catch (err) {
    console.log(`YA//OS 3.0 live sensor running at http://localhost:${PORT} (sync warning: ${err.message})`);
  }
};

if (process.env.HOST) {
  server.listen(PORT, process.env.HOST, listenCb);
} else {
  server.listen(PORT, listenCb);
}
