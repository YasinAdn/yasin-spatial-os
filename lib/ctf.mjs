/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — OPERATION: KHI-VAULT Backend & Capture Logger
   Believable 3-stage red-team challenge · Dual Stealth + Reveal
   Logs real challenger IP, Geo/ASN & headers into Neon Postgres
   ═══════════════════════════════════════════════════════════════ */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { recordCustomSocEvent } from './sensor.mjs';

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
    // Ignore read errors on serverless filesystems
  }
}

if (!process.env.DATABASE_URL) {
  loadEnvFile(path.join(ROOT, '.env.local'));
  loadEnvFile(path.join(ROOT, '.env'));
}

export const VAULT_USER = 'netops_khi';
export const VAULT_PIN = 'KHI-2486';
export const VAULT_PIN_B64 = 'S0hJLTI0ODY=';
export const VAULT_PIN_MD5 = crypto.createHash('md5').update(VAULT_PIN).digest('hex');
export const TROPHY_FLAG = 'YA{c4ught_by_s3nt1n3l_h0n3yp0t}';

let sqlClient = null;
let sqlChecked = false;
let schemaReadyPromise = null;
const memCaptures = [];
let memCapSeq = 1;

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

async function ensureCapturesTable(sql) {
  if (schemaReadyPromise) return schemaReadyPromise;
  schemaReadyPromise = (async () => {
    await sql`
      CREATE TABLE IF NOT EXISTS soc_captures (
        id BIGSERIAL PRIMARY KEY,
        handle TEXT NOT NULL DEFAULT 'anonymous',
        stage TEXT NOT NULL DEFAULT 'vault_breach',
        ip TEXT NOT NULL,
        geo JSONB NOT NULL DEFAULT '{}'::jsonb,
        user_agent TEXT NOT NULL DEFAULT '—',
        headers JSONB NOT NULL DEFAULT '{}'::jsonb,
        elapsed_sec INT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS idx_soc_captures_created_at ON soc_captures (created_at DESC)`;
  })().catch((err) => {
    schemaReadyPromise = null;
    throw err;
  });
  return schemaReadyPromise;
}

function formatCaptureRow(row) {
  const geo = typeof row.geo === 'string' ? JSON.parse(row.geo || '{}') : (row.geo || {});
  return {
    id: Number(row.id),
    captureRef: `CAP-${String(row.id).padStart(4, '0')}`,
    handle: row.handle || 'anonymous',
    stage: row.stage || 'vault_breach',
    ip: row.ip || '—',
    geo,
    ua: row.user_agent || row.ua || '—',
    elapsedSec: row.elapsed_sec !== null && row.elapsed_sec !== undefined ? Number(row.elapsed_sec) : null,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : (row.createdAt || new Date().toISOString()),
  };
}

export function getVaultStagingPayload() {
  return {
    ok: true,
    node: 'KHI-VAULT-STG-01',
    region: 'ap-south-khi (24.86N, 67.01E)',
    authEndpoint: '/api/vault-auth',
    backupFile: 'khi-core-01_stg_backup.cfg',
    staging_note_b64: VAULT_PIN_B64,
    pin_md5: VAULT_PIN_MD5,
    hint: 'Staging operator PIN was accidentally left base64-encoded in the backup note below (matches Karachi 24.86N).',
    leakedConfig: [
      '! KHI-VAULT-STG-01 // Running Config Snapshot (INTERNAL NETOPS)',
      'hostname KHI-VAULT-01',
      '!',
      'username netops_khi privilege 15 secret 5 $1$stg$masked',
      '! REMINDER: decode staging_note_b64 before rotating vault PIN',
      `! staging_note_b64: ${VAULT_PIN_B64}`,
      `! verify_md5:       ${VAULT_PIN_MD5}`,
      '!',
      'interface Loopback0',
      ' description Karachi Primary Core Anchor (24.86N 67.01E)',
      ' ip address 10.24.86.1 255.255.255.255',
      '!',
      'ip http server',
      '! Auth endpoint: POST /api/vault-auth { "action": "login", "username": "netops_khi", "pin": "<DECODED>" }',
      'end',
    ].join('\n'),
  };
}

export async function handleVaultAuth(req, body = {}) {
  const action = String(body.action || 'login').toLowerCase();
  const safeHandle = String(body.handle || 'anonymous').trim().slice(0, 40).replace(/[^\w.\-@ ]/g, '') || 'anonymous';
  const rawElapsed = Number(body.elapsedSec);
  const elapsedSec = Number.isFinite(rawElapsed) && rawElapsed >= 0 && rawElapsed <= 86400
    ? Math.round(rawElapsed)
    : null;

  const username = String(body.username || '').trim().toLowerCase();
  const pin = String(body.pin || '').trim().toUpperCase();

  if (action === 'login') {
    if (username !== VAULT_USER || pin !== VAULT_PIN) {
      return {
        ok: false,
        statusCode: 401,
        error: 'Access denied — verify username & decoded operator PIN.',
      };
    }

    const rec = await recordCustomSocEvent(req, {
      code: 'CTF_VAULT_BREACH',
      label: 'KHI-Vault Staging Login (Trap Armed)',
      category: 'probes',
      severity: 'high',
      mitre: 'T1078',
      path: '/api/vault-auth',
      statusCode: 200,
      blocked: false,
      statusLabel: 'CAPTURED',
      action: 'Silent Honeypot Capture',
      rule: `honeypot[KHI-VAULT] · credential bait triggered by "${safeHandle}" · logging telemetry`,
    });

    const sql = await getSql();
    let captureId = null;
    if (sql) {
      await ensureCapturesTable(sql);
      const inserted = await sql`
        INSERT INTO soc_captures (handle, stage, ip, geo, user_agent, headers, elapsed_sec)
        VALUES (${safeHandle}, 'vault_breach', ${rec.ip}, ${JSON.stringify(rec.geo)}::jsonb, ${rec.ua.slice(0, 220)}, ${JSON.stringify(rec.headers)}::jsonb, ${elapsedSec})
        RETURNING id
      `;
      captureId = Number(inserted[0]?.id || 0);
    } else {
      captureId = memCapSeq++;
      memCaptures.unshift({
        id: captureId,
        handle: safeHandle,
        stage: 'vault_breach',
        ip: rec.ip,
        geo: rec.geo,
        ua: rec.ua.slice(0, 220),
        elapsedSec,
        createdAt: new Date().toISOString(),
      });
    }

    return {
      ok: true,
      statusCode: 200,
      phase: 'root_shell',
      captureId,
      handle: safeHandle,
      sessionBanner: 'uid=0(netops_khi) gid=0(netops) groups=0(root)@KHI-VAULT-01',
      motd: 'Authenticated to KHI-VAULT-01 production enclave. 3 sensitive artifacts mounted under /root/.',
      files: [
        { name: 'root_flag.txt', size: '48 B', perms: '-rw-------' },
        { name: 'master_aes256.key', size: '256 B', perms: '-rw-------' },
        { name: 'bgp_as45595_prod.cfg', size: '4.2 KB', perms: '-rw-r-----' },
      ],
      event: rec.event,
    };
  }

  if (action === 'exfil') {
    const capIdNum = Number(body.captureId);
    const hasValidCap = Number.isInteger(capIdNum) && capIdNum > 0;
    const hasValidPin = pin === VAULT_PIN;
    if (!hasValidCap && !hasValidPin) {
      return {
        ok: false,
        statusCode: 401,
        error: 'Session required — authenticate to KHI-VAULT first.',
      };
    }

    const rec = await recordCustomSocEvent(req, {
      code: 'CTF_HONEYPOT_EXFIL',
      label: 'KHI-Vault Exfil Honeypot Triggered',
      category: 'probes',
      severity: 'critical',
      mitre: 'T1041',
      path: '/api/vault-auth?action=exfil',
      statusCode: 403,
      blocked: true,
      statusLabel: 'TRAPPED',
      action: 'Counter-Intrusion Debrief',
      rule: `honeypot[KHI-VAULT] · exfil trap sprung by "${safeHandle}" · attacker fingerprinted`,
      surgeMs: 7000,
    });

    const sql = await getSql();
    let finalId = 0;
    let totalTrapped = 1;
    if (sql) {
      await ensureCapturesTable(sql);
      if (hasValidCap) {
        const upd = await sql`
          UPDATE soc_captures
          SET stage = 'exfil_trapped',
              handle = ${safeHandle},
              elapsed_sec = COALESCE(${elapsedSec}, elapsed_sec)
          WHERE id = ${capIdNum}
          RETURNING id
        `;
        if (upd[0]?.id) finalId = Number(upd[0].id);
      }
      if (!finalId) {
        const ins = await sql`
          INSERT INTO soc_captures (handle, stage, ip, geo, user_agent, headers, elapsed_sec)
          VALUES (${safeHandle}, 'exfil_trapped', ${rec.ip}, ${JSON.stringify(rec.geo)}::jsonb, ${rec.ua.slice(0, 220)}, ${JSON.stringify(rec.headers)}::jsonb, ${elapsedSec})
          RETURNING id
        `;
        finalId = Number(ins[0]?.id || 0);
      }
      const cntRows = await sql`SELECT COUNT(*)::int AS cnt FROM soc_captures`;
      totalTrapped = Number(cntRows[0]?.cnt || 1);
    } else {
      const existing = hasValidCap ? memCaptures.find((c) => c.id === capIdNum) : null;
      if (existing) {
        existing.stage = 'exfil_trapped';
        existing.handle = safeHandle;
        if (elapsedSec !== null) existing.elapsedSec = elapsedSec;
        finalId = existing.id;
      } else {
        finalId = memCapSeq++;
        memCaptures.unshift({
          id: finalId,
          handle: safeHandle,
          stage: 'exfil_trapped',
          ip: rec.ip,
          geo: rec.geo,
          ua: rec.ua.slice(0, 220),
          elapsedSec,
          createdAt: new Date().toISOString(),
        });
      }
      totalTrapped = memCaptures.length;
    }

    return {
      ok: true,
      statusCode: 200,
      phase: 'honeypot_revealed',
      captureRef: `CAP-${String(finalId).padStart(4, '0')}`,
      trophyFlag: TROPHY_FLAG,
      totalTrapped,
      fingerprint: {
        ip: rec.ip,
        city: rec.geo?.city || 'Unknown',
        cc: rec.geo?.cc || 'EXT',
        asn: rec.geo?.asn || 'PUBLIC-IP',
        ua: rec.ua.slice(0, 140),
        elapsedSec,
        method: 'POST /api/vault-auth',
      },
      event: rec.event,
    };
  }

  return { ok: false, statusCode: 400, error: 'Unknown vault action.' };
}

export async function recordCanaryCapture({
  handle = 'unknown',
  stage = 'path_honeypot',
  ip = '127.0.0.1',
  geo = {},
  ua = '—',
  headers = {},
}) {
  const safeHandle = String(handle || 'unknown').trim().slice(0, 60) || 'unknown';
  const safeStage = String(stage || 'path_honeypot').trim().slice(0, 32) || 'path_honeypot';
  const safeIp = String(ip || '127.0.0.1').slice(0, 64);
  const safeUa = String(ua || '—').slice(0, 220);

  const sql = await getSql();
  if (sql) {
    await ensureCapturesTable(sql);
    const inserted = await sql`
      INSERT INTO soc_captures (handle, stage, ip, geo, user_agent, headers, elapsed_sec)
      VALUES (${safeHandle}, ${safeStage}, ${safeIp}, ${JSON.stringify(geo || {})}::jsonb, ${safeUa}, ${JSON.stringify(headers || {})}::jsonb, NULL)
      RETURNING id
    `;
    const id = Number(inserted[0]?.id || 0);
    return { id, captureRef: `CAP-${String(id).padStart(4, '0')}` };
  }

  const id = memCapSeq++;
  memCaptures.unshift({
    id,
    handle: safeHandle,
    stage: safeStage,
    ip: safeIp,
    geo: geo || {},
    ua: safeUa,
    elapsedSec: null,
    createdAt: new Date().toISOString(),
  });
  return { id, captureRef: `CAP-${String(id).padStart(4, '0')}` };
}

export async function listCaptures(limit = 50) {
  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 50));
  const sql = await getSql();
  if (!sql) {
    return { storage: 'memory', captures: memCaptures.slice(0, safeLimit).map(formatCaptureRow) };
  }
  await ensureCapturesTable(sql);
  const rows = await sql`SELECT * FROM soc_captures ORDER BY id DESC LIMIT ${safeLimit}`;
  return { storage: 'neon', captures: rows.map(formatCaptureRow) };
}

export async function deleteCapture(id) {
  const numId = Number(id);
  if (!Number.isInteger(numId) || numId <= 0) {
    return { ok: false, error: 'Invalid capture id.' };
  }
  const sql = await getSql();
  if (!sql) {
    const idx = memCaptures.findIndex((c) => c.id === numId);
    if (idx !== -1) memCaptures.splice(idx, 1);
    return { ok: true, id: numId, storage: 'memory' };
  }
  await ensureCapturesTable(sql);
  await sql`DELETE FROM soc_captures WHERE id = ${numId}`;
  return { ok: true, id: numId, storage: 'neon' };
}
