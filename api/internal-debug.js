import { recordCanaryCapture } from '../lib/ctf.mjs';
import { checkEndpointRateLimit } from '../lib/netcheck.mjs';
import { getClientIp, readBodyJson, recordCustomSocEvent } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  try {
    const ip = getClientIp(req);
    const rl = await checkEndpointRateLimit(ip, 'canary', 20, 60);
    if (!rl.allowed) {
      return res.status(429).json({ ok: false, error: `Rate limit reached. Retry in ${rl.retryAfterSec}s.` });
    }
    const parsed = new URL(req.url || '/api/internal-debug', `https://${req.headers?.host || 'localhost'}`);
    const body = req.method === 'POST' ? await readBodyJson(req) : {};
    const source = String(body.source || parsed.searchParams.get('source') || 'direct_probe').toLowerCase();
    const detail = String(body.detail || parsed.searchParams.get('detail') || req.url || '/api/internal-debug').slice(0, 64);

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
      path: req.url || '/api/internal-debug',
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

    return res.status(403).json({
      ok: false,
      error: 'Forbidden: access logged by Sentinel SOC',
      node: 'KHI-CORE-01',
      captureRef: cap.captureRef,
      event: rec.event,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Canary handler error' });
  }
}
