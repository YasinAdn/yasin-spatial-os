import {
  isAdminConfigured,
  verifyAdminPassword,
  issueAdminCookie,
  clearAdminCookie,
  isAdminRequest,
  verifySameOrigin,
} from '../lib/auth.mjs';
import { listCaptures, deleteCapture } from '../lib/ctf.mjs';
import {
  checkEndpointRateLimit,
  listContactMessages,
  deleteContactMessage,
} from '../lib/netcheck.mjs';
import { getClientIp, readBodyJson } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'GET') {
    const parsed = new URL(req.url || '/api/admin', `https://${req.headers?.host || 'localhost'}`);
    const authenticated = isAdminRequest(req);
    const configured = isAdminConfigured();

    if (parsed.searchParams.get('messages') === '1') {
      if (!authenticated) {
        return res.status(401).json({ ok: false, error: 'Admin authentication required', requiresAdmin: true });
      }
      try {
        const result = await listContactMessages(30);
        return res.status(200).json({ ok: true, ...result });
      } catch (err) {
        return res.status(500).json({ ok: false, error: err.message || 'Failed to load messages' });
      }
    }

    if (parsed.searchParams.get('captures') === '1') {
      if (!authenticated) {
        return res.status(401).json({ ok: false, error: 'Admin authentication required', requiresAdmin: true });
      }
      try {
        const result = await listCaptures(50);
        return res.status(200).json({ ok: true, ...result });
      } catch (err) {
        return res.status(500).json({ ok: false, error: err.message || 'Failed to load captures' });
      }
    }

    return res.status(200).json({ ok: true, authenticated, configured });
  }

  if (req.method === 'POST') {
    const csrf = verifySameOrigin(req);
    if (!csrf.ok) {
      return res.status(403).json({ ok: false, error: csrf.error });
    }

    try {
      const body = await readBodyJson(req);
      const action = String(body.action || '').toLowerCase();

      if (action === 'logout') {
        res.setHeader('Set-Cookie', clearAdminCookie(req));
        return res.status(200).json({ ok: true, authenticated: false });
      }

      if (action === 'login') {
        if (!isAdminConfigured()) {
          return res.status(503).json({ ok: false, error: 'ADMIN_PASSWORD is not configured on this server.' });
        }
        const ip = getClientIp(req);
        const rl = await checkEndpointRateLimit(ip, 'admin', 6, 300);
        if (!rl.allowed) {
          return res.status(429).json({
            ok: false,
            error: `Too many login attempts. Retry in ${rl.retryAfterSec}s.`,
          });
        }
        if (!verifyAdminPassword(body.password)) {
          return res.status(401).json({ ok: false, error: 'Invalid admin password.' });
        }
        const cookie = issueAdminCookie(req);
        res.setHeader('Set-Cookie', cookie);
        return res.status(200).json({ ok: true, authenticated: true });
      }

      if (action === 'delete_message') {
        if (!isAdminRequest(req)) {
          return res.status(401).json({ ok: false, error: 'Admin authentication required', requiresAdmin: true });
        }
        const result = await deleteContactMessage(body.id);
        return res.status(result.ok ? 200 : 400).json(result);
      }

      if (action === 'delete_capture') {
        if (!isAdminRequest(req)) {
          return res.status(401).json({ ok: false, error: 'Admin authentication required', requiresAdmin: true });
        }
        const result = await deleteCapture(body.id);
        return res.status(result.ok ? 200 : 400).json(result);
      }

      return res.status(400).json({ ok: false, error: 'Unknown admin action.' });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message || 'Admin request failed' });
    }
  }

  return res.status(405).json({ ok: false, error: 'Method not allowed' });
}
