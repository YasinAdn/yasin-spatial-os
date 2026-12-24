import { isAdminRequest, verifySameOrigin } from '../lib/auth.mjs';
import { banIp, unbanIp, readBodyJson } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  const csrf = verifySameOrigin(req);
  if (!csrf.ok) {
    return res.status(403).json({ ok: false, error: csrf.error });
  }
  if (!isAdminRequest(req)) {
    return res.status(401).json({ ok: false, error: 'Admin authentication required', requiresAdmin: true });
  }
  try {
    const body = await readBodyJson(req);
    const action = String(body.action || 'ban').toLowerCase();
    const result = action === 'unban'
      ? await unbanIp(body.ip)
      : await banIp(body.ip, body.reason);
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Ban action failed' });
  }
}
