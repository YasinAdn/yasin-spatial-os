import { isAdminRequest, verifySameOrigin } from '../lib/auth.mjs';
import { setDefenseMode, readBodyJson } from '../lib/sensor.mjs';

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
    const result = await setDefenseMode(body.mode);
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Defense mode update failed' });
  }
}
