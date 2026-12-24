import { isAdminRequest, verifySameOrigin } from '../../lib/auth.mjs';
import { clearTelemetry } from '../../lib/sensor.mjs';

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
    const snap = await clearTelemetry();
    return res.status(200).json({ ok: true, snapshot: snap });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Telemetry clear failed' });
  }
}
