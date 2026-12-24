import { getVaultStagingPayload } from '../lib/ctf.mjs';
import { checkEndpointRateLimit } from '../lib/netcheck.mjs';
import { getClientIp } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  try {
    const ip = getClientIp(req);
    const rl = await checkEndpointRateLimit(ip, 'ctf_stg', 30, 60);
    if (!rl.allowed) {
      return res.status(429).json({ ok: false, error: `Rate limit reached. Retry in ${rl.retryAfterSec}s.` });
    }
    return res.status(200).json(getVaultStagingPayload());
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Staging snapshot failed' });
  }
}
