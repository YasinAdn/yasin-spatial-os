import { verifySameOrigin } from '../lib/auth.mjs';
import { handleVaultAuth } from '../lib/ctf.mjs';
import { checkEndpointRateLimit } from '../lib/netcheck.mjs';
import { getClientIp, readBodyJson } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  const csrf = verifySameOrigin(req);
  if (!csrf.ok) {
    return res.status(403).json({ ok: false, error: csrf.error });
  }
  try {
    const ip = getClientIp(req);
    const rl = await checkEndpointRateLimit(ip, 'ctf', 20, 60);
    if (!rl.allowed) {
      return res.status(429).json({ ok: false, error: `Auth rate limit reached. Retry in ${rl.retryAfterSec}s.` });
    }
    const body = await readBodyJson(req);
    const result = await handleVaultAuth(req, body);
    return res.status(result.statusCode || (result.ok ? 200 : 400)).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Vault auth error' });
  }
}
