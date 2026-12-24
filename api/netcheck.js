import { auditDomain, getRecentAudits, checkEndpointRateLimit } from '../lib/netcheck.mjs';
import { getClientIp } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  try {
    const parsed = new URL(req.url || '/api/netcheck', `https://${req.headers?.host || 'localhost'}`);
    if (parsed.searchParams.get('recent') === '1') {
      const recent = await getRecentAudits(8);
      return res.status(200).json({ ok: true, ...recent });
    }
    const ip = getClientIp(req);
    const rl = await checkEndpointRateLimit(ip, 'netcheck', 12, 60);
    if (!rl.allowed) {
      return res.status(429).json({
        ok: false,
        error: `Rate limit reached (12 audits/min). Retry in ${rl.retryAfterSec}s.`,
      });
    }
    const domain = parsed.searchParams.get('domain') || '';
    const result = await auditDomain(domain);
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Domain audit failed' });
  }
}
