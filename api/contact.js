import { verifySameOrigin } from '../lib/auth.mjs';
import { saveContactMessage, checkEndpointRateLimit } from '../lib/netcheck.mjs';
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
    const body = await readBodyJson(req);
    // Silent honeypot trap — drop bots without persisting to Neon
    if (String(body.website || '').trim().length > 0) {
      return res.status(200).json({
        ok: true,
        storage: 'neon',
        receiptId: 'MSG-0000',
        createdAt: new Date().toISOString(),
      });
    }
    const ip = getClientIp(req);
    const rl = await checkEndpointRateLimit(ip, 'contact', 3, 600);
    if (!rl.allowed) {
      return res.status(429).json({
        ok: false,
        error: `Message rate limit reached (3 per 10 min). Retry in ${rl.retryAfterSec}s.`,
      });
    }
    const result = await saveContactMessage({
      name: body.name,
      email: body.email,
      topic: body.topic,
      message: body.message,
      ip,
    });
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Contact submission failed' });
  }
}
