import { saveContactMessage } from '../lib/netcheck.mjs';
import { getClientIp, readBodyJson } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  try {
    const body = await readBodyJson(req);
    const result = await saveContactMessage({
      name: body.name,
      email: body.email,
      topic: body.topic,
      message: body.message,
      ip: getClientIp(req),
    });
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Contact submission failed' });
  }
}
