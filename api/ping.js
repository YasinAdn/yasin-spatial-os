import { inspectAndRecord } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const startNs = process.hrtime.bigint();
  const rawUrl = req.url || '/api/ping';
  let decodedUrl = rawUrl;
  try { decodedUrl = decodeURIComponent(rawUrl); } catch {}
  try {
    const result = await inspectAndRecord(req, {
      pathname: '/api/ping',
      rawUrl,
      decodedUrl,
      method: req.method || 'GET',
      isStatic: false,
      startNs,
    });
    return res.status(result.statusCode || 200).json(result.body || { ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Ping sensor error' });
  }
}
