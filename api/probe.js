import { inspectAndRecord } from '../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const startNs = process.hrtime.bigint();
  const rawUrl = req.url || '/api/probe';
  let parsed;
  try {
    parsed = new URL(rawUrl, `https://${req.headers?.host || 'localhost'}`);
  } catch {
    return res.status(400).json({ ok: false, error: 'Bad Request' });
  }
  const honeypot = parsed.searchParams.get('honeypot');
  const pathname = honeypot ? `/${honeypot.replace(/^\/+/, '')}` : '/api/probe';
  const effectiveRawUrl = honeypot ? pathname : rawUrl;
  let decodedUrl = effectiveRawUrl;
  try { decodedUrl = decodeURIComponent(effectiveRawUrl); } catch {}

  try {
    const result = await inspectAndRecord(req, {
      pathname,
      rawUrl: effectiveRawUrl,
      decodedUrl,
      method: req.method || 'GET',
      isStatic: false,
      startNs,
      forcedHoneypot: Boolean(honeypot),
    });
    return res.status(result.statusCode || 200).json(result.body || { ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Probe sensor error' });
  }
}
