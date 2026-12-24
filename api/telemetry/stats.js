import { getSnapshot } from '../../lib/sensor.mjs';

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  try {
    const snap = await getSnapshot(1);
    return res.status(200).json(snap);
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message || 'Telemetry read failed' });
  }
}
