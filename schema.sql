-- YA//OS 3.0 — Sentinel SOC Persistent Telemetry Schema (Neon Postgres)

CREATE TABLE IF NOT EXISTS soc_state (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  mode TEXT NOT NULL DEFAULT 'ips' CHECK (mode IN ('ips', 'ids', 'zerotrust')),
  total_requests BIGINT NOT NULL DEFAULT 0,
  total_attacks BIGINT NOT NULL DEFAULT 0,
  total_blocked BIGINT NOT NULL DEFAULT 0,
  ping_count BIGINT NOT NULL DEFAULT 0,
  bots_count BIGINT NOT NULL DEFAULT 0,
  probes_count BIGINT NOT NULL DEFAULT 0,
  dos_count BIGINT NOT NULL DEFAULT 0,
  ddos_count BIGINT NOT NULL DEFAULT 0,
  surge_until TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO soc_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS soc_events (
  id BIGSERIAL PRIMARY KEY,
  event_code TEXT NOT NULL,
  label TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  mitre TEXT NOT NULL,
  ip TEXT NOT NULL,
  geo JSONB NOT NULL DEFAULT '{}'::jsonb,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '—',
  headers JSONB NOT NULL DEFAULT '{}'::jsonb,
  status_code INT NOT NULL,
  blocked BOOLEAN NOT NULL DEFAULT FALSE,
  status_label TEXT NOT NULL,
  action TEXT NOT NULL,
  rule TEXT NOT NULL,
  response_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_events_created_at
  ON soc_events (created_at DESC);

CREATE TABLE IF NOT EXISTS soc_blocks (
  ip TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  rule TEXT NOT NULL,
  manual BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS soc_hits (
  id BIGSERIAL PRIMARY KEY,
  ip TEXT NOT NULL,
  bucket TEXT NOT NULL,
  blocked BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_hits_lookup
  ON soc_hits (ip, bucket, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_soc_hits_recent
  ON soc_hits (created_at DESC);

CREATE TABLE IF NOT EXISTS soc_audits (
  id BIGSERIAL PRIMARY KEY,
  domain TEXT NOT NULL,
  grade TEXT NOT NULL,
  score INT NOT NULL,
  ipv4 TEXT,
  tls_protocol TEXT,
  tls_issuer TEXT,
  tls_days_left INT,
  has_spf BOOLEAN NOT NULL DEFAULT FALSE,
  has_dmarc BOOLEAN NOT NULL DEFAULT FALSE,
  latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_audits_created_at
  ON soc_audits (created_at DESC);

CREATE TABLE IF NOT EXISTS soc_messages (
  id BIGSERIAL PRIMARY KEY,
  sender_name TEXT NOT NULL,
  sender_email TEXT,
  topic TEXT NOT NULL,
  message TEXT NOT NULL,
  ip TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_messages_created_at
  ON soc_messages (created_at DESC);

CREATE TABLE IF NOT EXISTS soc_captures (
  id BIGSERIAL PRIMARY KEY,
  handle TEXT NOT NULL DEFAULT 'anonymous',
  stage TEXT NOT NULL DEFAULT 'vault_breach',
  ip TEXT NOT NULL,
  geo JSONB NOT NULL DEFAULT '{}'::jsonb,
  user_agent TEXT NOT NULL DEFAULT '—',
  headers JSONB NOT NULL DEFAULT '{}'::jsonb,
  elapsed_sec INT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_soc_captures_created_at
  ON soc_captures (created_at DESC);
