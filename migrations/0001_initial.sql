-- GamingZone Manager Initial Schema (SQLite WAL)

CREATE TABLE IF NOT EXISTS admins (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'manager', 'cashier')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    hw_hash TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'disabled', 'revoked')),
    last_cmd_seq INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT,
    last_ip TEXT,
    client_version TEXT,
    created_at TEXT NOT NULL,
    approved_by TEXT REFERENCES admins(id)
);

CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);

CREATE TABLE IF NOT EXISTS pairing_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL REFERENCES admins(id),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by_device TEXT REFERENCES devices(id)
);

CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    minutes INTEGER NOT NULL CHECK (minutes > 0),
    price_minor INTEGER NOT NULL CHECK (price_minor >= 0),
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS zone_settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(id),
    admin_id TEXT NOT NULL REFERENCES admins(id),
    status TEXT NOT NULL CHECK (status IN ('available', 'authorizing', 'active', 'warning', 'expired', 'ended')),
    started_at TEXT NOT NULL,
    authorized_until TEXT NOT NULL,
    ended_at TEXT,
    total_minutes INTEGER NOT NULL CHECK (total_minutes > 0),
    total_paid_minor INTEGER NOT NULL CHECK (total_paid_minor >= 0)
);

CREATE INDEX IF NOT EXISTS idx_sessions_device_started ON sessions(device_id, started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);

CREATE TABLE IF NOT EXISTS session_events (
    id TEXT PRIMARY KEY NOT NULL,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    at TEXT NOT NULL,
    actor TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_events_session ON session_events(session_id, at);

CREATE TABLE IF NOT EXISTS payments (
    id TEXT PRIMARY KEY NOT NULL,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    amount_minor INTEGER NOT NULL CHECK (amount_minor >= 0),
    method TEXT NOT NULL CHECK (method IN ('cash', 'card', 'transfer', 'other')),
    note TEXT NOT NULL DEFAULT '',
    admin_id TEXT NOT NULL REFERENCES admins(id),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_payments_created_at ON payments(created_at);
CREATE INDEX IF NOT EXISTS idx_payments_session_id ON payments(session_id);

CREATE TABLE IF NOT EXISTS commands (
    id TEXT PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    signature BLOB NOT NULL,
    issued_at TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    delivered_at TEXT,
    acked_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'acked', 'already_applied', 'rejected', 'expired'))
);

CREATE INDEX IF NOT EXISTS idx_commands_device_status ON commands(device_id, status, seq);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    at TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_at ON audit_logs(at);
