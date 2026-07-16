-- Cold data schema (Cloudflare D1)

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL -- 'admin' | 'viewer'
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  action TEXT NOT NULL,
  target TEXT,
  timestamp INTEGER NOT NULL
);

-- No credentials are seeded here. The admin account is bootstrapped at
-- runtime from the ADMIN_PASSWORD secret (see src/index.js). Additional
-- users must be inserted manually with a freshly computed password hash.
