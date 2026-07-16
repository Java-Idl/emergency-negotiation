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

-- Seed initial admin user: username=admin, password=admin123
-- Password hash is SHA-256 for: admin123
-- For simplicity in a Cloudflare Worker where bcrypt/scrypt are slow/not natively present,
-- we'll use a SHA-256 hash or simple pbkdf2. Let's precompute a SHA-256 hash of "admin123":
-- "admin123" -> sha256 -> 240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9
-- We can seed this admin user so the orchestrator login works instantly.
INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (
  'user_admin_01',
  'admin',
  '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9',
  'admin'
);

-- Seed initial viewer user: username=viewer, password=viewer123
-- "viewer123" -> sha256 -> 65375049b9e4d7cad6c9ba286fdeb9394b28135a3e84136404cfccfdcc438894
INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (
  'user_viewer_01',
  'viewer',
  '65375049b9e4d7cad6c9ba286fdeb9394b28135a3e84136404cfccfdcc438894',
  'viewer'
);
