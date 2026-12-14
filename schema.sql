-- Closepoint database schema (Cloudflare D1, bound as DB).
-- Every row that holds customer data carries workspace_id, and the worker
-- filters every query by the signed-in user's workspace.

CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  plan TEXT NOT NULL DEFAULT 'trial',
  status TEXT NOT NULL DEFAULT 'trialing',
  trial_ends TEXT,
  stripe_customer TEXT,
  stripe_sub TEXT,
  seats INTEGER,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ws_sub ON workspaces(stripe_sub);

-- A sign-up waiting for Stripe checkout to finish. The password is already hashed.
CREATE TABLE IF NOT EXISTS pending_signups (
  id TEXT PRIMARY KEY,
  company TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  pw_hash TEXT NOT NULL,
  pw_salt TEXT NOT NULL,
  plan TEXT NOT NULL,
  seats INTEGER NOT NULL,
  session_id TEXT,
  workspace_id TEXT,
  token_issued INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','manager','rep')),
  region TEXT NOT NULL DEFAULT 'National',
  pw_hash TEXT NOT NULL,
  pw_salt TEXT NOT NULL,
  totp_secret TEXT,
  totp_pending TEXT,
  created_at TEXT NOT NULL,
  last_login TEXT
);
CREATE INDEX IF NOT EXISTS users_ws ON users(workspace_id);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);

-- Accounts, prospects, rules, regions, templates, to-dos and settings.
-- kind says what the row is; data holds its fields as JSON.
CREATE TABLE IF NOT EXISTS records (
  workspace_id TEXT NOT NULL REFERENCES workspaces(id),
  kind TEXT NOT NULL,
  id TEXT NOT NULL,
  region TEXT,
  owner TEXT,
  data TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT,
  PRIMARY KEY (workspace_id, kind, id)
);
CREATE INDEX IF NOT EXISTS records_ws_kind ON records(workspace_id, kind);

CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT NOT NULL,
  user_email TEXT NOT NULL,
  action TEXT NOT NULL,
  kind TEXT,
  rec_id TEXT,
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ws ON audit(workspace_id, seq);

-- One-time links that let a new admin set their password (used by Go High Level sign-ups).
CREATE TABLE IF NOT EXISTS setup_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);
