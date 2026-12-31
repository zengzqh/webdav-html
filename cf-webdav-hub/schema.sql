-- Cloudflare D1 SQLite Schema for cf-webdav-hub
-- 应用会在首次请求时自动执行 CREATE TABLE IF NOT EXISTS，也可以手动执行本文件初始化。

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
  enabled INTEGER NOT NULL DEFAULT 1,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS webdav_servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  password_encrypted TEXT NOT NULL DEFAULT '',
  root_path TEXT NOT NULL DEFAULT '/',
  is_shared INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS transfer_tasks (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  server_id INTEGER,
  server_name TEXT NOT NULL DEFAULT '',
  task_type TEXT NOT NULL CHECK (task_type IN ('remote_upload', 'browser_upload', 'download')),
  source_url TEXT NOT NULL DEFAULT '',
  target_path TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
  bytes_transferred INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  speed_bps REAL NOT NULL DEFAULT 0,
  error_message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (server_id) REFERENCES webdav_servers(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS upload_sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  server_id INTEGER NOT NULL,
  strategy TEXT NOT NULL,
  partial_method TEXT NOT NULL DEFAULT '',
  target_path TEXT NOT NULL DEFAULT '',
  temp_path TEXT NOT NULL DEFAULT '',
  total_bytes INTEGER NOT NULL DEFAULT 0,
  chunk_size INTEGER NOT NULL DEFAULT 0,
  filename TEXT NOT NULL DEFAULT '',
  task_type TEXT NOT NULL DEFAULT 'browser_upload',
  source_url TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_webdav_servers_owner ON webdav_servers(owner_id);
CREATE INDEX IF NOT EXISTS idx_webdav_servers_shared ON webdav_servers(is_shared);
CREATE INDEX IF NOT EXISTS idx_transfer_tasks_user ON transfer_tasks(user_id);
CREATE INDEX IF NOT EXISTS idx_transfer_tasks_status ON transfer_tasks(status);
CREATE INDEX IF NOT EXISTS idx_transfer_tasks_created ON transfer_tasks(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_user ON upload_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_created ON upload_sessions(created_at);
