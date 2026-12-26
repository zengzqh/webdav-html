/**
 * cf-webdav-hub — Cloudflare Workers WebDAV Manager & Streaming Remote Uploader
 * Zero external runtime dependencies. Uses Web Crypto API, D1 SQLite, Streams API, and SSE.
 */

const COOKIE_NAME = 'wh_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const PBKDF2_ITERATIONS = 100000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Per-isolate DB init cache so CREATE TABLE runs once cleanly
let dbInitPromise = null;
let cachedEnvDbRef = null;

// ==================== Base64 & Crypto Helpers ====================

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function base64UrlEncode(input) {
  const bytes = typeof input === 'string' ? encoder.encode(input) : input;
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecodeToString(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return decoder.decode(base64ToBytes(padded));
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hashPassword(password, saltB64 = null) {
  const salt = saltB64 ? base64ToBytes(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return {
    hash: bytesToBase64(new Uint8Array(bits)),
    salt: bytesToBase64(salt),
  };
}

async function verifyPassword(password, storedHash, storedSalt) {
  const { hash } = await hashPassword(password, storedSalt);
  return constantTimeEqual(hash, storedHash);
}

function getSessionSecret(env) {
  return env.SESSION_SECRET || 'insecure-dev-session-secret-change-me-in-cloudflare';
}

function getEncryptionSeed(env) {
  return env.ENCRYPTION_KEY || env.SESSION_SECRET || 'insecure-dev-encryption-key-change-me-in-cloudflare';
}

async function signSessionToken(payload, secret) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(data)));
  return `${data}.${base64UrlEncode(sig)}`;
}

async function verifySessionToken(token, secret) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const data = `${header}.${body}`;
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const expectedSig = base64UrlEncode(new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(data))));
  if (!constantTimeEqual(sig, expectedSig)) return null;
  try {
    const payload = JSON.parse(base64UrlDecodeToString(body));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

async function deriveAesKey(seed) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(seed));
  return crypto.subtle.importKey('raw', digest, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptSecret(plaintext, env) {
  if (!plaintext) return '';
  const key = await deriveAesKey(getEncryptionSeed(env));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(plaintext))
  );
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(ciphertext)}`;
}

async function decryptSecret(encoded, env) {
  if (!encoded) return '';
  if (!encoded.startsWith('v1:')) return encoded;
  const [, ivB64, ctB64] = encoded.split(':');
  if (!ivB64 || !ctB64) return '';
  const key = await deriveAesKey(getEncryptionSeed(env));
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(ctB64);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return decoder.decode(plaintext);
}

// ==================== Cookies & Responses ====================

function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) result[k] = decodeURIComponent(v);
  }
  return result;
}

function buildSessionCookie(token, requestUrl, maxAge = SESSION_TTL_SECONDS) {
  const isHttps = requestUrl.protocol === 'https:';
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) attrs.push('Secure');
  return attrs.join('; ');
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function errorResponse(message, status = 400, code = undefined) {
  const body = { ok: false, error: message };
  if (code) body.code = code;
  return jsonResponse(body, status);
}

function renderMissingDbHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>WebDAV Hub · 初始化配置</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; padding: 24px; }
    .card { max-width: 640px; width: 100%; background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 32px; box-shadow: 0 20px 50px rgba(0,0,0,.35); }
    h1 { margin: 0 0 12px; font-size: 22px; color: #f8fafc; }
    p { line-height: 1.7; color: #cbd5e1; margin: 0 0 16px; }
    ol { line-height: 1.9; color: #e2e8f0; padding-left: 20px; margin: 0 0 20px; }
    code { background: #0f172a; color: #38bdf8; padding: 2px 6px; border-radius: 6px; font-size: 13px; }
    .badge { display: inline-block; background: rgba(245, 158, 11, .15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, .35); border-radius: 999px; padding: 4px 12px; font-size: 12px; margin-bottom: 14px; }
    a { color: #38bdf8; text-decoration: none; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">需要完成 D1 数据库绑定</div>
    <h1>cf-webdav-hub 已部署，但尚未检测到 <code>DB</code> 绑定</h1>
    <p>本应用使用 Cloudflare D1（SQLite）存储用户账号、加密后的 WebDAV 连接配置与传输记录。请完成以下 3 步后刷新页面：</p>
    <ol>
      <li>在 Cloudflare Dashboard 进入 <strong>Storage &amp; Databases → D1 SQL database</strong>，创建一个数据库（例如 <code>cf-webdav-hub-db</code>）。</li>
      <li>进入本 Worker 的 <strong>Settings → Bindings → Add Binding → D1 database</strong>，将 Variable name 设为 <code>DB</code> 并选择刚创建的数据库（或在 <code>wrangler.jsonc</code> 中填入真实 <code>database_id</code> 并重新部署）。</li>
      <li>建议同时在 <strong>Settings → Variables and Secrets</strong> 中添加 <code>SESSION_SECRET</code>、<code>ENCRYPTION_KEY</code>、<code>ADMIN_USERNAME</code> 和 <code>ADMIN_PASSWORD</code>。</li>
    </ol>
    <p>完成后访问 <code>/api/health</code> 检查状态，应用会在首次访问时自动建表并初始化管理员账号。</p>
  </div>
</body>
</html>`;
}

// ==================== D1 Database Auto-Init ====================

async function ensureDatabaseReady(env) {
  if (!env.DB) return false;
  if (cachedEnvDbRef === env.DB && dbInitPromise) {
    await dbInitPromise;
    return true;
  }
  cachedEnvDbRef = env.DB;
  dbInitPromise = (async () => {
    const statements = [
      `CREATE TABLE IF NOT EXISTS users (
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
      )`,
      `CREATE TABLE IF NOT EXISTS webdav_servers (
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
      )`,
      `CREATE TABLE IF NOT EXISTS transfer_tasks (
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
      )`,
      `CREATE INDEX IF NOT EXISTS idx_webdav_servers_owner ON webdav_servers(owner_id)`,
      `CREATE INDEX IF NOT EXISTS idx_webdav_servers_shared ON webdav_servers(is_shared)`,
      `CREATE INDEX IF NOT EXISTS idx_transfer_tasks_user ON transfer_tasks(user_id)`,
      `CREATE INDEX IF NOT EXISTS idx_transfer_tasks_status ON transfer_tasks(status)`,
      `CREATE INDEX IF NOT EXISTS idx_transfer_tasks_created ON transfer_tasks(created_at DESC)`,
    ];
    for (const sql of statements) {
      await env.DB.prepare(sql).run();
    }

    const row = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM users').first();
    if (!row || Number(row.cnt) === 0) {
      const adminUsername = (env.ADMIN_USERNAME || 'admin').trim();
      const adminPassword = env.ADMIN_PASSWORD || 'admin123456';
      const mustChange = env.ADMIN_PASSWORD ? 0 : 1;
      const { hash, salt } = await hashPassword(adminPassword);
      await env.DB.prepare(
        `INSERT OR IGNORE INTO users (username, password_hash, password_salt, role, enabled, must_change_password)
         VALUES (?, ?, ?, 'admin', 1, ?)`
      )
        .bind(adminUsername, hash, salt, mustChange)
        .run();
    }
  })().catch((err) => {
    dbInitPromise = null;
    cachedEnvDbRef = null;
    throw err;
  });

  await dbInitPromise;
  return true;
}

// ==================== SSRF & URL Safety ====================

function isPrivateOrLocalHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host === 'metadata.google.internal' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  // IPv4 literal check
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true; // multicast / reserved
  }

  // IPv6 literal check
  if (host.includes(':')) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) return true;
    if (host.startsWith('::ffff:')) {
      const mapped = host.slice(7);
      if (isPrivateOrLocalHostname(mapped)) return true;
    }
  }

  return false;
}

function validateExternalUrl(rawUrl, env, label = 'URL') {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`${label} 格式无效，请输入完整的 http:// 或 https:// 地址`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${label} 仅支持 HTTP/HTTPS 协议`);
  }
  const allowPrivate = String(env.ALLOW_PRIVATE_URLS || 'false').toLowerCase() === 'true';
  if (!allowPrivate && isPrivateOrLocalHostname(parsed.hostname)) {
    throw new Error(`出于安全策略，已阻止访问内网或本地地址：${parsed.hostname}`);
  }
  return parsed;
}

// ==================== WebDAV Helpers & XML Parser ====================

function normalizePath(p = '/') {
  let s = String(p || '/').trim().replace(/\\/g, '/');
  if (!s.startsWith('/')) s = '/' + s;
  const parts = [];
  for (const seg of s.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      parts.pop();
      continue;
    }
    parts.push(seg);
  }
  return '/' + parts.join('/');
}

function joinWebDavPath(rootPath, subPath) {
  const root = normalizePath(rootPath || '/');
  const sub = normalizePath(subPath || '/');
  if (root === '/') return sub;
  if (sub === '/') return root;
  return `${root.replace(/\/+$/, '')}${sub}`;
}

function encodePathSegments(path) {
  return normalizePath(path)
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/')
    .replace(/\/+$/, '') || '/';
}

function buildWebDavTargetUrl(server, relativePath = '/', trailingSlash = false) {
  const base = new URL(server.base_url);
  const basePath = base.pathname.replace(/\/+$/, '');
  const fullLogicalPath = joinWebDavPath(server.root_path || '/', relativePath);
  const encodedRel = encodePathSegments(fullLogicalPath);
  let finalPath = basePath + (encodedRel === '/' ? '/' : encodedRel);
  if (trailingSlash && !finalPath.endsWith('/')) finalPath += '/';
  if (!finalPath.startsWith('/')) finalPath = '/' + finalPath;
  base.pathname = finalPath;
  base.search = '';
  base.hash = '';
  return base.toString();
}

function buildBasicAuthHeader(username, password) {
  if (!username && !password) return null;
  const raw = encoder.encode(`${username || ''}:${password || ''}`);
  return `Basic ${bytesToBase64(raw)}`;
}

function decodeXmlEntities(str) {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/&amp;/g, '&');
}

function getXmlTagValue(block, tagName) {
  const regex = new RegExp(`<(?:[a-zA-Z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[a-zA-Z0-9_-]+:)?${tagName}>`, 'i');
  const m = block.match(regex);
  return m ? decodeXmlEntities(m[1].trim()) : '';
}

function isCollectionResource(block) {
  const resType = getXmlTagValue(block, 'resourcetype');
  if (!resType) return false;
  return /<(?:[a-zA-Z0-9_-]+:)?collection(?:\s|>|\/)/i.test(resType);
}

function parsePropfindXml(xmlText, baseUrlStr, rootPath, currentPath) {
  const responses = [];
  const respRegex = /<(?:[a-zA-Z0-9_-]+:)?response(?:\s[^>]*)?>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?response>/gi;
  const baseUrl = new URL(baseUrlStr);
  const basePrefix = normalizePath(baseUrl.pathname + joinWebDavPath(rootPath || '/', '/')).replace(/\/+$/, '');
  const requestedAbs = normalizePath(baseUrl.pathname + joinWebDavPath(rootPath || '/', currentPath || '/')).replace(/\/+$/, '') || '/';

  let match;
  while ((match = respRegex.exec(xmlText)) !== null) {
    const block = match[1];
    const rawHref = getXmlTagValue(block, 'href');
    if (!rawHref) continue;

    let hrefPath = rawHref;
    try {
      if (/^https?:\/\//i.test(rawHref)) {
        hrefPath = new URL(rawHref).pathname;
      }
    } catch {
      // keep rawHref
    }
    try {
      hrefPath = decodeURIComponent(hrefPath);
    } catch {
      // ignore malformed percent sequence
    }
    const cleanHref = normalizePath(hrefPath).replace(/\/+$/, '') || '/';

    // Skip the queried directory itself
    if (cleanHref === requestedAbs) continue;

    // Derive path relative to server's base + rootPath
    let relPath = cleanHref;
    if (basePrefix && basePrefix !== '/' && cleanHref.startsWith(basePrefix)) {
      relPath = cleanHref.slice(basePrefix.length) || '/';
    } else if (baseUrl.pathname && baseUrl.pathname !== '/' && cleanHref.startsWith(normalizePath(baseUrl.pathname))) {
      const stripped = cleanHref.slice(normalizePath(baseUrl.pathname).replace(/\/+$/, '').length) || '/';
      const normRoot = normalizePath(rootPath || '/').replace(/\/+$/, '');
      relPath = normRoot && normRoot !== '/' && stripped.startsWith(normRoot)
        ? stripped.slice(normRoot.length) || '/'
        : stripped;
    }
    relPath = normalizePath(relPath);

    const isDir = isCollectionResource(block) || rawHref.endsWith('/');
    const displayNameRaw = getXmlTagValue(block, 'displayname');
    const pathName = relPath.split('/').filter(Boolean).pop() || '';
    const name = displayNameRaw || pathName;
    if (!name) continue;

    const sizeStr = getXmlTagValue(block, 'getcontentlength');
    const size = isDir ? 0 : Math.max(0, parseInt(sizeStr, 10) || 0);
    const lastModified = getXmlTagValue(block, 'getlastmodified') || '';
    const contentType = getXmlTagValue(block, 'getcontenttype') || (isDir ? 'inode/directory' : 'application/octet-stream');

    responses.push({
      name,
      path: relPath,
      isDir,
      size,
      lastModified,
      contentType,
    });
  }

  responses.sort((a, b) => {
    if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
    return a.name.localeCompare(b.name, 'zh-CN', { numeric: true, sensitivity: 'base' });
  });
  return responses;
}

function sanitizeFilename(name) {
  return String(name || '')
    .replace(/[\\/\r\n\t\0:*?"<>|]/g, '_')
    .trim()
    .slice(0, 200);
}

function inferFilenameFromResponse(sourceUrl, contentDisposition) {
  if (contentDisposition) {
    const utf8Match = contentDisposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
    if (utf8Match) {
      try {
        return sanitizeFilename(decodeURIComponent(utf8Match[1].trim()));
      } catch {
        // fallback below
      }
    }
    const plainMatch = contentDisposition.match(/filename\s*=\s*"?([^";]+)"?/i);
    if (plainMatch) {
      return sanitizeFilename(plainMatch[1].trim());
    }
  }
  try {
    const u = new URL(sourceUrl);
    const last = u.pathname.split('/').filter(Boolean).pop() || '';
    const decoded = decodeURIComponent(last);
    if (decoded) return sanitizeFilename(decoded);
  } catch {
    // ignore
  }
  return `remote-file-${Date.now()}`;
}

async function fetchWithSafeRedirects(initialUrl, env, init = {}, maxRedirects = 5) {
  let currentUrl = initialUrl;
  for (let i = 0; i <= maxRedirects; i++) {
    validateExternalUrl(currentUrl, env, '远程地址');
    const res = await fetch(currentUrl, {
      ...init,
      redirect: 'manual',
    });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get('Location');
      if (!location) return { response: res, finalUrl: currentUrl };
      if (i === maxRedirects) {
        throw new Error('远程 URL 重定向次数过多');
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }
    return { response: res, finalUrl: currentUrl };
  }
  throw new Error('远程请求失败');
}

// ==================== Auth & Server Access Helpers ====================

async function getAuthenticatedUser(request, env) {
  const cookies = parseCookies(request.headers.get('Cookie'));
  const token = cookies[COOKIE_NAME];
  if (!token) return null;
  const payload = await verifySessionToken(token, getSessionSecret(env));
  if (!payload || !payload.uid) return null;

  const user = await env.DB.prepare(
    `SELECT id, username, role, enabled, must_change_password, created_at, last_login_at
     FROM users WHERE id = ?`
  )
    .bind(payload.uid)
    .first();

  if (!user || !user.enabled) return null;
  return user;
}

async function getAccessibleServer(env, serverId, user) {
  const row = await env.DB.prepare(
    `SELECT s.*, u.username AS owner_name
     FROM webdav_servers s
     LEFT JOIN users u ON u.id = s.owner_id
     WHERE s.id = ?`
  )
    .bind(serverId)
    .first();
  if (!row) return null;
  if (user.role !== 'admin' && row.owner_id !== user.id && !row.is_shared) {
    return null;
  }
  const password = await decryptSecret(row.password_encrypted, env);
  return { ...row, password };
}

function publicServerShape(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    ownerName: row.owner_name || '',
    name: row.name,
    baseUrl: row.base_url,
    username: row.username,
    hasPassword: Boolean(row.password_encrypted),
    rootPath: row.root_path || '/',
    isShared: Boolean(row.is_shared),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function publicTaskShape(row) {
  return {
    id: row.id,
    userId: row.user_id,
    username: row.username || '',
    serverId: row.server_id,
    serverName: row.server_name || '',
    taskType: row.task_type,
    sourceUrl: row.source_url || '',
    targetPath: row.target_path || '',
    filename: row.filename || '',
    status: row.status,
    bytesTransferred: Number(row.bytes_transferred || 0),
    totalBytes: Number(row.total_bytes || 0),
    speedBps: Number(row.speed_bps || 0),
    errorMessage: row.error_message || '',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    completedAt: row.completed_at,
  };
}

async function readJsonBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function performWebDavTest(server, env) {
  validateExternalUrl(server.base_url, env, 'WebDAV 地址');
  const targetUrl = buildWebDavTargetUrl(server, '/', true);
  const headers = { Depth: '0' };
  const auth = buildBasicAuthHeader(server.username, server.password);
  if (auth) headers['Authorization'] = auth;

  const startedAt = Date.now();
  const res = await fetch(targetUrl, {
    method: 'PROPFIND',
    headers,
  });
  const latencyMs = Date.now() - startedAt;

  if (res.status === 207 || (res.status >= 200 && res.status < 300)) {
    return { ok: true, status: res.status, latencyMs, message: `连接成功（HTTP ${res.status}，${latencyMs} ms）` };
  }
  if (res.status === 401 || res.status === 403) {
    return { ok: false, status: res.status, latencyMs, message: `认证失败（HTTP ${res.status}），请检查用户名或密码` };
  }
  if (res.status === 404) {
    return { ok: false, status: res.status, latencyMs, message: `路径不存在（HTTP 404），请检查 URL 或根路径` };
  }
  return { ok: false, status: res.status, latencyMs, message: `WebDAV 返回异常状态（HTTP ${res.status}）` };
}

// ==================== Main Worker Entry ====================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;

    // 1. Health endpoint works even when D1 is unbound
    if (pathname === '/api/health' && request.method === 'GET') {
      const d1Bound = Boolean(env.DB);
      let d1Ready = false;
      let d1Error = '';
      if (d1Bound) {
        try {
          await ensureDatabaseReady(env);
          d1Ready = true;
        } catch (err) {
          d1Error = err.message || String(err);
        }
      }
      return jsonResponse({
        ok: d1Bound && d1Ready,
        service: 'cf-webdav-hub',
        d1Bound,
        d1Ready,
        d1Error: d1Error || undefined,
        secretsConfigured: {
          sessionSecret: Boolean(env.SESSION_SECRET),
          encryptionKey: Boolean(env.ENCRYPTION_KEY),
        },
        timestamp: new Date().toISOString(),
      }, d1Bound && d1Ready ? 200 : 503);
    }

    // 2. If D1 is not bound, show friendly setup response
    if (!env.DB) {
      if (pathname.startsWith('/api/')) {
        return errorResponse(
          '尚未绑定 D1 数据库 (DB)。请在 Cloudflare Dashboard 绑定名为 DB 的 D1 数据库，或在 wrangler.jsonc 填入 database_id 后重新部署。',
          503,
          'DB_NOT_BOUND'
        );
      }
      return new Response(renderMissingDbHtml(), {
        status: 503,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }

    // 3. Static assets (everything outside /api/*)
    if (!pathname.startsWith('/api/')) {
      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }
      return new Response('Static assets binding (ASSETS) not configured.', { status: 404 });
    }

    // 4. Auto-init D1 schema + default admin on first API request
    try {
      await ensureDatabaseReady(env);
    } catch (err) {
      return errorResponse(`数据库初始化失败：${err.message || err}`, 500, 'DB_INIT_FAILED');
    }

    // 5. API Router
    try {
      return await handleApi(request, env, ctx, url);
    } catch (err) {
      console.error('Unhandled API error:', err);
      return errorResponse(err.message || '服务器内部错误', 500);
    }
  },
};

async function handleApi(request, env, ctx, url) {
  const { pathname } = url;
  const method = request.method.toUpperCase();

  // ---- Auth routes (public) ----
  if (pathname === '/api/auth/login' && method === 'POST') {
    const body = await readJsonBody(request);
    const username = String(body?.username || '').trim();
    const password = String(body?.password || '');
    if (!username || !password) {
      return errorResponse('请输入用户名和密码', 400);
    }
    const user = await env.DB.prepare(
      `SELECT id, username, password_hash, password_salt, role, enabled, must_change_password
       FROM users WHERE username = ?`
    )
      .bind(username)
      .first();

    if (!user || !(await verifyPassword(password, user.password_hash, user.password_salt))) {
      return errorResponse('用户名或密码错误', 401);
    }
    if (!user.enabled) {
      return errorResponse('该账号已被禁用，请联系管理员', 403);
    }

    await env.DB.prepare(`UPDATE users SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?`)
      .bind(user.id)
      .run();

    const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
    const token = await signSessionToken(
      { uid: user.id, username: user.username, role: user.role, exp },
      getSessionSecret(env)
    );
    return jsonResponse(
      {
        ok: true,
        user: {
          id: user.id,
          username: user.username,
          role: user.role,
          mustChangePassword: Boolean(user.must_change_password),
        },
      },
      200,
      { 'Set-Cookie': buildSessionCookie(token, url) }
    );
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    return jsonResponse(
      { ok: true },
      200,
      { 'Set-Cookie': buildSessionCookie('', url, 0) }
    );
  }

  // ---- Protected routes ----
  const user = await getAuthenticatedUser(request, env);
  if (!user) {
    return errorResponse('未登录或登录已过期', 401, 'UNAUTHORIZED');
  }

  if (pathname === '/api/auth/me' && method === 'GET') {
    return jsonResponse({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        mustChangePassword: Boolean(user.must_change_password),
        createdAt: user.created_at,
        lastLoginAt: user.last_login_at,
      },
    });
  }

  if (pathname === '/api/auth/password' && method === 'POST') {
    const body = await readJsonBody(request);
    const currentPassword = String(body?.currentPassword || '');
    const newPassword = String(body?.newPassword || '');
    if (newPassword.length < 8) {
      return errorResponse('新密码长度至少为 8 位', 400);
    }
    const row = await env.DB.prepare('SELECT password_hash, password_salt FROM users WHERE id = ?')
      .bind(user.id)
      .first();
    if (!row || !(await verifyPassword(currentPassword, row.password_hash, row.password_salt))) {
      return errorResponse('当前密码不正确', 400);
    }
    const { hash, salt } = await hashPassword(newPassword);
    await env.DB.prepare(
      `UPDATE users SET password_hash = ?, password_salt = ?, must_change_password = 0, updated_at = datetime('now') WHERE id = ?`
    )
      .bind(hash, salt, user.id)
      .run();
    return jsonResponse({ ok: true, message: '密码已更新' });
  }

  // ---- WebDAV Server CRUD ----
  if (pathname === '/api/servers' && method === 'GET') {
    const stmt = user.role === 'admin'
      ? env.DB.prepare(
          `SELECT s.*, u.username AS owner_name FROM webdav_servers s
           LEFT JOIN users u ON u.id = s.owner_id
           ORDER BY s.is_shared DESC, s.id ASC`
        )
      : env.DB.prepare(
          `SELECT s.*, u.username AS owner_name FROM webdav_servers s
           LEFT JOIN users u ON u.id = s.owner_id
           WHERE s.owner_id = ? OR s.is_shared = 1
           ORDER BY s.is_shared DESC, s.id ASC`
        ).bind(user.id);
    const { results } = await stmt.all();
    return jsonResponse({ ok: true, servers: (results || []).map(publicServerShape) });
  }

  if (pathname === '/api/servers' && method === 'POST') {
    const body = await readJsonBody(request);
    const name = String(body?.name || '').trim();
    const baseUrl = String(body?.baseUrl || '').trim().replace(/\/+$/, '');
    const username = String(body?.username || '').trim();
    const password = String(body?.password || '');
    const rootPath = normalizePath(body?.rootPath || '/');
    const isShared = user.role === 'admin' && body?.isShared ? 1 : 0;

    if (!name || !baseUrl) {
      return errorResponse('请填写服务器名称与 WebDAV 地址', 400);
    }
    validateExternalUrl(baseUrl, env, 'WebDAV 地址');

    const encrypted = password ? await encryptSecret(password, env) : '';
    const res = await env.DB.prepare(
      `INSERT INTO webdav_servers (owner_id, name, base_url, username, password_encrypted, root_path, is_shared)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(user.id, name, baseUrl, username, encrypted, rootPath, isShared)
      .run();

    const created = await env.DB.prepare(
      `SELECT s.*, u.username AS owner_name FROM webdav_servers s
       LEFT JOIN users u ON u.id = s.owner_id WHERE s.id = ?`
    )
      .bind(res.meta.last_row_id)
      .first();
    return jsonResponse({ ok: true, server: publicServerShape(created) }, 201);
  }

  const serverMatch = pathname.match(/^\/api\/servers\/(\d+)(\/test)?$/);
  if (serverMatch) {
    const serverId = Number(serverMatch[1]);
    const isTest = Boolean(serverMatch[2]);

    if (isTest && method === 'POST') {
      const server = await getAccessibleServer(env, serverId, user);
      if (!server) return errorResponse('未找到该 WebDAV 服务器或无权访问', 404);
      const testRes = await performWebDavTest(server, env);
      return jsonResponse(testRes, testRes.ok ? 200 : 400);
    }

    const existing = await env.DB.prepare('SELECT * FROM webdav_servers WHERE id = ?').bind(serverId).first();
    if (!existing) return errorResponse('未找到该 WebDAV 服务器', 404);
    if (user.role !== 'admin' && existing.owner_id !== user.id) {
      return errorResponse('无权修改或删除其他用户的 WebDAV 服务器', 403);
    }

    if (method === 'PUT' || method === 'PATCH') {
      const body = await readJsonBody(request);
      const name = body?.name !== undefined ? String(body.name).trim() : existing.name;
      const baseUrl = body?.baseUrl !== undefined ? String(body.baseUrl).trim().replace(/\/+$/, '') : existing.base_url;
      const username = body?.username !== undefined ? String(body.username).trim() : existing.username;
      const rootPath = body?.rootPath !== undefined ? normalizePath(body.rootPath) : existing.root_path;
      const isShared = user.role === 'admin' && body?.isShared !== undefined
        ? (body.isShared ? 1 : 0)
        : existing.is_shared;

      if (!name || !baseUrl) return errorResponse('服务器名称与地址不能为空', 400);
      validateExternalUrl(baseUrl, env, 'WebDAV 地址');

      let encrypted = existing.password_encrypted;
      if (body?.password !== undefined && body.password !== '') {
        encrypted = await encryptSecret(String(body.password), env);
      } else if (body?.clearPassword === true) {
        encrypted = '';
      }

      await env.DB.prepare(
        `UPDATE webdav_servers
         SET name = ?, base_url = ?, username = ?, password_encrypted = ?, root_path = ?, is_shared = ?, updated_at = datetime('now')
         WHERE id = ?`
      )
        .bind(name, baseUrl, username, encrypted, rootPath, isShared, serverId)
        .run();

      const updated = await env.DB.prepare(
        `SELECT s.*, u.username AS owner_name FROM webdav_servers s
         LEFT JOIN users u ON u.id = s.owner_id WHERE s.id = ?`
      )
        .bind(serverId)
        .first();
      return jsonResponse({ ok: true, server: publicServerShape(updated) });
    }

    if (method === 'DELETE') {
      await env.DB.prepare('DELETE FROM webdav_servers WHERE id = ?').bind(serverId).run();
      return jsonResponse({ ok: true });
    }
  }

  // Test unsaved connection parameters
  if (pathname === '/api/servers/test-raw' && method === 'POST') {
    const body = await readJsonBody(request);
    const baseUrl = String(body?.baseUrl || '').trim().replace(/\/+$/, '');
    if (!baseUrl) return errorResponse('请填写 WebDAV 地址', 400);
    const tempServer = {
      base_url: baseUrl,
      username: String(body?.username || ''),
      password: String(body?.password || ''),
      root_path: normalizePath(body?.rootPath || '/'),
    };
    const testRes = await performWebDavTest(tempServer, env);
    return jsonResponse(testRes, testRes.ok ? 200 : 400);
  }

  // ---- WebDAV File Operations ----
  const davMatch = pathname.match(/^\/api\/webdav\/(\d+)\/(list|mkdir|rename|delete|upload|download)$/);
  if (davMatch) {
    const serverId = Number(davMatch[1]);
    const action = davMatch[2];
    const server = await getAccessibleServer(env, serverId, user);
    if (!server) return errorResponse('未找到该 WebDAV 服务器或无权访问', 404);
    validateExternalUrl(server.base_url, env, 'WebDAV 地址');

    const authHeader = buildBasicAuthHeader(server.username, server.password);
    const baseHeaders = authHeader ? { Authorization: authHeader } : {};

    if (action === 'list' && method === 'GET') {
      const reqPath = normalizePath(url.searchParams.get('path') || '/');
      const targetUrl = buildWebDavTargetUrl(server, reqPath, true);
      const res = await fetch(targetUrl, {
        method: 'PROPFIND',
        headers: {
          ...baseHeaders,
          Depth: '1',
          'Content-Type': 'application/xml; charset=utf-8',
        },
        body: `<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:getcontentlength/><D:getlastmodified/><D:getcontenttype/><D:resourcetype/></D:prop></D:propfind>`,
      });
      if (res.status !== 207 && !(res.status >= 200 && res.status < 300)) {
        return errorResponse(`读取目录失败（HTTP ${res.status}）`, res.status === 401 ? 401 : 502);
      }
      const xml = await res.text();
      const items = parsePropfindXml(xml, server.base_url, server.root_path, reqPath);
      return jsonResponse({ ok: true, path: reqPath, items });
    }

    if (action === 'mkdir' && method === 'POST') {
      const body = await readJsonBody(request);
      const parentPath = normalizePath(body?.path || '/');
      const name = sanitizeFilename(body?.name || '');
      if (!name) return errorResponse('请输入有效的文件夹名称', 400);
      const fullPath = normalizePath(`${parentPath}/${name}`);
      const targetUrl = buildWebDavTargetUrl(server, fullPath, true);
      const res = await fetch(targetUrl, { method: 'MKCOL', headers: baseHeaders });
      if (res.status >= 200 && res.status < 300) {
        return jsonResponse({ ok: true, path: fullPath });
      }
      if (res.status === 405) {
        return errorResponse('文件夹已存在', 409);
      }
      return errorResponse(`创建文件夹失败（HTTP ${res.status}）`, 502);
    }

    if (action === 'rename' && method === 'POST') {
      const body = await readJsonBody(request);
      const fromPath = normalizePath(body?.fromPath || '/');
      const newName = sanitizeFilename(body?.newName || '');
      if (fromPath === '/') return errorResponse('不能重命名根目录', 400);
      if (!newName) return errorResponse('请输入有效的新名称', 400);

      const segments = fromPath.split('/').filter(Boolean);
      segments.pop();
      const toPath = normalizePath(`/${segments.join('/')}/${newName}`);
      const sourceUrl = buildWebDavTargetUrl(server, fromPath, Boolean(body?.isDir));
      const destUrl = buildWebDavTargetUrl(server, toPath, Boolean(body?.isDir));

      const res = await fetch(sourceUrl, {
        method: 'MOVE',
        headers: {
          ...baseHeaders,
          Destination: destUrl,
          Overwrite: 'F',
        },
      });
      if (res.status >= 200 && res.status < 300) {
        return jsonResponse({ ok: true, path: toPath });
      }
      return errorResponse(`重命名失败（HTTP ${res.status}）`, 502);
    }

    if (action === 'delete' && method === 'DELETE') {
      const targetPath = normalizePath(url.searchParams.get('path') || '');
      if (!targetPath || targetPath === '/') return errorResponse('不能删除根目录', 400);
      const targetUrl = buildWebDavTargetUrl(server, targetPath, false);
      const res = await fetch(targetUrl, { method: 'DELETE', headers: baseHeaders });
      if (res.status >= 200 && res.status < 300) {
        return jsonResponse({ ok: true });
      }
      return errorResponse(`删除失败（HTTP ${res.status}）`, 502);
    }

    if (action === 'upload' && method === 'PUT') {
      const folderPath = normalizePath(url.searchParams.get('dir') || '/');
      const filename = sanitizeFilename(url.searchParams.get('filename') || '');
      if (!filename) return errorResponse('缺少文件名', 400);
      const targetPath = normalizePath(`${folderPath}/${filename}`);
      const targetUrl = buildWebDavTargetUrl(server, targetPath, false);

      const contentLength = request.headers.get('Content-Length');
      const contentType = request.headers.get('Content-Type') || 'application/octet-stream';
      const putHeaders = {
        ...baseHeaders,
        'Content-Type': contentType,
      };
      if (contentLength) putHeaders['Content-Length'] = contentLength;

      // Stream request.body directly to WebDAV server without buffering
      const res = await fetch(targetUrl, {
        method: 'PUT',
        headers: putHeaders,
        body: request.body,
      });
      if (res.status >= 200 && res.status < 300) {
        const sizeNum = parseInt(contentLength || '0', 10) || 0;
        const taskId = `up-${crypto.randomUUID().slice(0, 8)}`;
        await env.DB.prepare(
          `INSERT INTO transfer_tasks (id, user_id, server_id, server_name, task_type, source_url, target_path, filename, status, bytes_transferred, total_bytes, completed_at)
           VALUES (?, ?, ?, ?, 'browser_upload', 'local-browser', ?, ?, 'completed', ?, ?, datetime('now'))`
        )
          .bind(taskId, user.id, server.id, server.name, targetPath, filename, sizeNum, sizeNum)
          .run();
        return jsonResponse({ ok: true, path: targetPath, taskId });
      }
      return errorResponse(`上传失败（HTTP ${res.status}）`, 502);
    }

    if (action === 'download' && method === 'GET') {
      const filePath = normalizePath(url.searchParams.get('path') || '');
      if (!filePath || filePath === '/') return errorResponse('无效的文件路径', 400);
      const targetUrl = buildWebDavTargetUrl(server, filePath, false);
      const res = await fetch(targetUrl, { method: 'GET', headers: baseHeaders });
      if (!res.ok) {
        return errorResponse(`下载失败（HTTP ${res.status}）`, res.status === 404 ? 404 : 502);
      }
      const filename = filePath.split('/').filter(Boolean).pop() || 'download';
      const headers = new Headers();
      headers.set('Content-Type', res.headers.get('Content-Type') || 'application/octet-stream');
      const len = res.headers.get('Content-Length');
      if (len) {
        headers.set('Content-Length', len);
        headers.set('X-File-Size', len);
      }
      headers.set('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
      headers.set('Cache-Control', 'no-store');
      headers.set('X-Content-Type-Options', 'nosniff');
      return new Response(res.body, { status: 200, headers });
    }
  }

  // ---- Direct URL-to-WebDAV Streaming Remote Upload (with live SSE progress) ----
  if (pathname === '/api/transfer/remote-stream' && method === 'POST') {
    const body = await readJsonBody(request);
    const serverId = Number(body?.serverId);
    const sourceUrl = String(body?.sourceUrl || '').trim();
    const targetDir = normalizePath(body?.targetDir || '/');
    const requestedFilename = sanitizeFilename(body?.filename || '');

    if (!serverId || !sourceUrl) {
      return errorResponse('请选择目标 WebDAV 服务器并输入远程文件 URL', 400);
    }

    const server = await getAccessibleServer(env, serverId, user);
    if (!server) return errorResponse('未找到该 WebDAV 服务器或无权访问', 404);
    validateExternalUrl(server.base_url, env, 'WebDAV 地址');
    validateExternalUrl(sourceUrl, env, '远程文件 URL');

    const taskId = `rem-${crypto.randomUUID().slice(0, 12)}`;
    const sseStream = new TransformStream();
    const writer = sseStream.writable.getWriter();

    const sendEvent = async (event, data) => {
      try {
        await writer.write(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      } catch {
        // client disconnected
      }
    };

    const runTransfer = async () => {
      const startedAt = Date.now();
      let bytesTransferred = 0;
      let totalBytes = 0;
      let lastSpeedBytes = 0;
      let lastSpeedTime = startedAt;
      let lastSseTime = 0;
      let lastDbTime = 0;
      let currentSpeed = 0;
      let filename = requestedFilename || 'remote-file';
      let targetPath = normalizePath(`${targetDir}/${filename}`);

      try {
        await sendEvent('status', { id: taskId, status: 'connecting', message: '正在连接远程文件服务器...' });

        const { response: remoteRes, finalUrl } = await fetchWithSafeRedirects(sourceUrl, env, {
          method: 'GET',
          headers: {
            'User-Agent': 'cf-webdav-hub/1.0 (+Cloudflare Workers)',
            Accept: '*/*',
          },
        });

        if (!remoteRes.ok) {
          throw new Error(`远程服务器返回错误 HTTP ${remoteRes.status}`);
        }
        if (!remoteRes.body) {
          throw new Error('远程响应没有可读的数据流');
        }

        const contentLengthHeader = remoteRes.headers.get('Content-Length');
        totalBytes = contentLengthHeader ? Math.max(0, parseInt(contentLengthHeader, 10) || 0) : 0;
        const contentType = remoteRes.headers.get('Content-Type') || 'application/octet-stream';
        filename = requestedFilename || inferFilenameFromResponse(finalUrl, remoteRes.headers.get('Content-Disposition'));
        targetPath = normalizePath(`${targetDir}/${filename}`);

        await env.DB.prepare(
          `INSERT INTO transfer_tasks (id, user_id, server_id, server_name, task_type, source_url, target_path, filename, status, bytes_transferred, total_bytes, speed_bps)
           VALUES (?, ?, ?, ?, 'remote_upload', ?, ?, ?, 'running', 0, ?, 0)`
        )
          .bind(taskId, user.id, server.id, server.name, sourceUrl, targetPath, filename, totalBytes)
          .run();

        await sendEvent('start', {
          id: taskId,
          status: 'running',
          serverName: server.name,
          sourceUrl,
          targetPath,
          filename,
          totalBytes,
        });

        const webdavPutUrl = buildWebDavTargetUrl(server, targetPath, false);
        const putHeaders = {
          'Content-Type': contentType,
        };
        const auth = buildBasicAuthHeader(server.username, server.password);
        if (auth) putHeaders['Authorization'] = auth;
        if (totalBytes > 0) {
          putHeaders['Content-Length'] = String(totalBytes);
        }

        // Byte-counting TransformStream — never buffers the file in memory
        const counterStream = new TransformStream({
          transform(chunk, controller) {
            const len = chunk ? chunk.byteLength : 0;
            bytesTransferred += len;
            controller.enqueue(chunk);

            const now = Date.now();
            if (now - lastSseTime >= 250) {
              const dt = Math.max(0.001, (now - lastSpeedTime) / 1000);
              currentSpeed = (bytesTransferred - lastSpeedBytes) / dt;
              lastSpeedBytes = bytesTransferred;
              lastSpeedTime = now;
              lastSseTime = now;

              const percent = totalBytes > 0 ? Math.min(100, (bytesTransferred / totalBytes) * 100) : null;
              const remaining = totalBytes > 0 && currentSpeed > 0 ? (totalBytes - bytesTransferred) / currentSpeed : null;

              sendEvent('progress', {
                id: taskId,
                status: 'running',
                bytesTransferred,
                totalBytes,
                percent,
                speedBps: currentSpeed,
                etaSeconds: remaining,
              });
            }

            if (now - lastDbTime >= 2000) {
              lastDbTime = now;
              ctx.waitUntil(
                env.DB.prepare(
                  `UPDATE transfer_tasks SET bytes_transferred = ?, speed_bps = ?, updated_at = datetime('now') WHERE id = ?`
                )
                  .bind(bytesTransferred, currentSpeed, taskId)
                  .run()
                  .catch(() => {})
              );
            }
          },
        });

        let bodyStream = remoteRes.body.pipeThrough(counterStream);
        // Use FixedLengthStream when available & Content-Length is known so WebDAV servers accept non-chunked PUT
        if (totalBytes > 0 && typeof FixedLengthStream === 'function') {
          const fls = new FixedLengthStream(totalBytes);
          bodyStream = bodyStream.pipeThrough(fls);
        }

        const putRes = await fetch(webdavPutUrl, {
          method: 'PUT',
          headers: putHeaders,
          body: bodyStream,
        });

        if (!(putRes.status >= 200 && putRes.status < 300)) {
          const errSnippet = (await putRes.text().catch(() => '')).slice(0, 180);
          throw new Error(`WebDAV 上传失败（HTTP ${putRes.status}）${errSnippet ? `: ${errSnippet}` : ''}`);
        }

        const elapsedSec = Math.max(0.001, (Date.now() - startedAt) / 1000);
        const avgSpeed = bytesTransferred / elapsedSec;
        const finalTotal = totalBytes > 0 ? totalBytes : bytesTransferred;

        await env.DB.prepare(
          `UPDATE transfer_tasks
           SET status = 'completed', bytes_transferred = ?, total_bytes = ?, speed_bps = ?, updated_at = datetime('now'), completed_at = datetime('now')
           WHERE id = ?`
        )
          .bind(bytesTransferred, finalTotal, avgSpeed, taskId)
          .run();

        await sendEvent('complete', {
          id: taskId,
          status: 'completed',
          bytesTransferred,
          totalBytes: finalTotal,
          percent: 100,
          speedBps: avgSpeed,
          elapsedSeconds: elapsedSec,
          targetPath,
          filename,
        });
      } catch (err) {
        const message = err.message || String(err);
        await env.DB.prepare(
          `UPDATE transfer_tasks
           SET status = 'failed', bytes_transferred = ?, error_message = ?, updated_at = datetime('now'), completed_at = datetime('now')
           WHERE id = ?`
        )
          .bind(bytesTransferred, message, taskId)
          .run()
          .catch(async () => {
            // In case insert had not run yet
            await env.DB.prepare(
              `INSERT OR IGNORE INTO transfer_tasks (id, user_id, server_id, server_name, task_type, source_url, target_path, filename, status, bytes_transferred, total_bytes, error_message, completed_at)
               VALUES (?, ?, ?, ?, 'remote_upload', ?, ?, ?, 'failed', ?, ?, ?, datetime('now'))`
            )
              .bind(taskId, user.id, server.id, server.name, sourceUrl, targetPath, filename, bytesTransferred, totalBytes, message)
              .run()
              .catch(() => {});
          });

        await sendEvent('error', {
          id: taskId,
          status: 'failed',
          bytesTransferred,
          totalBytes,
          error: message,
        });
      } finally {
        try {
          await writer.close();
        } catch {
          // ignore
        }
      }
    };

    ctx.waitUntil(runTransfer());

    return new Response(sseStream.readable, {
      status: 200,
      headers: {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      },
    });
  }

  // ---- Transfer Tasks History ----
  if (pathname === '/api/tasks' && method === 'GET') {
    const statusFilter = url.searchParams.get('status') || '';
    const limit = Math.min(200, Math.max(10, parseInt(url.searchParams.get('limit') || '60', 10) || 60));

    let sql = `SELECT t.*, u.username FROM transfer_tasks t LEFT JOIN users u ON u.id = t.user_id WHERE t.user_id = ?`;
    const binds = [user.id];
    if (statusFilter && ['pending', 'running', 'completed', 'failed', 'cancelled'].includes(statusFilter)) {
      sql += ` AND t.status = ?`;
      binds.push(statusFilter);
    }
    sql += ` ORDER BY t.created_at DESC LIMIT ?`;
    binds.push(limit);

    const { results } = await env.DB.prepare(sql).bind(...binds).all();
    return jsonResponse({ ok: true, tasks: (results || []).map(publicTaskShape) });
  }

  if (pathname === '/api/tasks/record' && method === 'POST') {
    const body = await readJsonBody(request);
    const taskId = `log-${crypto.randomUUID().slice(0, 10)}`;
    const taskType = ['download', 'browser_upload'].includes(body?.taskType) ? body.taskType : 'download';
    const status = ['completed', 'failed', 'cancelled'].includes(body?.status) ? body.status : 'completed';
    const serverId = body?.serverId ? Number(body.serverId) : null;
    const serverName = String(body?.serverName || '').slice(0, 120);
    const targetPath = String(body?.targetPath || '').slice(0, 500);
    const filename = String(body?.filename || '').slice(0, 200);
    const bytesTransferred = Math.max(0, Number(body?.bytesTransferred || 0));
    const totalBytes = Math.max(0, Number(body?.totalBytes || 0));
    const speedBps = Math.max(0, Number(body?.speedBps || 0));
    const errorMessage = String(body?.errorMessage || '').slice(0, 500);

    await env.DB.prepare(
      `INSERT INTO transfer_tasks (id, user_id, server_id, server_name, task_type, source_url, target_path, filename, status, bytes_transferred, total_bytes, speed_bps, error_message, completed_at)
       VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, datetime('now'))`
    )
      .bind(taskId, user.id, serverId, serverName, taskType, targetPath, filename, status, bytesTransferred, totalBytes, speedBps, errorMessage)
      .run();
    return jsonResponse({ ok: true, id: taskId });
  }

  if (pathname === '/api/tasks/clear' && method === 'DELETE') {
    await env.DB.prepare(
      `DELETE FROM transfer_tasks WHERE user_id = ? AND status IN ('completed', 'failed', 'cancelled')`
    )
      .bind(user.id)
      .run();
    return jsonResponse({ ok: true });
  }

  // ---- Admin Panel API ----
  if (pathname.startsWith('/api/admin/')) {
    if (user.role !== 'admin') {
      return errorResponse('需要管理员权限', 403, 'FORBIDDEN');
    }

    if (pathname === '/api/admin/overview' && method === 'GET') {
      const [usersCount, serversCount, tasksTotal, tasksRunning, tasksFailed] = await Promise.all([
        env.DB.prepare('SELECT COUNT(*) AS cnt FROM users').first(),
        env.DB.prepare('SELECT COUNT(*) AS cnt FROM webdav_servers').first(),
        env.DB.prepare('SELECT COUNT(*) AS cnt FROM transfer_tasks').first(),
        env.DB.prepare("SELECT COUNT(*) AS cnt FROM transfer_tasks WHERE status = 'running'").first(),
        env.DB.prepare("SELECT COUNT(*) AS cnt FROM transfer_tasks WHERE status = 'failed'").first(),
      ]);

      return jsonResponse({
        ok: true,
        stats: {
          users: Number(usersCount?.cnt || 0),
          servers: Number(serversCount?.cnt || 0),
          tasksTotal: Number(tasksTotal?.cnt || 0),
          tasksRunning: Number(tasksRunning?.cnt || 0),
          tasksFailed: Number(tasksFailed?.cnt || 0),
        },
        system: {
          d1Status: '已连接 (D1 SQLite)',
          sessionSecretConfigured: Boolean(env.SESSION_SECRET),
          encryptionKeyConfigured: Boolean(env.ENCRYPTION_KEY),
          allowPrivateUrls: String(env.ALLOW_PRIVATE_URLS || 'false').toLowerCase() === 'true',
          streamingMode: 'TransformStream 端到端流式传输（零整文件内存缓冲，无需 R2）',
          limitsNote: 'Cloudflare Workers 免费版单次请求存在 CPU 时间与子请求/连接时长限制，超大文件（如数 GB）建议分批传输或升级 Workers Paid。',
        },
      });
    }

    if (pathname === '/api/admin/users' && method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT id, username, role, enabled, must_change_password, created_at, updated_at, last_login_at
         FROM users ORDER BY id ASC`
      ).all();
      return jsonResponse({
        ok: true,
        users: (results || []).map((u) => ({
          id: u.id,
          username: u.username,
          role: u.role,
          enabled: Boolean(u.enabled),
          mustChangePassword: Boolean(u.must_change_password),
          createdAt: u.created_at,
          lastLoginAt: u.last_login_at,
        })),
      });
    }

    if (pathname === '/api/admin/users' && method === 'POST') {
      const body = await readJsonBody(request);
      const username = String(body?.username || '').trim();
      const password = String(body?.password || '');
      const role = body?.role === 'admin' ? 'admin' : 'user';
      if (!username || username.length < 2) return errorResponse('用户名至少 2 个字符', 400);
      if (password.length < 8) return errorResponse('密码至少 8 位', 400);

      const exists = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
      if (exists) return errorResponse('该用户名已存在', 409);

      const { hash, salt } = await hashPassword(password);
      const res = await env.DB.prepare(
        `INSERT INTO users (username, password_hash, password_salt, role, enabled, must_change_password)
         VALUES (?, ?, ?, ?, 1, ?)`
      )
        .bind(username, hash, salt, role, body?.mustChangePassword ? 1 : 0)
        .run();

      return jsonResponse({ ok: true, id: res.meta.last_row_id }, 201);
    }

    const adminUserMatch = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
    if (adminUserMatch) {
      const targetId = Number(adminUserMatch[1]);
      const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return errorResponse('用户不存在', 404);

      if (method === 'PATCH') {
        const body = await readJsonBody(request);
        const role = body?.role === 'admin' || body?.role === 'user' ? body.role : target.role;
        const enabled = body?.enabled !== undefined ? (body.enabled ? 1 : 0) : target.enabled;
        if (targetId === user.id && (!enabled || role !== 'admin')) {
          return errorResponse('不能禁用自己或移除自己的管理员权限', 400);
        }

        let hash = target.password_hash;
        let salt = target.password_salt;
        let mustChange = target.must_change_password;
        if (body?.newPassword) {
          if (String(body.newPassword).length < 8) return errorResponse('重置密码至少 8 位', 400);
          const hashed = await hashPassword(String(body.newPassword));
          hash = hashed.hash;
          salt = hashed.salt;
          mustChange = 1;
        }

        await env.DB.prepare(
          `UPDATE users SET role = ?, enabled = ?, password_hash = ?, password_salt = ?, must_change_password = ?, updated_at = datetime('now') WHERE id = ?`
        )
          .bind(role, enabled, hash, salt, mustChange, targetId)
          .run();
        return jsonResponse({ ok: true });
      }

      if (method === 'DELETE') {
        if (targetId === user.id) return errorResponse('不能删除当前登录的管理员账号', 400);
        await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(targetId).run();
        return jsonResponse({ ok: true });
      }
    }

    if (pathname === '/api/admin/servers' && method === 'GET') {
      const { results } = await env.DB.prepare(
        `SELECT s.*, u.username AS owner_name FROM webdav_servers s
         LEFT JOIN users u ON u.id = s.owner_id
         ORDER BY s.id ASC`
      ).all();
      return jsonResponse({ ok: true, servers: (results || []).map(publicServerShape) });
    }

    if (pathname === '/api/admin/tasks' && method === 'GET') {
      const statusFilter = url.searchParams.get('status') || '';
      const limit = Math.min(300, Math.max(20, parseInt(url.searchParams.get('limit') || '100', 10) || 100));
      let sql = `SELECT t.*, u.username FROM transfer_tasks t LEFT JOIN users u ON u.id = t.user_id`;
      const binds = [];
      if (statusFilter && ['pending', 'running', 'completed', 'failed', 'cancelled'].includes(statusFilter)) {
        sql += ` WHERE t.status = ?`;
        binds.push(statusFilter);
      }
      sql += ` ORDER BY t.created_at DESC LIMIT ?`;
      binds.push(limit);
      const { results } = await env.DB.prepare(sql).bind(...binds).all();
      return jsonResponse({ ok: true, tasks: (results || []).map(publicTaskShape) });
    }

    if (pathname === '/api/admin/tasks' && method === 'DELETE') {
      await env.DB.prepare(`DELETE FROM transfer_tasks WHERE status IN ('completed', 'failed', 'cancelled')`).run();
      return jsonResponse({ ok: true });
    }
  }

  return errorResponse('API 路由不存在', 404);
}
