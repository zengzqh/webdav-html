/**
 * dongpian-legacy-web
 * Legacy WebView & TV-friendly Cloudflare Workers gateway/proxy for https://dongpian.ai
 *
 * ZERO-REDIRECT DESIGN:
 *   - All upstream 301/302/303/307/308 redirects are followed server-side inside the Worker.
 *   - NEVER returns 3xx status codes, Location headers, Refresh headers, or <meta http-equiv="refresh">.
 *   - Login, logout, mode switching, and auto-reader detection ALL return 200 OK HTML directly with Set-Cookie.
 *
 * Endpoints:
 *   /__healthz          Health check JSON (unauthenticated)
 *   /__login__          Optional password gate (when ACCESS_PASSWORD is set; returns 200 OK directly on success)
 *   /__logout__         Clear auth cookie and render home/login directly
 *   /__mode__/proxy     Set proxy mode cookie and render proxied page directly (200 OK)
 *   /__mode__/reader    Set reader mode cookie and render Reader Mode directly (200 OK)
 *   /__reader__?url=... Pure HTML4/ES5 TV-friendly Reader & direct media mode
 *   /__stream__?url=... Streaming media/image/HLS proxy (supports Range & .m3u8 rewrite)
 *   /*                  Full reverse proxy to TARGET_ORIGIN with ES5 polyfills & TV toolbar
 */

var AUTH_COOKIE_NAME = 'dp_auth';
var MODE_COOKIE_NAME = 'dp_mode';
var AUTH_SALT = 'dongpian-legacy-web-hmac-v1:';
var AUTH_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 days
var MAX_REDIRECTS = 8;

var STRIP_RESPONSE_HEADERS = [
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'strict-transport-security',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'origin-agent-cluster',
  'permissions-policy',
  'x-content-type-options',
  'location',
  'refresh',
  'alt-svc',
  'nel',
  'report-to',
];

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (err) {
      const msg = err && err.message ? String(err.message) : 'Unexpected gateway error';
      return htmlResponse(renderErrorPage('网关处理出错', msg, '/'), 502);
    }
  },
};

/* -------------------------------------------------------------------------- */
/* Configuration & Helpers                                                    */
/* -------------------------------------------------------------------------- */

function getConfig(env) {
  const rawOrigin = (env && env.TARGET_ORIGIN ? String(env.TARGET_ORIGIN) : 'https://dongpian.ai').trim();
  let targetOrigin = 'https://dongpian.ai';
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      targetOrigin = parsed.origin;
    }
  } catch {
    targetOrigin = 'https://dongpian.ai';
  }

  const rawMode = (env && env.DEFAULT_MODE ? String(env.DEFAULT_MODE) : 'auto').trim().toLowerCase();
  const defaultMode = rawMode === 'proxy' || rawMode === 'reader' ? rawMode : 'auto';

  const accessPassword = env && env.ACCESS_PASSWORD ? String(env.ACCESS_PASSWORD).trim() : '';

  return {
    targetOrigin,
    targetUrl: new URL(targetOrigin),
    defaultMode,
    accessPassword,
  };
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  const parts = cookieHeader.split(';');
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i].trim();
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    try {
      cookies[name] = decodeURIComponent(val);
    } catch {
      cookies[name] = val;
    }
  }
  return cookies;
}

export function isLegacyUserAgent(ua) {
  if (!ua) return false;
  const s = String(ua);
  const chromeMatch = s.match(/Chrome\/(\d+)/i);
  if (chromeMatch) {
    const ver = parseInt(chromeMatch[1], 10);
    if (!Number.isNaN(ver) && ver <= 55) return true;
  }
  const androidMatch = s.match(/Android\s+(\d+)(?:\.(\d+))?/i);
  if (androidMatch) {
    const major = parseInt(androidMatch[1], 10);
    if (!Number.isNaN(major) && major <= 6) return true;
  }
  if (/MiTV|Xiaomi.*TV|SmartTV|AFT[A-Z]|HbbTV/i.test(s) && /Chrome\/(\d+)/i.test(s)) {
    const m = s.match(/Chrome\/(\d+)/i);
    if (m && parseInt(m[1], 10) <= 60) return true;
  }
  return false;
}

function htmlResponse(html, status = 200, extraHeaders = null) {
  const headers = new Headers();
  if (extraHeaders) {
    if (extraHeaders instanceof Headers) {
      extraHeaders.forEach((v, k) => headers.append(k, v));
    } else {
      Object.keys(extraHeaders).forEach((k) => headers.set(k, extraHeaders[k]));
    }
  }
  headers.set('content-type', 'text/html; charset=utf-8');
  headers.set('cache-control', 'no-store');
  headers.delete('location');
  headers.delete('refresh');
  return new Response(html, { status, headers });
}

function appendSetCookies(response, setCookieList) {
  if (!setCookieList || setCookieList.length === 0) return response;
  const headers = new Headers(response.headers);
  headers.delete('location');
  headers.delete('refresh');
  for (let i = 0; i < setCookieList.length; i++) {
    headers.append('set-cookie', setCookieList[i]);
  }
  return new Response(response.body, {
    status: response.status,
    headers,
  });
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function escapeHtml(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function decodeHtmlEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    });
}

function unescapeJsonUrl(str) {
  return String(str || '')
    .replace(/\\\//g, '/')
    .replace(/\\u002[fF]/g, '/')
    .replace(/\\u003[aA]/g, ':')
    .replace(/\\u0026/g, '&')
    .replace(/&amp;/gi, '&')
    .trim();
}

function isSameSiteOrSubdomain(candidateHost, baseHost) {
  const c = String(candidateHost || '').toLowerCase();
  const b = String(baseHost || '').toLowerCase().replace(/^www\./, '');
  if (!c || !b) return false;
  return c === b || c.endsWith('.' + b);
}

/* -------------------------------------------------------------------------- */
/* SSRF Protection                                                            */
/* -------------------------------------------------------------------------- */

function isPrivateOrBlockedHostname(hostname) {
  const raw = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!raw) return true;

  if (
    raw === 'localhost' ||
    raw.endsWith('.localhost') ||
    raw.endsWith('.local') ||
    raw.endsWith('.internal') ||
    raw === 'metadata.google.internal'
  ) {
    return true;
  }

  if (/^\d+$/.test(raw) || /^0x[0-9a-f]+$/i.test(raw)) {
    return true;
  }

  const ipv4Parts = raw.split('.');
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p))) {
    if (ipv4Parts.some((p) => p.length > 1 && p.startsWith('0'))) return true;
    const nums = ipv4Parts.map((p) => parseInt(p, 10));
    if (nums.some((n) => n < 0 || n > 255)) return true;
    const [a, b] = nums;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && nums[2] === 2) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }

  if (raw.includes(':')) {
    if (
      raw === '::' ||
      raw === '::1' ||
      raw === '0:0:0:0:0:0:0:1' ||
      raw === '0:0:0:0:0:0:0:0'
    ) {
      return true;
    }
    if (raw.startsWith('::ffff:')) {
      const mapped = raw.slice('::ffff:'.length);
      if (isPrivateOrBlockedHostname(mapped)) return true;
    }
    if (
      raw.startsWith('fc') ||
      raw.startsWith('fd') ||
      raw.startsWith('fe8') ||
      raw.startsWith('fe9') ||
      raw.startsWith('fea') ||
      raw.startsWith('feb') ||
      raw.startsWith('ff')
    ) {
      return true;
    }
  }

  return false;
}

export function validateTargetUrl(rawUrl, targetOrigin, allowPublicExternal = false) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ''), targetOrigin);
  } catch {
    return { ok: false, error: '无效的 URL 地址' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: '仅允许 HTTP/HTTPS 协议' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: '不允许包含凭证信息的 URL' };
  }

  if (isPrivateOrBlockedHostname(parsed.hostname)) {
    return { ok: false, error: '已拦截内网或保留地址（SSRF 防护）' };
  }

  if (!allowPublicExternal) {
    const base = new URL(targetOrigin);
    if (!isSameSiteOrSubdomain(parsed.hostname, base.hostname)) {
      return { ok: false, error: '仅允许访问目标站点域名：' + base.hostname };
    }
  }

  return { ok: true, url: parsed };
}

/* -------------------------------------------------------------------------- */
/* Server-Side Redirect Follower (ZERO redirects leaked to client)            */
/* -------------------------------------------------------------------------- */

function getSetCookiesArray(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') {
    return headers.getSetCookie();
  }
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

function mergeCookieHeader(existingCookieHeader, setCookies) {
  const map = parseCookies(existingCookieHeader);
  for (let i = 0; i < setCookies.length; i++) {
    const firstPair = String(setCookies[i]).split(';')[0];
    if (!firstPair) continue;
    const eq = firstPair.indexOf('=');
    if (eq <= 0) continue;
    const k = firstPair.slice(0, eq).trim();
    const v = firstPair.slice(eq + 1).trim();
    if (k) map[k] = v;
  }
  const pairs = [];
  const keys = Object.keys(map);
  for (let i = 0; i < keys.length; i++) {
    pairs.push(keys[i] + '=' + map[keys[i]]);
  }
  return pairs.join('; ');
}

export async function fetchFollowingRedirects(startUrl, init, cfg, allowPublicExternal = true, fetchImpl = fetch) {
  let currentUrl = String(startUrl);
  let method = (init && init.method ? String(init.method) : 'GET').toUpperCase();
  const baseHeaders = new Headers(init && init.headers ? init.headers : undefined);
  let body = init && init.body !== undefined ? init.body : undefined;
  const collectedSetCookies = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const reqInit = {
      method,
      headers: baseHeaders,
      redirect: 'manual',
    };
    if (method !== 'GET' && method !== 'HEAD' && body !== undefined) {
      reqInit.body = body;
    }

    const res = await fetchImpl(currentUrl, reqInit);
    const hopCookies = getSetCookiesArray(res.headers);
    for (let i = 0; i < hopCookies.length; i++) {
      collectedSetCookies.push(hopCookies[i]);
    }

    const loc = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && loc) {
      if (hop === MAX_REDIRECTS) {
        return {
          ok: false,
          status: 502,
          error: '源站重定向次数超过上限（' + MAX_REDIRECTS + ' 次）',
          finalUrl: currentUrl,
          setCookies: collectedSetCookies,
        };
      }

      let nextUrl;
      try {
        nextUrl = new URL(loc, currentUrl).toString();
      } catch {
        return {
          ok: false,
          status: 502,
          error: '源站返回了无效的重定向地址',
          finalUrl: currentUrl,
          setCookies: collectedSetCookies,
        };
      }

      const nextCheck = validateTargetUrl(nextUrl, cfg.targetOrigin, allowPublicExternal);
      if (!nextCheck.ok) {
        return {
          ok: false,
          status: 403,
          error: '重定向目标被拦截：' + nextCheck.error,
          finalUrl: currentUrl,
          setCookies: collectedSetCookies,
        };
      }

      // Carry cookies from redirect hop to next upstream request
      if (hopCookies.length > 0) {
        const merged = mergeCookieHeader(baseHeaders.get('cookie') || '', hopCookies);
        if (merged) baseHeaders.set('cookie', merged);
      }

      // Update host/referer/origin on cross-host hop
      const parsedNext = nextCheck.url;
      baseHeaders.set('host', parsedNext.host);
      baseHeaders.set('referer', currentUrl);

      // RFC method semantics for redirects
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) {
        method = 'GET';
        body = undefined;
        baseHeaders.delete('content-length');
        baseHeaders.delete('content-type');
      }

      currentUrl = parsedNext.toString();
      continue;
    }

    return {
      ok: true,
      response: res,
      finalUrl: currentUrl,
      setCookies: collectedSetCookies,
    };
  }

  return {
    ok: false,
    status: 502,
    error: '源站请求失败',
    finalUrl: currentUrl,
    setCookies: collectedSetCookies,
  };
}

/* -------------------------------------------------------------------------- */
/* Optional HMAC-SHA256 Password Gate                                         */
/* -------------------------------------------------------------------------- */

function bufToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function hexToBytes(hex) {
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function getHmacKey(secret) {
  const enc = new TextEncoder();
  return crypto.subtle.importKey(
    'raw',
    enc.encode(AUTH_SALT + secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function createAuthToken(secret) {
  const exp = Math.floor(Date.now() / 1000) + AUTH_TTL_SECONDS;
  const payload = String(exp);
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return payload + '.' + bufToHex(sig);
}

async function verifyAuthToken(token, secret) {
  if (!token || !secret) return false;
  const dot = token.indexOf('.');
  if (dot <= 0) return false;
  const payload = token.slice(0, dot);
  const sigHex = token.slice(dot + 1);
  const exp = parseInt(payload, 10);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return false;
  const sigBytes = hexToBytes(sigHex);
  if (!sigBytes) return false;
  try {
    const key = await getHmacKey(secret);
    return await crypto.subtle.verify('HMAC', key, sigBytes, new TextEncoder().encode(payload));
  } catch {
    return false;
  }
}

async function passwordsMatch(input, expected) {
  const key = await getHmacKey(expected);
  const enc = new TextEncoder();
  const expectedSig = await crypto.subtle.sign('HMAC', key, enc.encode('pw:' + expected));
  return crypto.subtle.verify('HMAC', key, expectedSig, enc.encode('pw:' + input));
}

function buildCookieString(name, value, maxAgeSeconds, isHttps, httpOnly = true) {
  let c = name + '=' + encodeURIComponent(value) + '; Path=/; Max-Age=' + maxAgeSeconds + '; SameSite=Lax';
  if (httpOnly) c += '; HttpOnly';
  if (isHttps) c += '; Secure';
  return c;
}

/* -------------------------------------------------------------------------- */
/* Main Request Router (100% Zero Redirects to Client)                        */
/* -------------------------------------------------------------------------- */

async function handleRequest(request, env) {
  const cfg = getConfig(env);
  const reqUrl = new URL(request.url);
  const pathname = reqUrl.pathname;
  const isHttps = reqUrl.protocol === 'https:';
  const cookies = parseCookies(request.headers.get('cookie'));

  // 1. Health endpoint (always accessible, no login required)
  if (pathname === '/__healthz') {
    return jsonResponse({
      ok: true,
      target: cfg.targetOrigin,
      mode: cfg.defaultMode,
      authEnabled: Boolean(cfg.accessPassword),
      redirectsDisabled: true,
    });
  }

  // 2. Logout (NO redirect: directly render login or home page with cleared cookie)
  if (pathname === '/__logout__') {
    const clearCookie = buildCookieString(AUTH_COOKIE_NAME, '', 0, isHttps, true);
    if (cfg.accessPassword) {
      return htmlResponse(renderLoginPage('/', '已安全退出。'), 200, { 'set-cookie': clearCookie });
    }
    const homeRes = await renderDefaultViewForPath(request, new URL('/', reqUrl.origin), cfg, cookies);
    return appendSetCookies(homeRes, [clearCookie]);
  }

  // 3. Login route (NO redirect: on POST success, render target page directly as 200 OK with Set-Cookie)
  if (pathname === '/__login__') {
    const nextPath = sanitizeLocalNext(reqUrl.searchParams.get('next'));
    if (!cfg.accessPassword) {
      return renderDefaultViewForPath(request, new URL(nextPath, reqUrl.origin), cfg, cookies);
    }
    if (request.method === 'POST') {
      let submitted = '';
      const ct = request.headers.get('content-type') || '';
      if (ct.includes('application/x-www-form-urlencoded') || ct.includes('multipart/form-data')) {
        const fd = await request.formData();
        submitted = String(fd.get('password') || '').trim();
      } else {
        const body = await request.text();
        submitted = new URLSearchParams(body).get('password') || '';
      }

      if (await passwordsMatch(submitted, cfg.accessPassword)) {
        const token = await createAuthToken(cfg.accessPassword);
        const authCookie = buildCookieString(AUTH_COOKIE_NAME, token, AUTH_TTL_SECONDS, isHttps, true);
        const nextUrlObj = new URL(nextPath, reqUrl.origin);
        const pageRes = await serveAuthenticatedRoute(
          new Request(nextUrlObj.toString(), { method: 'GET', headers: request.headers }),
          nextUrlObj,
          cfg,
          cookies
        );
        return appendSetCookies(pageRes, [authCookie]);
      }
      return htmlResponse(renderLoginPage(nextPath, '访问密码不正确，请重试。'), 401);
    }
    return htmlResponse(renderLoginPage(nextPath, ''), 200);
  }

  // 4. Enforce password gate on all other routes (NO redirect: render login page directly)
  if (cfg.accessPassword) {
    const token = cookies[AUTH_COOKIE_NAME];
    const ok = await verifyAuthToken(token, cfg.accessPassword);
    if (!ok) {
      const nextPath = sanitizeLocalNext(pathname + reqUrl.search);
      return htmlResponse(renderLoginPage(nextPath, ''), 200);
    }
  }

  return serveAuthenticatedRoute(request, reqUrl, cfg, cookies);
}

async function serveAuthenticatedRoute(request, reqUrl, cfg, cookies) {
  const pathname = reqUrl.pathname;
  const isHttps = reqUrl.protocol === 'https:';

  // 5. Mode switchers (NO redirect: set cookie and return 200 OK HTML directly)
  if (pathname === '/__mode__/reader' || pathname === '/__mode__/proxy') {
    const targetMode = pathname.endsWith('/reader') ? 'reader' : 'proxy';
    const modeCookie = buildCookieString(MODE_COOKIE_NAME, targetMode, AUTH_TTL_SECONDS, isHttps, false);
    const rawDest = reqUrl.searchParams.get('url');

    if (targetMode === 'reader') {
      const readerUrl = new URL('/__reader__', reqUrl.origin);
      if (rawDest) readerUrl.searchParams.set('url', rawDest);
      const res = await handleReaderMode(request, readerUrl, cfg);
      return appendSetCookies(res, [modeCookie]);
    }

    let proxyPath = '/';
    if (rawDest) {
      const v = validateTargetUrl(rawDest, cfg.targetOrigin, false);
      if (v.ok) {
        proxyPath = v.url.pathname + v.url.search;
      }
    }
    const proxyUrl = new URL(proxyPath, reqUrl.origin);
    const res = await handleReverseProxy(
      new Request(proxyUrl.toString(), { method: 'GET', headers: request.headers }),
      proxyUrl,
      cfg
    );
    return appendSetCookies(res, [modeCookie]);
  }

  // 6. Stream / Media / Asset Proxy
  if (pathname === '/__stream__') {
    return handleStreamProxy(request, reqUrl, cfg);
  }

  // 7. Reader Mode
  if (pathname === '/__reader__') {
    return handleReaderMode(request, reqUrl, cfg);
  }

  // 8. Query-param mode shortcut (NO redirect: render directly with Set-Cookie)
  const forcedMode = reqUrl.searchParams.get('__mode') || reqUrl.searchParams.get('mode');
  if (forcedMode === 'reader' || forcedMode === 'proxy') {
    const cleanParams = new URLSearchParams(reqUrl.search);
    cleanParams.delete('__mode');
    cleanParams.delete('mode');
    const qs = cleanParams.toString();
    const cleanPath = pathname + (qs ? '?' + qs : '');
    const modeCookie = buildCookieString(MODE_COOKIE_NAME, forcedMode, AUTH_TTL_SECONDS, isHttps, false);

    if (forcedMode === 'reader') {
      const readerUrl = new URL('/__reader__', reqUrl.origin);
      readerUrl.searchParams.set('url', cfg.targetOrigin + cleanPath);
      const res = await handleReaderMode(request, readerUrl, cfg);
      return appendSetCookies(res, [modeCookie]);
    }

    const proxyUrl = new URL(cleanPath, reqUrl.origin);
    const res = await handleReverseProxy(
      new Request(proxyUrl.toString(), { method: 'GET', headers: request.headers }),
      proxyUrl,
      cfg
    );
    return appendSetCookies(res, [modeCookie]);
  }

  // 9. Normal request: render Reader or Proxy directly (NO redirect)
  return renderDefaultViewForPath(request, reqUrl, cfg, cookies);
}

async function renderDefaultViewForPath(request, reqUrl, cfg, cookies) {
  const pathname = reqUrl.pathname;
  const userMode = cookies ? cookies[MODE_COOKIE_NAME] : '';
  const effectiveMode =
    userMode === 'proxy' || userMode === 'reader'
      ? userMode
      : cfg.defaultMode === 'reader'
        ? 'reader'
        : cfg.defaultMode === 'auto' && isLegacyUserAgent(request.headers.get('user-agent'))
          ? 'reader'
          : 'proxy';

  const accept = request.headers.get('accept') || '';
  const isLikelyHtmlNav =
    request.method === 'GET' &&
    (pathname === '/' || accept.includes('text/html')) &&
    !/\.(js|mjs|css|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|m3u8|ts|json|xml|txt|map)(\?|$)/i.test(pathname);

  if (effectiveMode === 'reader' && isLikelyHtmlNav) {
    const readerUrl = new URL('/__reader__', reqUrl.origin);
    readerUrl.searchParams.set('url', cfg.targetOrigin + pathname + reqUrl.search);
    return handleReaderMode(request, readerUrl, cfg);
  }

  return handleReverseProxy(request, reqUrl, cfg);
}

function sanitizeLocalNext(next) {
  if (!next || typeof next !== 'string') return '/';
  if (!next.startsWith('/') || next.startsWith('//')) return '/';
  return next;
}

/* -------------------------------------------------------------------------- */
/* Reverse Proxy Mode                                                         */
/* -------------------------------------------------------------------------- */

function buildUpstreamRequestHeaders(request, upstreamUrl) {
  const out = new Headers();
  const skip = new Set([
    'host',
    'cf-connecting-ip',
    'cf-ipcountry',
    'cf-ray',
    'cf-visitor',
    'x-forwarded-for',
    'x-forwarded-proto',
    'x-real-ip',
    'cookie',
    'accept-encoding',
  ]);

  request.headers.forEach((value, key) => {
    if (!skip.has(key.toLowerCase())) {
      out.set(key, value);
    }
  });

  const rawCookie = request.headers.get('cookie');
  if (rawCookie) {
    const kept = rawCookie
      .split(';')
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith(AUTH_COOKIE_NAME + '=') && !s.startsWith(MODE_COOKIE_NAME + '='));
    if (kept.length > 0) {
      out.set('cookie', kept.join('; '));
    }
  }

  out.set('host', upstreamUrl.host);
  out.set('origin', upstreamUrl.origin);
  out.set('referer', upstreamUrl.origin + '/');
  out.set('accept-encoding', 'identity');
  if (!out.has('user-agent')) {
    out.set('user-agent', 'Mozilla/5.0 (Linux; Android 10; SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36');
  }
  return out;
}

function copyAndSanitizeResponseHeaders(upstreamHeaders, extraSetCookies, isWorkerHttps, isBodyRewritten) {
  const headers = new Headers();
  upstreamHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (STRIP_RESPONSE_HEADERS.includes(lower)) return;
    if (lower === 'set-cookie') return;
    if (isBodyRewritten && (lower === 'content-length' || lower === 'content-encoding' || lower === 'transfer-encoding')) {
      return;
    }
    headers.set(key, value);
  });

  const seenCookies = new Set();
  const allCookies = [];
  if (extraSetCookies && extraSetCookies.length > 0) {
    for (let i = 0; i < extraSetCookies.length; i++) allCookies.push(extraSetCookies[i]);
  }
  const finalCookies = getSetCookiesArray(upstreamHeaders);
  for (let i = 0; i < finalCookies.length; i++) allCookies.push(finalCookies[i]);

  for (let i = 0; i < allCookies.length; i++) {
    const rewritten = rewriteSetCookie(allCookies[i], isWorkerHttps);
    if (rewritten && !seenCookies.has(rewritten)) {
      seenCookies.add(rewritten);
      headers.append('set-cookie', rewritten);
    }
  }

  // Guarantee zero redirect headers ever leave the Worker
  headers.delete('location');
  headers.delete('refresh');
  return headers;
}

function rewriteSetCookie(cookieStr, isWorkerHttps) {
  if (!cookieStr) return '';
  const parts = String(cookieStr).split(';');
  const out = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i].trim();
    if (!p) continue;
    const lower = p.toLowerCase();
    if (lower.startsWith('domain=')) continue;
    if (lower === 'secure' && !isWorkerHttps) continue;
    if (lower.startsWith('samesite=none')) {
      out.push('SameSite=Lax');
      continue;
    }
    out.push(p);
  }
  return out.join('; ');
}

async function handleReverseProxy(request, reqUrl, cfg) {
  const upstreamUrl = new URL(reqUrl.pathname + reqUrl.search, cfg.targetOrigin);
  const check = validateTargetUrl(upstreamUrl.toString(), cfg.targetOrigin, false);
  if (!check.ok) {
    return htmlResponse(renderErrorPage('请求被拦截', check.error, '/'), 403);
  }

  const upstreamHeaders = buildUpstreamRequestHeaders(request, check.url);
  const init = {
    method: request.method,
    headers: upstreamHeaders,
  };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = request.body;
  }

  // Follow ALL upstream redirects server-side (allow public external hops after SSRF guard)
  const result = await fetchFollowingRedirects(check.url.toString(), init, cfg, true);
  if (!result.ok) {
    return htmlResponse(renderErrorPage('上游请求失败', result.error, '/'), result.status || 502);
  }

  const upstreamRes = result.response;
  const finalUrl = result.finalUrl;
  const contentType = (upstreamRes.headers.get('content-type') || '').toLowerCase();
  const isHttps = reqUrl.protocol === 'https:';

  // Normalize any unexpected status code out of 3xx range (defensive double guarantee)
  const safeStatus = upstreamRes.status >= 300 && upstreamRes.status < 400 ? 200 : upstreamRes.status;

  // HTML rewriting + ES5 shim + TV toolbar
  if (contentType.includes('text/html')) {
    const rawHtml = await upstreamRes.text();
    const rewrittenHtml = rewriteHtml(rawHtml, finalUrl, cfg.targetOrigin, reqUrl.origin, {
      injectShim: true,
      injectToolbar: true,
      authEnabled: Boolean(cfg.accessPassword),
    });
    const resHeaders = copyAndSanitizeResponseHeaders(upstreamRes.headers, result.setCookies, isHttps, true);
    resHeaders.set('content-type', 'text/html; charset=utf-8');
    resHeaders.set('cache-control', 'no-store');
    return new Response(rewrittenHtml, { status: safeStatus, headers: resHeaders });
  }

  // CSS rewriting
  if (contentType.includes('text/css')) {
    const rawCss = await upstreamRes.text();
    const rewrittenCss = rewriteCss(rawCss, finalUrl, cfg.targetOrigin, reqUrl.origin);
    const resHeaders = copyAndSanitizeResponseHeaders(upstreamRes.headers, result.setCookies, isHttps, true);
    resHeaders.set('content-type', 'text/css; charset=utf-8');
    return new Response(rewrittenCss, { status: safeStatus, headers: resHeaders });
  }

  // HLS playlist rewriting if accessed directly
  if (contentType.includes('mpegurl') || reqUrl.pathname.toLowerCase().endsWith('.m3u8')) {
    const rawM3u8 = await upstreamRes.text();
    const rewrittenM3u8 = rewriteM3u8(rawM3u8, finalUrl);
    const resHeaders = copyAndSanitizeResponseHeaders(upstreamRes.headers, result.setCookies, isHttps, true);
    resHeaders.set('content-type', 'application/vnd.apple.mpegurl');
    resHeaders.set('access-control-allow-origin', '*');
    return new Response(rewrittenM3u8, { status: safeStatus, headers: resHeaders });
  }

  // Binary / JS / images / streams: pass body through directly (no RAM buffering)
  const resHeaders = copyAndSanitizeResponseHeaders(upstreamRes.headers, result.setCookies, isHttps, false);
  return new Response(upstreamRes.body, { status: safeStatus, headers: resHeaders });
}

/* -------------------------------------------------------------------------- */
/* Stream / Media Proxy (/__stream__?url=...)                                 */
/* -------------------------------------------------------------------------- */

async function handleStreamProxy(request, reqUrl, cfg) {
  const rawUrl = reqUrl.searchParams.get('url');
  if (!rawUrl) {
    return jsonResponse({ ok: false, error: 'Missing url parameter' }, 400);
  }

  const check = validateTargetUrl(rawUrl, cfg.targetOrigin, true);
  if (!check.ok) {
    return jsonResponse({ ok: false, error: check.error }, 403);
  }

  const outHeaders = new Headers();
  const rangeHeader = request.headers.get('range');
  if (rangeHeader) outHeaders.set('range', rangeHeader);
  const ifRange = request.headers.get('if-range');
  if (ifRange) outHeaders.set('if-range', ifRange);
  const ua = request.headers.get('user-agent');
  outHeaders.set(
    'user-agent',
    ua || 'Mozilla/5.0 (Linux; Android 6.0; MiTV4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/50.0.2661.89 Safari/537.36'
  );
  outHeaders.set('referer', cfg.targetOrigin + '/');
  outHeaders.set('origin', cfg.targetOrigin);

  const result = await fetchFollowingRedirects(
    check.url.toString(),
    { method: request.method === 'HEAD' ? 'HEAD' : 'GET', headers: outHeaders },
    cfg,
    true
  );

  if (!result.ok) {
    return jsonResponse({ ok: false, error: result.error }, result.status || 502);
  }

  const upstreamRes = result.response;
  const currentUrl = result.finalUrl;
  const safeStatus = upstreamRes.status >= 300 && upstreamRes.status < 400 ? 200 : upstreamRes.status;
  const ct = (upstreamRes.headers.get('content-type') || '').toLowerCase();
  const isPlaylist = ct.includes('mpegurl') || /\.m3u8(\?|$)/i.test(currentUrl);

  if (isPlaylist && request.method !== 'HEAD') {
    const text = await upstreamRes.text();
    const rewritten = rewriteM3u8(text, currentUrl);
    return new Response(rewritten, {
      status: safeStatus,
      headers: {
        'content-type': 'application/vnd.apple.mpegurl; charset=utf-8',
        'access-control-allow-origin': '*',
        'cache-control': 'no-store',
      },
    });
  }

  const passHeaders = new Headers();
  const keep = [
    'content-type',
    'content-length',
    'content-range',
    'accept-ranges',
    'cache-control',
    'etag',
    'last-modified',
  ];
  for (let i = 0; i < keep.length; i++) {
    const val = upstreamRes.headers.get(keep[i]);
    if (val) passHeaders.set(keep[i], val);
  }
  if (!passHeaders.has('accept-ranges')) {
    passHeaders.set('accept-ranges', 'bytes');
  }
  passHeaders.set('access-control-allow-origin', '*');

  return new Response(upstreamRes.body, {
    status: safeStatus,
    headers: passHeaders,
  });
}

export function rewriteM3u8(playlistText, baseUrl) {
  const lines = String(playlistText || '').split(/\r?\n/);
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) {
      out.push(line);
      continue;
    }
    if (trimmed.startsWith('#')) {
      const rewrittenTag = line.replace(/URI="([^"]+)"/gi, (_, uri) => {
        try {
          const abs = new URL(uri, baseUrl).toString();
          return 'URI="/__stream__?url=' + encodeURIComponent(abs) + '"';
        } catch {
          return 'URI="' + uri + '"';
        }
      });
      out.push(rewrittenTag);
      continue;
    }
    try {
      const abs = new URL(trimmed, baseUrl).toString();
      out.push('/__stream__?url=' + encodeURIComponent(abs));
    } catch {
      out.push(line);
    }
  }
  return out.join('\n');
}

/* -------------------------------------------------------------------------- */
/* URL / HTML / CSS Rewriting                                                 */
/* -------------------------------------------------------------------------- */

export function rewriteTargetUrl(rawUrl, baseUrl, targetOrigin, workerOrigin = '') {
  if (!rawUrl) return rawUrl;
  const trimmed = String(rawUrl).trim();
  if (
    !trimmed ||
    trimmed.startsWith('#') ||
    /^javascript:/i.test(trimmed) ||
    /^mailto:/i.test(trimmed) ||
    /^tel:/i.test(trimmed) ||
    /^data:/i.test(trimmed) ||
    /^blob:/i.test(trimmed) ||
    trimmed.startsWith('/__')
  ) {
    return rawUrl;
  }

  let targetBase;
  try {
    targetBase = new URL(targetOrigin);
  } catch {
    return rawUrl;
  }

  let resolved;
  try {
    if (trimmed.startsWith('//')) {
      resolved = new URL(targetBase.protocol + trimmed);
    } else {
      resolved = new URL(trimmed, baseUrl || targetOrigin);
    }
  } catch {
    return rawUrl;
  }

  if (isSameSiteOrSubdomain(resolved.hostname, targetBase.hostname)) {
    const path = resolved.pathname + resolved.search + resolved.hash;
    return workerOrigin ? workerOrigin + path : path;
  }

  return rawUrl;
}

export function rewriteCss(cssText, baseUrl, targetOrigin, workerOrigin = '') {
  if (!cssText) return cssText;
  return String(cssText).replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (match, quote, rawUrl) => {
    const rewritten = rewriteTargetUrl(rawUrl, baseUrl, targetOrigin, workerOrigin);
    return 'url(' + quote + rewritten + quote + ')';
  });
}

export function rewriteHtml(html, baseUrl, targetOrigin, workerOrigin = '', options = {}) {
  let out = String(html || '');

  // Strip <meta http-equiv="refresh" ...> so upstream pages can never trigger client-side auto-redirects
  out = out.replace(/<meta\b[^>]*\bhttp-equiv\s*=\s*["']?refresh["']?[^>]*>/gi, '');

  // Rewrite href, src, action, data-src, poster attributes
  out = out.replace(
    /(\b(?:href|src|action|data-src|poster)\s*=\s*)(["'])([^"']*)\2/gi,
    (match, prefix, quote, val) => {
      const rewritten = rewriteTargetUrl(val, baseUrl, targetOrigin, workerOrigin);
      return prefix + quote + rewritten + quote;
    }
  );

  // Rewrite srcset lists
  out = out.replace(/(\bsrcset\s*=\s*)(["'])([^"']*)\2/gi, (match, prefix, quote, val) => {
    const entries = val.split(',').map((entry) => {
      const trimmed = entry.trim();
      if (!trimmed) return trimmed;
      const parts = trimmed.split(/\s+/);
      parts[0] = rewriteTargetUrl(parts[0], baseUrl, targetOrigin, workerOrigin);
      return parts.join(' ');
    });
    return prefix + quote + entries.join(', ') + quote;
  });

  // Rewrite inline style url(...)
  out = out.replace(/(\bstyle\s*=\s*)(["'])([^"']*)\2/gi, (match, prefix, quote, val) => {
    const rewritten = rewriteCss(val, baseUrl, targetOrigin, workerOrigin);
    return prefix + quote + rewritten + quote;
  });

  // Rewrite <style> block url(...)
  out = out.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (match, open, body, close) => {
    return open + rewriteCss(body, baseUrl, targetOrigin, workerOrigin) + close;
  });

  // Force target="_blank" / "_new" / "_top" / "_parent" to same window
  out = out.replace(/\btarget\s*=\s*(["']?)(?:_blank|_new|_top|_parent)\1/gi, 'target="_self"');

  // Inject pure ES5 polyfill & redirect-fix shim at top of <head>
  if (options.injectShim) {
    const shim = buildEs5Shim(baseUrl || targetOrigin);
    if (/<head\b[^>]*>/i.test(out)) {
      out = out.replace(/<head\b[^>]*>/i, (tag) => tag + '\n' + shim);
    } else {
      out = shim + '\n' + out;
    }
  }

  // Inject pure ES5 / CSS2 floating TV toolbar
  if (options.injectToolbar) {
    const toolbar = buildToolbarHtml({
      currentUpstreamUrl: baseUrl || targetOrigin,
      mode: 'proxy',
      authEnabled: Boolean(options.authEnabled),
    });
    if (/<body\b[^>]*>/i.test(out)) {
      out = out.replace(/<body\b[^>]*>/i, (tag) => tag + '\n' + toolbar);
    } else if (/<\/body>/i.test(out)) {
      out = out.replace(/<\/body>/i, toolbar + '\n</body>');
    } else {
      out = out + '\n' + toolbar;
    }
  }

  return out;
}

/* -------------------------------------------------------------------------- */
/* 100% Pure ES5 Client-Side Polyfill Shim & TV Toolbar                       */
/* -------------------------------------------------------------------------- */

export function buildEs5Shim(currentUpstreamUrl) {
  var safeUrl = JSON.stringify(String(currentUpstreamUrl || ''));
  return [
    '<script type="text/javascript">',
    '/* Pure ES5 polyfill & legacy WebView shim (Android 6.0 / Chrome 44-50, zero popups/redirects) */',
    '(function (win, doc) {',
    '  win.__DP_UPSTREAM_URL__ = ' + safeUrl + ';',
    '',
    '  if (typeof Object.assign !== "function") {',
    '    Object.assign = function (target) {',
    '      if (target === null || target === undefined) {',
    '        throw new TypeError("Cannot convert undefined or null to object");',
    '      }',
    '      var to = Object(target);',
    '      for (var i = 1; i < arguments.length; i++) {',
    '        var next = arguments[i];',
    '        if (next !== null && next !== undefined) {',
    '          for (var key in next) {',
    '            if (Object.prototype.hasOwnProperty.call(next, key)) {',
    '              to[key] = next[key];',
    '            }',
    '          }',
    '        }',
    '      }',
    '      return to;',
    '    };',
    '  }',
    '',
    '  if (!Array.prototype.includes) {',
    '    Array.prototype.includes = function (search, fromIndex) {',
    '      var len = this.length >>> 0;',
    '      if (len === 0) return false;',
    '      var start = fromIndex | 0;',
    '      var k = start >= 0 ? start : Math.max(len + start, 0);',
    '      while (k < len) {',
    '        if (this[k] === search || (this[k] !== this[k] && search !== search)) {',
    '          return true;',
    '        }',
    '        k++;',
    '      }',
    '      return false;',
    '    };',
    '  }',
    '',
    '  if (!String.prototype.includes) {',
    '    String.prototype.includes = function (search, start) {',
    '      if (search instanceof RegExp) {',
    '        throw new TypeError("First argument must not be a RegExp");',
    '      }',
    '      if (start === undefined) start = 0;',
    '      return this.indexOf(String(search), start) !== -1;',
    '    };',
    '  }',
    '',
    '  if (!String.prototype.startsWith) {',
    '    String.prototype.startsWith = function (search, pos) {',
    '      var p = !pos || pos < 0 ? 0 : +pos;',
    '      return this.substring(p, p + String(search).length) === String(search);',
    '    };',
    '  }',
    '',
    '  if (!String.prototype.endsWith) {',
    '    String.prototype.endsWith = function (search, len) {',
    '      var s = String(search);',
    '      var end = (len === undefined || len > this.length) ? this.length : len;',
    '      return this.substring(end - s.length, end) === s;',
    '    };',
    '  }',
    '',
    '  if (win.NodeList && !NodeList.prototype.forEach) {',
    '    NodeList.prototype.forEach = function (cb, thisArg) {',
    '      for (var i = 0; i < this.length; i++) {',
    '        cb.call(thisArg, this[i], i, this);',
    '      }',
    '    };',
    '  }',
    '',
    '  if (win.Element && !Element.prototype.matches) {',
    '    Element.prototype.matches =',
    '      Element.prototype.msMatchesSelector ||',
    '      Element.prototype.webkitMatchesSelector ||',
    '      function (sel) {',
    '        var matches = (this.document || this.ownerDocument).querySelectorAll(sel);',
    '        var i = matches.length;',
    '        while (--i >= 0 && matches.item(i) !== this) {}',
    '        return i > -1;',
    '      };',
    '  }',
    '',
    '  if (win.Element && !Element.prototype.closest) {',
    '    Element.prototype.closest = function (sel) {',
    '      var el = this;',
    '      while (el && el.nodeType === 1) {',
    '        if (el.matches(sel)) return el;',
    '        el = el.parentElement || el.parentNode;',
    '      }',
    '      return null;',
    '    };',
    '  }',
    '',
    '  if (typeof win.Promise === "undefined") {',
    '    function MiniPromise(executor) {',
    '      var self = this;',
    '      self._state = 0;',
    '      self._value = undefined;',
    '      self._handlers = [];',
    '      function flush() {',
    '        setTimeout(function () {',
    '          for (var i = 0; i < self._handlers.length; i++) {',
    '            handle(self._handlers[i]);',
    '          }',
    '          self._handlers = [];',
    '        }, 0);',
    '      }',
    '      function handle(h) {',
    '        if (self._state === 0) { self._handlers.push(h); return; }',
    '        var cb = self._state === 1 ? h.onFulfilled : h.onRejected;',
    '        if (typeof cb !== "function") {',
    '          if (self._state === 1) h.resolve(self._value); else h.reject(self._value);',
    '          return;',
    '        }',
    '        try { h.resolve(cb(self._value)); } catch (err) { h.reject(err); }',
    '      }',
    '      function resolve(val) {',
    '        if (self._state !== 0) return;',
    '        if (val && typeof val.then === "function") {',
    '          val.then(resolve, reject); return;',
    '        }',
    '        self._state = 1; self._value = val; flush();',
    '      }',
    '      function reject(err) {',
    '        if (self._state !== 0) return;',
    '        self._state = 2; self._value = err; flush();',
    '      }',
    '      self.then = function (onFulfilled, onRejected) {',
    '        return new MiniPromise(function (res, rej) {',
    '          handle({ onFulfilled: onFulfilled, onRejected: onRejected, resolve: res, reject: rej });',
    '        });',
    '      };',
    '      self["catch"] = function (onRejected) { return self.then(null, onRejected); };',
    '      try { executor(resolve, reject); } catch (e) { reject(e); }',
    '    }',
    '    MiniPromise.resolve = function (v) { return new MiniPromise(function (res) { res(v); }); };',
    '    MiniPromise.reject = function (e) { return new MiniPromise(function (res, rej) { rej(e); }); };',
    '    win.Promise = MiniPromise;',
    '  }',
    '',
    '  if (typeof win.fetch === "undefined") {',
    '    win.fetch = function (url, opts) {',
    '      opts = opts || {};',
    '      return new win.Promise(function (resolve, reject) {',
    '        var xhr = new XMLHttpRequest();',
    '        xhr.open(opts.method || "GET", String(url), true);',
    '        if (opts.headers) {',
    '          for (var k in opts.headers) {',
    '            if (Object.prototype.hasOwnProperty.call(opts.headers, k)) {',
    '              xhr.setRequestHeader(k, opts.headers[k]);',
    '            }',
    '          }',
    '        }',
    '        xhr.onload = function () {',
    '          var text = xhr.responseText;',
    '          resolve({',
    '            ok: xhr.status >= 200 && xhr.status < 300,',
    '            status: xhr.status,',
    '            statusText: xhr.statusText,',
    '            headers: {',
    '              get: function (name) { return xhr.getResponseHeader(name); }',
    '            },',
    '            text: function () { return win.Promise.resolve(text); },',
    '            json: function () { return win.Promise.resolve(JSON.parse(text)); }',
    '          });',
    '        };',
    '        xhr.onerror = function () { reject(new Error("Network error")); };',
    '        xhr.send(opts.body || null);',
    '      });',
    '    };',
    '  }',
    '',
    '  /* Block popup windows and force link navigation into the same WebView window */',
    '  win.open = function (url) {',
    '    if (url) {',
    '      win.location.href = String(url);',
    '    }',
    '    return win;',
    '  };',
    '',
    '  doc.addEventListener("click", function (ev) {',
    '    var el = ev.target;',
    '    while (el && el.tagName !== "A" && el.tagName !== "a") {',
    '      el = el.parentNode;',
    '    }',
    '    if (el && el.getAttribute) {',
    '      var tgt = el.getAttribute("target");',
    '      if (tgt && tgt !== "_self") {',
    '        el.setAttribute("target", "_self");',
    '      }',
    '    }',
    '  }, false);',
    '})(window, document);',
    '</script>',
  ].join('\n');
}

export function buildToolbarHtml(opts) {
  const mode = opts && opts.mode === 'reader' ? 'reader' : 'proxy';
  const currentUrl = opts && opts.currentUpstreamUrl ? String(opts.currentUpstreamUrl) : '';
  const authEnabled = Boolean(opts && opts.authEnabled);
  const encUrl = encodeURIComponent(currentUrl);

  const switchHref =
    mode === 'proxy'
      ? '/__mode__/reader' + (currentUrl ? '?url=' + encUrl : '')
      : '/__mode__/proxy' + (currentUrl ? '?url=' + encUrl : '');
  const switchLabel = mode === 'proxy' ? '精简阅读模式' : '完整代理模式';

  const logoutBtn = authEnabled
    ? '<a href="/__logout__" class="dp-tb-btn">退出</a>'
    : '';

  return [
    '<style type="text/css">',
    '#dp-tv-toolbar{position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111827;border-bottom:2px solid #f59e0b;padding:8px 10px;text-align:left;font-family:sans-serif;font-size:15px;line-height:1.2;}',
    '#dp-tv-toolbar a,#dp-tv-toolbar button{display:inline-block;margin:0 8px 0 0;padding:10px 14px;background:#1f2937;color:#ffffff;text-decoration:none;border:2px solid #374151;font-size:15px;font-weight:bold;cursor:pointer;vertical-align:middle;}',
    '#dp-tv-toolbar a:focus,#dp-tv-toolbar button:focus,#dp-tv-toolbar a:hover,#dp-tv-toolbar button:hover{background:#f59e0b;color:#111827;border-color:#fde68a;outline:none;}',
    '#dp-tv-toolbar .dp-tb-accent{background:#b45309;border-color:#f59e0b;color:#ffffff;}',
    '#dp-tv-spacer{height:58px;}',
    '</style>',
    '<div id="dp-tv-toolbar">',
    '<a href="/">首页</a>',
    '<button type="button" onclick="window.history.back();">返回上一页</button>',
    '<button type="button" onclick="window.location.reload();">刷新</button>',
    '<a href="' + escapeHtml(switchHref) + '" class="dp-tb-accent">' + escapeHtml(switchLabel) + '</a>',
    logoutBtn,
    '</div>',
    '<div id="dp-tv-spacer"></div>',
  ].join('\n');
}

/* -------------------------------------------------------------------------- */
/* Reader Mode (/__reader__?url=...)                                          */
/* -------------------------------------------------------------------------- */

export function extractReaderData(html, pageUrl, targetOrigin) {
  const source = String(html || '');

  let title = '';
  const titleMatch = source.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  if (titleMatch) {
    title = decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();
  }
  if (!title) {
    const ogTitle = matchMetaContent(source, 'og:title');
    if (ogTitle) title = decodeHtmlEntities(ogTitle).trim();
  }
  if (!title) title = pageUrl;

  const description = decodeHtmlEntities(
    matchMetaContent(source, 'description') || matchMetaContent(source, 'og:description') || ''
  ).trim();

  // Media URLs (<video>, <source>, and raw .m3u8 / .mp4 links in HTML/scripts)
  const mediaSeen = new Set();
  const media = [];
  function addMedia(raw, hintType) {
    const cleaned = unescapeJsonUrl(raw);
    if (!cleaned || cleaned.startsWith('data:') || cleaned.startsWith('blob:')) return;
    let abs;
    try {
      abs = new URL(cleaned, pageUrl).toString();
    } catch {
      return;
    }
    if (!/^https?:\/\//i.test(abs)) return;
    if (mediaSeen.has(abs)) return;
    mediaSeen.add(abs);
    const lower = abs.toLowerCase();
    const type = hintType || (lower.includes('.m3u8') ? 'application/x-mpegURL' : lower.includes('.mp4') ? 'video/mp4' : 'video');
    media.push({ url: abs, type });
  }

  const videoSrcRegex = /<(?:video|source)\b[^>]*\bsrc\s*=\s*(["'])([^"']+)\1[^>]*>/gi;
  let m;
  while ((m = videoSrcRegex.exec(source)) !== null) {
    const tag = m[0];
    const typeMatch = tag.match(/\btype\s*=\s*(["'])([^"']+)\1/i);
    addMedia(m[2], typeMatch ? typeMatch[2] : '');
  }

  const unescapedSource = unescapeJsonUrl(source);
  const rawMediaRegex = /(?:https?:\/\/|\/)[^"'\\\s<>()]+?\.(?:m3u8|mp4)(?:\?[^"'\\\s<>()]*)?/gi;
  while ((m = rawMediaRegex.exec(unescapedSource)) !== null) {
    addMedia(m[0], '');
  }

  // Search form detection
  let searchForm = null;
  const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRegex.exec(source)) !== null) {
    const attrs = m[1];
    const inner = m[2];
    const inputMatch = inner.match(/<input\b[^>]*\bname\s*=\s*(["'])([^"']+)\1[^>]*>/gi);
    if (!inputMatch) continue;
    let queryField = '';
    for (let i = 0; i < inputMatch.length; i++) {
      const inp = inputMatch[i];
      if (/type\s*=\s*["']?(search|text)["']?/i.test(inp) || !/type\s*=/i.test(inp)) {
        const nameMatch = inp.match(/\bname\s*=\s*(["'])([^"']+)\1/i);
        if (nameMatch) {
          queryField = nameMatch[2];
          break;
        }
      }
    }
    if (queryField) {
      const actionMatch = attrs.match(/\baction\s*=\s*(["'])([^"']*)\1/i);
      let actionUrl = pageUrl;
      if (actionMatch && actionMatch[2]) {
        try {
          actionUrl = new URL(decodeHtmlEntities(actionMatch[2]), pageUrl).toString();
        } catch {
          actionUrl = pageUrl;
        }
      }
      searchForm = { actionUrl, queryField };
      break;
    }
  }

  // Images / posters
  const imgSeen = new Set();
  const images = [];
  function addImage(raw, alt) {
    const cleaned = decodeHtmlEntities(raw || '').trim();
    if (!cleaned || cleaned.startsWith('data:') || cleaned.startsWith('blob:')) return;
    let abs;
    try {
      abs = new URL(cleaned, pageUrl).toString();
    } catch {
      return;
    }
    if (!/^https?:\/\//i.test(abs)) return;
    if (/\.svg(\?|$)/i.test(abs) && /icon|logo|sprite|pixel/i.test(abs)) return;
    if (imgSeen.has(abs)) return;
    imgSeen.add(abs);
    images.push({
      url: abs,
      alt: decodeHtmlEntities(alt || '').replace(/\s+/g, ' ').trim().slice(0, 80),
    });
  }

  const ogImg = matchMetaContent(source, 'og:image');
  if (ogImg) addImage(ogImg, title);

  const imgRegex = /<img\b([^>]*)>/gi;
  while ((m = imgRegex.exec(source)) !== null && images.length < 24) {
    const attrs = m[1];
    const srcMatch = attrs.match(/\b(?:data-src|data-original|src)\s*=\s*(["'])([^"']+)\1/i);
    if (!srcMatch) continue;
    const altMatch = attrs.match(/\balt\s*=\s*(["'])([^"']*)\1/i);
    addImage(srcMatch[2], altMatch ? altMatch[2] : '');
  }

  const cleanedBody = source
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');

  const linkSeen = new Set();
  const links = [];
  const baseHost = new URL(targetOrigin).hostname;
  const aRegex = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  while ((m = aRegex.exec(cleanedBody)) !== null && links.length < 120) {
    const attrs = m[1];
    const inner = m[2];
    const hrefMatch = attrs.match(/\bhref\s*=\s*(["'])([^"']+)\1/i);
    if (!hrefMatch) continue;
    const rawHref = decodeHtmlEntities(hrefMatch[2]).trim();
    if (
      !rawHref ||
      rawHref.startsWith('#') ||
      /^javascript:/i.test(rawHref) ||
      /^mailto:/i.test(rawHref) ||
      /^tel:/i.test(rawHref)
    ) {
      continue;
    }
    let abs;
    try {
      abs = new URL(rawHref, pageUrl).toString();
    } catch {
      continue;
    }
    let parsed;
    try {
      parsed = new URL(abs);
    } catch {
      continue;
    }
    if (!isSameSiteOrSubdomain(parsed.hostname, baseHost)) continue;
    if (linkSeen.has(abs)) continue;

    let label = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (!label) {
      const titleAttr = attrs.match(/\btitle\s*=\s*(["'])([^"']+)\1/i);
      const altAttr = inner.match(/\balt\s*=\s*(["'])([^"']+)\1/i);
      label = decodeHtmlEntities((titleAttr && titleAttr[2]) || (altAttr && altAttr[2]) || '').trim();
    }
    if (!label) label = parsed.pathname;
    if (label.length > 90) label = label.slice(0, 90) + '...';

    linkSeen.add(abs);
    links.push({ url: abs, label });
  }

  const paragraphs = [];
  const pSeen = new Set();
  const blockRegex = /<(?:h1|h2|h3|p)\b[^>]*>([\s\S]*?)<\/(?:h1|h2|h3|p)>/gi;
  while ((m = blockRegex.exec(cleanedBody)) !== null && paragraphs.length < 40) {
    const text = decodeHtmlEntities(m[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
    if (text.length < 8 || text.length > 800) continue;
    if (pSeen.has(text)) continue;
    pSeen.add(text);
    paragraphs.push(text);
  }

  return {
    title,
    description,
    pageUrl,
    searchForm,
    media,
    images,
    links,
    paragraphs,
  };
}

function matchMetaContent(html, nameOrProp) {
  const escaped = nameOrProp.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const r1 = new RegExp('<meta\\b[^>]*\\b(?:name|property)\\s*=\\s*["\']' + escaped + '["\'][^>]*\\bcontent\\s*=\\s*["\']([^"\']*)["\'][^>]*>', 'i');
  const m1 = html.match(r1);
  if (m1) return m1[1];
  const r2 = new RegExp('<meta\\b[^>]*\\bcontent\\s*=\\s*["\']([^"\']*)["\'][^>]*\\b(?:name|property)\\s*=\\s*["\']' + escaped + '["\'][^>]*>', 'i');
  const m2 = html.match(r2);
  return m2 ? m2[1] : '';
}

async function handleReaderMode(request, reqUrl, cfg) {
  const rawBaseUrl = reqUrl.searchParams.get('url') || cfg.targetOrigin + '/';
  const searchField = reqUrl.searchParams.get('__search_field');
  const searchQuery = searchField ? reqUrl.searchParams.get(searchField) : null;

  let fetchUrlStr = rawBaseUrl;
  if (searchField && searchQuery !== null) {
    try {
      const sUrl = new URL(rawBaseUrl, cfg.targetOrigin);
      sUrl.searchParams.set(searchField, searchQuery);
      fetchUrlStr = sUrl.toString();
    } catch {
      fetchUrlStr = rawBaseUrl;
    }
  }

  const check = validateTargetUrl(fetchUrlStr, cfg.targetOrigin, false);
  if (!check.ok) {
    return htmlResponse(renderErrorPage('精简阅读模式地址被拦截', check.error, '/__reader__'), 403);
  }

  const result = await fetchFollowingRedirects(
    check.url.toString(),
    {
      method: 'GET',
      headers: {
        'user-agent': 'Mozilla/5.0 (Linux; Android 10; SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36',
        'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'referer': cfg.targetOrigin + '/',
      },
    },
    cfg,
    true
  );

  if (!result.ok) {
    return htmlResponse(renderErrorPage('无法访问源站', result.error, '/__reader__'), result.status || 502);
  }

  const rawHtml = await result.response.text();
  const data = extractReaderData(rawHtml, result.finalUrl, cfg.targetOrigin);
  const safeStatus = result.response.status >= 300 && result.response.status < 400 ? 200 : result.response.status;
  return htmlResponse(renderReaderPage(data, Boolean(cfg.accessPassword)), safeStatus >= 400 ? safeStatus : 200);
}

/* -------------------------------------------------------------------------- */
/* Pure HTML4 / ES5 / CSS2 Pages (Reader, Login, Error)                       */
/* -------------------------------------------------------------------------- */

function renderReaderPage(data, authEnabled) {
  const toolbar = buildToolbarHtml({
    currentUpstreamUrl: data.pageUrl,
    mode: 'reader',
    authEnabled,
  });

  let searchHtml = '';
  if (data.searchForm) {
    searchHtml = [
      '<div class="dp-box">',
      '<form method="get" action="/__reader__">',
      '<input type="hidden" name="url" value="' + escapeHtml(data.searchForm.actionUrl) + '">',
      '<input type="hidden" name="__search_field" value="' + escapeHtml(data.searchForm.queryField) + '">',
      '<input type="text" name="' + escapeHtml(data.searchForm.queryField) + '" class="dp-input" placeholder="输入关键词搜索...">',
      '<button type="submit" class="dp-btn">搜索</button>',
      '</form>',
      '</div>',
    ].join('\n');
  }

  let mediaHtml = '';
  if (data.media.length > 0) {
    const firstStream = '/__stream__?url=' + encodeURIComponent(data.media[0].url);
    const items = [];
    for (let i = 0; i < data.media.length; i++) {
      const m = data.media[i];
      const streamUrl = '/__stream__?url=' + encodeURIComponent(m.url);
      items.push(
        '<a class="dp-link" href="javascript:void(0);" onclick="dpPlayStream(\'' +
          escapeHtml(streamUrl).replace(/'/g, '&#39;') +
          '\');return false;">播放直链 #' + (i + 1) + '：' + escapeHtml(m.url.slice(0, 80)) + '</a>'
      );
      items.push(
        '<a class="dp-small-link" href="' + escapeHtml(streamUrl) + '">直接打开流地址 #' + (i + 1) + '</a>'
      );
    }

    mediaHtml = [
      '<div class="dp-box">',
      '<h2 class="dp-h2">检测到视频直链（' + data.media.length + '）</h2>',
      '<video id="dp-video" controls="controls" preload="metadata" style="width:100%;max-height:480px;background:#000;" src="' + escapeHtml(firstStream) + '">',
      '<source src="' + escapeHtml(firstStream) + '" type="' + escapeHtml(data.media[0].type || 'video/mp4') + '">',
      '当前浏览器不支持 HTML5 视频标签，请点击下方流地址。',
      '</video>',
      '<div style="margin-top:10px;">' + items.join('\n') + '</div>',
      '</div>',
    ].join('\n');
  }

  let imagesHtml = '';
  if (data.images.length > 0) {
    const imgs = [];
    for (let i = 0; i < data.images.length; i++) {
      const img = data.images[i];
      const proxiedImg = '/__stream__?url=' + encodeURIComponent(img.url);
      imgs.push(
        '<img src="' + escapeHtml(proxiedImg) + '" alt="' + escapeHtml(img.alt) + '" class="dp-img">'
      );
    }
    imagesHtml = [
      '<div class="dp-box">',
      '<h2 class="dp-h2">页面图片 / 海报（' + data.images.length + '）</h2>',
      '<div>' + imgs.join('\n') + '</div>',
      '</div>',
    ].join('\n');
  }

  let linksHtml = '';
  if (data.links.length > 0) {
    const linkItems = [];
    for (let i = 0; i < data.links.length; i++) {
      const l = data.links[i];
      const href = '/__reader__?url=' + encodeURIComponent(l.url);
      linkItems.push('<a class="dp-link" href="' + escapeHtml(href) + '">' + escapeHtml(l.label) + '</a>');
    }
    linksHtml = [
      '<div class="dp-box">',
      '<h2 class="dp-h2">导航与内容链接（' + data.links.length + '）</h2>',
      '<div>' + linkItems.join('\n') + '</div>',
      '</div>',
    ].join('\n');
  } else {
    linksHtml = [
      '<div class="dp-box">',
      '<h2 class="dp-h2">未提取到静态链接</h2>',
      '<p class="dp-p">目标页面可能是纯前端 JS 动态渲染（SPA）。你可以点击顶部“完整代理模式”尝试加载，或在更现代的浏览器中打开。</p>',
      '</div>',
    ].join('\n');
  }

  let paraHtml = '';
  if (data.paragraphs.length > 0) {
    const ps = data.paragraphs.map((p) => '<p class="dp-p">' + escapeHtml(p) + '</p>').join('\n');
    paraHtml = '<div class="dp-box"><h2 class="dp-h2">正文内容</h2>' + ps + '</div>';
  }

  return [
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">',
    '<html lang="zh-CN">',
    '<head>',
    '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
    '<title>' + escapeHtml(data.title) + ' - 精简阅读模式</title>',
    '<style type="text/css">',
    'body{margin:0;padding:0;background:#0b1120;color:#f3f4f6;font-family:sans-serif;font-size:17px;line-height:1.5;}',
    '.dp-wrap{max-width:1080px;margin:0 auto;padding:12px;}',
    '.dp-box{background:#111827;border:2px solid #374151;padding:14px;margin-bottom:14px;}',
    '.dp-h1{margin:0 0 8px 0;font-size:24px;color:#fde68a;}',
    '.dp-h2{margin:0 0 10px 0;font-size:19px;color:#fbbf24;border-bottom:1px solid #374151;padding-bottom:6px;}',
    '.dp-p{margin:8px 0;color:#e5e7eb;font-size:16px;}',
    '.dp-meta{margin:4px 0 0 0;color:#9ca3af;font-size:13px;word-break:break-all;}',
    '.dp-input{width:70%;padding:10px;font-size:17px;background:#1f2937;color:#ffffff;border:2px solid #4b5563;vertical-align:middle;}',
    '.dp-btn{padding:10px 18px;font-size:17px;font-weight:bold;background:#b45309;color:#ffffff;border:2px solid #f59e0b;cursor:pointer;vertical-align:middle;margin-left:8px;}',
    '.dp-btn:focus,.dp-input:focus{outline:none;border-color:#fde68a;}',
    '.dp-link{display:block;padding:12px 14px;margin:8px 0;background:#1f2937;color:#ffffff;text-decoration:none;border:2px solid #374151;font-size:17px;}',
    '.dp-link:focus,.dp-link:hover{background:#f59e0b;color:#111827;border-color:#fde68a;outline:none;font-weight:bold;}',
    '.dp-small-link{display:inline-block;padding:6px 10px;margin:0 0 8px 0;color:#93c5fd;font-size:14px;text-decoration:underline;}',
    '.dp-img{max-width:220px;max-height:220px;margin:6px 8px 6px 0;border:2px solid #374151;vertical-align:top;background:#000000;}',
    '</style>',
    '<script type="text/javascript">',
    'function dpPlayStream(src) {',
    '  var v = document.getElementById("dp-video");',
    '  if (!v) return;',
    '  v.src = src;',
    '  if (v.load) v.load();',
    '  if (v.play) { try { v.play(); } catch (e) {} }',
    '}',
    '</script>',
    '</head>',
    '<body>',
    toolbar,
    '<div class="dp-wrap">',
    '<div class="dp-box">',
    '<h1 class="dp-h1">' + escapeHtml(data.title) + '</h1>',
    data.description ? '<p class="dp-p">' + escapeHtml(data.description) + '</p>' : '',
    '<p class="dp-meta">源地址：' + escapeHtml(data.pageUrl) + '</p>',
    '</div>',
    searchHtml,
    mediaHtml,
    imagesHtml,
    linksHtml,
    paraHtml,
    '</div>',
    '</body>',
    '</html>',
  ].join('\n');
}

function renderLoginPage(nextUrl, errorMsg) {
  return [
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">',
    '<html lang="zh-CN">',
    '<head>',
    '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
    '<title>访问验证 - 东片旧设备网关</title>',
    '<style type="text/css">',
    'body{margin:0;padding:40px 16px;background:#0b1120;color:#f3f4f6;font-family:sans-serif;}',
    '.dp-card{max-width:460px;margin:0 auto;background:#111827;border:2px solid #f59e0b;padding:24px;}',
    'h1{margin:0 0 12px 0;font-size:24px;color:#fde68a;}',
    'p{margin:0 0 16px 0;font-size:16px;color:#d1d5db;}',
    '.dp-err{background:#7f1d1d;border:1px solid #f87171;color:#fee2e2;padding:10px;margin-bottom:14px;font-size:15px;}',
    '.dp-input{width:100%;box-sizing:border-box;padding:12px;font-size:18px;background:#1f2937;color:#ffffff;border:2px solid #4b5563;margin-bottom:14px;}',
    '.dp-btn{width:100%;padding:12px;font-size:18px;font-weight:bold;background:#b45309;color:#ffffff;border:2px solid #f59e0b;cursor:pointer;}',
    '.dp-btn:focus,.dp-input:focus{outline:none;border-color:#fde68a;}',
    '</style>',
    '</head>',
    '<body>',
    '<div class="dp-card">',
    '<h1>网关访问验证</h1>',
    '<p>此代理网关已启用密码保护，请输入访问密码继续。</p>',
    errorMsg ? '<div class="dp-err">' + escapeHtml(errorMsg) + '</div>' : '',
    '<form method="post" action="/__login__?next=' + encodeURIComponent(nextUrl || '/') + '">',
    '<input type="password" name="password" class="dp-input" placeholder="输入访问密码">',
    '<button type="submit" class="dp-btn">登录进入</button>',
    '</form>',
    '</div>',
    '</body>',
    '</html>',
  ].join('\n');
}

function renderErrorPage(title, message, backHref) {
  return [
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">',
    '<html lang="zh-CN">',
    '<head>',
    '<meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
    '<title>' + escapeHtml(title) + '</title>',
    '<style type="text/css">',
    'body{margin:0;padding:40px 16px;background:#0b1120;color:#f3f4f6;font-family:sans-serif;}',
    '.dp-card{max-width:580px;margin:0 auto;background:#111827;border:2px solid #ef4444;padding:24px;}',
    'h1{margin:0 0 12px 0;font-size:22px;color:#fca5a5;}',
    'p{margin:0 0 18px 0;font-size:16px;color:#e5e7eb;word-break:break-all;}',
    'a{display:inline-block;padding:12px 18px;background:#1f2937;color:#ffffff;text-decoration:none;border:2px solid #f59e0b;font-size:16px;font-weight:bold;}',
    '</style>',
    '</head>',
    '<body>',
    '<div class="dp-card">',
    '<h1>' + escapeHtml(title) + '</h1>',
    '<p>' + escapeHtml(message) + '</p>',
    '<a href="' + escapeHtml(backHref || '/') + '">返回首页</a>',
    '</div>',
    '</body>',
    '</html>',
  ].join('\n');
}
