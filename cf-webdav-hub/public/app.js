// cf-webdav-hub Frontend SPA (Vanilla ESM, Zero Dependencies)

const state = {
  user: null,
  servers: [],
  activeServerId: null,
  currentPath: '/',
  files: [],
  currentView: 'files',
  activeAdminTab: 'users',
  // Live transfers shown in bottom-right drawer
  transfers: [],
  drawerOpen: false,
};

const $ = (id) => document.getElementById(id);

// ==================== Utilities ====================

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = n / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(2)} ${units[i]}`;
}

function formatSpeed(bps) {
  const n = Number(bps || 0);
  if (!Number.isFinite(n) || n <= 0) return '0 KB/s';
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(n / 1024).toFixed(1)} KB/s`;
}

function formatEta(seconds) {
  if (!Number.isFinite(seconds) || seconds <= 0) return '';
  const s = Math.round(seconds);
  if (s < 60) return `剩余 ${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `剩余 ${m}m${remS}s`;
  const h = Math.floor(m / 60);
  return `剩余 ${h}h${m % 60}m`;
}

function formatTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : `${iso.replace(' ', 'T')}Z`);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

function showToast(message, type = 'info', duration = 3200) {
  const container = $('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, duration);
}

function openModal(id) {
  $(id)?.classList.remove('hidden');
}

function closeModal(id) {
  $(id)?.classList.add('hidden');
}

async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers,
  });
  const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
  if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/auth/me') {
    state.user = null;
    renderAuthView();
  }
  if (!res.ok) {
    throw new Error(data.error || `请求失败（HTTP ${res.status}）`);
  }
  return data;
}

// ==================== Theme ====================

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('wh_theme', theme);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  applyTheme(current === 'dark' ? 'light' : 'dark');
}

// ==================== Auth & Shell ====================

function renderAuthView() {
  if (!state.user) {
    $('login-view').classList.remove('hidden');
    $('app-view').classList.add('hidden');
    $('transfer-drawer').classList.add('hidden');
    return;
  }
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');

  const isAdmin = state.user.role === 'admin';
  $('user-display-name').textContent = state.user.username;
  $('user-avatar').textContent = (state.user.username[0] || 'U').toUpperCase();
  $('user-role-label').textContent = isAdmin ? '管理员' : '普通用户';

  document.querySelectorAll('.admin-only').forEach((el) => {
    el.classList.toggle('hidden', !isAdmin);
  });

  $('force-password-banner').classList.toggle('hidden', !state.user.mustChangePassword);
}

function switchView(viewName) {
  if (viewName === 'admin' && state.user?.role !== 'admin') return;
  state.currentView = viewName;

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });

  $('view-files').classList.toggle('hidden', viewName !== 'files');
  $('view-tasks').classList.toggle('hidden', viewName !== 'tasks');
  $('view-admin').classList.toggle('hidden', viewName !== 'admin');

  const titles = { files: '文件浏览器', tasks: '传输记录', admin: '管理后台' };
  $('page-title').textContent = titles[viewName] || 'WebDAV Hub';

  closeMobileSidebar();

  if (viewName === 'tasks') loadTasksHistory();
  if (viewName === 'admin') loadAdminDashboard();
}

function closeMobileSidebar() {
  $('sidebar').classList.remove('open');
  $('sidebar-backdrop').classList.add('hidden');
}

// ==================== Transfer Progress Drawer ====================

function upsertTransfer(item) {
  const idx = state.transfers.findIndex((t) => t.id === item.id);
  if (idx === -1) {
    state.transfers.unshift(item);
  } else {
    state.transfers[idx] = { ...state.transfers[idx], ...item };
  }
  if (!state.drawerOpen) {
    state.drawerOpen = true;
    $('transfer-drawer').classList.remove('hidden');
  }
  renderTransferDrawer();
}

function renderTransferDrawer() {
  const runningCount = state.transfers.filter((t) => t.status === 'running' || t.status === 'connecting').length;
  const activeBadge = $('active-task-badge');
  const drawerBadge = $('drawer-count-badge');
  activeBadge.textContent = String(runningCount);
  drawerBadge.textContent = String(runningCount);
  activeBadge.classList.toggle('hidden', runningCount === 0);
  drawerBadge.classList.toggle('hidden', runningCount === 0);

  const list = $('drawer-list');
  if (state.transfers.length === 0) {
    list.innerHTML = `<div class="empty-inline muted">暂无进行中的传输任务</div>`;
    return;
  }

  const typeLabels = {
    remote_upload: '离线直传',
    browser_upload: '本地上传',
    download: '文件下载',
  };
  const statusMap = {
    connecting: { label: '连接中', cls: 'pill-accent' },
    running: { label: '传输中', cls: 'pill-accent' },
    completed: { label: '已完成', cls: 'pill-success' },
    failed: { label: '失败', cls: 'pill-danger' },
  };

  list.innerHTML = state.transfers
    .map((t) => {
      const st = statusMap[t.status] || { label: t.status, cls: 'pill-accent' };
      const total = Number(t.totalBytes || 0);
      const done = Number(t.bytesTransferred || 0);
      const pct = total > 0 ? Math.min(100, (done / total) * 100) : (t.status === 'completed' ? 100 : 0);
      const pctText = total > 0 ? `${pct.toFixed(1)}%` : (t.status === 'completed' ? '100%' : '未知大小');
      const sizeText = total > 0 ? `${formatBytes(done)} / ${formatBytes(total)}` : formatBytes(done);
      const speedText = t.status === 'running' ? formatSpeed(t.speedBps) : '';
      const etaText = t.status === 'running' ? formatEta(t.etaSeconds) : '';
      const fillClass = t.status === 'completed' ? 'completed' : t.status === 'failed' ? 'failed' : '';
      const metaRight = [pctText, speedText, etaText].filter(Boolean).join(' · ');
      const chunkText = t.chunksTotal
        ? `分片 ${t.chunksDone || 0}/${t.chunksTotal}${t.concurrency ? ` · ${t.concurrency} 线程` : ''}`
        : (t.mode || '');

      return `
        <div class="transfer-item">
          <div class="transfer-top">
            <div class="transfer-name" title="${escapeHtml(t.filename)}">[${typeLabels[t.taskType] || '传输'}] ${escapeHtml(t.filename)}</div>
            <span class="pill ${st.cls}">${st.label}</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${fillClass}" style="width: ${total > 0 || t.status === 'completed' ? pct.toFixed(1) : 35}%"></div>
          </div>
          <div class="transfer-meta">
            <span>${escapeHtml(sizeText)}</span>
            <span>${escapeHtml(metaRight)}</span>
          </div>
          ${chunkText ? `<div class="transfer-mode text-xs muted">${escapeHtml(chunkText)}</div>` : ''}
          ${t.error ? `<div class="text-xs text-danger" style="margin-top:4px">${escapeHtml(t.error)}</div>` : ''}
        </div>
      `;
    })
    .join('');
}

// ==================== WebDAV Servers ====================

async function loadServers() {
  const data = await apiFetch('/api/servers');
  state.servers = data.servers || [];
  renderServerList();
  populateRemoteServerSelect();

  if (!state.activeServerId && state.servers.length > 0) {
    selectServer(state.servers[0].id);
  } else if (state.activeServerId && !state.servers.some((s) => s.id === state.activeServerId)) {
    state.activeServerId = state.servers[0]?.id || null;
    if (state.activeServerId) selectServer(state.activeServerId);
    else renderFilesView();
  } else {
    renderFilesView();
  }
}

function renderServerList() {
  const container = $('server-list');
  if (state.servers.length === 0) {
    container.innerHTML = `<div class="empty-inline muted">暂无服务器，点击上方“+ 添加”</div>`;
    return;
  }
  container.innerHTML = state.servers
    .map((s) => {
      const canManage = state.user?.role === 'admin' || s.ownerId === state.user?.id;
      return `
        <div class="server-item ${s.id === state.activeServerId ? 'active' : ''}" data-server-id="${s.id}">
          <div class="server-item-info" data-select-server="${s.id}">
            <div class="server-item-name">${escapeHtml(s.name)} ${s.isShared ? '<span class="pill pill-accent">共享</span>' : ''}</div>
            <div class="server-item-meta">${escapeHtml(s.baseUrl)}</div>
          </div>
          <div class="server-item-actions">
            <button type="button" class="btn btn-icon btn-xs" title="测试连接" data-test-server="${s.id}">⚡</button>
            ${canManage ? `<button type="button" class="btn btn-icon btn-xs" title="编辑" data-edit-server="${s.id}">✎</button>` : ''}
            ${canManage ? `<button type="button" class="btn btn-icon btn-xs text-danger" title="删除" data-delete-server="${s.id}">✕</button>` : ''}
          </div>
        </div>
      `;
    })
    .join('');

  container.querySelectorAll('[data-select-server]').forEach((el) => {
    el.addEventListener('click', () => selectServer(Number(el.dataset.selectServer)));
  });
  container.querySelectorAll('[data-test-server]').forEach((el) => {
    el.addEventListener('click', async (e) => {
      e.stopPropagation();
      const id = Number(el.dataset.testServer);
      try {
        const res = await apiFetch(`/api/servers/${id}/test`, { method: 'POST' });
        showToast(res.message || '连接成功', 'success');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
  container.querySelectorAll('[data-edit-server]').forEach((el) => {
    el.addEventListener('click', (e) => {
      e.stopPropagation();
      openServerModal(state.servers.find((x) => x.id === Number(el.dataset.editServer)));
    });
  });
  container.querySelectorAll('[data-delete-server]').forEach((el) => {
    el.addEventListener('click', async (e) => {
      e.stopPropagation();
      const id = Number(el.dataset.deleteServer);
      const target = state.servers.find((x) => x.id === id);
      if (!confirm(`确定删除 WebDAV 服务器「${target?.name || id}」？`)) return;
      try {
        await apiFetch(`/api/servers/${id}`, { method: 'DELETE' });
        showToast('已删除服务器', 'success');
        await loadServers();
        if (state.currentView === 'admin') loadAdminServers();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

function openServerModal(server = null) {
  $('server-modal-title').textContent = server ? '编辑 WebDAV 服务器' : '添加 WebDAV 服务器';
  $('server-id-input').value = server ? String(server.id) : '';
  $('server-name-input').value = server ? server.name : '';
  $('server-url-input').value = server ? server.baseUrl : '';
  $('server-user-input').value = server ? server.username : '';
  $('server-pass-input').value = '';
  $('server-pass-input').placeholder = server?.hasPassword ? '留空则保留原密码' : '密码 / 应用密码';
  $('server-root-input').value = server ? server.rootPath : '/';
  $('server-shared-input').checked = Boolean(server?.isShared);
  const testResult = $('server-test-result');
  testResult.classList.add('hidden');
  testResult.textContent = '';
  openModal('server-modal');
}

function populateRemoteServerSelect() {
  const select = $('remote-server-select');
  select.innerHTML = state.servers
    .map((s) => `<option value="${s.id}" ${s.id === state.activeServerId ? 'selected' : ''}>${escapeHtml(s.name)}</option>`)
    .join('');
}

async function selectServer(serverId, path = '/') {
  state.activeServerId = serverId;
  state.currentPath = path;
  renderServerList();
  switchView('files');
  await loadDirectory();
}

// ==================== File Browser ====================

async function loadDirectory() {
  if (!state.activeServerId) {
    renderFilesView();
    return;
  }
  $('files-empty-state').classList.add('hidden');
  $('files-table-wrap').classList.remove('hidden');
  $('files-tbody').innerHTML = `<tr><td colspan="4" class="empty-inline muted">正在读取目录...</td></tr>`;
  renderBreadcrumbs();

  try {
    const data = await apiFetch(
      `/api/webdav/${state.activeServerId}/list?path=${encodeURIComponent(state.currentPath)}`
    );
    state.files = data.items || [];
    renderFilesView();
  } catch (err) {
    state.files = [];
    $('files-tbody').innerHTML = `<tr><td colspan="4" class="empty-inline text-danger">${escapeHtml(err.message)}</td></tr>`;
    showToast(err.message, 'error');
  }
}

function renderBreadcrumbs() {
  const el = $('breadcrumbs');
  const server = state.servers.find((s) => s.id === state.activeServerId);
  if (!server) {
    el.innerHTML = `<span class="muted">请先在左侧选择或添加一个 WebDAV 服务器</span>`;
    return;
  }
  const parts = state.currentPath.split('/').filter(Boolean);
  let html = `<button type="button" class="crumb-btn" data-nav-path="/">${escapeHtml(server.name)}</button>`;
  let accum = '';
  for (const part of parts) {
    accum += `/${part}`;
    html += `<span class="muted">/</span><button type="button" class="crumb-btn" data-nav-path="${escapeHtml(accum)}">${escapeHtml(part)}</button>`;
  }
  el.innerHTML = html;
  el.querySelectorAll('[data-nav-path]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.currentPath = btn.dataset.navPath;
      loadDirectory();
    });
  });
}

function renderFilesView() {
  renderBreadcrumbs();
  if (!state.activeServerId) {
    $('files-empty-state').classList.remove('hidden');
    $('files-table-wrap').classList.add('hidden');
    return;
  }
  $('files-empty-state').classList.add('hidden');
  $('files-table-wrap').classList.remove('hidden');

  const query = ($('file-search-input').value || '').trim().toLowerCase();
  const filtered = query
    ? state.files.filter((f) => f.name.toLowerCase().includes(query))
    : state.files;

  const tbody = $('files-tbody');
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-inline muted">${query ? '没有匹配的文件' : '此目录为空'}</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((f) => {
      const icon = f.isDir ? '📁' : '📄';
      const downloadUrl = `/api/webdav/${state.activeServerId}/download?path=${encodeURIComponent(f.path)}`;
      return `
        <tr>
          <td>
            <div class="file-cell">
              <span>${icon}</span>
              <button type="button" class="file-link" data-open-idx="${escapeHtml(f.path)}" data-is-dir="${f.isDir ? '1' : '0'}" data-file-name="${escapeHtml(f.name)}" data-file-size="${f.size}">
                ${escapeHtml(f.name)}
              </button>
            </div>
          </td>
          <td class="col-size tabular muted">${f.isDir ? '-' : formatBytes(f.size)}</td>
          <td class="col-time muted">${f.lastModified ? escapeHtml(formatTime(f.lastModified)) : '-'}</td>
          <td class="col-actions">
            <div class="row-actions">
              ${!f.isDir ? `<button type="button" class="btn btn-outline btn-xs" data-dl-path="${escapeHtml(f.path)}" data-dl-name="${escapeHtml(f.name)}" data-dl-size="${f.size}">下载</button>` : ''}
              ${!f.isDir ? `<a class="btn btn-ghost btn-xs" href="${downloadUrl}" target="_blank" rel="noopener" title="大文件直链流式下载">直链</a>` : ''}
              <button type="button" class="btn btn-ghost btn-xs" data-rename-path="${escapeHtml(f.path)}" data-rename-name="${escapeHtml(f.name)}" data-rename-dir="${f.isDir ? '1' : '0'}">重命名</button>
              <button type="button" class="btn btn-ghost btn-xs text-danger" data-del-path="${escapeHtml(f.path)}" data-del-name="${escapeHtml(f.name)}">删除</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');

  tbody.querySelectorAll('[data-open-idx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (btn.dataset.isDir === '1') {
        state.currentPath = btn.dataset.openIdx;
        loadDirectory();
      } else {
        downloadFileWithProgress(btn.dataset.openIdx, btn.dataset.fileName, Number(btn.dataset.fileSize || 0));
      }
    });
  });
  tbody.querySelectorAll('[data-dl-path]').forEach((btn) => {
    btn.addEventListener('click', () => {
      downloadFileWithProgress(btn.dataset.dlPath, btn.dataset.dlName, Number(btn.dataset.dlSize || 0));
    });
  });
  tbody.querySelectorAll('[data-rename-path]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const oldName = btn.dataset.renameName;
      const newName = prompt('请输入新名称：', oldName);
      if (!newName || newName.trim() === oldName) return;
      try {
        await apiFetch(`/api/webdav/${state.activeServerId}/rename`, {
          method: 'POST',
          body: JSON.stringify({
            fromPath: btn.dataset.renamePath,
            newName: newName.trim(),
            isDir: btn.dataset.renameDir === '1',
          }),
        });
        showToast('重命名成功', 'success');
        loadDirectory();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
  tbody.querySelectorAll('[data-del-path]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!confirm(`确定删除「${btn.dataset.delName}」？此操作不可撤销。`)) return;
      try {
        await apiFetch(
          `/api/webdav/${state.activeServerId}/delete?path=${encodeURIComponent(btn.dataset.delPath)}`,
          { method: 'DELETE' }
        );
        showToast('删除成功', 'success');
        loadDirectory();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  });
}

// ==================== 上传设置 / 并发限流 / 重试工具 ====================

const UPLOAD_PREFS_KEY = 'wh_upload_prefs';
const DEFAULT_UPLOAD_PREFS = {
  multipart: true,        // 启用多线程分片上传
  concurrency: 4,         // 并发分片（多线程）数量
  chunkMiB: 8,            // 单个分片大小
  streamThresholdMiB: 4,  // 小于该大小的文件直接单流上传，减少握手开销
};
// Cloudflare Workers 免费版单请求体上限约 100MB，超过就极可能被直接掐断
const CF_SINGLE_REQUEST_WARN_BYTES = 90 * 1024 * 1024;
const CHUNK_REQUEST_TIMEOUT_MS = 180000;

function getUploadPrefs() {
  let stored = {};
  try {
    stored = JSON.parse(localStorage.getItem(UPLOAD_PREFS_KEY) || '{}') || {};
  } catch {
    stored = {};
  }
  const prefs = { ...DEFAULT_UPLOAD_PREFS, ...stored };
  prefs.multipart = prefs.multipart !== false;
  prefs.concurrency = Math.min(8, Math.max(1, Number(prefs.concurrency) || DEFAULT_UPLOAD_PREFS.concurrency));
  prefs.chunkMiB = Math.min(64, Math.max(1, Number(prefs.chunkMiB) || DEFAULT_UPLOAD_PREFS.chunkMiB));
  prefs.streamThresholdMiB = Math.min(100, Math.max(0, Number(prefs.streamThresholdMiB) || 0));
  return prefs;
}

function saveUploadPrefs(patch = {}) {
  const next = { ...getUploadPrefs(), ...patch };
  localStorage.setItem(UPLOAD_PREFS_KEY, JSON.stringify(next));
  uploadLimiter = createLimiter(next.concurrency);
  return next;
}

// 全局并发闸门：所有分片请求（含多个文件、离线直传）共享，避免浏览器连接数爆炸
function createLimiter(maxConcurrency) {
  let active = 0;
  let max = Math.max(1, Number(maxConcurrency) || 1);
  const waiting = [];
  const pump = () => {
    while (active < max && waiting.length > 0) {
      active += 1;
      const resolve = waiting.shift();
      resolve();
    }
  };
  const release = () => {
    active = Math.max(0, active - 1);
    pump();
  };
  return {
    acquire() {
      return new Promise((resolve) => {
        waiting.push(resolve);
        pump();
      });
    },
    release,
    setMax(nextMax) {
      max = Math.max(1, Number(nextMax) || 1);
      pump();
    },
  };
}

let uploadLimiter = null;
function getUploadLimiter() {
  if (!uploadLimiter) uploadLimiter = createLimiter(getUploadPrefs().concurrency);
  return uploadLimiter;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function withRetry(fn, { retries = 4, baseDelayMs = 600 } = {}) {
  let lastError = null;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      return await fn(attempt);
    } catch (err) {
      lastError = err;
      if (err && err.fatal) break;
      if (attempt === retries) break;
      await sleep(Math.min(8000, baseDelayMs * 2 ** attempt) + Math.random() * 300);
    }
  }
  throw lastError;
}

// 不抛异常的上传接口封装（分片相关接口需要读取错误码做回退判断）
async function uploadApi(path, options = {}) {
  let res;
  try {
    res = await fetch(path, { credentials: 'same-origin', ...options });
  } catch (err) {
    return { ok: false, error: `网络错误：${err.message || err}`, httpStatus: 0 };
  }
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (res.status === 401) {
    state.user = null;
    renderAuthView();
  }
  return { ...data, httpStatus: res.status, ok: Boolean(data.ok) && res.ok };
}

const uploadCapsCache = new Map();
const uploadCapsPending = new Map();

async function getUploadCapabilities(serverId, dir) {
  const key = `${serverId}|${dir}`;
  const cached = uploadCapsCache.get(key);
  if (cached && Date.now() - cached.at < 10 * 60 * 1000) return cached.caps;
  if (uploadCapsPending.has(key)) return uploadCapsPending.get(key);
  const promise = (async () => {
    const data = await uploadApi(
      `/api/webdav/${serverId}/capabilities?dir=${encodeURIComponent(dir)}`
    );
    const caps = data.ok && data.capabilities
      ? data.capabilities
      : { strategies: [], multipart: false, minChunkSize: 1024 * 1024, recommendedChunkSize: 8 * 1024 * 1024 };
    uploadCapsCache.set(key, { at: Date.now(), caps });
    return caps;
  })().finally(() => uploadCapsPending.delete(key));
  uploadCapsPending.set(key, promise);
  return promise;
}

async function planUploadForFile(file) {
  const prefs = getUploadPrefs();
  const plan = { strategy: 'stream', chunkSize: 0, reason: '' };
  if (!prefs.multipart) {
    plan.reason = '已关闭多线程分片上传';
    return plan;
  }
  if (file.size <= prefs.streamThresholdMiB * 1024 * 1024) {
    plan.reason = '小文件直接单流上传';
    return plan;
  }
  const caps = await getUploadCapabilities(state.activeServerId, state.currentPath);
  const strategy = (caps.strategies || [])[0];
  if (!strategy) {
    plan.reason = '该服务器未提供分片写入接口';
    return plan;
  }
  plan.strategy = strategy;
  plan.caps = caps;
  plan.chunkSize = Math.max(prefs.chunkMiB * 1024 * 1024, Number(caps.minChunkSize || 0));
  // 同一临时文件上的并发 Content-Range 写入在多数 WebDAV 上会互相覆盖，partial 强制串行
  plan.concurrency = strategy === 'partial' ? 1 : prefs.concurrency;
  return plan;
}

// ==================== 本地上传：单流（XHR，精确进度） ====================

function uploadBrowserFileStream(file, note = '') {
  if (!state.activeServerId) {
    showToast('请先选择一个 WebDAV 服务器', 'error');
    return Promise.resolve();
  }
  if (file.size > CF_SINGLE_REQUEST_WARN_BYTES) {
    showToast(
      `「${file.name}」超过 90MB，Cloudflare 单请求上限可能中断单流上传，建议切换到支持分片的服务器`,
      'warning',
      6000
    );
  }
  const server = state.servers.find((s) => s.id === state.activeServerId);
  const taskId = `up-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const startedAt = Date.now();

  upsertTransfer({
    id: taskId,
    taskType: 'browser_upload',
    filename: file.name,
    status: 'running',
    mode: note || '单流上传',
    bytesTransferred: 0,
    totalBytes: file.size,
    speedBps: 0,
    etaSeconds: null,
  });

  return new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    const uploadUrl = `/api/webdav/${state.activeServerId}/upload?dir=${encodeURIComponent(state.currentPath)}&filename=${encodeURIComponent(file.name)}`;
    xhr.open('PUT', uploadUrl, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream');
    xhr.setRequestHeader('X-File-Size', String(file.size));

    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000);
      const speed = e.loaded / elapsed;
      const eta = speed > 0 ? (e.total - e.loaded) / speed : null;
      upsertTransfer({
        id: taskId,
        status: 'running',
        bytesTransferred: e.loaded,
        totalBytes: e.total,
        speedBps: speed,
        etaSeconds: eta,
      });
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        upsertTransfer({
          id: taskId,
          status: 'completed',
          bytesTransferred: file.size,
          totalBytes: file.size,
          speedBps: file.size / Math.max(0.001, (Date.now() - startedAt) / 1000),
        });
        showToast(`已上传：${file.name}`, 'success');
        if (state.currentView === 'files') loadDirectory();
        resolve({ ok: true, taskId });
      } else {
        let msg = `上传失败（HTTP ${xhr.status}）`;
        if (xhr.status === 413) msg = '上传失败（HTTP 413）：文件超过 Cloudflare 单请求上限，请改用分片上传';
        else if (xhr.status === 524 || xhr.status === 522) msg = `上传失败（HTTP ${xhr.status}）：连接被 Cloudflare 中断，建议改用多线程分片上传`;
        try {
          const j = JSON.parse(xhr.responseText);
          if (j.error) msg = j.error;
        } catch {
          // ignore
        }
        upsertTransfer({ id: taskId, status: 'failed', error: msg });
        showToast(msg, 'error');
        apiFetch('/api/tasks/record', {
          method: 'POST',
          body: JSON.stringify({
            taskType: 'browser_upload',
            status: 'failed',
            serverId: state.activeServerId,
            serverName: server?.name || '',
            targetPath: state.currentPath,
            filename: file.name,
            totalBytes: file.size,
            errorMessage: msg,
          }),
        }).catch(() => {});
        resolve({ ok: false, taskId, error: msg });
      }
    };

    xhr.onerror = () => {
      const msg = '网络错误或连接被中断';
      upsertTransfer({ id: taskId, status: 'failed', error: msg });
      showToast(`上传中断：${file.name}`, 'error');
      resolve({ ok: false, taskId, error: msg });
    };

    xhr.send(file);
  });
}

/**
 * 采样校验：分片「按偏移写入」模式下，读回两小段数据与本地文件比对。
 * 某些 WebDAV 服务端会接受 Content-Range 却忽略偏移（写入位置错误），
 * 只有最终大小一致时无法发现，这里用两点采样兜底，发现损坏立即回退单流上传。
 */
async function verifyMultipartSamples(serverId, sessionId, file, strategy) {
  // chunk-file（Nextcloud 原生分片）由服务端按分片序号组装，无需采样
  if (strategy !== 'partial') return { ok: true, skipped: true };
  const offsets = [Math.floor(file.size * 0.37), Math.floor(file.size * 0.83)];
  for (const start of offsets) {
    const length = Math.min(2048, file.size - start);
    if (length <= 0) continue;
    let res;
    try {
      res = await fetch(
        `/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/sample?start=${start}&length=${length}`,
        { credentials: 'same-origin' }
      );
    } catch {
      return { ok: true, skipped: true };
    }
    const contentType = res.headers.get('Content-Type') || '';
    if (!res.ok || contentType.includes('application/json')) {
      // 服务端不支持 Range 采样 → 跳过校验，不阻断上传
      return { ok: true, skipped: true };
    }
    const remoteBytes = new Uint8Array(await res.arrayBuffer());
    const localBytes = new Uint8Array(await file.slice(start, start + length).arrayBuffer());
    if (remoteBytes.byteLength !== localBytes.byteLength) return { ok: false, start };
    for (let i = 0; i < localBytes.length; i += 1) {
      if (remoteBytes[i] !== localBytes[i]) return { ok: false, start };
    }
  }
  return { ok: true };
}

// ==================== 本地上传：多线程分片（并发 + 自动重试） ====================

/**
 * 把文件切成固定大小的分片并并发上传，每个分片是一个独立的短请求：
 *  - 单个请求体积远小于 Cloudflare 上限，不会被 413 拒绝
 *  - 单个请求耗时很短，不会被 Cloudflare 的连接/CPU 限制中断
 *  - 个别分片失败只重试该分片，整条上传不会前功尽弃
 * 服务端把所有分片按偏移写入同一个临时文件，最后 MOVE 成正式文件。
 */
async function uploadFileMultipart(file, plan) {
  const serverId = state.activeServerId;
  const targetDir = state.currentPath;
  const server = state.servers.find((s) => s.id === serverId);
  const prefs = getUploadPrefs();
  const limiter = getUploadLimiter();
  const concurrency = Math.max(1, Number(plan.concurrency) || (plan.strategy === 'partial' ? 1 : prefs.concurrency));
  const fileLimiter = plan.strategy === 'partial' ? createLimiter(1) : limiter;
  const taskId = `up-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const startedAt = Date.now();
  const strategyLabel = plan.strategy === 'chunk-file' ? '分片并发' : '分片局部写入';

  upsertTransfer({
    id: taskId,
    taskType: 'browser_upload',
    filename: file.name,
    status: 'connecting',
    mode: `${strategyLabel} · ${concurrency} 线程`,
    bytesTransferred: 0,
    totalBytes: file.size,
    speedBps: 0,
    chunksDone: 0,
    chunksTotal: 0,
    concurrency,
  });

  const session = await uploadApi(`/api/webdav/${serverId}/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dir: targetDir,
      filename: file.name,
      totalBytes: file.size,
      strategy: plan.strategy,
      chunkSize: plan.chunkSize,
    }),
  });

  if (!session.ok || !session.sessionId) {
    const err = new Error(session.error || '创建分片上传会话失败');
    err.code = session.code;
    err.fallback = true;
    throw err;
  }

  const sessionId = session.sessionId;
  const chunkSize = Number(session.chunkSize) || plan.chunkSize;
  const totalChunks = Number(session.totalChunks) || Math.max(1, Math.ceil(file.size / chunkSize));
  let bytesDone = 0;
  let chunksDone = 0;

  upsertTransfer({
    id: taskId,
    status: 'running',
    totalBytes: file.size,
    chunksTotal: totalChunks,
    chunksDone: 0,
    concurrency,
    sessionId,
  });

  const renderProgress = () => {
    const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000);
    const speed = bytesDone / elapsed;
    const eta = speed > 0 ? (file.size - bytesDone) / speed : null;
    upsertTransfer({
      id: taskId,
      status: 'running',
      bytesTransferred: bytesDone,
      totalBytes: file.size,
      speedBps: speed,
      etaSeconds: eta,
      chunksDone,
      chunksTotal: totalChunks,
      concurrency,
    });
  };

  try {
    const indexes = Array.from({ length: totalChunks }, (_, i) => i);
    await Promise.all(
      indexes.map(async (index) => {
        const start = index * chunkSize;
        const end = Math.min(start + chunkSize, file.size);
        const length = end - start;
        const blob = file.slice(start, end);

        await withRetry(
          async () => {
            await fileLimiter.acquire();
            if (fileLimiter !== limiter) await limiter.acquire();
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), CHUNK_REQUEST_TIMEOUT_MS);
            try {
              const res = await fetch(
                `/api/webdav/${serverId}/chunk?sessionId=${encodeURIComponent(sessionId)}&index=${index}`,
                {
                  method: 'PUT',
                  credentials: 'same-origin',
                  headers: {
                    'Content-Type': file.type || 'application/octet-stream',
                    'X-Chunk-Length': String(length),
                    'X-File-Size': String(length),
                  },
                  body: blob,
                  signal: controller.signal,
                }
              );
              if (!res.ok) {
                let msg = `分片 ${index + 1}/${totalChunks} 写入失败（HTTP ${res.status}）`;
                let code = '';
                try {
                  const payload = await res.json();
                  if (payload.error) msg = payload.error;
                  code = payload.code || '';
                } catch {
                  // ignore
                }
                const retryable =
                  res.status === 408 || res.status === 429 || res.status >= 500;
                const err = new Error(msg);
                err.code = code;
                err.status = res.status;
                err.fatal = !retryable;
                throw err;
              }
            } finally {
              clearTimeout(timer);
              if (fileLimiter !== limiter) limiter.release();
              fileLimiter.release();
            }
          },
          { retries: 4 }
        );

        bytesDone += length;
        chunksDone += 1;
        renderProgress();
      })
    );

    // 合并前做采样校验，避免服务端忽略偏移造成静默损坏
    upsertTransfer({ id: taskId, status: 'running', mode: '分片校验中…' });
    const sampleResult = await verifyMultipartSamples(serverId, sessionId, file, session.strategy || plan.strategy);
    if (!sampleResult.ok) {
      const err = new Error(`服务端分片写入校验失败（偏移 ${sampleResult.start} 字节处数据不一致）`);
      err.code = 'SAMPLE_MISMATCH';
      err.fallback = true;
      throw err;
    }

    const finished = await uploadApi(`/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/finish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ elapsedSeconds: (Date.now() - startedAt) / 1000 }),
    });

    if (!finished.ok) {
      const err = new Error(finished.error || '合并分片失败');
      err.code = finished.code;
      err.fallback = true;
      throw err;
    }

    const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000);
    upsertTransfer({
      id: taskId,
      status: 'completed',
      mode: `${strategyLabel} · ${concurrency} 线程`,
      bytesTransferred: finished.bytesTransferred || file.size,
      totalBytes: finished.totalBytes || file.size,
      speedBps: finished.speedBps || file.size / elapsed,
      chunksDone: totalChunks,
      chunksTotal: totalChunks,
    });
    showToast(`已上传：${file.name}（${totalChunks} 分片 · ${concurrency} 线程）`, 'success');
    if (state.currentView === 'files') loadDirectory();
    return { ok: true, taskId, strategy: finished.strategy || plan.strategy };
  } catch (err) {
    // 清理服务端临时文件 / Nextcloud uploads 目录，避免残留
    uploadApi(`/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/abort`, {
      method: 'DELETE',
    }).catch(() => {});
    upsertTransfer({ id: taskId, status: 'failed', error: err.message });
    throw err;
  }
}

// ==================== 本地上传入口：自动选择多线程分片 / 单流 ====================

async function queueBrowserUploads(files) {
  if (!state.activeServerId) {
    showToast('请先选择一个 WebDAV 服务器', 'error');
    return;
  }
  if (!files || files.length === 0) return;
  if (files.length > 1) {
    showToast(`开始上传 ${files.length} 个文件（自动多线程分片）`, 'info');
  }

  const jobs = files.map(async (file) => {
    let plan = { strategy: 'stream', reason: '' };
    try {
      plan = await planUploadForFile(file);
    } catch (err) {
      plan = { strategy: 'stream', reason: err.message };
    }

    if (plan.strategy !== 'stream') {
      try {
        await uploadFileMultipart(file, plan);
        return;
      } catch (err) {
        const authFail = err.status === 401 || err.status === 403;
        const fallbackAllowed = !authFail;
        const msg = `「${file.name}」分片上传失败：${err.message}${fallbackAllowed ? '，已回退单流上传' : ''}`;
        showToast(msg, fallbackAllowed ? 'warning' : 'error', 6000);
        if (!fallbackAllowed) {
          apiFetch('/api/tasks/record', {
            method: 'POST',
            body: JSON.stringify({
              taskType: 'browser_upload',
              status: 'failed',
              serverId: state.activeServerId,
              serverName: state.servers.find((s) => s.id === state.activeServerId)?.name || '',
              targetPath: state.currentPath,
              filename: file.name,
              totalBytes: file.size,
              errorMessage: err.message,
            }),
          }).catch(() => {});
          return;
        }
      }
    }

    await uploadBrowserFileStream(file, plan.reason || '单流上传');
  });

  await Promise.all(jobs);
}

// ==================== Browser Download (fetch + ReadableStream getReader) ====================

async function downloadFileWithProgress(filePath, filename, expectedSize = 0) {
  if (!state.activeServerId) return;
  const server = state.servers.find((s) => s.id === state.activeServerId);
  const taskId = `dl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const startedAt = Date.now();

  upsertTransfer({
    id: taskId,
    taskType: 'download',
    filename,
    status: 'connecting',
    bytesTransferred: 0,
    totalBytes: expectedSize,
    speedBps: 0,
    etaSeconds: null,
  });

  try {
    const res = await fetch(
      `/api/webdav/${state.activeServerId}/download?path=${encodeURIComponent(filePath)}`,
      { credentials: 'same-origin' }
    );
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || `下载失败（HTTP ${res.status}）`);
    }
    const totalBytes = parseInt(res.headers.get('Content-Length') || res.headers.get('X-File-Size') || '0', 10) || expectedSize || 0;
    const reader = res.body.getReader();
    const chunks = [];
    let received = 0;
    let lastRender = 0;

    upsertTransfer({ id: taskId, status: 'running', totalBytes });

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      received += value.byteLength;
      const now = Date.now();
      if (now - lastRender >= 120) {
        lastRender = now;
        const elapsed = Math.max(0.001, (now - startedAt) / 1000);
        const speed = received / elapsed;
        const eta = totalBytes > 0 && speed > 0 ? (totalBytes - received) / speed : null;
        upsertTransfer({
          id: taskId,
          status: 'running',
          bytesTransferred: received,
          totalBytes,
          speedBps: speed,
          etaSeconds: eta,
        });
      }
    }

    const blob = new Blob(chunks, { type: res.headers.get('Content-Type') || 'application/octet-stream' });
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);

    const avgSpeed = received / Math.max(0.001, (Date.now() - startedAt) / 1000);
    upsertTransfer({
      id: taskId,
      status: 'completed',
      bytesTransferred: received,
      totalBytes: totalBytes || received,
      speedBps: avgSpeed,
    });
    showToast(`下载完成：${filename}`, 'success');

    apiFetch('/api/tasks/record', {
      method: 'POST',
      body: JSON.stringify({
        taskType: 'download',
        status: 'completed',
        serverId: state.activeServerId,
        serverName: server?.name || '',
        targetPath: filePath,
        filename,
        bytesTransferred: received,
        totalBytes: totalBytes || received,
        speedBps: avgSpeed,
      }),
    }).catch(() => {});
  } catch (err) {
    upsertTransfer({ id: taskId, status: 'failed', error: err.message });
    showToast(err.message, 'error');
  }
}

// ==================== 离线 URL 直传：多线程分片（源站支持 Range 时） ====================

/**
 * 源站支持 Range 时，把远程文件按区间切成多个分片，浏览器并发触发多个
 * 「Worker 拉一段 → 立即写入 WebDAV」的短请求：
 *  - 每个请求只存活几秒，不会被 Cloudflare 的长连接限制杀死
 *  - 多分片并发把单条链路的带宽叠加起来，明显提速
 * 源站不支持 Range / 分片失败时自动回退到原来的单流 SSE 直传。
 */
async function runRemoteMultipartTransfer(payload) {
  const serverId = payload.serverId;
  const prefs = getUploadPrefs();
  const limiter = getUploadLimiter();
  const taskId = `rem-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const startedAt = Date.now();
  const totalBytes = Number(payload.contentLength) || 0;
  const filename = payload.filename || payload.sourceUrl.split('/').pop() || '远程文件';
  const targetDir = payload.targetDir || '/';

  upsertTransfer({
    id: taskId,
    taskType: 'remote_upload',
    filename,
    status: 'connecting',
    mode: `分片并发直传 · ${prefs.concurrency} 线程`,
    bytesTransferred: 0,
    totalBytes,
    speedBps: 0,
    chunksDone: 0,
    chunksTotal: 0,
    concurrency: prefs.concurrency,
  });

  let strategy = '';
  try {
    const caps = await getUploadCapabilities(serverId, targetDir);
    strategy = (caps.strategies || [])[0] || '';
  } catch (err) {
    return { ok: false, error: err.message };
  }
  if (!strategy) return { ok: false, error: '目标 WebDAV 不支持分片写入' };

  const session = await uploadApi(`/api/webdav/${serverId}/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dir: targetDir,
      filename,
      totalBytes,
      strategy,
      chunkSize: prefs.chunkMiB * 1024 * 1024,
      taskType: 'remote_upload',
      sourceUrl: payload.sourceUrl,
    }),
  });
  if (!session.ok || !session.sessionId) {
    return { ok: false, error: session.error || '创建分片直传会话失败' };
  }

  const sessionId = session.sessionId;
  const chunkSize = Number(session.chunkSize) || prefs.chunkMiB * 1024 * 1024;
  const totalChunks = Number(session.totalChunks) || Math.max(1, Math.ceil(totalBytes / chunkSize));
  let bytesDone = 0;
  let chunksDone = 0;

  upsertTransfer({
    id: taskId,
    status: 'running',
    totalBytes,
    chunksTotal: totalChunks,
    chunksDone: 0,
    concurrency: prefs.concurrency,
    sessionId,
  });

  const renderProgress = () => {
    const elapsed = Math.max(0.001, (Date.now() - startedAt) / 1000);
    const speed = bytesDone / elapsed;
    const eta = speed > 0 ? (totalBytes - bytesDone) / speed : null;
    upsertTransfer({
      id: taskId,
      status: 'running',
      bytesTransferred: bytesDone,
      totalBytes,
      speedBps: speed,
      etaSeconds: eta,
      chunksDone,
      chunksTotal: totalChunks,
      concurrency: prefs.concurrency,
    });
  };

  try {
    const indexes = Array.from({ length: totalChunks }, (_, i) => i);
    await Promise.all(
      indexes.map(async (index) => {
        const start = index * chunkSize;
        const end = Math.min(start + chunkSize, totalBytes);
        const length = end - start;

        await withRetry(
          async () => {
            await limiter.acquire();
            try {
              const res = await uploadApi(`/api/webdav/${serverId}/remote-chunk`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ sessionId, index }),
              });
              if (!res.ok) {
                const err = new Error(res.error || `分片 ${index + 1}/${totalChunks} 直传失败`);
                err.code = res.code;
                err.fatal = res.code === 'RANGE_UNSUPPORTED' || res.httpStatus === 409 || res.httpStatus === 400;
                throw err;
              }
            } finally {
              limiter.release();
            }
          },
          { retries: 3 }
        );

        bytesDone += length;
        chunksDone += 1;
        renderProgress();
      })
    );

    const finished = await uploadApi(`/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/finish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ elapsedSeconds: (Date.now() - startedAt) / 1000 }),
    });

    if (!finished.ok) {
      await uploadApi(`/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/abort`, { method: 'DELETE' }).catch(() => {});
      return { ok: false, error: finished.error || '分片合并失败' };
    }

    upsertTransfer({
      id: taskId,
      status: 'completed',
      bytesTransferred: finished.bytesTransferred || totalBytes,
      totalBytes: finished.totalBytes || totalBytes,
      speedBps: finished.speedBps || totalBytes / Math.max(0.001, (Date.now() - startedAt) / 1000),
      chunksDone: totalChunks,
      chunksTotal: totalChunks,
    });
    showToast(`离线直传完成：${filename}（${totalChunks} 分片 · ${prefs.concurrency} 线程）`, 'success');
    if (state.activeServerId === serverId && state.currentView === 'files') loadDirectory();
    return { ok: true };
  } catch (err) {
    await uploadApi(`/api/webdav/${serverId}/session/${encodeURIComponent(sessionId)}/abort`, { method: 'DELETE' }).catch(() => {});
    upsertTransfer({ id: taskId, status: 'failed', error: err.message });
    return { ok: false, error: err.message };
  }
}

/** 离线直传统一入口：优先多线程分片，失败或源站不支持 Range 时回退单流 SSE。 */
async function startRemoteUpload(payload) {
  const prefs = getUploadPrefs();
  if (prefs.multipart) {
    try {
      const planRes = await uploadApi('/api/transfer/remote-plan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sourceUrl: payload.sourceUrl }),
      });
      const bigEnough = Number(planRes.contentLength || 0) > prefs.streamThresholdMiB * 1024 * 1024;
      if (planRes.ok && planRes.rangeSupported && bigEnough) {
        const result = await runRemoteMultipartTransfer({
          ...payload,
          filename: payload.filename || planRes.filename || '',
          contentLength: planRes.contentLength,
        });
        if (result.ok) return result;
        showToast(`多线程直传失败（${result.error}），已回退单流直传`, 'warning', 6000);
      }
    } catch (err) {
      showToast(`多线程直传探测失败（${err.message}），已回退单流直传`, 'warning', 5000);
    }
  }
  return startRemoteUploadStream(payload);
}

// ==================== Direct URL-to-WebDAV Streaming Remote Upload (SSE) ====================

async function startRemoteUploadStream(payload) {
  const localId = `rem-init-${Date.now()}`;
  let activeId = localId;

  upsertTransfer({
    id: localId,
    taskType: 'remote_upload',
    filename: payload.filename || payload.sourceUrl.split('/').pop() || '远程文件',
    status: 'connecting',
    bytesTransferred: 0,
    totalBytes: 0,
    speedBps: 0,
  });

  try {
    const res = await fetch('/api/transfer/remote-stream', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || `启动离线传输失败（HTTP ${res.status}）`);
    }

    const reader = res.body.getReader();
    const textDecoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += textDecoder.decode(value, { stream: true });

      let sepIdx;
      while ((sepIdx = buffer.indexOf('\n\n')) !== -1) {
        const block = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + 2);
        let eventName = 'message';
        let dataLine = '';
        for (const line of block.split('\n')) {
          if (line.startsWith('event:')) eventName = line.slice(6).trim();
          else if (line.startsWith('data:')) dataLine += line.slice(5).trim();
        }
        if (!dataLine) continue;
        const data = JSON.parse(dataLine);

        if (data.id && activeId !== data.id) {
          const existingIdx = state.transfers.findIndex((t) => t.id === activeId);
          if (existingIdx !== -1) state.transfers[existingIdx].id = data.id;
          activeId = data.id;
        }

        if (eventName === 'start') {
          upsertTransfer({
            id: activeId,
            filename: data.filename,
            status: 'running',
            bytesTransferred: 0,
            totalBytes: data.totalBytes || 0,
          });
        } else if (eventName === 'progress') {
          upsertTransfer({
            id: activeId,
            status: 'running',
            bytesTransferred: data.bytesTransferred,
            totalBytes: data.totalBytes || 0,
            speedBps: data.speedBps || 0,
            etaSeconds: data.etaSeconds,
          });
        } else if (eventName === 'complete') {
          upsertTransfer({
            id: activeId,
            status: 'completed',
            filename: data.filename,
            bytesTransferred: data.bytesTransferred,
            totalBytes: data.totalBytes || data.bytesTransferred,
            speedBps: data.speedBps || 0,
          });
          showToast(`离线传输完成：${data.filename}`, 'success');
          if (state.activeServerId === payload.serverId && state.currentView === 'files') {
            loadDirectory();
          }
        } else if (eventName === 'error') {
          upsertTransfer({
            id: activeId,
            status: 'failed',
            bytesTransferred: data.bytesTransferred || 0,
            totalBytes: data.totalBytes || 0,
            error: data.error || '离线传输失败',
          });
          showToast(data.error || '离线传输失败', 'error');
        }
      }
    }
  } catch (err) {
    upsertTransfer({ id: activeId, status: 'failed', error: err.message });
    showToast(err.message, 'error');
  }
}

// ==================== Tasks History ====================

async function loadTasksHistory() {
  const status = $('tasks-status-filter').value;
  const tbody = $('tasks-tbody');
  tbody.innerHTML = `<tr><td colspan="5" class="empty-inline muted">加载中...</td></tr>`;
  try {
    const data = await apiFetch(`/api/tasks${status ? `?status=${encodeURIComponent(status)}` : ''}`);
    const tasks = data.tasks || [];
    if (tasks.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-inline muted">暂无传输记录</td></tr>`;
      return;
    }
    const typeLabel = { remote_upload: '离线直传', browser_upload: '本地上传', download: '下载' };
    const statusPill = {
      running: '<span class="pill pill-accent">传输中</span>',
      completed: '<span class="pill pill-success">已完成</span>',
      failed: '<span class="pill pill-danger">失败</span>',
      pending: '<span class="pill pill-warning">等待中</span>',
    };
    tbody.innerHTML = tasks
      .map(
        (t) => `
        <tr>
          <td>
            <div><strong>${escapeHtml(t.filename || '-')}</strong></div>
            <div class="text-xs muted">${typeLabel[t.taskType] || t.taskType}</div>
          </td>
          <td>
            <div>${escapeHtml(t.serverName || '-')}</div>
            <div class="text-xs muted">${escapeHtml(t.targetPath || '')}</div>
          </td>
          <td class="tabular">
            <div>${formatBytes(t.bytesTransferred)}${t.totalBytes > 0 ? ` / ${formatBytes(t.totalBytes)}` : ''}</div>
            <div class="text-xs muted">${t.speedBps > 0 ? formatSpeed(t.speedBps) : '-'}</div>
          </td>
          <td>
            ${statusPill[t.status] || escapeHtml(t.status)}
            ${t.errorMessage ? `<div class="text-xs text-danger">${escapeHtml(t.errorMessage)}</div>` : ''}
          </td>
          <td class="col-time muted">${formatTime(t.createdAt)}</td>
        </tr>
      `
      )
      .join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-inline text-danger">${escapeHtml(err.message)}</td></tr>`;
  }
}

// ==================== Admin Panel ====================

async function loadAdminDashboard() {
  try {
    const overview = await apiFetch('/api/admin/overview');
    $('stat-users').textContent = overview.stats.users;
    $('stat-servers').textContent = overview.stats.servers;
    $('stat-tasks-total').textContent = overview.stats.tasksTotal;
    $('stat-tasks-failed').textContent = overview.stats.tasksFailed;

    const sys = overview.system;
    $('admin-system-list').innerHTML = `
      <div class="info-row"><strong>数据库状态</strong><span class="text-success">${escapeHtml(sys.d1Status)}</span></div>
      <div class="info-row"><strong>SESSION_SECRET 环境变量</strong><span>${sys.sessionSecretConfigured ? '<span class="pill pill-success">已配置</span>' : '<span class="pill pill-warning">未配置（建议立即配置）</span>'}</span></div>
      <div class="info-row"><strong>ENCRYPTION_KEY 环境变量</strong><span>${sys.encryptionKeyConfigured ? '<span class="pill pill-success">已配置</span>' : '<span class="pill pill-warning">未配置（建议立即配置）</span>'}</span></div>
      <div class="info-row"><strong>SSRF 私网拦截</strong><span>${sys.allowPrivateUrls ? '<span class="pill pill-warning">已允许私网地址</span>' : '<span class="pill pill-success">已启用默认拦截</span>'}</span></div>
      <div class="info-row"><strong>传输模式</strong><span>${escapeHtml(sys.streamingMode)}</span></div>
      <div class="info-row"><strong>Cloudflare Workers 限制提示</strong><span class="muted text-sm">${escapeHtml(sys.limitsNote)}</span></div>
    `;
  } catch (err) {
    showToast(err.message, 'error');
  }

  switchAdminTab(state.activeAdminTab);
}

function switchAdminTab(tab) {
  state.activeAdminTab = tab;
  document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.adminTab === tab));
  ['users', 'servers', 'logs', 'system'].forEach((t) => {
    $(`admin-tab-${t}`).classList.toggle('hidden', t !== tab);
  });
  if (tab === 'users') loadAdminUsers();
  if (tab === 'servers') loadAdminServers();
  if (tab === 'logs') loadAdminLogs();
}

async function loadAdminUsers() {
  const tbody = $('admin-users-tbody');
  try {
    const data = await apiFetch('/api/admin/users');
    tbody.innerHTML = (data.users || [])
      .map(
        (u) => `
        <tr>
          <td><strong>${escapeHtml(u.username)}</strong> ${u.mustChangePassword ? '<span class="pill pill-warning">待改密</span>' : ''}</td>
          <td>${u.role === 'admin' ? '<span class="pill pill-accent">管理员</span>' : '普通用户'}</td>
          <td>${u.enabled ? '<span class="pill pill-success">启用</span>' : '<span class="pill pill-danger">禁用</span>'}</td>
          <td class="col-time muted">${formatTime(u.lastLoginAt)}</td>
          <td class="col-actions">
            <div class="row-actions">
              <button type="button" class="btn btn-ghost btn-xs" data-toggle-role="${u.id}" data-cur-role="${u.role}">${u.role === 'admin' ? '设为普通' : '设为管理'}</button>
              <button type="button" class="btn btn-ghost btn-xs" data-toggle-enable="${u.id}" data-cur-enable="${u.enabled ? '1' : '0'}">${u.enabled ? '禁用' : '启用'}</button>
              <button type="button" class="btn btn-ghost btn-xs" data-reset-pwd="${u.id}" data-uname="${escapeHtml(u.username)}">重置密码</button>
              <button type="button" class="btn btn-ghost btn-xs text-danger" data-del-user="${u.id}" data-uname="${escapeHtml(u.username)}">删除</button>
            </div>
          </td>
        </tr>
      `
      )
      .join('');

    tbody.querySelectorAll('[data-toggle-role]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const nextRole = btn.dataset.curRole === 'admin' ? 'user' : 'admin';
        try {
          await apiFetch(`/api/admin/users/${btn.dataset.toggleRole}`, {
            method: 'PATCH',
            body: JSON.stringify({ role: nextRole }),
          });
          showToast('角色已更新', 'success');
          loadAdminUsers();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    tbody.querySelectorAll('[data-toggle-enable]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const next = btn.dataset.curEnable !== '1';
        try {
          await apiFetch(`/api/admin/users/${btn.dataset.toggleEnable}`, {
            method: 'PATCH',
            body: JSON.stringify({ enabled: next }),
          });
          showToast(next ? '账号已启用' : '账号已禁用', 'success');
          loadAdminUsers();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    tbody.querySelectorAll('[data-reset-pwd]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const pwd = prompt(`为用户「${btn.dataset.uname}」输入新密码（至少 8 位）：`);
        if (!pwd) return;
        try {
          await apiFetch(`/api/admin/users/${btn.dataset.resetPwd}`, {
            method: 'PATCH',
            body: JSON.stringify({ newPassword: pwd }),
          });
          showToast('密码已重置', 'success');
          loadAdminUsers();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });

    tbody.querySelectorAll('[data-del-user]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        if (!confirm(`确定删除用户「${btn.dataset.uname}」？`)) return;
        try {
          await apiFetch(`/api/admin/users/${btn.dataset.delUser}`, { method: 'DELETE' });
          showToast('用户已删除', 'success');
          loadAdminUsers();
          loadAdminDashboard();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-inline text-danger">${escapeHtml(err.message)}</td></tr>`;
  }
}

async function loadAdminServers() {
  const tbody = $('admin-servers-tbody');
  try {
    const data = await apiFetch('/api/admin/servers');
    const servers = data.servers || [];
    tbody.innerHTML = servers
      .map(
        (s) => `
        <tr>
          <td><strong>${escapeHtml(s.name)}</strong></td>
          <td class="text-xs muted">${escapeHtml(s.baseUrl)}</td>
          <td>${escapeHtml(s.ownerName || '-')}</td>
          <td>${s.isShared ? '<span class="pill pill-accent">全局共享</span>' : '私有'}</td>
          <td class="col-actions">
            <div class="row-actions">
              <button type="button" class="btn btn-outline btn-xs" data-adm-test="${s.id}">测试</button>
              <button type="button" class="btn btn-ghost btn-xs" data-adm-share="${s.id}" data-cur-share="${s.isShared ? '1' : '0'}">${s.isShared ? '设为私有' : '设为共享'}</button>
              <button type="button" class="btn btn-ghost btn-xs text-danger" data-adm-del="${s.id}" data-sname="${escapeHtml(s.name)}">删除</button>
            </div>
          </td>
        </tr>
      `
      )
      .join('');

    tbody.querySelectorAll('[data-adm-test]').forEach((b) => {
      b.addEventListener('click', async () => {
        try {
          const r = await apiFetch(`/api/servers/${b.dataset.admTest}/test`, { method: 'POST' });
          showToast(r.message, 'success');
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    tbody.querySelectorAll('[data-adm-share]').forEach((b) => {
      b.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/servers/${b.dataset.admShare}`, {
            method: 'PATCH',
            body: JSON.stringify({ isShared: b.dataset.curShare !== '1' }),
          });
          showToast('共享状态已更新', 'success');
          await loadServers();
          loadAdminServers();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
    tbody.querySelectorAll('[data-adm-del]').forEach((b) => {
      b.addEventListener('click', async () => {
        if (!confirm(`确定删除「${b.dataset.sname}」？`)) return;
        try {
          await apiFetch(`/api/servers/${b.dataset.admDel}`, { method: 'DELETE' });
          showToast('已删除', 'success');
          await loadServers();
          loadAdminServers();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-inline text-danger">${escapeHtml(err.message)}</td></tr>`;
  }
}

async function loadAdminLogs() {
  const status = $('admin-logs-status-filter').value;
  const tbody = $('admin-logs-tbody');
  try {
    const data = await apiFetch(`/api/admin/tasks${status ? `?status=${encodeURIComponent(status)}` : ''}`);
    const tasks = data.tasks || [];
    if (tasks.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-inline muted">暂无日志记录</td></tr>`;
      return;
    }
    const typeLabel = { remote_upload: '离线直传', browser_upload: '本地上传', download: '下载' };
    tbody.innerHTML = tasks
      .map(
        (t) => `
        <tr>
          <td>
            <div><strong>${escapeHtml(t.username || '-')}</strong></div>
            <div class="text-xs muted">${typeLabel[t.taskType] || t.taskType}</div>
          </td>
          <td>
            <div>${escapeHtml(t.filename || '-')}</div>
            <div class="text-xs muted" style="word-break:break-all">${escapeHtml(t.sourceUrl || t.targetPath)}</div>
          </td>
          <td class="tabular">
            <div>${formatBytes(t.bytesTransferred)}${t.totalBytes > 0 ? ` / ${formatBytes(t.totalBytes)}` : ''}</div>
            <div class="text-xs muted">${t.speedBps > 0 ? formatSpeed(t.speedBps) : '-'}</div>
          </td>
          <td>
            <span class="pill ${t.status === 'completed' ? 'pill-success' : t.status === 'failed' ? 'pill-danger' : 'pill-accent'}">${escapeHtml(t.status)}</span>
            ${t.errorMessage ? `<div class="text-xs text-danger">${escapeHtml(t.errorMessage)}</div>` : ''}
          </td>
          <td class="col-time muted">${formatTime(t.createdAt)}</td>
        </tr>
      `
      )
      .join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-inline text-danger">${escapeHtml(err.message)}</td></tr>`;
  }
}

// ==================== Event Bindings ====================

function bindEvents() {
  $('login-theme-toggle').addEventListener('click', toggleTheme);
  $('theme-toggle-btn').addEventListener('click', toggleTheme);

  $('open-sidebar-btn').addEventListener('click', () => {
    $('sidebar').classList.add('open');
    $('sidebar-backdrop').classList.remove('hidden');
  });
  $('close-sidebar-btn').addEventListener('click', closeMobileSidebar);
  $('sidebar-backdrop').addEventListener('click', closeMobileSidebar);

  document.querySelectorAll('[data-close-modal]').forEach((el) => {
    el.addEventListener('click', () => closeModal(el.dataset.closeModal));
  });

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchAdminTab(btn.dataset.adminTab));
  });

  // Login
  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = $('login-error');
    errEl.classList.add('hidden');
    const btn = $('login-submit-btn');
    btn.disabled = true;
    try {
      const data = await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: $('login-username').value.trim(),
          password: $('login-password').value,
        }),
      });
      state.user = data.user;
      $('login-password').value = '';
      renderAuthView();
      await loadServers();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    state.user = null;
    state.servers = [];
    state.activeServerId = null;
    state.files = [];
    renderAuthView();
  });

  // Password modal
  $('open-password-btn').addEventListener('click', () => openModal('password-modal'));
  $('banner-change-pwd-btn').addEventListener('click', () => openModal('password-modal'));
  $('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const np = $('pwd-new').value;
    if (np !== $('pwd-confirm').value) {
      showToast('两次输入的新密码不一致', 'error');
      return;
    }
    try {
      await apiFetch('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword: $('pwd-current').value, newPassword: np }),
      });
      state.user.mustChangePassword = false;
      $('force-password-banner').classList.add('hidden');
      $('password-form').reset();
      closeModal('password-modal');
      showToast('密码已修改', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Server modal
  $('add-server-btn').addEventListener('click', () => openServerModal());
  $('empty-add-server-btn').addEventListener('click', () => openServerModal());
  $('admin-add-server-btn').addEventListener('click', () => openServerModal());

  $('server-test-btn').addEventListener('click', async () => {
    const resultEl = $('server-test-result');
    resultEl.classList.add('hidden');
    const serverId = $('server-id-input').value;
    const baseUrl = $('server-url-input').value.trim();
    const username = $('server-user-input').value.trim();
    const password = $('server-pass-input').value;
    const rootPath = $('server-root-input').value.trim() || '/';

    try {
      const res = serverId && !password
        ? await apiFetch(`/api/servers/${serverId}/test`, { method: 'POST' })
        : await apiFetch('/api/servers/test-raw', {
            method: 'POST',
            body: JSON.stringify({ baseUrl, username, password, rootPath }),
          });
      resultEl.className = 'alert alert-success';
      resultEl.textContent = res.message || '连接成功';
      resultEl.classList.remove('hidden');
    } catch (err) {
      resultEl.className = 'alert alert-danger';
      resultEl.textContent = err.message;
      resultEl.classList.remove('hidden');
    }
  });

  $('server-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = $('server-id-input').value;
    const payload = {
      name: $('server-name-input').value.trim(),
      baseUrl: $('server-url-input').value.trim(),
      username: $('server-user-input').value.trim(),
      password: $('server-pass-input').value,
      rootPath: $('server-root-input').value.trim() || '/',
      isShared: $('server-shared-input').checked,
    };
    try {
      if (id) {
        await apiFetch(`/api/servers/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
        showToast('服务器已更新', 'success');
      } else {
        await apiFetch('/api/servers', { method: 'POST', body: JSON.stringify(payload) });
        showToast('服务器已添加', 'success');
      }
      closeModal('server-modal');
      await loadServers();
      if (state.currentView === 'admin') loadAdminServers();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // File browser actions
  $('file-search-input').addEventListener('input', renderFilesView);
  $('refresh-files-btn').addEventListener('click', loadDirectory);

  $('mkdir-btn').addEventListener('click', async () => {
    if (!state.activeServerId) return showToast('请先选择 WebDAV 服务器', 'error');
    const name = prompt('请输入新文件夹名称：');
    if (!name || !name.trim()) return;
    try {
      await apiFetch(`/api/webdav/${state.activeServerId}/mkdir`, {
        method: 'POST',
        body: JSON.stringify({ path: state.currentPath, name: name.trim() }),
      });
      showToast('文件夹已创建', 'success');
      loadDirectory();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('browser-upload-input').addEventListener('change', (e) => {
    const files = Array.from(e.target.files || []);
    e.target.value = '';
    if (files.length > 0) queueBrowserUploads(files);
  });

  const collectDroppedFiles = (dataTransfer) => Array.from(dataTransfer?.files || []).filter((f) => f && f.size >= 0);

  const filesView = $('view-files');
  const dropOverlay = $('drop-overlay');
  let dragDepth = 0;
  const hasFileDrag = (e) => Array.from(e.dataTransfer?.types || []).includes('Files');
  const setDropActive = (on) => {
    dropOverlay?.classList.toggle('hidden', !on);
    filesView?.classList.toggle('drop-active', on);
  };
  filesView?.addEventListener('dragenter', (e) => {
    if (!hasFileDrag(e)) return;
    e.preventDefault();
    dragDepth += 1;
    setDropActive(true);
  });
  filesView?.addEventListener('dragover', (e) => {
    if (!hasFileDrag(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
  });
  filesView?.addEventListener('dragleave', (e) => {
    if (!hasFileDrag(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) setDropActive(false);
  });
  filesView?.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    setDropActive(false);
    const files = collectDroppedFiles(e.dataTransfer);
    if (files.length) queueBrowserUploads(files);
  });

  document.addEventListener('paste', (e) => {
    if (state.currentView !== 'files' || !state.user) return;
    const files = Array.from(e.clipboardData?.files || []);
    if (!files.length) return;
    const tag = (e.target && e.target.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA' || e.target?.isContentEditable) return;
    e.preventDefault();
    queueBrowserUploads(files);
  });

  // 多线程上传设置
  const syncUploadSettingsForm = () => {
    const prefs = getUploadPrefs();
    $('up-mode-select').value = prefs.multipart ? 'multipart' : 'stream';
    $('up-concurrency-select').value = String(prefs.concurrency);
    $('up-chunk-select').value = String(prefs.chunkMiB);
  };
  $('upload-settings-btn').addEventListener('click', () => {
    syncUploadSettingsForm();
    openModal('upload-settings-modal');
  });
  $('upload-settings-form').addEventListener('submit', (e) => {
    e.preventDefault();
    saveUploadPrefs({
      multipart: $('up-mode-select').value === 'multipart',
      concurrency: Number($('up-concurrency-select').value) || 4,
      chunkMiB: Number($('up-chunk-select').value) || 8,
    });
    closeModal('upload-settings-modal');
    uploadCapsCache.clear();
    const prefs = getUploadPrefs();
    showToast(
      prefs.multipart
        ? `已启用多线程分片上传：${prefs.concurrency} 线程 · 每片 ${prefs.chunkMiB} MiB`
        : '已切换为单流上传模式',
      'success'
    );
  });

  // Remote URL Upload
  $('remote-upload-btn').addEventListener('click', () => {
    if (state.servers.length === 0) return showToast('请先添加至少一个 WebDAV 服务器', 'error');
    populateRemoteServerSelect();
    $('remote-dir-input').value = state.currentPath || '/';
    $('remote-url-input').value = '';
    $('remote-filename-input').value = '';
    openModal('remote-modal');
  });

  $('remote-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const payload = {
      serverId: Number($('remote-server-select').value),
      sourceUrl: $('remote-url-input').value.trim(),
      targetDir: $('remote-dir-input').value.trim() || '/',
      filename: $('remote-filename-input').value.trim(),
    };
    closeModal('remote-modal');
    startRemoteUpload(payload);
  });

  // Drawer
  $('toggle-drawer-btn').addEventListener('click', () => {
    state.drawerOpen = !state.drawerOpen;
    $('transfer-drawer').classList.toggle('hidden', !state.drawerOpen);
  });
  $('close-drawer-btn').addEventListener('click', () => {
    state.drawerOpen = false;
    $('transfer-drawer').classList.add('hidden');
  });
  $('clear-drawer-done-btn').addEventListener('click', () => {
    state.transfers = state.transfers.filter((t) => t.status === 'running' || t.status === 'connecting');
    renderTransferDrawer();
  });

  // Tasks History
  $('tasks-status-filter').addEventListener('change', loadTasksHistory);
  $('refresh-tasks-btn').addEventListener('click', loadTasksHistory);
  $('clear-tasks-btn').addEventListener('click', async () => {
    await apiFetch('/api/tasks/clear', { method: 'DELETE' });
    showToast('已清理已结束记录', 'success');
    loadTasksHistory();
  });

  // Admin actions
  $('admin-add-user-btn').addEventListener('click', () => openModal('user-modal'));
  $('user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/admin/users', {
        method: 'POST',
        body: JSON.stringify({
          username: $('new-user-name').value.trim(),
          password: $('new-user-password').value,
          role: $('new-user-role').value,
        }),
      });
      $('user-form').reset();
      closeModal('user-modal');
      showToast('用户已创建', 'success');
      loadAdminUsers();
      loadAdminDashboard();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('admin-logs-status-filter').addEventListener('change', loadAdminLogs);
  $('admin-refresh-logs-btn').addEventListener('click', loadAdminLogs);
  $('admin-clear-logs-btn').addEventListener('click', async () => {
    await apiFetch('/api/admin/tasks', { method: 'DELETE' });
    showToast('已清理全局已结束日志', 'success');
    loadAdminLogs();
    loadAdminDashboard();
  });
}

// ==================== Bootstrap ====================

async function init() {
  const savedTheme = localStorage.getItem('wh_theme')
    || (window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  applyTheme(savedTheme);
  bindEvents();

  try {
    const data = await apiFetch('/api/auth/me');
    state.user = data.user;
    renderAuthView();
    await loadServers();
  } catch {
    state.user = null;
    renderAuthView();
  }
}

init();
