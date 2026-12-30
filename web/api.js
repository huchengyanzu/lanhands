// fetch 封装：token 注入、401 集中拦截、AbortController 防筛选竞态、
// 写操作 pending 锁、幂等 GET 失败重试（1s/3s，写操作绝不自动重试）。
import { errorCodeText, T } from './strings.js';

const TOKEN_KEY = 'lanlink.admin.token';
const CLIENT_HEADER = { 'X-LanCtl-Client': 'web' };

/** 会话令牌存取（sessionStorage，绝不用 Cookie——契约 §13）。 */
export const auth = {
  get token() { return sessionStorage.getItem(TOKEN_KEY) || ''; },
  set token(v) {
    if (v) sessionStorage.setItem(TOKEN_KEY, v);
    else sessionStorage.removeItem(TOKEN_KEY);
  },
};

/** 401 回调注册（app.js 注入：弹内联口令框/跳登录）。同一时刻只弹一个。 */
let onUnauthorized = null;
let unauthorizedShown = false;
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

export class ApiError extends Error {
  constructor(status, code, message, retryAfter) {
    const mapped = errorCodeText(code, message);
    super(mapped.text);
    this.status = status;
    this.code = code;
    this.rawMessage = message || '';
    this.retryAfter = retryAfter != null ? Number(retryAfter) : null;
    this.detail = mapped.detail;
    this.mappedText = mapped.text;
  }
}

/** 解析后端错误体 {error:{code,message}}；失败给兜底。 */
async function parseError(res) {
  let code = 'internal';
  let message = '';
  try {
    const body = await res.json();
    if (body && body.error) {
      code = body.error.code || code;
      message = body.error.message || '';
    }
  } catch { /* 非 JSON 响应 */ }
  return new ApiError(res.status, code, message, res.headers.get('retry-after'));
}

/** 集中处理 401：仅一个弹窗，避免多请求并发刷屏。 */
function handleAuthError(err) {
  if (err.status !== 401) return false;
  if (unauthorizedShown && onUnauthorized) return true; // 已有一个在处理
  unauthorizedShown = true;
  if (onUnauthorized) {
    Promise.resolve(onUnauthorized(err)).finally(() => { unauthorizedShown = false; });
  } else {
    auth.token = '';
    location.hash = '#/login';
  }
  return true;
}

/**
 * 核心请求。
 * opts: { method='GET', body(JSON), signal, retries=2(GET only), timeoutMs=15000 }
 */
export async function request(path, opts = {}) {
  const {
    method = 'GET',
    body = null,
    signal,
    retries = method === 'GET' ? 2 : 0,
    timeoutMs = 15000,
  } = opts;
  const headers = { ...CLIENT_HEADER };
  if (auth.token) headers.Authorization = `Bearer ${auth.token}`;
  let payload;
  if (body != null) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (attempt > 0) await delay(attempt === 1 ? 1000 : 3000);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(new DOMException('timeout', 'TimeoutError')), timeoutMs);
    // 外部 signal 传导（筛选切换时取消在途请求）
    const onOuterAbort = () => ctrl.abort();
    if (signal) {
      if (signal.aborted) { clearTimeout(timer); throw new DOMException('aborted', 'AbortError'); }
      signal.addEventListener('abort', onOuterAbort, { once: true });
    }
    try {
      const res = await fetch(path, { method, headers, body: payload, signal: ctrl.signal });
      clearTimeout(timer);
      if (res.status === 401) {
        const err = await parseError(res);
        handleAuthError(err);
        throw err;
      }
      if (!res.ok) throw await parseError(res);
      if (opts.raw) return res;
      const ct = res.headers.get('content-type') || '';
      if (ct.includes('application/json')) return await res.json();
      return res; // CSV 等非 JSON：返回 Response 由调用方处理
    } catch (err) {
      if (signal && signal.aborted) throw new DOMException('aborted', 'AbortError');
      if (err instanceof ApiError) throw err; // 业务错误不重试
      lastErr = err;
      // 网络层错误（含超时）：GET 重试；写操作不重试
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onOuterAbort);
    }
  }
  throw new ApiError(0, 'internal', lastErr ? String(lastErr.message || lastErr) : '网络错误');
}

function delay(ms) { return new Promise((r) => setTimeout(r, ms)); }

// ---- 便捷方法 ----
export const api = {
  // 登录（豁免守卫；仍带 X-LanCtl-Client 供审计）
  login(password) {
    return fetch('/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...CLIENT_HEADER },
      body: JSON.stringify({ password }),
    }).then(async (res) => {
      if (!res.ok) throw await parseError(res);
      return res.json(); // { token, expires_in }
    });
  },
  status(signal) { return request('/admin/status', { signal }); },
  passwordPolicy() { return request('/admin/password-policy'); },
  changePassword(oldPassword, newPassword) {
    return request('/admin/password/change', { method: 'POST', body: { old_password: oldPassword, new_password: newPassword } });
  },
  listKeys(signal) { return request('/admin/keys', { signal }); },
  revokeKey(kid) { return request(`/admin/keys/${encodeURIComponent(kid)}`, { method: 'DELETE' }); },
  listTasks(params, signal) { return request(withQS('/admin/tasks', params), { signal }); },
  taskOutput(taskId, sinceSeq) {
    // 重试 0 次：sinceSeq 是增量游标，失败重试可能导致行重复追加
    return request(withQS('/admin/tasks/' + encodeURIComponent(taskId) + '/output',
      { sinceSeq, tail: 2000 }), { retries: 0 });
  },
  cancelTask(taskId) { return request(`/admin/tasks/${encodeURIComponent(taskId)}/cancel`, { method: 'POST', body: {} }); },
  listAudit(params, signal) { return request(withQS('/admin/audit', params), { signal }); },
  /** 导出：返回 { isCsv, blob }（CSV/JSON 均走 /admin/audit/export）。 */
  async auditExport(params) {
    const res = await request(withQS('/admin/audit/export', params), { retries: 0, raw: true });
    const blob = await res.blob();
    const isCsv = (res.headers.get('content-type') || '').includes('text/csv');
    return { blob, isCsv };
  },
  snapshot(since) {
    return request(withQS('/admin/snapshot', { since }), { retries: 2 });
  },
  pairPreview(code) { return request('/admin/pair/preview', { method: 'POST', body: { code } }); },
  pairConfirm(code, alias, expectedWorkspace) {
    const body = { code, expected_workspace: expectedWorkspace };
    if (alias) body.alias = alias;
    return request('/admin/pair/confirm', { method: 'POST', body });
  },
};

/** 拼查询串（跳过 null/undefined/''）。 */
export function withQS(base, params) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v == null || v === '') continue;
    qs.append(k, String(v));
  }
  const s = qs.toString();
  return s ? `${base}?${s}` : base;
}

/** 写操作 pending 锁：同一时刻一个写请求，防重复提交。 */
const pendingWrites = new Map();
export async function withWriteLock(key, fn) {
  if (pendingWrites.has(key)) throw new ApiError(409, 'busy', '上一次操作还在进行中');
  pendingWrites.set(key, true);
  try { return await fn(); } finally { pendingWrites.delete(key); }
}

/** 锁定倒计时（locked_out / rate_limited 的 Retry-After）。 */
export function countdownText(secondsLeft) {
  const m = Math.floor(secondsLeft / 60);
  const s = secondsLeft % 60;
  return m > 0 ? `${m} 分 ${s} 秒` : `${s} 秒`;
}

export { T };