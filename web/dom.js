// 轻量 DOM 工具：元素构造、toast、抽屉（焦点陷阱 + Esc + 焦点还原）、时间格式化。
import { T } from './strings.js';

/** el('div', {class:'x', attrs...}, children...) —— 极简 hyperscript。 */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'html') node.innerHTML = v; // 仅限受控常量
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

export function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

// ---- toast（aria-live） ----
export function toast(message, kind = 'info', timeoutMs = 3500) {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const node = el('div', { class: `toast ${kind}`, role: 'status', text: message });
  region.append(node);
  setTimeout(() => node.remove(), timeoutMs);
}

// ---- 抽屉：焦点陷阱 + Esc 关闭 + 焦点还原 ----
let activeDrawer = null;

export function openDrawer(title, bodyNodes, opts = {}) {
  closeDrawer(); // 单例
  const previouslyFocused = document.activeElement;
  const backdrop = el('div', { class: 'drawer-backdrop', onclick: () => closeDrawer() });
  const closeBtn = el('button', {
    class: 'close-x', 'aria-label': T.close, text: '✕', onclick: () => closeDrawer(),
  });
  const head = el('div', { class: 'drawer-head' }, el('h2', { text: title, style: 'margin:0' }), closeBtn);
  const body = el('div', { class: 'drawer-body' }, ...(bodyNodes || []));
  const drawer = el('aside', {
    class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': title, tabindex: '-1',
  }, head, body);
  document.body.append(backdrop, drawer);
  document.body.style.overflow = 'hidden';

  const focusables = () => drawer.querySelectorAll('button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])');
  function onKeydown(e) {
    if (e.key === 'Escape') { e.preventDefault(); closeDrawer(); return; }
    if (e.key !== 'Tab') return;
    const list = [...focusables()].filter((n) => !n.disabled && n.offsetParent !== null);
    if (!list.length) return;
    const first = list[0];
    const last = list[list.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
  drawer.addEventListener('keydown', onKeydown);
  drawer._cleanup = () => {
    drawer.removeEventListener('keydown', onKeydown);
    backdrop.remove();
    drawer.remove();
    document.body.style.overflow = '';
    if (previouslyFocused && previouslyFocused.focus) previouslyFocused.focus();
  };
  activeDrawer = drawer;
  closeBtn.focus();
  return { drawer, body };
}

export function closeDrawer() {
  if (activeDrawer && activeDrawer._cleanup) activeDrawer._cleanup();
  activeDrawer = null;
}

export function drawerOpen() { return activeDrawer != null; }

// ---- 时间与格式化 ----
const pad = (n) => String(n).padStart(2, '0');

/** Unix 秒 → 本地可读时间（YYYY-MM-DD HH:MM:SS）。 */
export function fmtTime(unixSec) {
  if (unixSec == null) return T.dash;
  const d = new Date(unixSec * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Unix 秒 → 简短时间（MM-DD HH:MM:SS）。 */
export function fmtTimeShort(unixSec) {
  if (unixSec == null) return T.dash;
  const d = new Date(unixSec * 1000);
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 相对时长（秒 → "3天2小时" / "15分钟" / "42秒"）。 */
export function fmtDuration(sec) {
  if (sec == null || sec < 0) return T.dash;
  if (sec < 60) return `${sec} 秒`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${sec % 60} 秒`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时 ${Math.floor((sec % 3600) / 60)} 分`;
  return `${Math.floor(sec / 86400)} 天 ${Math.floor((sec % 86400) / 3600)} 小时`;
}

/** 毫秒耗时（审计 durationMs）。 */
export function fmtMs(ms) {
  if (ms == null) return T.dash;
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

/** 复制到剪贴板（fallback execCommand）。 */
export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = el('textarea', { value: text, style: 'position:fixed;left:-9999px' });
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}

/** kid 前 8 位短显。 */
export function shortKid(kid) {
  if (!kid) return T.dash;
  return kid.length > 8 ? `${kid.slice(0, 8)}…` : kid;
}

/** 骨架行（表格加载态）。 */
export function skeletonRows(cols, rows = 5) {
  return Array.from({ length: rows }, (_, i) =>
    el('tr', { class: 'skel-row', 'aria-hidden': 'true' },
      ...Array.from({ length: cols }, () => el('td', { text: '·' }))));
}

/** 结果徽章（颜色 + 文字 + 符号三重编码，徽章颜色不作唯一信息载体）。 */
export function outcomeBadge(outcome) {
  const map = {
    ok: ['ok', '✓', T.auditOutcomeOk],
    denied: ['err', '✕', T.auditOutcomeDenied],
    error: ['warn', '!', T.auditOutcomeError],
  };
  const [cls, glyph, label] = map[outcome] || ['gray', '?', outcome || T.dash];
  return el('span', { class: `badge ${cls}` }, el('span', { class: 'glyph', 'aria-hidden': 'true', text: glyph }), label);
}

/** 任务状态徽章（六态；interrupted 灰色「结果未知」，不用红色错误图标）。 */
export function taskBadge(status) {
  const map = {
    queued: ['gray', '◌', T.tasksStateQueued],
    running: ['blue', '▶', T.tasksStateRunning],
    cancelRequested: ['warn', '⏹', '取消请求中'],
    completed: ['ok', '✓', T.tasksStateCompleted],
    done: ['ok', '✓', T.tasksStateCompleted],
    failed: ['err', '✕', T.tasksStateFailed],
    cancelled: ['gray', '⏹', T.tasksStateCancelled],
    interrupted: ['gray', '?', T.tasksStateInterrupted],
  };
  const [cls, glyph, label] = map[status] || ['gray', '?', status];
  return el('span', { class: `badge ${cls}` }, el('span', { class: 'glyph', 'aria-hidden': 'true', text: glyph }), label);
}