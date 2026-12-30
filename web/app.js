// 入口：hash 路由、快照轮询（前台 3s/隐藏暂停/回前台全量）、401 集中处理、
// 连接丢失红条（指数退避）、导航高亮、视图注册。
import { api, auth, setUnauthorizedHandler } from './api.js';
import { T } from './strings.js';
import { el, clear, closeDrawer } from './dom.js';
import * as loginView from './views/login.js';
import * as overviewView from './views/overview.js';
import * as auditView from './views/audit.js';
import * as keysView from './views/keys.js';
import * as tasksView from './views/tasks.js';
import * as pairView from './views/pair.js';
import * as passwordView from './views/password.js';

// ---- 视图注册 ----
const views = {
  login: loginView,
  overview: overviewView,
  audit: auditView,
  keys: keysView,
  tasks: tasksView,
  pair: pairView,
  password: passwordView,
};

// ---- 会话过期处理（401 集中拦截） ----
// 路由与筛选都在 URL（hash）：记住当前位置，登录回来后恢复。
// password_changed 与其他 401 同样走重新登录（文案在错误块/toast 区分）。
setUnauthorizedHandler(async (err) => {
  const route = currentRoute();
  if (route.name === 'login') return; // 登录页自己的 401 由登录视图处理
  auth.token = '';
  stopPolling();
  location.hash = '#/login?redirect=' + encodeURIComponent(location.hash.slice(1));
});

function currentRoute() {
  const h = location.hash.slice(1) || '/';
  const [pathPart, queryPart] = h.split('?');
  const params = new URLSearchParams(queryPart || '');
  return { path: pathPart, params, name: routeName(pathPart) };
}

function routeName(path) {
  if (path === '' || path === '/') return 'overview';
  if (path === '/login') return 'login';
  if (path === '/password') return 'password';
  return path.slice(1); // audit / keys / tasks / pair
}

// ---- 路由渲染 ----
const root = document.getElementById('view-root');
let currentUnmount = null;

async function render() {
  const route = currentRoute();
  closeDrawer();
  if (!auth.token) stopPolling();
  // 未登录强制去登录（登录页与重定向除外）
  if (!auth.token && route.name !== 'login') {
    location.hash = '#/login?redirect=' + encodeURIComponent(route.path + (route.params.toString() ? '?' + route.params.toString() : ''));
    return;
  }
  document.getElementById('nav').hidden = route.name === 'login';
  document.querySelectorAll('#nav a').forEach((a) => {
    a.classList.toggle('active', a.dataset.route === route.name);
  });
  const view = views[route.name];
  clear(root);
  if (currentUnmount) { try { currentUnmount(); } catch { /* noop */ } currentUnmount = null; }
  if (!view) {
    root.append(el('div', { class: 'empty', text: '页面不存在' }));
    return;
  }
  try {
    const res = await view.mount(root, route.params);
    if (res && typeof res.unmount === 'function') currentUnmount = res.unmount;
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    root.append(renderErrorBlock(err, render));
  }
}

window.addEventListener('hashchange', render);

// ---- 错误块（带重试 + 可展开后端原始 message） ----
export function renderErrorBlock(err, onRetry) {
  const details = el('details', {},
    el('summary', { class: 'small muted', text: '详情' }),
    el('pre', { text: `code: ${err.code || '—'}\nstatus: ${err.status || '—'}\nmessage: ${err.rawMessage || err.message || '未知错误'}` }));
  return el('div', { class: 'error-block', role: 'alert' },
    el('div', { class: 'msg', text: `${T.loadError}: ${err.message || err}` }),
    onRetry ? el('button', { onclick: onRetry, text: T.retry }) : null,
    details);
}

// ---- 顶栏心跳点 ----
export function setHeartbeat(state) {
  const mark = document.querySelector('.brand-mark');
  const status = document.getElementById('topbar-status');
  mark.classList.remove('dot-ok', 'dot-err');
  if (state === 'ok') mark.classList.add('dot-ok');
  if (state === 'err') mark.classList.add('dot-err');
  status.textContent = state === 'ok' ? T.connOk : state === 'err' ? T.connLost : T.connecting;
}

// ---- 连接丢失红条（指数退避重试） ----
let lostShown = false;
let backoffMs = 1000;
function showConnLost(show) {
  const bar = document.getElementById('conn-lost');
  if (show && !lostShown) { lostShown = true; bar.hidden = false; }
  if (!show && lostShown) { lostShown = false; bar.hidden = true; backoffMs = 1000; }
}

// ---- 快照轮询 ----
let snapshotRevision = null; // null = 强制全量
let pollTimer = null;
let pollFailures = 0;
let pollStopped = false;
let lastSnapshot = null;
let pollGeneration = 0;

async function pollOnce() {
  if (pollStopped || document.hidden || !auth.token) return;
  const generation = ++pollGeneration;
  clearTimeout(pollTimer);
  try {
    const snap = await api.snapshot(snapshotRevision);
    if (generation !== pollGeneration) return;
    pollFailures = 0;
    backoffMs = 1000;
    showConnLost(false);
    setHeartbeat('ok');
    if (snap.changed) {
      snapshotRevision = snap.revision;
      lastSnapshot = snap;
      onSnapshotUpdate(snap); // 广播给当前视图
    }
  } catch (err) {
    if (generation !== pollGeneration) return;
    if (err && err.status === 401) return; // 401 已由拦截器处理
    pollFailures++;
    setHeartbeat('err');
    if (pollFailures >= 2) showConnLost(true);
    // 指数退避（1s→2s→4s…上限 30s）
    pollTimer = setTimeout(pollOnce, Math.min(backoffMs, 30000));
    backoffMs *= 2;
    return;
  }
  pollTimer = setTimeout(pollOnce, 3000);
}

const snapshotListeners = [];
export function onSnapshot(fn) {
  snapshotListeners.push(fn);
  if (lastSnapshot && auth.token) fn(lastSnapshot);
}
export function offSnapshot(fn) {
  const i = snapshotListeners.indexOf(fn);
  if (i >= 0) snapshotListeners.splice(i, 1);
}
function onSnapshotUpdate(snap) {
  for (const fn of [...snapshotListeners]) {
    try { fn(snap); } catch { /* 视图错误不阻断轮询 */ }
  }
}

// 页面可见性：隐藏暂停，回前台强制全量
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    ++pollGeneration;
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  } else {
    snapshotRevision = null; // 回前台强制全量
    if (!pollStopped) pollOnce();
  }
});

export function stopPolling() {
  ++pollGeneration;
  pollStopped = true;
  lastSnapshot = null;
  snapshotRevision = null;
  clearTimeout(pollTimer);
}

// ---- 启动 ----
async function boot() {
  // 先探一次 status：首启（firstRun）引导在登录视图内呈现
  render();
  if (auth.token) pollOnce();
  else setHeartbeat('idle');
}

// 登录成功后由 login 视图调用
export function afterLogin() {
  stopPolling();
  pollStopped = false;
  snapshotRevision = null;
  setHeartbeat('idle');
  pollOnce();
}

boot();