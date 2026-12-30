// #/audit 审计：cursor 分页 50/页、硬上限 500 行、筛选组合、导出、行抽屉。
// 筛选全部进 URL（hash query），刷新/回退保持。
import { api, withQS } from '../api.js';
import { T, errorCodeText } from '../strings.js';
import { el, clear, toast, openDrawer, outcomeBadge, fmtTime, fmtMs, copyText, skeletonRows, shortKid } from '../dom.js';
import { renderErrorBlock } from '../app.js';

const PAGE = 50;
const HARD_CAP = 500;
const MAX_RANGE_SECS = 30 * 86400;

export async function mount(root, params) {
  // ---- URL 状态 ----
  const state = {
    range: params.get('range') || '24h', // 15m/1h/24h/7d/custom
    since: params.get('since') || '',
    until: params.get('until') || '',
    srcIp: params.get('srcIp') || '',
    keyId: params.get('keyId') || '',
    op: params.get('op') || '',
    outcome: params.get('outcome') || '',
    dangerous: params.get('dangerous') === '1',
    cursor: null,
    rows: [],
    loading: false,
    loaded: false,
    capHit: false,
  };

  const filterBar = buildFilters();
  const tableWrap = el('div', { class: 'table-wrap' });
  const moreBar = el('div', { class: 'load-more-bar' });
  const errSlot = el('div');
  root.append(filterBar, errSlot, tableWrap, moreBar);

  // AbortController 防筛选竞态：只接受最新序号响应
  let fetchSeq = 0;
  let activeCtrl = null;

  function urlSync() {
    const p = new URLSearchParams();
    if (state.range) p.set('range', state.range);
    if (state.since) { p.set('since', state.since); p.set('until', state.until); }
    if (state.srcIp) p.set('srcIp', state.srcIp);
    if (state.keyId) p.set('keyId', state.keyId);
    if (state.op) p.set('op', state.op);
    if (state.outcome) p.set('outcome', state.outcome);
    if (state.dangerous) p.set('dangerous', '1');
    const qs = p.toString();
    const target = '#/audit' + (qs ? '?' + qs : '');
    if (location.hash !== target) history.replaceState(null, '', target);
  }

  function queryParams() {
    const now = Math.floor(Date.now() / 1000);
    let since = null;
    let until = null;
    if (state.range === 'custom') {
      if (state.since) since = Math.floor(new Date(state.since).getTime() / 1000);
      if (state.until) until = Math.floor(new Date(state.until).getTime() / 1000);
    } else {
      const span = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 7 * 86400 }[state.range] || 86400;
      since = now - span;
    }
    const p = { limit: PAGE };
    if (since != null) p.since = since;
    if (until != null) p.until = until;
    if (state.srcIp) p.src_ip = state.srcIp; // 后端为精确匹配；前端以前缀填充输入框由用户补全
    if (state.keyId) p.key_id = state.keyId;
    if (state.op) p.op = state.op;
    if (state.outcome) p.outcome = state.outcome;
    return p;
  }

  async function loadPage(append) {
    if (append && state.loading) return;
    if (!append) { state.rows = []; state.cursor = null; state.capHit = false; }
    if (state.rows.length >= HARD_CAP) { state.capHit = true; renderMore(); return; }
    state.loading = true;
    clear(errSlot);
    if (!append) renderTableSkeleton();
    if (activeCtrl) activeCtrl.abort();
    activeCtrl = new AbortController();
    const mySeq = ++fetchSeq;
    try {
      const qp = queryParams();
      if (state.cursor != null) qp.cursor = state.cursor;
      if (state.dangerous && !state.outcome) {
        // 「只看高危」：后端 outcome 为单值精确匹配，没有 OR 语义；
        // 前端限定单页内过滤 denied/error（翻页语义受限，导出请用结果筛选）
        const res = await api.listAudit(qp, activeCtrl.signal);
        if (mySeq !== fetchSeq) return;
        const kept = (res.events || []).filter((e) => e.outcome === 'denied' || e.outcome === 'error');
        state.rows = state.rows.concat(kept);
        state.cursor = res.nextCursor ?? null;
        state.loaded = true;
      } else {
        const res = await api.listAudit(qp, activeCtrl.signal);
        if (mySeq !== fetchSeq) return;
        state.rows = state.rows.concat(res.events || []);
        state.cursor = res.nextCursor ?? null;
        state.loaded = true;
      }
    } catch (err) {
      if (err.name === 'AbortError' || mySeq !== fetchSeq) return;
      if (!append) { clear(tableWrap); }
      errSlot.append(renderErrorBlock(err, () => loadPage(false)));
    } finally {
      if (mySeq === fetchSeq) state.loading = false;
    }
    if (mySeq === fetchSeq) renderTable();
  }

  function renderTableSkeleton() {
    clear(tableWrap);
    tableWrap.append(el('table', {},
      el('thead', {}, headerRow()),
      el('tbody', { 'aria-busy': 'true' }, skeletonRows(8))));
  }

  function headerRow() {
    return el('tr', {},
      ...[T.auditColTime, T.auditColSrc, T.auditColKey, T.auditColOp, T.auditColTarget, T.auditColOutcome, T.auditColDur].map((t) => el('th', { scope: 'col', text: t })));
  }

  function renderTable() {
    clear(tableWrap);
    if (!state.rows.length && state.loaded) {
      const msg = hasAnyFilter() ? T.auditEmptyFiltered : T.auditEmptyShort;
      tableWrap.append(el('div', { class: 'empty', text: msg }));
      renderMore();
      return;
    }
    const tbody = el('tbody');
    for (const ev of state.rows) {
      const tr = el('tr', { class: 'clickable', tabindex: '0', role: 'button',
        'aria-label': `${T.auditDetail}: ${ev.op}`,
        onclick: () => openEventDrawer(ev),
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openEventDrawer(ev); } } },
        el('td', { class: 'mono', text: fmtTime(ev.occurredAt) }),
        el('td', { class: 'mono', text: ev.srcIp || T.dash }),
        el('td', { class: 'mono copyable', title: ev.keyId || '', text: ev.keyId ? shortKid(ev.keyId) : T.auditNoKey,
          onclick: (e) => { e.stopPropagation(); if (ev.keyId) copyText(ev.keyId).then(() => toast(T.keysCopied)); } }),
        el('td', { class: 'mono', text: ev.op }),
        el('td', { class: 'wrap mono', text: ev.target || T.dash }),
        el('td', {}, outcomeBadge(ev.outcome)),
        el('td', { class: 'mono', text: fmtMs(ev.durationMs) }),
      );
      tbody.append(tr);
    }
    tableWrap.append(el('table', {}, el('thead', {}, headerRow()), tbody));
    renderMore();
  }

  function renderMore() {
    clear(moreBar);
    if (state.capHit) {
      moreBar.append(el('span', { class: 'warn small', text: T.auditLoadedCap(HARD_CAP) }));
      return;
    }
    if (state.cursor == null && state.loaded) {
      moreBar.append(el('span', { class: 'small faint', text: '已加载全部（当前筛选条件下无更多）' }));
      return;
    }
    if (state.loading) { moreBar.append(el('span', { class: 'small muted', text: T.tasksLoadingMore })); return; }
    moreBar.append(
      el('button', { onclick: () => loadPage(true), text: T.auditLoadMore }),
      el('span', { class: 'small faint', text: `已加载 ${state.rows.length} / ${HARD_CAP}` }));
  }

  function hasAnyFilter() {
    return state.range !== '24h' || state.srcIp || state.keyId || state.op || state.outcome || state.dangerous;
  }

  // ---- 导出 ----
  function exportParams() {
    const p = queryParams();
    delete p.limit;
    return p;
  }
  async function doExport(format) {
    try {
      const { blob } = await api.auditExport({ ...exportParams(), format });
      const url = URL.createObjectURL(blob);
      const a = el('a', { href: url, download: `lanhands-audit.${format}` });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      toast(`已导出 ${format.toUpperCase()}`, 'ok');
    } catch (err) {
      if (err.name === 'AbortError') return;
      toast(`${T.loadError}: ${err.message}`, 'err', 6000);
    }
  }

  // ---- 筛选栏 ----
  function buildFilters() {
    const rangeSel = el('select', { 'aria-label': '时间范围' },
      ...[['15m', T.auditRange15m], ['1h', T.auditRange1h], ['24h', T.auditRange24h], ['7d', T.auditRange7d], ['custom', T.auditRangeCustom]]
        .map(([v, label]) => el('option', { value: v, selected: state.range === v, text: label })));
    const customBox = el('div', { class: 'flex hidden' },
      el('input', { type: 'datetime-local', value: state.since, 'aria-label': '起始时间', onchange: onCustomChange }),
      el('span', { class: 'faint', text: '至' }),
      el('input', { type: 'datetime-local', value: state.until, 'aria-label': '截止时间', onchange: onCustomChange }));
    function onCustomChange(e) {
      const [sinceInput, untilInput] = customBox.querySelectorAll('input');
      state.since = sinceInput.value;
      state.until = untilInput.value;
      if (state.since && state.until) {
        const spanSec = (new Date(state.until) - new Date(state.since)) / 1000;
        if (spanSec > MAX_RANGE_SECS || spanSec < 0) {
          toast(T.auditRangeTooLong, 'err');
          return;
        }
      }
      reload();
    }
    rangeSel.addEventListener('change', () => {
      state.range = rangeSel.value;
      customBox.classList.toggle('hidden', state.range !== 'custom');
      reload();
    });
    customBox.classList.toggle('hidden', state.range !== 'custom');

    const srcInput = el('input', { value: state.srcIp, placeholder: '如 192.168.', 'aria-label': T.auditSrcIpPrefix,
      onchange: () => { state.srcIp = srcInput.value.trim(); reload(); } });
    const keySel = el('select', { 'aria-label': T.auditKeyFilter }, el('option', { value: '', text: '全部密钥' }));
    const opInput = el('input', { value: state.op, placeholder: '如 shell_exec', 'aria-label': T.auditOpFilter,
      onchange: () => { state.op = opInput.value.trim(); reload(); } });
    const outcomeSel = el('select', { 'aria-label': T.auditOutcomeFilter },
      el('option', { value: '', text: T.auditOutcomeAny, selected: !state.outcome }),
      el('option', { value: 'ok', selected: state.outcome === 'ok', text: T.auditOutcomeOk }),
      el('option', { value: 'denied', selected: state.outcome === 'denied', text: T.auditOutcomeDenied }),
      el('option', { value: 'error', selected: state.outcome === 'error', text: T.auditOutcomeError }));
    outcomeSel.addEventListener('change', () => { state.outcome = outcomeSel.value; reload(); });
    const dangerChk = el('input', { type: 'checkbox', checked: state.dangerous,
      onchange: () => { state.dangerous = dangerChk.checked; reload(); } });

    // 密钥下拉：从 /admin/keys 填充
    keySel.append(el('option', { value: '', selected: !state.keyId, text: '全部密钥' }));
    api.listKeys().then((res) => {
      for (const k of res.keys || []) {
        keySel.append(el('option', { value: k.kid, selected: state.keyId === k.kid,
          text: `${k.alias || k.kid.slice(0, 8)} (${k.kid.slice(0, 8)}…)` }));
      }
      if (state.keyId) keySel.value = state.keyId;
    }).catch(() => { /* 下拉失败不阻塞审计主流程 */ });
    keySel.addEventListener('change', () => { state.keyId = keySel.value; reload(); });

    const bar = el('div', { class: 'filters' },
      el('div', { class: 'field' }, el('label', { text: '时间范围' }), rangeSel),
      el('div', { class: 'field' }, el('label', { text: '自定义（≤30 天）' }), customBox),
      el('div', { class: 'field' }, el('label', { text: T.auditSrcIpPrefix }), srcInput),
      el('div', { class: 'field' }, el('label', { text: T.auditKeyFilter }), keySel),
      el('div', { class: 'field' }, el('label', { text: T.auditOpFilter }), opInput),
      el('div', { class: 'field' }, el('label', { text: T.auditOutcomeFilter }), outcomeSel),
      el('label', { class: 'checkline' }, dangerChk, el('span', { text: T.auditOnlyDangerous })),
      el('div', { class: 'field' }, el('label', { text: '导出' }),
        el('div', { class: 'flex' },
          el('button', { onclick: () => doExport('csv'), text: T.auditExportCsv }),
          el('button', { onclick: () => doExport('json'), text: T.auditExportJson }))),
    );
    return bar;
  }

  function reload() {
    urlSync();
    loadPage(false);
  }

  // ---- 行详情抽屉 ----
  function openEventDrawer(ev) {
    const denyText = ev.denyReason ? errorCodeText(ev.denyReason, ev.denyReason).text : null;
    openDrawer(T.auditDetail, [
      el('dl', {},
        dt(T.auditFieldEventId, el('span', { class: 'mono', text: String(ev.eventId) })),
        dt(T.auditFieldOccured, el('span', { class: 'mono', text: fmtTime(ev.occurredAt) })),
        dt(T.auditFieldSrc, el('span', { class: 'mono', text: ev.srcIp || T.dash })),
        dt(T.auditFieldKey, ev.keyId
          ? el('span', { class: 'mono copyable', text: ev.keyId, onclick: () => copyText(ev.keyId).then(() => toast(T.keysCopied)) })
          : T.auditNoKey),
        dt(T.auditFieldOp, el('span', { class: 'mono', text: ev.op })),
        dt(T.auditFieldTarget, el('span', { class: 'mono', text: ev.target || T.dash })),
        dt(T.auditFieldOutcome, outcomeBadge(ev.outcome)),
        denyText ? dt(T.auditFieldDeny, el('span', {}, el('div', { text: denyText }), el('div', { class: 'faint small mono', text: ev.denyReason }))) : null,
        dt(T.auditFieldDur, el('span', { class: 'mono', text: fmtMs(ev.durationMs) })),
      ),
    ]);
  }
  function dt(label, value) { return [el('dt', { text: label }), el('dd', {}, value)]; }

  // 初始加载（URL 参数 → state 已在上面消费）
  urlSync();
  await loadPage(false);
  return {};
}