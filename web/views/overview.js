// #/ 概览：4 统计卡 + 最近 10 条审计 + daemon 心跳点。
// 数据来源：/admin/status（affectedTaskCount/firstRun/version/uptime）
//          + /admin/snapshot（keyCount/runningTasks/auditHead，3s 轮询推送）。
import { api } from '../api.js';
import { T } from '../strings.js';
import { el, clear, outcomeBadge, fmtTimeShort, fmtDuration } from '../dom.js';
import { onSnapshot, offSnapshot } from '../app.js';

const SEVEN_DAYS = 7 * 86400;
const DAY = 86400;

export async function mount(root) {
  const statGrid = el('div', { class: 'card-grid' });
  const auditCard = el('section');
  const infoBar = el('div', { class: 'muted small gap8' });
  root.append(statGrid, infoBar, auditCard);

  let statusData = null;
  let snapData = null;
  let keysForExpiry = []; // 密钥列表用于「即将到期」统计
  let denied24h = null; // 24h 拒绝数（审计查询，懒加载）

  function renderStats() {
    clear(statGrid);
    const running = snapData ? snapData.runningTasks : null;
    const keyCount = snapData ? snapData.keyCount : null;
    const expiring = keysForExpiry.filter((k) => {
      if (k.status !== 'active' || k.expires_at == null) return false;
      const left = k.expires_at - Math.floor(Date.now() / 1000);
      return left > 0 && left < SEVEN_DAYS;
    }).length;
    const affected = statusData ? statusData.affectedTaskCount : null;

    statGrid.append(
      card(running == null ? '…' : running, T.ovRunningTasks, 'blue'),
      card(keyCount == null ? '…' : keyCount, T.ovTrustedKeys,
        expiring > 0 ? `warn-border` : '',
        expiring > 0 ? T.ovExpiringSoon(expiring) : T.ovNoExpiring),
      card(denied24h == null ? '…' : denied24h, T.ovDenied24h,
        denied24h > 0 ? 'warn-border' : '', '近 24 小时 outcome=denied'),
      card(affected == null ? '…' : affected, T.ovAffectedHint, affected > 0 ? 'warn-border' : ''),
    );
  }

  function card(num, lbl, extraCls = '', sub = '') {
    return el('div', { class: `card ${extraCls}` },
      el('div', { class: 'num', text: String(num) }),
      el('div', { class: 'lbl', text: lbl }),
      sub ? el('div', { class: 'faint small', text: sub }) : null);
  }

  function renderAuditHead() {
    clear(auditCard);
    auditCard.append(el('h2', { text: T.ovRecentAudit }));
    const head = snapData ? snapData.auditHead : null;
    if (!head) {
      auditCard.append(el('div', { class: 'empty', text: T.loading }));
      return;
    }
    if (!head.length) {
      auditCard.append(el('div', { class: 'empty', text: T.auditEmptyShort }));
      return;
    }
    const rows = head.map((ev) => el('tr', {},
      el('td', { class: 'mono', text: fmtTimeShort(ev.occurredAt) }),
      el('td', { text: ev.op }),
      el('td', {}, outcomeBadge(ev.outcome)),
    ));
    auditCard.append(el('div', { class: 'table-wrap' },
      el('table', {},
        el('thead', {}, el('tr', {},
          el('th', { scope: 'col', text: T.auditColTime }),
          el('th', { scope: 'col', text: T.auditColOp }),
          el('th', { scope: 'col', text: T.auditColOutcome }))),
        el('tbody', {}, rows))));
  }

  function renderInfo() {
    clear(infoBar);
    if (!statusData) return;
    infoBar.textContent = `${T.ovDevice}: ${statusData.device_name} · ${T.ovVersion}: ${statusData.version} · ${T.ovUptime}: ${fmtDuration(statusData.uptime_s)} · ${T.ovSchema}: v${statusData.schema_version} · db ${statusData.db_ok ? 'ok' : 'ERR'}${statusData.firstRun ? ' · ⚠ 首次启动（口令未设置）' : ''}`;
  }

  function rerender() { renderStats(); renderAuditHead(); renderInfo(); }

  // 初始加载：status + keys（到期统计）+ 24h 拒绝数（cursor 逐页累计，上限 5 页防失控）
  const now = Math.floor(Date.now() / 1000);
  const [status, keysRes] = await Promise.all([
    api.status().catch(() => null),
    api.listKeys().catch(() => ({ keys: [] })),
  ]);
  statusData = status;
  keysForExpiry = keysRes.keys || [];
  rerender();

  (async () => {
    let total = 0;
    let cursor = null;
    for (let page = 0; page < 5; page++) {
      try {
        const qp = { outcome: 'denied', since: now - DAY, limit: 50 };
        if (cursor != null) qp.cursor = cursor;
        const res = await api.listAudit(qp);
        total += (res.events || []).length;
        cursor = res.nextCursor ?? cursor;
        if (res.nextCursor == null || (res.events || []).length < 50) break;
      } catch { break; } // 查询失败：保留占位，不阻断概览
    }
    denied24h = total;
    renderStats();
  })();

  // 轮询推送：changed:false 零渲染
  const onSnap = (snap) => {
    snapData = snap;
    rerender();
  };
  onSnapshot(onSnap);
  return { unmount() { offSnapshot(onSnap); } };
}