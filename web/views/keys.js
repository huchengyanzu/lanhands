// #/keys 密钥列表：列 + 吊销三要件确认抽屉 + 底部危险区（仅静态指引）。
import { api, withWriteLock } from '../api.js';
import { T } from '../strings.js';
import { el, clear, toast, openDrawer, closeDrawer, copyText, fmtTime, skeletonRows } from '../dom.js';
import { renderErrorBlock } from '../app.js';

const HIGH_RISK_SCOPES = new Set(['shell', 'fs.write']);
const SEVEN_DAYS = 7 * 86400;

export async function mount(root) {
  const errSlot = el('div');
  const tableWrap = el('div', { class: 'table-wrap' });
  const dangerZone = buildDangerZone();
  root.append(errSlot, tableWrap, dangerZone);

  async function load() {
    clear(errSlot);
    clear(tableWrap);
    tableWrap.append(el('table', {},
      el('thead', {}, headerRow()),
      el('tbody', { 'aria-busy': 'true' }, skeletonRows(11))));
    try {
      const res = await api.listKeys();
      renderTable(res.keys || []);
    } catch (err) {
      if (err.name === 'AbortError') return;
      clear(tableWrap);
      errSlot.append(renderErrorBlock(err, load));
    }
  }

  function headerRow() {
    const cols = [T.keysColAlias, T.keysColKid, T.keysColScopes, T.keysColWorkspace, T.keysColGrantedBy,
      T.keysColIssued, T.keysColExpires, T.keysColStatus, T.keysColLastUsed, T.keysColUseCount, T.keysColOwnedTasks];
    return el('tr', {}, ...cols.map((c) => el('th', { scope: 'col', text: c })));
  }

  function renderTable(keys) {
    clear(tableWrap);
    if (!keys.length) {
      tableWrap.append(el('div', { class: 'empty', text: T.keysEmpty }));
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const tbody = el('tbody');
    for (const k of keys) {
      const expiresIn = k.expires_at != null ? k.expires_at - now : null;
      const expiringSoon = k.status === 'active' && expiresIn != null && expiresIn < SEVEN_DAYS;
      tbody.append(el('tr', {},
        el('td', { text: k.alias || T.dash }),
        el('td', { class: 'mono copyable', title: T.keysClickCopyKid, text: k.kid,
          onclick: () => copyText(k.kid).then((ok) => ok && toast(T.keysCopied)) }),
        el('td', {}, scopeChips(k.scopes)),
        el('td', {}, workspaceCell(k)),
        el('td', { text: k.granted_by || T.dash }),
        el('td', { class: 'mono', text: fmtTime(k.issued_at) }),
        el('td', { class: 'mono',
          text: k.expires_at == null ? T.dash : (expiringSoon ? `${fmtTime(k.expires_at)} ⚠ ${T.keysExpiringSoon(Math.max(0, Math.floor(expiresIn / 86400)))}` : fmtTime(k.expires_at)),
          style: expiringSoon ? 'color:var(--warn)' : '' }),
        el('td', {}, statusBadge(k.status)),
        el('td', { class: 'mono', text: k.last_used_at ? fmtTime(k.last_used_at) : T.never }),
        el('td', { class: 'mono', text: k.use_count == null ? T.dash : String(k.use_count) }),
        el('td', { class: 'mono', text: String(k.ownedRunningTasks ?? 0) }),
        el('td', {}, k.status === 'active'
          ? el('button', { class: 'inline-btn danger', text: T.keysRevoke, onclick: () => openRevokeDrawer(k) })
          : null),
      ));
    }
    tableWrap.append(el('table', {}, el('thead', {}, headerRow()), tbody));
  }

  function scopeChips(scopes) {
    if (!scopes || !scopes.length) return el('span', { class: 'faint', text: T.keysNoScopes });
    return el('span', { class: 'chips' },
      ...scopes.map((s) => el('span', { class: `chip ${HIGH_RISK_SCOPES.has(s) ? 'hot' : ''}`, text: s })));
  }

  function workspaceCell(k) {
    if (k.workspace_all) return el('span', { class: 'chip hot', title: 'workspaceAll=true', text: T.keysWsAll });
    if (!k.workspace || !k.workspace.length) return el('span', { class: 'faint', text: T.dash });
    return el('span', { class: 'chips' }, ...k.workspace.map((w) => el('span', { class: 'chip', title: w, text: w.length > 28 ? `…${w.slice(-26)}` : w })));
  }

  function statusBadge(status) {
    const map = {
      active: ['ok', '有效'],
      revoked: ['gray', '已吊销'],
      expired: ['warn', '已过期'],
    };
    const [cls, label] = map[status] || ['gray', status];
    return el('span', { class: `badge ${cls}`, text: label });
  }

  // ---- 吊销三要件确认（非模态抽屉） ----
  function openRevokeDrawer(key) {
    const kid = key.kid;
    let confirmed = false;
    const ackChk = el('input', { type: 'checkbox', onchange: () => { confirmed = ackChk.checked; updateBtn(); } });
    const typeInput = el('input', { type: 'text', placeholder: kid.slice(0, 4), autocomplete: 'off',
      'aria-label': T.keysRevokeTypeHint, oninput: updateBtn });
    const mismatch = el('div', { class: 'warn-note small hidden', text: T.keysRevokeMismatch });
    const submitBtn = el('button', { class: 'danger', disabled: true });

    function updateBtn() {
      const typed = typeInput.value.trim();
      const match = typed.length >= 4 && kid.startsWith(typed);
      mismatch.classList.toggle('hidden', !(typed.length >= 4 && !match));
      submitBtn.disabled = !(confirmed && match);
      submitBtn.textContent = T.keysRevokeSubmit(kid);
    }

    async function doRevoke() {
      submitBtn.disabled = true;
      submitBtn.textContent = '…';
      try {
        const res = await withWriteLock('revoke', () => api.revokeKey(kid));
        toast(res.alreadyRevoked ? T.keysRevokeAlready : T.keysRevokeDone, 'ok');
        closeAndReload();
      } catch (err) {
        if (err.name === 'AbortError') return;
        toast(`${T.loadError}: ${err.message}`, 'err', 6000);
        submitBtn.disabled = false;
        updateBtn();
      }
    }

    const ownedNotice = key.ownedRunningTasks > 0
      ? el('div', { class: 'warn-note', text: T.keysRevokeOwnedNotice(key.ownedRunningTasks) })
      : null;

    openDrawer(T.keysRevokeDrawerTitle, [
      el('dl', {},
        el('dt', { text: 'kid' }), el('dd', { class: 'mono', text: kid }),
        el('dt', { text: T.keysColAlias }), el('dd', { text: key.alias || T.dash }),
        el('dt', { text: T.keysColScopes }), el('dd', {}, scopeChips(key.scopes)),
      ),
      ownedNotice,
      el('p', { class: 'warn-note', text: T.keysRevokeWarn }),
      el('label', { class: 'checkline' }, ackChk, el('span', { text: T.keysRevokeAck })),
      el('div', { class: 'row' },
        el('label', { text: T.keysRevokeTypeHint }),
        typeInput,
        mismatch),
      el('div', { class: 'flex gap8' }, submitBtn),
    ]);
    submitBtn.addEventListener('click', doRevoke);
  }

  function closeAndReload() {
    closeDrawer();
    load();
  }

  // ---- 危险区（仅静态指引；CLI-only 产品裁决） ----
  function buildDangerZone() {
    const cmd = T.keysDangerCmd;
    return el('details', { class: 'danger-zone' },
      el('summary', { text: T.keysDangerZoneTitle }),
      el('div', { class: 'dz-body' },
        el('p', { text: T.keysDangerBody }),
        el('div', { class: 'cmd-copy' },
          el('code', { text: cmd }),
          el('button', { class: 'inline-btn', text: T.keysDangerCopy,
            onclick: (e) => copyText(cmd).then((ok) => ok && toast(T.keysCopied)) })),
        el('p', { class: 'faint small', text: T.keysDangerNote })));
  }

  await load();
  return {};
}