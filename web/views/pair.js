// #/pair 授权其他机器控制本机：preview + confirm 两步，杜绝粘贴即生效。
// preview 回显 grantedBy/scopes/workspace/expiresAt/remaining；用户点「确认授权」才落库。
import { api, withWriteLock } from '../api.js';
import { T } from '../strings.js';
import { el, clear, toast } from '../dom.js';
import { renderErrorBlock } from '../app.js';

export async function mount(root) {
  const panel = el('div', { class: 'panel' });
  root.append(panel);

  const codeInput = el('textarea', { rows: 4, 'aria-label': T.pairCodeLabel,
    placeholder: 'eyJhbGciOiJFZERTQSIsInR5cCI6ImtjK3YxIiwia2lkIjoi...' });
  const previewBtn = el('button', { class: 'primary', text: T.pairPreviewBtn });
  const errSlot = el('div');
  const step1 = el('div', {},
    el('h2', { text: T.pairStep1 }),
    el('div', { class: 'row' }, codeInput),
    previewBtn);
  panel.append(step1, errSlot);

  let previewData = null;
  let lastCode = '';

  previewBtn.addEventListener('click', async () => {
    clear(errSlot);
    const code = codeInput.value.trim();
    if (!code) { toast('请先粘贴配对码', 'err'); return; }
    previewBtn.disabled = true;
    try {
      previewData = await api.pairPreview(code);
      lastCode = code;
      renderConfirm();
    } catch (err) {
      if (err.name === 'AbortError') return;
      errSlot.append(renderErrorBlock(err, () => previewBtn.click()));
    } finally {
      previewBtn.disabled = false;
    }
  });

  const aliasInput = el('input', { type: 'text', maxlength: 64, placeholder: '如：我的笔记本' });
  const againBtn = el('button', { text: T.pairAgain, onclick: () => { previewData = null; mountAgain(); } });
  const confirmBtn = el('button', { class: 'primary', text: T.pairConfirm });
  confirmBtn.addEventListener('click', async () => {
    if (!previewData || !lastCode) return;
    confirmBtn.disabled = true;
    try {
      const alias = aliasInput.value.trim();
      await withWriteLock('pair-confirm', () => api.pairConfirm(lastCode, alias || null, previewData.effective_workspace));
      toast(T.pairDone(alias), 'ok', 5000);
      mountAgain();
    } catch (err) {
      if (err.name === 'AbortError') return;
      toast(`${T.loadError}: ${err.message}`, 'err', 6000);
      confirmBtn.disabled = false;
    }
  });

  function renderConfirm() {
    const d = previewData;
    confirmBtn.disabled = false;
    clear(panel);
    panel.append(
      el('div', { class: 'muted small', text: T.pairStep1 }),
      el('div', { class: 'mono small', style: 'word-break:break-all;margin-bottom:12px',
        text: lastCode.slice(0, 64) + (lastCode.length > 64 ? '…' : '') }),
      el('h2', { text: T.pairStep2 }),
      el('p', { class: 'hint', text: T.pairPreviewNote }),
      el('dl', { style: 'display:grid;grid-template-columns:110px 1fr;gap:6px 12px' },
        el('dt', { text: T.pairGrantBy }), el('dd', { class: 'mono', text: d.granted_by }),
        el('dt', { text: T.pairPublicKey }), el('dd', { class: 'mono', style: 'word-break:break-all', text: d.granted_by_public_key }),
        el('dt', { text: T.pairScopes }), el('dd', {}, scopeChips(d.effective_scopes ?? d.scopes)),
        el('dt', { text: T.pairWorkspace }), el('dd', {}, wsCell(d)),
        el('dt', { text: T.pairExpires }),
        el('dd', { class: 'mono', text: `${new Date(d.expires_at * 1000).toLocaleString()}（${T.pairRemaining(d.remaining_secs)}）` }),
      ),
      el('div', { class: 'row', style: 'margin-top:12px' },
        el('label', { for: 'pair-alias', text: T.pairAlias }),
        aliasInput),
      el('div', { class: 'flex gap8' }, confirmBtn, againBtn),
    );
    aliasInput.id = 'pair-alias';
  }

  function mountAgain() {
    clear(panel);
    panel.append(step1, errSlot);
    lastCode = '';
    previewData = null;
    codeInput.value = '';
    codeInput.focus();
  }

  function scopeChips(scopes) {
    if (!scopes || !scopes.length) return el('span', { class: 'faint', text: T.keysNoScopes });
    return el('span', { class: 'chips' }, ...scopes.map((s) =>
      el('span', { class: `chip ${s === 'shell' || s === 'tasks' || s === 'fs.write' ? 'hot' : ''}`, text: s })));
  }
  function wsCell(d) {
    if (d.ws_all) return el('span', { class: 'chip hot', text: T.keysWsAll });
    const workspace = d.effective_workspace ?? d.workspace;
    if (!workspace?.length) return el('span', { class: 'faint', text: T.dash });
    return el('span', { class: 'chips' }, ...workspace.map((w) => el('span', { class: 'chip', text: w })));
  }

  return {};
}