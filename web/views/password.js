// #/password 管理口令修改：旧口令 → 新口令 → 旧 token 全失效 → 重新登录。
import { api, auth, withWriteLock } from '../api.js';
import { T } from '../strings.js';
import { el, clear, toast } from '../dom.js';
import { renderErrorBlock } from '../app.js';

export async function mount(root) {
  const panel = el('div', { class: 'panel' });
  root.append(panel);

  const errSlot = el('div');
  const oldInput = el('input', { type: 'password', autocomplete: 'current-password' });
  const newInput = el('input', { type: 'password', autocomplete: 'new-password' });
  const new2Input = el('input', { type: 'password', autocomplete: 'new-password' });
  const hintEl = el('div', { class: 'hint' });
  const submitBtn = el('button', { class: 'primary', text: T.pwSubmit });

  panel.append(
    el('h1', { text: T.pwTitle }),
    errSlot,
    el('div', { class: 'row' }, el('label', { for: 'pw-old', text: T.pwOld }), oldInput),
    el('div', { class: 'row' }, el('label', { for: 'pw-new', text: T.pwNew }), newInput),
    el('div', { class: 'row' }, el('label', { for: 'pw-new2', text: T.pwNew2 }), new2Input),
    hintEl,
    submitBtn,
    el('p', { class: 'faint small', text: '修改后所有旧会话（其他标签页/设备）立即失效，需用新口令重新登录。' }),
  );
  oldInput.id = 'pw-old'; newInput.id = 'pw-new'; new2Input.id = 'pw-new2';

  // 口令策略运行时拉取（契约：不写死）
  api.passwordPolicy().then((p) => {
    hintEl.textContent = T.pwMinLen(p.min_length);
    submitBtn.dataset.minLen = String(p.min_length);
  }).catch(() => { hintEl.textContent = '至少 12 个字符，且不能为纯数字'; });

  submitBtn.addEventListener('click', async () => {
    clear(errSlot);
    const oldPw = oldInput.value;
    const newPw = newInput.value;
    const minLen = Number(submitBtn.dataset.minLen || 12);
    if (!oldPw || !newPw) { toast('请填写完整', 'err'); return; }
    if (newPw.length < minLen) { toast(T.pwMinLen(minLen), 'err'); return; }
    if (/^\d+$/.test(newPw)) { toast('新口令不能为纯数字', 'err'); return; }
    if (newPw !== new2Input.value) { toast(T.pwMismatch, 'err'); return; }
    submitBtn.disabled = true;
    try {
      await withWriteLock('pw-change', () => api.changePassword(oldPw, newPw));
      toast(T.pwOk, 'ok', 8000);
      auth.token = '';
      setTimeout(() => { location.hash = '#/login'; }, 1500);
    } catch (err) {
      if (err.name === 'AbortError') return;
      if (err.status === 401) errSlot.append(renderErrorBlock(Object.assign(new Error(T.pwFail), { code: err.code, rawMessage: err.rawMessage }), null));
      else errSlot.append(renderErrorBlock(err, () => submitBtn.click()));
      submitBtn.disabled = false;
    }
  });

  return {};
}