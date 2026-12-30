// #/login 登录门禁：口令 → POST /admin/login → token 存 sessionStorage。
// firstRun 引导：提示去 daemon 启动输出/日志取一次性口令。
// 支持 ?redirect=<hash> 验证后回原视图。
import { api, auth } from '../api.js';
import { T } from '../strings.js';
import { el, clear, toast } from '../dom.js';
import { afterLogin } from '../app.js';

export function mount(root) {
  let countdown = null; // locked_out 倒计时句柄

  const form = el('form', { class: 'login-shell', novalidate: true });
  const msgBox = el('div', { class: 'error-block hidden', role: 'alert' });
  const pwdInput = el('input', {
    id: 'login-pwd', type: 'password', autocomplete: 'current-password', 'aria-label': T.loginPasswordLabel, required: true,
  });
  const submitBtn = el('button', { type: 'submit', class: 'primary', text: T.loginSubmit });
  const firstRunNote = el('div', { class: 'first-run-note hidden' });

  form.append(
    el('h1', { text: T.loginTitle }),
    el('p', { class: 'muted small', text: '管理面仅绑定本机 127.0.0.1；令牌只存当前标签页（sessionStorage），不使用 Cookie。' }),
    msgBox,
    firstRunNote,
    el('label', { for: 'login-pwd', text: T.loginPasswordLabel }),
    pwdInput,
    submitBtn,
  );
  root.append(form);
  pwdInput.focus();

  function showError(err) {
    clear(msgBox);
    msgBox.classList.remove('hidden');
    const text = err.status === 429 && err.code === 'locked_out'
      ? T.loginLockedOut(err.retryAfter || 900)
      : err.code === 'bad_request' && /初始化|一次性/.test(err.rawMessage || '')
        ? T.firstRunNote
        : err.message || T.loginFailed;
    msgBox.append(el('div', { class: 'msg', text }));
    if (err.status === 429) startCountdown(err.retryAfter || 900);
  }

  function hideError() { msgBox.classList.add('hidden'); clear(msgBox); }

  function startCountdown(secs) {
    if (countdown) clearInterval(countdown);
    let left = secs;
    submitBtn.disabled = true;
    countdown = setInterval(() => {
      left--;
      submitBtn.textContent = T.loginLockedOut(left);
      if (left <= 0) {
        clearInterval(countdown);
        countdown = null;
        submitBtn.disabled = false;
        submitBtn.textContent = T.loginSubmit;
      }
    }, 1000);
    submitBtn.textContent = T.loginLockedOut(left);
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideError();
    const password = pwdInput.value;
    if (!password) return;
    submitBtn.disabled = true;
    submitBtn.textContent = '…';
    try {
      const res = await api.login(password);
      auth.token = res.token; // expires_in: 30min 滑动，前端不硬编码
      const redirect = new URLSearchParams(location.hash.split('?')[1] || '').get('redirect');
      toast('登录成功', 'ok');
      afterLogin();
      location.hash = redirect ? '#/' + redirect.replace(/^\/+/, '') : '#/';
    } catch (err) {
      showError(err);
      submitBtn.disabled = false;
      submitBtn.textContent = T.loginSubmit;
      pwdInput.select();
    }
  });

  // firstRun 探测：/admin/status 无需鉴权吗？——需要。未登录时无法取 firstRun，
  // 因此 firstRun 引导改为：登录失败且后端返回「未初始化」提示时显示（见 showError），
  // 同时在页面常驻说明，指导用户去 daemon 终端取一次性口令。
  firstRunNote.classList.remove('hidden');
  firstRunNote.textContent = '首次启动？一次性口令只会打印在 daemon 启动时的终端输出里（仅一次）。找到后用该口令登录，登录后请立即到「口令」页设置新口令。';

  return { unmount() { if (countdown) clearInterval(countdown); } };
}