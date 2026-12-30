// #/tasks 任务：运行中/历史两 Tab；实时计时器；详情抽屉（输出 sinceSeq 轮询
// 1.5s + 时间轴）；取消按钮仅 running；interrupted 灰色「结果未知」不计错误。
import { api, withWriteLock } from '../api.js';
import { T } from '../strings.js';
import { el, clear, toast, openDrawer, taskBadge, fmtTime, fmtDuration, fmtTimeShort, skeletonRows } from '../dom.js';
import { renderErrorBlock } from '../app.js';

const RUNNING_STATES = 'queued,running';
const HISTORY_STATES = 'completed,failed,cancelled,interrupted';
const PAGE = 50;

export async function mount(root, params) {
  let tab = params.get('tab') === 'history' ? 'history' : 'running';
  const tabsBar = el('div', { class: 'tabs', role: 'tablist' });
  const errSlot = el('div');
  const tableWrap = el('div', { class: 'table-wrap' });
  const moreBar = el('div', { class: 'load-more-bar' });
  root.append(tabsBar, errSlot, tableWrap, moreBar);

  let tasks = [];
  let cursor = null;
  let loading = false;
  let loaded = false;
  let ticker = null; // 实时计时器
  let activePage = null;
  let reloadTimer = null;
  let stopOutput = null;

  function statesFor(tabName) { return tabName === 'running' ? RUNNING_STATES : HISTORY_STATES; }

  function renderTabs() {
    clear(tabsBar);
    for (const [name, label] of [['running', T.tasksTabRunning], ['history', T.tasksTabHistory]]) {
      tabsBar.append(el('button', {
        role: 'tab', 'aria-selected': String(tab === name),
        class: tab === name ? 'active' : '', text: label,
        onclick: () => switchTab(name),
      }));
    }
  }

  function switchTab(name) {
    tab = name;
    history.replaceState(null, '', `#/tasks?tab=${name}`);
    tasks = []; cursor = null; loaded = false;
    renderTabs();
    loadPage(false);
  }

  async function loadPage(append) {
    if (append && (loading || cursor == null)) return;
    activePage?.abort();
    const request = new AbortController();
    activePage = request;
    loading = true;
    clear(errSlot);
    if (!append) {
      clear(tableWrap);
      tableWrap.append(el('table', {},
        el('thead', {}, headerRow()),
        el('tbody', { 'aria-busy': 'true' }, skeletonRows(6))));
    }
    try {
      const qp = { state: statesFor(tab), limit: PAGE };
      if (append) qp.cursor = cursor;
      const res = await api.listTasks(qp, request.signal);
      if (request.signal.aborted) return;
      const byId = new Map(append ? tasks.map(t => [t.taskId, t]) : []);
      for (const task of res.tasks || []) byId.set(task.taskId, task);
      tasks = [...byId.values()];
      cursor = res.nextCursor ?? null;
      loaded = true;
    } catch (err) {
      if (request.signal.aborted) return;
      if (!append) clear(tableWrap);
      errSlot.append(renderErrorBlock(err, () => loadPage(false)));
      loading = false;
      return;
    }
    loading = false;
    renderTable();
  }

  function headerRow() {
    return el('tr', {}, ...[T.tasksColTool, T.tasksColOwner, T.tasksColCreated, T.tasksColDuration, T.tasksColStatus, T.ops]
      .map((t) => el('th', { scope: 'col', text: t })));
  }

  function durationCell(task) {
    // 实时计时：running 用 now - startedAt 每秒刷新；其余显示创建→终态时长
    if (task.status === 'running') {
      const base = task.startedAt || task.createdAt;
      const cell = el('td', { class: 'mono', 'data-duration-task': task.taskId, text: fmtDuration(Math.max(0, Math.floor(Date.now() / 1000) - base)) });
      return cell;
    }
    if (task.startedAt && task.finishedAt) {
      return el('td', { class: 'mono', text: fmtDuration(task.finishedAt - task.startedAt) });
    }
    if (task.finishedAt) return el('td', { class: 'mono', text: fmtDuration(task.finishedAt - task.createdAt) });
    return el('td', { class: 'mono', text: T.dash });
  }

  function renderTable() {
    clear(tableWrap);
    if (!tasks.length && loaded) {
      tableWrap.append(el('div', { class: 'empty', text: tab === 'running' ? T.tasksEmptyRunning : T.tasksEmptyHistory }));
      renderMore();
      restartTicker();
      return;
    }
    const tbody = el('tbody');
    for (const task of tasks) {
      tbody.append(el('tr', { class: 'clickable', tabindex: '0', role: 'button',
        'aria-label': T.tasksDetail,
        onclick: () => openTaskDrawer(task),
        onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openTaskDrawer(task); } } },
        el('td', {}, el('span', { class: 'chip', text: task.kind }), el('span', { class: 'faint small', text: ` ${task.taskId.slice(0, 8)}…` })),
        el('td', { class: 'mono', text: (task.ownerKid || task.keyId || T.dash).slice(0, 12) }),
        el('td', { class: 'mono', text: fmtTimeShort(task.createdAt) }),
        durationCell(task),
        el('td', {}, taskBadge(task.status)),
        el('td', {}, task.status === 'running'
          ? el('button', { class: 'inline-btn', text: T.tasksCancel, onclick: (e) => { e.stopPropagation(); cancelTask(task); } })
          : null),
      ));
    }
    tableWrap.append(el('table', {}, el('thead', {}, headerRow()), tbody));
    renderMore();
    restartTicker();
  }

  function renderMore() {
    clear(moreBar);
    if (tab !== 'history') return;
    if (cursor == null && loaded) {
      moreBar.append(el('span', { class: 'small faint', text: '已加载全部历史' }));
      return;
    }
    if (loading) { moreBar.append(el('span', { class: 'small muted', text: T.tasksLoadingMore })); return; }
    moreBar.append(el('button', { onclick: () => loadPage(true), text: T.tasksLoadMore }));
  }

  // 实时计时器：运行中 Tab 每秒刷新 data-duration-task 单元格
  function restartTicker() {
    if (ticker) { clearInterval(ticker); ticker = null; }
    if (tab !== 'running') return;
    ticker = setInterval(() => {
      const now = Math.floor(Date.now() / 1000);
      for (const task of tasks) {
        if (task.status !== 'running') continue;
        const cell = tableWrap.querySelector(`[data-duration-task="${task.taskId}"]`);
        if (cell) {
          const base = task.startedAt || task.createdAt;
          cell.textContent = fmtDuration(Math.max(0, now - base));
        }
      }
    }, 1000);
  }

  async function cancelTask(task) {
    try {
      await withWriteLock(`cancel:${task.taskId}`, () => api.cancelTask(task.taskId));
      toast(T.tasksCancelDone, 'ok');
      // 刷新当前页（取消 ≤1s 检查点生效）
      clearTimeout(reloadTimer);
      reloadTimer = setTimeout(() => loadPage(false), 1200);
    } catch (err) {
      if (err.name === 'AbortError') return;
      toast(`${T.loadError}: ${err.message}`, 'err', 6000);
    }
  }

  // ---- 详情抽屉：输出 sinceSeq 轮询 1.5s + 时间轴 ----
  function openTaskDrawer(task) {
    stopOutput?.();
    let outputTimer = null;
    let lastSeq = null; // 首轮读取尾部，后续只拉新行
    let closed = false;
    const outputBox = el('div', { class: 'output-box', 'aria-label': T.tasksDetailOutput, text: T.loading });
    const timelineList = el('ul', { class: 'timeline' });
    const metaPairs = [
      ['taskId', el('span', { class: 'mono', text: task.taskId })],
      [T.tasksColStatus, taskBadge(task.status)],
      [T.tasksDetailOwner, el('span', { class: 'mono', text: task.ownerKid || T.dash })],
      [T.tasksDetailKey, el('span', { class: 'mono', text: task.keyId || T.dash })],
      [T.tasksColCreated, el('span', { class: 'mono', text: fmtTime(task.createdAt) })],
      ['startedAt', el('span', { class: 'mono', text: task.startedAt ? fmtTime(task.startedAt) : T.dash })],
      ['finishedAt', el('span', { class: 'mono', text: task.finishedAt ? fmtTime(task.finishedAt) : T.dash })],
      task.exitCode != null ? [T.tasksDetailExit, el('span', { class: 'mono', text: String(task.exitCode) })] : null,
      task.error ? [T.tasksDetailError, el('span', { class: 'mono', text: task.error })] : null,
      task.interruptedReason ? [T.tasksDetailInterruptedReason, el('span', { text: task.interruptedReason })] : null,
    ].filter(Boolean);
    const metaRows = el('dl', {}, ...metaPairs.flatMap(([k, v]) => [el('dt', { text: k }), el('dd', {}, v)]));

    // 时间轴
    timelineList.append(li(fmtTime(task.createdAt), '创建'));
    if (task.startedAt) timelineList.append(li(fmtTime(task.startedAt), '开始执行'));
    if (task.finishedAt) {
      const label = task.status === 'interrupted' ? '被守护进程重启中断（结果未知）'
        : task.status === 'failed' ? '失败'
        : task.status === 'cancelled' ? '取消' : '完成';
      timelineList.append(li(fmtTime(task.finishedAt), label));
    }
    function li(time, label) { return el('li', {}, `${time} · ${label}`); }

    const { drawer } = openDrawer(T.tasksDetail, [
      metaRows,
      task.status === 'running' ? el('div', { class: 'gap8' },
        el('button', { class: 'danger', text: T.tasksCancel, onclick: () => cancelTask(task) })) : null,
      el('h2', { text: T.tasksDetailOutput }),
      outputBox,
      el('h2', { text: T.tasksDetailTimeline }),
      timelineList,
    ]);

    // 输出轮询：sinceSeq 增量，1.5s；抽屉关闭即停
    let fetchedAll = false;
    async function pollOutput() {
      if (closed) return;
      try {
        const res = await api.taskOutput(task.taskId, lastSeq);
        if (closed) return;
        const lines = res.lines || [];
        if (lines.length) {
          if (lastSeq == null) { clear(outputBox); fetchedAll = true; }
          for (const l of lines) {
            if (lastSeq != null && l.seq <= lastSeq) continue;
            lastSeq = l.seq;
            const span = document.createElement('span');
            if (l.stream === 'stderr') span.className = 'stderr-line';
            span.textContent += `[${l.stream}] ${l.line}\n`;
            outputBox.append(span);
          }
          while (outputBox.childElementCount > 2000) outputBox.firstElementChild.remove();
          outputBox.scrollTop = outputBox.scrollHeight;
        } else if (!fetchedAll) {
          clear(outputBox);
          outputBox.textContent = T.tasksDetailNoOutput;
          fetchedAll = true;
        }
      } catch { /* 轮询失败静默，下轮再试 */ }
      if (!closed && !task.finished) outputTimer = setTimeout(pollOutput, 1500);
    }
    // 终止时停止轮询：抽屉从 DOM 移除即停（MutationObserver 监听 body）
    const observer = new MutationObserver(() => {
      if (!document.body.contains(drawer)) {
        closed = true;
        if (outputTimer) clearTimeout(outputTimer);
        observer.disconnect();
      }
    });
    observer.observe(document.body, { childList: true, subtree: true });
    pollOutput();
    stopOutput = () => {
      closed = true;
      if (outputTimer) clearTimeout(outputTimer);
      observer.disconnect();
    };
  }

  renderTabs();
  await loadPage(false);
  return {
    unmount() {
      if (ticker) clearInterval(ticker);
      activePage?.abort();
      clearTimeout(reloadTimer);
      stopOutput?.();
    },
  };
}