// 文案集中（键名化）：所有界面文案的唯一出处，便于审阅与双语扩展。
export const T = {
  appName: 'LanHands 本机管理',
  connecting: '正在连接…',
  connLost: '与本机守护进程失去连接，正在重试…',
  connOk: '已连接',

  // 登录
  loginTitle: '本机管理登录',
  loginPasswordLabel: '管理口令',
  loginSubmit: '登录',
  loginFailed: '口令错误',
  loginLockedOut: (secs) => `尝试次数过多，${Math.ceil(secs / 60)} 分钟后解锁（${secs} 秒）`,
  loginWrongPassword: '口令错误',
  firstRunNote: '检测到首次启动：一次性口令已打印在 daemon 启动输出的终端里，请使用该口令登录。登录后请立即在「口令」页修改。',
  sessionExpired: '管理会话已过期，请重新登录',
  passwordChangedBanner: '本机口令已变更，请重新验证',
  reloginReturn: '验证后将回到当前页面',

  // 概览
  ovRunningTasks: '运行中任务',
  ovTrustedKeys: '信任密钥',
  ovExpiringSoon: (n) => `${n} 个 7 天内到期`,
  ovNoExpiring: '无即将到期',
  ovDenied24h: '24h 拒绝',
  ovAffectedTasks: '受影响任务',
  ovAffectedHint: '失效密钥名下未结束任务',
  ovRecentAudit: '最近审计',
  ovHeartbeat: '守护进程心跳',
  ovUptime: '运行时长',
  ovVersion: '版本',
  ovDevice: '设备',
  ovSchema: 'Schema',

  // 审计
  auditTitle: '审计事件',
  auditColTime: '时间',
  auditColSrc: '来源 IP',
  auditColKey: '密钥',
  auditColOp: '操作',
  auditColTarget: '目标',
  auditColOutcome: '结果',
  auditColDur: '耗时',
  auditRange15m: '15 分钟',
  auditRange1h: '1 小时',
  auditRange24h: '24 小时',
  auditRange7d: '7 天',
  auditRangeCustom: '自定义',
  auditRangeTooLong: '自定义范围不得超过 30 天',
  auditSrcIpPrefix: '来源 IP 前缀',
  auditKeyFilter: '密钥',
  auditOpFilter: '操作类型',
  auditOutcomeFilter: '结果',
  auditOutcomeAny: '全部',
  auditOutcomeOk: '成功',
  auditOutcomeDenied: '拒绝',
  auditOutcomeError: '错误',
  auditOnlyDangerous: '只看高危（denied/error）',
  auditLoadMore: '加载更多',
  auditLoadedCap: (n) => `已加载 ${n} 行，达到单次浏览上限 500 行。请收窄时间范围或使用导出功能。`,
  auditExportCsv: '导出 CSV',
  auditExportJson: '导出 JSON',
  auditEmptyFiltered: '该筛选条件下暂无审计事件。',
  auditEmptyShort: '近期暂无审计事件。',
  auditDetail: '事件详情',
  auditFieldEventId: '事件 ID',
  auditFieldOccured: '发生时间',
  auditFieldSrc: '来源 IP',
  auditFieldKey: '密钥 (kid)',
  auditFieldOp: '操作',
  auditFieldTarget: '目标',
  auditFieldOutcome: '结果',
  auditFieldDeny: '拒绝原因',
  auditFieldDur: '耗时',
  auditNoKey: '（无密钥）',

  // 密钥
  keysTitle: '信任密钥',
  keysColAlias: '别名',
  keysColKid: 'kid',
  keysColScopes: '权限',
  keysColWorkspace: '工作区',
  keysColGrantedBy: '授予方',
  keysColIssued: '签发',
  keysColExpires: '过期',
  keysColStatus: '状态',
  keysColLastUsed: '最后使用',
  keysColUseCount: '使用次数',
  keysColOwnedTasks: '名下任务',
  keysWsAll: '全部工作区',
  keysStatusActive: '有效',
  keysStatusRevoked: '已吊销',
  keysStatusExpired: '已过期',
  keysExpiringSoon: (d) => `剩余约 ${d} 天`,
  keysNoScopes: '（无）',
  keysEmpty: '尚无受信密钥。在其他机器上生成配对码后，到「配对授权」页完成授权。',
  keysEmptyRevoked: '暂无有效密钥。',
  keysClickCopyKid: '点击复制完整 kid',
  keysCopied: '已复制到剪贴板',
  keysRevoke: '吊销',
  keysRevokeDrawerTitle: '吊销密钥确认',
  keysRevokeWarn: '将从本机移除该授权，本机立即拒绝其后续全部请求。若该密钥发起的任务仍在进行，任务会继续执行至完成。',
  keysRevokeAck: '我确认该密钥不再被我自己的其他设备使用',
  keysRevokeTypeHint: '请输入该密钥 kid 的前 4 位以确认：',
  keysRevokeMismatch: '输入与 kid 前 4 位不匹配',
  keysRevokeSubmit: (kid) => `吊销 ${kid.slice(0, 8)}…`,
  keysRevokeDone: '已吊销该密钥',
  keysRevokeAlready: '该密钥此前已被吊销（幂等）',
  keysRevokeOwnedNotice: (n) => `注意：该密钥名下仍有 ${n} 个未结束任务，吊销不会终止它们。`,
  keysDangerZoneTitle: '危险区',
  keysDangerBody: '紧急情况下可在本机终端执行以下命令吊销全部密钥（控制端设备上的密钥副本不受影响）：',
  keysDangerCmd: 'lanctl emergency-revoke-all --yes',
  keysDangerCopy: '复制命令',
  keysDangerNote: '本页面不提供该操作的执行按钮（产品裁决：紧急吊销仅 CLI）。',

  // 任务
  tasksTitle: '任务',
  tasksTabRunning: '运行中',
  tasksTabHistory: '历史',
  tasksColTool: '工具/种类',
  tasksColOwner: '发起方',
  tasksColDuration: '已运行时长',
  tasksColStatus: '状态',
  tasksColCreated: '创建时间',
  tasksStateQueued: '排队中',
  tasksStateRunning: '执行中',
  tasksStateCompleted: '完成',
  tasksStateFailed: '失败',
  tasksStateCancelled: '已取消',
  tasksStateInterrupted: '结果未知（守护进程重启）',
  tasksEmptyRunning: '当前没有运行中或排队的任务。',
  tasksEmptyHistory: '暂无历史任务。',
  tasksCancel: '取消任务',
  tasksCancelDone: '已发送取消请求',
  tasksDetail: '任务详情',
  tasksDetailOwner: '归属 kid',
  tasksDetailKey: '提交 key',
  tasksDetailExit: '退出码',
  tasksDetailError: '错误信息',
  tasksDetailInterruptedReason: '中断原因',
  tasksDetailOutput: '输出（实时）',
  tasksDetailTimeline: '时间轴',
  tasksDetailNoOutput: '（无输出）',
  tasksLoadingMore: '加载中…',
  tasksLoadMore: '加载更多历史',

  // 配对
  pairTitle: '授权其他机器控制本机',
  pairStep1: '第 1 步：粘贴控制端生成的一次性配对码',
  pairCodeLabel: '配对码',
  pairPreviewBtn: '预览授权内容',
  pairStep2: '第 2 步：核对后确认授权',
  pairPreviewNote: '预览不会生效。只有点击下方「确认授权」才会把对方加入受信密钥。',
  pairGrantBy: '授予方',
  pairPublicKey: '对方公钥',
  pairScopes: '权限',
  pairWorkspace: '工作区',
  pairExpires: '过期时间',
  pairRemaining: (s) => `剩余 ${Math.floor(s / 60)} 分 ${s % 60} 秒`,
  pairConfirm: '确认授权',
  pairAlias: '给对方起个别名（可选）',
  pairDone: (alias) => `已授权${alias ? `「${alias}」` : ''}，对方可在密钥页看到。`,
  pairAgain: '再配对一个',

  // 口令
  pwTitle: '管理口令',
  pwOld: '当前口令',
  pwNew: '新口令',
  pwNew2: '确认新口令',
  pwSubmit: '修改口令',
  pwMinLen: (n) => `至少 ${n} 个字符，且不能为纯数字`,
  pwMismatch: '两次输入的新口令不一致',
  pwOk: '口令已修改；其他设备/页面的旧会话已全部失效，请用新口令重新登录',
  pwFail: '旧口令错误',

  // 通用
  retry: '重试',
  loading: '加载中…',
  loadError: '请求失败',
  close: '关闭',
  cancel: '取消',
  copy: '复制',
  never: '从未',
  dash: '—',
  confirm: '确认',
  detail: '详情',
  ops: '操作',
};

// errorCode → 产品文案映射（CONTRACT.md §11 全枚举 + 兜底）。
// 三类：凭证类 / 权限类 / 系统类。unknown_key 与 bad_signature 合并显示
// 「请求被拒绝：密钥无效或已吊销」（防 kid 枚举探测，契约 §6）。
// 注意：管理会话 token 的 401 也携带 unknown_key（gate 令牌缺失分支），
// 由 api.js 在 401 + 无管理口令语境下转会话过期处理（见 api.js handleAuthError）。
export function errorCodeText(code, rawMessage) {
  if (!code) return { text: '请求被拒绝', detail: rawMessage || '' };
  // 凭证类
  if (code === 'unknown_key' || code === 'bad_signature') {
    return { text: '请求被拒绝：密钥无效或已吊销', detail: rawMessage || '' };
  }
  if (code === 'revoked') return { text: '该密钥已被吊销', detail: rawMessage || '' };
  if (code === 'expired') return { text: '密钥已过期', detail: rawMessage || '' };
  if (code === 'password_changed') return { text: '本机口令已变更，请重新验证', detail: rawMessage || '' };
  // 权限类
  if (code.startsWith('missing_scope:')) {
    const scope = code.slice('missing_scope:'.length);
    return { text: `缺少 ${scope} 权限`, detail: rawMessage || '' };
  }
  if (code === 'path_outside_workspace') return { text: '路径超出授权工作区', detail: rawMessage || '' };
  if (code === 'binary_not_allowed' || code === 'interpreter_denied') {
    return { text: '解释器未授权', detail: rawMessage || '' };
  }
  if (code === 'size_exceeded') return { text: '超出大小限制', detail: rawMessage || '' };
  if (code === 'destructive_blocked') return { text: '危险命令已被本机策略阻止', detail: rawMessage || '' };
  if (code === 'origin_denied') {
    return { text: '请通过 http://127.0.0.1:8766 打开本页', detail: rawMessage || '' };
  }
  // 系统类
  if (code === 'busy') return { text: '系统正忙，请稍后再试', detail: rawMessage || '' };
  if (code === 'already_terminal') return { text: '任务已结束，无法操作', detail: rawMessage || '' };
  if (code === 'job_grace_expired') return { text: '任务宽限期已过，结果不再可查', detail: rawMessage || '' };
  if (code === 'rate_limited') return { text: '请求过于频繁，请稍后再试', detail: rawMessage || '' };
  if (code === 'locked_out') return { text: '尝试次数过多，暂时锁定', detail: rawMessage || '' };
  if (code === 'not_found') return { text: '对象不存在', detail: rawMessage || '' };
  if (code === 'unknown_kid') return { text: '密钥不存在', detail: rawMessage || '' };
  if (code === 'internal') return { text: '服务端内部错误', detail: rawMessage || '' };
  if (code === 'task_timeout') return { text: '任务执行超时', detail: rawMessage || '' };
  if (code === 'bad_request') return { text: '请求不合法', detail: rawMessage || '' };
  if (code === 'header_mismatch') return { text: '请求头不匹配', detail: rawMessage || '' };
  if (code === 'payload_too_large') return { text: '请求体过大', detail: rawMessage || '' };
  // 兜底
  return { text: `请求被拒绝：${code}`, detail: rawMessage || '' };
}