/* SSH MCP Gateway — embedded admin console (vanilla JS, no external dependencies) */
(function () {
  'use strict';

  /* ======================================================================
   * Theme (light / dark, persisted in localStorage)
   * ==================================================================== */

  const THEME_KEY = 'smg-theme';

  function currentTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function updateThemeButtons() {
    const dark = currentTheme() === 'dark';
    document.querySelectorAll('[data-theme-btn="side"]').forEach(function (b) {
      b.innerHTML = icon(dark ? 'sun' : 'moon', 16) + ' ' + (dark ? '浅色模式' : '深色模式');
    });
    document.querySelectorAll('[data-theme-btn="mobile"], [data-theme-btn="fab"]').forEach(function (b) {
      b.innerHTML = icon(dark ? 'sun' : 'moon', dark ? 20 : 18);
      b.setAttribute('aria-label', dark ? '切换到浅色模式' : '切换到深色模式');
      b.setAttribute('title', dark ? '切换到浅色模式' : '切换到深色模式');
    });
  }

  function applyTheme(theme, persist) {
    const dark = theme === 'dark';
    if (dark) document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', dark ? '#0c0f14' : '#f6f7f9');
    if (persist) { try { localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light'); } catch (e) { /* ignore */ } }
    updateThemeButtons();
  }

  function toggleTheme() {
    applyTheme(currentTheme() === 'dark' ? 'light' : 'dark', true);
  }

  (function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (e) { /* ignore */ }
    const prefersDark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    applyTheme((saved === 'dark' || saved === 'light') ? saved : (prefersDark ? 'dark' : 'light'), false);
    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      const onChange = function (ev) {
        let cur = null;
        try { cur = localStorage.getItem(THEME_KEY); } catch (e) { /* ignore */ }
        if (cur !== 'dark' && cur !== 'light') applyTheme(ev.matches ? 'dark' : 'light', false);
      };
      if (mq.addEventListener) mq.addEventListener('change', onChange);
    }
  })();

  /* ======================================================================
   * Constants & helpers
   * ==================================================================== */

  const ICONS = {
    overview: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    hosts: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><line x1="7" y1="7.5" x2="7.01" y2="7.5"/><line x1="7" y1="16.5" x2="7.01" y2="16.5"/>',
    env: '<path d="M12 3 3 7.5 12 12l9-4.5L12 3Z"/><path d="m3 12 9 4.5 9-4.5"/><path d="m3 16.5 9 4.5 9-4.5"/>',
    approval: '<path d="M12 3 4.5 6v5.5c0 4.4 3.1 7.7 7.5 9.5 4.4-1.8 7.5-5.1 7.5-9.5V6L12 3Z"/><path d="m9 12 2 2 4-4"/>',
    rules: '<path d="M12 3 4.5 6v5.5c0 4.4 3.1 7.7 7.5 9.5 4.4-1.8 7.5-5.1 7.5-9.5V6L12 3Z"/><path d="M12 8v4"/><path d="M12 15.5h.01"/>',
    audit: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"/><path d="M14 3v5h5"/><path d="M9 13h6"/><path d="M9 17h4"/>',
    settings: '<line x1="4" y1="6" x2="20" y2="6"/><circle cx="9" cy="6" r="2.2"/><line x1="4" y1="12" x2="20" y2="12"/><circle cx="15" cy="12" r="2.2"/><line x1="4" y1="18" x2="20" y2="18"/><circle cx="10" cy="18" r="2.2"/>',
    plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/>',
    play: '<polygon points="6 4 20 12 6 20 6 4"/>',
    terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
    edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
    trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
    x: '<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
    check: '<polyline points="4 12 9 17 20 6"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    search: '<circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
    menu: '<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/>',
    alert: '<path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
    clock: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/>',
    arrow: '<line x1="4" y1="12" x2="20" y2="12"/><polyline points="14 6 20 12 14 18"/>',
    key: '<circle cx="7.5" cy="15.5" r="4"/><path d="m10.5 12.5 8-8"/><path d="m15 8 3 3"/><path d="m18 5 2 2"/>',
    lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
    info: '<circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
    shield: '<path d="M12 3 4.5 6v5.5c0 4.4 3.1 7.7 7.5 9.5 4.4-1.8 7.5-5.1 7.5-9.5V6L12 3Z"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><line x1="7" y1="7.5" x2="7.01" y2="7.5"/><line x1="7" y1="16.5" x2="7.01" y2="16.5"/>',
    database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    plug: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a6 6 0 0 1-12 0V8Z"/>',
    filter: '<polygon points="22 3 2 3 10 12.5 10 19 14 21 14 12.5 22 3"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/>',
    zap: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    chevron: '<polyline points="9 6 15 12 9 18"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/>'
  };

  function icon(name, size) {
    const s = size || 18;
    return '<svg class="ico" width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || '') + '</svg>';
  }

  const BRAND_MARK = '<span class="brand-mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="7" cy="7" r="2.4" fill="#fff"/><circle cx="17" cy="7" r="2.4" fill="#fff" fill-opacity=".7"/><circle cx="12" cy="17" r="2.4" fill="#fff" fill-opacity=".88"/><path d="M8.8 8.6 10.8 15.2M15.2 8.6 13.2 15.2M9.4 7h5.2" stroke="#fff" stroke-width="1.5" stroke-linecap="round" opacity=".85"/></svg></span>';

  const HOST_STATES = {
    online: { label: '在线', cls: 'success' },
    degraded: { label: '保活异常', cls: 'warn' },
    connecting: { label: '连接中', cls: 'info' },
    reconnecting: { label: '重连中', cls: 'warn' },
    offline: { label: '离线', cls: 'danger' },
    disconnected: { label: '未连接', cls: 'neutral' },
    disabled: { label: '已停用', cls: 'neutral' }
  };

  const DB_STATES = {
    online: { label: '在线', cls: 'success' },
    degraded: { label: '保活异常', cls: 'warn' },
    connecting: { label: '连接中', cls: 'info' },
    reconnecting: { label: '重连中', cls: 'warn' },
    offline: { label: '离线', cls: 'danger' },
    disconnected: { label: '未连接', cls: 'neutral' },
    disabled: { label: '已停用', cls: 'neutral' }
  };

  const APPROVAL_STATUS = {
    pending: { label: '待审批', cls: 'warn' },
    approving: { label: '执行中', cls: 'info' },
    approved: { label: '已批准并执行', cls: 'success' },
    failed: { label: '执行失败', cls: 'danger' },
    rejected: { label: '已拒绝', cls: 'danger' },
    expired: { label: '超时自动拒绝', cls: 'neutral' }
  };

  const CATEGORY_LABELS = { ssh: 'SSH', db: '数据库', approval: '审批', policy: '策略', mcp: 'MCP', config: '配置', auth: '认证', security: '安全', system: '系统' };
  const ACTION_LABELS = {
    alert: '规则告警（放行）',
    exec: '执行命令', connect: '建立连接', disconnect: '断开连接', disconnected: '连接失效', reconnect: '重新连接', keepalive: '保活探测', test: '测试连接', host_key: '主机密钥',
    'tools/call': 'MCP 工具调用', requested: '发起审批申请', approved: '批准并执行', rejected: '拒绝审批', expired: '超时自动拒绝', blocked: '拦截危险命令',
    login: '管理员登录', logout: '退出登录', 'password.change': '修改密码', 'password.changed': '修改密码',
    'environment.created': '创建环境', 'environment.updated': '更新环境', 'environment.deleted': '删除环境', 'environment_policy.updated': '更新环境策略档位',
    'datasource.created': '新增数据源', 'datasource.updated': '更新数据源', 'datasource.deleted': '删除数据源',
    'host.created': '新增主机', 'host.updated': '更新主机', 'host.deleted': '删除主机',
    'rule.created': '新增自定义规则', 'rule.updated': '更新自定义规则', 'rule.deleted': '删除自定义规则', 'rule.builtin_toggled': '启停内置规则',
    'settings.updated': '更新系统设置', 'update.checked': '检查更新', 'update.available': '发现新版本', 'update.installed': '安装更新', 'update.install_failed': '安装更新失败', 'update.check_failed': '检查更新失败', 'update.settings_updated': '更新自动检查设置', 'update.restart_scheduled': '重启应用更新', 'update.restart_deferred': '延后到下次启动更新', 'mcp_token.created': '新建 MCP 令牌', 'mcp_token.updated': '更新 MCP 令牌', 'mcp_token.rotated': '轮换 MCP 令牌', 'mcp_token.deleted': '删除 MCP 令牌', 'command_preset.created': '新增命令预设', 'command_preset.updated': '更新命令预设', 'command_preset.deleted': '删除命令预设', 'mcp.unauthorized': '未授权访问 MCP', 'mcp.ip_blocked': '拦截局域网 MCP 访问', 'lan.updated': '更新局域网访问设置', 'audit.pruned': '清理审计日志', 'audit.exported': '导出审计日志'
  };

  const TOKEN_STATUS = {
    active: { label: '生效中', cls: 'success' },
    disabled: { label: '已停用', cls: 'neutral' },
    expired: { label: '已过期', cls: 'danger' }
  };

  const POLICY_TIERS = {
    strict: { label: '严格', cls: 'danger', desc: '全部内置规则按基线动作执行（生产默认）', short: '全部内置规则按基线动作执行' },
    standard: { label: '标准', cls: 'warn', desc: '确定性入侵类保持阻止；容器逃逸、文件共享域名、关闭审计等降级为人工审批（测试/预发）', short: '入侵类保持阻止，部分规则降为人工审批' },
    relaxed: { label: '宽松', cls: 'info', desc: '仅保留不可逆主机破坏红线与反向 Shell 拦截，其余降级为仅告警（开发/本地）', short: '仅保留红线拦截，其余规则降为仅告警' },
    observe: { label: '仅观察', cls: 'neutral', desc: '全部规则仅记录告警，不阻断也不进入审批（新规则试运行）', short: '全部规则仅记录告警，不阻断也不审批' }
  };

  function policyTierBadge(tier) {
    const item = POLICY_TIERS[tier] || { label: tier || '—', cls: 'neutral' };
    return '<span class="badge ' + item.cls + '">' + esc(item.label) + '</span>';
  }

  const SCOPE_META = {
    'ssh': { label: 'SSH', cls: 'scope-ssh' },
    'db:read': { label: '数据库只读', cls: 'scope-db-read' },
    'db:write': { label: '数据库写入', cls: 'scope-db-write' }
  };

  function scopeBadges(scopes) {
    const list = Array.isArray(scopes) ? scopes : [];
    if (!list.length) return '';
    return '<span class="scope-badges">' + list.map(function (sc) {
      const m = SCOPE_META[sc] || { label: sc, cls: '' };
      return '<span class="scope-badge ' + m.cls + '">' + esc(m.label) + '</span>';
    }).join('') + '</span>';
  }

  function pageSlice(all, page, size) {
    const pageCount = Math.max(1, Math.ceil(all.length / size));
    const p = Math.min(Math.max(0, page || 0), pageCount - 1);
    return { page: p, pageCount: pageCount, items: all.slice(p * size, (p + 1) * size) };
  }

  function pagerHtml(o) {
    const pageCount = Math.max(1, o.pageCount || 1);
    if (!o.always && pageCount <= 1) return '';
    return '<div class="pagination"><span class="page-info">' + o.info + '</span><div class="page-btns">' +
      '<button class="btn btn-sm" type="button" data-action="' + o.action + '"' + (o.tab ? ' data-tab="' + o.tab + '"' : '') + ' data-dir="prev"' + (o.page <= 0 ? ' disabled' : '') + '>上一页</button>' +
      '<button class="btn btn-sm" type="button" data-action="' + o.action + '"' + (o.tab ? ' data-tab="' + o.tab + '"' : '') + ' data-dir="next"' + (o.page >= pageCount - 1 ? ' disabled' : '') + '>下一页</button>' +
      '</div></div>';
  }

  const CATEGORY_ICON = { ssh: 'terminal', db: 'database', approval: 'approval', policy: 'shield', mcp: 'zap', config: 'settings', auth: 'lock', security: 'alert', system: 'info' };

  const state = {
    authenticated: false,
    route: 'overview',
    modalOpen: false,
    modalOnClose: null,
    environments: [],
    hosts: [],
    datasources: [],
    datasourceFilters: { q: '', env: '', type: '', state: 'all' },
    dsMoreOpen: false,
    policyCollapsed: true,
    mcpTab: 'connect',
    lanAccess: null,
    ruleTab: 'builtin',
    ruleTestKind: 'command',
    ruleTestEnv: '',
    rulePage: { builtin: 0, sql: 0, custom: 0 },
    rulePageSize: 8,
    hostPage: 0,
    dsPage: 0,
    auditMoreOpen: false,
    overview: null,
    overviewEnv: '',
    actionBusy: 0,
    refreshBusy: 0,
    rules: null,
    commandPresets: null,
    presetFilter: { q: '', category: '' },
    settings: null,
    tokens: null,
    update: null,
    updatePollTimer: null,
    approvals: { filter: 'pending', items: [], total: 0, pending_count: 0, limit: 30, offset: 0, loaded: false },
    lastPendingCount: null,
    hostFilters: { q: '', env: '', status: '' },
    auditFilters: { q: '', category: '', status: '', level: '', environment_id: '', since: 'all' },
    audit: { items: [], total: 0, limit: 25, offset: 0, loaded: false, environments: [] },
    pendingAuditOpen: null,
    loading: false,
    loadError: null,
    pageRoute: null,
    pageRendered: null,
    pageError: null,
    pollTimer: null,
    tickTimer: null,
    expireTimer: null
  };

  function esc(v) {
    return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function shortText(s, n) {
    s = String(s === null || s === undefined ? '' : s);
    return s.length > n ? s.slice(0, n) + '…' : s;
  }

  // Trim leading / trailing whitespace from user-entered values so copy-paste
  // accidents (e.g. a trailing space in a username or password) don't cause
  // confusing auth / connection failures.
  function trimText(v) {
    return String(v === null || v === undefined ? '' : v).trim();
  }

  function trimFieldEl(el) {
    if (!el || (el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA')) return;
    const type = (el.type || '').toLowerCase();
    if (type === 'checkbox' || type === 'radio' || type === 'hidden' || type === 'file' || type === 'submit' || type === 'button') return;
    if (typeof el.value !== 'string') return;
    const trimmed = el.value.trim();
    if (el.value !== trimmed) el.value = trimmed;
  }

  function trimFormFields(form) {
    if (!form) return;
    form.querySelectorAll('input, textarea').forEach(trimFieldEl);
  }

  function flatErrorText(msg) {
    return String(msg === null || msg === undefined ? '' : msg).replace(/\s+/g, ' ').trim();
  }

  function connErrorButton(msg, title) {
    const full = String(msg === null || msg === undefined ? '' : msg).trim();
    if (!full) return '';
    const flat = flatErrorText(full);
    return '<button class="conn-err" type="button" data-action="show-conn-error" data-msg="' + esc(full) + '"' +
      (title ? ' data-title="' + esc(title) + '"' : '') +
      ' title="' + esc(flat) + '">' + icon('alert', 12) + '<span>' + esc(flat) + '</span></button>';
  }

  function openConnErrorModal(msg, title) {
    const full = String(msg === null || msg === undefined ? '' : msg).trim() || '未知错误';
    openModal({
      title: title || '连接错误详情',
      size: 'modal-sm',
      noAutoFocus: true,
      body: '<div class="conn-error-detail">' + icon('alert', 16) + '<div class="conn-error-text">' + esc(full) + '</div></div>' +
        '<div class="hint" style="margin-top:10px">以上为该主机 / 数据源最近一次连接失败时记录的错误信息。</div>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>关闭</button>' +
        '<button class="btn btn-soft" type="button" data-action="copy-text" data-copy="' + esc(full) + '">' + icon('copy', 14) + ' 复制错误信息</button>'
    });
  }

  function statusBadge(st) {
    const map = { success: ['success', '成功'], error: ['danger', '失败'], denied: ['danger', '已拒绝'], pending: ['warn', '待处理'], alerted: ['warn', '已告警'] };
    const item = map[st] || ['neutral', st || '—'];
    return '<span class="badge ' + item[0] + '"><span class="dot"></span>' + esc(item[1]) + '</span>';
  }

  function hostStatusBadge(st) {
    const item = HOST_STATES[st] || { label: st || '未知', cls: 'neutral' };
    return '<span class="badge ' + item.cls + '"><span class="dot"></span>' + esc(item.label) + '</span>';
  }

  function approvalBadge(st) {
    const item = APPROVAL_STATUS[st] || { label: st || '未知', cls: 'neutral' };
    return '<span class="badge ' + item.cls + '"><span class="dot"></span>' + esc(item.label) + '</span>';
  }

  function severityBadge(sev) {
    const map = { critical: ['danger', '严重'], high: ['warn', '高危'], medium: ['info', '中危'], low: ['neutral', '低危'] };
    const item = map[sev] || ['neutral', sev || '—'];
    return '<span class="badge ' + item[0] + '">' + item[1] + '</span>';
  }

  function actionText(action) {
    if (action === 'block') return '直接阻止';
    if (action === 'alert') return '仅告警';
    return '人工审批';
  }

  function actionBadge(action) {
    const cls = action === 'block' ? 'danger' : (action === 'alert' ? 'info' : 'purple');
    return '<span class="badge ' + cls + '">' + actionText(action) + '</span>';
  }

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }

  function fmtFull(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }

  function timeAgo(iso) {
    if (!iso) return '—';
    const t = new Date(iso).getTime();
    if (isNaN(t)) return '—';
    const diff = Math.max(0, Date.now() - t);
    if (diff < 5000) return '刚刚';
    if (diff < 60000) return Math.floor(diff / 1000) + ' 秒前';
    if (diff < 3600000) return Math.floor(diff / 60000) + ' 分钟前';
    if (diff < 86400000) return Math.floor(diff / 3600000) + ' 小时前';
    return Math.floor(diff / 86400000) + ' 天前';
  }

  function fmtDuration(ms) {
    if (ms === null || ms === undefined) return '—';
    if (ms < 1000) return ms + ' ms';
    if (ms < 60000) return (ms / 1000).toFixed(1) + ' s';
    const m = Math.floor(ms / 60000);
    const s = Math.floor((ms % 60000) / 1000);
    return m + ' 分 ' + s + ' 秒';
  }

  function fmtUptime(sec) {
    if (sec === null || sec === undefined) return '—';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + ' 天 ' + h + ' 小时';
    if (h > 0) return h + ' 小时 ' + m + ' 分钟';
    return m + ' 分钟';
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB';
  }

  function actionLabel(a) { return ACTION_LABELS[a] || a || '事件'; }
  function categoryLabel(c) { return CATEGORY_LABELS[c] || c || '—'; }
  function fmtTarget(log) {
    const env = log.environment_name || '';
    const target = log.host_name || log.datasource_name || '';
    if (env && target) return env + ' / ' + target;
    return target || env || '—';
  }

  function opts(map, selected) {
    return Object.keys(map).map(function (k) {
      return '<option value="' + esc(k) + '"' + (String(selected) === String(k) ? ' selected' : '') + '>' + esc(map[k]) + '</option>';
    }).join('');
  }

  /* ======================================================================
   * API wrapper
   * ==================================================================== */

  class ApiError extends Error {
    constructor(message, status, code) {
      super(message);
      this.status = status || 0;
      this.code = code || 'error';
    }
  }

  async function api(path, options) {
    const opts = Object.assign({ credentials: 'same-origin', headers: {} }, options || {});
    opts.headers = Object.assign({}, opts.headers || {});
    if (opts.body !== undefined && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch('/api' + path, opts);
    } catch (e) {
      throw new ApiError('无法连接网关服务，请确认服务正在运行', 0, 'network_error');
    }
    let data = null;
    const text = await res.text();
    if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
    if (res.status === 401 && path !== '/auth/login' && path !== '/auth/me') {
      state.authenticated = false;
      stopPolling();
      renderLogin((data && data.error && data.error.message) || '会话已过期，请重新登录');
      throw new ApiError((data && data.error && data.error.message) || '未登录或会话已过期', 401, 'unauthorized');
    }
    if (!res.ok) {
      const msg = (data && data.error && data.error.message) || ('请求失败（HTTP ' + res.status + '）');
      throw new ApiError(msg, res.status, (data && data.error && data.error.code) || 'error');
    }
    return data;
  }

  /** Best-effort GET used for auxiliary data that should never block a page. */
  function optionalApi(path) {
    return api(path).catch(function (err) {
      if (err && err.status === 401) throw err;
      return null;
    });
  }

  /* ======================================================================
   * Toast / modal / confirm
   * ==================================================================== */

  function toast(message, type) {
    const kind = type || 'info';
    const root = document.getElementById('toast-root');
    if (!root) return;
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    const ic = kind === 'success' ? 'check' : kind === 'error' ? 'alert' : kind === 'warning' ? 'alert' : 'info';
    el.innerHTML = '<span class="toast-icon">' + icon(ic, 16) + '</span><span>' + esc(message) + '</span>';
    root.appendChild(el);
    setTimeout(function () {
      el.classList.add('leaving');
      setTimeout(function () { el.remove(); }, 230);
    }, 3800);
  }

  function setBtnLoading(btn, loading, loadingText) {
    if (!btn) return;
    if (loading) {
      if (!btn.dataset.origHtml) btn.dataset.origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = '<span class="btn-spinner"></span>' + esc(loadingText || '处理中…');
    } else {
      btn.disabled = false;
      if (btn.dataset.origHtml) {
        btn.innerHTML = btn.dataset.origHtml;
        delete btn.dataset.origHtml;
      }
    }
  }

  function iconLoading(btn, loading) {
    if (!btn) return;
    btn.classList.toggle('is-loading', !!loading);
    btn.disabled = !!loading;
  }

  function showFormError(form, message) {
    if (!form) return;
    const el = form.querySelector('.form-error');
    if (el) {
      el.innerHTML = icon('alert', 15) + '<span>' + esc(message) + '</span>';
      el.classList.remove('hidden');
    } else {
      toast(message, 'error');
    }
  }

  function clearFormError(form) {
    if (!form) return;
    const el = form.querySelector('.form-error');
    if (el) { el.classList.add('hidden'); el.innerHTML = ''; }
  }

  function openModal(opts) {
    state.modalOpen = true;
    state.modalOnClose = null;
    const root = document.getElementById('modal-root');
    root.innerHTML =
      '<div class="modal-backdrop" data-modal-backdrop>' +
        '<div class="modal ' + (opts.size || '') + '" role="dialog" aria-modal="true" aria-label="' + esc(opts.title || '对话框') + '">' +
          '<div class="modal-head"><div><h3>' + esc(opts.title || '') + '</h3>' + (opts.subtitle ? '<p>' + esc(opts.subtitle) + '</p>' : '') + '</div>' +
            '<button class="icon-btn" type="button" data-modal-close aria-label="关闭">' + icon('x', 18) + '</button></div>' +
          '<div class="modal-body">' + (opts.body || '') + '</div>' +
          (opts.footer ? '<div class="modal-foot">' + opts.footer + '</div>' : '') +
        '</div>' +
      '</div>';
    document.body.classList.add('modal-open');
    const backdrop = root.querySelector('[data-modal-backdrop]');
    backdrop.addEventListener('mousedown', function (e) { if (e.target === e.currentTarget) closeModal(); });
    root.querySelectorAll('[data-modal-close]').forEach(function (b) { b.addEventListener('click', closeModal); });
    if (typeof opts.onMount === 'function') opts.onMount(root);
    const first = root.querySelector('.modal-body input:not([type=hidden]):not([type=checkbox]):not([type=radio]), .modal-body textarea, .modal-body select');
    if (first && !opts.noAutoFocus) setTimeout(function () { try { first.focus(); } catch (e) { /* ignore */ } }, 40);
  }

  function closeModal() {
    const root = document.getElementById('modal-root');
    if (!root) return;
    root.innerHTML = '';
    state.modalOpen = false;
    const cb = state.modalOnClose;
    state.modalOnClose = null;
    if (!document.getElementById('drawer-root').innerHTML) document.body.classList.remove('modal-open');
    if (cb) setTimeout(cb, 0);
  }

  function openConfirm(cfg) {
    const confirmCls = cfg.danger ? 'btn-danger-solid' : 'btn-primary';
    const body = '<p class="confirm-text">' + cfg.message + '</p>' + (cfg.body || '') + '<div class="form-error hidden" id="confirm-error"></div>';
    openModal({
      title: cfg.title,
      size: 'modal-sm',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button>' +
        '<button class="btn ' + confirmCls + '" type="button" id="confirm-dialog-btn">' + esc(cfg.confirmLabel || '确认') + '</button>',
      onMount: function (root) {
        const btn = root.querySelector('#confirm-dialog-btn');
        btn.addEventListener('click', async function () {
          setBtnLoading(btn, true, '处理中…');
          try {
            await cfg.onConfirm();
            closeModal();
            if (cfg.refresh) await refreshRoute(true);
            if (typeof cfg.onDone === 'function') await cfg.onDone();
          } catch (err) {
            if (err && err.status === 401) return;
            setBtnLoading(btn, false);
            const el = document.getElementById('confirm-error');
            if (el) {
              el.innerHTML = icon('alert', 15) + '<span>' + esc(err.message || '操作失败') + '</span>';
              el.classList.remove('hidden');
            } else {
              toast(err.message || '操作失败', 'error');
            }
          }
        });
      }
    });
  }

  /* ======================================================================
   * Login
   * ==================================================================== */

  async function checkAuth() {
    try {
      const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
      return res.ok;
    } catch (e) {
      return false;
    }
  }

  function renderLogin(errorMessage) {
    stopPolling();
    closeModal();
    closeDrawer();
    state.authenticated = false;
    const app = document.getElementById('app');
    app.innerHTML =
      '<button class="theme-fab" type="button" data-action="toggle-theme" data-theme-btn="fab" aria-label="切换明暗主题"></button>' +
      '<div class="login">' +
        '<section class="login-panel">' +
          '<div class="login-card">' +
            '<div class="login-brand">' + BRAND_MARK + '<div><div class="login-brand-name">SSH MCP Gateway</div><div class="login-brand-sub">Control Plane</div></div></div>' +
            '<h2>管理员登录</h2>' +
            '<p class="login-lead">SSH 主机、数据库与审批策略管理控制台</p>' +
            '<form data-form="login" id="login-form" autocomplete="off" novalidate>' +
              '<div class="field"><label for="login-password">管理员密码</label>' +
                '<div class="input-affix">' + icon('lock', 17) + '<input class="input" id="login-password" name="password" type="password" placeholder="输入管理员密码" autocomplete="current-password" /></div>' +
              '</div>' +
              '<button class="btn btn-primary btn-block" type="submit"><span class="btn-label">进入控制台</span></button>' +
              '<div class="login-error' + (errorMessage ? '' : ' hidden') + '" id="login-error">' + (errorMessage ? icon('alert', 16) + '<span>' + esc(errorMessage) + '</span>' : '') + '</div>' +
            '</form>' +

          '</div>' +
        '</section>' +
      '</div>';
    updateThemeButtons();
    const input = document.getElementById('login-password');
    if (input) setTimeout(function () { try { input.focus(); } catch (e) { /* ignore */ } }, 50);
  }

  function showLoginError(message) {
    const el = document.getElementById('login-error');
    if (!el) { toast(message, 'error'); return; }
    el.innerHTML = icon('alert', 16) + '<span>' + esc(message) + '</span>';
    el.classList.remove('hidden');
  }

  async function handleLogin(form) {
    const input = form.querySelector('input[name=password]');
    const btn = form.querySelector('button[type=submit]');
    const pw = trimText(input ? input.value : '');
    if (input && input.value !== pw) input.value = pw;
    if (!pw) { showLoginError('请输入管理员密码'); if (input) input.focus(); return; }
    setBtnLoading(btn, true, '验证中…');
    try {
      await api('/auth/login', { method: 'POST', body: { password: pw } });
      await enterApp();
    } catch (err) {
      setBtnLoading(btn, false);
      showLoginError(err.message || '登录失败');
      if (input) { input.focus(); input.select(); }
    }
  }

  /* ======================================================================
   * Shell & navigation
   * ==================================================================== */

  function navLink(route, label, iconName, badgeId) {
    return '<a class="nav-link" href="#/' + route + '" data-route="' + route + '">' + icon(iconName, 18) + '<span>' + label + '</span>' +
      (badgeId ? '<span class="nav-badge hidden" id="' + badgeId + '">0</span>' : '') + '</a>';
  }

  function renderShell() {
    document.getElementById('app').innerHTML =
      '<div class="shell">' +
        '<aside class="sidebar" id="sidebar">' +
          '<div class="brand">' + BRAND_MARK + '<div><div class="brand-name">SSH MCP Gateway</div><div class="brand-sub">Control Plane</div></div></div>' +
          '<nav class="nav">' +
            navLink('overview', '总览', 'overview') +
            navLink('hosts', '主机', 'hosts') +
            navLink('datasources', '数据库', 'database') +
            navLink('environments', '环境', 'env') +
            '<div class="nav-sep">策略与治理</div>' +
            navLink('approvals', '审批中心', 'approval', 'nav-approval-badge') +
            navLink('rules', '拦截规则', 'rules') +
            navLink('audit', '审计日志', 'audit') +
            '<div class="nav-sep">接入与系统</div>' +
            navLink('mcp', 'MCP 接入', 'plug') +
            navLink('settings', '设置', 'settings') +
          '</nav>' +
          '<div class="sidebar-foot">' +
            '<div class="side-status"><span class="status-dot online"></span><b>Gateway 运行中</b></div>' +
            '<button class="side-theme" type="button" data-action="toggle-theme" data-theme-btn="side">' + icon(currentTheme() === 'dark' ? 'sun' : 'moon', 16) + ' ' + (currentTheme() === 'dark' ? '浅色模式' : '深色模式') + '</button>' +
            '<button class="side-logout" type="button" data-action="logout">' + icon('logout', 16) + ' 退出登录</button>' +
          '</div>' +
        '</aside>' +
        '<div class="nav-backdrop" id="nav-backdrop" data-action="close-nav"></div>' +
        '<div class="main">' +
          '<header class="mobile-top"><button class="icon-btn" type="button" data-action="toggle-nav" aria-label="打开菜单">' + icon('menu', 20) + '</button><span class="brand-name">SSH MCP Gateway</span><button class="icon-btn" type="button" data-action="toggle-theme" data-theme-btn="mobile" aria-label="切换明暗主题">' + icon(currentTheme() === 'dark' ? 'sun' : 'moon', 20) + '</button><span class="status-dot online"></span></header>' +
          '<div id="page"></div>' +
        '</div>' +
      '</div>';
  }

  function updateActiveNav() {
    document.querySelectorAll('.nav-link[data-route]').forEach(function (a) {
      a.classList.toggle('active', a.dataset.route === state.route);
    });
  }

  function updatePendingBadge(count) {
    const c = Number(count || 0);
    const badge = document.getElementById('nav-approval-badge');
    if (!badge) return;
    if (c > 0) {
      badge.textContent = c > 99 ? '99+' : String(c);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }

  function closeMobileNav() {
    const sb = document.getElementById('sidebar');
    const bd = document.getElementById('nav-backdrop');
    if (sb) sb.classList.remove('open');
    if (bd) bd.classList.remove('show');
  }

  function parseRoute() {
    const raw = (location.hash || '#/overview').replace(/^#\/?/, '');
    const parts = raw.split('?');
    const route = parts[0] || 'overview';
    const params = new URLSearchParams(parts[1] || '');
    const known = ['overview', 'hosts', 'datasources', 'environments', 'approvals', 'rules', 'audit', 'mcp', 'settings'];
    return { route: known.indexOf(route) >= 0 ? route : 'overview', params: params };
  }

  function isTyping() {
    const el = document.activeElement;
    if (!el || !el.tagName) return false;
    if (!el.closest || !el.closest('#page')) return false;
    const tag = el.tagName;
    if (tag === 'TEXTAREA') return true;
    if (tag === 'INPUT') return ['checkbox', 'radio', 'button', 'submit', 'file'].indexOf((el.type || '').toLowerCase()) < 0;
    if (tag === 'SELECT') return true;
    return false;
  }

  function canAutoRender() {
    return !state.modalOpen && !isTyping();
  }

  function loadingHtml() {
    return '<div class="page-loading"><div class="spinner"></div><span>加载中…</span></div>';
  }

  function errorHtml(message) {
    return '<div class="page-error"><div class="empty-ico">' + icon('alert', 26) + '</div><b>加载失败</b><p>' + esc(message) + '</p>' + retryBtn() + '</div>';
  }

  /* ======================================================================
   * DOM morphing — patch the existing DOM in place on refresh
   * instead of replacing innerHTML, so periodic refreshes don't flicker,
   * replay entrance animations, jump scroll or drop focus / hover state.
   * ==================================================================== */

  function morphKey(node) {
    if (node && node.nodeType === 1) return node.getAttribute('data-key') || null;
    return null;
  }

  function syncAttr(oldEl, newEl) {
    const tag = oldEl.tagName;
    const attrs = newEl.attributes;
    for (let i = 0; i < attrs.length; i++) {
      const name = attrs[i].name;
      const val = attrs[i].value;
      if (name === 'data-orig-html') continue;
      if (name === 'value' && (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT')) {
        // Do not fight the user while typing; sync only when the field is idle.
        if (document.activeElement !== oldEl && oldEl.value !== val) oldEl.value = val;
        continue;
      }
      if (oldEl.getAttribute(name) !== val) oldEl.setAttribute(name, val);
    }
    for (let i = oldEl.attributes.length - 1; i >= 0; i--) {
      const name = oldEl.attributes[i].name;
      if (name === 'data-orig-html') continue;
      if (tag === 'DETAILS' && name === 'open' && !newEl.hasAttribute('open')) continue;
      if (!newEl.hasAttribute(name)) oldEl.removeAttribute(name);
    }
    if (tag === 'INPUT') {
      const type = (newEl.getAttribute('type') || 'text').toLowerCase();
      if (type === 'checkbox' || type === 'radio') {
        const checked = newEl.hasAttribute('checked');
        if (oldEl.checked !== checked) oldEl.checked = checked;
      }
    } else if (tag === 'SELECT' && document.activeElement !== oldEl && newEl.options.length > 0) {
      const want = newEl.value;
      if (oldEl.value !== want && oldEl.options.length > 0) oldEl.value = want;
    }
  }

  function morphNode(oldNode, newNode) {
    if (oldNode.nodeType !== newNode.nodeType) {
      const repl = document.importNode(newNode, true);
      oldNode.parentNode.replaceChild(repl, oldNode);
      return repl;
    }
    if (oldNode.nodeType === 3) {
      // Countdowns are owned by tickCountdowns(); keep their live text.
      const parent = oldNode.parentNode;
      if (parent && parent.classList && parent.classList.contains('countdown')) return oldNode;
      if (oldNode.nodeValue !== newNode.nodeValue) oldNode.nodeValue = newNode.nodeValue;
      return oldNode;
    }
    if (oldNode.nodeType !== 1) return oldNode;
    if (oldNode.tagName !== newNode.tagName) {
      const repl = document.importNode(newNode, true);
      oldNode.parentNode.replaceChild(repl, oldNode);
      return repl;
    }
    syncAttr(oldNode, newNode);
    morphChildren(oldNode, newNode);
    return oldNode;
  }

  function morphChildren(oldParent, newParent) {
    if (oldParent.nodeType === 1 && oldParent.hasAttribute('data-morph-skip')) return;
    const newChildren = Array.from(newParent.childNodes);
    const oldKeyed = new Map();
    let scan = oldParent.firstChild;
    while (scan) {
      const k = morphKey(scan);
      if (k) oldKeyed.set(k, scan);
      scan = scan.nextSibling;
    }

    let cursor = oldParent.firstChild;
    for (let i = 0; i < newChildren.length; i++) {
      const newChild = newChildren[i];
      const key = morphKey(newChild);
      if (key) {
        const match = oldKeyed.get(key);
        if (match) {
          oldKeyed.delete(key);
          if (match !== cursor) oldParent.insertBefore(match, cursor);
          cursor = morphNode(match, newChild).nextSibling;
          continue;
        }
        oldParent.insertBefore(document.importNode(newChild, true), cursor);
        continue;
      }
      if (cursor && !morphKey(cursor)) {
        cursor = morphNode(cursor, newChild).nextSibling;
      } else {
        oldParent.insertBefore(document.importNode(newChild, true), cursor);
      }
    }
    // Anything left after the last placed node is no longer part of the page.
    while (cursor) {
      const next = cursor.nextSibling;
      oldParent.removeChild(cursor);
      cursor = next;
    }
  }

  function morphInto(container, html) {
    const tpl = document.createElement('template');
    tpl.innerHTML = html;
    morphChildren(container, tpl.content);
  }

  /* ======================================================================
   * Router & data refresh
   * ==================================================================== */

  async function enterApp() {
    state.authenticated = true;
    state.lastPendingCount = null;
    state.pageRoute = null;
    state.pageRendered = null;
    renderShell();
    updateThemeButtons();
    startPolling();
    updateActiveNav();
    const hash = location.hash;
    if (!hash || hash === '#' || hash === '#/') {
      location.hash = '#/overview';
    } else {
      await onRouteChange();
    }
  }

  async function onRouteChange() {
    if (!state.authenticated) return;
    closeModal();
    closeDrawer();
    closeMobileNav();
    const parsed = parseRoute();
    state.route = parsed.route;
    if (parsed.route === 'approvals') {
      const s = parsed.params.get('status');
      if (s && ['pending', 'all', 'approved', 'failed', 'rejected', 'expired'].indexOf(s) >= 0) state.approvalFilter = s;
      state.approvals.offset = 0;
      state.approvals.loaded = false;
    }
    if (parsed.route === 'mcp') state.mcpTab = 'connect';
    window.scrollTo(0, 0);
    await refreshRoute(false);
  }

  function refreshBtn(action) {
    const busy = state.refreshBusy > 0;
    return '<button class="btn btn-ghost btn-sm' + (busy ? ' is-refreshing' : '') + '" type="button" data-action="' + action + '"' + (busy ? ' aria-busy="true"' : '') + '>' + icon('refresh', 15) + ' 刷新</button>';
  }

  function retryBtn() {
    const busy = state.refreshBusy > 0;
    return '<button class="btn btn-primary' + (busy ? ' is-refreshing' : '') + '" type="button" data-action="retry-route"' + (busy ? ' aria-busy="true"' : '') + '>' + icon('refresh', 15) + ' 重试</button>';
  }

  function syncRefreshSpin() {
    const on = state.refreshBusy > 0;
    document.querySelectorAll('[data-action="refresh-route"], [data-action="approval-refresh"], [data-action="audit-refresh"], [data-action="retry-route"]').forEach(function (b) {
      b.classList.toggle('is-refreshing', on);
      if (on) b.setAttribute('aria-busy', 'true'); else b.removeAttribute('aria-busy');
    });
  }

  async function runRefresh(el, task) {
    if (state.refreshBusy > 0) return;
    state.refreshBusy = 1;
    if (el) el.classList.add('is-refreshing');
    syncRefreshSpin();
    const started = Date.now();
    try {
      await task();
    } finally {
      // Keep the icon spinning briefly so fast responses still give visible feedback.
      const remain = 480 - (Date.now() - started);
      if (remain > 0) await new Promise(function (resolve) { setTimeout(resolve, remain); });
      state.refreshBusy = 0;
      syncRefreshSpin();
    }
  }

  async function refreshRoute(silent) {
    const route = state.route;
    if (!state.authenticated) return;
    if (!silent) {
      state.loading = true;
      state.loadError = null;
      renderPage();
    }
    try {
      if (route === 'overview') {
        const data = await api('/overview');
        if (state.route !== route) return;
        state.overview = data;
        state.environments = (data.environments || []).map(function (e) { return { id: e.id, name: e.name, description: e.description, policy_tier: e.policy_tier, host_count: e.host_count, datasource_count: e.datasource_count || 0, created_at: e.created_at, updated_at: e.updated_at }; });
        state.lastPendingCount = data.stats.pending_approvals;
        updatePendingBadge(data.stats.pending_approvals);
      } else if (route === 'hosts') {
        const results = await Promise.all([api('/hosts'), api('/environments')]);
        if (state.route !== route) return;
        state.hosts = results[0].hosts || [];
        state.environments = results[1].environments || [];
      } else if (route === 'datasources') {
        const results = await Promise.all([api('/datasources'), api('/environments')]);
        if (state.route !== route) return;
        state.datasources = results[0].datasources || [];
        state.environments = results[1].environments || [];
      } else if (route === 'environments') {
        const data = await api('/environments');
        if (state.route !== route) return;
        state.environments = data.environments || [];
      } else if (route === 'mcp') {
        const results = await Promise.all([api('/settings'), api('/tokens'), api('/lan-access'), api('/environments'), optionalApi('/command-presets')]);
        if (state.route !== route) return;
        state.settings = results[0];
        state.tokens = results[1];
        state.lanAccess = results[2];
        state.environments = results[3].environments || [];
        if (results[4]) state.commandPresets = results[4];
      } else if (route === 'rules') {
        const results = await Promise.all([api('/rules'), api('/environments'), optionalApi('/command-presets')]);
        if (state.route !== route) return;
        state.rules = results[0];
        state.environments = results[1].environments || [];
        if (results[2]) state.commandPresets = results[2];
      } else if (route === 'approvals') {
        await refreshApprovals(silent);
        return;
      } else if (route === 'audit') {
        const envData = await api('/environments');
        if (state.route !== route) return;
        state.audit.environments = envData.environments || [];
        await fetchAudit();
        if (state.route !== route) return;
      } else if (route === 'settings') {
        const results = await Promise.all([api('/settings'), api('/update')]);
        if (state.route !== route) return;
        state.settings = results[0];
        state.update = results[1];
        if (state.update && state.update.install && state.update.install.running) startUpdatePolling();
      }
      state.loading = false;
      state.loadError = null;
      if (silent) {
        if (canAutoRender()) renderPage();
      } else {
        renderPage();
        if (route === 'audit' && state.pendingAuditOpen) {
          const id = state.pendingAuditOpen;
          state.pendingAuditOpen = null;
          openAuditDrawer(id);
        }
      }
    } catch (err) {
      if (err && err.status === 401) return;
      if (silent) return;
      if (state.route !== route) return;
      state.loading = false;
      state.loadError = (err && err.message) || '加载失败';
      renderPage();
    }
  }

  function renderPage() {
    const page = document.getElementById('page');
    if (!page) return;
    if (state.loading) {
      if (state.pageRendered !== 'loading') {
        page.innerHTML = loadingHtml();
        state.pageRendered = 'loading';
        state.pageRoute = state.route;
      }
      return;
    }
    if (state.loadError) {
      if (state.pageRendered !== 'error' || state.pageError !== state.loadError) {
        page.innerHTML = errorHtml(state.loadError);
        state.pageRendered = 'error';
        state.pageRoute = state.route;
        state.pageError = state.loadError;
      }
      return;
    }
    let html = '';
    if (state.route === 'overview') html = renderOverview();
    else if (state.route === 'hosts') html = renderHosts();
    else if (state.route === 'datasources') html = renderDataSources();
    else if (state.route === 'environments') html = renderEnvironments();
    else if (state.route === 'approvals') html = renderApprovals();
    else if (state.route === 'rules') html = renderRules();
    else if (state.route === 'audit') html = renderAudit();
    else if (state.route === 'mcp') html = renderMcpPage();
    else if (state.route === 'settings') html = renderSettings();
    if (state.pageRoute === state.route && state.pageRendered === 'content' && page.firstChild) {
      morphInto(page, html);
    } else {
      page.innerHTML = html;
    }
    state.pageRoute = state.route;
    state.pageRendered = 'content';
    state.pageError = null;
    updateActiveNav();
    updatePendingBadge(state.lastPendingCount === null ? (state.approvals.pending_count || 0) : state.lastPendingCount);
    tickCountdowns();
  }

  function helpTip(html) {
    return '<span class="help-wrap"><button class="help-btn" type="button" data-action="toggle-help" aria-label="查看说明" title="查看说明">?</button><span class="help-pop hidden" role="tooltip">' + html + '</span></span>';
  }

  function pageHead(title, helpHtml, actionsHtml) {
    return '<div class="page-head"><div><div class="page-title-row"><h1>' + esc(title) + '</h1>' + (helpHtml ? helpTip(esc(helpHtml)) : '') + '</div></div><div class="page-actions">' + (actionsHtml || '') + '</div></div>';
  }

  function searchField(o) {
    const attrs = (o.id ? ' id="' + o.id + '"' : '') + (o.name ? ' name="' + o.name + '"' : '');
    return '<div class="search-wrap">' + icon('search', 16) + '<input class="input"' + attrs + ' placeholder="' + esc(o.placeholder || '') + '" value="' + esc(o.value || '') + '" autocomplete="off" /></div>';
  }

  function filterMoreBtn(open, count) {
    return '<button class="btn btn-ghost btn-sm filter-more-btn' + (open ? ' open' : '') + '" type="button" data-action="filter-toggle-advanced" aria-expanded="' + (open ? 'true' : 'false') + '">' + icon('chevron', 13) + ' 更多筛选' + (count ? '<span class="filter-more-badge">' + count + '</span>' : '') + '</button>';
  }

  function revealAdvancedForError(form, message) {
    if (!form || !message) return;
    if (/密钥|指纹|保活|并发|超时|返回行数|脱敏|允许访问|数据库名|局域网|监听端口|白名单|连接池/.test(message)) {
      form.querySelectorAll('details.form-advanced').forEach(function (d) { d.open = true; });
    }
  }

  function closeHelpPops() {
    document.querySelectorAll('.help-pop:not(.hidden)').forEach(function (p) { p.classList.add('hidden'); });
    document.querySelectorAll('.help-btn.open').forEach(function (b) { b.classList.remove('open'); });
  }

  /* ======================================================================
   * Overview
   * ==================================================================== */

  function overviewStateTone(st) {
    if (st === 'online') return 'ok';
    if (st === 'offline') return 'bad';
    if (st === 'degraded' || st === 'reconnecting' || st === 'connecting') return 'warn';
    return 'idle';
  }

  function overviewFact(label, value, mono, wrap) {
    const text = String(value === null || value === undefined || value === '' ? '—' : value);
    return '<span class="ov-fact"><span class="ov-fact-k">' + esc(label) + '</span>' +
      '<span class="ov-fact-v' + (mono ? ' mono' : '') + (wrap ? ' wrap' : '') + '" title="' + esc(text) + '">' + esc(text) + '</span></span>';
  }

  function overviewErrLine(rt) {
    if (!rt.last_error) return '';
    const flat = flatErrorText(rt.last_error);
    return '<span class="ov-conn-err" title="' + esc(flat) + '">' + icon('alert', 11) + '<span>' + esc(flat) + '</span></span>';
  }

  function overviewHostCard(h) {
    const rt = h.runtime || {};
    const st = rt.state || 'disconnected';
    const auth = h.auth_type === 'private_key' ? '私钥' : '密码';
    const title = rt.last_error ? ' title="' + esc(flatErrorText(rt.last_error)) + '"' : '';
    return '<button class="ov-conn-card-item" type="button" data-action="overview-open-host" data-id="' + esc(h.id) + '"' + title + '>' +
      '<span class="ov-conn-head">' +
        '<span class="ov-conn-ico ' + overviewStateTone(st) + '">' + icon('server', 16) + '</span>' +
        '<span class="ov-conn-name" title="' + esc(h.name) + '">' + esc(h.name) + '</span>' +
        '<span class="ov-conn-state">' + hostStatusBadge(st) + '</span>' +
      '</span>' +
      '<span class="ov-conn-tags"><span class="env-pill">' + esc(h.environment_name) + '</span>' +
        (h.description ? '<span class="ov-conn-desc" title="' + esc(h.description) + '">' + esc(shortText(h.description, 40)) + '</span>' : '') +
      '</span>' +
      '<span class="ov-facts">' +
        overviewFact('主机', h.host, true, true) +
        overviewFact('端口', h.port, true) +
        overviewFact('用户', h.username, true) +
        overviewFact('认证', auth, false) +
      '</span>' +
      overviewErrLine(rt) +
    '</button>';
  }

  function overviewDsCard(d) {
    const rt = d.runtime || {};
    const st = rt.state || 'disconnected';
    const isSqlite = d.db_type === 'sqlite';
    const modeKey = d.mode === 'readwrite' ? 'readwrite' : 'readonly';
    const title = rt.last_error ? ' title="' + esc(flatErrorText(rt.last_error)) + '"' : '';
    const facts = isSqlite
      ? overviewFact('路径', d.sqlite_path || '—', true, true) +
        overviewFact('类型', dbTypeLabel(d.db_type), false)
      : overviewFact('主机', d.host, true, true) +
        overviewFact('端口', d.port, true) +
        overviewFact('类型', dbTypeLabel(d.db_type), false) +
        overviewFact('数据库', d.database_name || '—', true) +
        overviewFact('用户', d.username || '—', true);
    return '<button class="ov-conn-card-item ov-ds-' + modeKey + '" type="button" data-action="overview-open-ds" data-id="' + esc(d.id) + '"' + title + '>' +
      '<span class="ov-conn-head">' +
        '<span class="ov-conn-ico ' + overviewStateTone(st) + '">' + icon('database', 16) + '</span>' +
        '<span class="ov-conn-name" title="' + esc(d.name) + '">' + esc(d.name) + '</span>' +
        '<span class="ov-conn-state">' + dbStateBadge(st) + '</span>' +
      '</span>' +
      '<span class="ov-conn-tags"><span class="env-pill">' + esc(d.environment_name) + '</span>' +
        dbModeBadge(modeKey) +
        (d.description ? '<span class="ov-conn-desc" title="' + esc(d.description) + '">' + esc(shortText(d.description, 40)) + '</span>' : '') +
      '</span>' +
      '<span class="ov-facts">' + facts + '</span>' +
      overviewErrLine(rt) +
    '</button>';
  }

  function overviewEmpty(kind, envSelected, envId) {
    const isHost = kind === 'host';
    const label = isHost ? 'SSH 主机' : '数据库数据源';
    if (envSelected) {
      return '<div class="ov-empty">该环境下还没有' + label + '</div>';
    }
    return '<div class="ov-empty"><span>还没有' + label + '</span>' +
      '<button class="btn btn-soft btn-sm" type="button" data-action="' + (isHost ? 'open-add-host' : 'open-add-datasource') + '"' + (envId ? ' data-env="' + esc(envId) + '"' : '') + '>' + icon('plus', 14) + ' 新增' + (isHost ? '主机' : '数据源') + '</button></div>';
  }

  function renderOverview() {
    if (!state.overview) return loadingHtml();
    const o = state.overview;
    const s = o.stats || {};
    const envs = o.environments || [];
    const allHosts = [];
    envs.forEach(function (env) { (env.hosts || []).forEach(function (h) { allHosts.push(h); }); });
    const allDs = o.datasources || [];
    let envFilter = state.overviewEnv || '';
    if (envFilter && !envs.some(function (e) { return e.id === envFilter; })) {
      envFilter = '';
      state.overviewEnv = '';
    }
    const hosts = envFilter ? allHosts.filter(function (h) { return h.environment_id === envFilter; }) : allHosts;
    const dss = envFilter ? allDs.filter(function (d) { return d.environment_id === envFilter; }) : allDs;
    const pending = Number(s.pending_approvals || 0);
    const execs = Number(s.execs_today || 0);
    const execOk = Number(s.execs_success_today || 0);
    const execFail = Number(s.execs_failed_today || 0);
    const execRejected = Number(s.execs_rejected_today || 0);

    const head = pageHead('总览', '按环境查看 SSH 主机与数据库连接状态；点击条目可跳转到对应列表并筛选为该主机 / 数据源。',
      refreshBtn('refresh-route'));

    let html = head;
    html += '<div class="ov-summary-grid">' +
      '<button class="card ov-summary-card' + (pending > 0 ? ' amber' : '') + '" type="button" data-action="goto-approvals">' +
        '<span class="ov-summary-ico">' + icon('approval', 20) + '</span>' +
        '<span class="ov-summary-main">' +
          '<span class="ov-summary-label">待审批</span>' +
          '<span class="ov-summary-value">' + pending + '</span>' +
          '<span class="ov-summary-sub">' + (pending > 0 ? '危险命令 / SQL 等待人工确认' : '暂无待处理审批') + '</span>' +
        '</span>' +
        '<span class="ov-summary-go">审批中心 ' + icon('arrow', 14) + '</span>' +
      '</button>' +
      '<button class="card ov-summary-card blue" type="button" data-action="goto-audit">' +
        '<span class="ov-summary-ico">' + icon('terminal', 20) + '</span>' +
        '<span class="ov-summary-main">' +
          '<span class="ov-summary-label">今日执行</span>' +
          '<span class="ov-summary-value">' + execs + '</span>' +
          '<span class="ov-exec-stats">' +
            '<span class="ov-exec-stat ok"><span class="dot"></span>成功 <b>' + execOk + '</b></span>' +
            '<span class="ov-exec-stat bad"><span class="dot"></span>失败 <b>' + execFail + '</b></span>' +
            '<span class="ov-exec-stat deny"><span class="dot"></span>已拒绝 <b>' + execRejected + '</b></span>' +
          '</span>' +
        '</span>' +
        '<span class="ov-summary-go">审计日志 ' + icon('arrow', 14) + '</span>' +
      '</button>' +
    '</div>';

    if (envs.length) {
      const countFor = function (envId) {
        const hc = allHosts.filter(function (h) { return h.environment_id === envId; }).length;
        const dc = allDs.filter(function (d) { return d.environment_id === envId; }).length;
        return hc + dc;
      };
      html += '<div class="ov-env-bar">' +
        '<button class="ov-env-chip' + (!envFilter ? ' active' : '') + '" type="button" data-action="overview-env" data-env="">全部<span class="n">' + (allHosts.length + allDs.length) + '</span></button>' +
        envs.map(function (e) {
          return '<button class="ov-env-chip' + (envFilter === e.id ? ' active' : '') + '" type="button" data-action="overview-env" data-env="' + esc(e.id) + '">' + esc(e.name) + '<span class="n">' + countFor(e.id) + '</span></button>';
        }).join('') + '</div>';
    }

    const hostOnline = hosts.filter(function (h) { const st = (h.runtime || {}).state; return st === 'online' || st === 'degraded'; }).length;
    const dsNormal = dss.filter(function (d) { const st = (d.runtime || {}).state; return st === 'online' || st === 'degraded'; }).length;
    const hostCards = hosts.length ? hosts.map(overviewHostCard).join('') : overviewEmpty('host', !!envFilter, envFilter);
    const dsCards = dss.length ? dss.map(overviewDsCard).join('') : overviewEmpty('ds', !!envFilter, envFilter);
    html += '<div class="ov-conn-grid">' +
      '<section class="card ov-conn-card"><div class="card-head"><div><h2>' + icon('server', 17) + ' SSH 主机</h2></div>' +
        '<span class="ov-card-sum">在线 <b>' + hostOnline + '</b> / ' + hosts.length + '</span></div>' +
        '<div class="ov-conn-cards">' + hostCards + '</div></section>' +
      '<section class="card ov-conn-card"><div class="card-head"><div><h2>' + icon('database', 17) + ' 数据库连接</h2></div>' +
        '<span class="ov-card-sum">正常 <b>' + dsNormal + '</b> / ' + dss.length + '</span></div>' +
        '<div class="ov-conn-cards">' + dsCards + '</div></section>' +
    '</div>';
    return html;
  }

  /* ======================================================================
   * Hosts
   * ==================================================================== */

  const HOST_STATUS_FILTERS = { all: '全部状态', online: '在线（含异常）', degraded: '保活异常', offline: '离线 / 重连中', connecting: '连接中', disconnected: '未连接', disabled: '已停用' };

  function filteredHosts() {
    const f = state.hostFilters;
    const q = f.q.trim().toLowerCase();
    const statusSets = {
      online: ['online', 'degraded'], degraded: ['degraded'], offline: ['offline', 'reconnecting'],
      connecting: ['connecting'], disconnected: ['disconnected'], disabled: ['disabled']
    };
    const envName = {};
    (state.environments || []).forEach(function (e) { envName[e.id] = e.name; });
    return (state.hosts || []).filter(function (h) {
      if (f.env && h.environment_id !== f.env) return false;
      if (f.status && f.status !== 'all') {
        const set = statusSets[f.status] || [f.status];
        if (set.indexOf((h.runtime && h.runtime.state) || 'disconnected') < 0) return false;
      }
      if (q) {
        const hay = [h.name, h.host, h.username, h.environment_name, h.description || '', envName[h.environment_id] || ''].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
  }

  function renderHostsTable() {
    const all = state.hosts || [];
    const rows = filteredHosts();
    const sl = pageSlice(rows, state.hostPage, 10);
    state.hostPage = sl.page;
    let html = '<div class="audit-summary"><span class="count">共 ' + all.length + ' 台主机' + (rows.length !== all.length ? '，筛选出 ' + rows.length + ' 台' : '') + '</span></div>';
    if (rows.length === 0) {
      if ((state.hosts || []).length === 0) {
        return html + '<div class="empty"><div class="empty-ico">' + icon('server', 24) + '</div><b>还没有 SSH 主机</b><p>添加主机后网关会加密保存凭据并自动建立连接。</p>' +
          ((state.environments || []).length ? '<button class="btn btn-primary" type="button" data-action="open-add-host">' + icon('plus', 15) + ' 新增主机</button>' : '<button class="btn btn-primary" type="button" data-action="open-add-env">' + icon('plus', 15) + ' 先创建环境</button>') + '</div>';
      }
      return html + '<div class="empty"><div class="empty-ico">' + icon('search', 24) + '</div><b>没有符合筛选条件的主机</b><p>调整筛选条件后再试。</p><button class="btn btn-sm" type="button" data-action="clear-host-filters">清除筛选</button></div>';
    }
    html += '<div class="table-wrap"><table class="data"><thead><tr><th>主机</th><th>地址</th><th>认证</th><th>连接状态</th><th>保活</th><th style="text-align:right">操作</th></tr></thead><tbody>';
    sl.items.forEach(function (h) {
      const rt = h.runtime || {};
      const st = rt.state || 'disconnected';
      const active = ['online', 'degraded', 'connecting', 'reconnecting'].indexOf(st) >= 0;
      const canConnect = h.enabled && !active;
      const canDisconnect = active;
      const statusLine = rt.last_error
        ? connErrorButton(rt.last_error, h.name + ' · 连接错误')
        : (rt.last_keepalive_at ? '<span class="cell-sub">上次保活 ' + esc(timeAgo(rt.last_keepalive_at)) + '</span>' : '<span class="cell-sub">' + (st === 'online' ? '已连接，等待首次保活' : '—') + '</span>');
      html += '<tr data-key="host-' + esc(h.id) + '">' +
        '<td><div class="cell-main"><b>' + esc(h.name) + '</b><div class="cell-sub"><span class="env-pill">' + esc(h.environment_name) + '</span>' + (h.description ? ' ' + esc(shortText(h.description, 30)) : '') + '</div></div></td>' +
        '<td><div class="cell-main"><span class="mono-sm">' + esc(h.username) + '@' + esc(h.host) + ':' + esc(h.port) + '</span>' + (rt.active_sessions > 0 ? '<span class="cell-sub">' + rt.active_sessions + ' 个会话执行中</span>' : '') + '</div></td>' +
        '<td>' + (h.auth_type === 'private_key' ? '<span class="badge outline">' + icon('key', 12) + ' 私钥</span>' : '<span class="badge outline">' + icon('lock', 12) + ' 密码</span>') + '</td>' +
        '<td><div class="status-cell">' + hostStatusBadge(st) + statusLine + '</div></td>' +
        '<td><div class="cell-main"><span class="mono-sm">每 ' + esc(h.keepalive_interval_secs) + 's · 阈值 ' + esc(h.keepalive_max_missed) + '</span><span class="cell-sub">' + (h.enabled ? (h.auto_connect ? '自动连接' : '按需连接') : '已停用') + (rt.reconnect_attempts > 0 ? ' · 重连尝试 ' + rt.reconnect_attempts : '') + '</span></div></td>' +
        '<td><div class="row-actions">' +
          '<button class="icon-btn sm" type="button" data-action="host-exec" data-id="' + esc(h.id) + '" title="快速执行命令">' + icon('terminal', 15) + '</button>' +
          '<button class="icon-btn sm" type="button" data-action="host-test" data-id="' + esc(h.id) + '" title="测试连接（在现有连接上执行测试命令）">' + icon('zap', 15) + '</button>' +
          (canDisconnect
            ? '<button class="icon-btn sm" type="button" data-action="host-disconnect" data-id="' + esc(h.id) + '" title="断开连接">' + icon('power', 15) + '</button>'
            : (canConnect ? '<button class="icon-btn sm" type="button" data-action="host-connect" data-id="' + esc(h.id) + '" title="建立连接">' + icon('plug', 15) + '</button>' : '')) +
          (h.enabled ? '<button class="icon-btn sm" type="button" data-action="host-reconnect" data-id="' + esc(h.id) + '" title="重连">' + icon('refresh', 15) + '</button>' : '') +
          '<button class="icon-btn sm" type="button" data-action="edit-host" data-id="' + esc(h.id) + '" title="编辑配置">' + icon('edit', 15) + '</button>' +
          '<button class="icon-btn sm danger" type="button" data-action="delete-host" data-id="' + esc(h.id) + '" title="删除主机">' + icon('trash', 15) + '</button>' +
        '</div></td></tr>';
    });
    html += '</tbody></table></div>';
    html += pagerHtml({ action: 'host-page', page: sl.page, pageCount: sl.pageCount, info: '共 ' + rows.length + ' 台主机 · 每页 10 台 · 第 ' + (sl.page + 1) + ' / ' + sl.pageCount + ' 页' });
    return html;
  }

  function renderHosts() {
    const envs = state.environments || [];
    const f = state.hostFilters;
    const envOptions = '<option value="">全部环境</option>' + envs.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (f.env === e.id ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    const head = pageHead('主机', '管理各环境中的 SSH 目标；每台主机由独立连接池维持保活心跳，连续失败后自动重连。',
      refreshBtn('refresh-route') +
      '<button class="btn btn-primary" type="button" data-action="open-add-host">' + icon('plus', 15) + ' 新增主机</button>');
    const toolbar = '<div class="card filter-card"><div class="filter-toolbar">' +
      searchField({ id: 'host-search', value: f.q, placeholder: '搜索主机、地址、用户、环境…' }) +
      '<select class="input" id="host-filter-env" aria-label="按环境筛选">' + envOptions + '</select>' +
      '<select class="input" id="host-filter-status" aria-label="按状态筛选">' + opts(HOST_STATUS_FILTERS, f.status || 'all') + '</select>' +
      '<span class="spacer"></span>' +
      '<button class="btn btn-ghost btn-sm" type="button" data-action="clear-host-filters">重置</button>' +
      '</div></div>';
    return head + toolbar + '<div class="card"><div id="hosts-table-container">' + renderHostsTable() + '</div></div>';
  }

  function updateHostsTableOnly() {
    const c = document.getElementById('hosts-table-container');
    if (c) morphInto(c, renderHostsTable());
  }

  /* ======================================================================
   * Environments
   * ==================================================================== */

  function renderEnvironments() {
    const envs = state.environments || [];
    const head = pageHead('环境', '用环境对主机与数据库数据源分组（如生产、预发、客户环境）；每个环境可配置规则策略档位（严格 / 标准 / 宽松 / 仅观察），host 与数据源名称在不同环境可重名。',
      '<button class="btn btn-primary" type="button" data-action="open-add-env">' + icon('plus', 15) + ' 新增环境</button>');
    if (envs.length === 0) {
      return head + '<div class="card"><div class="empty"><div class="empty-ico">' + icon('env', 24) + '</div><b>还没有环境</b><p>创建第一个环境，然后就可以在其中添加 SSH 主机。</p><button class="btn btn-primary" type="button" data-action="open-add-env">' + icon('plus', 15) + ' 新增环境</button></div></div>';
    }
    const cards = envs.map(function (env) {
      const tierKey = env.policy_tier || 'strict';
      const tier = POLICY_TIERS[tierKey] || { desc: '', short: '' };
      const desc = env.description || '';
      const hostCount = Number(env.host_count) || 0;
      const dsCount = Number(env.datasource_count) || 0;
      return '<div class="card env-card" data-key="env-' + esc(env.id) + '">' +
        '<div class="env-card-top">' +
          '<span class="stat-icon" style="--stat-tint:var(--accent-soft);--stat-color:var(--accent-2)">' + icon('env', 18) + '</span>' +
          '<div class="env-card-heading">' +
            '<div class="env-card-title"><h3 title="' + esc(env.name) + '">' + esc(env.name) + '</h3>' + policyTierBadge(tierKey) + '</div>' +
            '<div class="cell-sub env-card-time" title="' + esc(fmtFull(env.created_at)) + '">' + icon('clock', 12) + ' 创建于 ' + esc(fmtTime(env.created_at)) + '</div>' +
          '</div>' +
          '<div class="env-card-tools">' +
            '<button class="icon-btn sm" type="button" data-action="edit-env" data-id="' + esc(env.id) + '" title="编辑环境" aria-label="编辑环境">' + icon('edit', 15) + '</button>' +
            '<button class="icon-btn sm danger" type="button" data-action="delete-env" data-id="' + esc(env.id) + '" title="删除环境" aria-label="删除环境">' + icon('trash', 15) + '</button>' +
          '</div>' +
        '</div>' +
        '<p class="env-card-desc' + (desc ? '' : ' is-empty') + '"' + (desc ? ' title="' + esc(desc) + '"' : '') + '>' + (desc ? esc(desc) : '暂无描述') + '</p>' +
        '<div class="env-card-stats">' +
          '<button class="env-stat" type="button" data-action="env-view-hosts" data-id="' + esc(env.id) + '" title="查看「' + esc(env.name) + '」下的主机">' +
            '<span class="env-stat-ico">' + icon('server', 15) + '</span>' +
            '<span class="env-stat-main"><b>' + esc(hostCount) + '</b><span>台主机</span></span>' +
            '<span class="env-stat-go">' + icon('arrow', 13) + '</span>' +
          '</button>' +
          '<button class="env-stat" type="button" data-action="env-view-datasources" data-id="' + esc(env.id) + '" title="查看「' + esc(env.name) + '」下的数据源">' +
            '<span class="env-stat-ico db">' + icon('database', 15) + '</span>' +
            '<span class="env-stat-main"><b>' + esc(dsCount) + '</b><span>个数据源</span></span>' +
            '<span class="env-stat-go">' + icon('arrow', 13) + '</span>' +
          '</button>' +
        '</div>' +
        '<div class="env-card-foot">' +
          '<div class="env-tier-head">' +
            '<span class="env-tier-title">' + icon('shield', 13) + ' 策略档位</span>' +
            '<button class="btn btn-soft btn-sm env-tier-btn" type="button" data-action="edit-env-policy" data-id="' + esc(env.id) + '" title="切换规则策略档位">' + icon('edit', 12) + ' 调整</button>' +
          '</div>' +
          '<div class="env-tier-desc" title="' + esc(tier.desc || '') + '">' + esc(tier.short || tier.desc || '') + '</div>' +
        '</div>' +
      '</div>';
    }).join('');
    return head + '<div class="env-cards-grid">' + cards + '</div>';
  }

  /* ======================================================================
   * Database datasources
   * ==================================================================== */

  const DB_TYPE_OPTIONS = { postgres: 'PostgreSQL', mysql: 'MySQL / MariaDB', sqlite: 'SQLite', mssql: 'SQL Server', mongodb: 'MongoDB', redis: 'Redis' };
  const DB_DEFAULT_PORTS = { postgres: 5432, mysql: 3306, mssql: 1433, mongodb: 27017, redis: 6379 };
  const DB_LAN_DEFAULT_PORTS = { postgres: 15432, mysql: 13306, redis: 16379 };
  const DB_LAN_IP_MODES = { inherit: '继承全局局域网设置', all: '允许所有来源 IP', whitelist: '仅允许自定义白名单', blacklist: '自定义黑名单（其余允许）' };
  const DB_LAN_ACCESS_MODES = { readonly: '只读（实时拦截）', readwrite: '读写直通' };
  const DB_MODE_BADGES = { readonly: { label: '只读', cls: 'info', icon: 'lock' }, readwrite: { label: '读写', cls: 'purple', icon: 'edit' } };
  const DB_STATE_FILTERS = { all: '全部状态', online: '在线（含异常）', degraded: '保活异常', offline: '离线 / 重连中', connecting: '连接中', disconnected: '未连接', disabled: '已停用' };

  function dbTypeLabel(t) { return DB_TYPE_OPTIONS[t] || t || '—'; }

  function dbStateBadge(st) {
    const item = DB_STATES[st] || { label: st || '未知', cls: 'neutral' };
    return '<span class="badge ' + item.cls + '"><span class="dot"></span>' + esc(item.label) + '</span>';
  }

  function dbModeBadge(mode) {
    const item = DB_MODE_BADGES[mode] || { label: mode || '—', cls: 'neutral' };
    return '<span class="badge ' + item.cls + '">' + (item.icon ? icon(item.icon, 11) : '') + esc(item.label) + '</span>';
  }

  function dsEndpoint(d) {
    if (d.db_type === 'sqlite') return d.sqlite_path || '—';
    const auth = d.username ? d.username + '@' : '';
    return auth + d.host + ':' + d.port + (d.database_name ? '/' + d.database_name : '');
  }

  function splitList(value) {
    return String(value || '').split(/\r?\n/).map(function (x) { return x.trim(); }).filter(function (x) { return !!x; });
  }

  function dsStateInfo(d) {
    const rt = d.runtime || {};
    const st = rt.state || 'disconnected';
    if (rt.last_error) return connErrorButton(rt.last_error, (d.name || '数据源') + ' · 连接错误');
    if (st === 'online' || st === 'degraded') {
      const parts = [];
      parts.push(rt.last_keepalive_at ? ('保活 ' + timeAgo(rt.last_keepalive_at)) : '已连接');
      if (rt.last_latency_ms !== null && rt.last_latency_ms !== undefined) parts.push(rt.last_latency_ms + ' ms');
      if (rt.keepalive_failures > 0) parts.push('连续失败 ' + rt.keepalive_failures + ' 次');
      return '<span class="cell-sub">' + esc(parts.join(' · ')) + '</span>';
    }
    if (st === 'connecting' || st === 'reconnecting') return '<span class="cell-sub">正在建立连接…' + (rt.reconnect_attempts ? '（第 ' + esc(rt.reconnect_attempts) + ' 次）' : '') + '</span>';
    if (st === 'disabled') return '<span class="cell-sub">数据源已停用</span>';
    if (st === 'offline') return '<span class="cell-sub">连接失败，等待重新连接</span>';
    return '<span class="cell-sub">' + (d.enabled && d.keepalive_enabled ? '等待后台建立连接' : '尚未连接') + '</span>';
  }

  function filteredDatasources() {
    const f = state.datasourceFilters || {};
    const q = String(f.q || '').trim().toLowerCase();
    const stateSets = {
      online: ['online', 'degraded'], degraded: ['degraded'], offline: ['offline', 'reconnecting', 'connecting'],
      connecting: ['connecting'], disconnected: ['disconnected'], disabled: ['disabled']
    };
    return (state.datasources || []).filter(function (d) {
      if (f.env && d.environment_id !== f.env) return false;
      if (f.type && d.db_type !== f.type) return false;
      if (f.state && f.state !== 'all' && (stateSets[f.state] || [f.state]).indexOf((d.runtime || {}).state) < 0) return false;
      if (q) {
        const hay = [d.name, d.environment_name, d.host, d.database_name, d.username, d.sqlite_path, d.description || '', d.db_type].join(' ').toLowerCase();
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
  }

  function dsLanCell(d) {
    if (!d.lan_supported) return '<span class="cell-sub">不支持</span>';
    const lr = d.lan_runtime || {};
    if (!d.lan_enabled) return '<span class="badge neutral">未开启</span>';
    if (lr.active) {
      const addrs = lr.addresses || [];
      const first = addrs[0] || ('0.0.0.0:' + d.lan_port);
      return '<div class="cell-main"><span class="badge success mono-sm">:' + esc(d.lan_port) + '</span>' + dbModeBadge(d.lan_access_mode) + '</div>' +
        '<span class="cell-sub mono-sm" title="' + esc(addrs.join('\n')) + '">' + esc(shortText(first, 28)) + '</span>';
    }
    return '<div class="cell-main"><span class="badge danger">监听异常</span></div>' +
      '<span class="cell-sub" title="' + esc(lr.error || '') + '">' + esc(shortText(lr.error || '等待监听就绪', 34)) + '</span>';
  }

  function renderDatasourceRow(d) {
    const rt = d.runtime || {};
    const st = rt.state || 'disconnected';
    const canConnect = d.enabled && st !== 'online' && st !== 'degraded' && st !== 'connecting' && st !== 'reconnecting';
    const canDisconnect = st === 'online' || st === 'degraded' || st === 'connecting' || st === 'reconnecting';
    const keepalive = d.keepalive_enabled
      ? '<div class="cell-main"><b>每 ' + esc(d.keepalive_interval_secs) + ' 秒</b><span class="cell-sub">连续 ' + esc(d.keepalive_max_missed) + ' 次失败判定失效' + (rt.reconnect_attempts ? ' · 重连 ' + esc(rt.reconnect_attempts) + ' 次' : '') + '</span></div>'
      : '<span class="badge neutral">未启用保活</span>';
    const actions =
      '<button class="icon-btn sm" type="button" data-action="ds-test" data-id="' + esc(d.id) + '" title="测试连接（在当前数据源上执行 SELECT 1 探测）">' + icon('zap', 15) + '</button>' +
      (canDisconnect
        ? '<button class="icon-btn sm" type="button" data-action="ds-disconnect" data-id="' + esc(d.id) + '" title="断开连接并暂停保活">' + icon('power', 15) + '</button>'
        : (canConnect ? '<button class="icon-btn sm" type="button" data-action="ds-connect" data-id="' + esc(d.id) + '" title="建立连接' + (d.keepalive_enabled ? '并开始保活' : '') + '">' + icon('plug', 15) + '</button>' : '')) +
      (d.enabled ? '<button class="icon-btn sm" type="button" data-action="ds-reconnect" data-id="' + esc(d.id) + '" title="按当前配置重新连接">' + icon('refresh', 15) + '</button>' : '') +
      '<button class="icon-btn sm" type="button" data-action="ds-edit" data-id="' + esc(d.id) + '" title="编辑数据源">' + icon('edit', 15) + '</button>' +
      '<button class="icon-btn sm danger" type="button" data-action="ds-delete" data-id="' + esc(d.id) + '" title="删除数据源">' + icon('trash', 15) + '</button>';
    const modeKey = d.mode === 'readwrite' ? 'readwrite' : 'readonly';
    return '<tr data-key="ds-' + esc(d.id) + '" class="ds-row-' + modeKey + '">' +
      '<td><div class="cell-main"><b>' + esc(d.name) + '</b><span class="cell-sub">' + esc(d.environment_name) + (d.description ? ' · ' + esc(shortText(d.description, 26)) : '') + '</span></div></td>' +
      '<td><div class="ds-type-cell"><span class="db-type-tag">' + esc(dbTypeLabel(d.db_type)) + '</span>' + dbModeBadge(d.mode) + '</div></td>' +
      '<td><div class="cell-main"><span class="mono-sm ds-endpoint" title="' + esc(dsEndpoint(d)) + '">' + esc(shortText(dsEndpoint(d), 36)) + '</span><span class="cell-sub">' + (d.enabled ? (d.keepalive_enabled ? '自动保活' : '手动连接') : '已停用') + '</span></div></td>' +
      '<td><div class="status-cell">' + dbStateBadge(st) + dsStateInfo(d) + '</div></td>' +
      '<td>' + dsLanCell(d) + '</td>' +
      '<td>' + keepalive + '</td>' +
      '<td><div class="row-actions">' + actions + '</div></td>' +
    '</tr>';
  }

  function renderDsTable() {
    const all = state.datasources || [];
    if (all.length === 0) {
      return '<div class="empty"><div class="empty-ico">' + icon('database', 26) + '</div><b>还没有数据库数据源</b><p>添加数据源后网关会按保活策略自动连接并探测心跳。</p><button class="btn btn-primary" type="button" data-action="open-add-datasource">' + icon('plus', 15) + ' 新增数据源</button></div>';
    }
    const items = filteredDatasources();
    if (items.length === 0) {
      return '<div class="empty"><div class="empty-ico">' + icon('search', 24) + '</div><b>没有符合条件的数据源</b><p>调整筛选条件后再试。</p><button class="btn btn-sm" type="button" data-action="ds-clear-filters">清除筛选</button></div>';
    }
    const sl = pageSlice(items, state.dsPage, 10);
    state.dsPage = sl.page;
    const online = all.filter(function (d) { const st = (d.runtime || {}).state; return st === 'online' || st === 'degraded'; }).length;
    const bad = all.filter(function (d) { const st = (d.runtime || {}).state; return st === 'degraded' || st === 'offline' || st === 'reconnecting' || st === 'connecting'; }).length;
    return '<div class="audit-summary"><span class="count">共 ' + all.length + ' 个数据源' + (items.length !== all.length ? '，筛选出 ' + items.length + ' 个' : '') + '</span><span class="spacer"></span><span class="hint">在线 ' + online + ' · 异常 ' + bad + ' · 停用 ' + all.filter(function (d) { return !d.enabled; }).length + '</span></div>' +
      '<div class="table-wrap"><table class="data ds-table"><thead><tr><th>数据源</th><th>类型 / 模式</th><th>连接地址</th><th>状态</th><th>局域网网关</th><th>保活</th><th style="text-align:right">操作</th></tr></thead><tbody>' +
      sl.items.map(renderDatasourceRow).join('') + '</tbody></table></div>' +
      pagerHtml({ action: 'ds-page', page: sl.page, pageCount: sl.pageCount, info: '共 ' + items.length + ' 个数据源 · 每页 10 个 · 第 ' + (sl.page + 1) + ' / ' + sl.pageCount + ' 页' });
  }

  function updateDsTableOnly() {
    const c = document.getElementById('ds-table-container');
    if (c) morphInto(c, renderDsTable());
  }

  function renderDataSources() {
    const envs = state.environments || [];
    const f = state.datasourceFilters || { q: '', env: '', type: '', state: 'all' };
    const head = pageHead('数据库', '管理数据源、保活与局域网直连网关；PostgreSQL / MySQL / SQL Server / SQLite 接入 MCP 查询与受控写入，PostgreSQL / MySQL / Redis 可开启独立凭据的局域网直连供开发调试。',
      refreshBtn('refresh-route') +
      '<button class="btn btn-primary" type="button" data-action="open-add-datasource">' + icon('plus', 15) + ' 新增数据源</button>');
    const envOptions = '<option value="">全部环境</option>' + envs.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (f.env === e.id ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    const typeOptions = '<option value="">全部类型</option>' + Object.keys(DB_TYPE_OPTIONS).map(function (t) {
      return '<option value="' + t + '"' + (f.type === t ? ' selected' : '') + '>' + esc(DB_TYPE_OPTIONS[t]) + '</option>';
    }).join('');
    const advCount = (f.type ? 1 : 0) + ((f.state && f.state !== 'all') ? 1 : 0);
    const showAdv = state.dsMoreOpen || advCount > 0;
    const toolbar = '<div class="card filter-card"><div class="filter-toolbar">' +
      searchField({ id: 'ds-search', value: f.q || '', placeholder: '搜索名称、地址、数据库、环境…' }) +
      '<select class="input" id="ds-filter-env" aria-label="按环境筛选">' + envOptions + '</select>' +
      filterMoreBtn(showAdv, advCount) +
      '<span class="spacer"></span>' +
      '<button class="btn btn-ghost btn-sm" type="button" data-action="ds-clear-filters">重置</button>' +
      '</div>' +
      '<div class="filter-advanced' + (showAdv ? '' : ' hidden') + '">' +
        '<select class="input" id="ds-filter-type" aria-label="按类型筛选">' + typeOptions + '</select>' +
        '<select class="input" id="ds-filter-state" aria-label="按状态筛选">' + opts(DB_STATE_FILTERS, f.state || 'all') + '</select>' +
      '</div></div>';
    return head + toolbar + '<div class="card"><div id="ds-table-container">' + renderDsTable() + '</div></div>';
  }

  function parsePgConnString(raw) {
    let s = String(raw === null || raw === undefined ? '' : raw).trim();
    if (!s) return { error: '请粘贴 psql 连接串' };
    if (/^psql(\s|$)/i.test(s)) s = s.replace(/^psql\s*/i, '').trim();
    if (s.length >= 2 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) {
      s = s.slice(1, -1).trim();
    }
    const out = {};
    let i = 0;
    let recognized = 0;
    const n = s.length;
    while (i < n) {
      while (i < n && /\s/.test(s[i])) i++;
      if (i >= n) break;
      const keyStart = i;
      while (i < n && /[A-Za-z0-9_]/.test(s[i])) i++;
      const key = s.slice(keyStart, i);
      while (i < n && /\s/.test(s[i])) i++;
      if (!key || i >= n || s[i] !== '=') {
        while (i < n && !/\s/.test(s[i])) i++;
        continue;
      }
      i++;
      while (i < n && /\s/.test(s[i])) i++;
      let value = '';
      if (i < n && (s[i] === "'" || s[i] === '"')) {
        const quote = s[i++];
        while (i < n) {
          const ch = s[i];
          if (ch === '\\' && i + 1 < n) { value += s[i + 1]; i += 2; continue; }
          if (ch === quote) { i++; break; }
          value += ch;
          i++;
        }
      } else {
        const rest = s.slice(i);
        const next = /\s+[A-Za-z_][A-Za-z0-9_]*\s*=/.exec(rest);
        if (next && next.index >= 0) {
          value = rest.slice(0, next.index);
          i += next.index;
        } else {
          value = rest;
          i = n;
        }
        value = value.trim();
      }
      const lower = key.toLowerCase();
      if (lower === 'user' || lower === 'username') { out.username = value; recognized++; }
      else if (lower === 'password') { out.password = value; recognized++; }
      else if (lower === 'host' || lower === 'hostaddr') { out.host = value; recognized++; }
      else if (lower === 'port') { out.port = value; recognized++; }
      else if (lower === 'dbname' || lower === 'database') { out.database_name = value; recognized++; }
    }
    if (!recognized) {
      return { error: '未识别到连接参数，请使用 psql "user=... password=... host=... dbname=... port=..." 格式' };
    }
    if (out.port !== undefined && out.port !== '') {
      if (!/^\d+$/.test(out.port) || Number(out.port) < 1 || Number(out.port) > 65535) {
        return { error: '连接串中的端口不合法（需为 1-65535）' };
      }
    }
    return { values: out };
  }

  function fillDsConnString(form, raw) {
    if (!form) return;
    const box = form.querySelector('#ds-conn-msg');
    const parsed = parsePgConnString(raw);
    if (parsed.error) {
      if (box) { box.textContent = parsed.error; box.className = 'hint danger'; }
      const input = form.querySelector('#ds-conn-string');
      if (input) input.focus();
      return;
    }
    const v = parsed.values;
    const filled = [];
    const setVal = function (name, val, label) {
      if (val === undefined || val === null || val === '') return;
      const el = form.querySelector('[name="' + name + '"]');
      if (!el) return;
      el.value = String(val);
      filled.push(label);
    };
    const typeEl = form.querySelector('#ds-type');
    if (typeEl && typeEl.value !== 'postgres') {
      typeEl.value = 'postgres';
      toggleDsTypeFields(form);
    }
    setVal('host', v.host, '主机');
    setVal('port', v.port, '端口');
    setVal('username', v.username, '用户名');
    if (v.password !== undefined && v.password !== '') {
      const pw = form.querySelector('[name="password"]');
      if (pw) { pw.value = String(v.password); filled.push('密码'); }
    }
    const testBox = form.querySelector('#ds-test-result');
    if (testBox) testBox.innerHTML = '';
    clearFormError(form);
    // 默认数据库不自动覆盖：仅当连接串中的 dbname 与当前值（留空时为 postgres）不一致时给出建议。
    const dbEl = form.querySelector('[name="database_name"]');
    const currentDb = dbEl ? String(dbEl.value || '').trim() : '';
    const suggestedDb = v.database_name ? String(v.database_name).trim() : '';
    let dbHint = '';
    if (suggestedDb && suggestedDb !== (currentDb || 'postgres')) {
      dbHint = '连接串中的数据库为「' + suggestedDb + '」，与当前默认数据库不同，未自动填入，可按需手动修改「默认数据库」。';
    }
    if (!filled.length) {
      if (box) {
        box.textContent = dbHint ? '没有可自动填入的字段；' + dbHint : '连接串中没有可填入的字段';
        box.className = dbHint ? 'hint warn' : 'hint danger';
      }
      return;
    }
    if (box) {
      box.textContent = '已填入：' + filled.join('、') + (dbHint ? '。' + dbHint : '');
      box.className = dbHint ? 'hint warn' : 'hint';
    }
    const input = form.querySelector('#ds-conn-string');
    if (input) input.value = '';
  }

  function toggleDsLanFields(root) {
    if (!root) return;
    const enabled = !!(root.querySelector('#ds-lan-enabled') && root.querySelector('#ds-lan-enabled').checked);
    const type = (root.querySelector('#ds-type') || {}).value || 'postgres';
    const supported = !!DB_LAN_DEFAULT_PORTS[type];
    const fields = root.querySelector('#ds-lan-fields');
    if (fields) fields.classList.toggle('hidden', !(enabled && supported));
    const details = root.querySelector('#ds-lan-details');
    if (details) details.classList.toggle('hidden', !supported);
    const lanPort = root.querySelector('#ds-lan-port');
    if (lanPort && !lanPort.value && DB_LAN_DEFAULT_PORTS[type]) {
      lanPort.value = String(DB_LAN_DEFAULT_PORTS[type]);
    }
    const modeSel = root.querySelector('#ds-lan-mode');
    if (modeSel) {
      const isRedis = type === 'redis';
      const ro = modeSel.querySelector('option[value="readonly"]');
      if (ro) ro.disabled = isRedis;
      if (isRedis) modeSel.value = 'readwrite';
    }
    const ipMode = root.querySelector('#ds-lan-ip-mode');
    const wl = root.querySelector('.ds-lan-whitelist-field');
    if (wl && ipMode) {
      wl.classList.toggle('hidden', ['whitelist', 'blacklist'].indexOf(ipMode.value) < 0);
    }
    const keepalive = root.querySelector('[name="keepalive_enabled"]');
    if (enabled && keepalive && !keepalive.checked) keepalive.checked = true;
  }

  function toggleDsTypeFields(root) {
    if (!root) return;
    const sel = root.querySelector('#ds-type');
    if (!sel) return;
    const type = sel.value;
    const isSqlite = type === 'sqlite';
    root.querySelectorAll('.ds-net-fields').forEach(function (el) { el.classList.toggle('hidden', isSqlite); });
    root.querySelectorAll('.ds-sqlite-fields').forEach(function (el) { el.classList.toggle('hidden', !isSqlite); });
    const port = root.querySelector('#ds-port');
    if (port) {
      const def = DB_DEFAULT_PORTS[type];
      port.placeholder = def ? ('默认 ' + def) : '默认端口按类型自动选择';
      const isDefault = !port.value || Object.keys(DB_DEFAULT_PORTS).some(function (k) { return String(DB_DEFAULT_PORTS[k]) === String(port.value); });
      if (!isSqlite && def && isDefault) port.value = String(def);
    }
    const lanPort = root.querySelector('#ds-lan-port');
    if (lanPort) {
      const lanDef = DB_LAN_DEFAULT_PORTS[type];
      const isLanDefault = !lanPort.value || Object.keys(DB_LAN_DEFAULT_PORTS).some(function (k) { return String(DB_LAN_DEFAULT_PORTS[k]) === String(lanPort.value); });
      if (lanDef && isLanDefault) lanPort.value = String(lanDef);
    }
    toggleDsLanFields(root);
  }

  function openDataSourceModal(ds, presetEnvId) {
    const envs = state.environments || [];
    if (!envs.length) {
      toast('请先创建一个环境，再添加数据库数据源', 'warning');
      location.hash = '#/environments';
      return;
    }
    const editing = !!ds;
    const d = ds || {};
    const envId = presetEnvId || d.environment_id || envs[0].id;
    const dbType = d.db_type || 'postgres';
    const isSqlite = dbType === 'sqlite';
    const envOptions = envs.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (e.id === envId ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    const typeOptions = Object.keys(DB_TYPE_OPTIONS).map(function (t) {
      return '<option value="' + t + '"' + (t === dbType ? ' selected' : '') + '>' + esc(DB_TYPE_OPTIONS[t]) + '</option>';
    }).join('');
    const portVal = editing ? d.port : (DB_DEFAULT_PORTS[dbType] || '');
    const allowed = (d.allowed_databases || []).join('\n');
    const masked = (d.masked_columns || []).join('\n');
    const pwPlaceholder = editing ? (d.has_password ? '已保存密码，留空保持不变' : '未保存密码，可填写') : '请输入数据库密码（无密码可留空）';
    const body =
      '<form data-form="datasource-form" id="datasource-form" autocomplete="off"><div class="form-stack">' +
        '<div class="ds-conn-import">' +
          '<div class="form-section-title">从 psql 连接串快捷填入</div>' +
          '<div class="field">' +
            '<div class="input-group">' +
              '<input class="input mono" id="ds-conn-string" type="text" autocomplete="off" spellcheck="false" aria-label="psql 连接串" placeholder="psql &quot;user=... password=... host=... dbname=... port=5432&quot;" />' +
              '<button class="btn btn-soft" type="button" data-action="ds-parse-conn">' + icon('zap', 15) + ' 解析填入</button>' +
            '</div>' +
            '<div class="hint" id="ds-conn-msg">粘贴连接串后点击解析，自动填入类型、主机、端口、用户名和密码；默认数据库不覆盖，不一致时仅提示建议。</div>' +
          '</div>' +
        '</div>' +
        '<input type="hidden" name="id" value="' + esc(editing ? d.id : '') + '" />' +
        '<div><div class="form-section-title">基本信息</div><div class="form-grid">' +
          '<div class="field"><label>所属环境 <span class="req">*</span></label><select class="input" name="environment_id" required>' + envOptions + '</select></div>' +
          '<div class="field"><label>数据源名称 <span class="req">*</span></label><input class="input" name="name" required maxlength="64" value="' + esc(editing ? d.name : '') + '" placeholder="例如：orders-prod" /><div class="hint">同一环境内不可重名。</div></div>' +
          '<div class="field"><label>数据库类型 <span class="req">*</span></label><select class="input" name="db_type" id="ds-type">' + typeOptions + '</select></div>' +
          '<div class="field"><label>备注</label><input class="input" name="description" maxlength="500" value="' + esc(editing ? (d.description || '') : '') + '" placeholder="可选，例如：订单库（只读从库）" /></div>' +
        '</div></div>' +
        '<div class="ds-net-fields' + (isSqlite ? ' hidden' : '') + '"><div class="form-grid">' +
          '<div class="field"><label>主机地址 <span class="req">*</span></label><input class="input mono" name="host" value="' + esc(editing ? d.host : '') + '" placeholder="db.internal 或 10.0.0.20" /></div>' +
          '<div class="field"><label>端口</label><input class="input" type="number" name="port" id="ds-port" min="1" max="65535" value="' + esc(portVal) + '" placeholder="默认端口按类型自动选择" /></div>' +
          '<div class="field"><label>默认数据库</label><input class="input mono" name="database_name" value="' + esc(editing ? d.database_name : '') + '" placeholder="可选；PostgreSQL 留空时使用 postgres" /></div>' +
          '<div class="field"><label>用户名</label><input class="input mono" name="username" value="' + esc(editing ? d.username : '') + '" placeholder="例如：readonly_user" /><div class="hint">PostgreSQL / MySQL / SQL Server 必填。</div></div>' +
        '</div></div>' +
        '<div class="ds-sqlite-fields' + (isSqlite ? '' : ' hidden') + '"><div class="field"><label>SQLite 数据库文件路径 <span class="req">*</span></label><input class="input mono" name="sqlite_path" value="' + esc(editing ? d.sqlite_path : '') + '" placeholder="/absolute/path/app.db 或相对数据目录的路径" /><div class="hint">相对路径以网关数据目录为基准。</div></div></div>' +
        '<div class="field"><label>密码 ' + (editing && d.has_password ? '<span class="badge success">已保存</span>' : '') + '</label><input class="input" type="password" name="password" autocomplete="new-password" placeholder="' + esc(pwPlaceholder) + '" /></div>' +
        '<div><div class="form-section-title">访问模式</div>' +
          '<div class="field"><div class="segmented">' +
            '<label><input type="radio" name="mode" value="readonly"' + ((d.mode || 'readonly') === 'readonly' ? ' checked' : '') + ' /><span>' + icon('lock', 14) + ' 只读</span></label>' +
            '<label><input type="radio" name="mode" value="readwrite"' + (d.mode === 'readwrite' ? ' checked' : '') + ' /><span>' + icon('edit', 14) + ' 读写（写操作默认审批）</span></label>' +
          '</div><div class="hint">只读模式拒绝写入（立即生效，已建立的局域网直连同样被强制只读）；读写模式下危险 SQL 需人工审批。</div></div>' +
        '</div>' +
        '<details class="form-advanced' + (DB_LAN_DEFAULT_PORTS[dbType] ? '' : ' hidden') + '" id="ds-lan-details"' + (d.lan_enabled ? ' open' : '') + '>' +
          '<summary><span class="form-advanced-title">局域网直连网关（开发调试）</span><span class="form-advanced-sub">独立凭据 · 不经 SQL 过滤 · 供局域网设备直连数据库</span><span class="form-advanced-chev">' + icon('chevron', 16) + '</span></summary>' +
          '<div class="form-advanced-body">' +
            '<div class="check-grid">' +
              '<label class="check-row"><input type="checkbox" name="lan_enabled" id="ds-lan-enabled"' + (d.lan_enabled ? ' checked' : '') + ' /><span><b>开启局域网直连网关</b><span>开启时自动启用保活，并复用上游持久化连接，避免一次性凭据重复登录</span></span></label>' +
            '</div>' +
            '<input type="hidden" name="lan_has_password" value="' + (editing && d.has_lan_password ? '1' : '0') + '" />' +
            '<div class="ds-lan-fields' + (d.lan_enabled ? '' : ' hidden') + '" id="ds-lan-fields">' +
              '<div class="form-section-title">独立连接凭据（与 MCP 令牌、上游数据库密码均不同）</div><div class="form-grid">' +
                '<div class="field"><label>监听端口 <span class="req">*</span></label><input class="input" type="number" name="lan_port" id="ds-lan-port" min="1" max="65535" value="' + esc(editing ? (d.lan_port || '') : (DB_LAN_DEFAULT_PORTS[dbType] || '')) + '" placeholder="例如 15432" /><div class="hint">每个数据源必须使用不同端口。</div></div>' +
                '<div class="field"><label>局域网用户名</label><input class="input mono" name="lan_username" value="' + esc(editing ? (d.lan_username || '') : '') + '" placeholder="留空则不校验用户名" /></div>' +
                '<div class="field"><label>局域网连接密码 <span class="req">*</span></label><input class="input" type="password" name="lan_password" autocomplete="new-password" placeholder="' + esc(editing && d.has_lan_password ? '已保存密码，留空保持不变' : '请设置独立的局域网连接密码') + '" /></div>' +
                '<div class="field"><label>上游连接池大小</label><input class="input" type="number" name="lan_pool_size" min="1" max="16" value="' + esc(editing ? (d.lan_pool_size || 1) : 1) + '" /><div class="hint">一次性凭据场景建议保持 1，避免重复登录上游。</div></div>' +
              '</div>' +
              '<div class="form-section-title">权限与来源控制</div><div class="form-grid">' +
                '<div class="field"><label>直连访问模式</label><select class="input" name="lan_access_mode" id="ds-lan-mode">' + opts(DB_LAN_ACCESS_MODES, editing ? (d.lan_access_mode || 'readwrite') : 'readwrite') + '</select><div class="hint">只读模式实时生效（每条语句前重新校验并拦截写语句，无需重连）；数据源访问模式设为只读时直连同样强制只读。Redis 仅支持读写直通，且开启直连时数据源须为读写模式。</div></div>' +
                '<div class="field"><label>来源 IP 控制</label><select class="input" name="lan_ip_mode" id="ds-lan-ip-mode">' + opts(DB_LAN_IP_MODES, editing ? (d.lan_ip_mode || 'inherit') : 'inherit') + '</select></div>' +
                '<div class="field ds-lan-whitelist-field' + (['whitelist', 'blacklist'].indexOf(editing ? (d.lan_ip_mode || 'inherit') : 'inherit') >= 0 ? '' : ' hidden') + '"><label>自定义白名单 / 黑名单</label><textarea class="input mono" name="lan_whitelist" rows="2" spellcheck="false" placeholder="每行一个 IP、CIDR、通配符或范围；自定义白名单模式必填">' + esc((d.lan_whitelist || []).join('\n')) + '</textarea></div>' +
              '</div>' +
            '</div>' +
          '</div>' +
        '</details>' +
        '<details class="form-advanced">' +
          '<summary><span class="form-advanced-title">高级设置</span><span class="form-advanced-sub">查询限制 · 连接与保活 · 启用开关</span><span class="form-advanced-chev">' + icon('chevron', 16) + '</span></summary>' +
          '<div class="form-advanced-body">' +
            '<div class="form-section-title">查询限制</div><div class="form-grid">' +
              '<div class="field"><label>允许访问的数据库</label><textarea class="input mono" name="allowed_databases" rows="2" spellcheck="false" placeholder="每行一个数据库名；留空表示不限制">' + esc(allowed) + '</textarea></div>' +
              '<div class="field"><label>脱敏列</label><textarea class="input mono" name="masked_columns" rows="2" spellcheck="false" placeholder="每行一个列名或 table.column">' + esc(masked) + '</textarea></div>' +
              '<div class="field"><label>最大返回行数</label><div class="input-affix"><input class="input" type="number" name="max_rows" min="1" max="10000" value="' + esc(editing ? d.max_rows : 100) + '" /><span class="affix">行</span></div></div>' +
              '<div class="field"><label>查询超时</label><div class="input-affix"><input class="input" type="number" name="timeout_seconds" min="1" max="300" value="' + esc(editing ? d.timeout_seconds : 15) + '" /><span class="affix">秒</span></div></div>' +
            '</div>' +
            '<div class="form-section-title">连接与保活</div><div class="form-grid">' +
              '<div class="field"><label>连接超时（秒）</label><input class="input" type="number" name="connect_timeout_secs" min="1" max="60" required value="' + esc(editing ? d.connect_timeout_secs : 10) + '" /></div>' +
              '<div class="field"><label>保活间隔（秒）</label><input class="input" type="number" name="keepalive_interval_secs" min="5" max="600" required value="' + esc(editing ? d.keepalive_interval_secs : 30) + '" /></div>' +
              '<div class="field"><label>保活最大连续失败次数</label><input class="input" type="number" name="keepalive_max_missed" min="1" max="10" required value="' + esc(editing ? d.keepalive_max_missed : 3) + '" /></div>' +
            '</div>' +
            '<div class="check-grid section-gap">' +
              '<label class="check-row"><input type="checkbox" name="keepalive_enabled"' + ((editing ? d.keepalive_enabled : true) ? ' checked' : '') + ' /><span><b>启用保活与自动重连</b><span>失败达阈值后按指数退避重连</span></span></label>' +
              '<label class="check-row"><input type="checkbox" name="enabled"' + ((editing ? d.enabled : true) ? ' checked' : '') + ' /><span><b>启用该数据源</b><span>停用后不建立连接，MCP 调用也会被拒绝</span></span></label>' +
            '</div>' +
          '</div>' +
        '</details>' +
        '<div id="ds-test-result" data-morph-skip></div>' +
        '<div class="form-error hidden"></div>' +
      '</div></form>';
    openModal({
      title: editing ? '编辑数据源' : '新增数据源',
      subtitle: editing ? (d.environment_name + ' / ' + d.name + ' · 仅连接信息变化时重置连接') : '保存后凭据加密入库；开启保活时立即在后台建立连接',
      size: 'modal-lg',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" style="margin-right:auto" type="button" data-action="ds-test-draft">' + icon('zap', 14) + ' 测试连接</button>' +
        '<button class="btn btn-ghost" type="button" data-modal-close>取消</button>' +
        '<button class="btn btn-primary" type="submit" form="datasource-form">' + (editing ? '保存修改' : '创建数据源') + '</button>',
      onMount: function (root) {
        toggleDsTypeFields(root);
        toggleDsLanFields(root);
        const lanEnabled = root.querySelector('#ds-lan-enabled');
        if (lanEnabled) lanEnabled.addEventListener('change', function () { toggleDsLanFields(root); });
        const lanIpMode = root.querySelector('#ds-lan-ip-mode');
        if (lanIpMode) lanIpMode.addEventListener('change', function () { toggleDsLanFields(root); });
        const dsType = root.querySelector('#ds-type');
        if (dsType) dsType.addEventListener('change', function () { toggleDsTypeFields(root); });
        const connInput = root.querySelector('#ds-conn-string');
        if (connInput) {
          connInput.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter') {
              ev.preventDefault();
              const form = connInput.closest('form');
              if (form) fillDsConnString(form, connInput.value);
            }
          });
        }
        const focusTarget = connInput || root.querySelector('input[name=name]');
        if (focusTarget) setTimeout(function () { try { focusTarget.focus(); } catch (e) { /* ignore */ } }, 50);
      }
    });
  }

  function collectDataSourcePayload(form) {
    trimFormFields(form);
    const fd = new FormData(form);
    const dbType = trimText(fd.get('db_type')) || 'postgres';
    const payload = {
      environment_id: trimText(fd.get('environment_id')),
      name: trimText(fd.get('name')),
      db_type: dbType,
      host: trimText(fd.get('host')),
      port: Number(fd.get('port') || 0),
      database_name: trimText(fd.get('database_name')),
      username: trimText(fd.get('username')),
      sqlite_path: trimText(fd.get('sqlite_path')),
      mode: trimText(fd.get('mode')) || 'readonly',
      max_rows: Number(fd.get('max_rows') || 100),
      timeout_seconds: Number(fd.get('timeout_seconds') || 15),
      connect_timeout_secs: Number(fd.get('connect_timeout_secs') || 10),
      keepalive_enabled: fd.get('keepalive_enabled') === 'on',
      keepalive_interval_secs: Number(fd.get('keepalive_interval_secs') || 30),
      keepalive_max_missed: Number(fd.get('keepalive_max_missed') || 3),
      allowed_databases: splitList(fd.get('allowed_databases')),
      masked_columns: splitList(fd.get('masked_columns')),
      enabled: fd.get('enabled') === 'on',
      description: trimText(fd.get('description')),
      lan_enabled: fd.get('lan_enabled') === 'on',
      lan_has_password: fd.get('lan_has_password') === '1',
      lan_port: Number(fd.get('lan_port') || 0),
      lan_username: trimText(fd.get('lan_username')),
      lan_pool_size: Number(fd.get('lan_pool_size') || 1),
      lan_access_mode: trimText(fd.get('lan_access_mode')) || 'readwrite',
      lan_ip_mode: trimText(fd.get('lan_ip_mode')) || 'inherit',
      lan_whitelist: splitList(fd.get('lan_whitelist'))
    };
    const pw = trimText(fd.get('password'));
    if (pw) payload.password = pw;
    const lanPw = trimText(fd.get('lan_password'));
    if (lanPw) payload.lan_password = lanPw;
    return { id: trimText(fd.get('id')), payload: payload };
  }

  function validateDataSourcePayload(p) {
    if (!p.environment_id) return '请选择所属环境';
    if (!p.name) return '请输入数据源名称';
    if (p.db_type === 'sqlite') {
      if (!p.sqlite_path) return 'SQLite 数据源必须填写数据库文件路径';
    } else {
      if (!p.host) return '请填写数据库主机地址';
      if (p.port !== 0 && !(p.port >= 1 && p.port <= 65535)) return '端口必须在 1–65535 之间（留空使用默认端口）';
      if (['postgres', 'mysql', 'mssql'].indexOf(p.db_type) >= 0 && !p.username) return '该数据库类型必须填写用户名';
    }
    if (!(p.max_rows >= 1 && p.max_rows <= 10000)) return '最大返回行数必须在 1–10000 之间';
    if (!(p.timeout_seconds >= 1 && p.timeout_seconds <= 300)) return '查询超时必须在 1–300 秒之间';
    if (!(p.connect_timeout_secs >= 1 && p.connect_timeout_secs <= 60)) return '连接超时必须在 1–60 秒之间';
    if (!(p.keepalive_interval_secs >= 5 && p.keepalive_interval_secs <= 600)) return '保活间隔必须在 5–600 秒之间';
    if (!(p.keepalive_max_missed >= 1 && p.keepalive_max_missed <= 10)) return '保活最大连续失败次数必须在 1–10 之间';
    if (p.lan_enabled) {
      if (!DB_LAN_DEFAULT_PORTS[p.db_type]) return '当前数据库类型暂不支持局域网直连网关（仅 PostgreSQL / MySQL / Redis）';
      if (!p.keepalive_enabled) return '开启局域网直连网关时必须同时启用保活与自动重连';
      if (!(p.lan_port >= 1 && p.lan_port <= 65535)) return '局域网网关监听端口必须在 1–65535 之间';
      if (!p.lan_password && !p.lan_has_password) return '开启局域网直连网关必须设置独立的局域网连接密码';
      if (!(p.lan_pool_size >= 1 && p.lan_pool_size <= 16)) return '上游连接池大小必须在 1–16 之间';
      if (p.db_type === 'redis' && p.lan_access_mode === 'readonly') return 'Redis 局域网直连仅支持读写直通模式';
      if (p.db_type === 'redis' && p.mode === 'readonly') return 'Redis 数据源访问模式为只读时不能开启局域网直连网关（直连仅支持读写直通），请改为读写模式或关闭局域网网关';
      if (p.lan_ip_mode === 'whitelist' && !(p.lan_whitelist || []).length) return '自定义白名单模式下至少需要填写一条允许的 IP、网段或范围';
    }
    return '';
  }

  async function dsTestDraft(btn) {
    const form = document.getElementById('datasource-form');
    const box = document.getElementById('ds-test-result');
    if (!form || !box) return;
    clearFormError(form);
    trimFormFields(form);
    const got = collectDataSourcePayload(form);
    const err = validateDataSourcePayload(got.payload);
    if (err) {
      box.innerHTML = '<div class="ds-test-result bad">' + icon('alert', 15) + '<span>' + esc(err) + '</span></div>';
      return;
    }
    const body = Object.assign({}, got.payload);
    if (got.id) body.id = got.id;
    setBtnLoading(btn, true, '测试中…');
    box.innerHTML = '<div class="ds-test-result pending"><span class="btn-spinner"></span><span>正在连接数据库…</span></div>';
    try {
      const res = await api('/datasources/test-connection', { method: 'POST', body: body });
      const r = res.result || {};
      box.innerHTML = '<div class="ds-test-result ok">' + icon('check', 15) + '<span>连接成功' + (r.latency_ms !== undefined ? ' · ' + esc(r.latency_ms) + ' ms' : '') + (r.message ? ' · ' + esc(r.message) : '') + '</span></div>';
    } catch (e) {
      if (e && e.status === 401) return;
      box.innerHTML = '<div class="ds-test-result bad">' + icon('alert', 15) + '<span>连接失败：' + esc(e.message || '未知错误') + '</span></div>';
    } finally {
      setBtnLoading(btn, false);
    }
  }

  async function handleDataSourceForm(form) {
    clearFormError(form);
    const got = collectDataSourcePayload(form);
    const err = validateDataSourcePayload(got.payload);
    if (err) { showFormError(form, err); revealAdvancedForError(form, err); return; }
    const btn = document.querySelector('button[form="datasource-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      if (got.id) {
        const res = await api('/datasources/' + encodeURIComponent(got.id), { method: 'PUT', body: got.payload });
        toast((res && res.message) || '数据源配置已更新', 'success');
      } else {
        await api('/datasources', { method: 'POST', body: got.payload });
        toast('数据源已创建' + (got.payload.keepalive_enabled && got.payload.enabled ? '，正在后台建立保活连接' : ''), 'success');
      }
      closeModal();
      await refreshRoute(true);
    } catch (e) {
      if (e && e.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, e.message || '保存失败');
      revealAdvancedForError(form, e.message || '');
      const el = form.querySelector('.form-error');
      if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }

  async function datasourceAction(id, action, btn) {
    const ds = (state.datasources || []).find(function (d) { return d.id === id; });
    state.actionBusy = (state.actionBusy || 0) + 1;
    iconLoading(btn, true);
    try {
      if (action === 'test') {
        const res = await api('/datasources/' + encodeURIComponent(id) + '/test', { method: 'POST' });
        const r = res.result || {};
        toast('连接测试成功' + (r.latency_ms !== undefined ? '：' + r.latency_ms + ' ms' : '') + (r.message ? ' · ' + r.message : ''), 'success');
      } else {
        const res = await api('/datasources/' + encodeURIComponent(id) + '/' + action, { method: 'POST' });
        const d = res.datasource || {};
        const st = (d.runtime && d.runtime.state) || '';
        const name = (ds && ds.name) || '数据源';
        if (action === 'connect') toast(name + ' 已连接（' + (((DB_STATES[st] || {}).label) || st) + '）', 'success');
        else if (action === 'reconnect') toast(name + ' 已重新连接（' + (((DB_STATES[st] || {}).label) || st) + '）', 'success');
        else if (action === 'disconnect') toast(name + ' 已断开连接并暂停保活', 'success');
      }
    } catch (e) {
      if (e && e.status === 401) return;
      toast(e.message || '操作失败', 'error');
    } finally {
      iconLoading(btn, false);
      state.actionBusy = Math.max(0, (state.actionBusy || 0) - 1);
    }
    if ((state.route === 'datasources' || state.route === 'overview') && !state.modalOpen) {
      await refreshRoute(true);
    }
  }

  async function handleDeleteDataSource(id) {
    const ds = (state.datasources || []).find(function (d) { return d.id === id; });
    if (!ds) return;
    openConfirm({
      title: '删除数据源？',
      message: '确定要删除数据源 <b>' + esc(ds.environment_name + ' / ' + ds.name) + '</b> 吗？',
      body: '<p class="confirm-text" style="margin-top:8px">删除后将立即关闭该数据源的连接、停止保活，并从数据库中移除已加密保存的密码；历史审计日志会保留。此操作不可恢复。</p>',
      confirmLabel: '删除数据源',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/datasources/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('数据源已删除', 'success');
      }
    });
  }

  /* ======================================================================
   * Rules
   * ==================================================================== */

  function matchLines(matches) {
    return (matches || []).map(function (m) {
      const downgraded = m.downgraded_from
        ? ' <span class="badge neutral">原动作：' + actionText(m.downgraded_from) + '</span>'
        : '';
      return '<div class="match-line"><div class="match-line-head"><span>' + esc(m.rule_name) + '</span>' + severityBadge(m.severity) + actionBadge(m.action) + downgraded +
        '<span class="badge outline">' + (m.builtin ? '内置' : '自定义') + '</span><span class="muted mono" style="font-size:11px">' + esc(m.rule_id) + '</span></div>' +
        '<div class="match-snippet">' + esc(m.matched_text) + '</div></div>';
    }).join('');
  }

  function renderRuleTestResult(res) {
    const hasAlert = res.matched && (res.alerted || (res.matches || []).some(function (m) { return m.action === 'alert'; }));
    const cls = res.blocked ? 'danger' : (res.requires_approval ? 'warn' : (hasAlert ? 'info' : 'ok'));
    let title;
    if (res.blocked) title = '将被直接阻止（不会执行，也不能通过审批绕过）';
    else if (res.requires_approval) title = '将进入人工审批（不会立即执行；人工批准后自动执行，超时自动拒绝）';
    else if (hasAlert) title = '命中告警规则（或由环境档位降级为仅告警）：将记录策略告警审计，但命令继续执行';
    else title = '未命中任何危险指令规则，将直接执行';
    const iconName = res.blocked ? 'shield' : (res.requires_approval ? 'approval' : (hasAlert ? 'alert' : 'check'));
    const tierInfo = res.policy_tier ? ' · 生效档位：' + ((POLICY_TIERS[res.policy_tier] || {}).label || res.policy_tier) : '';
    const body = res.matched
      ? matchLines(res.matches)
      : '<div class="hint" style="padding:8px 0 2px">该命令不会触发当前启用的任何规则。检测只做规则评估，不会真正执行命令。</div>';
    return '<div class="test-result ' + cls + '"><div class="test-result-head">' + icon(iconName, 17) + ' ' + esc(title + tierInfo) + '</div><div class="test-result-body">' + body + '</div></div>';
  }

  function tierActionPreview(ruleId) {
    const ta = state.rules && state.rules.tier_actions && state.rules.tier_actions[ruleId];
    if (!ta) return '';
    const parts = ['strict', 'standard', 'relaxed', 'observe'].map(function (k) {
      return ((POLICY_TIERS[k] || {}).label || k) + '：' + actionText(ta[k]);
    });
    return '<div class="rule-desc muted">各档位动作 · ' + esc(parts.join(' / ')) + '</div>';
  }

  function renderBuiltinRule(r) {
    const ids = (state.rules && state.rules.non_downgradable_rule_ids) || [];
    const redLine = ids.indexOf(r.id) >= 0;
    return '<div class="rule-item' + (r.enabled ? '' : ' disabled') + '" data-key="rule-' + esc(r.id) + '">' +
      '<div class="rule-main"><div class="rule-title-row"><b>' + esc(r.name) + '</b>' + severityBadge(r.severity) + actionBadge(r.action) + '<span class="badge outline">' + esc(r.category) + '</span>' + (redLine ? '<span class="badge warn">安全红线</span>' : '') + '</div>' +
        '<div class="rule-desc">' + esc(r.description) + '</div>' +
        tierActionPreview(r.id) +
        '<details class="rule-pattern"><summary>查看匹配模式（正则）</summary><code class="pattern-code">' + esc(r.pattern) + '</code></details></div>' +
      '<div class="rule-controls">' + (redLine
        ? '<span class="hint">不可停用</span>'
        : '<label class="switch" title="' + (r.enabled ? '点击停用' : '点击启用') + '"><input type="checkbox" data-change="toggle-builtin-rule" data-id="' + esc(r.id) + '"' + (r.enabled ? ' checked' : '') + ' /><span class="track"></span></label>') + '</div>' +
      '</div>';
  }

  function renderCustomRule(r) {
    const typeLabel = r.match_type === 'regex' ? '正则' : '关键字';
    return '<div class="rule-item' + (r.enabled ? '' : ' disabled') + '" data-key="rule-' + esc(r.id) + '">' +
      '<div class="rule-main"><div class="rule-title-row"><b>' + esc(r.name) + '</b>' + severityBadge(r.severity) + actionBadge(r.action) + '<span class="badge outline">' + typeLabel + '</span>' + (r.enabled ? '' : '<span class="badge neutral">已停用</span>') + '</div>' +
        (r.description ? '<div class="rule-desc">' + esc(r.description) + '</div>' : '') +
        '<div class="rule-custom-pattern">' + esc(r.pattern) + '</div></div>' +
      '<div class="rule-controls">' +
        '<label class="switch" title="' + (r.enabled ? '点击停用' : '点击启用') + '"><input type="checkbox" data-change="toggle-custom-rule" data-id="' + esc(r.id) + '"' + (r.enabled ? ' checked' : '') + ' /><span class="track"></span></label>' +
        '<button class="icon-btn sm" type="button" data-action="edit-rule" data-id="' + esc(r.id) + '" title="编辑规则">' + icon('edit', 15) + '</button>' +
        '<button class="icon-btn sm danger" type="button" data-action="delete-rule" data-id="' + esc(r.id) + '" title="删除规则">' + icon('trash', 15) + '</button>' +
      '</div></div>';
  }

  function renderSqlRule(r) {
    return '<div class="rule-item' + (r.enabled ? '' : ' disabled') + '" data-key="sql-rule-' + esc(r.id) + '">' +
      '<div class="rule-main"><div class="rule-title-row"><b>' + esc(r.name) + '</b>' + severityBadge(r.severity) + actionBadge(r.action) + '<span class="badge outline">' + esc(r.category) + '</span>' + (r.enabled ? '' : '<span class="badge neutral">已停用</span>') + '</div>' +
        '<div class="rule-desc">' + esc(r.description) + '</div>' +
        '<details class="rule-pattern"><summary>查看触发示例</summary><code class="pattern-code">' + esc(r.example) + '</code></details></div>' +
      '<div class="rule-controls"><label class="switch" title="' + (r.enabled ? '点击停用' : '点击启用') + '"><input type="checkbox" data-change="toggle-sql-rule" data-id="' + esc(r.id) + '"' + (r.enabled ? ' checked' : '') + ' /><span class="track"></span></label></div>' +
      '</div>';
  }

  function renderSqlTestResult(res) {
    if (!res || res.valid === false) {
      return '<div class="test-result danger"><div class="test-result-head">' + icon('alert', 17) + ' SQL 校验未通过，不会执行</div>' +
        '<div class="test-result-body"><div class="match-line"><div class="match-snippet">' + esc((res && res.error) || '无法识别的 SQL 语句') + '</div></div></div></div>';
    }
    const cls = res.requires_approval ? 'warn' : 'ok';
    const title = res.requires_approval
      ? '命中已启用的 SQL 规则，将进入人工审批（批准后执行，超时自动拒绝）'
      : (res.is_read_only ? '只读查询：可通过 query_readonly 执行' : '允许的写入：不会进入审批（需数据源为读写模式）');
    const iconName = res.requires_approval ? 'approval' : 'check';
    const body = res.requires_approval
      ? matchLines(res.matches)
      : '<div class="hint" style="padding:8px 0 2px">语句类型：' + esc(res.kind || '—') + '。检测只做规则评估，不会真正执行 SQL。</div>';
    return '<div class="test-result ' + cls + '"><div class="test-result-head">' + icon(iconName, 17) + ' ' + esc(title) + '</div><div class="test-result-body">' + body + '</div></div>';
  }

  function renderPresetRow(p) {
    return '<div class="rule-item preset-item' + (p.enabled ? '' : ' disabled') + '" data-key="preset-' + esc(p.id) + '">' +
      '<div class="rule-main"><div class="rule-title-row"><b>' + esc(p.name) + '</b>' +
        (p.builtin ? '<span class="badge outline">内置</span>' : '<span class="badge neutral">自定义</span>') +
        (p.enabled ? '' : '<span class="badge neutral">已停用</span>') + '</div>' +
        '<div class="rule-custom-pattern">' + esc(p.template) + '</div>' +
        (p.description ? '<div class="rule-desc">' + esc(p.description) + '</div>' : '') +
      '</div>' +
      '<div class="rule-controls">' +
        '<label class="switch" title="' + (p.enabled ? '点击停用' : '点击启用') + '"><input type="checkbox" data-change="toggle-command-preset" data-id="' + esc(p.id) + '"' + (p.enabled ? ' checked' : '') + ' /><span class="track"></span></label>' +
        '<button class="icon-btn sm" type="button" data-action="edit-command-preset" data-id="' + esc(p.id) + '" title="编辑预设">' + icon('edit', 15) + '</button>' +
        (p.builtin ? '' : '<button class="icon-btn sm danger" type="button" data-action="delete-command-preset" data-id="' + esc(p.id) + '" title="删除预设">' + icon('trash', 15) + '</button>') +
      '</div></div>';
  }

  function commandPresetRowsHtml() {
    const cat = commandPresetCatalog();
    const f = state.presetFilter || { q: '', category: '' };
    const q = String(f.q || '').trim().toLowerCase();
    const presets = cat.presets;
    const filtered = presets.filter(function (p) {
      if (f.category && p.category !== f.category) return false;
      if (!q) return true;
      const hay = [p.name, p.template, p.description || '', presetCategoryLabel(p.category)].join(' ').toLowerCase();
      return hay.indexOf(q) >= 0;
    });
    if (!filtered.length) {
      return '<div class="mini-empty">' + (presets.length ? '没有匹配的预设，试试调整搜索词或分类筛选。' : '还没有命令预设，点击右上角「新增预设」创建。') + '</div>';
    }
    const order = cat.categories.map(function (c) { return c.id; });
    const groups = {};
    filtered.forEach(function (p) {
      const key = p.category || 'custom';
      if (!groups[key]) groups[key] = [];
      groups[key].push(p);
    });
    return Object.keys(groups).sort(function (a, b) {
      const ia = order.indexOf(a), ib = order.indexOf(b);
      return (ia < 0 ? 999 : ia) - (ib < 0 ? 999 : ib);
    }).map(function (key) {
      return '<div class="preset-group"><div class="preset-group-title">' + esc(presetCategoryLabel(key)) +
        '<span class="badge neutral">' + groups[key].length + '</span>' +
        (key === 'service' ? '<span class="hint">会变更服务状态，命中拦截规则时仍需人工审批</span>' : '') +
        '</div>' + groups[key].map(renderPresetRow).join('') + '</div>';
    }).join('');
  }

  function updatePresetsList() {
    const list = document.getElementById('presets-list');
    if (list) list.innerHTML = commandPresetRowsHtml();
  }

  function renderRules() {
    const cat = state.rules;
    if (!cat) return loadingHtml();
    const builtin = cat.builtin || [];
    const custom = cat.custom || [];
    const sql = cat.sql || [];
    const presets = (state.commandPresets && state.commandPresets.presets) || [];
    const enabledBuiltin = builtin.filter(function (r) { return r.enabled; }).length;
    const enabledSql = sql.filter(function (r) { return r.enabled; }).length;
    const enabledPresets = presets.filter(function (p) { return p.enabled; }).length;
    const tab = ['builtin', 'sql', 'custom', 'test', 'presets'].indexOf(state.ruleTab) >= 0 ? state.ruleTab : 'builtin';
    const head = pageHead('拦截规则', '执行前的安全规则：SSH 命令与数据库 SQL 命中已启用规则时进入人工审批、直接阻止或仅告警；支持内置规则、SQL 规则、自定义规则与命令白名单预设，并可按环境策略档位调整执行强度。',
      refreshBtn('refresh-route') +
      (tab === 'presets'
        ? '<button class="btn btn-primary" type="button" data-action="open-add-command-preset">' + icon('plus', 15) + ' 新增预设</button>'
        : '<button class="btn btn-primary" type="button" data-action="open-add-rule">' + icon('plus', 15) + ' 新增规则</button>'));
    const tabs = '<div class="tabs">' +
      '<button class="tab' + (tab === 'builtin' ? ' active' : '') + '" type="button" data-action="rule-tab" data-tab="builtin">' + icon('shield', 14) + ' 内置规则<span class="tab-count token-count">' + enabledBuiltin + ' / ' + builtin.length + '</span></button>' +
      '<button class="tab' + (tab === 'sql' ? ' active' : '') + '" type="button" data-action="rule-tab" data-tab="sql">' + icon('database', 14) + ' SQL 规则<span class="tab-count token-count">' + enabledSql + ' / ' + sql.length + '</span></button>' +
      '<button class="tab' + (tab === 'custom' ? ' active' : '') + '" type="button" data-action="rule-tab" data-tab="custom">' + icon('edit', 14) + ' 自定义规则<span class="tab-count token-count">' + custom.length + '</span></button>' +
      '<button class="tab' + (tab === 'presets' ? ' active' : '') + '" type="button" data-action="rule-tab" data-tab="presets">' + icon('terminal', 14) + ' 命令预设<span class="tab-count token-count">' + enabledPresets + ' / ' + presets.length + '</span></button>' +
      '<button class="tab' + (tab === 'test' ? ' active' : '') + '" type="button" data-action="rule-tab" data-tab="test">' + icon('search', 14) + ' 规则检测</button>' +
      '</div>';
    if (tab === 'presets') {
      const f = state.presetFilter || { q: '', category: '' };
      const catOpts = '<option value="">全部分类</option>' + commandPresetCatalog().categories.map(function (c) {
        return '<option value="' + esc(c.id) + '"' + (f.category === c.id ? ' selected' : '') + '>' + esc(c.label) + '</option>';
      }).join('');
      const roBody = readonlyCatalogHtml(false);
      const roCard = '<details class="ro-card"><summary>' + icon('shield', 14) + ' 查看内置只读白名单（只读模式的固定边界）</summary><div class="perm-readonly">' + roBody + '</div></details>';
      const presetCard = '<div class="card"><div class="card-head"><div><h2>' + icon('terminal', 17) + ' 命令预设库 ' + helpTip('令牌权限选择「命令白名单」时可从预设库勾选模板，也可以手工填写。预设只是允许执行的 argv 范围，不会绕过内置拦截规则与人工审批；内置预设可编辑或停用，自定义预设可删除。') + '</h2></div></div>' +
        '<div class="card-body">' +
          '<div class="hint" style="margin-bottom:10px">这里维护供令牌权限面板使用的 argv 白名单模板预设：支持分类、按名称/命令/说明搜索、启停、编辑与新增；内置预设不可删除。模板按 argv 逐段匹配（<code class="inline-code">*</code> 任意单段、<code class="inline-code">[0-9]+</code> 数字段、<code class="inline-code">/var/log/.*</code> 路径），第一段必须是具体命令名。</div>' +
          '<div class="preset-toolbar"><input class="input" id="preset-search" type="search" placeholder="搜索预设名称、命令模板或说明" autocomplete="off" value="' + esc(f.q || '') + '" /><select class="input" id="preset-category-filter" aria-label="按分类筛选">' + catOpts + '</select></div>' +
          '<div id="presets-list" data-morph-skip>' + commandPresetRowsHtml() + '</div>' +
        '</div></div>';
      return head + tabs + roCard + presetCard;
    }
    if (tab === 'test') {
      const testKind = state.ruleTestKind === 'sql' ? 'sql' : 'command';
      const testPlaceholder = testKind === 'sql'
        ? '输入 SQL，例如：DELETE FROM users 或 DROP TABLE users'
        : '输入命令，例如：rm -rf / 或 systemctl restart payment-api';
      const testEnv = state.ruleTestEnv || '';
      const envOpts = '<option value="">全局默认（严格档位）</option>' + (state.environments || []).map(function (e) {
        const tierLabel = (POLICY_TIERS[e.policy_tier] || {}).label || e.policy_tier || '严格';
        return '<option value="' + esc(e.id) + '"' + (testEnv === e.id ? ' selected' : '') + '>' + esc(e.name) + '（' + esc(tierLabel) + '）</option>';
      }).join('');
      const testCard = '<div class="card"><div class="card-body" style="padding-top:18px"><form data-form="rule-test-form" id="rule-test-form" class="input-group">' +
        '<select class="input rule-test-kind" id="rule-test-kind" name="kind" aria-label="检测类型">' +
          '<option value="command"' + (testKind === 'command' ? ' selected' : '') + '>SSH 命令</option>' +
          '<option value="sql"' + (testKind === 'sql' ? ' selected' : '') + '>SQL 语句</option>' +
        '</select>' +
        '<select class="input rule-test-kind" id="rule-test-env" name="environment_id" aria-label="检测环境" style="' + (testKind === 'sql' ? 'display:none' : '') + '">' + envOpts + '</select>' +
        '<input class="input mono" id="rule-test-input" name="input" placeholder="' + testPlaceholder + '" autocomplete="off" spellcheck="false" />' +
        '<button class="btn btn-dark" type="submit">' + icon('zap', 15) + ' 检测</button></form>' +
        '<div id="rule-test-result" data-morph-skip></div></div></div>';
      return head + tabs + testCard;
    }
    if (tab === 'sql') {
      const size = state.rulePageSize || 8;
      const sl = pageSlice(sql, state.rulePage.sql || 0, size);
      state.rulePage.sql = sl.page;
      const listHtml = sql.length
        ? '<div>' + sl.items.map(renderSqlRule).join('') + '</div>'
        : '<div class="mini-empty">暂无 SQL 规则。</div>';
      const pager = pagerHtml({
        action: 'rule-page', tab: 'sql', page: sl.page, pageCount: sl.pageCount, always: sql.length > size,
        info: '共 ' + sql.length + ' 条 · 每页 ' + size + ' 条 · 第 ' + (sl.page + 1) + ' / ' + sl.pageCount + ' 页'
      });
      const guards = cat.sql_guardrails || [];
      const guardHtml = guards.length
        ? '<div class="sql-guardrail-wrap"><details class="rule-pattern" open><summary>始终生效的硬性护栏（不可关闭）</summary><ul class="sql-guardrail-list">' +
          guards.map(function (g) { return '<li>' + esc(g) + '</li>'; }).join('') + '</ul></details></div>'
        : '';
      const sqlDesc = '数据库写入前的 SQL 护栏：命中已启用规则的危险写入会进入人工审批，批准后才执行；停用某条规则后对应语句不再要求审批，而是直接写入。';
      const listCard = '<div class="card"><div class="card-head"><div><h2>' + icon('database', 17) + ' 数据库 SQL 规则 ' + helpTip(esc(sqlDesc)) + '</h2></div></div>' +
        guardHtml + listHtml + pager + '</div>';
      return head + tabs + listCard;
    }
    const list = tab === 'builtin' ? builtin : custom;
    const size = state.rulePageSize || 8;
    const sl = pageSlice(list, state.rulePage[tab] || 0, size);
    state.rulePage[tab] = sl.page;
    const renderItem = tab === 'builtin' ? renderBuiltinRule : renderCustomRule;
    const desc = tab === 'builtin'
      ? '覆盖系统破坏（删根、格式化、写块设备、关机、Fork 炸弹）、入侵链（下载落地执行、编码执行、反向 Shell、凭据收集、持久化、隧道、横向移动、数据外传、清日志）与破坏性运维（删除业务数据、停服务、防火墙放行等）；按环境策略档位映射为阻止 / 人工审批 / 仅告警。'
      : '自定义黑名单：关键字不区分大小写，多行表示任意一行命中即触发；正则使用 Rust regex（保存前自动校验）。';
    const listHtml = list.length
      ? '<div>' + sl.items.map(renderItem).join('') + '</div>'
      : '<div class="mini-empty">还没有自定义规则，点击右上角「新增规则」创建。</div>';
    const pager = pagerHtml({
      action: 'rule-page', tab: tab, page: sl.page, pageCount: sl.pageCount, always: list.length > size,
      info: '共 ' + list.length + ' 条 · 每页 ' + size + ' 条 · 第 ' + (sl.page + 1) + ' / ' + sl.pageCount + ' 页'
    });
    const listCard = '<div class="card"><div class="card-head"><div><h2>' +
      (tab === 'builtin' ? icon('shield', 17) + ' 内置危险指令规则 ' : icon('edit', 17) + ' 自定义规则 ') + helpTip(esc(desc)) + '</h2></div></div>' + listHtml + pager + '</div>';
    return head + tabs + listCard;
  }

  /* ======================================================================
   * Approvals
   * ==================================================================== */

  function renderExecTerminal(outcome, barTitle) {
    const o = outcome || {};
    const exitText = o.exit_code === null || o.exit_code === undefined ? (o.timed_out ? 'timeout' : 'null') : String(o.exit_code);
    const bad = o.timed_out || o.exit_code !== 0;
    let body = '';
    if (o.stdout) {
      body += '<div class="terminal-label">stdout' + (o.stdout_truncated ? ' · 已截断' : '') + '</div><pre class="term-stdout">' + esc(o.stdout) + '</pre>';
      if (o.stdout_truncated) body += '<div class="term-trunc">输出超过上限，超出部分已丢弃（可调整 max_output_bytes）。</div>';
    }
    if (o.stderr) {
      body += '<div class="terminal-label err">stderr' + (o.stderr_truncated ? ' · 已截断' : '') + '</div><pre class="term-stderr">' + esc(o.stderr) + '</pre>';
      if (o.stderr_truncated) body += '<div class="term-trunc">stderr 超过上限，超出部分已丢弃。</div>';
    }
    if (!o.stdout && !o.stderr) body += '<pre class="term-empty">（命令没有产生输出）</pre>';
    if (o.timed_out) body += '<div class="term-note">命令执行超时，已尝试向远程进程发送 SIGINT 并关闭会话。</div>';
    if (o.signal) body += '<div class="term-note bad">远程进程被信号终止：' + esc(o.signal) + '</div>';
    return '<div class="terminal"><div class="terminal-bar"><span class="terminal-dots"><i></i><i></i><i></i></span><span>' + esc(barTitle || 'exec') + '</span><span class="spacer"></span>' +
      '<span class="term-stat' + (bad ? ' bad' : '') + '">exit ' + esc(exitText) + '</span><span class="term-stat">' + esc(fmtDuration(o.duration_ms)) + '</span></div>' +
      '<div class="terminal-body">' + body + '</div></div>';
  }

  function renderApprovalOutcome(v) {
    const result = v.result;
    let html = '<div class="approval-outcome">';
    const decider = v.decided_by === 'system' ? '系统（自动拒绝）' : (v.decided_by || '—');
    html += '<div class="outcome-line">' + approvalBadge(v.status) + '<span>处理人 <b>' + esc(decider) + '</b></span><span>·</span><span>' + esc(fmtFull(v.decided_at || v.expires_at)) + '</span>' +
      (v.status === 'pending' ? '' : '<span>·</span><span>' + (v.status === 'expired' ? '截止时间前未处理' : '处理完成') + '</span>') + '</div>';
    if (v.status === 'approved' && v.kind === 'db' && v.db_result) {
      const r = v.db_result;
      html += '<div class="db-outcome">' + icon('check', 15) + ' <b>' + esc(r.statement_kind || 'SQL') + ' 执行成功</b>：' + esc(r.message || '') +
        ' · 影响 <b>' + esc(r.affected_rows) + '</b> 行 · 耗时 ' + esc(r.duration_ms) + ' ms</div>';
    } else if (v.status === 'approved' && result) {
      html += renderExecTerminal(result, 'approved / ' + fmtTarget(v));
    }
    if (v.status === 'failed') {
      html += '<div class="outcome-error">' + icon('alert', 15) + ' 已批准，但' + (v.kind === 'db' ? ' SQL 执行失败：' : '命令执行失败：') + esc(v.error || '未知错误') + '</div>';
    }
    if (v.status === 'rejected') {
      html += '<div class="outcome-note"><b>拒绝原因 / 备注：</b>' + esc(v.decision_note || '（未填写）') + '</div>';
    }
    if (v.status === 'expired') {
      html += '<div class="outcome-note">该申请在 ' + esc(fmtFull(v.expires_at)) + ' 前未获人工处理，系统已<b>自动拒绝</b>，' + (v.kind === 'db' ? 'SQL 从未执行。' : '命令从未执行。') + '</div>';
    }
    if (v.decision_note && v.status !== 'rejected') {
      html += '<div class="outcome-note"><b>审批备注：</b>' + esc(v.decision_note) + '</div>';
    }
    html += '</div>';
    return html;
  }

  function renderApprovalCard(v) {
    const pending = v.status === 'pending';
    const isDb = v.kind === 'db';
    const envName = v.environment_name || '';
    const hostLabel = (envName ? envName + ' / ' : '') + v.host_name;
    const targetLabel = isDb
      ? ((envName ? envName + ' / ' : '') + (v.datasource_name || '数据源') + (v.database ? ' · 数据库 ' + v.database : ''))
      : hostLabel;
    let html = '<article class="approval-card ' + esc(v.status) + (isDb ? ' db' : '') + '" data-key="approval-' + esc(v.id) + '">' +
      '<div class="approval-head"><div class="approval-head-left">' + approvalBadge(v.status) +
        (isDb ? '<span class="approval-kind-chip db">' + icon('database', 12) + ' 数据库写入</span>' : '') +
        '<span class="approval-id">#' + esc(v.id.slice(0, 8)) + '</span><span class="hint">请求方：<b style="color:var(--text-2)">' + esc(v.requester) + '</b>' + (v.source_ip ? ' · ' + esc(v.source_ip) : '') + '</span></div>';
    if (pending) {
      html += '<div class="approval-timer">' + icon('clock', 14) + '<span class="countdown" data-expires="' + esc(v.expires_at) + '">--:--</span><span>后自动拒绝</span></div>';
    } else {
      html += '<div class="hint">' + esc(fmtFull(v.decided_at || v.created_at)) + '</div>';
    }
    html += '</div>' +
      '<div class="approval-target">' + icon(isDb ? 'database' : 'server', 15) + '<b>' + esc(targetLabel) + '</b><span class="muted">· 申请于 ' + esc(fmtFull(v.created_at)) + '</span><span class="muted">· 截止 ' + esc(fmtFull(v.expires_at)) + '</span></div>' +
      '<pre class="cmd-block"><span class="prompt">' + (isDb ? 'SQL' : '$') + '</span>' + esc(v.command) + '</pre>';
    if (v.justification) {
      html += '<div class="justification"><b>申请说明</b>' + esc(v.justification) + '</div>';
    }
    html += '<div class="approval-meta">' +
      '<div class="meta-item"><span class="k">命中规则（' + (v.matches || []).length + '）</span><span class="v">' + (v.matches || []).map(function (m) { return '<span class="badge ' + (m.action === 'block' ? 'danger' : 'purple') + '" style="margin:2px 4px 2px 0">' + esc(m.rule_name) + '</span>'; }).join('') + '</span></div>' +
      (isDb
        ? '<div class="meta-item"><span class="k">执行方式</span><span class="v">批准后由网关在目标数据源执行该 SQL</span></div>'
        : '<div class="meta-item"><span class="k">命令超时 / 输出上限</span><span class="v mono">' + esc(v.timeout_secs) + 's · ' + esc(Math.round((v.max_output_bytes || 0) / 1024)) + ' KB</span></div>') +
      '</div>';
    if ((v.matches || []).length) {
      html += '<div class="approval-meta" style="margin-top:8px">' + (v.matches || []).map(function (m) {
        return '<div class="meta-item"><span class="k">' + esc(m.rule_name) + ' · 命中片段</span><span class="v mono" style="font-size:11.5px">' + esc(shortText(m.matched_text, 160)) + '</span></div>';
      }).join('') + '</div>';
    }
    if (pending) {
      html += '<div class="approval-actions">' +
        '<button class="btn btn-approve" type="button" data-action="approval-approve" data-id="' + esc(v.id) + '">' + icon('check', 15) + (isDb ? ' 批准并执行 SQL' : ' 批准并执行') + '</button>' +
        '<button class="btn btn-danger" type="button" data-action="approval-reject" data-id="' + esc(v.id) + '">' + icon('x', 15) + ' 拒绝</button></div>';
    } else {
      html += renderApprovalOutcome(v);
    }
    html += '</article>';
    return html;
  }

  function renderApprovals() {
    const a = state.approvals;
    const filter = a.filter || 'pending';
    const tabs = [
      ['pending', '待审批', true], ['all', '全部', false], ['approved', '已批准并执行', false],
      ['rejected', '已拒绝', false], ['expired', '超时自动拒绝', false], ['failed', '执行失败', false]
    ];
    const head = pageHead('审批中心', '命中人工审批规则的命令与危险 SQL 不直接执行：管理员批准后由网关执行，超时未处理自动拒绝。',
      refreshBtn('approval-refresh'));
    const tabsHtml = '<div class="tabs">' + tabs.map(function (t) {
      return '<button class="tab' + (filter === t[0] ? ' active' : '') + '" type="button" data-action="approval-filter" data-filter="' + t[0] + '">' + t[1] +
        (t[2] && a.pending_count > 0 ? '<span class="tab-count">' + a.pending_count + '</span>' : '') + '</button>';
    }).join('') + '</div>';
    let body;
    if (!a.items || a.items.length === 0) {
      if (filter === 'pending') {
        body = '<div class="card"><div class="empty"><div class="empty-ico" style="background:var(--green-soft);color:var(--green)">' + icon('approval', 24) + '</div><b>当前没有待审批事项</b><p>命中「人工审批」规则的危险命令或数据库写入会出现在这里。</p></div></div>';
      } else {
        body = '<div class="card"><div class="empty"><div class="empty-ico">' + icon('audit', 24) + '</div><b>没有符合条件的审批记录</b><p>切换上方标签查看其他状态。</p></div></div>';
      }
    } else {
      body = '<div class="approval-list">' + a.items.map(renderApprovalCard).join('') + '</div>';
    }
    const total = a.total || 0;
    const limit = a.limit || 30;
    const offset = a.offset || 0;
    const pageNo = Math.floor(offset / limit) + 1;
    const pageCount = Math.max(1, Math.ceil(total / limit));
    const pager = total > 0 ? '<div class="card" style="margin-top:14px"><div class="pagination" style="border-top:none">' +
      '<span class="page-info">共 ' + total + ' 条 · 每页 ' + limit + ' 条 · 第 ' + pageNo + ' / ' + pageCount + ' 页</span>' +
      '<div class="page-btns"><button class="btn btn-sm" type="button" data-action="approval-page" data-dir="prev"' + (offset <= 0 ? ' disabled' : '') + '>上一页</button>' +
      '<button class="btn btn-sm" type="button" data-action="approval-page" data-dir="next"' + (pageNo >= pageCount ? ' disabled' : '') + '>下一页</button></div></div></div>' : '';
    return head + renderPolicyCard() + tabsHtml + body + pager;
  }

  async function refreshApprovals(silent) {
    const filter = state.approvalFilter || 'pending';
    if (!silent && !state.approvals.loaded) {
      state.loading = true;
      state.loadError = null;
      renderPage();
    }
    try {
      const params = new URLSearchParams();
      if (filter !== 'all') params.set('status', filter);
      params.set('limit', '30');
      params.set('offset', String(state.approvals.offset || 0));
      const results = await Promise.all([
        api('/approvals?' + params.toString()),
        api('/settings').catch(function () { return null; })
      ]);
      const data = results[0];
      if (results[1]) state.settings = results[1];
      if (state.route !== 'approvals') return;
      const prevFilter = state.approvals.filter;
      const prevIds = {};
      (state.approvals.items || []).forEach(function (x) { prevIds[x.id] = x.status; });
      const prevCount = state.lastPendingCount;
      const changedSignature = function (items) { return (items || []).map(function (x) { return x.id + ':' + x.status; }).join('|'); };
      const changed = prevFilter !== filter || changedSignature(state.approvals.items) !== changedSignature(data.items) || (state.approvals.pending_count !== data.pending_count);
      let newPending = null;
      if (prevFilter === 'pending' && filter === 'pending') {
        for (let i = 0; i < data.items.length; i++) {
          if (!prevIds[data.items[i].id] && state.approvals.loaded) { newPending = data.items[i]; break; }
        }
      }
      if (!newPending && prevCount !== null && data.pending_count > prevCount) newPending = { command: '有新的危险命令等待审批（共 ' + data.pending_count + ' 条）' };
      state.approvals = { filter: filter, items: data.items || [], total: data.total || 0, pending_count: data.pending_count || 0, limit: data.limit || 30, offset: data.offset || 0, loaded: true };
      state.lastPendingCount = state.approvals.pending_count;
      updatePendingBadge(state.approvals.pending_count);
      if (newPending) toast('有新的危险命令等待审批：' + shortText(newPending.command || '', 60), 'warning');
      state.loading = false;
      state.loadError = null;
      if (!silent || (changed && canAutoRender())) renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      if (!silent) {
        state.loading = false;
        state.loadError = (err && err.message) || '加载审批列表失败';
        renderPage();
      }
    }
  }

  function tickCountdowns() {
    let overdue = false;
    document.querySelectorAll('.countdown[data-expires]').forEach(function (el) {
      const left = new Date(el.dataset.expires).getTime() - Date.now();
      if (isNaN(left)) return;
      if (left <= 0) {
        el.textContent = '已超时';
        el.classList.add('overdue');
        overdue = true;
      } else {
        const s = Math.floor(left / 1000);
        const m = Math.floor(s / 60);
        el.textContent = String(m).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
      }
    });
    if (overdue && state.route === 'approvals' && state.authenticated && !state.expireTimer && !state.modalOpen) {
      state.expireTimer = setTimeout(async function () {
        state.expireTimer = null;
        if (state.route === 'approvals' && state.authenticated && !state.modalOpen) await refreshApprovals(true);
      }, 900);
    }
  }

  /* ======================================================================
   * Audit page & drawer
   * ==================================================================== */

  function buildAuditQuery(includePaging) {
    const f = state.auditFilters;
    const p = new URLSearchParams();
    if (f.q && f.q.trim()) p.set('q', f.q.trim());
    ['category', 'status', 'level', 'environment_id'].forEach(function (k) { if (f[k]) p.set(k, f[k]); });
    const sinceMap = { '1h': 3600000, '24h': 86400000, '7d': 7 * 86400000, '30d': 30 * 86400000 };
    if (f.since === 'today') {
      const dayStart = new Date();
      dayStart.setHours(0, 0, 0, 0);
      p.set('since', dayStart.toISOString());
    } else if (f.since && f.since !== 'all' && sinceMap[f.since]) {
      p.set('since', new Date(Date.now() - sinceMap[f.since]).toISOString());
    }
    if (includePaging) { p.set('limit', String(state.audit.limit)); p.set('offset', String(state.audit.offset)); }
    return p;
  }

  async function fetchAudit() {
    const data = await api('/audit?' + buildAuditQuery(true).toString());
    state.audit.items = data.items || [];
    state.audit.total = data.total || 0;
    state.audit.limit = data.limit || state.audit.limit;
    state.audit.offset = data.offset || 0;
    state.audit.loaded = true;
  }

  async function fetchAuditAndRender() {
    try {
      await fetchAudit();
      state.loading = false;
      state.loadError = null;
      renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      toast(err.message || '加载审计日志失败', 'error');
    }
  }

  const AUDIT_CATEGORIES = { '': '全部类型', ssh: 'SSH', db: '数据库', approval: '审批', policy: '策略', mcp: 'MCP', config: '配置', auth: '认证', security: '安全', system: '系统' };
  const AUDIT_STATUSES = { '': '全部状态', success: '成功', error: '失败', denied: '已拒绝', pending: '待处理' };
  const AUDIT_LEVELS = { '': '全部级别', info: '信息', warn: '警告', error: '错误' };
  const AUDIT_SINCE = { all: '全部时间', today: '今天', '1h': '最近 1 小时', '24h': '最近 24 小时', '7d': '最近 7 天', '30d': '最近 30 天' };

  function renderAudit() {
    const f = state.auditFilters;
    const envs = state.audit.environments || [];
    const envOpts = '<option value="">全部环境</option>' + envs.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (f.environment_id === e.id ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    const head = pageHead('审计日志', '记录命令执行、连接、审批流转、策略命中、MCP 调用与配置变更，可按条件筛选并导出 CSV。',
      refreshBtn('audit-refresh') +
      '<button class="btn btn-sm" type="button" data-action="audit-export">' + icon('download', 15) + ' 导出 CSV</button>' +
      '<button class="btn btn-danger btn-sm" type="button" data-action="audit-prune">' + icon('trash', 14) + ' 清理旧日志</button>');
    const advCount = (f.level ? 1 : 0) + (f.environment_id ? 1 : 0) + ((f.since && f.since !== 'all') ? 1 : 0);
    const showAdv = state.auditMoreOpen || advCount > 0;
    const filterCard = '<div class="card filter-card"><form data-form="audit-filter-form" id="audit-filter-form">' +
      '<div class="filter-toolbar">' +
        searchField({ name: 'q', value: f.q, placeholder: '搜索命令、动作、主机、数据源、详情…' }) +
        '<select class="input" name="category" aria-label="类型">' + opts(AUDIT_CATEGORIES, f.category) + '</select>' +
        '<select class="input" name="status" aria-label="状态">' + opts(AUDIT_STATUSES, f.status) + '</select>' +
        filterMoreBtn(showAdv, advCount) +
        '<span class="spacer"></span>' +
        '<button class="btn btn-dark btn-sm" type="submit">' + icon('filter', 14) + ' 查询</button>' +
        '<button class="btn btn-ghost btn-sm" type="button" data-action="audit-reset">重置</button>' +
      '</div>' +
      '<div class="filter-advanced' + (showAdv ? '' : ' hidden') + '">' +
        '<select class="input" name="level" aria-label="级别">' + opts(AUDIT_LEVELS, f.level) + '</select>' +
        '<select class="input" name="environment_id" aria-label="环境">' + envOpts + '</select>' +
        '<select class="input" name="since" aria-label="时间范围">' + opts(AUDIT_SINCE, f.since) + '</select>' +
      '</div>' +
      '</form></div>';

    let table = '';
    const items = state.audit.items || [];
    if (items.length === 0) {
      table = '<div class="empty"><div class="empty-ico">' + icon('audit', 24) + '</div><b>没有符合条件的审计日志</b><p>调整筛选条件或时间范围后再试。</p></div>';
    } else {
      table = '<div class="table-wrap"><table class="data"><thead><tr><th>时间</th><th>类型 / 动作</th><th>对象</th><th>命令 / 详情摘要</th><th>操作者</th><th>状态</th><th>耗时</th></tr></thead><tbody>';
      items.forEach(function (log) {
        const d = log.detail || {};
        const toolName = (log.category === 'mcp' && d.tool) ? String(d.tool) : '';
        const summary = log.command
          ? shortText(log.command, 70)
          : (d.summary ? shortText(d.summary, 70) : (d.message ? shortText(d.message, 60) : (d.error ? shortText(d.error, 60) : '—')));
        const actionSub = actionLabel(log.action) + (toolName ? ' · ' + toolName : '');
        table += '<tr class="clickable" data-key="audit-' + esc(log.id) + '" data-action="audit-detail" data-id="' + esc(log.id) + '">' +
          '<td class="nowrap"><span class="mono-sm">' + esc(fmtTime(log.ts)) + '</span></td>' +
          '<td><div class="cell-main"><b><span class="level-dot ' + esc(log.level) + '"></span>' + esc(categoryLabel(log.category)) + '</b><span class="cell-sub">' + esc(actionSub) + '</span></div></td>' +
          '<td><span class="cell-sub" style="font-size:12.5px;color:var(--text-2)">' + esc(fmtTarget(log)) + '</span></td>' +
          '<td><div class="cmd-cell" title="' + esc(log.command || summary) + '">' + esc(summary) + '</div></td>' +
          '<td><span class="badge outline">' + esc(log.actor) + '</span></td>' +
          '<td>' + statusBadge(log.status) + '</td>' +
          '<td class="nowrap"><span class="mono-sm">' + esc(fmtDuration(log.duration_ms)) + '</span></td></tr>';
      });
      table += '</tbody></table></div>';
    }
    const total = state.audit.total || 0;
    const pageNo = Math.floor((state.audit.offset || 0) / state.audit.limit) + 1;
    const pageCount = Math.max(1, Math.ceil(total / state.audit.limit));
    const summary = '<div class="audit-summary"><span class="count">共 ' + total + ' 条</span></div>';
    const pager = '<div class="pagination"><span class="page-info">每页 ' + state.audit.limit + ' 条 · 第 ' + pageNo + ' / ' + pageCount + ' 页</span>' +
      '<div class="page-btns"><button class="btn btn-sm" type="button" data-action="audit-page" data-dir="prev"' + ((state.audit.offset || 0) <= 0 ? ' disabled' : '') + '>上一页</button>' +
      '<button class="btn btn-sm" type="button" data-action="audit-page" data-dir="next"' + (pageNo >= pageCount ? ' disabled' : '') + '>下一页</button></div></div>';
    return head + filterCard + '<div class="card">' + summary + table + (total > 0 ? pager : '') + '</div>';
  }

  async function openAuditDrawer(id) {
    try {
      const log = await api('/audit/' + encodeURIComponent(id));
      renderAuditDrawer(log);
    } catch (err) {
      if (err && err.status === 401) return;
      toast(err.message || '读取审计详情失败', 'error');
    }
  }

  function renderAuditDrawer(log) {
    const root = document.getElementById('drawer-root');
    if (!root) return;
    const d = log.detail || {};
    let html = '<div class="drawer-backdrop" data-action="close-drawer-backdrop"></div><aside class="drawer" role="dialog" aria-modal="true" aria-label="审计事件详情">' +
      '<div class="drawer-head"><div><div class="eyebrow">Audit Event #' + esc(log.id) + '</div><h3>' + esc(actionLabel(log.action)) + '</h3></div>' +
        '<button class="icon-btn" type="button" data-action="close-drawer" aria-label="关闭">' + icon('x', 18) + '</button></div>' +
      '<div class="drawer-body">' +
        '<div class="detail-badges">' + statusBadge(log.status) + '<span class="badge ' + (log.level === 'error' ? 'danger' : log.level === 'warn' ? 'warn' : 'info') + '">' + esc(log.level === 'warn' ? '警告' : log.level === 'error' ? '错误' : '信息') + '</span><span class="badge outline">' + esc(categoryLabel(log.category)) + '</span><span class="badge outline">' + esc(log.actor) + '</span></div>' +
        '<div class="kv-grid">' +
          '<div class="kv"><span class="k">时间</span><span class="v">' + esc(fmtFull(log.ts)) + '</span></div>' +
          '<div class="kv"><span class="k">类型 / 动作</span><span class="v">' + esc(categoryLabel(log.category)) + ' · ' + esc(actionLabel(log.action)) + ((log.category === 'mcp' && d.tool) ? ' · ' + esc(d.tool) : '') + '</span></div>' +
          '<div class="kv"><span class="k">环境 / 对象</span><span class="v">' + esc(fmtTarget(log)) + '</span></div>' +
          (log.datasource_name ? '<div class="kv"><span class="k">数据源</span><span class="v">' + esc(log.datasource_name) + (log.datasource_id ? ' <span class="muted mono" style="font-size:11px">' + esc(shortText(log.datasource_id, 12)) + '</span>' : '') + '</span></div>' : '') +
          '<div class="kv"><span class="k">操作者</span><span class="v">' + esc(log.actor) + (log.source_ip ? '（' + esc(log.source_ip) + '）' : '') + '</span></div>' +
          '<div class="kv"><span class="k">耗时 / 退出码</span><span class="v">' + esc(fmtDuration(log.duration_ms)) + (log.exit_code !== null && log.exit_code !== undefined ? ' · exit ' + esc(log.exit_code) : '') + '</span></div>' +
          '<div class="kv"><span class="k">日志 ID</span><span class="v mono">#' + esc(log.id) + '</span></div>' +
        '</div>';
    if (log.command) {
      html += '<div><div class="detail-section-title">执行 / 申请的命令</div><pre class="cmd-block"><span class="prompt">$</span>' + esc(log.command) + '</pre></div>';
    }
    const hasOutput = d.stdout_preview || d.stderr_preview || d.error;
    if (hasOutput) {
      let termBody = '';
      if (d.error) termBody += '<div class="term-note bad">' + esc(d.error) + '</div>';
      if (d.stdout_preview) {
        termBody += '<div class="terminal-label">stdout 预览' + (d.stdout_truncated ? ' · 已截断' : '') + '</div><pre class="term-stdout">' + esc(d.stdout_preview) + '</pre>';
      }
      if (d.stderr_preview) {
        termBody += '<div class="terminal-label err">stderr 预览' + (d.stderr_truncated ? ' · 已截断' : '') + '</div><pre class="term-stderr">' + esc(d.stderr_preview) + '</pre>';
      }
      if (!d.stdout_preview && !d.stderr_preview) termBody += '<pre class="term-empty">（无输出 / 执行前失败）</pre>';
      html += '<div><div class="detail-section-title">输出预览（审计保留片段）</div><div class="terminal"><div class="terminal-bar"><span class="terminal-dots"><i></i><i></i><i></i></span><span>output preview</span><span class="spacer"></span>' +
        '<span class="term-stat' + (log.exit_code !== 0 && log.exit_code !== null && log.exit_code !== undefined ? ' bad' : '') + '">exit ' + esc(log.exit_code === null || log.exit_code === undefined ? '-' : log.exit_code) + '</span><span class="term-stat">' + esc(fmtDuration(log.duration_ms)) + '</span></div>' +
        '<div class="terminal-body">' + termBody + '</div></div></div>';
    }
    if (d.message || d.reason || d.summary) {
      const noteTitle = (d.message || d.reason) ? '说明' : '操作摘要';
      html += '<div><div class="detail-section-title">' + noteTitle + '</div><div class="outcome-note">' + esc(d.message || d.reason || d.summary) + '</div></div>';
    }
    html += '<details class="json-details"><summary>完整事件 JSON</summary><pre class="json-block">' + esc(JSON.stringify(log, null, 2)) + '</pre></details>' +
      '</div></aside>';
    root.innerHTML = html;
    document.body.classList.add('modal-open');
  }

  function closeDrawer() {
    const root = document.getElementById('drawer-root');
    if (!root) return;
    root.innerHTML = '';
    if (!state.modalOpen) document.body.classList.remove('modal-open');
  }

  async function exportAuditCsv(btn) {
    setBtnLoading(btn, true, '导出中…');
    try {
      const res = await fetch('/api/audit/export?' + buildAuditQuery(false).toString(), { credentials: 'same-origin' });
      if (!res.ok) {
        let msg = '导出失败（HTTP ' + res.status + '）';
        try { const data = await res.json(); if (data && data.error && data.error.message) msg = data.error.message; } catch (e) { /* ignore */ }
        if (res.status === 401) { state.authenticated = false; stopPolling(); renderLogin(msg); return; }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get('Content-Disposition') || '';
      const m = cd.match(/filename="([^"]+)"/);
      const name = m ? m[1] : 'audit-logs.csv';
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
      toast('审计日志已导出：' + name, 'success');
    } catch (err) {
      toast(err.message || '导出失败', 'error');
    } finally {
      setBtnLoading(btn, false);
    }
  }

  /* ======================================================================
   * Settings
   * ==================================================================== */

  function renderSettings() {
    const s = state.settings;
    if (!s) return loadingHtml();
    const head = pageHead('设置', '版本更新与自升级、网关运行信息与管理员密码。');
    const runtimeCard = '<div class="card"><div class="card-head"><div><h2>' + icon('info', 17) + ' 运行信息</h2></div></div><div class="card-body"><div class="kv-list">' +
      '<div class="kv-list-row"><span class="k">版本</span><span class="v mono">v' + esc(s.version) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">监听地址</span><span class="v mono">' + esc(s.bind) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">MCP 端点</span><span class="v mono" style="font-size:11.5px">' + esc(s.mcp_url) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">管理界面</span><span class="v">' + (s.ui_enabled ? '<span class="badge success"><span class="dot"></span>已启用</span>' : '<span class="badge warn"><span class="dot"></span>已通过 --no-ui 禁用</span>') + '</span></div>' +
      '<div class="kv-list-row"><span class="k">启动时间</span><span class="v">' + esc(fmtFull(s.started_at)) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">已运行</span><span class="v">' + esc(fmtUptime(s.uptime_secs)) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">数据目录</span><span class="v mono" style="font-size:11.5px">' + esc(s.data_dir) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">凭据文件</span><span class="v mono" style="font-size:11.5px">' + esc(s.credentials_file) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">令牌模式</span><span class="v">' + (s.token_mode === 'stored' ? '数据库哈希存储（可在「MCP 接入」管理多令牌）' : '启动参数 / 环境变量覆盖') + '</span></div>' +
      '</div></div></div>';
    const passwordCard = '<div class="card"><div class="card-head"><div><h2>' + icon('lock', 17) + ' 修改管理员密码 ' + helpTip('修改后其他所有登录会话立即失效。') + '</h2></div></div><div class="card-body">' +
      '<form data-form="password-form" id="password-form" autocomplete="off"><div class="form-stack">' +
        '<div class="field"><label>当前密码</label><input class="input" type="password" name="current_password" autocomplete="current-password" placeholder="输入当前管理员密码" /></div>' +
        '<div class="form-grid"><div class="field"><label>新密码</label><input class="input" type="password" name="new_password" autocomplete="new-password" placeholder="至少 8 个字符" /></div>' +
        '<div class="field"><label>确认新密码</label><input class="input" type="password" name="confirm_password" autocomplete="new-password" placeholder="再次输入新密码" /></div></div>' +
        '<div class="form-error hidden"></div><div style="display:flex;justify-content:flex-end"><button class="btn btn-dark" type="submit">' + icon('check', 15) + ' 更新密码</button></div>' +
      '</div></form></div></div>';
    return head + '<div class="settings-grid"><div class="stack">' + renderUpdateCard() + '</div><div class="stack">' + runtimeCard + passwordCard + '</div></div>';
  }

  /* ======================================================================
   * MCP access page (endpoint config + tokens) & policy card
   * ==================================================================== */

  function mcpEndpointInfo(s) {
    const all = String((s && s.mcp_url) || '');
    const base = all.replace(/\/mcp\/?$/, '');
    const hasBase = base && base !== all;
    return { all: all, ssh: hasBase ? base + '/mcp/ssh' : '', db: hasBase ? base + '/mcp/db' : '' };
  }

  function renderMcpPage() {
    const s = state.settings;
    if (!s) return loadingHtml();
    const tokens = state.tokens || { tokens: [], editable: false, token_mode: 'stored', max_tokens: 50 };
    const items = tokens.tokens || [];
    const enabledCount = items.filter(function (t) { return t.status === 'active'; }).length;
    const tab = state.mcpTab === 'tokens' ? 'tokens' : state.mcpTab === 'lan' ? 'lan' : 'connect';
    const head = pageHead('MCP 接入', '客户端使用 Authorization: Bearer <令牌> 通过 Streamable HTTP 连接；令牌的权限范围决定可见工具。',
      refreshBtn('refresh-route'));
    const tabs = '<div class="tabs">' +
      '<button class="tab' + (tab === 'connect' ? ' active' : '') + '" type="button" data-action="mcp-tab" data-tab="connect">' + icon('plug', 14) + ' 接入信息</button>' +
      '<button class="tab' + (tab === 'tokens' ? ' active' : '') + '" type="button" data-action="mcp-tab" data-tab="tokens">' + icon('key', 14) + ' 令牌管理<span class="tab-count token-count">' + items.length + '</span></button>' +
      '<button class="tab' + (tab === 'lan' ? ' active' : '') + '" type="button" data-action="mcp-tab" data-tab="lan">' + icon('server', 14) + ' 局域网访问' +
        (state.lanAccess && state.lanAccess.enabled ? '<span class="tab-count">' + (state.lanAccess.listener && state.lanAccess.listener.active ? '已开启' : '已启用') + '</span>' : '') + '</button>' +
      '</div>';
    if (tab === 'tokens') {
      return head + tabs + renderTokensCard();
    }
    if (tab === 'lan') {
      return head + tabs + renderLanAccessCard();
    }
    const eps = mcpEndpointInfo(s);
    const sample = '{\n  "mcpServers": {\n    "ssh-gateway": {\n      "type": "http",\n      "url": "' + eps.all + '",\n      "headers": { "Authorization": "Bearer <MCP_TOKEN>" }\n    }\n  }\n}';
    const stdioCmd = 'ssh-mcp-gateway mcp --endpoint ' + eps.all + ' --token <MCP_TOKEN>';
    const epRow = function (name, url, desc) {
      return '<div class="mcp-endpoint-row"><div class="ep-meta"><div class="ep-name">' + esc(name) + '</div><div class="ep-desc">' + esc(desc) + '</div></div>' +
        '<div class="copy-row" style="flex:1 1 240px;min-width:0;margin:0"><code>' + esc(url) + '</code><button class="icon-btn sm" type="button" data-action="copy-text" data-copy="' + esc(url) + '" title="复制端点">' + icon('copy', 15) + '</button></div></div>';
    };
    const mcpCard = '<div class="card"><div class="card-head"><div><h2>' + icon('plug', 17) + ' 接入信息 ' + helpTip('已配置 ' + items.length + ' 个令牌，其中 ' + enabledCount + ' 个生效中。支持 Streamable HTTP 的客户端可直接连接；仅支持 stdio 的客户端使用下方桥接命令。') + '</h2></div></div>' +
      '<div class="card-body form-stack">' +
        '<div><div class="field-label" style="margin-bottom:6px">Streamable HTTP 端点</div><div class="mcp-endpoints">' +
          epRow('统一端点 /mcp', eps.all, '全部工具（SSH + 数据库）') +
          (eps.ssh ? epRow('SSH 专用 /mcp/ssh', eps.ssh, '仅 SSH 工具，需 ssh 权限') : '') +
          (eps.db ? epRow('数据库专用 /mcp/db', eps.db, '仅数据库工具，需 db:read 或 db:write 权限') : '') +
        '</div></div>' +
        '<div><div class="field-label" style="margin-bottom:6px">客户端配置示例（Streamable HTTP）</div><pre class="code-sample">' + esc(sample) + '</pre></div>' +
        '<div><div class="field-label" style="margin-bottom:6px">stdio 桥接命令 ' + helpTip('用于只支持 stdio 的客户端：桥接进程把 stdin/stdout 上的 JSON-RPC 转发到网关。') + '</div><div class="copy-row light"><code>' + esc(stdioCmd) + '</code><button class="icon-btn sm" type="button" data-action="copy-text" data-copy="' + esc(stdioCmd) + '" title="复制命令">' + icon('copy', 15) + '</button></div></div>' +
      '</div></div>';
    return head + tabs + mcpCard;
  }

  function lanModeLabel(mode) {
    if (mode === 'whitelist') return '仅允许白名单';
    if (mode === 'blacklist') return '仅禁止黑名单';
    return '允许全部（黑名单除外）';
  }

  function lanModeHint(mode) {
    if (mode === 'whitelist') return '仅允许白名单中的来源访问；黑名单优先，命中的来源仍会被拒绝。';
    if (mode === 'blacklist') return '默认允许所有来源，仅拒绝黑名单中的来源。';
    return '允许所有来源访问，仅黑名单中的来源会被拒绝。';
  }

  function lanRuleChips(list, emptyText, dimmed) {
    const arr = Array.isArray(list) ? list : [];
    if (!arr.length) return '<span class="hint">' + esc(emptyText) + '</span>';
    return '<div style="display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end' + (dimmed ? ';opacity:.55' : '') + '">' +
      arr.map(function (r) { return '<span class="badge neutral mono" style="font-weight:500">' + esc(r) + '</span>'; }).join('') +
      '</div>';
  }

  function renderLanAccessCard() {
    const lan = state.lanAccess;
    if (!lan) return '<div class="card"><div class="card-body">' + loadingHtml() + '</div></div>';
    const listener = lan.listener || {};
    const mode = lan.mode === 'whitelist' || lan.mode === 'blacklist' ? lan.mode : 'all';
    const enabled = !!lan.enabled;
    const active = !!listener.active;
    const primaryOnlyLoopback = !!lan.primary_loopback_only;
    const statusBadge = !enabled
      ? '<span class="badge neutral">未开启</span>'
      : (active
        ? '<span class="badge success"><span class="dot"></span>运行中</span>'
        : '<span class="badge warn"><span class="dot"></span>已启用 · 未监听</span>');
    const listenerValue = !enabled
      ? '<span class="hint">未开启</span>'
      : (active
        ? '<span class="mono">' + esc(listener.bind || ('0.0.0.0:' + lan.port)) + '</span>'
        : '<span class="badge warn">等待监听</span>');
    const listenerNote = listener.error
      ? '<div class="form-note warn" style="margin-top:10px">' + icon('alert', 15) + '<span>监听异常：' + esc(listener.error) + '</span></div>'
      : '';
    const rulesHelp = '支持单个 IP、CIDR（192.168.1.0/24）、通配（192.168.1.*）、区间（192.168.1.10-192.168.1.100）与 IPv6；黑名单优先于白名单，本机回环来源始终放行。';
    const wl = Array.isArray(lan.whitelist) ? lan.whitelist : [];
    const bl = Array.isArray(lan.blacklist) ? lan.blacklist : [];
    const wlDim = mode !== 'whitelist' && wl.length > 0;
    const kv = '<div class="kv-list">' +
      '<div class="kv-list-row"><span class="k">局域网 MCP 访问</span><span class="v">' + (enabled
        ? '<span class="badge success"><span class="dot"></span>已开启</span>'
        : '<span class="badge neutral">已关闭</span>') + '</span></div>' +
      '<div class="kv-list-row"><span class="k">管理界面监听 ' + helpTip('由启动参数 --bind 决定，管理页面与 API 只通过该地址访问。') + '</span><span class="v"><span class="mono">' + esc(lan.primary_bind || '—') + '</span> ' + (primaryOnlyLoopback ? '<span class="hint">仅本机</span>' : '<span class="badge warn">非回环绑定</span>') + '</span></div>' +
      '<div class="kv-list-row"><span class="k">局域网 MCP 监听 ' + helpTip('开启后监听 0.0.0.0:' + (lan.port || '') + '，仅暴露 /mcp、/mcp/ssh、/mcp/db 与 /healthz。') + '</span><span class="v">' + listenerValue + '</span></div>' +
      '<div class="kv-list-row"><span class="k">IP 访问控制模式 ' + helpTip(rulesHelp) + '</span><span class="v">' + esc(lanModeLabel(mode)) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">白名单' + (wlDim ? ' <span class="hint">当前模式不生效</span>' : '') + '</span><span class="v">' + lanRuleChips(wl, '未配置', wlDim) + '</span></div>' +
      '<div class="kv-list-row"><span class="k">黑名单</span><span class="v">' + lanRuleChips(bl, '未配置', false) + '</span></div>' +
      '</div>';
    const configCard = '<div class="card"><div class="card-head"><div><h2>' + icon('server', 17) + ' 局域网访问 ' + helpTip('开启后除本机回环地址外，局域网内设备也可通过本机 IP 访问 /mcp 端点；所有 MCP 请求仍需携带有效令牌。IP 访问控制只作用于非环回来源。') + '</h2></div>' +
      '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">' + statusBadge +
        '<button class="btn btn-sm" type="button" data-action="lan-edit">' + icon('edit', 14) + ' 编辑设置</button></div></div>' +
      '<div class="card-body">' + kv + listenerNote + '</div></div>';

    const addresses = lan.addresses || [];
    const urlRow = function (label, url) {
      if (!url) return '';
      return '<div class="copy-row light" style="margin-top:6px"><span class="hint" style="flex:none;min-width:68px">' + esc(label) + '</span><code>' + esc(url) + '</code><button class="icon-btn sm" type="button" data-action="copy-text" data-copy="' + esc(url) + '" title="复制地址">' + icon('copy', 15) + '</button></div>';
    };
    const addrRows = addresses.length
      ? addresses.map(function (a) {
        const urls = a.urls || {};
        return '<div style="padding:10px 0;border-top:1px solid var(--border)">' +
          '<div style="display:flex;align-items:center;gap:8px;margin-bottom:2px;flex-wrap:wrap">' +
            '<b class="mono">' + esc(a.ip) + '</b>' +
            (a.private ? '<span class="badge success">局域网</span>' : '<span class="badge neutral">网卡</span>') +
            '<span class="hint">' + esc(a.interface || '') + '</span>' +
          '</div>' +
          urlRow('统一', urls.all) + urlRow('SSH', urls.ssh) + urlRow('数据库', urls.db) +
        '</div>';
      }).join('')
      : '<div class="form-note">' + icon('info', 15) + '<span>未检测到可用的局域网 IPv4 地址，请确认本机已连接局域网。</span></div>';
    const note = enabled
      ? '<div class="form-note" style="margin-bottom:2px">' + icon('info', 15) + '<span>局域网客户端请使用下方地址访问 MCP 端点，并携带有效令牌。</span></div>'
      : '<div class="form-note" style="margin-bottom:2px">' + icon('info', 15) + '<span>局域网访问未开启，下方地址暂不可用；开启后局域网设备即可通过它们访问 MCP 端点。</span></div>';
    const addressCard = '<div class="card"><div class="card-head"><div><h2>' + icon('plug', 17) + ' 本机局域网地址 ' + helpTip('将地址复制到局域网内客户端的 MCP 配置中，并把 Authorization 替换为有效令牌。若系统防火墙拦截，请放行对应端口。') + '</h2></div></div>' +
      '<div class="card-body">' + note + addrRows + '</div></div>';
    return configCard + addressCard;
  }

  function openLanAccessModal() {
    const lan = state.lanAccess;
    if (!lan) return;
    const mode = lan.mode === 'whitelist' || lan.mode === 'blacklist' ? lan.mode : 'all';
    const enabled = !!lan.enabled;
    const modeOptions = [
      ['all', '允许全部（黑名单除外）'],
      ['whitelist', '仅允许白名单'],
      ['blacklist', '仅禁止黑名单']
    ].map(function (o) {
      return '<option value="' + o[0] + '"' + (mode === o[0] ? ' selected' : '') + '>' + o[1] + '</option>';
    }).join('');
    const ruleHelp = '每行一条规则：单个 IP（192.168.1.20）、CIDR（192.168.1.0/24）、通配（192.168.1.*）、区间（192.168.1.10-192.168.1.100）或 IPv6；# 开头为注释。黑名单优先于白名单，本机 127.0.0.1 / ::1 始终放行。';
    const wl = (lan.whitelist || []).join('\n');
    const bl = (lan.blacklist || []).join('\n');
    const body =
      '<form data-form="lan-access-form" id="lan-access-form" autocomplete="off"><div class="form-stack">' +
        '<div class="form-note">' + icon('info', 15) + '<span>当前生效：<b>' + (enabled ? '已开启' : '已关闭') + '</b> · ' + esc(lanModeLabel(mode)) + '。保存后立即生效。</span></div>' +
        '<label class="check-row"><input type="checkbox" name="enabled"' + (enabled ? ' checked' : '') + ' /><span><b>开启局域网 MCP 访问</b><span>监听 0.0.0.0:' + esc(lan.port) + '，仅暴露 /mcp、/mcp/ssh、/mcp/db 与 /healthz；管理界面仍仅通过 ' + esc(lan.primary_bind || '--bind 地址') + ' 访问。</span></span></label>' +
        '<div class="field"><label>IP 访问控制模式 ' + helpTip(ruleHelp) + '</label><select class="input" name="mode" id="lan-mode">' + modeOptions + '</select><div class="hint" id="lan-mode-hint">' + esc(lanModeHint(mode)) + '</div></div>' +
        '<div class="field lan-whitelist-field' + (mode === 'whitelist' ? '' : ' hidden') + '"><label>IP 白名单 ' + helpTip(ruleHelp) + '</label><textarea class="input mono" name="whitelist" rows="5" spellcheck="false" placeholder="每行一条，例如：&#10;192.168.1.0/24&#10;192.168.1.10-192.168.1.20">' + esc(wl) + '</textarea></div>' +
        '<div class="field"><label>IP 黑名单 ' + helpTip(ruleHelp) + '</label><textarea class="input mono" name="blacklist" rows="5" spellcheck="false" placeholder="每行一条被禁止的来源 IP / 网段 / 区间">' + esc(bl) + '</textarea></div>' +
        '<div class="form-error hidden"></div>' +
      '</div></form>';
    openModal({
      title: '编辑局域网访问设置',
      subtitle: '当前状态：' + (enabled ? '已开启' : '已关闭') + ' · ' + lanModeLabel(mode),
      size: '',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button>' +
        '<button class="btn btn-primary" type="submit" form="lan-access-form">' + icon('check', 15) + ' 保存设置</button>',
      onMount: function (root) { toggleLanModeFields(root); }
    });
  }

  function toggleLanModeFields(root) {
    if (!root) return;
    const modeEl = root.querySelector('#lan-mode');
    const mode = modeEl ? modeEl.value : 'all';
    root.querySelectorAll('.lan-whitelist-field').forEach(function (el) {
      el.classList.toggle('hidden', mode !== 'whitelist');
    });
    const hint = root.querySelector('#lan-mode-hint');
    if (hint) hint.textContent = lanModeHint(mode);
  }

  function renderPolicyCard() {
    const s = state.settings;
    if (!s) return '';
    const days = Number(s.audit_retention_days) || 0;
    const timeout = Number(s.approval_timeout_secs) || 0;
    const meta = '审批超时 ' + timeout + ' 秒 · 审计保留 ' + (days > 0 ? days + ' 天' : '永久');
    const collapsed = !!state.policyCollapsed;
    return '<section class="card policy-card' + (collapsed ? ' collapsed' : '') + '">' +
      '<button class="policy-summary" type="button" data-action="toggle-policy" aria-expanded="' + (collapsed ? 'false' : 'true') + '">' +
        '<span class="policy-title">' + icon('shield', 16) + '<b>审计与审批策略</b><span class="hint">' + esc(meta) + '</span></span>' +
        '<span class="policy-toggle">' + (collapsed ? '展开' : '收起') + icon('chevron', 14) + '</span>' +
      '</button>' +
      '<div class="card-body policy-body">' +
        '<form data-form="settings-form" id="settings-form"><div class="form-grid">' +
          '<div class="field"><label>审计日志保留天数 ' + helpTip('后台每 6 小时清理一次超期日志；填 0 表示永久保留（上限 3650 天）。') + '</label><div class="input-affix"><input class="input" type="number" name="audit_retention_days" min="0" max="3650" value="' + esc(s.audit_retention_days) + '" /><span class="affix">天</span></div></div>' +
          '<div class="field"><label>人工审批超时 ' + helpTip('新创建的审批单超过该时间未处理将自动拒绝，命令或 SQL 不会执行（30–3600 秒）。') + '</label><div class="input-affix"><input class="input" type="number" name="approval_timeout_secs" min="30" max="3600" value="' + esc(s.approval_timeout_secs) + '" /><span class="affix">秒</span></div></div>' +
        '</div><div class="form-error hidden"></div>' +
        '<div class="section-gap policy-actions"><button class="btn btn-primary btn-sm" type="submit">' + icon('check', 14) + ' 保存策略</button></div>' +
        '</form>' +
      '</div></section>';
  }

  /* ======================================================================
   * Version & update (GitHub Releases)
   * ==================================================================== */

  function renderUpdateCard() {
    const u = state.update;
    if (!u) return '';
    const latest = u.latest || {};
    const platform = u.platform || '';
    const sourceLabel = { manual: '手动检查', startup: '首次启动后台检查', daily: '定时后台检查' }[u.last_checked_by] || u.last_checked_by || '';
    const pendingRestart = !!u.restart_required;
    const pendingVersion = u.installed_version || latest.version || '';
    const releaseLink = '<a class="btn btn-sm" href="' + esc(latest.url || '#') + '" target="_blank" rel="noopener noreferrer">' + icon('arrow', 14) + ' 查看 Release</a>';
    const notesBlock = latest.notes ? '<details class="release-notes"><summary>查看更新说明</summary><pre>' + esc(latest.notes) + '</pre></details>' : '';
    const published = latest.published_at ? '<span class="hint">发布于 ' + esc(fmtFull(latest.published_at)) + '</span>' : '';

    let status = '';
    let progressHtml = '';
    if (pendingRestart) {
      // Already downloaded & installed: the only remaining step is a restart,
      // so the "download & upgrade" prompt and the finished progress bar are
      // replaced by a single pending-restart panel.
      const restartActions = u.restart_deferred
        ? '<span class="form-note" style="margin:0">' + icon('clock', 15) + '<span>新版本已安装，将在下次启动 ssh-mcp-gateway 时自动生效</span></span>' + releaseLink
        : '<button class="btn btn-primary btn-sm" type="button" data-action="update-restart">' + icon('refresh', 14) + ' 立即重启并更新</button>' +
          '<button class="btn btn-sm" type="button" data-action="update-defer">' + icon('clock', 14) + ' 下次启动时更新</button>' + releaseLink;
      status = '<div class="update-box pending">' +
        '<div class="update-box-head"><span class="badge warn"><span class="dot"></span>' + (u.restart_deferred ? '下次启动生效' : '已安装，待重启生效') + '</span><b class="mono">v' + esc(pendingVersion) + '</b>' + published + '</div>' +
        '<div class="form-note" style="margin-top:10px">' + icon(u.restart_deferred ? 'clock' : 'alert', 15) + '<span>' +
          (u.restart_deferred
            ? '新版本 v' + esc(pendingVersion) + ' 已安装，下次启动服务时自动生效，当前服务不受影响。'
            : '新版本 v' + esc(pendingVersion) + ' 已下载并安装完成。重启服务后生效（会断开当前 SSH 连接，管理员需重新登录）；也可以选择下次启动时生效。') +
        '</span></div>' + notesBlock +
        '<div class="update-actions">' + restartActions + '</div>' +
      '</div>';
    } else if (u.has_update) {
      const upgradeBtn = u.can_self_install
        ? '<button class="btn btn-primary btn-sm" type="button" data-action="update-install">' + icon('download', 14) + ' 下载并升级到 v' + esc(latest.version) + '</button>'
        : '';
      const links = releaseLink +
        (latest.asset_url ? '<a class="btn btn-sm" href="' + esc(latest.asset_url) + '" target="_blank" rel="noopener noreferrer">' + icon('download', 14) + ' 手动下载</a>' : '');
      let warn = '';
      if (!u.can_self_install) {
        warn = '<div class="form-note warn" style="margin-top:10px">' + icon('alert', 15) + '<span>' +
          (latest.asset_url
            ? '该发布包缺少 SHA-256 校验文件，出于安全考虑不支持一键升级，请手动下载安装。'
            : '该版本没有适配当前平台（<code class="inline-code">' + esc(platform) + '</code>）的发布包，请前往 Release 页面查看其他平台或从源码构建。') +
          '</span></div>';
      }
      status = '<div class="update-box has-update">' +
        '<div class="update-box-head"><span class="badge info"><span class="dot"></span>' + (latest.is_preview ? '发现新预览版' : '发现新版本') + '</span>' +
          (latest.is_preview ? '<span class="badge purple">main 构建</span>' : '') +
          '<b class="mono">v' + esc(latest.version) + '</b>' + published + '</div>' +
        notesBlock + warn +
        '<div class="update-actions">' + upgradeBtn + links + '</div>' +
      '</div>';
    } else if (u.last_success_at) {
      status = '<div class="form-note" style="margin-top:12px">' + icon('check', 15) + '<span>当前已是最新版本' +
        (latest.version ? '（GitHub 最新发布：<b class="mono">v' + esc(latest.version) + '</b>）' : '') + '。</span></div>';
    }

    const job = u.install;
    const phase = job && job.phase ? job.phase : 'idle';
    const installing = phase !== 'idle' && !(phase === 'done' && pendingRestart);
    progressHtml = installing ? renderUpdateProgress(job) : '';

    const errorNote = u.last_error && phase !== 'failed'
      ? '<div class="form-note warn" style="margin-top:10px">' + icon('alert', 15) + '<span>上次检查失败：' + esc(u.last_error) + '</span></div>'
      : '';
    const lastCheck = u.last_check_at
      ? esc(fmtFull(u.last_check_at)) + ' · ' + esc(timeAgo(u.last_check_at)) + (sourceLabel ? ' · ' + esc(sourceLabel) : '')
      : '尚未检查';
    return '<div class="card"><div class="card-head"><div><h2>' + icon('download', 17) + ' 版本与更新 ' + helpTip('通过 GitHub Releases 检查新版本，仅提示、不自动下载或安装。') + '</h2></div>' +
      '<button class="btn btn-sm" type="button" data-action="update-check">' + icon('refresh', 14) + ' 检查更新</button></div>' +
      '<div class="card-body"><div class="kv-list">' +
        '<div class="kv-list-row"><span class="k">当前版本</span><span class="v mono">v' + esc(u.current_version) + '</span></div>' +
        '<div class="kv-list-row"><span class="k">运行平台</span><span class="v mono" style="font-size:11.5px">' + esc(platform) + '</span></div>' +
        '<div class="kv-list-row"><span class="k">发布仓库</span><span class="v mono" style="font-size:11.5px">' + esc(u.repo) + '</span></div>' +
        '<div class="kv-list-row"><span class="k">上次检查</span><span class="v" style="font-size:12px">' + lastCheck + '</span></div>' +
      '</div>' + status + errorNote +
      '<div id="update-progress">' + progressHtml + '</div>' +
      '<label class="check-row" style="margin-top:12px"><input type="checkbox" data-change="update-auto-check"' + (u.auto_check ? ' checked' : '') + ' /><span><b>自动检查更新</b></span></label>' +
      '<label class="check-row" style="margin-top:8px"><input type="checkbox" data-change="update-preview"' + (u.preview_channel ? ' checked' : '') + ' /><span><b>接收预览版更新</b></span></label>' +
      '</div></div>';
  }

  function renderUpdateProgress(job) {
    if (!job || !job.phase || job.phase === 'idle') return '';
    const pct = (job.percent === null || job.percent === undefined) ? null : Math.max(0, Math.min(100, Number(job.percent)));
    const done = job.phase === 'done';
    const failed = job.phase === 'failed';
    const width = pct === null ? (job.running ? 30 : 0) : pct;
    const cls = failed ? ' danger' : done ? ' success' : '';
    const sizes = job.total > 0 ? fmtBytes(job.downloaded) + ' / ' + fmtBytes(job.total) : (job.downloaded > 0 ? fmtBytes(job.downloaded) : '');
    const percentText = pct === null ? '' : pct.toFixed(1) + '%';
    const meta = sizes + (percentText ? (sizes ? ' · ' : '') + percentText : '');
    const label = job.message || (done ? '升级完成' : failed ? '升级失败' : '处理中…');
    const ic = failed ? 'alert' : done ? 'check' : (job.phase === 'downloading' ? 'download' : 'refresh');
    return '<div class="update-progress">' +
      '<div class="update-progress-head"><span class="update-progress-msg">' + icon(ic, 14) + ' ' + esc(label) + '</span>' +
        '<span class="update-progress-meta mono">' + esc(meta) + '</span></div>' +
      '<div class="progress' + cls + (job.running && pct === null ? ' indeterminate' : '') + '"><div class="progress-bar" style="width:' + width + '%"></div></div>' +
    '</div>';
  }

  function stopUpdatePolling() {
    if (state.updatePollTimer) { clearInterval(state.updatePollTimer); state.updatePollTimer = null; }
  }

  function startUpdatePolling() {
    if (state.updatePollTimer) return;
    state.updatePollTimer = setInterval(pollUpdateProgress, 500);
  }

  async function pollUpdateProgress() {
    let job;
    try {
      job = await api('/update/progress');
    } catch (err) {
      stopUpdatePolling();
      return;
    }
    if (state.update) state.update.install = job;
    const box = document.getElementById('update-progress');
    if (box) box.innerHTML = renderUpdateProgress(job);
    const busy = !!job.running;
    ['update-install', 'update-check'].forEach(function (act) {
      const b = document.querySelector('[data-action="' + act + '"]');
      if (b) b.disabled = busy;
    });
    if (!busy) {
      stopUpdatePolling();
      if (job.phase === 'done') toast('新版本 v' + (job.version || '') + ' 下载安装完成' + (job.restart_required ? '，请重启服务后生效' : ''), 'success');
      else if (job.phase === 'failed') toast('升级失败：' + (job.error || job.message || '未知错误'), 'error');
      try {
        state.update = await api('/update');
        if (state.route === 'settings') renderPage();
      } catch (e) { /* ignore refresh failure */ }
    }
  }

  async function handleUpdateCheck(btn) {
    setBtnLoading(btn, true, '检查中…');
    try {
      state.update = await api('/update/check', { method: 'POST', body: {} });
      const latest = state.update.latest || {};
      toast(state.update.has_update ? ((latest.is_preview ? '发现新预览版 v' : '发现新版本 v') + latest.version) : '当前已是最新版本', state.update.has_update ? 'info' : 'success');
      if (state.route === 'settings') renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      toast(err.message || '检查更新失败', 'error');
      try {
        state.update = await api('/update');
        if (state.route === 'settings') renderPage();
      } catch (e) { /* ignore */ }
    }
  }

  function openUpdateInstallModal() {
    const u = state.update || {};
    const latest = u.latest || {};
    openConfirm({
      title: '确认下载并升级到 v' + (latest.version || '') + '？',
      message: '将下载适配当前平台（<code class="inline-code">' + esc(u.platform || '') + '</code>）的发布包 <code class="inline-code">' + esc(latest.asset_name || '') + '</code>' +
        (latest.asset_size ? '（' + fmtBytes(latest.asset_size) + '）' : '') +
        '，校验 SHA-256 后替换当前可执行文件；需重启网关服务后新版本才会生效。',
      body: '<p class="confirm-text" style="margin-top:8px">升级期间请保持服务运行；重启前当前版本仍可正常使用。</p>',
      confirmLabel: '确认下载并升级',
      onConfirm: async function () {
        state.update = await api('/update/install', { method: 'POST', body: {} });
        if (state.route === 'settings') renderPage();
        startUpdatePolling();
        toast('已开始下载新版本，可在「版本与更新」中查看进度', 'info');
      }
    });
  }

  function openUpdateRestartModal() {
    const u = state.update || {};
    const version = u.installed_version || '新版本';
    openConfirm({
      title: '立即重启并更新到 v' + version + '？',
      message: '服务将关闭当前所有 SSH 连接并重新启动以加载新版本；管理员登录会话会失效，重启完成后需要重新登录。',
      body: '<p class="confirm-text" style="margin-top:8px">如果暂时不想中断正在进行的操作，可以选择「下次启动时更新」，新版本会在下次启动服务时自动生效。</p>',
      confirmLabel: '重启并更新',
      onConfirm: async function () {
        const res = await api('/update/restart', { method: 'POST', body: {} });
        showRestartOverlay(res.version || version);
      }
    });
  }

  async function handleUpdateDefer(btn) {
    setBtnLoading(btn, true, '保存中…');
    try {
      state.update = await api('/update/defer-restart', { method: 'POST', body: {} });
      toast('已选择下次启动时更新', 'success');
      if (state.route === 'settings') renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      toast(err.message || '保存失败', 'error');
    }
  }

  function showRestartOverlay(version) {
    stopUpdatePolling();
    let el = document.getElementById('restart-overlay');
    if (!el) {
      el = document.createElement('div');
      el.id = 'restart-overlay';
      el.className = 'restart-overlay';
      el.setAttribute('role', 'status');
      el.setAttribute('aria-live', 'assertive');
      document.body.appendChild(el);
    }
    el.innerHTML = '<div class="restart-card">' +
      '<span class="restart-spinner" aria-hidden="true"></span>' +
      '<b>正在重启服务以应用 v' + esc(version || '') + '…</b>' +
      '<p id="restart-status">等待服务重新上线，请勿关闭页面</p>' +
      '</div>';
    pollRestartHealth(Date.now());
  }

  function pollRestartHealth(startedAt) {
    const elapsed = Date.now() - startedAt;
    const statusEl = document.getElementById('restart-status');
    // Give the old process time to stop before probing /healthz.
    if (elapsed < 1500) { setTimeout(function () { pollRestartHealth(startedAt); }, 500); return; }
    fetch('/healthz', { cache: 'no-store' }).then(function (res) {
      if (res.ok) {
        if (statusEl) statusEl.textContent = '新版本已启动，正在刷新页面…';
        setTimeout(function () { location.reload(); }, 500);
      } else {
        throw new Error('not ready');
      }
    }).catch(function () {
      if (elapsed > 90000) {
        if (statusEl) statusEl.textContent = '服务重启超时，请检查服务状态后手动刷新页面';
        return;
      }
      setTimeout(function () { pollRestartHealth(startedAt); }, 600);
    });
  }

  async function handleUpdateAutoChange(el) {
    const enabled = !!el.checked;
    el.disabled = true;
    try {
      state.update = await api('/update/settings', { method: 'PUT', body: { auto_check: enabled } });
      toast(enabled ? '已开启自动检查更新' : '已关闭自动检查更新', 'success');
      if (state.route === 'settings') renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '保存失败', 'error');
    }
  }

  async function handleUpdatePreviewChange(el) {
    const enabled = !!el.checked;
    el.disabled = true;
    try {
      // Only persist the preference: toggling the preview channel must not
      // trigger an update check by itself.
      state.update = await api('/update/settings', { method: 'PUT', body: { preview_channel: enabled } });
      toast(enabled ? '已开启预览版更新（下次检查更新时生效）' : '已关闭预览版更新', 'success');
      if (state.route === 'settings') renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '保存失败', 'error');
    }
  }

  /* ======================================================================
   * MCP token management
   * ==================================================================== */

  const COMMAND_MODE_META = {
    readonly: { label: '只读命令', badge: '只读命令' },
    allowlist: { label: '命令白名单', badge: '白名单' },
    unrestricted: { label: '不受限', badge: '不受限' }
  };

  function grantBadges(tk) {
    const grants = Array.isArray(tk.grants) ? tk.grants : [];
    if (!grants.length) return '<span class="badge outline">无对象权限</span>';
    const envNames = {};
    (state.environments || []).forEach(function (e) { envNames[e.id] = e.name; });
    const all = grants.some(function (g) { return g.resource_id === '*'; });
    let targets = '全部环境';
    if (!all) {
      const names = [];
      grants.forEach(function (g) {
        const n = g.resource_type === 'environment' ? (envNames[g.resource_id] || g.resource_id) : g.resource_id;
        if (names.indexOf(n) < 0) names.push(n);
      });
      targets = names.join('、');
    }
    const modes = grants.map(function (g) { return g.command_mode || 'readonly'; });
    const mode = modes.indexOf('unrestricted') >= 0 ? 'unrestricted'
      : (modes.indexOf('allowlist') >= 0 ? 'allowlist' : 'readonly');
    return '<span class="badge outline">' + icon('shield', 11) + esc(targets) + ' · ' + esc((COMMAND_MODE_META[mode] || {}).badge || mode) + '</span>';
  }

  /**
   * Unified permission editor: 作用范围 (all/specific envs) + 允许的能力
   * (scopes) + SSH 命令边界. The raw grant access level is derived from the
   * selected capabilities, so users never pick overlapping read/exec/write
   * ladders or raw scope strings.
   */
  const DEFAULT_PRESET_CATEGORIES = [
    { id: 'inspect', label: '只读查看' }, { id: 'logs', label: '日志排查' }, { id: 'service', label: '服务管理' },
    { id: 'network', label: '网络诊断' }, { id: 'container', label: '容器 / K8s' }, { id: 'database', label: '数据库运维' },
    { id: 'custom', label: '自定义' }
  ];

  function commandPresetCatalog() {
    const raw = state.commandPresets || {};
    const cats = Array.isArray(raw.categories) && raw.categories.length ? raw.categories : DEFAULT_PRESET_CATEGORIES;
    return {
      presets: Array.isArray(raw.presets) ? raw.presets : [],
      categories: cats,
      readonly: raw.readonly || {}
    };
  }

  function presetCategoryLabel(id) {
    const found = commandPresetCatalog().categories.find(function (c) { return c.id === id; });
    return found ? found.label : (id || '自定义');
  }

  function parseAllowlistLines(text) {
    return String(text || '').split('\n').map(function (s) {
      return s.trim().replace(/\s+/g, ' ');
    }).filter(Boolean);
  }

  /** Built-in readonly catalog (fixed by the gateway, displayed for reference). */
  function readonlyCatalogHtml(withSearch) {
    const ro = commandPresetCatalog().readonly;
    const binaries = Array.isArray(ro.binaries) ? ro.binaries : [];
    const subcommands = Array.isArray(ro.subcommands) ? ro.subcommands : [];
    const fragments = Array.isArray(ro.sensitive_fragments) ? ro.sensitive_fragments : [];
    if (!binaries.length && !subcommands.length) {
      return '<div class="hint">只读白名单暂未加载。</div>';
    }
    const entries = [];
    binaries.forEach(function (b) { entries.push({ label: b, kind: 'bin' }); });
    let subCount = 0;
    subcommands.forEach(function (item) {
      (item.subcommands || []).forEach(function (sub) {
        entries.push({
          label: item.binary === 'journalctl' && sub === '-u' ? 'journalctl -u <unit>' : (item.binary + ' ' + sub),
          kind: 'sub'
        });
        subCount += 1;
      });
    });
    const chips = entries.map(function (item) {
      return '<span class="ro-chip" data-ro-text="' + esc(item.label.toLowerCase()) + '" title="' +
        (item.kind === 'sub' ? '多用途工具的只读子命令' : '内置只读命令') + '"><code>' + esc(item.label) + '</code></span>';
    }).join('');
    const fragChips = fragments.map(function (f) { return '<code class="ro-frag">' + esc(f) + '</code>'; }).join('');
    return '<div class="perm-lib-head"><b>' + icon('shield', 13) + ' 内置只读白名单（由网关固定，不是手填）</b>' +
        '<span>只读模式只放行以下 ' + binaries.length + ' 个单命令与 ' + subCount + ' 个只读子命令，并拒绝 shell 元字符、变量展开与敏感路径；该列表不可在界面修改。</span></div>' +
      (withSearch ? '<input class="input perm-lib-search" type="search" data-ro-search placeholder="搜索只读命令，例如 systemctl / tail / cat" autocomplete="off" />' : '') +
      '<div class="perm-chip-list"' + (withSearch ? ' data-ro-list' : '') + '>' + chips + '</div>' +
      (withSearch ? '<div class="hint" data-ro-empty hidden>没有匹配的只读命令</div>' : '') +
      (fragments.length ? '<details class="perm-ro-details"><summary>始终拦截的敏感路径 / 凭据标记（' + fragments.length + '）</summary><div class="ro-frag-list">' + fragChips + '</div></details>' : '');
  }

  /** Preset picker shown inside the allowlist editor. */
  function presetLibraryHtml() {
    const cat = commandPresetCatalog();
    const presets = cat.presets.filter(function (p) { return p.enabled; });
    const catOpts = '<option value="">全部分类</option>' + cat.categories.map(function (c) {
      return '<option value="' + esc(c.id) + '">' + esc(c.label) + '</option>';
    }).join('');
    const items = presets.map(function (p) {
      const label = presetCategoryLabel(p.category);
      const hay = [p.name, p.template, p.description || '', label].join(' ').toLowerCase();
      return '<label class="perm-preset-item" data-preset-cat="' + esc(p.category) + '" data-preset-hay="' + esc(hay) + '">' +
        '<input type="checkbox" data-preset-check value="' + esc(p.template) + '" />' +
        '<span class="perm-preset-body"><span class="perm-preset-line"><b>' + esc(p.name) + '</b><span class="badge outline">' + esc(label) + '</span></span>' +
        '<code class="perm-preset-template">' + esc(p.template) + '</code>' +
        (p.description ? '<small>' + esc(p.description) + '</small>' : '') +
        '</span></label>';
    }).join('');
    return '<div class="perm-lib-head"><b>' + icon('terminal', 13) + ' 从预设库选择（' + presets.length + ' 条可用）</b>' +
        '<span>点击勾选即可加入上方 argv 白名单，也可以直接手填；预设只决定白名单边界，命中拦截规则时仍会审批或阻止。</span></div>' +
      (state.commandPresets
        ? '<div class="perm-preset-tools"><input class="input" type="search" data-preset-search placeholder="搜索预设名称、命令或分类" autocomplete="off" />' +
            '<select class="input" data-preset-category aria-label="按分类筛选">' + catOpts + '</select></div>' +
          '<div class="perm-preset-list" data-preset-list>' + items + '</div>' +
          '<div class="hint" data-preset-empty hidden>没有匹配的预设</div>'
        : '<div class="hint">预设库暂未加载，仍可在上方手动填写模板；刷新页面后可重试。</div>') +
      '<div class="perm-preset-foot"><button class="btn btn-ghost btn-sm" type="button" data-perm-manage-presets>' + icon('settings', 13) + ' 在后台维护命令预设</button></div>';
  }

  function permissionFieldsHtml(scopes, grants) {
    const envs = state.environments || [];
    const list = Array.isArray(grants) ? grants : [];
    const sc = Array.isArray(scopes) ? scopes : [];
    const chosen = {};
    let all = false;
    list.forEach(function (g) {
      if (g.resource_type !== 'environment') return;
      if (g.resource_id === '*') all = true;
      else chosen[g.resource_id] = true;
    });
    const ssh = sc.indexOf('ssh') >= 0;
    const dbWrite = sc.indexOf('db:write') >= 0;
    const dbRead = dbWrite || sc.indexOf('db:read') >= 0;
    const firstMode = (list.find(function (g) { return g.command_mode; }) || {}).command_mode || 'readonly';
    const allowlist = (list.find(function (g) {
      return g.command_mode === firstMode && Array.isArray(g.command_allowlist) && g.command_allowlist.length;
    }) || {}).command_allowlist || [];
    const envChecks = envs.length
      ? envs.map(function (e) {
          return '<label class="perm-option"><input type="checkbox" name="grant_env" value="' + esc(e.id) + '"' + (chosen[e.id] ? ' checked' : '') + ' /><span class="perm-option-body"><b>' + esc(e.name) + '</b></span></label>';
        }).join('')
      : '<div class="hint">尚未创建环境，可稍后在令牌列表点击「权限」补充授权。</div>';
    const option = function (type, name, value, checked, title, desc, tag) {
      return '<label class="perm-option"><input type="' + type + '" name="' + name + '" value="' + value + '"' + (checked ? ' checked' : '') + ' />' +
        '<span class="perm-option-body"><b>' + title + (tag ? tag : '') + '</b><small>' + desc + '</small></span></label>';
    };
    return '<div class="field"><label>作用范围 <span class="req">*</span></label>' +
        '<div class="perm-seg">' +
          option('radio', 'grant_scope_mode', 'all', all, '全部环境', '包括以后新增的环境、主机与数据源') +
          option('radio', 'grant_scope_mode', 'selected', !all, '指定环境', '仅授权下面勾选的环境') +
        '</div>' +
        '<div class="perm-env-grid" data-perm-envs' + (all ? ' hidden' : '') + '>' + envChecks + '</div>' +
      '</div>' +
      '<div class="field"><label>允许的能力 <span class="req">*</span></label><div class="perm-options">' +
        option('checkbox', 'cap', 'ssh', ssh, 'SSH 主机运维', '查看主机状态、执行命令与重连') +
        option('checkbox', 'cap', 'db:read', dbRead, '数据库只读', '查看数据源、库表结构，执行只读查询') +
        option('checkbox', 'cap', 'db:write', dbWrite, '数据库写入', '执行写入 SQL（execute_write），高风险操作需人工审批；自动包含数据库只读', '<span class="perm-tag danger">高风险</span>') +
      '</div></div>' +
      '<div class="field" data-perm-command' + (ssh ? '' : ' hidden') + '><label>SSH 命令边界</label><div class="perm-options">' +
        option('radio', 'command_mode', 'readonly', firstMode === 'readonly', '只读命令', '只放行内置只读命令，拒绝写入、链式拼接与敏感路径', '<span class="perm-tag">推荐</span>') +
        option('radio', 'command_mode', 'allowlist', firstMode === 'allowlist', '命令白名单', '只放行匹配下方 argv 模板的命令，可从预设库勾选或手填') +
        option('radio', 'command_mode', 'unrestricted', firstMode === 'unrestricted', '不受限', '仅受拦截规则与人工审批约束，可执行任意命令') +
      '</div>' +
      '<div class="perm-readonly" data-perm-readonly' + (firstMode === 'readonly' ? '' : ' hidden') + '>' + readonlyCatalogHtml(true) + '</div>' +
      '<div class="perm-allowlist" data-perm-allowlist' + (firstMode === 'allowlist' ? '' : ' hidden') + '>' +
        '<label class="perm-sub-label">argv 白名单模板 <span class="req">*</span></label>' +
        '<textarea class="input mono" name="command_allowlist" data-perm-allowlist-input rows="4" placeholder="每行一条模板，例如：systemctl status *">' + esc(allowlist.map(function (t) { return t.join(' '); }).join('\n')) + '</textarea>' +
        '<div class="hint">逐段匹配：* 匹配任意单段，[0-9]+ 匹配数字段，/var/log/.* 匹配路径；第一段必须是具体命令名（不能是 * 或正则）。</div>' +
        '<div class="perm-presets" data-perm-presets' + (firstMode === 'allowlist' ? '' : ' hidden') + '>' + presetLibraryHtml() + '</div>' +
      '</div></div>' +
      '<div class="perm-summary" data-perm-summary></div>';
  }

  function selectedPermCaps(form) {
    const caps = new FormData(form).getAll('cap').map(String);
    const ssh = caps.indexOf('ssh') >= 0;
    const dbWrite = caps.indexOf('db:write') >= 0;
    const dbRead = dbWrite || caps.indexOf('db:read') >= 0;
    return { ssh: ssh, dbRead: dbRead, dbWrite: dbWrite };
  }

  function updatePermissionSummary(form) {
    const el = form.querySelector('[data-perm-summary]');
    if (!el) return;
    const fd = new FormData(form);
    const scopeMode = String(fd.get('grant_scope_mode') || 'all');
    let scopeText = '全部环境（含以后新增）';
    if (scopeMode === 'selected') {
      const envs = state.environments || [];
      const names = fd.getAll('grant_env').map(String).map(function (id) {
        const env = envs.find(function (e) { return e.id === id; });
        return env ? env.name : id;
      });
      scopeText = names.length ? ('指定环境：' + names.join('、')) : '尚未选择环境';
    }
    const caps = selectedPermCaps(form);
    const capNames = [];
    if (caps.ssh) capNames.push('SSH 运维');
    if (caps.dbRead) capNames.push('数据库只读');
    if (caps.dbWrite) capNames.push('数据库写入');
    let text = '作用范围 <b>' + esc(scopeText) + '</b> · 能力 <b>' + esc(capNames.length ? capNames.join(' + ') : '未选择') + '</b>';
    if (caps.ssh) {
      const mode = String(fd.get('command_mode') || 'readonly');
      text += ' · SSH 命令边界 <b>' + esc((COMMAND_MODE_META[mode] || {}).label || mode) + '</b>';
      if (mode === 'allowlist') {
        const n = parseAllowlistLines(String(fd.get('command_allowlist') || '')).length;
        text += '（<b>' + n + '</b> 条模板' + (n ? '' : '，需至少 1 条') + '）';
      }
    }
    el.innerHTML = icon('shield', 14) + '<span><b>权限预览</b>：' + text + '</span>';
  }

  function bindPermissionForm(form) {
    if (!form || form.dataset.permBound === '1') return;
    form.dataset.permBound = '1';
    const allowInput = form.querySelector('[data-perm-allowlist-input]');
    const presetWrap = form.querySelector('[data-perm-presets]');
    const roWrap = form.querySelector('[data-perm-readonly]');

    const syncPresetChecks = function () {
      if (!presetWrap) return;
      const lines = parseAllowlistLines(allowInput ? allowInput.value : '');
      presetWrap.querySelectorAll('[data-preset-check]').forEach(function (cb) {
        const tpl = String(cb.value || '').trim().replace(/\s+/g, ' ');
        cb.checked = !!tpl && lines.indexOf(tpl) >= 0;
      });
    };

    const applyPresetFilter = function () {
      if (!presetWrap) return;
      const q = String((presetWrap.querySelector('[data-preset-search]') || {}).value || '').trim().toLowerCase();
      const cat = String((presetWrap.querySelector('[data-preset-category]') || {}).value || '');
      let visible = 0;
      presetWrap.querySelectorAll('.perm-preset-item').forEach(function (item) {
        const ok = (!cat || item.dataset.presetCat === cat) && (!q || String(item.dataset.presetHay || '').indexOf(q) >= 0);
        item.hidden = !ok;
        if (ok) visible += 1;
      });
      const empty = presetWrap.querySelector('[data-preset-empty]');
      if (empty) empty.hidden = visible > 0;
    };

    const sync = function (ev) {
      const target = ev && ev.target;
      const write = form.querySelector('input[name="cap"][value="db:write"]');
      const read = form.querySelector('input[name="cap"][value="db:read"]');
      const sshInput = form.querySelector('input[name="cap"][value="ssh"]');
      if (target && target.name === 'cap') {
        if (target === write && target.checked && read) read.checked = true;
        if (target === read && !target.checked && write) write.checked = false;
      }
      const ssh = !!(sshInput && sshInput.checked);
      const cmdWrap = form.querySelector('[data-perm-command]');
      if (cmdWrap) cmdWrap.hidden = !ssh;
      const mode = ((form.querySelector('input[name="command_mode"]:checked') || {}).value) || 'readonly';
      const allowWrap = form.querySelector('[data-perm-allowlist]');
      if (allowWrap) allowWrap.hidden = !(ssh && mode === 'allowlist');
      if (roWrap) roWrap.hidden = !(ssh && mode === 'readonly');
      if (presetWrap) presetWrap.hidden = !(ssh && mode === 'allowlist');
      const scopeMode = ((form.querySelector('input[name="grant_scope_mode"]:checked') || {}).value) || 'all';
      const envWrap = form.querySelector('[data-perm-envs]');
      if (envWrap) envWrap.hidden = scopeMode !== 'selected';
      syncPresetChecks();
      updatePermissionSummary(form);
    };
    form.addEventListener('change', sync);

    if (allowInput) {
      allowInput.addEventListener('input', function () {
        syncPresetChecks();
        updatePermissionSummary(form);
      });
    }
    if (presetWrap) {
      presetWrap.addEventListener('change', function (ev) {
        const cb = ev.target && ev.target.matches && ev.target.matches('input[data-preset-check]') ? ev.target : null;
        if (!cb || !allowInput) return;
        const tpl = String(cb.value || '').trim().replace(/\s+/g, ' ');
        if (!tpl) return;
        const lines = parseAllowlistLines(allowInput.value);
        const idx = lines.indexOf(tpl);
        if (cb.checked && idx < 0) lines.push(tpl);
        else if (!cb.checked && idx >= 0) lines.splice(idx, 1);
        allowInput.value = lines.join('\n');
        syncPresetChecks();
        updatePermissionSummary(form);
      });
      const search = presetWrap.querySelector('[data-preset-search]');
      if (search) search.addEventListener('input', applyPresetFilter);
      const catSel = presetWrap.querySelector('[data-preset-category]');
      if (catSel) catSel.addEventListener('change', applyPresetFilter);
      presetWrap.addEventListener('click', function (ev) {
        if (!ev.target.closest || !ev.target.closest('[data-perm-manage-presets]')) return;
        ev.preventDefault();
        closeModal();
        state.ruleTab = 'presets';
        if (state.route === 'rules') renderPage();
        else location.hash = '#/rules';
      });
    }
    if (roWrap) {
      const search = roWrap.querySelector('[data-ro-search]');
      if (search) {
        search.addEventListener('input', function () {
          const q = String(search.value || '').trim().toLowerCase();
          let visible = 0;
          roWrap.querySelectorAll('.ro-chip').forEach(function (chip) {
            const ok = !q || String(chip.dataset.roText || '').indexOf(q) >= 0;
            chip.hidden = !ok;
            if (ok) visible += 1;
          });
          const empty = roWrap.querySelector('[data-ro-empty]');
          if (empty) empty.hidden = visible > 0;
        });
      }
    }
    sync();
  }

  /**
   * Read the unified permission editor back into the backend contract:
   * scopes drive tools/list + tool gating, one environment grant per target
   * carries access (derived: write > ssh/exec > read) and command boundary.
   */
  function readPermissionsFromForm(form) {
    const fd = new FormData(form);
    const caps = selectedPermCaps(form);
    if (!caps.ssh && !caps.dbRead) {
      return { error: '至少选择一项能力（SSH 主机运维或数据库读取/写入）' };
    }
    const scopes = [];
    if (caps.ssh) scopes.push('ssh');
    if (caps.dbRead) scopes.push('db:read');
    if (caps.dbWrite) scopes.push('db:write');
    const scopeMode = String(fd.get('grant_scope_mode') || 'all');
    let targets = ['*'];
    if (scopeMode === 'selected') {
      targets = fd.getAll('grant_env').map(String).filter(Boolean);
      if (!targets.length) return { error: '作用范围选择「指定环境」时，至少勾选一个环境' };
    }
    const mode = caps.ssh ? String(fd.get('command_mode') || 'readonly') : 'readonly';
    let allowlist = [];
    if (caps.ssh && mode === 'allowlist') {
      allowlist = String(fd.get('command_allowlist') || '').split('\n').map(function (s) {
        return s.trim();
      }).filter(Boolean).map(function (s) { return s.split(/\s+/); });
      if (!allowlist.length) {
        return { error: '命令白名单模式至少需要一条 argv 模板，例如：systemctl status *' };
      }
    }
    const access = caps.dbWrite ? 'write' : (caps.ssh ? 'exec' : 'read');
    const grants = targets.map(function (id) {
      return {
        resource_type: 'environment',
        resource_id: id,
        access: access,
        command_mode: mode,
        command_allowlist: allowlist
      };
    });
    return { scopes: scopes, grants: grants };
  }

  function renderTokensCard() {
    const t = state.tokens || { tokens: [], editable: false, token_mode: 'stored', max_tokens: 50 };
    const items = t.tokens || [];
    const editable = !!t.editable;
    let rows = '';
    if (!items.length) {
      rows = '<div class="empty compact"><b>还没有 MCP 令牌</b><p>' + (editable ? '新建令牌后即可接入 MCP 客户端。' : '当前令牌由启动参数或环境变量覆盖。') + '</p></div>';
    } else {
      rows = items.map(function (tk) {
        const st = TOKEN_STATUS[tk.status] || { label: tk.status, cls: 'neutral' };
        const actions = editable
          ? '<button class="btn btn-sm" type="button" data-action="token-grants" data-id="' + esc(tk.id) + '">权限</button>' +
            '<button class="btn btn-sm" type="button" data-action="token-rotate" data-id="' + esc(tk.id) + '">' + icon('refresh', 14) + ' 轮换</button>' +
            '<button class="btn btn-sm" type="button" data-action="token-toggle" data-id="' + esc(tk.id) + '" data-enabled="' + (tk.enabled ? '1' : '0') + '">' + (tk.enabled ? '停用' : '启用') + '</button>' +
            '<button class="btn btn-sm btn-danger" type="button" data-action="token-delete" data-id="' + esc(tk.id) + '">' + icon('trash', 14) + ' 删除</button>'
          : '<span class="hint">由启动参数覆盖，暂不可管理</span>';
        const usage = tk.last_used_at
          ? ('最近使用 ' + esc(timeAgo(tk.last_used_at)) + (tk.last_used_ip ? ' · ' + esc(tk.last_used_ip) : ''))
          : '尚未使用';
        return '<div class="token-item" data-key="token-' + esc(tk.id) + '">' +
          '<div class="token-item-main">' +
            '<div class="token-item-title"><b class="token-name">' + esc(tk.name) + '</b><span class="badge ' + st.cls + '"><span class="dot"></span>' + st.label + '</span>' + (tk.is_default ? '<span class="badge outline">默认</span>' : '') + scopeBadges(tk.scopes) + grantBadges(tk) + '</div>' +
            '<div class="token-item-hint"><code class="mono-sm">' + esc(tk.hint) + '</code>' + (tk.note ? '<span class="token-item-note" title="' + esc(tk.note) + '">' + esc(tk.note) + '</span>' : '') + '</div>' +
            '<div class="token-item-meta">' +
              '<span title="最近一次使用时间">' + icon('clock', 12) + esc(usage) + '</span>' +
              '<span>创建于 ' + esc(fmtTime(tk.created_at)) + '</span>' +
              (tk.expires_at ? '<span' + (tk.status === 'expired' ? ' class="overdue"' : '') + '>过期时间 ' + esc(fmtFull(tk.expires_at)) + '</span>' : '<span>永不过期</span>') +
            '</div>' +
          '</div>' +
          '<div class="token-item-actions">' + actions + '</div>' +
        '</div>';
      }).join('');
    }
    const banner = editable ? '' : '<div class="form-note warn" style="margin-bottom:14px">' + icon('alert', 15) + '<span>当前 MCP 访问令牌由 <code class="inline-code">--mcp-token</code> / <code class="inline-code">SSH_MCP_TOKEN</code> 覆盖，下列令牌不会生效。</span></div>';
    return '<div class="card"><div class="card-head"><div><h2>' + icon('key', 17) + ' MCP 令牌管理 ' + helpTip('为不同 AI 客户端分配独立令牌，审计操作者与审批申请人显示为 mcp:名称。明文仅显示一次；停用、轮换或删除后立即失效。最多 ' + esc(t.max_tokens || 50) + ' 个，且至少保留一个启用的令牌。权限面板由「作用范围 + 允许的能力 + SSH 命令边界」统一配置：只读模式展示内置只读白名单，命令白名单模式可从预设库勾选或手填 argv 模板。') + '</h2></div>' +
      '<button class="btn btn-primary btn-sm" type="button" data-action="open-add-token"' + (editable ? '' : ' disabled title="当前由启动参数 / 环境变量覆盖，无法新建"') + '>' + icon('plus', 14) + ' 新建令牌</button></div>' +
      '<div class="card-body">' + banner + '<div class="token-list">' + rows + '</div>' +
      '</div></div>';
  }

  /* ======================================================================
   * Modals: environment, host, rule, quick exec, approvals, prune, rotate
   * ==================================================================== */

  function openEnvModal(env) {
    const editing = !!env;
    const tierSelect = editing
      ? '<div class="field"><label>策略档位</label><div>' + policyTierBadge(env.policy_tier) + ' <span class="hint">在环境卡片底部的策略档位区域点击「调整」进行切换（生产降级需二次确认）</span></div></div>'
      : '<div class="field"><label>策略档位</label><select class="input" name="policy_tier">' +
          Object.keys(POLICY_TIERS).map(function (k) {
            return '<option value="' + k + '"' + (k === 'strict' ? ' selected' : '') + '>' + esc(POLICY_TIERS[k].label) + ' — ' + esc(POLICY_TIERS[k].desc) + '</option>';
          }).join('') +
        '</select><div class="hint">生产环境保持「严格」；测试/预发可用「标准」；开发/本地可用「宽松」；新规则试运行可用「仅观察」。</div></div>';
    openModal({
      title: editing ? '编辑环境' : '新增环境',
      subtitle: editing ? ('环境：' + env.name) : '环境用于对主机分组，例如 prod / staging / 客户 A',
      noAutoFocus: true,
      body: '<form data-form="env-form" id="env-form" autocomplete="off"><div class="form-stack">' +
        '<input type="hidden" name="id" value="' + esc(editing ? env.id : '') + '" />' +
        '<div class="field"><label>环境名称 <span class="req">*</span></label><input class="input" name="name" required maxlength="64" value="' + esc(editing ? env.name : '') + '" placeholder="例如：prod" /><div class="hint">支持中文、字母、数字、_ - .，全局唯一。</div></div>' +
        '<div class="field"><label>描述</label><textarea class="input" name="description" maxlength="500" rows="3" placeholder="可选，例如：生产集群（华东）">' + esc(editing ? (env.description || '') : '') + '</textarea></div>' +
        tierSelect +
        '<div class="form-error hidden"></div>' +
        '</div></form>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="env-form">' + (editing ? '保存修改' : '创建环境') + '</button>',
      onMount: function (root) { const i = root.querySelector('input[name=name]'); if (i) setTimeout(function () { i.focus(); }, 40); }
    });
  }

  function openEnvPolicyModal(env) {
    if (!env) return;
    const current = env.policy_tier || 'strict';
    const options = Object.keys(POLICY_TIERS).map(function (k) {
      return '<option value="' + k + '"' + (k === current ? ' selected' : '') + '>' + esc(POLICY_TIERS[k].label) + ' — ' + esc(POLICY_TIERS[k].desc) + '</option>';
    }).join('');
    const strictWarn = current === 'strict'
      ? '<div class="form-note">' + icon('alert', 15) + '<span>当前为「严格」档位（生产默认）。下调到标准 / 宽松 / 仅观察属于降级操作：会放宽该环境下所有主机的命令拦截强度；勾选确认后才会生效，并写入配置审计。</span></div>' +
        '<label class="check-row"><input type="checkbox" name="confirm" id="env-policy-confirm" /><span><b>我确认下调该环境的策略档位</b><span>「宽松」仍保留主机破坏红线与反向 Shell 拦截；「仅观察」全部规则仅告警</span></span></label>'
      : '';
    openModal({
      title: '环境策略档位 · ' + env.name,
      subtitle: '按环境调整内置危险指令规则的执行强度；自定义规则不受档位影响',
      noAutoFocus: true,
      body: '<form data-form="env-policy-form" id="env-policy-form" autocomplete="off"><div class="form-stack">' +
        '<input type="hidden" name="id" value="' + esc(env.id) + '" />' +
        '<div class="field"><label>当前档位</label><div>' + policyTierBadge(current) + ' <span class="hint">' + esc((POLICY_TIERS[current] || {}).desc || '') + '</span></div></div>' +
        '<div class="field"><label>调整为 <span class="req">*</span></label><select class="input" name="policy_tier" id="env-policy-tier">' + options + '</select>' +
          '<div class="hint">严格：草案基线动作；标准：测试/预发；宽松：仅红线与反向 Shell；仅观察：全部仅告警（新规则试运行）。</div></div>' +
        '<div class="field"><label>变更原因</label><input class="input" name="reason" maxlength="300" placeholder="可选，例如：开发环境降低审批噪声" /></div>' +
        strictWarn +
        '<div class="form-error hidden"></div>' +
        '</div></form>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="env-policy-form">保存档位</button>',
      onMount: function (root) {
        const sel = root.querySelector('#env-policy-tier');
        const conf = root.querySelector('#env-policy-confirm');
        const sync = function () {
          if (!conf) return;
          conf.required = !!(sel && current === 'strict' && sel.value !== 'strict');
        };
        if (sel) sel.addEventListener('change', sync);
        sync();
      }
    });
  }

  function openHostModal(host, presetEnvId) {
    const envs = state.environments || [];
    if (!envs.length) {
      toast('请先创建一个环境，再添加主机', 'warning');
      location.hash = '#/environments';
      return;
    }
    const editing = !!host;
    const h = host || {};
    const authType = h.auth_type || 'password';
    const policy = h.host_key_policy || 'accept_new';
    const envId = presetEnvId || h.environment_id || envs[0].id;
    const autoConnect = editing ? !!h.auto_connect : true;
    const enabled = editing ? !!h.enabled : true;
    const envOptions = envs.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (e.id === envId ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    const body =
      '<form data-form="host-form" id="host-form" autocomplete="off"><div class="form-stack">' +
        '<input type="hidden" name="id" value="' + esc(editing ? h.id : '') + '" />' +
        '<div><div class="form-section-title">基本信息</div><div class="form-grid">' +
          '<div class="field"><label>所属环境 <span class="req">*</span></label><select class="input" name="environment_id" required>' + envOptions + '</select></div>' +
          '<div class="field"><label>主机别名 <span class="req">*</span></label><input class="input" name="name" required maxlength="64" value="' + esc(editing ? h.name : '') + '" placeholder="例如：web-1" /></div>' +
          '<div class="field"><label>主机地址 <span class="req">*</span></label><input class="input mono" name="host" required value="' + esc(editing ? h.host : '') + '" placeholder="10.0.0.10 或 host.example.com" /></div>' +
          '<div class="field"><label>端口 <span class="req">*</span></label><input class="input" type="number" name="port" required min="1" max="65535" value="' + esc(editing ? h.port : 22) + '" /></div>' +
          '<div class="field"><label>登录用户 <span class="req">*</span></label><input class="input mono" name="username" required maxlength="64" value="' + esc(editing ? h.username : '') + '" placeholder="例如：root / deploy" /></div>' +
          '<div class="field"><label>备注</label><input class="input" name="description" maxlength="500" value="' + esc(editing ? (h.description || '') : '') + '" placeholder="可选，例如：生产 Web 节点" /></div>' +
        '</div></div>' +
        '<div><div class="form-section-title">身份认证</div><div class="form-stack">' +
          '<div class="segmented">' +
            '<label><input type="radio" name="auth_type" value="password"' + (authType === 'password' ? ' checked' : '') + ' /><span>' + icon('lock', 14) + ' 密码</span></label>' +
            '<label><input type="radio" name="auth_type" value="private_key"' + (authType === 'private_key' ? ' checked' : '') + ' /><span>' + icon('key', 14) + ' 私钥</span></label>' +
          '</div>' +
          '<div class="form-grid auth-password' + (authType === 'password' ? '' : ' hidden') + '">' +
            '<div class="field span-2"><label>密码 ' + (editing && h.has_password ? '<span class="badge success">已保存</span>' : '') + '</label><input class="input" type="password" name="password" autocomplete="new-password" placeholder="' + (editing ? (h.has_password ? '已保存密码，留空保持不变' : '请输入 SSH 登录密码') : '请输入 SSH 登录密码') + '" /></div>' +
          '</div>' +
          '<div class="form-grid auth-key' + (authType === 'private_key' ? '' : ' hidden') + '">' +
            '<div class="field span-2"><label>私钥内容 ' + (editing && h.has_private_key ? '<span class="badge success">已保存</span>' : '') + '</label><textarea class="input mono" name="private_key" rows="5" spellcheck="false" placeholder="' + (editing ? (h.has_private_key ? '已保存私钥，留空保持不变' : '粘贴 OpenSSH / PEM 私钥内容') : '-----BEGIN OPENSSH PRIVATE KEY-----') + '"></textarea></div>' +
            '<div class="field span-2"><label>私钥口令（passphrase）</label><input class="input" type="password" name="passphrase" autocomplete="new-password" placeholder="' + (editing && h.has_passphrase ? '已保存口令，留空保持不变' : '可选；私钥未加密时留空') + '" />' +
              (editing && h.has_passphrase ? '<label class="check-row" style="margin-top:8px"><input type="checkbox" name="clear_passphrase" /><span><b>清除已保存的私钥口令</b><span>仅当新私钥不再需要口令时勾选</span></span></label>' : '') +
            '</div>' +
          '</div>' +
        '</div></div>' +
        '<details class="form-advanced">' +
          '<summary><span class="form-advanced-title">高级设置</span><span class="form-advanced-sub">主机密钥校验 · 连接池与保活 · 启用开关</span><span class="form-advanced-chev">' + icon('chevron', 16) + '</span></summary>' +
          '<div class="form-advanced-body">' +
            '<div class="form-section-title">主机密钥校验</div><div class="form-grid">' +
              '<div class="field"><label>校验策略</label><select class="input" name="host_key_policy" id="h-policy">' +
                '<option value="accept_new"' + (policy === 'accept_new' ? ' selected' : '') + '>accept_new — 首次信任并固定（推荐）</option>' +
                '<option value="strict"' + (policy === 'strict' ? ' selected' : '') + '>strict — 必须匹配指定指纹</option>' +
                '<option value="insecure"' + (policy === 'insecure' ? ' selected' : '') + '>insecure — 不校验（仅测试）</option>' +
              '</select></div>' +
              '<div class="field"><label>主机密钥指纹（SHA256）</label><input class="input mono" name="host_key_fingerprint" id="h-fingerprint" value="' + esc(editing ? (h.host_key_fingerprint || '') : '') + '" placeholder="SHA256:..." /><div class="hint" id="h-policy-hint"></div></div>' +
            '</div>' +
            '<div class="form-section-title">连接池与保活</div><div class="form-grid">' +
              '<div class="field"><label>保活间隔（秒）</label><input class="input" type="number" name="keepalive_interval_secs" min="1" max="3600" required value="' + esc(editing ? h.keepalive_interval_secs : 30) + '" /></div>' +
              '<div class="field"><label>保活最大连续失败次数</label><input class="input" type="number" name="keepalive_max_missed" min="1" max="10" required value="' + esc(editing ? h.keepalive_max_missed : 3) + '" /></div>' +
              '<div class="field"><label>连接超时（秒）</label><input class="input" type="number" name="connect_timeout_secs" min="1" max="60" required value="' + esc(editing ? h.connect_timeout_secs : 10) + '" /></div>' +
              '<div class="field"><label>最大并发会话数</label><input class="input" type="number" name="max_sessions" min="1" max="32" required value="' + esc(editing ? h.max_sessions : 4) + '" /></div>' +
            '</div>' +
            '<div class="check-grid section-gap">' +
              '<label class="check-row"><input type="checkbox" name="auto_connect"' + (autoConnect ? ' checked' : '') + ' /><span><b>自动连接并保活</b><span>启动 / 保存后立即连接，断线自动重连</span></span></label>' +
              '<label class="check-row"><input type="checkbox" name="enabled"' + (enabled ? ' checked' : '') + ' /><span><b>启用该主机</b><span>停用后不建立连接，ssh_exec 也会拒绝执行</span></span></label>' +
            '</div>' +
          '</div>' +
        '</details>' +
        '<div class="form-error hidden"></div>' +
      '</div></form>';
    openModal({
      title: editing ? '编辑主机' : '新增主机',
      subtitle: editing ? (h.environment_name + ' / ' + h.name + ' · 仅连接信息变化时重置连接池') : '保存后凭据加密入库；开启自动连接时立即在后台建立保活连接',
      size: 'modal-lg',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="host-form">' + (editing ? '保存修改' : '创建主机') + '</button>',
      onMount: function (root) {
        root.querySelectorAll('input[name=auth_type]').forEach(function (r) { r.addEventListener('change', function () { toggleAuthFields(root); }); });
        const pol = root.querySelector('#h-policy');
        if (pol) pol.addEventListener('change', function () { updatePolicyHint(root); });
        const fp = root.querySelector('#h-fingerprint');
        if (fp) fp.addEventListener('input', function () { updatePolicyHint(root); });
        toggleAuthFields(root);
        updatePolicyHint(root);
        const nameInput = root.querySelector('input[name=name]');
        if (nameInput) setTimeout(function () { try { nameInput.focus(); } catch (e) { /* ignore */ } }, 50);
      }
    });
  }

  function toggleAuthFields(root) {
    const checked = root.querySelector('input[name=auth_type]:checked');
    const val = checked ? checked.value : 'password';
    root.querySelectorAll('.auth-password').forEach(function (el) { el.classList.toggle('hidden', val !== 'password'); });
    root.querySelectorAll('.auth-key').forEach(function (el) { el.classList.toggle('hidden', val !== 'private_key'); });
  }

  function updatePolicyHint(root) {
    const pol = root.querySelector('#h-policy');
    const fp = root.querySelector('#h-fingerprint');
    const hint = root.querySelector('#h-policy-hint');
    if (!pol || !hint) return;
    const v = pol.value;
    const hasFp = !!(fp && fp.value.trim());
    let text = '';
    let danger = false;
    if (v === 'accept_new') text = '首次连接自动信任并固定主机密钥指纹（TOFU）；之后若指纹发生变化会拒绝连接。可留空由网关自动学习。';
    else if (v === 'strict') { text = hasFp ? '仅接受与上方 SHA256 指纹完全一致的主机密钥。' : 'strict 策略必须填写主机密钥指纹（SHA256:...），否则无法保存。'; danger = !hasFp; }
    else { text = '接受任意主机密钥，不校验也不固定指纹；仅用于测试环境，存在中间人攻击风险。'; danger = true; }
    hint.textContent = text;
    hint.className = 'hint' + (danger ? ' danger' : '');
  }

  function openCommandPresetModal(preset) {
    const editing = !!preset;
    const p = preset || {};
    const catOpts = commandPresetCatalog().categories.map(function (c) {
      return '<option value="' + esc(c.id) + '"' + ((p.category || 'custom') === c.id ? ' selected' : '') + '>' + esc(c.label) + '</option>';
    }).join('');
    const body =
      '<form data-form="command-preset-form" id="command-preset-form" autocomplete="off"><div class="form-stack">' +
        '<input type="hidden" name="id" value="' + esc(editing ? p.id : '') + '" />' +
        '<div class="form-grid">' +
          '<div class="field"><label>预设名称 <span class="req">*</span></label><input class="input" name="name" required maxlength="48" value="' + esc(editing ? p.name : '') + '" placeholder="例如：重启业务服务" /></div>' +
          '<div class="field"><label>分类</label><select class="input" name="category">' + catOpts + '</select></div>' +
          '<div class="field span-2"><label>argv 白名单模板 <span class="req">*</span></label><input class="input mono" name="template" required maxlength="200" value="' + esc(editing ? p.template : '') + '" placeholder="例如：systemctl status *" spellcheck="false" />' +
            '<div class="hint">单行；按 argv 逐段匹配：<code class="inline-code">*</code> 任意单段，<code class="inline-code">[0-9]+</code> 数字段，<code class="inline-code">/var/log/.*</code> 路径；第一段必须是具体命令名（不能是 * 或正则），禁止 shell 元字符。</div></div>' +
          '<div class="field span-2"><label>说明</label><input class="input" name="description" maxlength="300" value="' + esc(editing ? (p.description || '') : '') + '" placeholder="可选，说明用途与注意事项" /></div>' +
        '</div>' +
        '<label class="check-row"><input type="checkbox" name="enabled"' + (editing ? (p.enabled ? ' checked' : '') : ' checked') + ' /><span><b>启用该预设</b><span>停用后不会出现在令牌权限的预设选择列表中；已保存到令牌上的白名单模板不受影响</span></span></label>' +
        '<div class="form-error hidden"></div>' +
      '</div></form>';
    openModal({
      title: editing ? '编辑命令预设' : '新增命令预设',
      subtitle: '预设仅用于令牌「命令白名单」模式的快速勾选；不会绕过拦截规则与人工审批',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="command-preset-form">' + (editing ? '保存修改' : '创建预设') + '</button>',
      onMount: function (root) {
        const input = root.querySelector('input[name=name]');
        if (input) setTimeout(function () { try { input.focus(); } catch (e) { /* ignore */ } }, 40);
      }
    });
  }

  async function handleCommandPresetForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const id = trimText(fd.get('id'));
    const payload = {
      name: trimText(fd.get('name')),
      description: trimText(fd.get('description')),
      category: trimText(fd.get('category')) || 'custom',
      template: trimText(fd.get('template')),
      enabled: fd.get('enabled') === 'on'
    };
    if (!payload.name) { showFormError(form, '请输入预设名称'); return; }
    if (!payload.template) { showFormError(form, '请输入 argv 白名单模板，例如：systemctl status *'); return; }
    if (payload.template.indexOf('\n') >= 0) { showFormError(form, '预设模板只能填写单条命令'); return; }
    const btn = document.querySelector('button[form="command-preset-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      if (id) {
        await api('/command-presets/' + encodeURIComponent(id), { method: 'PUT', body: payload });
        toast('命令预设已更新', 'success');
      } else {
        await api('/command-presets', { method: 'POST', body: payload });
        toast('命令预设已创建', 'success');
      }
      closeModal();
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
    }
  }

  async function toggleCommandPreset(el) {
    const preset = ((state.commandPresets && state.commandPresets.presets) || []).find(function (p) { return p.id === el.dataset.id; });
    if (!preset) { el.checked = !el.checked; return; }
    const enabled = el.checked;
    el.disabled = true;
    try {
      await api('/command-presets/' + encodeURIComponent(preset.id), {
        method: 'PUT',
        body: {
          name: preset.name,
          description: preset.description || '',
          category: preset.category,
          template: preset.template,
          enabled: enabled
        }
      });
      toast(enabled ? '已启用命令预设' : '已停用命令预设', 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '操作失败', 'error');
    }
  }

  async function handleDeleteCommandPreset(id) {
    const preset = ((state.commandPresets && state.commandPresets.presets) || []).find(function (p) { return p.id === id; });
    if (!preset) return;
    openConfirm({
      title: '删除命令预设？',
      message: '确定要删除预设 <b>' + esc(preset.name) + '</b> 吗？',
      body: '<p class="confirm-text" style="margin-top:8px">模板 <code class="inline-code">' + esc(preset.template) + '</code> 将从预设库移除；已经配置到令牌上的白名单模板不受影响。</p>',
      confirmLabel: '删除预设',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/command-presets/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('命令预设已删除', 'success');
      }
    });
  }

  function openRuleModal(rule) {
    const editing = !!rule;
    const r = rule || {};
    const matchType = r.match_type || 'keyword';
    const body =
      '<form data-form="rule-form" id="rule-form" autocomplete="off"><div class="form-stack">' +
        '<input type="hidden" name="id" value="' + esc(editing ? r.id : '') + '" />' +
        '<div class="form-grid">' +
          '<div class="field"><label>规则名称 <span class="req">*</span></label><input class="input" name="name" required maxlength="64" value="' + esc(editing ? r.name : '') + '" placeholder="例如：禁止重启支付服务" /></div>' +
          '<div class="field"><label>匹配方式 <span class="req">*</span></label><select class="input" name="match_type" id="rule-match-type"><option value="keyword"' + (matchType === 'keyword' ? ' selected' : '') + '>关键字（不区分大小写，多行任一命中）</option><option value="regex"' + (matchType === 'regex' ? ' selected' : '') + '>正则表达式（Rust regex）</option></select></div>' +
          '<div class="field span-2"><label>说明</label><input class="input" name="description" maxlength="300" value="' + esc(editing ? (r.description || '') : '') + '" placeholder="可选，说明为什么要拦截这类命令" /></div>' +
          '<div class="field span-2"><label>匹配内容 <span class="req">*</span></label><textarea class="input mono" name="pattern" id="rule-pattern" rows="4" required spellcheck="false" placeholder="关键字示例：&#10;orders_prod&#10;order_db&#10;正则示例：systemctl\\s+restart\\s+payment">' + esc(editing ? r.pattern : '') + '</textarea><div class="hint" id="rule-pattern-hint"></div></div>' +
          '<div class="field"><label>命中后的动作</label><select class="input" name="action">' +
            '<option value="approval"' + ((r.action || 'approval') === 'approval' ? ' selected' : '') + '>人工审批 — 拦截并生成审批单，批准后执行；超时自动拒绝</option>' +
            '<option value="block"' + (r.action === 'block' ? ' selected' : '') + '>直接阻止 — 不允许执行，也不能申请审批</option>' +
            '<option value="alert"' + (r.action === 'alert' ? ' selected' : '') + '>仅告警 — 记录策略告警审计后放行（不打断执行）</option>' +
          '</select></div>' +
          '<div class="field"><label>风险级别</label><select class="input" name="severity">' +
            '<option value="critical"' + ((r.severity || 'high') === 'critical' ? ' selected' : '') + '>严重</option>' +
            '<option value="high"' + ((r.severity || 'high') === 'high' ? ' selected' : '') + '>高危</option>' +
            '<option value="medium"' + ((r.severity || 'high') === 'medium' ? ' selected' : '') + '>中危</option>' +
            '<option value="low"' + ((r.severity || 'high') === 'low' ? ' selected' : '') + '>低危</option>' +
          '</select></div>' +
        '</div>' +
        '<label class="check-row"><input type="checkbox" name="enabled"' + (editing ? (r.enabled ? ' checked' : '') : ' checked') + ' /><span><b>启用该规则</b><span>停用后保存，规则保留但不再参与检测</span></span></label>' +
        '<div class="form-error hidden"></div>' +
      '</div></form>';
    openModal({
      title: editing ? '编辑自定义规则' : '新增自定义规则',
      subtitle: '「人工审批」生成审批单后执行，「直接阻止」直接拒绝，「仅告警」记录审计后放行',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="rule-form">' + (editing ? '保存修改' : '创建规则') + '</button>',
      onMount: function (root) {
        const mt = root.querySelector('#rule-match-type');
        if (mt) mt.addEventListener('change', function () { updateRulePatternHint(root); });
        updateRulePatternHint(root);
        const nameInput = root.querySelector('input[name=name]');
        if (nameInput) setTimeout(function () { try { nameInput.focus(); } catch (e) { /* ignore */ } }, 40);
      }
    });
  }

  function updateRulePatternHint(root) {
    const mt = root.querySelector('#rule-match-type');
    const hint = root.querySelector('#rule-pattern-hint');
    const ta = root.querySelector('#rule-pattern');
    if (!mt || !hint) return;
    if (mt.value === 'regex') {
      hint.textContent = 'Rust regex，不区分大小写，不支持环视 / 反向引用；保存前自动校验。';
      if (ta) ta.placeholder = '正则示例：systemctl\\s+restart\\s+payment';
    } else {
      hint.textContent = '不区分大小写的子串匹配；每行一个关键字，任意一行命中即触发。';
      if (ta) ta.placeholder = '关键字示例：\norders_prod\norder_db';
    }
  }

  function openExecModal(host) {
    const rt = host.runtime || {};
    const st = HOST_STATES[rt.state] || { label: rt.state || '未知' };
    const disabledAttr = host.enabled ? '' : ' disabled';
    const body =
      '<form data-form="quick-exec-form" id="quick-exec-form" data-host-id="' + esc(host.id) + '"><div class="form-stack">' +
        '<div class="field"><label>命令 <span class="req">*</span></label><textarea class="input mono" id="exec-command" name="command" rows="4" spellcheck="false" placeholder="例如：uname -a&#10;或：systemctl status nginx --no-pager"></textarea>' +
          '<div class="hint">经规则检测后执行：命中「人工审批」会生成审批单，命中「直接阻止」会被拒绝；仅命中「仅告警」（或由环境档位降级为告警）会记录策略告警审计后继续执行。</div></div>' +
        '<div class="form-grid"><div class="field"><label>超时（秒）</label><input class="input" type="number" id="exec-timeout" name="timeout_secs" min="1" max="600" value="60" /></div>' +
          (host.enabled ? '' : '<div class="field"><label>主机状态</label><div class="hint" style="color:var(--red);padding-top:8px">该主机已停用，无法执行命令。请先在主机编辑中启用。</div></div>') + '</div>' +
        '<div class="form-error hidden" id="quick-exec-error"></div>' +
        '<div id="quick-exec-output"></div>' +
      '</div></form>';
    openModal({
      title: '快速执行 · ' + host.name,
      subtitle: host.environment_name + ' · ' + host.username + '@' + host.host + ':' + host.port + ' · 当前状态：' + st.label,
      size: 'modal-lg',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>关闭</button><button class="btn btn-dark" type="submit" form="quick-exec-form" id="quick-exec-submit"' + disabledAttr + '>' + icon('play', 14) + ' 执行命令</button>',
      onMount: function (root) { const ta = root.querySelector('#exec-command'); if (ta) setTimeout(function () { try { ta.focus(); } catch (e) { /* ignore */ } }, 50); }
    });
  }

  async function handleQuickExec(form) {
    const hostId = form.dataset.hostId;
    const cmdEl = form.querySelector('#exec-command');
    const timeoutEl = form.querySelector('#exec-timeout');
    const outEl = document.getElementById('quick-exec-output');
    const errEl = document.getElementById('quick-exec-error');
    const btn = document.getElementById('quick-exec-submit');
    trimFormFields(form);
    const command = trimText(cmdEl ? cmdEl.value : '');
    if (!command) { showFormError(form, '请输入要执行的命令'); if (cmdEl) cmdEl.focus(); return; }
    const timeout = Number(timeoutEl ? timeoutEl.value : 60);
    if (!(timeout >= 1 && timeout <= 600)) { showFormError(form, '超时时间必须在 1–600 秒之间'); return; }
    clearFormError(form);
    outEl.innerHTML = '';
    setBtnLoading(btn, true, '执行中…');
    try {
      const res = await api('/hosts/' + encodeURIComponent(hostId) + '/exec', { method: 'POST', body: { command: command, timeout_secs: timeout } });
      if (res.status === 'approval_required' && res.approval) {
        const a = res.approval;
        const rules = (res.matches || []).map(function (m) { return m.rule_name; }).join('、');
        outEl.innerHTML = '<div class="exec-notice warn">' + icon('shield', 18) + '<div><b>命令未执行：命中危险指令规则，已生成人工审批单</b>' +
          '<div>审批单号：<span class="mono-sm">' + esc(a.id) + '</span></div>' +
          '<div>命中规则：' + esc(rules) + '</div>' +
          '<div>截止时间：' + esc(fmtFull(a.expires_at)) + '（超时未处理将自动拒绝，命令不会执行）</div>' +
          '<div style="margin-top:9px"><button class="btn btn-sm btn-dark" type="button" data-action="goto-approvals">前往审批中心处理 ' + icon('arrow', 13) + '</button></div></div></div>';
        toast('命中危险指令规则，命令已进入人工审批', 'warning');
        state.lastPendingCount = null;
      } else if (res.status === 'executed' && res.outcome) {
        outEl.innerHTML = renderExecTerminal(res.outcome, 'admin@' + hostId.slice(0, 8) + ' · quick exec');
      }
    } catch (err) {
      if (err && err.status === 401) return;
      if (err && (err.status === 403 || err.status === 400 || err.status === 409)) {
        outEl.innerHTML = '<div class="exec-notice danger">' + icon('alert', 18) + '<div><b>命令未执行</b><div>' + esc(err.message) + '</div></div></div>';
        toast(err.message, 'error');
      } else {
        outEl.innerHTML = '<div class="exec-notice danger">' + icon('alert', 18) + '<div><b>执行失败</b><div>' + esc(err.message || '未知错误') + '</div></div></div>';
      }
    } finally {
      setBtnLoading(btn, false);
    }
    if (outEl.firstChild && outEl.scrollIntoView) setTimeout(function () { try { outEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); } catch (e) { /* ignore */ } }, 30);
  }

  function openApprovalDecisionModal(view, decision) {
    const isApprove = decision === 'approve';
    const isDb = view.kind === 'db';
    const envName = view.environment_name || '';
    const targetLabel = isDb
      ? ((envName ? envName + ' / ' : '') + (view.datasource_name || '数据源') + (view.database ? ' · 数据库 ' + view.database : ''))
      : ((envName ? envName + ' / ' : '') + view.host_name);
    const target = isDb ? '目标数据源' : '原主机';
    const body =
      '<div class="form-stack">' +
        '<div class="form-note">' + icon(isApprove ? 'shield' : 'info', 16) + '<span>' + (isApprove
          ? '批准后，网关会立即在' + target + '执行完整内容，结果记入审批单与审计日志。'
          : '拒绝后不会执行，MCP 客户端会收到「已拒绝」及备注。') + '</span></div>' +
        '<div class="approval-target">' + icon(isDb ? 'database' : 'server', 15) + '<b>' + esc(targetLabel) + '</b><span class="muted">· 请求方 ' + esc(view.requester) + '</span></div>' +
        '<pre class="cmd-block" style="max-height:150px"><span class="prompt">' + (isDb ? 'SQL' : '$') + '</span>' + esc(view.command) + '</pre>' +
        (view.justification ? '<div class="justification"><b>申请说明</b>' + esc(view.justification) + '</div>' : '') +
        '<div class="field"><label>' + (isApprove ? '审批备注（可选）' : '拒绝原因 / 备注（可选）') + '</label><textarea class="input" id="approval-note" rows="2" maxlength="500" placeholder="' + (isApprove ? '例如：已确认变更窗口，可以执行' : '例如：当前处于业务高峰，禁止重启') + '"></textarea></div>' +
        '<div class="form-error hidden" id="approval-modal-error"></div>' +
      '</div>';
    openModal({
      title: isApprove ? (isDb ? '批准并执行这条 SQL？' : '批准并执行这条危险命令？') : '拒绝该审批申请？',
      subtitle: '审批单 #' + view.id.slice(0, 8) + ' · 命中 ' + (view.matches || []).length + ' 条规则',
      size: '',
      noAutoFocus: true,
      body: body,
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button>' +
        '<button class="btn ' + (isApprove ? 'btn-approve' : 'btn-danger-solid') + '" type="button" data-action="confirm-approval" data-id="' + esc(view.id) + '" data-decision="' + decision + '">' + icon(isApprove ? 'check' : 'x', 15) + (isApprove ? ' 确认批准并执行' : ' 确认拒绝') + '</button>',
      onMount: function (root) {
        const note = root.querySelector('#approval-note');
        if (note) setTimeout(function () { try { note.focus(); } catch (e) { /* ignore */ } }, 50);
      }
    });
  }

  async function confirmApproval(btn) {
    const id = btn.dataset.id;
    const decision = btn.dataset.decision;
    const noteEl = document.getElementById('approval-note');
    const note = noteEl ? noteEl.value : '';
    const errEl = document.getElementById('approval-modal-error');
    const allBtns = document.querySelectorAll('#modal-root .modal-foot .btn');
    allBtns.forEach(function (b) { if (b !== btn) b.disabled = true; });
    setBtnLoading(btn, true, decision === 'approve' ? '正在执行…' : '处理中…');
    try {
      const view = await api('/approvals/' + encodeURIComponent(id) + '/' + decision, { method: 'POST', body: { note: note } });
      closeModal();
      if (decision === 'approve') {
        if (view.status === 'approved') {
          if (view.kind === 'db' && view.db_result) {
            toast('已批准并执行：影响 ' + view.db_result.affected_rows + ' 行，耗时 ' + fmtDuration(view.db_result.duration_ms), 'success');
          } else {
            const r = view.result || {};
            toast('已批准并执行：exit_code=' + (r.exit_code === null || r.exit_code === undefined ? 'null' : r.exit_code) + '，耗时 ' + fmtDuration(r.duration_ms), r.exit_code === 0 ? 'success' : 'warning');
          }
        } else {
          toast('已批准，但执行失败：' + (view.error || '未知错误'), 'error');
        }
      } else {
        toast('已拒绝该审批申请，不会执行', 'success');
      }
      state.approvalFilter = 'all';
      state.approvals.offset = 0;
      state.lastPendingCount = null;
      await refreshApprovals(true);
    } catch (err) {
      if (err && err.status === 401) return;
      if (err && err.status === 409) {
        closeModal();
        toast(err.message || '审批单状态已变化', 'warning');
        state.lastPendingCount = null;
        await refreshApprovals(true);
      } else {
        allBtns.forEach(function (b) { b.disabled = false; });
        setBtnLoading(btn, false);
        if (errEl) {
          errEl.innerHTML = icon('alert', 15) + '<span>' + esc(err.message || '操作失败') + '</span>';
          errEl.classList.remove('hidden');
        } else {
          toast(err.message || '操作失败', 'error');
        }
      }
    }
  }

  function openPruneModal() {
    openModal({
      title: '清理旧审计日志',
      subtitle: '永久删除早于指定天数的审计记录，操作不可恢复',
      size: 'modal-sm',
      body: '<form data-form="prune-form" id="prune-form"><div class="form-stack">' +
        '<div class="form-note">' + icon('alert', 15) + '<span>将永久删除早于该天数的审计日志，本次清理会写入审计。</span></div>' +
        '<div class="field"><label>清理早于多少天的日志 <span class="req">*</span></label><div class="input-affix"><input class="input" type="number" name="days" min="1" max="3650" value="90" required /><span class="affix">天</span></div><div class="hint">例如填 90 表示删除 90 天之前的记录（1–3650 天）。</div></div>' +
        '<div class="form-error hidden"></div></div></form>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-danger-solid" type="submit" form="prune-form">' + icon('trash', 14) + ' 确认清理</button>'
    });
  }

  function showNewTokenModal(token, item, title, subtitle) {
    const name = item ? item.name : '';
    const expiry = item && item.expires_at ? '过期时间 ' + fmtFull(item.expires_at) : '永不过期';
    openModal({
      title: title || '新的 MCP 访问令牌',
      subtitle: subtitle || '请立即复制保存；关闭后将不再显示完整明文',
      noAutoFocus: true,
      body: '<div class="form-stack">' +
        '<div class="exec-notice warn">' + icon('alert', 18) + '<div><b>此令牌明文只显示这一次</b><div>令牌「' + esc(name) + '」' + esc(expiry) + '。关闭弹窗后无法再次查看，请立即复制并填入对应 MCP 客户端配置。</div></div></div>' +
        '<div class="copy-row"><code>' + esc(token) + '</code><button class="icon-btn sm" type="button" data-action="copy-text" data-copy="' + esc(token) + '" title="复制令牌">' + icon('copy', 16) + '</button></div>' +
        '<div class="hint">在 MCP 客户端中配置请求头 <code class="inline-code">Authorization: Bearer &lt;令牌&gt;</code>；审计日志的「操作者」将显示为 <code class="inline-code">mcp:' + esc(name) + '</code>。</div>' +
        '</div>',
      footer: '<button class="btn btn-primary" type="button" data-modal-close>我已保存，关闭</button>',
      onMount: function () {
        state.modalOnClose = function () { refreshRoute(true); };
      }
    });
  }

  function openAddTokenModal() {
    const editable = state.tokens && state.tokens.editable;
    if (!editable) { toast('当前由启动参数 / 环境变量覆盖 MCP 令牌，无法新建', 'warning'); return; }
    const defaultGrants = [{ resource_type: 'environment', resource_id: '*', access: 'exec', command_mode: 'readonly', command_allowlist: [] }];
    openModal({
      title: '新建 MCP 令牌',
      subtitle: '为某个 AI 客户端创建独立令牌，便于区分审计记录与审批申请人',
      size: 'modal-lg',
      noAutoFocus: true,
      body: '<form data-form="token-form" id="token-form" autocomplete="off"><div class="form-stack">' +
        '<div class="field"><label>令牌名称 <span class="req">*</span></label><input class="input" name="name" required maxlength="48" placeholder="例如：Cursor / Claude Desktop / CI-Bot" /><div class="hint">审计与审批中显示为 <code class="inline-code">mcp:名称</code>，名称唯一。</div></div>' +
        '<div class="field"><label>备注</label><input class="input" name="note" maxlength="200" placeholder="可选，例如：张三开发机上的 Cursor" /></div>' +
        permissionFieldsHtml(['ssh', 'db:read'], defaultGrants) +
        '<div class="field"><label>有效期</label><div class="input-affix"><input class="input" type="number" name="expires_in_days" min="0" max="3650" placeholder="留空或 0 表示永不过期" /><span class="affix">天</span></div><div class="hint">留空或 0 表示永不过期（1–3650 天）。</div></div>' +
        '<div class="form-error hidden"></div>' +
        '</div></form>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="token-form">' + icon('key', 15) + ' 创建令牌</button>',
      onMount: function (root) {
        const i = root.querySelector('input[name=name]');
        if (i) setTimeout(function () { i.focus(); }, 40);
        bindPermissionForm(root.querySelector('#token-form'));
      }
    });
  }

  function openTokenGrantsModal(id) {
    const tk = ((state.tokens && state.tokens.tokens) || []).find(function (t) { return t.id === id; });
    if (!tk) { toast('令牌不存在', 'warning'); return; }
    openModal({
      title: '编辑令牌权限',
      subtitle: '令牌「' + tk.name + '」· 可访问的环境、能力与 SSH 命令边界',
      size: 'modal-lg',
      noAutoFocus: true,
      body: '<form data-form="token-grants-form" id="token-grants-form" data-token-id="' + esc(id) + '" autocomplete="off"><div class="form-stack">' +
        permissionFieldsHtml(tk.scopes || [], tk.grants || []) +
        '<div class="form-error hidden"></div>' +
        '</div></form>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="submit" form="token-grants-form">保存权限</button>',
      onMount: function (root) { bindPermissionForm(root.querySelector('#token-grants-form')); }
    });
  }

  async function handleTokenGrantsForm(form, id) {
    clearFormError(form);
    const perms = readPermissionsFromForm(form);
    if (perms.error) { showFormError(form, perms.error); return; }
    const btn = form.querySelector('button[type=submit]');
    setBtnLoading(btn, true, '保存中…');
    try {
      await api('/tokens/' + encodeURIComponent(id), { method: 'PATCH', body: { scopes: perms.scopes, grants: perms.grants } });
      closeModal();
      await refreshRoute(true);
      toast('令牌权限已更新', 'success');
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存权限失败');
    }
  }

  async function handleTokenForm(form) {
    clearFormError(form);
    const fd = new FormData(form);
    const name = String(fd.get('name') || '').trim();
    const note = String(fd.get('note') || '').trim();
    const daysRaw = String(fd.get('expires_in_days') || '').trim();
    if (!name) { showFormError(form, '请输入令牌名称'); return; }
    const perms = readPermissionsFromForm(form);
    if (perms.error) { showFormError(form, perms.error); return; }
    let days = null;
    if (daysRaw !== '') {
      days = Number(daysRaw);
      if (!(Number.isInteger(days) && days >= 0 && days <= 3650)) {
        showFormError(form, '有效期必须是 0–3650 的整数（留空或 0 表示永不过期）');
        return;
      }
    }
    const btn = form.querySelector('button[type=submit]');
    setBtnLoading(btn, true, '创建中…');
    try {
      const res = await api('/tokens', { method: 'POST', body: { name: name, note: note || null, expires_in_days: days, scopes: perms.scopes, grants: perms.grants } });
      showNewTokenModal(res.token, res.item, 'MCP 访问令牌已创建', '请立即复制保存；关闭后将不再显示完整明文');
      toast('令牌「' + ((res.item && res.item.name) || name) + '」已创建', 'success');
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '创建失败');
    }
  }

  function openTokenRotateModal(id) {
    const tk = ((state.tokens && state.tokens.tokens) || []).find(function (t) { return t.id === id; });
    if (!tk) return;
    openModal({
      title: '轮换令牌「' + tk.name + '」？',
      subtitle: '旧令牌立即失效，使用该令牌的 AI 客户端需要更新配置',
      size: 'modal-sm',
      noAutoFocus: true,
      body: '<p class="confirm-text">轮换后，新令牌明文<b>只显示一次</b>，请立即复制并更新到对应 MCP 客户端配置中；当前令牌 <code class="inline-code">' + esc(tk.hint) + '</code> 会立即失效。此操作不可撤销。</p><div class="form-error hidden" id="token-rotate-error"></div>',
      footer: '<button class="btn btn-ghost" type="button" data-modal-close>取消</button><button class="btn btn-primary" type="button" data-action="confirm-token-rotate" data-id="' + esc(tk.id) + '">' + icon('refresh', 15) + ' 确认轮换</button>'
    });
  }

  async function confirmTokenRotate(btn, id) {
    const errEl = document.getElementById('token-rotate-error');
    const footBtns = document.querySelectorAll('#modal-root .modal-foot .btn');
    footBtns.forEach(function (b) { b.disabled = true; });
    setBtnLoading(btn, true, '轮换中…');
    try {
      const res = await api('/tokens/' + encodeURIComponent(id) + '/rotate', { method: 'POST' });
      showNewTokenModal(res.token, res.item, '新的 MCP 访问令牌', '请立即复制保存；关闭后将不再显示完整明文');
      toast('令牌已轮换，旧令牌立即失效', 'success');
    } catch (err) {
      if (err && err.status === 401) return;
      footBtns.forEach(function (b) { b.disabled = false; });
      setBtnLoading(btn, false);
      if (errEl) {
        errEl.innerHTML = icon('alert', 15) + '<span>' + esc(err.message || '轮换失败') + '</span>';
        errEl.classList.remove('hidden');
      } else {
        toast(err.message || '轮换失败', 'error');
      }
    }
  }

  async function toggleToken(id, currentlyEnabled, btn) {
    iconLoading(btn, true);
    try {
      const res = await api('/tokens/' + encodeURIComponent(id), { method: 'PUT', body: { enabled: !currentlyEnabled } });
      const tk = res.item || {};
      toast('令牌「' + (tk.name || '') + '」已' + (tk.enabled ? '启用' : '停用'), 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      iconLoading(btn, false);
      toast(err.message || '操作失败', 'error');
    }
  }

  function handleDeleteToken(id) {
    const tk = ((state.tokens && state.tokens.tokens) || []).find(function (t) { return t.id === id; });
    if (!tk) return;
    openConfirm({
      title: '删除令牌「' + tk.name + '」？',
      message: '删除后使用该令牌（<code class="inline-code">' + esc(tk.hint) + '</code>）的 AI 客户端将立即失去访问权限，且无法恢复。',
      body: '<p class="confirm-text" style="margin-top:8px">如只是临时暂停访问，可以改用「停用」；至少需保留一个启用的令牌。</p>',
      confirmLabel: '删除令牌',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/tokens/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('令牌「' + tk.name + '」已删除', 'success');
      }
    });
  }

  /* ======================================================================
   * Bulk actions
   * ==================================================================== */

  async function hostAction(id, action, btn) {
    const host = (state.hosts || []).find(function (h) { return h.id === id; });
    state.actionBusy = (state.actionBusy || 0) + 1;
    iconLoading(btn, true);
    try {
      if (action === 'test') {
        const res = await api('/hosts/' + encodeURIComponent(id) + '/test', { method: 'POST' });
        const r = res.result || {};
        toast('主机连接正常：' + (r.message || '测试命令执行成功') + (r.latency_ms !== undefined ? ' · ' + r.latency_ms + ' ms' : ''), 'success');
      } else {
        const res = await api('/hosts/' + encodeURIComponent(id) + '/' + action, { method: 'POST' });
        const h = res.host || {};
        const st = (h.runtime && h.runtime.state) || '';
        if (action === 'connect' || action === 'reconnect') toast((host ? host.name : '主机') + ' 已' + (action === 'connect' ? '连接' : '重连') + '（' + ((HOST_STATES[st] || {}).label || st) + '）', 'success');
        else if (action === 'disconnect') toast((host ? host.name : '主机') + ' 已断开连接', 'success');
      }
    } catch (err) {
      if (err && err.status === 401) return;
      toast(err.message || '操作失败', 'error');
    } finally {
      iconLoading(btn, false);
      state.actionBusy = Math.max(0, (state.actionBusy || 0) - 1);
    }
    if (state.route === 'hosts' || state.route === 'overview') {
      if (!state.modalOpen) await refreshRoute(true);
    }
  }

  async function handleDeleteHost(id) {
    const host = (state.hosts || []).find(function (h) { return h.id === id; });
    if (!host) return;
    openConfirm({
      title: '删除主机？',
      message: '确定要删除主机 <b>' + esc(host.environment_name + ' / ' + host.name) + '</b> 吗？',
      body: '<p class="confirm-text" style="margin-top:8px">删除后将立即关闭该主机的 SSH 连接、停止保活，并从数据库中移除已加密保存的密码 / 私钥；历史审计日志与审批记录会保留。此操作不可恢复。</p>',
      confirmLabel: '删除主机',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/hosts/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('主机已删除', 'success');
      }
    });
  }

  async function handleDeleteEnv(id) {
    const env = (state.environments || []).find(function (e) { return e.id === id; });
    if (!env) return;
    openConfirm({
      title: '删除环境？',
      message: '确定要删除环境 <b>' + esc(env.name) + '</b> 吗？',
      body: '<p class="confirm-text" style="margin-top:8px">仅当该环境下没有主机且没有数据库数据源时才能删除；如果仍有资源，请先迁移或删除这些主机 / 数据源。</p>',
      confirmLabel: '删除环境',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/environments/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('环境已删除', 'success');
      }
    });
  }

  async function handleDeleteRule(id) {
    const rule = ((state.rules && state.rules.custom) || []).find(function (r) { return r.id === id; });
    if (!rule) return;
    openConfirm({
      title: '删除自定义规则？',
      message: '确定要删除规则 <b>' + esc(rule.name) + '</b> 吗？',
      body: '<p class="confirm-text" style="margin-top:8px">删除后该规则立即失效，不再参与危险指令检测；历史审计日志中的命中记录不受影响。</p>',
      confirmLabel: '删除规则',
      danger: true,
      refresh: true,
      onConfirm: async function () {
        await api('/rules/custom/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('自定义规则已删除', 'success');
      }
    });
  }

  async function toggleBuiltinRule(el) {
    const enabled = el.checked;
    el.disabled = true;
    try {
      await api('/rules/builtin/' + encodeURIComponent(el.dataset.id), { method: 'PUT', body: { enabled: enabled } });
      toast(enabled ? '已启用内置规则' : '已停用内置规则', 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '操作失败', 'error');
    }
  }

  async function toggleSqlRule(el) {
    const enabled = el.checked;
    el.disabled = true;
    try {
      await api('/rules/sql/' + encodeURIComponent(el.dataset.id), { method: 'PUT', body: { enabled: enabled } });
      toast(enabled ? '已启用 SQL 规则' : '已停用 SQL 规则', 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '操作失败', 'error');
    }
  }

  async function toggleCustomRule(el) {
    const rule = ((state.rules && state.rules.custom) || []).find(function (r) { return r.id === el.dataset.id; });
    if (!rule) { el.checked = !el.checked; return; }
    const enabled = el.checked;
    el.disabled = true;
    try {
      await api('/rules/custom/' + encodeURIComponent(rule.id), { method: 'PUT', body: {
        name: rule.name, description: rule.description || '', match_type: rule.match_type, pattern: rule.pattern,
        action: rule.action, severity: rule.severity, enabled: enabled
      } });
      toast(enabled ? '已启用自定义规则' : '已停用自定义规则', 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      el.checked = !enabled;
      el.disabled = false;
      toast(err.message || '操作失败', 'error');
    }
  }

  /* ======================================================================
   * Form submit handlers
   * ==================================================================== */

  async function handleHostForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const id = trimText(fd.get('id'));
    const authType = trimText(fd.get('auth_type')) || 'password';
    const payload = {
      environment_id: trimText(fd.get('environment_id')),
      name: trimText(fd.get('name')),
      host: trimText(fd.get('host')),
      port: Number(fd.get('port')),
      username: trimText(fd.get('username')),
      auth_type: authType,
      description: trimText(fd.get('description')),
      host_key_policy: trimText(fd.get('host_key_policy')),
      host_key_fingerprint: trimText(fd.get('host_key_fingerprint')),
      keepalive_interval_secs: Number(fd.get('keepalive_interval_secs')),
      keepalive_max_missed: Number(fd.get('keepalive_max_missed')),
      connect_timeout_secs: Number(fd.get('connect_timeout_secs')),
      max_sessions: Number(fd.get('max_sessions')),
      auto_connect: fd.get('auto_connect') === 'on',
      enabled: fd.get('enabled') === 'on',
      clear_passphrase: fd.get('clear_passphrase') === 'on'
    };
    if (authType === 'password') {
      const pw = trimText(fd.get('password'));
      if (pw) payload.password = pw;
    } else {
      const key = trimText(fd.get('private_key'));
      if (key) payload.private_key = key;
      const pp = trimText(fd.get('passphrase'));
      if (pp) payload.passphrase = pp;
    }
    if (!payload.name || !payload.host || !payload.username) { showFormError(form, '请填写主机别名、主机地址和登录用户'); return; }
    if (!(payload.port >= 1 && payload.port <= 65535)) { showFormError(form, '端口必须在 1–65535 之间'); return; }
    const btn = document.querySelector('button[form="host-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      if (id) {
        const res = await api('/hosts/' + encodeURIComponent(id), { method: 'PUT', body: payload });
        toast((res && res.message) || '主机配置已更新', 'success');
      } else {
        await api('/hosts', { method: 'POST', body: payload });
        toast('主机已创建' + (payload.auto_connect && payload.enabled ? '，正在后台建立连接' : ''), 'success');
      }
      closeModal();
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
      revealAdvancedForError(form, err.message || '');
      const el = form.querySelector('.form-error');
      if (el && el.scrollIntoView) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }

  async function handleEnvForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const id = trimText(fd.get('id'));
    const payload = { name: trimText(fd.get('name')), description: trimText(fd.get('description')) };
    if (!id) {
      const tier = trimText(fd.get('policy_tier'));
      if (tier) payload.policy_tier = tier;
    }
    if (!payload.name || !String(payload.name).trim()) { showFormError(form, '请输入环境名称'); return; }
    const btn = document.querySelector('button[form="env-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      if (id) {
        await api('/environments/' + encodeURIComponent(id), { method: 'PUT', body: payload });
        toast('环境已更新', 'success');
      } else {
        await api('/environments', { method: 'POST', body: payload });
        toast('环境已创建', 'success');
      }
      closeModal();
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
    }
  }

  async function handleEnvPolicyForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const id = trimText(fd.get('id'));
    const env = (state.environments || []).find(function (e) { return e.id === id; });
    const tier = trimText(fd.get('policy_tier'));
    const current = (env && env.policy_tier) || 'strict';
    const reason = trimText(fd.get('reason'));
    const confirm = fd.get('confirm') === 'on';
    const downgrade = current === 'strict' && tier !== 'strict';
    if (!tier) { showFormError(form, '请选择策略档位'); return; }
    if (downgrade && !confirm) { showFormError(form, '从「严格」档位下调需要勾选二次确认'); return; }
    const btn = document.querySelector('button[form="env-policy-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      await api('/environments/' + encodeURIComponent(id) + '/policy', { method: 'PUT', body: { policy_tier: tier, confirm: confirm, reason: reason || null } });
      closeModal();
      toast('环境策略档位已更新', 'success');
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
    }
  }

  async function handleRuleForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const id = trimText(fd.get('id'));
    const payload = {
      name: trimText(fd.get('name')), description: trimText(fd.get('description')), match_type: trimText(fd.get('match_type')),
      pattern: trimText(fd.get('pattern')), action: trimText(fd.get('action')), severity: trimText(fd.get('severity')), enabled: fd.get('enabled') === 'on'
    };
    if (!payload.name || !String(payload.name).trim()) { showFormError(form, '请输入规则名称'); return; }
    if (!payload.pattern || !String(payload.pattern).trim()) { showFormError(form, '请输入匹配内容'); return; }
    const btn = document.querySelector('button[form="rule-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      if (id) {
        await api('/rules/custom/' + encodeURIComponent(id), { method: 'PUT', body: payload });
        toast('自定义规则已更新', 'success');
      } else {
        await api('/rules/custom', { method: 'POST', body: payload });
        state.ruleTab = 'custom';
        state.rulePage.custom = 9999;
        toast('自定义规则已创建', 'success');
      }
      closeModal();
      await refreshRoute(true);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
    }
  }

  async function handleRuleTest(form) {
    trimFormFields(form);
    const input = form.querySelector('#rule-test-input');
    const box = document.getElementById('rule-test-result');
    const btn = form.querySelector('button[type=submit]');
    const value = trimText(input ? input.value : '');
    const isSql = state.ruleTestKind === 'sql';
    if (!value) { if (box) box.innerHTML = ''; if (input) input.focus(); return; }
    const envSel = document.getElementById('rule-test-env');
    const envId = envSel ? envSel.value : '';
    setBtnLoading(btn, true, '检测中…');
    try {
      if (isSql) {
        const res = await api('/rules/sql-test', { method: 'POST', body: { sql: value } });
        if (box) box.innerHTML = renderSqlTestResult(res);
      } else {
        const res = await api('/rules/test', { method: 'POST', body: { command: value, environment_id: envId || null } });
        if (box) box.innerHTML = renderRuleTestResult(res);
      }
    } catch (err) {
      if (err && err.status === 401) return;
      if (box) box.innerHTML = '<div class="form-error">' + icon('alert', 15) + '<span>' + esc(err.message || '检测失败') + '</span></div>';
    } finally {
      setBtnLoading(btn, false);
    }
  }

  async function handleAuditFilter(form) {
    trimFormFields(form);
    const fd = new FormData(form);
    state.auditFilters = {
      q: trimText(fd.get('q')),
      category: String(fd.get('category') || ''),
      status: String(fd.get('status') || ''),
      level: String(fd.get('level') || ''),
      environment_id: String(fd.get('environment_id') || ''),
      since: String(fd.get('since') || 'all')
    };
    state.audit.offset = 0;
    await fetchAuditAndRender();
  }

  async function handleLanAccessForm(form) {
    clearFormError(form);
    const fd = new FormData(form);
    const mode = String(fd.get('mode') || 'all');
    const splitLines = function (name) {
      return String(fd.get(name) || '').split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    };
    const payload = {
      enabled: fd.get('enabled') === 'on',
      mode: mode,
      whitelist: splitLines('whitelist'),
      blacklist: splitLines('blacklist'),
    };
    if (mode === 'whitelist' && !payload.whitelist.length) {
      showFormError(form, '白名单模式下至少需要填写一条允许的 IP、网段或范围');
      return;
    }
    const btn = document.querySelector('button[form="lan-access-form"]');
    setBtnLoading(btn, true, '保存中…');
    try {
      const res = await api('/lan-access', { method: 'PUT', body: payload });
      state.lanAccess = res;
      closeModal();
      toast('局域网访问设置已保存', 'success');
      await refreshRoute(true);
    } catch (e) {
      if (e && e.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, e.message || '保存失败');
    }
  }

  async function handleSettingsForm(form) {
    clearFormError(form);
    const fd = new FormData(form);
    const payload = {
      audit_retention_days: Number(fd.get('audit_retention_days')),
      approval_timeout_secs: Number(fd.get('approval_timeout_secs'))
    };
    if (!(payload.audit_retention_days >= 0 && payload.audit_retention_days <= 3650)) { showFormError(form, '审计日志保留天数必须在 0–3650 之间'); return; }
    if (!(payload.approval_timeout_secs >= 30 && payload.approval_timeout_secs <= 3600)) { showFormError(form, '人工审批超时必须在 30–3600 秒之间'); return; }
    const btn = form.querySelector('button[type=submit]');
    setBtnLoading(btn, true, '保存中…');
    try {
      state.settings = await api('/settings', { method: 'PUT', body: payload });
      toast('策略设置已保存', 'success');
      renderPage();
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '保存失败');
    }
  }

  async function handlePasswordForm(form) {
    clearFormError(form);
    trimFormFields(form);
    const fd = new FormData(form);
    const current = trimText(fd.get('current_password'));
    const next = trimText(fd.get('new_password'));
    const confirm = trimText(fd.get('confirm_password'));
    if (!current) { showFormError(form, '请输入当前密码'); return; }
    if (next.length < 8) { showFormError(form, '新密码至少需要 8 个字符'); return; }
    if (next !== confirm) { showFormError(form, '两次输入的新密码不一致'); return; }
    const btn = form.querySelector('button[type=submit]');
    setBtnLoading(btn, true, '更新中…');
    try {
      await api('/auth/password', { method: 'PUT', body: { current_password: current, new_password: next } });
      form.reset();
      setBtnLoading(btn, false);
      toast('管理员密码已修改，所有登录会话已失效，请使用新密码重新登录', 'success');
      state.authenticated = false;
      stopPolling();
      setTimeout(function () { renderLogin(); }, 600);
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '修改失败');
    }
  }

  async function handlePruneForm(form) {
    clearFormError(form);
    const fd = new FormData(form);
    const days = Number(fd.get('days'));
    if (!(days >= 1 && days <= 3650)) { showFormError(form, '清理天数必须在 1–3650 之间'); return; }
    const btn = document.querySelector('button[form="prune-form"]');
    setBtnLoading(btn, true, '清理中…');
    try {
      const res = await api('/audit/prune', { method: 'POST', body: { days: days } });
      closeModal();
      toast(res.deleted > 0 ? ('已清理 ' + res.deleted + ' 条超过 ' + days + ' 天的审计日志') : ('没有早于 ' + days + ' 天的审计日志'), res.deleted > 0 ? 'success' : 'info');
      state.audit.offset = 0;
      await fetchAuditAndRender();
    } catch (err) {
      if (err && err.status === 401) return;
      setBtnLoading(btn, false);
      showFormError(form, err.message || '清理失败');
    }
  }

  async function copyText(text, btn) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.top = '-1000px';
        ta.setAttribute('readonly', 'readonly');
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        if (!ok) throw new Error('copy failed');
      }
      toast('已复制到剪贴板', 'success');
      if (btn) {
        const orig = btn.innerHTML;
        btn.innerHTML = icon('check', 15);
        setTimeout(function () { if (btn.isConnected) btn.innerHTML = orig; }, 1400);
      }
    } catch (e) {
      toast('复制失败，请手动选择文本复制', 'error');
    }
  }

  /* ======================================================================
   * Polling
   * ==================================================================== */

  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(pollTick, 4000);
    state.tickTimer = setInterval(tickCountdowns, 1000);
  }

  function stopPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    if (state.tickTimer) clearInterval(state.tickTimer);
    if (state.expireTimer) clearTimeout(state.expireTimer);
    state.pollTimer = null;
    state.tickTimer = null;
    state.expireTimer = null;
  }

  async function pollPendingCount() {
    try {
      const data = await api('/approvals?status=pending&limit=1');
      const prev = state.lastPendingCount;
      if (prev !== null && data.pending_count > prev) {
        toast('有新的危险命令等待审批（当前 ' + data.pending_count + ' 条）', 'warning');
      }
      state.lastPendingCount = data.pending_count;
      updatePendingBadge(data.pending_count);
    } catch (e) { /* silent */ }
  }

  async function pollTick() {
    if (!state.authenticated || document.visibilityState !== 'visible') return;
    if (state.route === 'approvals') {
      await refreshApprovals(true);
      return;
    }
    await pollPendingCount();
    if (state.actionBusy > 0) return;
    if ((state.route === 'overview' || state.route === 'hosts' || state.route === 'datasources') && !state.modalOpen && !isTyping()) {
      await refreshRoute(true);
    }
  }

  /* ======================================================================
   * Event delegation
   * ==================================================================== */

  async function onClick(e) {
    if (!e.target.closest('.help-wrap')) closeHelpPops();
    const el = e.target.closest('[data-action]');
    if (!el) return;
    const action = el.dataset.action;
    const id = el.dataset.id;

    if (action === 'toggle-help') {
      e.preventDefault();
      const wrap = el.closest('.help-wrap');
      const pop = wrap && wrap.querySelector('.help-pop');
      if (pop) {
        const willOpen = pop.classList.contains('hidden');
        closeHelpPops();
        if (willOpen) { pop.classList.remove('hidden'); el.classList.add('open'); }
      }
      return;
    }

    // Copy is allowed from modals/drawers too.
    if (action === 'copy-text') { e.preventDefault(); await copyText(el.dataset.copy || '', el); return; }
    if (action === 'close-drawer' || action === 'close-drawer-backdrop') { closeDrawer(); return; }
    if (action === 'goto-approvals') {
      closeModal();
      state.approvalFilter = 'pending';
      state.approvals.offset = 0;
      if (state.route === 'approvals') await refreshApprovals(false);
      else location.hash = '#/approvals';
      return;
    }
    if (action === 'goto-audit') {
      closeModal();
      state.auditFilters = { q: '', category: '', status: '', level: '', environment_id: '', since: 'today' };
      state.audit.offset = 0;
      state.audit.loaded = false;
      if (state.route === 'audit') await refreshRoute(false);
      else location.hash = '#/audit';
      return;
    }
    if (action === 'confirm-approval') { e.preventDefault(); await confirmApproval(el); return; }
    if (action === 'confirm-token-rotate') { e.preventDefault(); await confirmTokenRotate(el, el.dataset.id); return; }
    if (action === 'ds-test-draft') { e.preventDefault(); await dsTestDraft(el); return; }
    if (action === 'ds-parse-conn') {
      e.preventDefault();
      const form = el.closest('form') || document.getElementById('datasource-form');
      const input = form ? form.querySelector('#ds-conn-string') : null;
      if (form) fillDsConnString(form, input ? input.value : '');
      return;
    }
    if (action === 'show-conn-error') { e.preventDefault(); openConnErrorModal(el.dataset.msg, el.dataset.title); return; }

    // If the click is inside a modal, only handle specific modal-related actions above.
    if (el.closest('#modal-root')) return;

    switch (action) {
      case 'toggle-theme': toggleTheme(); break;
      case 'logout': {
        try { await api('/auth/logout', { method: 'POST' }); } catch (err) { /* ignore */ }
        state.authenticated = false;
        state.overview = null; state.overviewEnv = ''; state.actionBusy = 0; state.hosts = []; state.datasources = []; state.policyCollapsed = true; state.dsMoreOpen = false; state.auditMoreOpen = false; state.ruleTab = 'builtin'; state.ruleTestKind = 'command'; state.ruleTestEnv = ''; state.mcpTab = 'connect'; state.lanAccess = null; state.approvals.loaded = false; state.audit.loaded = false; state.settings = null; state.rules = null; state.tokens = null; state.commandPresets = null; state.presetFilter = { q: '', category: '' }; state.update = null; stopUpdatePolling(); closeHelpPops();
        renderLogin();
        break;
      }
      case 'toggle-nav': {
        const sb = document.getElementById('sidebar'); const bd = document.getElementById('nav-backdrop');
        if (sb) sb.classList.toggle('open'); if (bd) bd.classList.toggle('show');
        break;
      }
      case 'close-nav': closeMobileNav(); break;
      case 'refresh-route': await runRefresh(el, function () { return refreshRoute(true); }); break;
      case 'retry-route': await runRefresh(el, function () { return refreshRoute(false); }); break;
      case 'open-add-host': openHostModal(null, el.dataset.env || null); break;
      case 'open-add-datasource': openDataSourceModal(null, el.dataset.env || null); break;
      case 'ds-edit': {
        const ds = (state.datasources || []).find(function (d) { return d.id === id; });
        if (ds) openDataSourceModal(ds);
        break;
      }
      case 'ds-delete': await handleDeleteDataSource(id); break;
      case 'ds-test': await datasourceAction(id, 'test', el); break;
      case 'ds-connect': await datasourceAction(id, 'connect', el); break;
      case 'ds-disconnect': await datasourceAction(id, 'disconnect', el); break;
      case 'ds-reconnect': await datasourceAction(id, 'reconnect', el); break;
      case 'ds-clear-filters': state.datasourceFilters = { q: '', env: '', type: '', state: 'all' }; state.dsMoreOpen = false; state.dsPage = 0; renderPage(); break;
      case 'overview-env': state.overviewEnv = el.dataset.env || ''; renderPage(); break;
      case 'overview-open-host': {
        let found = null;
        ((state.overview && state.overview.environments) || []).forEach(function (env) {
          (env.hosts || []).forEach(function (h) { if (h.id === id) found = h; });
        });
        if (!found) break;
        state.hostFilters = { q: found.name, env: found.environment_id, status: 'all' };
        state.hostPage = 0;
        location.hash = '#/hosts';
        break;
      }
      case 'overview-open-ds': {
        const ds = ((state.overview && state.overview.datasources) || []).find(function (d) { return d.id === id; });
        if (!ds) break;
        state.datasourceFilters = { q: ds.name, env: ds.environment_id, type: '', state: 'all' };
        state.dsPage = 0;
        location.hash = '#/datasources';
        break;
      }
      case 'toggle-policy': state.policyCollapsed = !state.policyCollapsed; renderPage(); break;
      case 'mcp-tab': state.mcpTab = el.dataset.tab === 'tokens' ? 'tokens' : el.dataset.tab === 'lan' ? 'lan' : 'connect'; renderPage(); break;
      case 'lan-edit': openLanAccessModal(); break;
      case 'rule-tab': {
        const tab = el.dataset.tab;
        state.ruleTab = (tab === 'custom' || tab === 'test' || tab === 'sql' || tab === 'presets') ? tab : 'builtin';
        renderPage();
        break;
      }
      case 'rule-page': {
        const dir = el.dataset.dir;
        if (el.dataset.tab === 'sql') state.rulePage.sql = Math.max(0, (state.rulePage.sql || 0) + (dir === 'prev' ? -1 : 1));
        else if (el.dataset.tab === 'custom') state.rulePage.custom = Math.max(0, (state.rulePage.custom || 0) + (dir === 'prev' ? -1 : 1));
        else state.rulePage.builtin = Math.max(0, (state.rulePage.builtin || 0) + (dir === 'prev' ? -1 : 1));
        renderPage();
        break;
      }
      case 'approval-page': {
        const lim = state.approvals.limit || 30;
        state.approvals.offset = el.dataset.dir === 'prev' ? Math.max(0, (state.approvals.offset || 0) - lim) : (state.approvals.offset || 0) + lim;
        await refreshApprovals(false);
        window.scrollTo({ top: 0, behavior: 'smooth' });
        break;
      }
      case 'host-page': state.hostPage = Math.max(0, (state.hostPage || 0) + (el.dataset.dir === 'prev' ? -1 : 1)); updateHostsTableOnly(); break;
      case 'ds-page': state.dsPage = Math.max(0, (state.dsPage || 0) + (el.dataset.dir === 'prev' ? -1 : 1)); updateDsTableOnly(); break;
      case 'filter-toggle-advanced': {
        const card = el.closest('.filter-card');
        const adv = card && card.querySelector('.filter-advanced');
        if (adv) {
          const open = adv.classList.toggle('hidden') === false;
          el.classList.toggle('open', open);
          el.setAttribute('aria-expanded', open ? 'true' : 'false');
          if (state.route === 'audit') state.auditMoreOpen = open;
          else if (state.route === 'datasources') state.dsMoreOpen = open;
        }
        break;
      }
      case 'edit-host': {
        const host = (state.hosts || []).find(function (h) { return h.id === id; });
        if (host) openHostModal(host);
        break;
      }
      case 'delete-host': await handleDeleteHost(id); break;
      case 'host-exec': {
        const host = (state.hosts || []).find(function (h) { return h.id === id; });
        if (host) openExecModal(host);
        else {
          // Overview page: resolve from cached overview environments.
          let found = null;
          ((state.overview && state.overview.environments) || []).forEach(function (env) { (env.hosts || []).forEach(function (h) { if (h.id === id) found = h; }); });
          if (found) openExecModal(found);
        }
        break;
      }
      case 'host-test': await hostAction(id, 'test', el); break;
      case 'host-connect': await hostAction(id, 'connect', el); break;
      case 'host-disconnect': await hostAction(id, 'disconnect', el); break;
      case 'host-reconnect': await hostAction(id, 'reconnect', el); break;
      case 'clear-host-filters': state.hostFilters = { q: '', env: '', status: 'all' }; state.hostPage = 0; renderPage(); break;
      case 'open-add-env': openEnvModal(null); break;
      case 'edit-env': {
        const env = (state.environments || []).find(function (x) { return x.id === id; });
        if (env) openEnvModal(env);
        break;
      }
      case 'edit-env-policy': {
        const env = (state.environments || []).find(function (x) { return x.id === id; });
        if (env) openEnvPolicyModal(env);
        break;
      }
      case 'delete-env': await handleDeleteEnv(id); break;
      case 'env-view-hosts': {
        state.hostFilters = { q: '', env: id, status: 'all' };
        if (state.route === 'hosts') await refreshRoute(true); else location.hash = '#/hosts';
        break;
      }
      case 'env-view-datasources': {
        state.datasourceFilters = { q: '', env: id, type: '', state: 'all' };
        if (state.route === 'datasources') await refreshRoute(true); else location.hash = '#/datasources';
        break;
      }
      case 'open-add-rule': openRuleModal(null); break;
      case 'open-add-command-preset': openCommandPresetModal(null); break;
      case 'edit-command-preset': {
        const preset = ((state.commandPresets && state.commandPresets.presets) || []).find(function (p) { return p.id === id; });
        if (preset) openCommandPresetModal(preset);
        break;
      }
      case 'delete-command-preset': await handleDeleteCommandPreset(id); break;
      case 'edit-rule': {
        const rule = ((state.rules && state.rules.custom) || []).find(function (r) { return r.id === id; });
        if (rule) openRuleModal(rule);
        break;
      }
      case 'delete-rule': await handleDeleteRule(id); break;
      case 'approval-filter': {
        state.approvalFilter = el.dataset.filter || 'pending';
        state.approvals.offset = 0;
        await refreshApprovals(false);
        break;
      }
      case 'approval-refresh': await runRefresh(el, function () { return refreshApprovals(true); }); break;
      case 'approval-approve':
      case 'approval-reject': {
        const view = (state.approvals.items || []).find(function (v) { return v.id === id; });
        if (view) openApprovalDecisionModal(view, action === 'approval-approve' ? 'approve' : 'reject');
        break;
      }
      case 'open-audit': {
        if (state.route === 'audit') openAuditDrawer(id);
        else { state.pendingAuditOpen = id; location.hash = '#/audit'; }
        break;
      }
      case 'audit-detail': await openAuditDrawer(id); break;
      case 'audit-refresh': await runRefresh(el, function () { return refreshRoute(true); }); break;
      case 'audit-export': await exportAuditCsv(el); break;
      case 'audit-prune': openPruneModal(); break;
      case 'audit-page': {
        const dir = el.dataset.dir;
        if (dir === 'prev') state.audit.offset = Math.max(0, state.audit.offset - state.audit.limit);
        else state.audit.offset = state.audit.offset + state.audit.limit;
        await fetchAuditAndRender();
        window.scrollTo({ top: 0, behavior: 'smooth' });
        break;
      }
      case 'audit-reset': {
        state.auditFilters = { q: '', category: '', status: '', level: '', environment_id: '', since: 'all' };
        state.audit.offset = 0;
        await fetchAuditAndRender();
        break;
      }
      case 'open-add-token': openAddTokenModal(); break;
      case 'update-check': await handleUpdateCheck(el); break;
      case 'update-install': openUpdateInstallModal(); break;
      case 'update-restart': openUpdateRestartModal(); break;
      case 'update-defer': await handleUpdateDefer(el); break;
      case 'token-grants': openTokenGrantsModal(id); break;
      case 'token-rotate': openTokenRotateModal(id); break;
      case 'token-toggle': await toggleToken(id, el.dataset.enabled === '1', el); break;
      case 'token-delete': handleDeleteToken(id); break;
      default: break;
    }

    // Close the mobile drawer after following an in-sidebar link.
    if (el.closest('#sidebar') && el.tagName === 'A') closeMobileNav();
  }

  async function onChange(e) {
    const t = e.target;
    if (!t) return;
    trimFieldEl(t);
    if (t.id === 'host-filter-env') { state.hostFilters.env = t.value; state.hostPage = 0; updateHostsTableOnly(); return; }
    if (t.id === 'host-filter-status') { state.hostFilters.status = t.value; state.hostPage = 0; updateHostsTableOnly(); return; }
    if (t.id === 'ds-type') { toggleDsTypeFields(t.closest('form')); return; }
    if (t.id === 'lan-mode') { toggleLanModeFields(t.closest('form')); return; }
    if (t.id === 'ds-filter-env') { state.datasourceFilters.env = t.value; state.dsPage = 0; renderPage(); return; }
    if (t.id === 'ds-filter-type') { state.datasourceFilters.type = t.value; state.dsPage = 0; renderPage(); return; }
    if (t.id === 'ds-filter-state') { state.datasourceFilters.state = t.value; state.dsPage = 0; renderPage(); return; }
    if (t.id === 'rule-test-env') {
      state.ruleTestEnv = t.value;
      return;
    }
    if (t.id === 'rule-test-kind') {
      state.ruleTestKind = t.value === 'sql' ? 'sql' : 'command';
      const envSel = document.getElementById('rule-test-env');
      if (envSel) envSel.style.display = state.ruleTestKind === 'sql' ? 'none' : '';
      const input = document.getElementById('rule-test-input');
      if (input) {
        input.value = '';
        input.placeholder = state.ruleTestKind === 'sql'
          ? '输入 SQL，例如：DELETE FROM users 或 DROP TABLE users'
          : '输入命令，例如：rm -rf / 或 systemctl restart payment-api';
      }
      const box = document.getElementById('rule-test-result');
      if (box) box.innerHTML = '';
      return;
    }
    if (t.dataset && t.dataset.change === 'toggle-builtin-rule') { await toggleBuiltinRule(t); return; }
    if (t.dataset && t.dataset.change === 'toggle-sql-rule') { await toggleSqlRule(t); return; }
    if (t.dataset && t.dataset.change === 'toggle-custom-rule') { await toggleCustomRule(t); return; }
    if (t.dataset && t.dataset.change === 'toggle-command-preset') { await toggleCommandPreset(t); return; }
    if (t.id === 'preset-category-filter') {
      state.presetFilter = state.presetFilter || { q: '', category: '' };
      state.presetFilter.category = t.value;
      updatePresetsList();
      return;
    }
    if (t.dataset && t.dataset.change === 'update-auto-check') { await handleUpdateAutoChange(t); return; }
    if (t.dataset && t.dataset.change === 'update-preview') { await handleUpdatePreviewChange(t); return; }
  }

  function onInput(e) {
    const t = e.target;
    if (!t) return;
    if (t.id === 'host-search') {
      state.hostFilters.q = t.value;
      state.hostPage = 0;
      updateHostsTableOnly();
    }
    if (t.id === 'ds-search') {
      state.datasourceFilters.q = t.value;
      state.dsPage = 0;
      updateDsTableOnly();
    }
    if (t.id === 'preset-search') {
      state.presetFilter = state.presetFilter || { q: '', category: '' };
      state.presetFilter.q = t.value;
      updatePresetsList();
    }
  }

  async function onSubmit(e) {
    const form = e.target.closest('form[data-form]');
    if (!form) return;
    e.preventDefault();
    trimFormFields(form);
    const kind = form.dataset.form;
    try {
      switch (kind) {
        case 'login': await handleLogin(form); break;
        case 'host-form': await handleHostForm(form); break;
        case 'datasource-form': await handleDataSourceForm(form); break;
        case 'env-form': await handleEnvForm(form); break;
        case 'env-policy-form': await handleEnvPolicyForm(form); break;
        case 'rule-form': await handleRuleForm(form); break;
        case 'command-preset-form': await handleCommandPresetForm(form); break;
        case 'rule-test-form': await handleRuleTest(form); break;
        case 'quick-exec-form': await handleQuickExec(form); break;
        case 'audit-filter-form': await handleAuditFilter(form); break;
        case 'settings-form': await handleSettingsForm(form); break;
        case 'lan-access-form': await handleLanAccessForm(form); break;
        case 'password-form': await handlePasswordForm(form); break;
        case 'prune-form': await handlePruneForm(form); break;
        case 'token-form': await handleTokenForm(form); break;
        case 'token-grants-form': await handleTokenGrantsForm(form, form.dataset.tokenId || ''); break;
        default: break;
      }
    } catch (err) {
      if (err && err.status === 401) return;
      toast((err && err.message) || '操作失败', 'error');
    }
  }

  function onKeyDown(e) {
    if (e.key !== 'Escape') return;
    const openHelp = document.querySelector('.help-pop:not(.hidden)');
    if (openHelp) { closeHelpPops(); return; }
    const drawer = document.getElementById('drawer-root');
    if (drawer && drawer.innerHTML) { closeDrawer(); return; }
    if (state.modalOpen) closeModal();
  }

  async function init() {
    document.addEventListener('click', onClick);
    document.addEventListener('change', onChange);
    document.addEventListener('input', onInput);
    document.addEventListener('submit', onSubmit);
    document.addEventListener('keydown', onKeyDown);
    window.addEventListener('hashchange', function () { onRouteChange(); });
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible' && state.authenticated) pollTick();
    });
    const ok = await checkAuth();
    if (ok) await enterApp(); else renderLogin();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
