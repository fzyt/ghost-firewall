// 日志级别表。放模块级而不是写进模板表达式 —— 徽章配色和筛选按钮共用一份，
// 散在两处的话以后加级别一定会漏改一边。
// err/error、warn/warning 是同义的两个键（OpenWrt 用 err，别的用 error），
// 都留着，筛选按钮那边会按 label 去重。
const LOG_LEVELS = [
  { key: 'emerg',   label: '紧急', cls: 'bg-red-100 text-red-700' },
  { key: 'alert',   label: '严重', cls: 'bg-red-100 text-red-700' },
  { key: 'crit',    label: '致命', cls: 'bg-red-100 text-red-700' },
  { key: 'err',     label: '错误', cls: 'bg-red-100 text-red-700' },
  { key: 'error',   label: '错误', cls: 'bg-red-100 text-red-700' },
  { key: 'warn',    label: '警告', cls: 'bg-amber-100 text-amber-700' },
  { key: 'warning', label: '警告', cls: 'bg-amber-100 text-amber-700' },
  { key: 'notice',  label: '通知', cls: 'bg-blue-100 text-blue-700' },
  { key: 'info',    label: '信息', cls: 'bg-blue-100 text-blue-700' },
  { key: 'debug',   label: '调试', cls: 'bg-gray-100 text-gray-600' },
];

// 主配置页按区块隔离提交：每个按钮只提交自己页面的字段，
// 其余字段以 savedConfig 为底，避免把其他页未保存草稿一起带上去。
const CONFIG_SCOPE_KEYS = {
  network: ['wan_if_mode', 'wan_if', 'router_ip4', 'router_ip6'],
  knock: ['knock1_port', 'knock2_port', 'knock3_port', 'knock4_port',
          'knock_protocol', 'knock_enabled', 'whitelist_timeout'],
  forward: ['forward_rules'],
  security: ['access_mode', 'trusted_ip4', 'trusted_ip6',
             'lan_allowed_ports', 'luci_enabled', 'server_ssh_open',
             'server_ssh_port'],
  log: ['ipv6_wan_lan_log', 'wan_drop_log', 'lan_drop_log', 'forward_log',
        'whitelist_access_log'],
  foreign: ['china_ip_block', 'foreign_scan_log'],
  dns: ['dns_lan_resolver_enabled', 'dns_lan_servers', 'dns_lan_log',
        'dns_hijack_mode', 'dns_hijack_target'],
};

// 响应头 X-Config-Rev 自动同步：独立 fetch 分支与 api.request 共用。
function syncConfigRevFromResp(resp) {
  const rev = resp && resp.headers && typeof resp.headers.get === 'function'
    ? resp.headers.get('X-Config-Rev') : null;
  if (!rev) return;
  if (typeof window !== 'undefined' && typeof CustomEvent === 'function'
      && typeof window.dispatchEvent === 'function') {
    window.dispatchEvent(new CustomEvent('config-rev-updated',
      { detail: { config_rev: rev } }));
  }
}

function app() {
  return {
    logLevels: LOG_LEVELS,
    // ======================= 极简模式 =======================
    // 打开 ⇒ 磨砂、动效、像素场背景全不要，页面只剩最简元素。
    //
    // 状态存在**本浏览器**（localStorage），真相源是 frontend/plainmode.js
    // 摆在 <html> 上的 class；界面上的这个字段只是它的镜像。
    // ⚠️ 面板自己在启动阶段就会读它（那时界面还没渲染）⇒ 界面上的勾选框
    //    必须跟着初始化，否则会出现「页面已经是极简了、勾却没勾」。
    plainMode: false,
    // ======================= 认证状态 =======================
    auth: {
      authenticated: false,
      passwordSet: false,
      checking: true,         // 初次访问 /api/auth/status 期间为 true
      loginPassword: '',
      loginMode: 'login',     // 'login' | 'setup'
      loginLoading: false,
      loginError: '',
      // P1-26：访问边界降级时的说明（配置读不出来 ⇒ 面板不限制来源）。
      // 非空就要在界面上明确告诉用户「此刻谁都能访问你的面板」。
      accessWarning: '',
    },
    // 运行平台：'openwrt'（路由器本机，默认）或 'linux_server'（普通云服务器）。
    //
    // 由 /api/auth/status 的 platform 字段写入，取不到就当 openwrt ——
    // 宁可多显示 OpenWrt 专属项，也不要在云服务器上误显路由器专属项。
    // 口径必须与后端 backend/platform_mode.py 完全一致。
    platform: 'openwrt',
    // 默认打开的页面。
    //
    // 2026-10-30 从「网络接口」改成「防火墙状态」：用户打开面板最想知道的是
    // 「防火墙到底还活着吗、规则装上没」，那是**要看的**；
    // 「网络接口」是**要改的**（PPPoE、网关 IP），属于低频操作。
    // 打开面板第一眼看到「网络接口」，等于把最需要确认的状态藏起来了。
    //
    // ⚠️ 换默认页有个坑，必须和下面的 firewallStatusLoaded 门控一起看：
    //
    // 这一页要显示的字段（fw4Active / nftablesLoaded / initExists / initUpToDate …）
    // 初值**全是 false**，而 false 在模板里被渲染成**红点 + 「未加载」/「不存在」**。
    // 也就是说：数据还没取回来的那一瞬间，页面会显示
    // 「nftables 规则：未加载」「init 脚本：不存在」——
    // 这恰恰是这个面板**最不该给用户看的假状态**（真相是「还没查到」，不是「没加载」）。
    // 用户第一眼看到红点，多半会以为防火墙挂了、面板坏了。
    //
    // 所以：模板里用 firewallStatusLoaded 门控，数据没到齐就**整页不渲染**；
    // 查询失败也要渲染，但要显示「查询失败」而不是红点。
    //
    // 「网络接口」仍然留在 navItems 里 —— 配置还是要能改，只是不再是默认页。
    currentNav: 'firewall-status',
    navItems: [
      // 左侧导航按 5 组整理（2026-12-18）：
      //   状态与监控 → 远程接入 → 对外服务 → 防火墙与策略 → 网络与基础。
      // 「防火墙状态」仍排第一（默认页 = 导航第一项）；
      // 17 项原有 id/label/openwrtOnly 原样保留，openwrtOnly 页在云服务器模式下隐藏。
      { id: 'firewall-status', label: '防火墙状态', group: '状态与监控' },
      { id: 'system-info', label: '系统信息', group: '状态与监控' },
      { id: 'syslog', label: '系统日志', group: '状态与监控' },
      { id: 'visitors', label: '访客', group: '状态与监控' },
      { id: 'knock', label: '端口敲门', group: '远程接入' },
      { id: 'wg-vpn', label: 'WireGuard VPN', group: '远程接入' },
      { id: 'reverse-proxy', label: '反代管理', group: '对外服务' },
      { id: 'ports', label: '端口转发', group: '对外服务', openwrtOnly: true },
      { id: 'firewall', label: '防火墙规则', group: '防火墙与策略' },
      { id: 'lists', label: '名单管理', group: '防火墙与策略' },
      { id: 'trust', label: '信任IP', group: '防火墙与策略' },
      { id: 'foreign', label: '国外IP拦截', group: '防火墙与策略' },
      { id: 'logs', label: '日志开关', group: '防火墙与策略' },
      { id: 'network', label: '网络接口', group: '网络与基础', openwrtOnly: true },
      { id: 'dns-lan', label: 'DNS 设置', group: '网络与基础', openwrtOnly: true },
      { id: 'ddns', label: 'DDNS', group: '网络与基础' },
      { id: 'intro', label: '功能介绍', group: '网络与基础' },
    ],
    config: {},
    savedConfig: null,
    // 端口转发页按规则下标保存 IPv4 -> IPv6 解析辅助状态（绝不写进 forward_rules）。
    forwardIpv6Lookup: {},
    _onConfigRevUpdated: null,
    logdConfig: {
      log_ip: '',
      log_port: '514',
      log_proto: 'tcp',
      log_size: 128,
      loading: false,
      saving: false,
    },
    whitelistTimeoutValue: 5,
    whitelistTimeoutUnit: 'h',
    // 访客（网关最近被访问过的 IP）
    //
    // windowMinutes 是「看多早之前」，ttlSeconds 是「加进白名单后放行多久」——
    // 这是两件不同的事，不能混：前者是观察窗口，后者是放行时效，
    // 而放行时效与敲门的时效（whitelist_timeout，默认 5 小时）是**分开**的。
    visitors: {
      loading: false,
      error: '',
      loaded: false,        // 是否已经从后端同步过默认值
      windowMinutes: 60,   // 观察窗口（分钟）
      ttlMinutes: 10,      // 手动加白名单的时效（分钟），默认 10
      items: [],
      total: 0,
      adding: {},          // {ip: true} —— 正在加白名单的 IP，防止连点
    },
    dnsPanel: {
      loading: false,
      loaded: false,
      error: '',
      uciAvailable: true,
      upstreamMode: 'wan',
      upstreamServersText: '',
      conditionalServers: [],
      wanServers: [],
      wanSource: '',
      presets: [],
      upstreamSaving: false,
      upstreamMsg: '',
      autoLocalDomain: null,
      customLocalDomains: [],
      localForm: { domain: '', ip: '' },
      localSaving: false,
      localError: '',
      dhcpDnsText: '',
      dhcpOtherOptionsCount: 0,
      dhcpLanExists: true,
      dhcpSaving: false,
      dhcpMsg: '',
      testDomain: 'www.baidu.com',
      testServer: '',
      testing: false,
      testResult: null,
    },
    knockNotify: {
      loading: false,
      loaded: false,
      saving: false,
      testing: false,
      error: '',
      testResult: null,
      enabled: false,
      wan_only: true,
      smtp_host: 'smtp.qq.com',
      smtp_port: 465,
      smtp_security: 'ssl',
      smtp_user: '',
      smtp_password: '',
      clear_password: false,
      password_set: false,
      to_email: '',
      cooldown_seconds: 60,
      presets: [],
      runtime: null,
      webhook_enabled: false,
      webhook_type: 'generic',
      webhook_url: '',
      webhook_secret: '',
      webhook_url_set: false,
      webhook_url_masked: '',
      webhook_secret_set: false,
      webhook_presets: [],
      webhook_testing: false,
      webhook_test_result: null,
      webhook_on_ddns_update: false,
      webhook_ddns_include_ip: true,
    },
    // 端口敲门页面：顶部总览 + 3 个独立子标签 + 4 选 1 互斥模式。
    knockTab: 'knock',
    knockMode: 'static',
    savedKnockMode: 'static',
    knockDirty: false,
    knockMessage: '',
    spa: {
      loading: false,
      saving: false,
      generating: false,
      exporting: false,
      error: '',
      message: '',
      enabled: false,
      port: 62201,
      allow_ttl: 18000,
      max_skew: 120,
      source_ip_mode: 'source_only',
      use_source_ip: true,
      server: '',
      stanza: 'ghost-firewall',
      suggested_server: '',
      keys_set: false,
      runtime: null,
      client_command: '',
      fwknoprc: '',
      // 生成密钥那次的明文：只存在内存里，刷新即消失。
      // 用空对象而不是 null：x-model 会去读 generated.key_b64，
      // null 会让 Alpine 每次求值都抛 TypeError（页一开就报表达式错误）。
      generated: { key_b64: '', hmac_key_b64: '', fwknoprc: '', client_command: '', qr_data_uri: '' },
      exported: {
        fwknoprc: '', client_command: '', stanza: 'ghost-firewall', server: '',
        qr_data_uri: '', qr_visible: false,
      },
    },
    // TOTP 动态端口敲门（/api/totp-knock/*）。密钥与导出脚本含明文，
    // 登出时由 clearSensitiveState() 一并清空。
    totpKnock: {
      loading: false,
      saving: false,
      generating: false,
      exporting: false,
      error: '',
      message: '',
      enabled: false,
      mode: 'ghost_4port',
      period: 30,
      window: 1,
      port_min: 20000,
      port_max: 50000,
      prefix_port1: 5555,
      prefix_port2: 5556,
      server: '',
      suggested_server: '',
      keys_set: false,
      preview: null,
      preview_expires_at: 0,
      countdown: 0,
      runtime: null,
      generated: {
        secret: '', client_script: '', client_uri: '',
        filename: 'totp_knock_client.py', qr_data_uri: '',
        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
      },
      exported: {
        client_script: '', client_uri: '',
        filename: 'totp_knock_client.py', qr_data_uri: '', qr_visible: false,
        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
      },
      uiMode: 'unconfigured',
      wizardStep: 1,
      editSnapshot: null,
    },
    // WireGuard VPN（/api/wg/*）。qrModal 里的客户端配置是明文，
    // 登出时由 clearSensitiveState() 一并清空。
    wg: {
      loading: false,
      loaded: false,
      saving: false,
      adding: false,
      error: '',
      message: '',
      warning: '',
      enabled: false,
      interface: 'wg0',
      port: 51820,
      address: '10.66.0.1/24',
      endpoint: '',
      mtu: 1420,
      dns: '',
      access_mode: 'direct',
      allow_panel: true,
      uiMode: 'unconfigured',
      wizardStep: 1,
      editSnapshot: null,
      peers: [],
      keys_set: false,
      server_public_key: '',
      env: { platform: '', wg_installed: false, ip_installed: false, ready: false, install_hint: '' },
      suggested_endpoint: '',
      status: {
        loaded: false,
        enabled: false,
        running: false,
        interface: 'wg0',
        port: 51820,
        peers: [],
        online_count: 0,
        peer_count: 0,
        error: '',
      },
      newPeer: { name: '', allowed_mode: 'lan' },
      qrModal: {
        show: false,
        loading: false,
        error: '',
        peer_id: '',
        peer_name: '',
        tab: 'wireguard',
        client_conf: '',
        qr_data_uri: '',
        shadowrocket_uri: '',
        shadowrocket_qr_data_uri: '',
        shadowrocket_rules: '',
        shadowrocket_fields: null,
      },
    },
    loading: false,
    saving: false,
    applying: false,
    toast: { show: false, message: '', type: 'success' },

    // dry-run diff 弹窗
    diffModal: {
      show: false,
      loading: false,
      diff: null,    // {old_line_count, new_line_count, added_count, removed_count, added_sample, removed_sample, has_changes}
      risks: [],     // [{level, message}]
      newRulesText: '',
      pendingConfig: null,  // 用户确认后要提交的 config
      pendingScope: '',     // 本次保存所属页面区块
    },

    // 网络配置（OpenWrt /etc/config/network）
    networkConfig: {
      lan_device: '',
      lan_proto: '',
      lan_ipaddr: '',
      lan_netmask: '',
      wan_device: '',
      wan_proto: '',
      wan_pppoe: false,
      wan_pppoe_username: '',
      wan_pppoe_password: '',
    },
    wanDetect: {},
    availableInterfaces: '',
    interfaceList: [],
    autoDetected: false,
    autoDetectedMessage: '',
    networkSaving: false,
    networkRestarting: false,
    // LAN 桥成员口（多 LAN 口）
    lanBridge: '',
    lanMembers: [],
    lanCandidates: [],
    lanMembersDraft: [],
    lanMembersSaving: false,
    lanMembersError: '',
    rules: '',
    rulesLoading: false,
    chinaIpsInstalling: false,
    chinaIpsUpdating: false,
    ipv6Updating: false,
    fw4Active: false,
    nftablesLoaded: false,
    initExists: false,
    initEnabled: false,
    initHasFw4Stop: false,
    initUpToDate: false,
    // 防火墙状态页的数据是否已经取回（默认页门控，详见 currentNav 处的说明）。
    //
    // false 时这一页**整个不渲染** —— 因为上面那几个字段的初值都是 false，
    // 在模板里会被渲染成「未加载」「不存在」的红点，那是**假状态**
    // （真实情况是「还没查」，不是「没加载」）。
    firewallStatusLoaded: false,
    // 查询失败时的原因。非空时页面显示错误、并且**不画**那些红点 ——
    // 「查不到」和「没加载」是两回事，混为一谈会让人以为防火墙挂了。
    firewallStatusError: '',
    // init 脚本写的开机恢复状态（P1-34）：ok / degraded / failed / null(未知)
    recoveryStatus: null,
    repairing: false,

    // 规则集健康 / 看门狗（/api/rules/health）。
    // v0.8.x 加了一整套下发失败回滚 + 看门狗自愈，界面上却完全看不见 ——
    // 用户只能靠「服务还能不能上」反推防火墙是不是真的活着。
    rulesHealth: {
      loading: false,
      loaded: false,
      ruleset_loaded: false,
      ruleset_functional: false,
      rules_file_exists: false,
      backup_file_exists: false,
      rules_file: '',
      detail: '',
      watchdog: null,
    },

    // 设备基本信息（/api/system/info）。
    //
    // 为什么要单独一个页：面板此前**只展示「配置」和「状态」**，
    // 从不展示「这台设备本身是什么样」—— 型号、固件版本、CPU、内存、
    // 磁盘、开了多久、哪些接口。这些是排查问题的第一手事实：
    // 用户报「面板打不开」时，第一句要问的就是「你这台什么设备、什么固件」。
    //
    // loaded 与 error 分开：查不到 ≠ 没加载。混为一谈会让用户以为设备坏了。
    deviceInfo: {
      loading: false,
      loaded: false,
      error: '',
      data: null,
      // 公网 IP：**不在**随 info 一起采 —— 它要发外部请求
      // （最多 2 个源 × 5 秒超时）⇒ 默认不采，点了「查询」才去问。
      publicIp: '',
      loadingPublicIp: false,
      // DHCP 静态绑定的新增表单
      dhcpFormOpen: false,
      dhcpForm: { name: '', ip: '', mac: '' },
      dhcpFormError: '',
      dhcpSaving: false,
    },

    // ── 系统信息页的自动刷新 ──────────────────────────────────
    //
    // 速率来自后端的「两次采样差值」⇒ 不刷新就没有新样本，
    // 页面会一直停在「采样中」。
    //
    // ⚠️ 为什么不是常驻轮询：
    //   用户不在这个页面时还在打这个接口是白费。
    //   这里的做法是：定时器到点时检查 currentNav，
    //   不在系统信息页就**不再排下一次** ⇒ 自动停下。
    //
    // 间隔 5 秒：够密到能看出流量起伏，又不至于把面板打爆。
    deviceInfoTimer: null,
    deviceInfoRefreshMs: 5000,

    // 修改密码（/api/auth/change-password）。
    // 面板此前根本没有改密码入口 —— 密码只能用 ssh + 手改文件改。
    pwModal: {
      show: false,
      old_password: '',
      new_password: '',
      confirm_password: '',
      loading: false,
      error: '',
    },

    // IPv6 相关（/api/network/wan-ipv6 + /api/network/install-ipv6-cron）
    ipv6: {
      loading: false,
      hasAddress: false,
      full_addr: '',
      prefix: '',
      source: '',
      cronInstalling: false,
      cronInstalled: false,
      cronMessage: '',
    },

    // 阿里云 DDNS 单条记录连通性测试（/api/aliyun-ddns/test）
    aliyunTest: { running: false, index: null, result: null },

    // 反代 nginx 配置片段预览（/api/reverse-proxy/nginx/preview/:id）
    nginxPreview: { show: false, loading: false, name: '', content: '', error: '' },

    ddnsTab: 'general',
    aliyunSubTab: 'setup',

    // 系统日志状态
    systemLogs: {
      allLogs: [],
      filteredLogs: [],
      sources: {},
      selectedSource: '',
      selectedLevels: [],
      searchKeyword: '',
      currentPage: 1,
      pageSize: 200,
      loading: false,
      buffer: null,
      unparsed: 0,
      authMerged: 0,
    },

    listsData: { whitelist: { ipv4: [], ipv6: [] }, blacklist: { ipv4: [], ipv6: [] } },
    listsLoading: false,
    // 当前环境没有 nft 命令（Docker 测试环境刻意不装）⇒ 读不到规则集。
    // 这是**环境固有**不是故障，所以不弹红色 toast，只在卡片里显示说明。
    listsNftUnavailable: false,
    listsNewIpWhitelist: '',
    listsNewIpBlacklist: '',
    // IP 预设 + 历史
    ipPresets: [],
    listHistory: [],
    presetModalOpen: false,
    presetEditing: null,     // {id, label, ip, type, auto_expire} 或 null（新建）
    presetSaving: false,
    presetSavingId: null,    // apply 时追踪哪个预设正在执行

    // 反代管理
    rpTab: 'rules',
    rp: {
      rules: [],
      certificates: [],
      settings: {
        http_redirect_enabled: true, hsts_enabled: true,
        tls_min_version: 'TLSv1.2', default_cert_id: ''
      },
      // host 分发的地基：基础域名（从默认证书 SAN 推导）与 cookie 共享域。
      // 单独放，不进 rp.settings —— 理由见 loadReverseProxy 里的注释。
      hostBaseDomain: '', hostCookieDomain: '',
      loading: false,
      dnsProviders: [],
      selectedDnsProvider: '',
      dnsCredentials: {},
    },
    // 认证网关配置（v0.8.0 之前界面上完全没有这一块）
    // 「系统设置」区 LuCI 开关用到的只读视图（不是配置，别回传给后端）
    luciActual: null,
    luciPortsListening: [],
    gatewayActual: null,

    gw: {
      // ↓ 这里的默认值是「表单还没从服务端加载时的占位」，不是用户的意图。
      // 它曾经直接流进 saveGatewayConfig() 的 payload：用户（或 e2e）打开反代管理页
      // 还没等 loadGatewayStatus() 回来就点「保存网关配置」，后端收到 false，
      // 删掉 00-nftables-web-gateway.conf 并 reload —— 8443 当场没人听，
      // 公网唯一入口没了，接口还回 200「认证网关已停用」。
      // gwLoaded 就是为堵这个洞：状态没回来之前不许提交。
      gateway_enabled: false,
      gateway_port: 8443,
      auth_session_timeout: 1800,
      auth_absolute_timeout: 0,
      auth_lan_bypass: true,
      gateway_reject_direct_ip: false,
      gateway_domain: '',
      suggested_base_domain: '',
    },
    gwLoaded: false,
    gwActual: null,       // 服务端报的实际状态，null = 还没读到
    gwSaving: false,
    gwStatus: '',

    // 独立反代（免认证网关登录）
    sp: {
      rules: [],
      certificates: [],
      gateway_port: 8443,
      loading: false,
    },
    spEditingRule: null,

    rpEditingRule: null,
    rpUploading: false,
    rpUploadDomain: '',
    rpRequestDomain: '',
    rpRequestWildcard: false,
    rpRequestRenewDays: 60,
    rpRequestAutoRenew: true,

    ddns: {
      services: [],
      providers: [],
      ipv6Sources: [],
      ipv6Addresses: {},
      loaded: false,
      editingIndex: null,
      editingIsNew: false,
    },

    aliyun: {
      installed: false,
      configured: false,
      accessKeyId: '',
      accessKeySecret: '',
      regionId: 'cn-hangzhou',
      domain: '',
      records: [],
      localRecords: [],
      ipv6Sources: [],
      loading: false
    },

    async init() {
      // 极简模式：把本地存的状态同步进界面。
      // 页面本身在 <head> 里就已经生效了（frontend/plainmode.js），
      // 这里只管让勾选框显示得对。
      try {
        this.plainMode = !!(window.NfPlain && window.NfPlain.isOn());
      } catch (e) {
        this.plainMode = false;
      }

      // 监听全局 401 事件，api.request 在收到 401 时派发
      window.addEventListener('auth-expired', () => this.handleAuthExpired());
      window.addEventListener('auth-needs-setup', () => {
        this.auth.loginMode = 'setup';
      });
      // 任意成功写盘响应都会带 X-Config-Rev，api.request 派发事件，
      // 这里同步最新版本号，避免后续保存仍拿旧 rev 撞 409 CONFIG_STALE。
      this._onConfigRevUpdated = (ev) => {
        const rev = ev && ev.detail && ev.detail.config_rev;
        if (!rev) return;
        if (this.config) this.config.config_rev = rev;
        if (this.savedConfig) this.savedConfig.config_rev = rev;
      };
      window.addEventListener('config-rev-updated', this._onConfigRevUpdated);

      // 第一步：检查认证状态。未登录时不加载任何业务数据
      await this.checkAuth();
      if (!this.auth.authenticated) return;

      // 防火墙状态是**默认页**（见 currentNav），它的数据排在最前面取。
      //
      // 为什么不能按老顺序排在最后：
      // 默认页显示的就是用户进面板第一眼要看的东西，让它等后面四五个接口
      // 轮完才出现，等于开门先甩一片空白。
      await this.loadFirewallStatus();
      await this.loadConfig();
      await this.loadSpaConfig();
      await this.loadNetworkConfig();
      await this.loadWanDetect();
      // 默认页「当前连接」与 WireGuard 在线设备需要 deviceInfo / wg 状态；
      // 放在防火墙状态四行锚点之后，不打乱默认页首屏顺序。
      await this.loadDeviceInfo();
      await this.loadWgConfig();
      await this.loadWgStatus();
      await this.loadLanMembers();
      await this.loadInterfaces();
      await this.loadLogdConfig();
      await this.loadDdns();
      await this.loadTotpKnockConfig();
    },

    /**
     * 切极简模式。
     *
     * 真正的活全在 frontend/plainmode.js 里（存状态 + 摆 class + 通知像素场），
     * 这里只转发 —— 两边都改就会有两份真相源。
     */
    setPlainMode(on) {
      this.plainMode = !!on;
      try {
        if (window.NfPlain) window.NfPlain.set(this.plainMode);
      } catch (e) {
        /* 开关本身写不进去也别把界面搞崩 */
      }
    },

    /**
     * 是否运行在普通 Linux 云服务器上。
     *
     * 只认这一个平台标识 —— 界面切换必须与后端 backend/platform_mode.py
     * 的口径完全一致（那边只认环境变量或配置里的 platform 字段），
     * 两边判据不同就会出现「后端按云服务器跑、前端按路由器显示」。
     */
    isLinuxServer() {
      return this.platform === 'linux_server';
    },

    shouldShowNavGroup(item, idx) {
      if (!item || !item.group) return false;
      if (item.openwrtOnly && this.isLinuxServer()) return false;
      return !this.navItems.some((it, i) =>
        i < idx && it.group === item.group && (!it.openwrtOnly || !this.isLinuxServer()));
    },

    async checkAuth() {
      try {
        const data = await api.get('/api/auth/status');
        // 后端 /api/auth/status 返回 {success, data:{...}} 双层结构（与
        // /api/reverse-proxy/status 等一致），而 api.request 只剥掉最外层的
        // success/message，直接读 data.authenticated 永远是 undefined。
        // 后果：password_set 读成 false → loginMode 误判成 'setup' → 已部署的
        // 面板首次打开显示的是「首次使用，请设置管理员密码」而不是登录框，
        // 用户输密码提交后后端 400「密码已设置，请用 /login 登录」——死循环。
        // 兼容双层与扁平两种风格。
        const d = (data && data.data) || data || {};
        this.auth.authenticated = !!d.authenticated;
        this.auth.passwordSet = !!d.password_set;
        this.auth.loginMode = d.password_set ? 'login' : 'setup';
        // P1-26：访问边界降级说明（配置读不出来 ⇒ 不限制来源）。
        // 必须在 catch 之外赋值 —— 出错时也要显示上一次拿到的告警，
        // 否则「接口挂了」反而把「面板此刻不设防」这条信息藏掉了。
        this.auth.accessWarning = d.access_boundary_warning || '';
        // 运行平台（openwrt / linux_server）—— 决定哪些界面元素该隐藏。
        // 接口没给就当 openwrt（= 现有行为，一点都不变）。
        this.platform = d.platform || 'openwrt';
      } catch (e) {
        // 401 说明未登录（虽然 status 端点本身放行，但保险起见）
        this.auth.authenticated = false;
        this.auth.passwordSet = false;
        this.auth.loginMode = 'setup';
      } finally {
        this.auth.checking = false;
      }
    },

    async doLogin() {
      if (!this.auth.loginPassword) {
        this.auth.loginError = '请输入密码';
        return;
      }
      this.auth.loginLoading = true;
      this.auth.loginError = '';
      try {
        await api.post('/api/auth/login', { password: this.auth.loginPassword });
        this.auth.authenticated = true;
        this.auth.loginPassword = '';
        // 登录成功后加载所有业务数据
        await this.loadAllData();
      } catch (e) {
        this.auth.loginError = e.message || '登录失败';
      } finally {
        this.auth.loginLoading = false;
      }
    },

    async doSetup() {
      if (!this.auth.loginPassword || this.auth.loginPassword.length < 4) {
        this.auth.loginError = '密码长度至少 4 位';
        return;
      }
      this.auth.loginLoading = true;
      this.auth.loginError = '';
      try {
        await api.post('/api/auth/setup', { password: this.auth.loginPassword });
        this.auth.authenticated = true;
        this.auth.passwordSet = true;
        this.auth.loginMode = 'login';
        this.auth.loginPassword = '';
        await this.loadAllData();
      } catch (e) {
        this.auth.loginError = e.message || '设置失败';
      } finally {
        this.auth.loginLoading = false;
      }
    },

    async doLogout() {
      try { await api.post('/api/auth/logout'); } catch (_) {}
      this.auth.authenticated = false;
      this.auth.loginPassword = '';
      this.clearSensitiveState();
    },

    handleAuthExpired() {
      this.auth.authenticated = false;
      this.auth.loginError = '会话已过期，请重新登录';
      this.clearSensitiveState();
    },

    // 清空**所有含凭据**的状态（P2-20）。
    //
    // 原来只清了 config 和 rp，漏了三处：
    //   · aliyun.accessKeySecret      —— 阿里云 AccessKey secret
    //   · ddns.services[].password     —— DDNS 服务商口令
    //   · networkConfig.wan_pppoe_password —— PPPoE 宽带口令
    //
    // 漏掉的后果不是「页面上少显示几个字」：这些值还在 Alpine state 里，
    // 就还在 DOM 的 input value 里 —— 共享电脑上的下一个使用者按一下
    // 方向键就能翻出来，或者直接在控制台里 `Alpine.$data` 一眼看全。
    // 「登出」必须真的把凭据从浏览器里抹掉，不能只是把界面盖住。
    //
    // 清空后重新登录会由 loadAllData() 重新拉数据
    // （loadDdns / loadNetworkConfig / loadReverseProxy）⇒ 不会让用户
    // 每次登出都要重填一遍。
    clearSensitiveState() {
      this.config = {};
      this.savedConfig = null;
      this.forwardIpv6Lookup = {};
      this.rp = { rules: [], certificates: [], settings: {} };
      if (this.sp) {
        this.sp = { rules: [], certificates: [], gateway_port: 8443, loading: false };
      }
      this.spEditingRule = null;
      this.aliyun = {
        installed: false,
        configured: false,
        accessKeyId: '',
        accessKeySecret: '',
        regionId: 'cn-hangzhou',
        domain: '',
        records: [],
        localRecords: [],
        ipv6Sources: [],
        loading: false
      };
      if (this.ddns && Array.isArray(this.ddns.services)) {
        this.ddns.services.forEach(s => {
          if (!s) return;
          s.password = '';
          s.param_enc = '';
        });
      }
      this.networkConfig.wan_pppoe_password = '';
      if (this.knockNotify) {
        this.knockNotify.smtp_password = '';
        this.knockNotify.clear_password = false;
        this.knockNotify.webhook_secret = '';
      }
      this.pwModal = { show: false, old_password: '', new_password: '', confirm_password: '', loading: false, error: '' };
      if (this.wg && this.wg.qrModal) {
        this.wg.qrModal = {
          show: false, loading: false, error: '',
          peer_id: '', peer_name: '', tab: 'wireguard',
          client_conf: '', qr_data_uri: '',
          shadowrocket_uri: '', shadowrocket_qr_data_uri: '',
          shadowrocket_rules: '', shadowrocket_fields: null,
        };
        this.wg.uiMode = 'unconfigured';
        this.wg.wizardStep = 1;
        this.wg.editSnapshot = null;
      }
      if (this.spa) {
        this.spa.generated = {
          key_b64: '', hmac_key_b64: '', fwknoprc: '',
          client_command: '', qr_data_uri: '',
        };
        this.spa.exported = {
          fwknoprc: '', client_command: '', stanza: 'ghost-firewall', server: '',
          qr_data_uri: '', qr_visible: false,
        };
        this.spa.client_command = '';
        this.spa.fwknoprc = '';
      }
      if (this.totpKnock) {
        this.totpKnock.generated = {
          secret: '', client_script: '', client_uri: '',
          filename: 'totp_knock_client.py', qr_data_uri: '',
          otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
        };
        this.totpKnock.exported = {
          client_script: '', client_uri: '',
          filename: 'totp_knock_client.py', qr_data_uri: '', qr_visible: false,
          otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
        };
        this.totpKnock.preview = null;
        this.totpKnock.preview_expires_at = 0;
        this.totpKnock.countdown = 0;
        this.totpKnock.uiMode = 'unconfigured';
        this.totpKnock.wizardStep = 1;
        this.totpKnock.editSnapshot = null;
      }
      this.savedKnockMode = 'static';
      this.knockDirty = false;
      this.knockMessage = '';
      if (this._totpTimer) {
        if (typeof clearInterval === 'function') clearInterval(this._totpTimer);
        this._totpTimer = null;
      }
    },

    async loadAllData() {
      // 登录/初始化后批量加载所有数据
      // 防火墙状态是默认页，先加载它（理由同 init() 里那处注释）
      try { await this.loadFirewallStatus(); } catch (_) {}
      try { await this.loadConfig(); } catch (_) {}
      try { await this.loadSpaConfig(); } catch (_) {}
      try { await this.loadTotpKnockConfig(); } catch (_) {}
      try { await this.loadNetworkConfig(); } catch (_) {}
      try { await this.loadWanDetect(); } catch (_) {}
      try { await this.loadInterfaces(); } catch (_) {}
      try { await this.loadLogdConfig(); } catch (_) {}
      try { await this.loadDdns(); } catch (_) {}
      try { await this.loadReverseProxy(); } catch (_) {}
      // 规则预览走的是 x-init，而 x-init 在未登录时就被守卫挡掉了，
      // 登录后需要在这里补一次，否则进防火墙页看到的是空预览。
      try { await this.loadRules(); } catch (_) {}
      try { await this.loadDeviceInfo(); } catch (_) {}
      try { await this.loadWgConfig(); } catch (_) {}
      try { await this.loadWgStatus(); } catch (_) {}
    },

    // 改 log_size 会吃掉多少内存、能多装多少行。
    // 行长用当前缓冲区实测的平均值兜底（.224 实测 ≈86 字节/行），
    // 所以这是估算 —— 面板给的是区间，不是准数。
    //
    // 这里**返回预格式化好的字符串而不是数字**是有原因的，别改回去：
    // 模板里曾写成 x-show="pct !== null" + x-text="pct.toFixed(1)"，
    // 结果 x-show 只管显隐不管求值，mem_total 读不到时 pct 是 null，
    // 每次进这一页都抛 10 条 "Cannot read properties of null"，
    // 而且是页面级异常、按钮照样能点，不看控制台根本发现不了。
    // 把格式化收进方法里，模板就再也碰不到 null。
    logSizeEstimate(kb) {
      const kbNum = Number(kb) || 128;
      const per = this.systemLogs.buffer?.avg_bytes_per_line || 86;
      const memTotal = this.systemLogs.buffer?.mem_total_kb || 0;
      const lines = Math.round(kbNum * 1024 / per);
      const pct = memTotal ? (kbNum / memTotal * 100) : null;
      return {
        lines: lines.toLocaleString(),
        pctText: pct === null ? '' : pct.toFixed(1) + '%',
        warn: pct !== null && pct > 10,
      };
    },

    async loadLogdConfig() {
      try {
        const data = await api.get('/api/logd/config');
        this.logdConfig.log_ip = data.log_ip || '';
        this.logdConfig.log_port = data.log_port || '514';
        this.logdConfig.log_proto = data.log_proto || 'tcp';
        this.logdConfig.log_size = data.log_size || 128;
      } catch (e) {
        console.error('加载logd配置失败:', e);
      }
    },

    async saveLogdConfig() {
      // 保存会重启 log 服务，而重启会把内存环形缓冲清空
      // （.224 实测 1580 行 → 1 行）。这个副作用以前没有任何提示，
      // 用户保存完回头发现日志全没了却不知道是谁干的。
      // 注意只有真改了配置才重启（后端会比对），但事前先问一句最稳妥。
      if (!confirm(
        '保存后将重启 log 服务。\n\n' +
        '重启会清空本机内存里还没转发出去的历史日志。\n' +
        '（已配置远程转发的日志以远程服务器上保存的为准，不受影响。）\n\n' +
        '确定继续吗？'
      )) return;

      this.logdConfig.saving = true;
      try {
        // api.request 把 message 解构掉了，这里拿不到后端文案，
        // 所以按返回的结构化字段自己拼提示
        const r = await api.post('/api/logd/config', {
          log_ip: this.logdConfig.log_ip,
          log_port: this.logdConfig.log_port,
          log_proto: this.logdConfig.log_proto,
          log_size: this.logdConfig.log_size,
        });
        if (r.restarted) {
          this.showToast(
            `已保存，log 服务已重启（缓冲上限 ${r.log_size}KB）。本机历史日志已清空。`,
            'warning');
        } else {
          this.showToast('配置未变化，log 服务未重启，日志未清空', 'success');
        }
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.logdConfig.saving = false;
      }
    },

    async loadConfig() {
      this.loading = true;
      this.forwardIpv6Lookup = {};
      try {
        const data = await api.get('/api/config');
        // 只读视图先摘出来，再赋给 this.config。
        // 留着的话它们会被 saveConfig() 原样回传（后端也会拦一层，
        // 但前端就不该把非配置字段塞进配置对象）。这三个键的作用只有一个：
        // 让界面能显示「配置说一套、系统实际做另一套」。
        this.luciActual = (data.luci_actual === undefined) ? null : !!data.luci_actual;
        this.luciPortsListening = data.luci_ports_listening || [];
        this.gatewayActual = data.gateway_actual || null;
        delete data.success;
        delete data.luci_actual;
        delete data.luci_ports_listening;
        delete data.gateway_actual;
        this.config = data;
        if (this.config.china_ip_block === undefined) this.config.china_ip_block = false;
        if (this.config.dns_lan_resolver_enabled === undefined) this.config.dns_lan_resolver_enabled = false;
        if (!this.config.dns_lan_servers) this.config.dns_lan_servers = ['192.168.100.218'];
        if (this.config.dns_lan_log === undefined) this.config.dns_lan_log = false;
        if (!this.config.dns_hijack_mode) this.config.dns_hijack_mode = 'off';
        if (this.config.dns_hijack_target === undefined) this.config.dns_hijack_target = '';
        if (!this.config.access_mode) this.config.access_mode = 'lan';
        // 敲门协议：旧配置没有这个键时回落 udp（保持既有行为）
        if (!this.config.knock_protocol) this.config.knock_protocol = 'udp';
        // 端口敲门总开关：旧配置缺省默认开启（保持既有行为）
        if (this.config.knock_enabled === undefined) this.config.knock_enabled = true;
        if (!this.config.wan_if_mode) this.config.wan_if_mode = 'auto';
        if (!this.config.forward_rules || this.config.forward_rules.length === 0) {
          this.config.forward_rules = [];
        }
        // 从配置恢复白名单超时时间显示
        const wt = this.config.whitelist_timeout || 18000;
        if (wt % 3600 === 0) { this.whitelistTimeoutValue = wt / 3600; this.whitelistTimeoutUnit = 'h'; }
        else if (wt % 60 === 0) { this.whitelistTimeoutValue = wt / 60; this.whitelistTimeoutUnit = 'm'; }
        else { this.whitelistTimeoutValue = wt; this.whitelistTimeoutUnit = 's'; }
        this.savedConfig = JSON.parse(JSON.stringify(this.config));
      } catch (e) {
        this.showToast('加载配置失败: ' + e.message, 'error');
        this.config = this.config || {};
        if (!this.config.forward_rules) this.config.forward_rules = [];
        if (!this.config.lan_allowed_ports) this.config.lan_allowed_ports = '';
        if (!this.config.access_mode) this.config.access_mode = 'lan';
        if (!this.config.wan_pppoe) this.config.wan_pppoe = false;
        if (!this.config.wan_if_mode) this.config.wan_if_mode = 'auto';
        if (this.config.knock_enabled === undefined) this.config.knock_enabled = true;
        if (this.config.dns_lan_resolver_enabled === undefined) this.config.dns_lan_resolver_enabled = false;
        if (!this.config.dns_lan_servers) this.config.dns_lan_servers = ['192.168.100.218'];
        if (this.config.dns_lan_log === undefined) this.config.dns_lan_log = false;
        if (!this.config.dns_hijack_mode) this.config.dns_hijack_mode = 'off';
        if (this.config.dns_hijack_target === undefined) this.config.dns_hijack_target = '';
      } finally {
        this.loading = false;
      }
    },

    async saveConfig(scope = '') {
      if ((!scope || scope === 'knock') && this.knockMode === 'static') {
        this.config.knock_enabled = true;
      }
      const multipliers = { s: 1, m: 60, h: 3600 };
      if (!scope || scope === 'knock') {
        const timeoutSeconds = this.whitelistTimeoutValue * (multipliers[this.whitelistTimeoutUnit] || 1);
        if (timeoutSeconds <= 0) {
          this.showToast('超时时间必须大于0', 'error');
          return;
        }
        this.config.whitelist_timeout = timeoutSeconds;
      }

      // 按页隔离提交：只把当前 scope 字段叠到 savedConfig 之上，
      // 其他页未保存草稿既不提交也不被覆盖。
      let proposed;
      if (scope && this.savedConfig && CONFIG_SCOPE_KEYS[scope]) {
        proposed = JSON.parse(JSON.stringify(this.savedConfig));
        for (const k of CONFIG_SCOPE_KEYS[scope]) {
          if (Object.prototype.hasOwnProperty.call(this.config, k)) {
            proposed[k] = JSON.parse(JSON.stringify(this.config[k]));
          }
        }
        proposed.config_rev = this.config.config_rev;
      } else {
        proposed = { ...this.config };
      }

      // dry-run：先调 preview-changes 看 diff + 风险
      this.diffModal.pendingConfig = proposed;
      this.diffModal.pendingScope = scope || '';
      this.diffModal.loading = true;
      this.diffModal.show = true;
      this.diffModal.diff = null;
      this.diffModal.risks = [];
      this.diffModal.newRulesText = '';
      try {
        const resp = await api.post('/api/rules/preview-changes',
          { proposed });
        // 必须再剥一层 data：后端返回 {success, data:{diff,risks,new_rules_text}}，
        // 而 api.request 只解构掉 success/message，剩给调用方的是 {data:{...}}。
        // 之前这里直接读 data.diff —— 恒为 undefined，于是弹窗六个区块
        // （摘要/新增/删除/完整规则）全部因 x-show 条件不成立而隐藏，
        // 表现为「弹窗打开是空的」，且不报任何错。
        //
        // 同文件的 /api/rules/preview 返回的是 {success, rules}（平铺），
        // 两个端点形状不一致正是这次 bug 的来源。所以这里做成两种形状都认：
        // 有 data 就取 data，没有就直接用响应本身，将来后端改回平铺也不会再空。
        const data = (resp && resp.data) || resp || {};
        this.diffModal.diff = data.diff;
        this.diffModal.risks = data.risks || [];
        this.diffModal.newRulesText = data.new_rules_text || '';
      } catch (e) {
        this.diffModal.show = false;
        this.diffModal.pendingScope = '';
        this.showToast('预览失败: ' + e.message, 'error');
        return;
      } finally {
        this.diffModal.loading = false;
      }
      // 弹窗打开，等用户点"确认保存"或"取消"
    },

    async saveKnockDisabled() {
      this.config.knock_enabled = false;
      await this.saveConfig('knock');
    },

    isScopeDirty(scope) {
      if (!scope || !this.savedConfig || !CONFIG_SCOPE_KEYS[scope]) return false;
      for (const k of CONFIG_SCOPE_KEYS[scope]) {
        if (scope === 'knock' && k === 'whitelist_timeout') continue;
        const cur = this.config ? this.config[k] : undefined;
        if (JSON.stringify(cur) !== JSON.stringify(this.savedConfig[k])) return true;
      }
      if (scope === 'knock') {
        const multipliers = { s: 1, m: 60, h: 3600 };
        const cur = Number(this.whitelistTimeoutValue)
          * (multipliers[this.whitelistTimeoutUnit] || 1);
        if (JSON.stringify(cur) !== JSON.stringify(this.savedConfig.whitelist_timeout)) {
          return true;
        }
      }
      return false;
    },

    resetScopeConfig(scope) {
      if (!scope || !this.savedConfig || !CONFIG_SCOPE_KEYS[scope]) return;
      for (const k of CONFIG_SCOPE_KEYS[scope]) {
        if (scope === 'knock' && k === 'whitelist_timeout') continue;
        if (Object.prototype.hasOwnProperty.call(this.savedConfig, k)) {
          this.config[k] = JSON.parse(JSON.stringify(this.savedConfig[k]));
        }
      }
      if (scope === 'knock') {
        const wt = this.savedConfig.whitelist_timeout || 18000;
        if (wt % 3600 === 0) {
          this.whitelistTimeoutValue = wt / 3600;
          this.whitelistTimeoutUnit = 'h';
        } else if (wt % 60 === 0) {
          this.whitelistTimeoutValue = wt / 60;
          this.whitelistTimeoutUnit = 'm';
        } else {
          this.whitelistTimeoutValue = wt;
          this.whitelistTimeoutUnit = 's';
        }
        this.config.whitelist_timeout = wt;
        this.knockDirty = false;
      }
      if (scope === 'forward') {
        this.forwardIpv6Lookup = {};
      }
    },

    async confirmSaveConfig() {
      const cfg = this.diffModal.pendingConfig;
      const pendingScope = this.diffModal.pendingScope || '';
      if (!cfg) return;
      this.saving = true;
      try {
        // 显式传 confirm=true，让后端知道前端已经看过预览+风险弹窗
        //（如果还有 critical 风险，后端会放行；普通 medium/high 风险也一并通过这里返回）
        const resp = await api.post('/api/config', { ...cfg, confirm: true });
        this.showToast('配置已保存', 'success');
        this.diffModal.show = false;
        this.diffModal.pendingConfig = null;
        this.diffModal.pendingScope = '';
        // 保存成功后必须换掉手里那份版本号 ——
        // 这次保存已经改过磁盘上的配置了，还拿旧版本号的话，
        // 连点两次保存第二次就会撞上 409 CONFIG_STALE。
        const rdata = (resp && resp.data) || {};
        if (rdata.config_rev) this.config.config_rev = rdata.config_rev;
        if (this.savedConfig) {
          if (pendingScope && CONFIG_SCOPE_KEYS[pendingScope]) {
            for (const k of CONFIG_SCOPE_KEYS[pendingScope]) {
              if (Object.prototype.hasOwnProperty.call(cfg, k)) {
                this.savedConfig[k] = JSON.parse(JSON.stringify(cfg[k]));
              }
            }
            if (rdata.config_rev) this.savedConfig.config_rev = rdata.config_rev;
          } else {
            this.savedConfig = JSON.parse(JSON.stringify(this.config));
            if (rdata.config_rev) this.savedConfig.config_rev = rdata.config_rev;
          }
        }
        // 如果保存路径检测到非 critical 风险，前端可选择提示（暂只用 toast 兜底）
        const risks = rdata.risks || [];
        if (risks.length > 0) {
          const high = risks.filter(r => r.level === 'high');
          if (high.length > 0) {
            this.showToast('已保存，但存在风险：' + high[0].message, 'error');
          }
        }
        await this.loadWanDetect();
        if (!pendingScope || pendingScope === 'knock') {
          await this.afterKnockStaticSaved();
        }
      } catch (e) {
        // 后端 409 CONFIG_REV_REQUIRED（2026-11-05 P1-24 起强制要求版本号）：
        // 请求里没带 config_rev —— 通常意味着这次保存用的不是从
        // GET /api/config 拉来的那份快照（配置加载失败后的残留、
        // 或者别的脚本手搓的请求）。
        // 语义与 CONFIG_STALE 不同：不是「配置被别人改了」，
        // 而是「你这份请求说不清自己基于哪份快照」⇒ 让用户重新加载。
        if (e.code === 'CONFIG_REV_REQUIRED') {
          this.diffModal.show = false;
          this.diffModal.pendingConfig = null;
          this.diffModal.pendingScope = '';
          this.showToast('本次保存缺少配置版本号，已被拒绝', 'error');
          if (confirm('本次保存缺少配置版本号（config_rev），后端已经拒绝。\n' +
                      '通常是因为配置没能正常加载，或这份请求不是基于最新快照。\n\n' +
                      '是否重新加载最新配置？\n（当前页面上未保存的修改会丢失）')) {
            await this.loadConfig();
          }
          return;
        }
        // 后端 409 CONFIG_STALE：页面打开之后配置被别人改过
        //（反代页操作、另一台设备、另一个标签页），这次保存会把那些改动
        // 覆盖掉 —— 后端直接拒收，前端负责说清楚并让用户重新加载。
        //
        // 2026-10-21 .1 事故：整份旧快照覆盖新数据，反代规则和证书被清空。
        // 版本闸 + 后端剔除 reverse_proxy 才是主防线，这里只是把拒绝
        // 变成用户看得懂的话。
        if (e.code === 'CONFIG_STALE') {
          this.diffModal.show = false;
          this.diffModal.pendingConfig = null;
          this.diffModal.pendingScope = '';
          this.showToast('配置已被另一台设备或其他浏览器标签页修改，为避免覆盖对方改动，本次保存未提交', 'error');
          if (confirm('配置已被另一台设备或其他浏览器标签页修改，为避免覆盖对方改动，本次保存未提交。\n\n' +
                      '是否重新加载最新配置？\n（当前页面上未保存的修改会丢失）')) {
            await this.loadConfig();
          }
          return;
        }
        // 后端 409 CRITICAL_RISK：再次展示让用户二次确认
        if (e.code === 'CRITICAL_RISK' && e.data && e.data.data && Array.isArray(e.data.data.risks)) {
          const detail = e.data.data.risks.map(r => `[${r.level}] ${r.message}`).join('\n');
          if (!confirm('后端检测到 critical 风险：\n\n' + detail + '\n\n是否仍然保存？')) {
            this.saving = false;
            return;
          }
          // 用户再次确认，重试
          try {
            const retryResp = await api.post('/api/config', { ...cfg, confirm: true });
            this.showToast('配置已保存', 'success');
            this.diffModal.show = false;
            this.diffModal.pendingConfig = null;
            this.diffModal.pendingScope = '';
            const rd2 = (retryResp && retryResp.data) || {};
            if (rd2.config_rev) this.config.config_rev = rd2.config_rev;
            if (this.savedConfig) {
              if (pendingScope && CONFIG_SCOPE_KEYS[pendingScope]) {
                for (const k of CONFIG_SCOPE_KEYS[pendingScope]) {
                  if (Object.prototype.hasOwnProperty.call(cfg, k)) {
                    this.savedConfig[k] = JSON.parse(JSON.stringify(cfg[k]));
                  }
                }
                if (rd2.config_rev) this.savedConfig.config_rev = rd2.config_rev;
              } else {
                this.savedConfig = JSON.parse(JSON.stringify(this.config));
                if (rd2.config_rev) this.savedConfig.config_rev = rd2.config_rev;
              }
            }
            if (!pendingScope || pendingScope === 'knock') {
              await this.afterKnockStaticSaved();
            }
          } catch (e2) {
            this.showToast('保存失败: ' + e2.message, 'error');
          }
        } else {
          this.showToast('保存失败: ' + e.message, 'error');
        }
      } finally {
        this.saving = false;
      }
    },

    cancelSaveConfig() {
      this.diffModal.show = false;
      this.diffModal.pendingConfig = null;
      this.diffModal.pendingScope = '';
      this.diffModal.diff = null;
      this.diffModal.risks = [];
      this.showToast('已取消保存', 'info');
    },

    async afterKnockStaticSaved() {
      if (this.currentNav !== 'knock') return;
      if (this.knockMode === 'off') {
        this.knockDirty = false;
        this.savedKnockMode = 'off';
        this.config.knock_enabled = false;
        if (this.savedConfig) this.savedConfig.knock_enabled = false;
        this.knockMessage = '端口敲门已关闭：请到「防火墙规则」页点击「应用规则」后生效';
        try {
          await this.loadTotpKnockConfig();
        } catch (_) {}
        return;
      }
      this.knockDirty = false;
      let totpClosed = true;
      if (this.knockMode === 'static' && this.totpKnock && this.totpKnock.enabled) {
        try {
          const r = await api.post('/api/totp-knock/config', {
            enabled: false,
            mode: this.totpKnock.mode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port',
            period: this.totpKnock.period,
            window: this.totpKnock.window,
            port_min: this.totpKnock.port_min,
            port_max: this.totpKnock.port_max,
            prefix_port1: this.totpKnock.prefix_port1,
            prefix_port2: this.totpKnock.prefix_port2,
            server: this.totpKnock.server || '',
          });
          this.applyTotpKnockData(unwrap(r) || {});
          this.knockDirty = false;
        } catch (e) {
          totpClosed = false;
          this.totpKnock.error = e.message || '关闭 TOTP 动态敲门失败';
          this.showToast(this.totpKnock.error, 'error');
        }
      }
      if (totpClosed && this.knockMode === 'static') {
        this.savedKnockMode = 'static';
      }
      this.knockMessage = '固定 4 端口配置已保存：请到「防火墙规则」页点击「应用规则」后生效';
    },

    async restoreConfig() {
      try {
        const data = await api.post('/api/config/restore');
        alert(data.message || '配置已恢复');
        await this.loadConfig();
        await this.loadRules();
      } catch(e) {
        alert(e.message || '恢复失败');
      }
    },

    async applyRules() {
      this.applying = true;
      try {
        const data = await api.post('/api/rules/apply');
        this.showToast(data.message || '规则已应用', 'success');
        await this.loadRules();
        await this.loadFirewallStatus();
      } catch (e) {
        this.showToast('应用失败: ' + e.message, 'error');
      } finally {
        this.applying = false;
      }
    },

    togglePppoe() {
      this.networkConfig.wan_pppoe = !this.networkConfig.wan_pppoe;
      if (this.config.wan_if_mode !== 'manual') {
        if (this.networkConfig.wan_pppoe) {
          this.config.wan_if = 'pppoe-wan';
        } else {
          this.config.wan_if = this.networkConfig.wan_device || '';
        }
      }
      this.showToast('已切换 PPPoE，请保存防火墙配置以使更改生效');
    },

    async loadInterfaces() {
      try {
        const data = await api.get('/api/network/interfaces');
        this.interfaceList = data.interfaces || [];
        this.availableInterfaces = this.interfaceList.map(i => i.name).join(', ');
      } catch (e) {
        console.error('加载接口列表失败:', e);
      }
    },

    async loadNetworkConfig() {
      try {
        const data = await api.get('/api/network/config');
        delete data.success;

        // 自动识别并填入 networkConfig
        this.networkConfig = {
          lan_device: data.lan_device || '',
          lan_proto: data.lan_proto || '',
          lan_ipaddr: data.lan_ipaddr || '',
          lan_netmask: data.lan_netmask || '',
          wan_device: data.wan_device || '',
          wan_proto: data.wan_proto || '',
          wan_pppoe: data.wan_pppoe || false,
          wan_pppoe_username: data.wan_pppoe_username || '',
          wan_pppoe_password: data.wan_pppoe_password || '',
        };

        // nftables wan_if：manual 模式保留手工值；auto 模式跟随网络配置
        if (this.config.wan_if_mode !== 'manual') {
          if (this.networkConfig.wan_pppoe) {
            this.config.wan_if = 'pppoe-wan';
          } else if (this.networkConfig.wan_device) {
            this.config.wan_if = this.networkConfig.wan_device;
          }
        }
        if (data.lan_device) {
          this.config.lan_if = data.lan_device;
        }
        if (data.lan_ipaddr && !this.config.router_ip4) {
          this.config.router_ip4 = data.lan_ipaddr;
        }
        if (data.lan_ip6 && !this.config.router_ip6) {
          this.config.router_ip6 = data.lan_ip6;
        }

        this.autoDetected = true;
        this.autoDetectedMessage = '已从 OpenWrt 网络配置自动填入';
      } catch (e) {
        console.error('加载网络配置失败:', e);
      }
    },

    async loadWanDetect() {
      try {
        const data = await api.get('/api/network/wan-detect');
        this.wanDetect = {
          wan_if: data.wan_if || '',
          source: data.source || '',
          reason: data.reason || '',
          is_pppoe: !!data.is_pppoe,
          candidates: data.candidates || [],
          lan_members: data.lan_members || [],
          configured_wan_if: data.configured_wan_if || '',
          wan_if_mode: data.wan_if_mode || 'auto',
          mismatch: !!data.mismatch,
        };
      } catch (e) {
        console.error('加载 WAN 接口探测结果失败:', e);
        this.wanDetect = {};
      }
    },

    async syncWanIf() {
      if (!this.wanDetect || !this.wanDetect.wan_if) {
        this.showToast('未检测到可用的独立 WAN 接口', 'error');
        return;
      }
      this.config.wan_if = this.wanDetect.wan_if;
      await this.saveConfig('network');
    },

    async loadLanMembers() {
      // LAN 桥成员口（多 LAN 口）。
      //
      // 失败时**不静默**：本机 LAN 不是桥配置（老式 swconfig 的 option ifname）
      // 时这块功能用不了，得让用户知道原因，而不是看到一片空白。
      try {
        const data = await api.get('/api/network/lan-members');
        this.lanBridge = data.bridge || '';
        this.lanMembers = data.members || [];
        this.lanCandidates = data.candidates || [];
        this.lanMembersDraft = [...this.lanMembers];
        this.lanMembersError = '';
      } catch (e) {
        this.lanBridge = '';
        this.lanMembers = [];
        this.lanCandidates = [];
        this.lanMembersDraft = [];
        this.lanMembersError = e.message || '读取 LAN 成员口失败';
      }
    },

    isLanMemberDraft(name) {
      return this.lanMembersDraft.includes(name);
    },

    toggleLanMember(name) {
      const idx = this.lanMembersDraft.indexOf(name);
      if (idx >= 0) {
        this.lanMembersDraft.splice(idx, 1);
      } else {
        this.lanMembersDraft.push(name);
      }
    },

    async saveLanMembers() {
      if (!this.lanMembersDraft.length) {
        this.showToast('至少要保留一个 LAN 成员口（清空 LAN 桥会让路由器失联）', 'error');
        return;
      }
      const added = this.lanMembersDraft.filter(n => !this.lanMembers.includes(n));
      const removed = this.lanMembers.filter(n => !this.lanMembersDraft.includes(n));
      const summary = [...added.map(n => '+' + n), ...removed.map(n => '-' + n)].join('  ');
      // 保存后必须重启网络才生效，而重启网络期间面板会断 ——
      // 先说清楚，别让用户以为点完就生效了。
      if (!confirm(`确认修改 LAN 成员口？\n${summary}\n\n保存后需重启网络才生效，期间会断网。`)) {
        return;
      }
      this.lanMembersSaving = true;
      try {
        const res = await api.post('/api/network/lan-members', { members: this.lanMembersDraft });
        this.lanMembers = [...this.lanMembersDraft];
        if (res && res.wan_if_changed && res.wan_if) {
          this.showToast('LAN 成员口已保存，WAN 接口已同步为 ' + res.wan_if + '（请重启网络生效）', 'success');
        } else {
          this.showToast('LAN 成员口已保存，请重启网络生效', 'success');
        }
        await this.loadNetworkConfig();
        await this.loadWanDetect();
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.lanMembersSaving = false;
      }
    },

    async saveNetworkConfig() {
      this.networkSaving = true;
      try {
        const res = await api.post('/api/network/config', this.networkConfig);
        if (res && res.wan_if_changed && res.wan_if) {
          this.showToast('网络配置已保存，WAN 接口已同步为 ' + res.wan_if + '（请前往防火墙规则页应用规则生效）', 'success');
        } else {
          this.showToast('网络配置已保存', 'success');
        }
        await this.loadNetworkConfig();
        await this.loadWanDetect();
      } catch (e) {
        if (e.code === 'RULES_NOT_APPLIED') {
          alert(e.message);
        } else {
          this.showToast('保存失败: ' + e.message, 'error');
        }
      } finally {
        this.networkSaving = false;
      }
    },

    async restartNetwork() {
      if (!confirm('重启网络会短暂断开连接，确定继续？')) return;
      this.networkRestarting = true;
      try {
        await api.post('/api/network/restart');
        this.showToast('网络已重启，防火墙规则已重新应用', 'success');
      } catch (e) {
        this.showToast('重启失败: ' + e.message, 'error');
      } finally {
        this.networkRestarting = false;
      }
    },

    async loadSystemLogs() {
      this.systemLogs.loading = true;
      try {
        const data = await api.get('/api/system/logs?lines=20000');
        // 后端已经按 epoch 倒序排好了，这里**不要**再 reverse()
        // （原来那版前端 reverse 是因为后端返回的是 logread 的正序，
        //  后端改掉之后这行 reverse 会把顺序整个翻反，且没有任何报错）
        this.systemLogs.allLogs = data.logs || [];
        this.systemLogs.sources = data.sources || {};
        this.systemLogs.buffer = data.buffer || null;
        this.systemLogs.unparsed = data.unparsed || 0;
        this.systemLogs.authMerged = data.auth_merged || 0;
        this.systemLogs.currentPage = 1;
        // 不清空筛选条件：刷新日志时用户往往正是想继续看刚才筛出来的那批
        this.applyLogFilter();
      } catch (e) {
        this.showToast('加载日志失败: ' + e.message, 'error');
      } finally {
        this.systemLogs.loading = false;
      }
    },

    applyLogFilter() {
      const sl = this.systemLogs;
      const levels = sl.selectedLevels;
      const kw = (sl.searchKeyword || '').toLowerCase().trim();

      sl.filteredLogs = sl.allLogs.filter(l => {
        if (sl.selectedSource && l.source !== sl.selectedSource) return false;
        if (levels.length && !levels.includes(l.level)) return false;
        if (kw) {
          // 认证事件的指纹字段也纳入搜索 —— 查审计时最常见的问题是
          // 「这台设备什么时候来过」，只搜 message 的话 device/fp 永远搜不到。
          const hay = [l.message, l.source, l.ts, l.level,
                       l.device, l.fp, l.ip, l.user, l.event, l.uri]
            .filter(Boolean).join(' ').toLowerCase();
          if (!hay.includes(kw)) return false;
        }
        return true;
      });
      sl.currentPage = 1;
    },

    toggleLogLevel(level) {
      const a = this.systemLogs.selectedLevels;
      const i = a.indexOf(level);
      if (i >= 0) a.splice(i, 1); else a.push(level);
      this.applyLogFilter();
    },

    clearLogFilters() {
      this.systemLogs.selectedSource = '';
      this.systemLogs.selectedLevels = [];
      this.systemLogs.searchKeyword = '';
      this.applyLogFilter();
    },

    // 各级别计数，给筛选按钮上的角标用
    get logLevelCounts() {
      const c = {};
      for (const l of this.systemLogs.allLogs) {
        c[l.level] = (c[l.level] || 0) + 1;
      }
      return c;
    },

    // 只列出数据里真实出现过的级别，并按 label 去重：
    // err 和 error 同义，全列出来会出现两个「错误」按钮而其中一个恒为 0。
    get logLevelsPresent() {
      const counts = this.logLevelCounts;
      return LOG_LEVELS
        .filter(x => counts[x.key])
        .filter((x, i, arr) => arr.findIndex(y => y.label === x.label) === i)
        .map(x => ({ ...x, count: counts[x.key] }));
    },

    levelCls(level) {
      const hit = LOG_LEVELS.find(x => x.key === level);
      return hit ? hit.cls : 'bg-gray-100 text-gray-600';
    },

    levelLabel(level) {
      const hit = LOG_LEVELS.find(x => x.key === level);
      return hit ? hit.label : level;
    },

    // ISO 2026-10-06T18:52:41 → 10-06 18:52:41。
    // 日志表列宽紧张，全 ISO 太长；完整值放 title 里，鼠标悬停能看全。
    logTimeShort(iso) {
      if (!iso || iso.length < 19) return iso || '';
      return iso.slice(5, 10) + ' ' + iso.slice(11, 19);
    },

    // 缓冲区水位文案。缓冲写满后 logread 只会返回上限内的内容 ——
    // 原来 UI 无条件显示"共 N 条"，用户看不出 N 是全量还是被截断了。
    get logBufferText() {
      const b = this.systemLogs.buffer;
      if (!b) return '';
      if (!b.log_size_kb) return `缓冲区 ${b.total_lines} 行（log_size 未设置）`;
      const pct = Math.min(100, b.used_pct || 0);
      return `${b.log_size_kb} KB · 已用 ${pct}% · 约 ${b.total_lines} 行`
        + ` / 上限约 ${b.est_capacity_lines} 行`;
    },

    exportLogs(format) {
      const rows = this.systemLogs.filteredLogs;
      if (!rows.length) {
        this.showToast('当前筛选结果为空，没有可导出的内容', 'error');
        return;
      }

      const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
      const total = this.systemLogs.allLogs.length;
      let blob, name;

      if (format === 'json') {
        blob = new Blob([JSON.stringify(rows, null, 2)],
                        { type: 'application/json;charset=utf-8' });
        name = `nftables-logs-${stamp}.json`;
      } else {
        // 所有字段加引号、内部引号翻倍：日志消息里逗号和引号都很常见
        // （DHCPACK 那类），不转义导出的文件在 Excel 里直接串列。
        const COLS = ['ts', 'level', 'source', 'kind', 'facility', 'pid',
                      'message', 'event', 'ip', 'user', 'device', 'fp', 'uri'];
        const q = v => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`;
        const csv = [COLS.join(',')]
          .concat(rows.map(r => COLS.map(c => q(r[c])).join(',')))
          .join('\r\n');
        // 前置 BOM：没有它 Excel 会按本地代码页解码，中文全是乱码
        blob = new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8' });
        name = `nftables-logs-${stamp}.csv`;
      }

      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      // 立刻 revoke 会让部分浏览器下载到空文件，推迟一拍
      setTimeout(() => URL.revokeObjectURL(url), 1000);

      const scope = rows.length < total ? `（筛选后，共 ${total} 条）` : '';
      this.showToast(`已导出 ${rows.length} 条${scope}`, 'success');
    },

    getLogTotalPages() {
      return Math.max(1, Math.ceil(this.systemLogs.filteredLogs.length / this.systemLogs.pageSize));
    },

    // 当前页日志（getter computed）。避免 x-for 表达式里内联 slice 在 Alpine 3 的
    // reactivity 时序下出现"页码显示但内容空"的 bug。
    get currentLogPage() {
      const start = (this.systemLogs.currentPage - 1) * this.systemLogs.pageSize;
      const end = start + this.systemLogs.pageSize;
      return this.systemLogs.filteredLogs.slice(start, end);
    },

    goToLogPage(page) {
      if (page >= 1 && page <= this.getLogTotalPages()) {
        this.systemLogs.currentPage = page;
      }
    },

        async loadDdns() {
      try {
        const [config, providers, ipv6Sources] = await Promise.all([
          api.get('/api/ddns/config'),
          api.get('/api/ddns/providers'),
          api.get('/api/ddns/ipv6-sources')
        ]);
        const c = config.data || config;
        const prov = providers.data || providers;
        const ipv6s = ipv6Sources.data || ipv6Sources;
        this.ddns.services = c.services || [];
        this.ddns.providers = prov.providers || [];
        this.ddns.ipv6Sources = ipv6s.sources || [];
        this.ddns.ipv6Addresses = c.ipv6_addresses || {};
        this.ddns.loaded = true;
      } catch (e) {
        this.showToast('加载DDNS配置失败: ' + e.message, 'error');
    }
      await this.loadWanIpv6();
    },

    // WAN 公网 IPv6 —— DDNS 的值从哪来，界面上原来一个字都没说。
    // 用户看到「DDNS 没生效」时，第一反应就是怀疑地址没取到。
    async loadWanIpv6() {
      this.ipv6.loading = true;
      try {
        const d = await api.get('/api/network/wan-ipv6');
        this.ipv6.hasAddress = true;
        this.ipv6.full_addr = d.full_addr || '';
        this.ipv6.prefix = d.prefix || '';
        this.ipv6.source = d.source || '';
      } catch (e) {
        // 404 是正常情况（没公网 IPv6），不是错误 —— 单独标记，不要弹错误提示
        this.ipv6.hasAddress = false;
        this.ipv6.full_addr = '';
        this.ipv6.prefix = '';
        this.ipv6.source = '';
      } finally {
        this.ipv6.loading = false;
      }
    },

    async installIpv6Cron() {
      this.ipv6.cronInstalling = true;
      try {
        const r = await api.post('/api/network/install-ipv6-cron');
        this.ipv6.cronInstalled = true;
        this.ipv6.cronMessage = r.message || '已安装定时更新';
        this.showToast(this.ipv6.cronMessage, 'success');
      } catch (e) {
        this.ipv6.cronInstalled = false;
        this.ipv6.cronMessage = e.message || '安装失败';
        this.showToast('安装 IPv6 定时更新失败: ' + this.ipv6.cronMessage, 'error');
      } finally {
        this.ipv6.cronInstalling = false;
      }
    },

    // 阿里云 DDNS：拿一条记录真去改一次，验证凭据/权限/网络都通。
    // 传 ipv6_source 而不传 value —— 后端会自己去读 /tmp/ddns-ipv6-N，
    // 这样连「IPv6 来源文件是不是空的」也一起测到了（那正是 v0.8.3 修过的坑）。
    async testAliyunRecord(index) {
      const rec = (this.aliyun.records || [])[index];
      if (!rec) return;
      const rr = rec.RR || rec.rr;
      const rtype = rec.Type || rec.type;
      const src = this.getAliyunRecordIpv6Source(index);
      const isAaaa = rtype === 'AAAA';
      // 类型统一大写比较：阿里云返回的是大写（A / AAAA / CNAME / TXT），
      // 但本地配置里可能是小写 ⇒ 只判 'A' 的话小写的 'a' 会漏进兜底分支。
      const rtypeU = String(rtype || '').toUpperCase();

      this.aliyunTest.running = true;
      this.aliyunTest.index = index;
      this.aliyunTest.result = null;
      try {
        const r = await api.post('/api/aliyun-ddns/test', {
          rr: rr,
          type: rtype,
          ipv6_source: isAaaa ? (src || '') : '',
          // 这条记录的**精确 ID** —— 面板用它定位要改哪一条。
          // 不给的话后端只能靠 (RR, Type, Line) 猜 ⇒ 多线路场景下
          // 有可能改到用户没配的那条（例如指向 NAS 的电信线路）。
          record_id: rec.RecordId || rec.record_id || '',
          // A 记录**不传 value**：让后端自己去取「当前」公网 IPv4。
          //
          // ⚠️ 原来这里传的是阿里云上现存的旧值（rec.Value || rec.value）
          // ⇒ 后端拿它和阿里云的值一比必然相等 ⇒ 永远返回「IP 未变化，无需更新」。
          // 也就是说这个按钮结构上就测不出自动更新到底通不通，点一百次也是绿的。
          // 现在 AAAA 传空值让后端读中转文件，A 记录同样传空值让后端取公网 IP ——
          // 两条路径都与设备上的 cron 脚本一致，测的才是真正会跑的那条路。
          //
          // ⚠️ CNAME / TXT **不能**传空值（2026-11-11 修，这是本轮引入的回归）：
          //   这两种类型没有「自动取值」的来源 —— 后端只在 A 时取公网 IP、
          //   AAAA 读中转文件，CNAME/TXT 两条路都取不到 ⇒
          //   后端 `if not all([rr, rtype, value])` ⇒ **恒 400**
          //   「rr, type, value 都不能为空」⇒ 按钮对 CNAME/TXT 完全不可用。
          //   ⇒ 传阿里云上**现存的**值：归一化后判为「没变」⇒ 不写，
          //     但 Describe 接口照样调了 ⇒ 凭据/权限/网络都验证到了
          //     （这本来就是这个按钮的目的）。
          value: (rtypeU === 'A' || rtypeU === 'AAAA')
            ? ''
            : (rec.Value || rec.value || ''),
        });
        this.aliyunTest.result = { ok: true, rr: rr, message: r.message || '记录更新成功' };
        this.showToast(`测试成功：${rr} — ${this.aliyunTest.result.message}`, 'success');
      } catch (e) {
        this.aliyunTest.result = { ok: false, rr: rr, message: e.message || '测试失败' };
        this.showToast(`测试失败：${rr} — ${this.aliyunTest.result.message}`, 'error');
      } finally {
        this.aliyunTest.running = false;
      }
    },

  getProviderName(id) {
    const p = this.ddns.providers.find(p => p.id === id);
    return p ? p.name : id;
  },

  getIpv6SourceName(id) {
    const s = this.ddns.ipv6Sources.find(s => s.id === id);
    return s ? s.name : id;
  },

  editDdnsService(index) {
    this.ddns.editingIndex = index;
    this.ddns.editingIsNew = false;
    this.$nextTick(() => { this.ddns.editingIndex = index; });
  },

  saveDdnsService(index) {
    this.ddns.editingIndex = null;
    this.ddns.editingIsNew = false;
    this.saveDdns();
  },

  addDdnsService() {
    this.ddns.services.push({
      name: String(this.ddns.services.length + 1),
      enabled: false,
      service_name: this.ddns.providers[0]?.id || 'cloudflare.com-v4',
      sub_domain: '',
      main_domain: '',
      username: '',
      password: '',
      password_masked: true,
      interface: 'wan',
      use_ipv6: false,
      ip_source: 'network',
      ip_network: 'wan',
      param_enc: '',
      param_opt: '',
      ipv6_source: '',
      check_interval: 10
    });
    this.ddns.editingIndex = this.ddns.services.length - 1;
    this.ddns.editingIsNew = true;
    this.$nextTick(() => { this.ddns.editingIndex = this.ddns.services.length - 1; });
  },

  cancelDdnsEdit() {
    if (this.ddns.editingIsNew) {
      this.ddns.services.pop();
    }
    this.ddns.editingIndex = null;
    this.ddns.editingIsNew = false;
  },

  removeDdnsService(index) {
    if (confirm('确定删除此DDNS记录？')) {
      this.ddns.services.splice(index, 1);
      this.saveDdns();
    }
  },

  async saveDdns() {
    this.saving = true;
    try {
      await api.post('/api/ddns/save', { services: this.ddns.services });
      this.showToast('DDNS配置已保存', 'success');
      this.loadDdns();
    } catch (e) {
      this.showToast('保存失败: ' + e.message, 'error');
    } finally {
      this.saving = false;
    }
  },

  async restartDdns() {
    if (!confirm('确定重启DDNS服务？')) return;
    try {
      const data = await api.post('/api/ddns/restart');
      this.showToast(data.message || 'DDNS服务已重启', 'success');
    } catch (e) {
      this.showToast('重启失败: ' + e.message, 'error');
    }
  },

  async showDdnsStatus() {
    try {
      const data = await api.post('/api/ddns/status');
      this.showToast(data.message || (data.running ? 'DDNS服务运行中' : 'DDNS服务未运行'));
    } catch (e) {
      this.showToast('获取状态失败: ' + e.message, 'error');
    }
  },

  async loadAliyunStatus() {
    try {
      const data = await api.get('/api/aliyun-ddns/status');
      const cfg = (data.config || data);
      this.aliyun.installed = data.cli_installed || false;
      this.aliyun.configured = data.cli_configured || false;
      this.aliyun.accessKeyId = cfg.access_key_id || '';
      this.aliyun.regionId = cfg.region_id || 'cn-hangzhou';
      this.aliyun.domain = cfg.domain || '';
      // 复用 IPv6 来源
      if (!this.ddns.loaded) await this.loadDdns();
      this.aliyun.ipv6Sources = this.ddns.ipv6Sources;
      // 加载本地保存的记录
      if (data.records && data.records.length > 0) {
        this.aliyun.localRecords = data.records;
        this.aliyun.records = data.records;
      }
    } catch (e) {
      // 404 means not set up yet
      this.aliyun.installed = false;
    }
  },

  async setupAliyun() {
    this.aliyun.loading = true;
    try {
      await api.post('/api/aliyun-ddns/setup', {
        access_key_id: this.aliyun.accessKeyId,
        access_key_secret: this.aliyun.accessKeySecret,
        region_id: this.aliyun.regionId,
        domain: this.aliyun.domain
      });
      this.aliyun.installed = true;
      this.aliyun.configured = true;
      this.showToast('阿里云 DDNS 配置完成', 'success');
    } catch (e) {
      this.showToast('配置失败: ' + e.message, 'error');
    } finally {
      this.aliyun.loading = false;
    }
  },

  async loadAliyunRecords() {
    this.aliyun.loading = true;
    try {
      const data = await api.get('/api/aliyun-ddns/records');
      this.aliyun.records = data.records || [];
      // localRecords 是**本地配置**里的记录（带 enabled / ipv6_source），
      // 后端现在会一起返回。
      //
      // ⚠ 原来这里是 `data.localRecords || []` —— 而后端**从来没返回过**
      // localRecords ⇒ 每点一次「获取记录」本地配置就被清空 ⇒
      // 随后的保存把 enabled / ipv6_source 全丢掉 ⇒
      // 用户配的记录全变成未启用、自动更新静默不生效。
      // ⇒ 后端没给就**保留原来那份**，绝不主动清空。
      if (Array.isArray(data.localRecords)) {
        this.aliyun.localRecords = data.localRecords;
      }
      // 复用 IPv6 来源
      if (!this.ddns.loaded) await this.loadDdns();
      this.aliyun.ipv6Sources = this.ddns.ipv6Sources;
    } catch (e) {
      this.showToast('获取记录失败: ' + e.message, 'error');
    } finally {
      this.aliyun.loading = false;
    }
  },

  getAliyunRecordEnabled(index) {
    const rr = this.aliyun.records[index]?.RR || this.aliyun.records[index]?.rr || '';
    const type = this.aliyun.records[index]?.Type || this.aliyun.records[index]?.type || '';
    const local = this.aliyun.localRecords.find(r => r.rr === rr && r.type === type);
    return local ? local.enabled : false;
  },

  getAliyunRecordIpv6Source(index) {
    const rr = this.aliyun.records[index]?.RR || this.aliyun.records[index]?.rr || '';
    const type = this.aliyun.records[index]?.Type || this.aliyun.records[index]?.type || '';
    const local = this.aliyun.localRecords.find(r => r.rr === rr && r.type === type);
    return local ? (local.ipv6_source || '') : '';
  },

  setAliyunRecordIpv6Source(index, value) {
    const rr = this.aliyun.records[index]?.RR || this.aliyun.records[index]?.rr || '';
    const type = this.aliyun.records[index]?.Type || this.aliyun.records[index]?.type || '';
    let local = this.aliyun.localRecords.find(r => r.rr === rr && r.type === type);
    if (!local) {
      local = { rr, type, enabled: false, ipv6_source: '' };
      this.aliyun.localRecords.push(local);
    }
    local.ipv6_source = value;
  },

  toggleAliyunRecord(index) {
    const rr = this.aliyun.records[index]?.RR || this.aliyun.records[index]?.rr || '';
    const type = this.aliyun.records[index]?.Type || this.aliyun.records[index]?.type || '';
    let local = this.aliyun.localRecords.find(r => r.rr === rr && r.type === type);
    if (!local) {
      local = { rr, type, enabled: false, ipv6_source: '' };
      this.aliyun.localRecords.push(local);
    }
    local.enabled = !local.enabled;
  },

  async saveAliyunConfig() {
    this.aliyun.loading = true;
    try {
      // 以 records（阿里云 API 完整数据）为基础，合并 localRecords 的 enabled/ipv6_source
      const localMap = {};
      for (const l of this.aliyun.localRecords) {
        localMap[l.rr + ':' + l.type] = l;
      }
      const mergedRecords = this.aliyun.records.map(r => {
        const rr = r.RR || r.rr || '';
        const type = r.Type || r.type || '';
        const local = localMap[rr + ':' + type];
        if (local) {
          return { ...r, enabled: local.enabled, ipv6_source: local.ipv6_source };
        }
        return { ...r };
      });
      // 如果 localRecords 中有 records 里没有的（新增），也加入
      for (const l of this.aliyun.localRecords) {
        const key = l.rr + ':' + l.type;
        if (!this.aliyun.records.some(r => (r.RR || r.rr) === l.rr && (r.Type || r.type) === l.type)) {
          mergedRecords.push({ ...l, Type: l.type, Value: l.value || '', RecordId: l.record_id || '' });
        }
      }
      await api.post('/api/aliyun-ddns/save', { records: mergedRecords });
      this.showToast('阿里云 DDNS 配置已保存', 'success');
    } catch (e) {
      this.showToast('保存失败: ' + e.message, 'error');
    } finally {
      this.aliyun.loading = false;
    }
  },

    // ── 访客（网关最近被访问过的 IP）─────────────────────────────

    // 把秒数说成人话：白名单时效在配置和后端里都是秒，页面上是分钟。
    formatTtl(seconds) {
      const s = parseInt(seconds, 10) || 0;
      if (s <= 0) return '永久';
      if (s < 60) return s + ' 秒';
      if (s < 3600) return Math.round(s / 60) + ' 分钟';
      return (s / 3600).toFixed(1) + ' 小时';
    },

    async loadVisitors() {
      this.visitors.loading = true;
      this.visitors.error = '';
      try {
        // ⚠ 这里刻意直接写 api.get 字面量 —— 契约测试（tests/test_api_contract.py）
        // 靠扫源码里的 `api.get('/api/...')` 对账「读哪一层」，包起来就扫不到了。
        const raw = await api.get('/api/gateway/visitors?window=' + this.visitors.windowMinutes);
        const d = unwrap(raw);
        this.visitors.items = d.visitors || [];
        this.visitors.total = d.total || 0;
        // 后端给的默认时效是**秒**（配置的原始单位），页面上用分钟。
        // 只在**第一次**加载时同步：否则用户改过的值会被每次刷新拉取覆盖掉。
        if (d.manual_whitelist_timeout && !this.visitors.loaded) {
          this.visitors.ttlMinutes = Math.max(1, Math.round(d.manual_whitelist_timeout / 60));
          this.visitors.loaded = true;
        }
      } catch (e) {
        // 「读不到」不能伪装成「没有访客」—— 空表格会让人以为网关没开。
        this.visitors.error = e.message || String(e);
        this.visitors.items = [];
        this.visitors.total = 0;
      } finally {
        this.visitors.loading = false;
      }
    },

    async addVisitorToWhitelist(ip) {
      if (this.visitors.adding[ip]) return;   // 连点保护
      this.visitors.adding[ip] = true;
      try {
        // IPv6 进 allowed6、IPv4 进 allowed4 —— set 的类型是写死的，
        // 放错版本 nft 会拒收整个 set。
        const setName = ip.indexOf(':') >= 0 ? 'allowed6' : 'allowed4';
        const seconds = Math.max(1, Math.round(this.visitors.ttlMinutes * 60));
        await api.post('/api/lists/add', {
          set_name: setName,
          ip: ip,
          timeout: seconds,
        });
        this.showToast(ip + ' 已加入白名单，' + this.formatTtl(seconds) + '后失效', 'success');
        await this.loadVisitors();
      } catch (e) {
        this.showToast('加白名单失败: ' + (e.message || e), 'error');
      } finally {
        this.visitors.adding[ip] = false;
      }
    },

    async loadLists() {
      this.listsLoading = true;
      // 每个子请求**独立**兜底，不能一个 Promise.all 了事。
      //
      // 为什么：白名单/黑名单要读 nft 规则集。读不到时（nft 没装、规则集
      // 临时不可读、正在重载）这两个请求会抛错，而 Promise.all 是
      // **一错全错** —— 整个 Promise.all 直接 reject，下面那四行赋值
      // **一行都不执行**，ipPresets 也就永远停在初始的 []。
      //
      // 结果：预设明明在后端存着，界面上却是「暂无预设」——
      // 和第十七节那个 bug 的**症状一模一样**，根因却完全无关。
      // 用户没法从界面分辨「没有预设」和「没读到预设」，
      // 而这两件事的处理方式完全相反。
      //
      // 所以：逐个兜底 + 把失败明确说出来（toast）。
      // 绝不让「读不到」伪装成「没有」—— 那个才是真正骗人的地方。
      const failed = [];
      // nft 二进制不存在 = **环境固有**，不是故障。
      // 后端用 code='NFT_UNAVAILABLE' 明确区分（见 backend/app.py 的
      // get_whitelist / get_blacklist 的 FileNotFoundError 分支）。
      //
      // 为什么必须分开：Docker 测试环境刻意不装 nft（规则集是 policy drop
      // 且只认 br-lan/eth1，容器里接口叫 eth0，会把自己锁死），
      // 所以每次进名单管理都会读不到白/黑名单。
      // 如果一律当"失败"弹红色 toast，用户会以为面板坏了 ——
      // 而实际上只是这台机器没有防火墙可读。
      //
      // 所以：环境固有 → 只在卡片里显示一句说明，不报错；
      //       其它失败 → 照旧弹 toast（真机上 nft 真出问题时仍会报警）。
      let nftUnavailable = false;
      const guard = (name, fallback) => (e) => {
        if (e && e.code === 'NFT_UNAVAILABLE') {
          nftUnavailable = true;
          return fallback;
        }
        failed.push(name + '（' + (e.message || e) + '）');
        return fallback;
      };
      // ⚠️ 这里刻意用 `api.get(...).catch(...)` 的直白写法，**不要**抽成
      // `loadOne('/api/lists/xxx', fallback)` 这种包装函数 ——
      // 契约测试（tests/test_api_contract.py）是靠扫源码里的
      // `api.get('/api/...')` 字面量来对账「读哪一层」的。
      // 一旦包起来，扫描器就看不见这些调用点了，于是「读错一层」会重新
      // 变成零不匹配的假绿（2026-10-20 实测踩过：变异脚本 2 处漏过）。
      try {
        const [whitelist, blacklist, presets, history] = await Promise.all([
          api.get('/api/lists/whitelist')
            .catch(guard('whitelist', { allowed4: {}, allowed6: {} })),
          api.get('/api/lists/blacklist')
            .catch(guard('blacklist', { blacklist4: {}, blacklist6: {} })),
          api.get('/api/lists/presets')
            .catch(guard('presets', { presets: [] })),
          api.get('/api/lists/history?limit=20')
            .catch(guard('history', { history: [] })),
        ]);
        this.listsData.whitelist = { ipv4: whitelist.allowed4 || {}, ipv6: whitelist.allowed6 || {} };
        this.listsData.blacklist = { ipv4: blacklist.blacklist4 || {}, ipv6: blacklist.blacklist6 || {} };
        this.ipPresets = unwrap(presets).presets || [];
        this.listHistory = unwrap(history).history || [];
        this.listsNftUnavailable = nftUnavailable;
      } catch (e) {
        this.showToast('加载名单失败: ' + e.message, 'error');
      } finally {
        this.listsLoading = false;
        if (failed.length) {
          this.showToast('部分名单读取失败，界面上可能是空的而不是真的没有：'
            + failed.join('；'), 'error');
        }
      }
    },

    async loadListPresets() {
      try {
        const data = await api.get('/api/lists/presets');
        this.ipPresets = unwrap(data).presets || [];
      } catch (e) {
        console.warn('加载预设失败:', e);
      }
    },

    async loadListHistory() {
      try {
        const data = await api.get('/api/lists/history?limit=20');
        this.listHistory = unwrap(data).history || [];
      } catch (e) {
        console.warn('加载历史失败:', e);
      }
    },

    openPresetModal(preset) {
      if (preset) {
        this.presetEditing = { ...preset };
      } else {
        this.presetEditing = { id: '', label: '', ip: '', type: 'whitelist', auto_expire: true };
      }
      this.presetModalOpen = true;
    },

    closePresetModal() {
      this.presetModalOpen = false;
      this.presetEditing = null;
    },

    async savePreset() {
      const p = this.presetEditing;
      if (!p || !p.label || !p.ip) {
        this.showToast('标签和 IP 不能为空', 'error');
        return;
      }
      this.presetSaving = true;
      try {
        if (p.id) {
          await api.put('/api/lists/presets/' + p.id, {
            label: p.label, ip: p.ip, type: p.type, auto_expire: p.auto_expire,
          });
          this.showToast('预设已更新', 'success');
        } else {
          await api.post('/api/lists/presets', {
            label: p.label, ip: p.ip, type: p.type, auto_expire: p.auto_expire,
          });
          this.showToast('预设已添加', 'success');
        }
        this.closePresetModal();
        await this.loadListPresets();
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.presetSaving = false;
      }
    },

    async deletePreset(preset) {
      if (!confirm('删除预设「' + (preset.label || preset.ip) + '」？\n\n注意：这不会从 nft set 里移除已加入的 IP。')) return;
      try {
        await api.delete('/api/lists/presets/' + preset.id);
        this.showToast('预设已删除', 'success');
        await this.loadListPresets();
      } catch (e) {
        this.showToast('删除失败: ' + e.message, 'error');
      }
    },

    async applyPreset(preset) {
      this.presetSavingId = preset.id;
      try {
        await api.post('/api/lists/presets/' + preset.id + '/apply');
        this.showToast('已加入「' + preset.label + '」', 'success');
        // 刷新：set 数据 + 预设 active 状态 + 历史
        await Promise.all([this.loadLists(), this.loadListPresets(), this.loadListHistory()]);
      } catch (e) {
        this.showToast('加入失败: ' + e.message, 'error');
      } finally {
        this.presetSavingId = null;
      }
    },

    async clearListHistory() {
      if (!confirm('清空名单操作历史？\n\n注意：这不影响 nft set 里当前的 IP。')) return;
      try {
        await api.post('/api/lists/history/clear');
        this.listHistory = [];
        this.showToast('历史已清空', 'success');
      } catch (e) {
        this.showToast('清空失败: ' + e.message, 'error');
      }
    },

    getListSetName(type, ip) {
      const prefix = type === 'whitelist' ? 'allowed' : 'blacklist';
      return prefix + (ip.includes(':') ? '6' : '4');
    },

    getMergedListIps(type) {
      const list = this.listsData[type];
      if (!list) return [];
      const entries = [];
      for (const [ip, expires] of Object.entries(list.ipv4)) entries.push({ ip, expires });
      for (const [ip, expires] of Object.entries(list.ipv6)) entries.push({ ip, expires });
      return entries;
    },

    formatExpires(expires) {
      if (expires === null) return '永久';
      if (!expires) return '-';
      return expires;
    },

    async addToList(type) {
      const ipKey = type === 'whitelist' ? 'listsNewIpWhitelist' : 'listsNewIpBlacklist';
      const ip = this[ipKey].trim();
      if (!ip) return;
      try {
        const setName = this.getListSetName(type, ip);
        await api.post('/api/lists/add', { set_name: setName, ip });
        this[ipKey] = '';
        await this.loadLists();
        this.showToast('已添加: ' + ip, 'success');
      } catch (e) {
        this.showToast('添加失败: ' + e.message, 'error');
      }
    },

    async deleteFromList(type, ip) {
      // 二次确认：名单里的每一项删除按钮都该有。
      // 原来只有 flushList / deletePreset / deleteRpRule / removeDdnsService 有，
      // 唯独这个直接就发请求了 —— 白名单里往往是管理机和 NAS 等关键地址，
      // 手滑删掉一条的后果比删一条 DDNS 记录大得多。
      const label = type === 'whitelist' ? '白名单' : '黑名单';
      if (!confirm(`确定从${label}中删除 ${ip} 吗？`)) return;
      try {
        const setName = this.getListSetName(type, ip);
        await api.post('/api/lists/delete', { set_name: setName, ip });
        await this.loadLists();
        this.showToast('已删除: ' + ip, 'success');
      } catch (e) {
        this.showToast('删除失败: ' + e.message, 'error');
      }
    },

    async flushList(type) {
      const label = type === 'whitelist' ? '白名单' : '黑名单';
      if (!confirm('确定清空' + label + '？')) return;
      try {
        const prefix = type === 'whitelist' ? 'allowed' : 'blacklist';
        await Promise.all([
          api.post('/api/lists/flush', { set_name: prefix + '4' }),
          api.post('/api/lists/flush', { set_name: prefix + '6' }),
        ]);
        await this.loadLists();
        this.showToast(label + '已清空', 'success');
      } catch (e) {
        this.showToast('清空失败: ' + e.message, 'error');
      }
    },

    async loadFirewallStatus() {
      try {
        const data = await api.get('/api/firewall/status');
        this.fw4Active = data.fw4_active;
        this.nftablesLoaded = data.nftables_loaded;
        this.initExists = data.init_exists;
        this.initEnabled = data.init_enabled;
        this.initHasFw4Stop = data.init_has_fw4_stop;
        this.initUpToDate = data.init_up_to_date;
        // 开机恢复状态（P1-34）：degraded/failed 时面板必须说清楚
        // 「现在跑的是过期策略」，不能只报「规则已加载」。
        this.recoveryStatus = data.recovery || null;
        this.firewallStatusError = '';
      } catch (e) {
        // 原来是 catch(e) {} —— 静默吞掉，页面上 fw4Active / nftablesLoaded
        // 停在初值 false，模板就把它们渲染成「未加载」「不存在」的红点。
        // 那是**假状态**：真相是「没查到」，不是「没加载」。
        // 现在把原因记下来，模板据此显示错误、并且不画那些红点。
        this.firewallStatusError = e.message || '查询失败';
      } finally {
        // 成功失败都要放开这一页 —— 失败时也得让用户看见「查询失败」，
        // 永远空白比报错更难查。
        this.firewallStatusLoaded = true;
      }
      await this.loadRulesHealth();
    },

    async loadRulesHealth() {
      this.rulesHealth.loading = true;
      try {
        const d = await api.get('/api/rules/health');
        const h = unwrap(d);
        this.rulesHealth = {
          ...this.rulesHealth,
          ruleset_loaded: !!h.ruleset_loaded,
          ruleset_functional: !!h.ruleset_functional,
          rules_file_exists: !!h.rules_file_exists,
          backup_file_exists: !!h.backup_file_exists,
          rules_file: h.rules_file || '',
          detail: h.detail || '',
          watchdog: h.watchdog || null,
          loaded: true,
        };
      } catch (e) {
        this.rulesHealth = { ...this.rulesHealth, loaded: false, detail: e.message || '查询失败' };
      } finally {
        this.rulesHealth.loading = false;
      }
    },

    // ── 设备基本信息 ────────────────────────────────────────────
    async loadDeviceInfo(isAuto) {
      // 自动刷新时不进 loading 态 ——
      // 否则每 5 秒按钮就闪一下「采集中…」，页面看着一直在动。
      if (!isAuto) this.deviceInfo.loading = true;
      this.deviceInfo.error = '';
      try {
        const d = await api.get('/api/system/info');
        const info = unwrap(d);
        // 整份替换而不是逐字段合并：后端可能新增字段，
        // 合并会让旧字段的残值留在界面上。
        //
        // ⚠️ 但**公网 IP 与表单状态要保留** ——
        //   公网 IP 是「点了查询才去问」的，不随每次刷新重问；
        //   表单里用户已经填了一半的内容，更不能被 5 秒一次的刷新冲掉。
        this.deviceInfo = {
          ...this.deviceInfo,
          loading: false,
          loaded: true,
          error: '',
          data: info || null,
        };
        // 公网 IP：首屏**不等**它（外网探测最多 2 个源 × 5 秒超时，
        // 等它会把首屏拖住），但也不能一次都不问 ——
        // 不问的话这一栏永远是「未知」，用户会以为路由器查不到自己的公网 IP
        // （.1 实测 2026-11-24：设备上 collect_public_ip() 明明能采到）。
        // ⇒ 首次进页面时并行查一次；之后靠「查询」按钮手动刷新。
        //   自动刷新（isAuto）绝不再问外网，否则每 5 秒问一次。
        if (!isAuto && !this.deviceInfo.publicIp) {
          this.loadPublicIp();
        }
      } catch (e) {
        this.deviceInfo = {
          ...this.deviceInfo,
          loading: false,
          loaded: false,
          error: e.message || '查询失败',
        };
      } finally {
        this.deviceInfo.loading = false;
        // 无论成功失败都要排下一次 ——
        // 失败了就停在「查询失败」也比不再刷新强（设备可能只是暂时断连）。
        this.scheduleDeviceInfoRefresh();
      }
    },

    // 排下一次自动刷新。只在系统信息页上排。
    scheduleDeviceInfoRefresh() {
      if (this.deviceInfoTimer) {
        clearTimeout(this.deviceInfoTimer);
        this.deviceInfoTimer = null;
      }
      // 已经离开这个页面 ⇒ 不排下一次，自动停下。
      if (this.currentNav !== 'system-info') return;
      this.deviceInfoTimer = setTimeout(() => {
        this.deviceInfoTimer = null;
        this.loadDeviceInfo(true);
      }, this.deviceInfoRefreshMs);
    },

    // ── 公网 IP（点了「查询」才去问）────────────────────────────
    //
    // ⚠️ 不随 /api/system/info 一起采：它要发外部请求
    //   （最多 2 个源 × 5 秒超时）⇒ 5 秒一次的自动刷新会把它变成
    //   「每 5 秒问一次外网」⇒ 既拖慢页面又招流量。
    async loadPublicIp() {
      if (this.deviceInfo.loadingPublicIp) return;
      this.deviceInfo.loadingPublicIp = true;
      try {
        const d = await api.get('/api/system/info?public_ip=1');
        const info = unwrap(d) || {};
        // 采不到就是采不到 —— 显示「未知」，不显示上一次的旧值
        // （旧值会让人以为「现在还是这个 IP」）。
        this.deviceInfo.publicIp = info.public_ip || '';
        this.deviceInfo.data = { ...(this.deviceInfo.data || {}), public_ip: info.public_ip || null };
      } catch (e) {
        this.deviceInfo.publicIp = '';
        this.deviceInfo.error = e.message || '查询失败';
      } finally {
        this.deviceInfo.loadingPublicIp = false;
      }
    },

    // ── DHCP 静态绑定 ───────────────────────────────────────────
    //
    // ⚠️ 这是**写操作**（改设备的 /etc/config/dhcp 并重载 dnsmasq）。
    //   失败时后端会回滚并如实说明 ⇒ 这里直接把后端的 message 显示出来，
    //   不自己编「保存失败」。
    openDhcpHostForm() {
      this.deviceInfo.dhcpForm = { name: '', ip: '', mac: '' };
      this.deviceInfo.dhcpFormError = '';
      this.deviceInfo.dhcpFormOpen = true;
    },

    async saveDhcpHost() {
      if (this.deviceInfo.dhcpSaving) return;
      const f = this.deviceInfo.dhcpForm || {};
      this.deviceInfo.dhcpSaving = true;
      this.deviceInfo.dhcpFormError = '';
      try {
        const r = await api.post('/api/system/dhcp-hosts', {
          name: (f.name || '').trim(),
          ip: (f.ip || '').trim(),
          mac: (f.mac || '').trim(),
        });
        const j = unwrap(r) || {};
        // ⚠️ 重载 dnsmasq 失败**不算写失败**（文件是对的，只是没生效）
        //   ⇒ 必须把这句话显示出来，不能假装完全成功。
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.deviceInfo.dhcpFormError = '已保存，但' + (reloadMsg || '未重载 dnsmasq，可能未生效');
        }
        this.deviceInfo.dhcpFormOpen = false;
        await this.loadDeviceInfo(true);
      } catch (e) {
        this.deviceInfo.dhcpFormError = e.message || '保存失败';
      } finally {
        this.deviceInfo.dhcpSaving = false;
      }
    },

    async deleteDhcpHost(h) {
      if (!h) return;
      // ⚠️ 只认 section（uci 段名，ASCII）。
      //   **不能**拿显示名兜底 —— 显示名可能是中文，
      //   而 uci 段名不接受非 ASCII（后端会拒，报错还难懂）。
      const section = h.section || '';
      if (!section) {
        // 匿名段（config host 没起名）没有可传的标识 ⇒ 只能手改配置文件。
        this.deviceInfo.dhcpFormError = '这条绑定没有标识（匿名段），面板删不了，请手动编辑 /etc/config/dhcp';
        return;
      }
      if (!window.confirm('确定删除静态绑定「' + (h.name || section) + '」？')) return;
      this.deviceInfo.dhcpFormError = '';
      try {
        const r = await api.delete('/api/system/dhcp-hosts/' + encodeURIComponent(section));
        const j = unwrap(r) || {};
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.deviceInfo.dhcpFormError = '已删除，但' + (reloadMsg || '未重载 dnsmasq');
        }
        await this.loadDeviceInfo(true);
      } catch (e) {
        this.deviceInfo.dhcpFormError = e.message || '删除失败';
      }
    },

    // ── DNS 综合配置（上游 / 本地解析 / DHCP Option 6 / 解析测试）──
    async loadDnsConfig() {
      if (this.dnsPanel.loading) return;
      this.dnsPanel.loading = true;
      this.dnsPanel.error = '';
      try {
        const r = await api.get('/api/dns/config');
        const d = unwrap(r) || {};
        this.dnsPanel.uciAvailable = d.uci_available !== false;
        const up = d.upstream || {};
        this.dnsPanel.upstreamMode = up.mode === 'custom' ? 'custom' : 'wan';
        this.dnsPanel.upstreamServersText = (up.servers || []).join(', ');
        this.dnsPanel.conditionalServers = up.conditional_servers || [];
        this.dnsPanel.wanServers = up.wan_servers || [];
        this.dnsPanel.wanSource = up.wan_source || '';
        this.dnsPanel.presets = d.presets || [];
        const loc = d.local_domains || {};
        this.dnsPanel.autoLocalDomain = loc.auto || null;
        this.dnsPanel.customLocalDomains = loc.custom || [];
        const dh = d.dhcp_dns || {};
        this.dnsPanel.dhcpDnsText = (dh.servers || []).join(', ');
        this.dnsPanel.dhcpOtherOptionsCount = dh.other_options_count || 0;
        this.dnsPanel.dhcpLanExists = dh.lan_section_exists !== false;
        this.dnsPanel.loaded = true;
      } catch (e) {
        this.dnsPanel.error = e.message || '加载 DNS 配置失败';
      } finally {
        this.dnsPanel.loading = false;
      }
    },

    applyDnsPreset(servers) {
      if (!Array.isArray(servers) || servers.length === 0) return;
      this.dnsPanel.upstreamMode = 'custom';
      this.dnsPanel.upstreamServersText = servers.join(', ');
    },

    async saveDnsUpstream() {
      if (this.dnsPanel.upstreamSaving) return;
      this.dnsPanel.upstreamSaving = true;
      this.dnsPanel.upstreamMsg = '';
      try {
        const servers = (this.dnsPanel.upstreamServersText || '')
          .split(',')
          .map(s => s.trim())
          .filter(Boolean);
        const r = await api.post('/api/dns/upstream', {
          mode: this.dnsPanel.upstreamMode,
          servers: this.dnsPanel.upstreamMode === 'custom' ? servers : [],
        });
        const j = unwrap(r) || {};
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.dnsPanel.upstreamMsg = '已保存，但' + (reloadMsg || '未重载 dnsmasq，可能未生效');
          this.showToast(this.dnsPanel.upstreamMsg, 'error');
        } else {
          this.showToast('上游 DNS 已保存并生效', 'success');
        }
        await this.loadDnsConfig();
      } catch (e) {
        this.dnsPanel.upstreamMsg = e.message || '保存上游 DNS 失败';
        this.showToast(this.dnsPanel.upstreamMsg, 'error');
      } finally {
        this.dnsPanel.upstreamSaving = false;
      }
    },

    async addCustomLocalDomain() {
      if (this.dnsPanel.localSaving) return;
      const domain = ((this.dnsPanel.localForm && this.dnsPanel.localForm.domain) || '').trim();
      const ip = ((this.dnsPanel.localForm && this.dnsPanel.localForm.ip) || '').trim();
      if (!domain || !ip) {
        this.dnsPanel.localError = '请填写域名和目标 IP';
        return;
      }
      this.dnsPanel.localSaving = true;
      this.dnsPanel.localError = '';
      try {
        const r = await api.post('/api/dns/local-domains', { domain, ip });
        const j = unwrap(r) || {};
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.dnsPanel.localError = '已保存，但' + (reloadMsg || '未重载 dnsmasq，可能未生效');
        } else {
          this.showToast('本地解析已保存并生效', 'success');
        }
        this.dnsPanel.localForm = { domain: '', ip: '' };
        await this.loadDnsConfig();
      } catch (e) {
        this.dnsPanel.localError = e.message || '新增本地解析失败';
      } finally {
        this.dnsPanel.localSaving = false;
      }
    },

    async deleteCustomLocalDomain(item) {
      if (!item || !item.domain) return;
      if (!item.managed) {
        this.dnsPanel.localError = '该条目为 /etc/config/dhcp 手工配置，面板不允许删除';
        return;
      }
      if (!window.confirm('确定删除本地解析「' + item.domain + ' → ' + item.ip + '」？')) return;
      this.dnsPanel.localError = '';
      try {
        const r = await api.delete('/api/dns/local-domains/' + encodeURIComponent(item.domain));
        const j = unwrap(r) || {};
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.dnsPanel.localError = '已删除，但' + (reloadMsg || '未重载 dnsmasq');
        } else {
          this.showToast('本地解析已删除', 'success');
        }
        await this.loadDnsConfig();
      } catch (e) {
        this.dnsPanel.localError = e.message || '删除本地解析失败';
      }
    },

    async saveDhcpDns() {
      if (this.dnsPanel.dhcpSaving) return;
      this.dnsPanel.dhcpSaving = true;
      this.dnsPanel.dhcpMsg = '';
      try {
        const servers = (this.dnsPanel.dhcpDnsText || '')
          .split(',')
          .map(s => s.trim())
          .filter(Boolean);
        const r = await api.post('/api/dns/dhcp-dns', { servers });
        const j = unwrap(r) || {};
        const reloadMsg = (j.reload && j.reload.message) || '';
        if (!j.reload || j.reload.ok === false) {
          this.dnsPanel.dhcpMsg = '已保存，但' + (reloadMsg || '未重载 dnsmasq，可能未生效');
          this.showToast(this.dnsPanel.dhcpMsg, 'error');
        } else {
          this.showToast(servers.length ? 'DHCP 下发 DNS 已保存并生效' : '已恢复默认下发路由器自身 DNS', 'success');
        }
        await this.loadDnsConfig();
      } catch (e) {
        this.dnsPanel.dhcpMsg = e.message || '保存 DHCP DNS 失败';
        this.showToast(this.dnsPanel.dhcpMsg, 'error');
      } finally {
        this.dnsPanel.dhcpSaving = false;
      }
    },

    async runDnsTest() {
      if (this.dnsPanel.testing) return;
      this.dnsPanel.testing = true;
      this.dnsPanel.testResult = null;
      try {
        const r = await api.post('/api/dns/test', {
          domain: (this.dnsPanel.testDomain || 'www.baidu.com').trim(),
          server: (this.dnsPanel.testServer || '').trim(),
        });
        this.dnsPanel.testResult = unwrap(r) || null;
      } catch (e) {
        this.dnsPanel.testResult = {
          ok: false,
          error: e.message || '解析测试请求失败',
        };
      } finally {
        this.dnsPanel.testing = false;
      }
    },

    // ── 端口敲门页面：总览摘要、三档模式切换与未保存提示 ──────────
    knockModeSummary() {
      if (this.savedKnockMode === 'off') return '已关闭（仅 SPA / VPN / 白名单）';
      if (this.savedKnockMode === 'draytek_totp') return 'iOS PortKnock (DrayTek TOTP)';
      if (this.savedKnockMode === 'ghost_4port') return 'TOTP 全动态 4 端口';
      const proto = String(
        (this.savedConfig && this.savedConfig.knock_protocol)
        || (this.config && this.config.knock_protocol)
        || 'udp'
      ).toUpperCase();
      return '固定 4 端口 (' + proto + ')';
    },

    knockModeLabel(mode) {
      if (mode === 'off') return '已关闭（仅使用 SPA / VPN / 白名单）';
      if (mode === 'draytek_totp') return 'iOS PortKnock (DrayTek TOTP)';
      if (mode === 'ghost_4port') return 'TOTP 全动态 4 端口';
      return '固定 4 端口';
    },

    isKnockModeActive(mode) {
      return this.savedKnockMode === mode;
    },

    isKnockModePending(mode) {
      return this.knockMode === mode && this.savedKnockMode !== mode;
    },

    backToActiveKnockMode() {
      this.knockMode = this.savedKnockMode;
      if ((this.savedKnockMode === 'ghost_4port' || this.savedKnockMode === 'draytek_totp')
          && this.totpKnock) {
        this.totpKnock.mode = this.savedKnockMode;
        if (this.totpKnock.uiMode !== 'wizard') {
          this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
        }
      }
      this.knockMessage = '';
      if (!this.isScopeDirty || !this.isScopeDirty('knock')) {
        this.knockDirty = false;
      }
    },

    totpSummaryReady() {
      return (this.knockMode === 'ghost_4port' || this.knockMode === 'draytek_totp')
        && this.savedKnockMode === this.knockMode
        && !!(this.totpKnock && this.totpKnock.keys_set);
    },

    spaSummary() {
      if (this.spa && this.spa.enabled) return '已开启 (UDP ' + this.spa.port + ')';
      return '未开启';
    },

    knockNotifySummary() {
      const n = this.knockNotify || {};
      const parts = [];
      if (n.enabled) parts.push('邮件');
      if (n.webhook_enabled) parts.push('Webhook');
      return parts.length ? parts.join(' / ') : '未开启';
    },

    selectKnockMode(mode) {
      if (!['off', 'static', 'ghost_4port', 'draytek_totp'].includes(mode)) return;
      this.knockMode = mode;
      if (this.totpKnock && (mode === 'ghost_4port' || mode === 'draytek_totp')) {
        this.totpKnock.mode = mode;
        if (this.totpKnock.uiMode !== 'wizard') {
          this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
        }
      }
      this.knockDirty = (mode !== this.savedKnockMode) || this.knockDirty;
      this.knockMessage = '';
    },

    markKnockDirty() {
      this.knockDirty = true;
      this.knockMessage = '';
    },

    // ── SPA 单包授权（fwknop 兼容）────────────────────────────────
    async loadSpaConfig() {
      if (this.spa.loading) return;
      this.spa.loading = true;
      try {
        const r = await api.get('/api/spa/config');
        const d = unwrap(r) || {};
        this.spa.enabled = !!d.enabled;
        this.spa.port = Number(d.port || 62201);
        this.spa.allow_ttl = Number(d.allow_ttl || 18000);
        this.spa.max_skew = Number(d.max_skew || 120);
        this.spa.source_ip_mode = ['source_only', 'strict_match', 'packet_ip'].includes(d.source_ip_mode)
          ? d.source_ip_mode
          : (d.use_source_ip === false ? 'packet_ip' : 'source_only');
        this.spa.use_source_ip = d.use_source_ip !== false;
        this.spa.server = d.server || '';
        this.spa.stanza = d.stanza || 'ghost-firewall';
        this.spa.suggested_server = d.suggested_server || '';
        this.spa.keys_set = !!d.keys_set;
        this.spa.runtime = d.runtime || null;
        this.spa.client_command = d.client_command || '';
        this.spa.fwknoprc = d.fwknoprc || '';
      } catch (e) {
        this.spa.error = e.message || '读取 SPA 配置失败';
      } finally {
        this.spa.loading = false;
      }
    },

    async saveSpaConfig() {
      if (this.spa.saving) return;
      this.spa.saving = true;
      this.spa.error = '';
      this.spa.message = '';
      try {
        const mode = ['source_only', 'strict_match', 'packet_ip'].includes(this.spa.source_ip_mode)
          ? this.spa.source_ip_mode
          : 'source_only';
        const r = await api.post('/api/spa/config', {
          enabled: !!this.spa.enabled,
          port: Number(this.spa.port || 0),
          allow_ttl: Number(this.spa.allow_ttl || 0),
          max_skew: Number(this.spa.max_skew || 0),
          source_ip_mode: mode,
          use_source_ip: mode !== 'packet_ip',
          server: this.spa.server || '',
          stanza: this.spa.stanza || 'ghost-firewall',
        });
        const d = unwrap(r) || {};
        this.spa.enabled = !!d.enabled;
        this.spa.port = Number(d.port || this.spa.port);
        this.spa.allow_ttl = Number(d.allow_ttl || this.spa.allow_ttl);
        this.spa.max_skew = Number(d.max_skew || this.spa.max_skew);
        this.spa.source_ip_mode = ['source_only', 'strict_match', 'packet_ip'].includes(d.source_ip_mode)
          ? d.source_ip_mode
          : (d.use_source_ip === false ? 'packet_ip' : mode);
        this.spa.use_source_ip = d.use_source_ip !== false;
        this.spa.server = d.server !== undefined ? (d.server || '') : (this.spa.server || '');
        this.spa.stanza = d.stanza || this.spa.stanza || 'ghost-firewall';
        this.spa.keys_set = !!d.keys_set;
        this.spa.runtime = d.runtime || this.spa.runtime;
        this.spa.client_command = d.client_command || this.spa.client_command;
        this.spa.message = 'SPA 配置已保存（防火墙规则需在「防火墙规则」页点「应用规则」后生效）';
        this.showToast('SPA 配置已保存', 'success');
      } catch (e) {
        this.spa.error = e.message || '保存 SPA 配置失败';
        this.showToast(this.spa.error, 'error');
      } finally {
        this.spa.saving = false;
      }
    },

    async generateSpaKeys() {
      if (this.spa.generating) return;
      if (this.spa.keys_set && !confirm('已有 SPA 密钥。重新生成会使旧密钥立即失效，已配置的客户端需要重新配置。确定继续吗？')) {
        return;
      }
      this.spa.generating = true;
      this.spa.error = '';
      this.spa.message = '';
      try {
        const r = await api.post('/api/spa/generate-keys', {});
        const d = unwrap(r) || {};
        // 明文只在这一份响应里出现一次：刷新页面就没了。
        this.spa.generated = {
          key_b64: d.key_b64 || '',
          hmac_key_b64: d.hmac_key_b64 || '',
          fwknoprc: d.fwknoprc || '',
          client_command: d.client_command || '',
          qr_data_uri: d.qr_data_uri || '',
        };
        // 重新生成后旧的导出结果属于已失效密钥，必须同步清空。
        this.spa.exported = {
          fwknoprc: '',
          client_command: '',
          stanza: this.spa.stanza || 'ghost-firewall',
          server: '',
          qr_data_uri: '',
          qr_visible: false,
        };
        this.spa.keys_set = true;
        this.spa.message = d.message || '密钥已生成，请立即复制保存';
        this.showToast('SPA 密钥已生成', 'success');
      } catch (e) {
        this.spa.error = e.message || '生成密钥失败';
        this.showToast(this.spa.error, 'error');
      } finally {
        this.spa.generating = false;
      }
    },

    clearGeneratedSpaKeys() {
      this.spa.generated = { key_b64: '', hmac_key_b64: '', fwknoprc: '', client_command: '' };
      this.spa.generated.qr_data_uri = '';
      this.spa.message = '已清空页面中的密钥明文显示';
    },

    async exportSpaFwknoprc() {
      if (this.spa.exporting) return;
      this.spa.exporting = true;
      this.spa.error = '';
      this.spa.message = '';
      if (!this.spa.server && this.spa.suggested_server) {
        this.spa.server = this.spa.suggested_server;
      }
      if (!this.spa.server) {
        this.spa.exporting = false;
        this.spa.error = '请先填写服务器地址（域名或公网 IP），再导出官方 .fwknoprc';
        this.showToast(this.spa.error, 'error');
        return;
      }
      try {
        const r = await api.post('/api/spa/export-fwknoprc', {
          server: this.spa.server || '',
          stanza: this.spa.stanza || 'ghost-firewall',
        });
        const d = unwrap(r) || {};
        this.spa.exported = {
          fwknoprc: d.fwknoprc || '',
          client_command: d.client_command || '',
          stanza: d.stanza || 'ghost-firewall',
          server: d.server || '',
          qr_data_uri: d.qr_data_uri || '',
          qr_visible: false,
        };
        this.spa.message = '已导出官方 .fwknoprc（含密钥明文，请妥善保存）';
      } catch (e) {
        this.spa.error = e.message || '导出 .fwknoprc 失败';
        this.showToast(this.spa.error, 'error');
      } finally {
        this.spa.exporting = false;
      }
    },

    downloadSpaFwknoprc() {
      const text = this.spa.exported.fwknoprc || '';
      if (!text) {
        this.showToast('没有可下载的 .fwknoprc', 'error');
        return;
      }
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'fwknoprc';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      this.showToast('fwknoprc 已下载', 'success');
    },

    async copySpaFwknoprc() {
      const text = this.spa.exported.fwknoprc || '';
      if (!text) {
        this.showToast('没有可复制的 .fwknoprc', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('fwknoprc 已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    async copySpaClientCommand() {
      const text = this.spa.exported.client_command || this.spa.client_command || '';
      if (!text) {
        this.showToast('没有可复制的 fwknop 命令', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('fwknop 命令已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    toggleSpaQr() {
      this.spa.exported.qr_visible = !this.spa.exported.qr_visible;
    },

    // ── TOTP 动态端口敲门（/api/totp-knock/*）────────────────────
    startTotpTimer() {
      if (this._totpTimer) return;
      if (typeof setInterval !== 'function') return;
      this._totpTimer = setInterval(() => {
        const p = this.totpKnock && this.totpKnock.preview;
        if (!p || !this.totpKnock.preview_expires_at) return;
        const left = Math.ceil((this.totpKnock.preview_expires_at - Date.now()) / 1000);
        this.totpKnock.countdown = left > 0 ? left : 0;
        if (left <= 0 && !this.totpKnock.loading) {
          this.loadTotpKnockConfig();
        }
      }, 1000);
      if (this._totpTimer && typeof this._totpTimer.unref === 'function') {
        this._totpTimer.unref();
      }
    },

    applyTotpKnockData(d) {
      const data = d || {};
      // 向导编辑期间仅刷新实时只读字段，不覆盖表单、不退出向导
      if (this.totpKnock.uiMode === 'wizard') {
        this.totpKnock.suggested_server = data.suggested_server || '';
        this.totpKnock.keys_set = !!data.keys_set;
        this.totpKnock.runtime = data.runtime || null;
        this.totpKnock.preview = data.preview || null;
        if (this.totpKnock.preview) {
          const rem = Number(this.totpKnock.preview.remaining || 0);
          this.totpKnock.countdown = rem > 0 ? rem : 0;
          this.totpKnock.preview_expires_at = Date.now() + Math.max(0, rem) * 1000;
        } else {
          this.totpKnock.countdown = 0;
          this.totpKnock.preview_expires_at = 0;
        }
        this.startTotpTimer();
        return;
      }
      this.totpKnock.enabled = !!data.enabled;
      this.totpKnock.mode = data.mode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port';
      const period = Number(data.period);
      this.totpKnock.period = [30, 60, 120].includes(period) ? period : 30;
      const win = Number(data.window);
      this.totpKnock.window = [0, 1, 2].includes(win) ? win : 1;
      this.totpKnock.port_min = Number(data.port_min || 20000);
      this.totpKnock.port_max = Number(data.port_max || 50000);
      this.totpKnock.prefix_port1 = Number(data.prefix_port1 || 5555);
      this.totpKnock.prefix_port2 = Number(data.prefix_port2 || 5556);
      this.totpKnock.server = data.server || '';
      const knockOff = !!(this.config && this.config.knock_enabled === false);
      this.savedKnockMode = knockOff ? 'off'
        : (this.totpKnock.enabled ? this.totpKnock.mode : 'static');
      if (!this.knockDirty) {
        this.knockMode = this.savedKnockMode;
      }
      this.totpKnock.suggested_server = data.suggested_server || '';
      this.totpKnock.keys_set = !!data.keys_set;
      this.totpKnock.runtime = data.runtime || null;
      this.totpKnock.preview = data.preview || null;
      if (this.totpKnock.preview) {
        const rem = Number(this.totpKnock.preview.remaining || 0);
        this.totpKnock.countdown = rem > 0 ? rem : 0;
        this.totpKnock.preview_expires_at = Date.now() + Math.max(0, rem) * 1000;
      } else {
        this.totpKnock.countdown = 0;
        this.totpKnock.preview_expires_at = 0;
      }
      this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
      this.startTotpTimer();
    },

    snapshotTotpForm() {
      return {
        period: this.totpKnock.period,
        window: this.totpKnock.window,
        port_min: this.totpKnock.port_min,
        port_max: this.totpKnock.port_max,
        prefix_port1: this.totpKnock.prefix_port1,
        prefix_port2: this.totpKnock.prefix_port2,
        server: this.totpKnock.server,
        knock_protocol: (this.config && this.config.knock_protocol) || 'udp',
      };
    },

    startTotpWizard() {
      this.totpKnock.editSnapshot = this.snapshotTotpForm();
      this.totpKnock.mode = this.knockMode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port';
      this.totpKnock.uiMode = 'wizard';
      this.totpKnock.wizardStep = 1;
    },

    editTotpConfig() {
      this.totpKnock.editSnapshot = this.snapshotTotpForm();
      this.totpKnock.mode = this.knockMode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port';
      this.totpKnock.uiMode = 'wizard';
      this.totpKnock.wizardStep = 1;
    },

    cancelTotpWizard() {
      const s = this.totpKnock.editSnapshot;
      if (s) {
        this.totpKnock.period = s.period;
        this.totpKnock.window = s.window;
        this.totpKnock.port_min = s.port_min;
        this.totpKnock.port_max = s.port_max;
        this.totpKnock.prefix_port1 = s.prefix_port1;
        this.totpKnock.prefix_port2 = s.prefix_port2;
        this.totpKnock.server = s.server;
        if (this.config) this.config.knock_protocol = s.knock_protocol;
      }
      this.totpKnock.editSnapshot = null;
      this.totpKnock.wizardStep = 1;
      this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
    },

    finishTotpWizard() {
      this.totpKnock.editSnapshot = null;
      this.totpKnock.wizardStep = 1;
      this.totpKnock.uiMode = 'summary';
    },

    async saveTotpWizardStep1() {
      const ok = await this.saveTotpKnockConfig();
      if (ok) this.totpKnock.wizardStep = 2;
    },

    // 动态模式二维码去重：同一时刻只暴露唯一一张对应协议的离线二维码
    activeTotpQrUri() {
      const g = (this.totpKnock && this.totpKnock.generated) || {};
      const e = (this.totpKnock && this.totpKnock.exported) || {};
      if (this.knockMode === 'draytek_totp') {
        return g.otpauth_qr_data_uri || e.otpauth_qr_data_uri || '';
      }
      if (this.knockMode === 'ghost_4port') {
        return g.qr_data_uri || e.qr_data_uri || '';
      }
      return '';
    },

    activeTotpOtpauthUri() {
      const g = (this.totpKnock && this.totpKnock.generated) || {};
      const e = (this.totpKnock && this.totpKnock.exported) || {};
      return g.otpauth_uri || e.otpauth_uri || '';
    },

    activeTotpClientScript() {
      const g = (this.totpKnock && this.totpKnock.generated) || {};
      const e = (this.totpKnock && this.totpKnock.exported) || {};
      return g.client_script || e.client_script || '';
    },

    async loadTotpKnockConfig() {
      if (this.totpKnock.loading) return;
      this.totpKnock.loading = true;
      try {
        const r = await api.get('/api/totp-knock/config');
        this.applyTotpKnockData(unwrap(r) || {});
      } catch (e) {
        this.totpKnock.error = e.message || '读取 TOTP 配置失败';
      } finally {
        this.totpKnock.loading = false;
      }
    },

    async saveTotpKnockConfig() {
      if (this.totpKnock.saving) return false;
      this.totpKnock.saving = true;
      this.totpKnock.error = '';
      this.totpKnock.message = '';
      try {
        const period = [30, 60, 120].includes(Number(this.totpKnock.period))
          ? Number(this.totpKnock.period) : 30;
        const win = [0, 1, 2].includes(Number(this.totpKnock.window))
          ? Number(this.totpKnock.window) : 1;
        const mode = this.knockMode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port';
        const r = await api.post('/api/totp-knock/config', {
          enabled: true,
          mode: mode,
          period: mode === 'draytek_totp' ? 30 : period,
          window: win,
          port_min: Number(this.totpKnock.port_min || 0),
          port_max: Number(this.totpKnock.port_max || 0),
          prefix_port1: Number(this.totpKnock.prefix_port1 || 0),
          prefix_port2: Number(this.totpKnock.prefix_port2 || 0),
          server: this.totpKnock.server || '',
        });
        this.knockDirty = false;
        this.config.knock_enabled = true;
        if (this.savedConfig) this.savedConfig.knock_enabled = true;
        this.applyTotpKnockData(unwrap(r) || {});
        if (this.totpKnock.uiMode === 'wizard') {
          this.totpKnock.enabled = true;
          this.totpKnock.mode = mode;
          this.savedKnockMode = mode;
          this.knockMode = mode;
        } else {
          this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
        }
        this.totpKnock.message = '保存成功：TOTP 配置已保存，请到「防火墙规则」页点击「应用规则」后生效';
        this.knockMessage = this.totpKnock.message;
        this.showToast('TOTP 配置已保存', 'success');
        return true;
      } catch (e) {
        this.totpKnock.error = e.message || '保存 TOTP 配置失败';
        this.showToast(this.totpKnock.error, 'error');
        return false;
      } finally {
        this.totpKnock.saving = false;
      }
    },

    async generateTotpSecret() {
      if (this.totpKnock.generating) return;
      if (this.totpKnock.keys_set && !confirm('已有 TOTP 密钥。重新生成会使旧密钥与已导出的客户端立即失效，确定继续吗？')) {
        return;
      }
      this.totpKnock.generating = true;
      this.totpKnock.error = '';
      this.totpKnock.message = '';
      try {
        const r = await api.post('/api/totp-knock/generate-secret', {});
        const d = unwrap(r) || {};
        this.totpKnock.generated = {
          secret: d.secret || '',
          client_script: d.client_script || '',
          client_uri: d.client_uri || '',
          filename: d.filename || 'totp_knock_client.py',
          qr_data_uri: d.qr_data_uri || '',
          otpauth_uri: d.otpauth_uri || '',
          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.exported = {
          client_script: d.client_script || '',
          client_uri: d.client_uri || '',
          filename: d.filename || 'totp_knock_client.py',
          qr_data_uri: d.qr_data_uri || '',
          qr_visible: true,
          otpauth_uri: d.otpauth_uri || '',
          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        if (d.preview) {
          this.totpKnock.preview = d.preview;
          const rem = Number(d.preview.remaining || 0);
          this.totpKnock.countdown = rem > 0 ? rem : 0;
          this.totpKnock.preview_expires_at = Date.now() + Math.max(0, rem) * 1000;
          this.startTotpTimer();
        } else {
          this.totpKnock.preview = null;
          this.totpKnock.countdown = 0;
          this.totpKnock.preview_expires_at = 0;
          await this.loadTotpKnockConfig();
        }
        if (d.runtime) {
          this.totpKnock.runtime = d.runtime;
        }
        this.totpKnock.keys_set = true;
        this.totpKnock.message = d.message || 'TOTP 密钥已生成，请立即保存';
        this.showToast('TOTP 密钥已生成', 'success');
      } catch (e) {
        this.totpKnock.error = e.message || '生成 TOTP 密钥失败';
        this.showToast(this.totpKnock.error, 'error');
      } finally {
        this.totpKnock.generating = false;
      }
    },

    async exportTotpClient() {
      if (this.totpKnock.exporting) return;
      this.totpKnock.exporting = true;
      this.totpKnock.error = '';
      this.totpKnock.message = '';
      try {
        const r = await api.post('/api/totp-knock/export-client', {
          server: this.totpKnock.server || '',
        });
        const d = unwrap(r) || {};
        this.totpKnock.exported = {
          client_script: d.client_script || '',
          client_uri: d.client_uri || '',
          filename: d.filename || 'totp_knock_client.py',
          qr_data_uri: d.qr_data_uri || '',
          qr_visible: true,
          otpauth_uri: d.otpauth_uri || '',
          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.message = '已导出动态敲门客户端脚本与离线二维码';
      } catch (e) {
        this.totpKnock.error = e.message || '导出 TOTP 客户端失败';
        this.showToast(this.totpKnock.error, 'error');
      } finally {
        this.totpKnock.exporting = false;
      }
    },

    async downloadTotpClient() {
      if (this.totpKnock.exporting) return;
      this.totpKnock.exporting = true;
      this.totpKnock.error = '';
      try {
        const resp = await fetch('/api/totp-knock/export-client', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: 'file', server: this.totpKnock.server || '' }),
        });
        if (!resp.ok) {
          let msg = '下载失败';
          try {
            const j = await resp.json();
            if (j && j.message) msg = j.message;
          } catch (_) {}
          throw new Error(msg);
        }
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'totp_knock_client.py';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        this.showToast('客户端脚本已下载', 'success');
      } catch (e) {
        this.totpKnock.error = e.message || '下载客户端脚本失败';
        this.showToast(this.totpKnock.error, 'error');
      } finally {
        this.totpKnock.exporting = false;
      }
    },

    async copyTotpClientScript() {
      const text = this.totpKnock.exported.client_script
        || this.totpKnock.generated.client_script || '';
      if (!text) {
        this.showToast('没有可复制的客户端脚本', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('客户端脚本已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    toggleTotpQr() {
      this.totpKnock.exported.qr_visible = !this.totpKnock.exported.qr_visible;
    },

    clearGeneratedTotpSecret() {
      this.totpKnock.generated = {
        secret: '', client_script: '', client_uri: '',
        filename: 'totp_knock_client.py', qr_data_uri: '',
        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
      };
      this.totpKnock.exported = {
        client_script: '', client_uri: '',
        filename: 'totp_knock_client.py', qr_data_uri: '', qr_visible: false,
        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
      };
      this.totpKnock.message = '已清空页面中的密钥与脚本显示';
    },

    // ── WireGuard VPN（/api/wg/*）────────────────────────────────
    async loadWgConfig() {
      if (this.wg.loading) return;
      this.wg.loading = true;
      this.wg.error = '';
      try {
        const r = await api.get('/api/wg/config');
        const d = unwrap(r);
        this.wg.enabled = !!d.enabled;
        this.wg.interface = d.interface || 'wg0';
        this.wg.port = Number(d.port || 51820);
        this.wg.address = d.address || '10.66.0.1/24';
        this.wg.endpoint = d.endpoint || '';
        this.wg.mtu = Number(d.mtu || 1420);
        this.wg.dns = d.dns || '';
        this.wg.access_mode = d.access_mode === 'knock_required' ? 'knock_required' : 'direct';
        this.wg.allow_panel = d.allow_panel !== false;
        this.wg.peers = Array.isArray(d.peers) ? d.peers : [];
        this.wg.keys_set = !!d.keys_set;
        this.wg.server_public_key = d.server_public_key || '';
        this.wg.env = d.env || this.wg.env;
        this.wg.suggested_endpoint = d.suggested_endpoint || '';
        if (d.runtime && typeof d.runtime === 'object') {
          this.wg.status = {
            ...this.wg.status,
            loaded: true,
            enabled: !!this.wg.enabled,
            running: !!d.runtime.running,
            interface: d.runtime.interface || this.wg.interface,
            port: this.wg.port,
            peers: Array.isArray(d.runtime.peers) ? d.runtime.peers : [],
            online_count: Number(d.runtime.online_count || 0),
            peer_count: Number(d.runtime.peer_count || 0),
            error: d.runtime.error || '',
          };
        }
        if (this.wg.uiMode !== 'wizard') {
          this.wg.uiMode = this.isWgConfigured() ? 'summary' : 'unconfigured';
        }
        this.wg.loaded = true;
      } catch (e) {
        this.wg.error = e.message || '读取 WireGuard 配置失败';
      } finally {
        this.wg.loading = false;
      }
    },

    async loadWgStatus() {
      try {
        const r = await api.get('/api/wg/status');
        const d = unwrap(r);
        const peers = Array.isArray(d.peers) ? d.peers : [];
        this.wg.status = {
          ...this.wg.status,
          loaded: true,
          enabled: !!d.enabled,
          running: !!d.running,
          interface: d.interface || this.wg.interface || 'wg0',
          port: this.wg.port || 51820,
          peers: peers,
          online_count: Number(d.online_count || 0),
          peer_count: Number(d.peer_count || peers.length),
          error: d.error || '',
        };
      } catch (e) {
        this.wg.status = {
          ...this.wg.status,
          loaded: true,
          error: e.message || '读取 WireGuard 状态失败',
        };
      }
    },

    applySuggestedWgEndpoint() {
      if (!this.wg.suggested_endpoint) return;
      this.wg.endpoint = this.wg.suggested_endpoint;
    },

    isWgConfigured() {
      return !!(this.wg.enabled
        || (this.wg.endpoint && String(this.wg.endpoint).trim())
        || (this.wg.peers && this.wg.peers.length > 0));
    },

    snapshotWgForm() {
      return {
        enabled: !!this.wg.enabled,
        interface: this.wg.interface,
        port: this.wg.port,
        address: this.wg.address,
        endpoint: this.wg.endpoint,
        mtu: this.wg.mtu,
        dns: this.wg.dns,
        access_mode: this.wg.access_mode,
        allow_panel: !!this.wg.allow_panel,
      };
    },

    startWgWizard() {
      this.wg.editSnapshot = this.snapshotWgForm();
      this.wg.enabled = true;
      this.wg.uiMode = 'wizard';
      this.wg.wizardStep = 1;
    },

    editWgConfig() {
      this.wg.editSnapshot = this.snapshotWgForm();
      this.wg.uiMode = 'wizard';
      this.wg.wizardStep = 1;
    },

    cancelWgWizard() {
      const s = this.wg.editSnapshot;
      if (s) {
        this.wg.enabled = s.enabled;
        this.wg.interface = s.interface;
        this.wg.port = s.port;
        this.wg.address = s.address;
        this.wg.endpoint = s.endpoint;
        this.wg.mtu = s.mtu;
        this.wg.dns = s.dns;
        this.wg.access_mode = s.access_mode;
        this.wg.allow_panel = s.allow_panel;
      }
      this.wg.editSnapshot = null;
      this.wg.wizardStep = 1;
      this.wg.uiMode = this.isWgConfigured() ? 'summary' : 'unconfigured';
    },

    async saveWgWizardStep1(goNext) {
      const ok = await this.saveWgConfig();
      if (!ok) return;
      if (goNext && this.wg.enabled) {
        this.wg.wizardStep = 2;
      } else {
        this.wg.editSnapshot = null;
        this.wg.wizardStep = 1;
        this.wg.uiMode = 'summary';
      }
    },

    finishWgWizard() {
      this.wg.editSnapshot = null;
      this.wg.wizardStep = 1;
      this.wg.uiMode = 'summary';
    },

    async saveWgConfig() {
      if (this.wg.saving) return false;
      this.wg.saving = true;
      this.wg.error = '';
      this.wg.message = '';
      this.wg.warning = '';
      try {
        const r = await api.post('/api/wg/config', {
          enabled: !!this.wg.enabled,
          interface: this.wg.interface,
          port: Number(this.wg.port || 0),
          address: this.wg.address,
          endpoint: this.wg.endpoint,
          mtu: Number(this.wg.mtu || 0),
          dns: this.wg.dns,
          access_mode: this.wg.access_mode === 'knock_required' ? 'knock_required' : 'direct',
          allow_panel: !!this.wg.allow_panel,
        });
        const d = unwrap(r);
        if (d.enabled !== undefined) this.wg.enabled = !!d.enabled;
        this.wg.keys_set = d.keys_set !== undefined ? !!d.keys_set : this.wg.keys_set;
        this.wg.server_public_key = d.server_public_key || this.wg.server_public_key;
        this.wg.suggested_endpoint = d.suggested_endpoint || this.wg.suggested_endpoint;
        this.wg.warning = d.warning || '';
        this.wg.message = d.warning || 'WireGuard 配置已保存';
        this.showToast(d.warning ? 'WireGuard 配置已保存（有提示）' : 'WireGuard 配置已保存',
          d.warning ? 'warning' : 'success');
        await this.loadWgStatus();
        return true;
      } catch (e) {
        this.wg.error = e.message || '保存 WireGuard 配置失败';
        this.showToast(this.wg.error, 'error');
        return false;
      } finally {
        this.wg.saving = false;
      }
    },

    async addWgPeer() {
      if (this.wg.adding) return;
      const name = String(this.wg.newPeer.name || '').trim();
      if (!name) {
        this.showToast('请输入设备备注名', 'error');
        return;
      }
      this.wg.adding = true;
      this.wg.error = '';
      this.wg.message = '';
      try {
        const r = await api.post('/api/wg/peers', {
          name: name,
          allowed_mode: this.wg.newPeer.allowed_mode === 'all' ? 'all' : 'lan',
        });
        const d = unwrap(r);
        if (d.peer) this.wg.peers = (this.wg.peers || []).concat([d.peer]);
        this.wg.newPeer.name = '';
        this.wg.warning = d.warning || '';
        this.wg.message = d.warning || '设备已添加';
        if (d.client_conf || d.qr_data_uri) {
          this.wg.qrModal = {
            show: true,
            loading: false,
            error: '',
            peer_id: (d.peer && d.peer.id) || '',
            peer_name: (d.peer && d.peer.name) || name,
            tab: 'wireguard',
            client_conf: d.client_conf || '',
            qr_data_uri: d.qr_data_uri || '',
            shadowrocket_uri: d.shadowrocket_uri || '',
            shadowrocket_qr_data_uri: d.shadowrocket_qr_data_uri || '',
            shadowrocket_rules: d.shadowrocket_rules || '',
            shadowrocket_fields: d.shadowrocket_fields || null,
          };
        }
        this.showToast('设备已添加', 'success');
        await this.loadWgStatus();
      } catch (e) {
        this.wg.error = e.message || '添加设备失败';
        this.showToast(this.wg.error, 'error');
      } finally {
        this.wg.adding = false;
      }
    },

    async toggleWgPeer(peer) {
      if (!peer || !peer.id) return;
      this.wg.error = '';
      try {
        const r = await api.put('/api/wg/peers/' + peer.id, { enabled: !peer.enabled });
        const d = unwrap(r);
        const updated = d.peer || {};
        this.wg.peers = (this.wg.peers || []).map(p => (p.id === peer.id ? { ...p, ...updated } : p));
        this.wg.warning = d.warning || '';
        this.showToast(updated.enabled === false ? '设备已禁用' : '设备已启用', 'success');
      } catch (e) {
        this.wg.error = e.message || '更新设备失败';
        this.showToast(this.wg.error, 'error');
      }
    },

    async deleteWgPeer(peer) {
      if (!peer || !peer.id) return;
      if (!confirm('确定删除设备「' + (peer.name || '') + '」？删除后其密钥立即失效，需要重新添加。')) return;
      this.wg.error = '';
      try {
        const r = await api.delete('/api/wg/peers/' + peer.id);
        const d = unwrap(r);
        this.wg.peers = (this.wg.peers || []).filter(p => p.id !== peer.id);
        if (this.wg.qrModal.show && this.wg.qrModal.peer_id === peer.id) {
          this.closeWgQrModal();
        }
        this.wg.warning = d.warning || '';
        this.showToast('设备已删除', 'success');
        await this.loadWgStatus();
      } catch (e) {
        this.wg.error = e.message || '删除设备失败';
        this.showToast(this.wg.error, 'error');
      }
    },

    async openWgPeerQr(peer) {
      if (!peer || !peer.id) return;
      this.wg.qrModal = {
        show: true,
        loading: true,
        error: '',
        peer_id: peer.id,
        peer_name: peer.name || '',
        tab: 'wireguard',
        client_conf: '',
        qr_data_uri: '',
        shadowrocket_uri: '',
        shadowrocket_qr_data_uri: '',
        shadowrocket_rules: '',
        shadowrocket_fields: null,
      };
      try {
        const r = await api.get('/api/wg/peers/' + peer.id + '/config');
        const d = unwrap(r);
        this.wg.qrModal = {
          show: true,
          loading: false,
          error: '',
          peer_id: (d.peer && d.peer.id) || peer.id,
          peer_name: (d.peer && d.peer.name) || peer.name || '',
          tab: 'wireguard',
          client_conf: d.client_conf || '',
          qr_data_uri: d.qr_data_uri || '',
          shadowrocket_uri: d.shadowrocket_uri || '',
          shadowrocket_qr_data_uri: d.shadowrocket_qr_data_uri || '',
          shadowrocket_rules: d.shadowrocket_rules || '',
          shadowrocket_fields: d.shadowrocket_fields || null,
        };
        if (!d.client_conf) {
          this.wg.qrModal.error = '尚未生成客户端配置（请先保存公网地址并启用 WireGuard）';
        }
      } catch (e) {
        this.wg.qrModal = {
          ...this.wg.qrModal,
          show: true,
          loading: false,
          error: e.message || '读取设备配置失败',
        };
      }
    },

    closeWgQrModal() {
      this.wg.qrModal = {
        show: false,
        loading: false,
        error: '',
        peer_id: '',
        peer_name: '',
        tab: 'wireguard',
        client_conf: '',
        qr_data_uri: '',
        shadowrocket_uri: '',
        shadowrocket_qr_data_uri: '',
        shadowrocket_rules: '',
        shadowrocket_fields: null,
      };
    },

    async copyWgClientConf() {
      const text = this.wg.qrModal.client_conf || '';
      if (!text) {
        this.showToast('没有可复制的配置', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('配置已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    async copyShadowrocketUri() {
      const text = this.wg.qrModal.shadowrocket_uri || '';
      if (!text) {
        this.showToast('没有可复制的 wg:// 链接', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('wg:// 链接已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    async copyShadowrocketRules() {
      const text = this.wg.qrModal.shadowrocket_rules || '';
      if (!text) {
        this.showToast('没有可复制的分流规则', 'error');
        return;
      }
      try {
        await navigator.clipboard.writeText(text);
        this.showToast('分流规则已复制', 'success');
      } catch (e) {
        this.showToast('复制失败，请手动选择文本复制', 'error');
      }
    },

    downloadWgClientConf() {
      const text = this.wg.qrModal.client_conf || '';
      if (!text) {
        this.showToast('没有可下载的配置', 'error');
        return;
      }
      const safe = String(this.wg.qrModal.peer_name || 'wg')
        .replace(/[^A-Za-z0-9_\-\u4e00-\u9fff]/g, '_') || 'wg';
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = safe + '.conf';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      this.showToast('配置已下载', 'success');
    },

    wgAgoText(ago) {
      if (ago === null || ago === undefined || ago === '' || ago < 0) return '从未';
      const n = Number(ago);
      if (!Number.isFinite(n)) return '从未';
      if (n < 60) return Math.floor(n) + ' 秒前';
      if (n < 3600) return Math.floor(n / 60) + ' 分钟前';
      if (n < 86400) return Math.floor(n / 3600) + ' 小时前';
      return Math.floor(n / 86400) + ' 天前';
    },

    wgBytesText(bytes) {
      const n = Number(bytes) || 0;
      if (n < 1024) return n + ' B';
      if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
      if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
      return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    },

    // ── 端口敲门成功邮件通知 ─────────────────────────────────────
    async loadKnockNotify() {
      if (this.knockNotify.loading) return;
      this.knockNotify.loading = true;
      this.knockNotify.error = '';
      try {
        const r = await api.get('/api/knock-notify/config');
        const d = unwrap(r) || {};
        this.knockNotify.enabled = !!d.enabled;
        this.knockNotify.wan_only = d.wan_only !== false;
        this.knockNotify.smtp_host = d.smtp_host || 'smtp.qq.com';
        this.knockNotify.smtp_port = d.smtp_port || 465;
        this.knockNotify.smtp_security = d.smtp_security || 'ssl';
        this.knockNotify.smtp_user = d.smtp_user || '';
        this.knockNotify.to_email = d.to_email || '';
        this.knockNotify.cooldown_seconds = d.cooldown_seconds !== undefined ? d.cooldown_seconds : 60;
        this.knockNotify.password_set = !!d.password_set;
        this.knockNotify.smtp_password = '';
        this.knockNotify.clear_password = false;
        this.knockNotify.presets = d.presets || [];
        this.knockNotify.runtime = d.runtime || null;
        this.knockNotify.webhook_enabled = !!d.webhook_enabled;
        this.knockNotify.webhook_type = d.webhook_type || 'generic';
        this.knockNotify.webhook_url = '';
        this.knockNotify.webhook_secret = '';
        this.knockNotify.webhook_url_set = !!d.webhook_url_set;
        this.knockNotify.webhook_url_masked = d.webhook_url_masked || '';
        this.knockNotify.webhook_secret_set = !!d.webhook_secret_set;
        this.knockNotify.webhook_presets = d.webhook_presets || [];
        this.knockNotify.webhook_on_ddns_update = !!d.webhook_on_ddns_update;
        this.knockNotify.webhook_ddns_include_ip = d.webhook_ddns_include_ip !== false;
        this.knockNotify.loaded = true;
      } catch (e) {
        this.knockNotify.error = e.message || '加载邮件通知配置失败';
      } finally {
        this.knockNotify.loading = false;
      }
    },

    applySmtpPreset(preset) {
      if (!preset) return;
      this.knockNotify.smtp_host = preset.smtp_host || 'smtp.qq.com';
      this.knockNotify.smtp_port = preset.smtp_port || 465;
      this.knockNotify.smtp_security = preset.smtp_security || 'ssl';
    },

    async saveKnockNotify() {
      if (this.knockNotify.saving) return;
      this.knockNotify.saving = true;
      this.knockNotify.error = '';
      try {
        const payload = {
          enabled: !!this.knockNotify.enabled,
          wan_only: !!this.knockNotify.wan_only,
          smtp_host: (this.knockNotify.smtp_host || '').trim(),
          smtp_port: Number(this.knockNotify.smtp_port || 465),
          smtp_security: this.knockNotify.smtp_security || 'ssl',
          smtp_user: (this.knockNotify.smtp_user || '').trim(),
          to_email: (this.knockNotify.to_email || '').trim(),
          cooldown_seconds: Number(this.knockNotify.cooldown_seconds || 0),
          clear_password: !!this.knockNotify.clear_password,
          webhook_enabled: !!this.knockNotify.webhook_enabled,
          webhook_type: this.knockNotify.webhook_type || 'generic',
          webhook_on_ddns_update: !!this.knockNotify.webhook_on_ddns_update,
          webhook_ddns_include_ip: this.knockNotify.webhook_ddns_include_ip !== false,
        };
        if ((this.knockNotify.smtp_password || '').trim()) {
          payload.smtp_password = this.knockNotify.smtp_password.trim();
        }
        // Webhook 地址与加签密钥是凭据：只在用户新填了值时才提交
        if ((this.knockNotify.webhook_url || '').trim()) {
          payload.webhook_url = this.knockNotify.webhook_url.trim();
        }
        if ((this.knockNotify.webhook_secret || '').trim()) {
          payload.webhook_secret = this.knockNotify.webhook_secret.trim();
        }
        const r = await api.post('/api/knock-notify/config', payload);
        const d = unwrap(r) || {};
        this.knockNotify.password_set = !!d.password_set;
        this.knockNotify.smtp_password = '';
        this.knockNotify.clear_password = false;
        this.knockNotify.runtime = d.runtime || this.knockNotify.runtime;
        this.knockNotify.webhook_url_set = !!d.webhook_url_set;
        this.knockNotify.webhook_url_masked = d.webhook_url_masked || '';
        this.knockNotify.webhook_secret_set = !!d.webhook_secret_set;
        this.knockNotify.webhook_url = '';
        this.knockNotify.webhook_secret = '';
        this.showToast('敲门通知配置已保存', 'success');
      } catch (e) {
        this.knockNotify.error = e.message || '保存通知配置失败';
        this.showToast(this.knockNotify.error, 'error');
      } finally {
        this.knockNotify.saving = false;
      }
    },

    async testKnockNotify() {
      if (this.knockNotify.testing) return;
      this.knockNotify.testing = true;
      this.knockNotify.testResult = null;
      this.knockNotify.error = '';
      try {
        const payload = {
          smtp_host: (this.knockNotify.smtp_host || '').trim(),
          smtp_port: Number(this.knockNotify.smtp_port || 465),
          smtp_security: this.knockNotify.smtp_security || 'ssl',
          smtp_user: (this.knockNotify.smtp_user || '').trim(),
          to_email: (this.knockNotify.to_email || '').trim(),
        };
        if ((this.knockNotify.smtp_password || '').trim()) {
          payload.smtp_password = this.knockNotify.smtp_password.trim();
        }
        const r = await api.post('/api/knock-notify/test', payload);
        const d = unwrap(r) || {};
        this.knockNotify.testResult = {
          ok: true,
          message: '测试邮件已发送至 ' + (d.to || payload.smtp_user),
        };
        this.showToast(this.knockNotify.testResult.message, 'success');
      } catch (e) {
        this.knockNotify.testResult = {
          ok: false,
          message: e.message || '发送测试邮件失败',
        };
        this.showToast(this.knockNotify.testResult.message, 'error');
      } finally {
        this.knockNotify.testing = false;
      }
    },

    // 发一条模拟的 DDNS 更新通知，方便当场看「含 IP / 隐藏 IP」效果。
    async testDdnsWebhook() {
      if (this.knockNotify.webhook_testing) return;
      this.knockNotify.webhook_testing = true;
      this.knockNotify.webhook_test_result = null;
      this.knockNotify.error = '';
      try {
        const payload = {
          event_type: 'ddns',
          webhook_type: this.knockNotify.webhook_type || 'generic',
          webhook_url: (this.knockNotify.webhook_url || '').trim(),
          webhook_ddns_include_ip: this.knockNotify.webhook_ddns_include_ip !== false,
        };
        if ((this.knockNotify.webhook_secret || '').trim()) {
          payload.webhook_secret = this.knockNotify.webhook_secret.trim();
        }
        const r = await api.post('/api/knock-notify/test-webhook', payload);
        const d = unwrap(r) || {};
        this.knockNotify.webhook_test_result = {
          ok: true,
          message: '测试 DDNS 通知已发送（' + (d.type || payload.webhook_type)
            + '，HTTP ' + (d.status || 200)
            + (d.ip_included ? '，含 IP' : '，已隐藏 IP') + '）',
        };
        this.showToast(this.knockNotify.webhook_test_result.message, 'success');
      } catch (e) {
        this.knockNotify.webhook_test_result = {
          ok: false,
          message: e.message || '发送测试 DDNS 通知失败',
        };
        this.showToast(this.knockNotify.webhook_test_result.message, 'error');
      } finally {
        this.knockNotify.webhook_testing = false;
      }
    },

    async testKnockWebhook() {
      if (this.knockNotify.webhook_testing) return;
      this.knockNotify.webhook_testing = true;
      this.knockNotify.webhook_test_result = null;
      this.knockNotify.error = '';
      try {
        const payload = {
          webhook_type: this.knockNotify.webhook_type || 'generic',
          webhook_url: (this.knockNotify.webhook_url || '').trim(),
        };
        if ((this.knockNotify.webhook_secret || '').trim()) {
          payload.webhook_secret = this.knockNotify.webhook_secret.trim();
        }
        const r = await api.post('/api/knock-notify/test-webhook', payload);
        const d = unwrap(r) || {};
        this.knockNotify.webhook_test_result = {
          ok: true,
          message: '测试 Webhook 已发送（' + (d.type || payload.webhook_type)
            + '，HTTP ' + (d.status || 200) + '）',
        };
        this.showToast(this.knockNotify.webhook_test_result.message, 'success');
      } catch (e) {
        this.knockNotify.webhook_test_result = {
          ok: false,
          message: e.message || '发送测试 Webhook 失败',
        };
        this.showToast(this.knockNotify.webhook_test_result.message, 'error');
      } finally {
        this.knockNotify.webhook_testing = false;
      }
    },

    // ARP 表里的某个 IP 有没有对应的静态绑定名。
    dhcpNameOf(ip) {
      const hosts = (this.deviceInfo.data && this.deviceInfo.data.dhcp_hosts) || [];
      for (const h of hosts) {
        if (h && h.ip && h.ip === ip) return h.name || h.section || '';
      }
      return '';
    },

    // ── 设备信息的展示辅助 ──────────────────────────────────────
    //
    // 「读不到」一律显示「未知」，**不显示 0** ——
    // 内存 0 KB、磁盘 0 KB 会被误读成「设备没有内存」，
    // 而真实情况是「这一项没采到」。
    fmtKb(kb) {
      if (kb === null || kb === undefined || isNaN(kb)) return '未知';
      const n = Number(kb);
      if (n < 1024) return n + ' KB';
      if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' MB';
      return (n / 1024 / 1024).toFixed(2) + ' GB';
    },

    fmtBytes(b) {
      if (b === null || b === undefined || isNaN(b)) return '未知';
      const n = Number(b);
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      let v = n;
      let i = 0;
      while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
      return (i === 0 ? v : v.toFixed(1)) + ' ' + units[i];
    },

    // 速率（字节/秒）。
    //
    // ⚠️ 读不到显示「采样中」，**不显示 0**：
    //   速率来自后端的「两次采样差值」，第一次采集没有前值 ⇒ 没有速率。
    //   显示 0 会被读成「这条链路没有流量」—— 那是**撒谎**。
    fmtRate(bps) {
      if (bps === null || bps === undefined || isNaN(bps)) return '采样中';
      const n = Number(bps);
      if (n < 1024) return n + ' B/s';
      if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB/s';
      return (n / 1024 / 1024).toFixed(2) + ' MB/s';
    },

    // 接口的附属明细（MTU / MAC / 桥归属 / 链路速率 / 丢包 / 错误）。
    //
    // 为什么做成一个方法而不是在模板里拼七八个三元表达式：
    //   模板里拼出来的表达式读起来比这个方法难懂得多，而且没法单独测。
    //
    // ⚠️ 为什么读不到就不出现（而不是显示「未知」）：
    //   这是**附属明细行**，该有的字段主表里都有；
    //   这里堆一堆「未知」只会把真正有用的信息淹掉。
    //
    // ⚠️ 这里不能用 this.xxx：
    //   测试框架是把这个方法体**抽出来单独跑**的
    //   （抽出来的函数里没有 this，方法之间互相调用会炸）⇒
    //   只用参数里的数据。
    detailOf(iface) {
      if (!iface) return '';
      const bits = [];
      if (iface.mtu) bits.push('MTU ' + iface.mtu);
      if (iface.mac) bits.push(iface.mac);
      if (iface.master) bits.push('桥 ' + iface.master);
      if (iface.speed) bits.push(iface.speed + ' Mbps');
      if (iface.duplex) bits.push(iface.duplex);
      const dropped = (iface.rx_dropped || 0) + (iface.tx_dropped || 0);
      const errs = (iface.rx_errors || 0) + (iface.tx_errors || 0);
      if (dropped) bits.push('丢包 ' + dropped);
      if (errs) bits.push('错误 ' + errs);
      return bits.join(' · ');
    },

    // 面板侧的派生计数：转发规则 / 白名单 / 黑名单 / 反代 / 证书。
    //
    // ⚠️ 0 是**合法值**（「一条转发规则都没有」是真实状态），
    //    所以不能用 falsy 判断「读不到」—— 只能显式判 null/undefined。
    //
    // ⚠️ panel 从参数进来，不用 this：
    //   测试框架是把这个方法体抽出来单独跑的（抽出来的函数里没有 this）
    //   ⇒ 只能靠参数。参数可以是 null/undefined —— 那就返回「未知」。
    panelCount(panel, key) {
      if (!panel || !panel.counts) return '未知';
      const v = panel.counts[key];
      if (v === null || v === undefined) return '未知';
      return v + ' 条';
    },

    // 服务的启动序号（/etc/rc.d/S50uhttpd ⇒ 50）。没有就是「—」。
    //
    // ⚠️ 0 是合法序号（S00sysfixtime），不能用 falsy 判断。
    svcPriority(svc) {
      if (!svc || svc.priority === null || svc.priority === undefined) return '—';
      return String(svc.priority);
    },

    // 运行时间：秒 → 「3 天 4 小时 12 分」
    fmtUptime(sec) {
      if (sec === null || sec === undefined || isNaN(sec)) return '未知';
      let s = Math.floor(Number(sec));
      if (s < 0) return '未知';
      const d = Math.floor(s / 86400);
      const h = Math.floor((s % 86400) / 3600);
      const m = Math.floor((s % 3600) / 60);
      const parts = [];
      if (d) parts.push(d + ' 天');
      if (h || d) parts.push(h + ' 小时');
      parts.push(m + ' 分');
      return parts.join(' ');
    },

    // 内存/磁盘占用百分比：算不出就返回 null（模板显示「未知」）
    usagePercent(used, total) {
      if (used === null || used === undefined || total === null || total === undefined) return null;
      const t = Number(total);
      if (!t) return null;
      return Math.round(Number(used) / t * 100);
    },

    // 内存/磁盘占用条的颜色：超过 90% 标红，超过 75% 标黄
    usageColor(pct) {
      if (pct === null || pct === undefined) return 'bg-gray-300';
      if (pct >= 90) return 'bg-red-500';
      if (pct >= 75) return 'bg-amber-500';
      return 'bg-green-500';
    },

    // ── 修改密码 ────────────────────────────────────────────────
    openPasswordModal() {
      this.pwModal = { show: true, old_password: '', new_password: '', confirm_password: '', loading: false, error: '' };
    },

    async changePassword() {
      const m = this.pwModal;
      if (!m.old_password || !m.new_password) {
        m.error = '旧密码和新密码都要填'; return;
      }
      if (m.new_password !== m.confirm_password) {
        // 先本地比对：两次不一致直接拦下，不浪费一次旧密码校验额度
        m.error = '两次输入的新密码不一致'; return;
      }
      if (m.new_password.length < 4) {
        m.error = '新密码至少 4 位'; return;
      }
      m.loading = true; m.error = '';
      try {
        const r = await api.post('/api/auth/change-password', {
          old_password: m.old_password,
          new_password: m.new_password,
        });
        this.showToast(unwrap(r).message || '密码已修改', 'success');
        m.show = false;
      } catch (e) {
        m.error = e.message || '修改失败';
      } finally {
        m.loading = false;
      }
    },

    async repairInitScript() {
      this.repairing = true;
      try {
        const data = await api.post('/api/firewall/repair-init');
        this.showToast(data.message || 'init 脚本已修复', 'success');
        await this.loadFirewallStatus();
      } catch (e) {
        this.showToast('修复失败: ' + e.message, 'error');
      } finally {
        this.repairing = false;
      }
    },

  showToast(message, type = 'success') {
      this.toast = { show: true, message, type };
      setTimeout(() => { this.toast.show = false; }, 3000);
    },

    addForwardRule() {
      this.config.forward_rules.push({ tcp_ports: '', udp_ports: '', target_ip: '', target_ipv6: '' });
    },

    removeForwardRule(index) {
      this.config.forward_rules.splice(index, 1);
      const shifted = {};
      for (const k of Object.keys(this.forwardIpv6Lookup || {})) {
        const i = Number(k);
        if (i === index) continue;
        shifted[i > index ? i - 1 : i] = this.forwardIpv6Lookup[k];
      }
      this.forwardIpv6Lookup = shifted;
    },

    _forwardIpv6State(index) {
      if (!this.forwardIpv6Lookup || typeof this.forwardIpv6Lookup !== 'object') {
        this.forwardIpv6Lookup = {};
      }
      if (!this.forwardIpv6Lookup[index]) {
        this.forwardIpv6Lookup[index] = {
          loading: false, mac: '', hostname: '', candidates: [],
          message: '', error: '', autoFilledValue: '', userEdited: false,
        };
      }
      return this.forwardIpv6Lookup[index];
    },

    async resolveForwardIpv6(index, { force = false } = {}) {
      const rules = (this.config && this.config.forward_rules) || [];
      const rule = rules[index];
      if (!rule) return;
      const ip4 = String(rule.target_ip || '').trim();
      const parts = ip4.split('.');
      const validIp4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(ip4)
        && parts.every(p => Number(p) >= 0 && Number(p) <= 255);
      const st = this._forwardIpv6State(index);
      if (!validIp4) {
        if (force) {
          st.error = '请输入合法的 IPv4 地址';
          st.message = '';
        }
        return;
      }
      if (st.loading) return;
      st.loading = true;
      st.error = '';
      st.message = '';
      try {
        const data = unwrap(await api.get(
          '/api/network/resolve-ipv6?ip4=' + encodeURIComponent(ip4))) || {};
        const candidates = Array.isArray(data.candidates) ? data.candidates : [];
        st.mac = data.mac || '';
        st.hostname = data.hostname || '';
        st.candidates = candidates;
        const cur6 = String(rule.target_ipv6 || '').trim();
        const autoVal = String(st.autoFilledValue || '');
        const userCustom = !!cur6 && (st.userEdited === true || cur6 !== autoVal);
        if (data.recommended && (force || !userCustom)) {
          rule.target_ipv6 = data.recommended;
          st.autoFilledValue = data.recommended;
          st.userEdited = false;
        }
        if (!candidates.length) {
          st.message = '未查到该设备的 IPv6 记录（设备可能未启用 IPv6 或暂无 IPv6 通信），可手动填写';
        } else {
          const top = candidates[0];
          st.message = '已按 MAC ' + st.mac + ' 自动匹配（'
            + ((top && top.label) || 'IPv6') + '），可直接手动修改';
        }
      } catch (e) {
        st.error = e.message || '匹配 IPv6 失败';
      } finally {
        st.loading = false;
      }
    },

    onForwardIpv6ManualInput(index) {
      const rules = (this.config && this.config.forward_rules) || [];
      if (!rules[index]) return;
      const st = this._forwardIpv6State(index);
      st.userEdited = true;
    },

    pickForwardIpv6Candidate(index, addr) {
      const rules = (this.config && this.config.forward_rules) || [];
      const rule = rules[index];
      if (!rule) return;
      const st = this._forwardIpv6State(index);
      rule.target_ipv6 = String(addr || '').trim();
      st.userEdited = true;
    },

    async loadRules() {
      // Alpine 的 x-init 不管 x-show 是否为 true 都会执行，所以未登录时
      // 页面一加载这里就被调用 → /api/rules/preview 401 → api.request 派发
      // 全局 auth-expired → handleAuthExpired() 把 config/rp 清空并弹出
      // 「会话已过期，请重新登录」。用户还没输密码就被告知会话过期。
      // 守卫放在方法里而不是 x-init 里，这样页面上的「刷新预览」按钮也一并受保护。
      if (!this.auth.authenticated) return;
      this.rulesLoading = true;
      try {
        const data = await api.get('/api/rules/preview');
        this.rules = data.rules || '';
      } catch (e) {
        this.rules = '加载失败: ' + e.message;
      } finally {
        this.rulesLoading = false;
      }
    },

    async installChinaIps() {
      if (!confirm('将下载中国IP列表并配置自动更新（每周一次），首次可能需要1-2分钟，继续？')) return;
      this.chinaIpsInstalling = true;
      try {
        const data = await api.post('/api/firewall/install-china-ips');
        this.showToast(data.message || '安装完成', 'success');
      } catch (e) {
        this.showToast('安装失败: ' + e.message, 'error');
      } finally {
        this.chinaIpsInstalling = false;
      }
    },

    async updateIpv6() {
      this.ipv6Updating = true;
      try {
        const data = await api.post('/api/network/update-ipv6');
        this.showToast(data.message || 'IPv6 刷新完成', 'success');
      } catch (e) {
        // 后端把「成功的条数」和逐条失败都算好了；api 封装见到
        // success:false 就抛，明细在 e.data 里。
        // 原来这里只看 data.message，updated[] 里的 error 一次都没读过 ——
        // 部分失败时后端还报 success:true，界面弹的是绿色的「已更新 N 条」，
        // 而实际上那批地址一条都没加上。
        const failed = e.data && e.data.failed;
        if (failed && failed.length) {
          const names = failed.map(f => `${f.set_name}(${f.full_ipv6})`).join('、');
          this.showToast(
            `成功 ${e.data.succeeded_count} 条，失败 ${failed.length} 条：${names}`, 'error');
        } else {
          this.showToast(e.message || 'IPv6 刷新失败', 'error');
        }
      } finally {
        this.ipv6Updating = false;
      }
    },

    async updateChinaIps() {
      if (!confirm('立即刷新中国IP集合？')) return;
      this.chinaIpsUpdating = true;
      try {
        const data = await api.post('/api/firewall/update-china-ips');
        this.showToast(data.message || '刷新完成', 'success');
      } catch (e) {
        this.showToast('刷新失败: ' + e.message, 'error');
      } finally {
        this.chinaIpsUpdating = false;
      }
    },

    // ===== 反代管理 =====
    async loadReverseProxy() {
      this.rp.loading = true;
      try {
        const [rules, certs, settings] = await Promise.all([
          api.get('/api/reverse-proxy/rules').catch(() => ({ rules: [] })),
          api.get('/api/reverse-proxy/certificates').catch(() => ({ certificates: [] })),
          api.get('/api/reverse-proxy/settings').catch(() => null)
        ]);
        this.rp.rules = (rules.data || rules).rules || [];
        this.rp.certificates = (certs.data || certs).certificates || [];
        if (settings) {
          const s = settings.data || settings;
          this.rp.settings = {
            http_redirect_enabled: s.http_redirect_enabled !== undefined ? s.http_redirect_enabled : true,
            hsts_enabled: s.hsts_enabled !== undefined ? s.hsts_enabled : true,
            tls_min_version: s.tls_min_version || 'TLSv1.2',
            default_cert_id: s.default_cert_id || ''
          };
          // 基础域名与 cookie 共享域**不放进 rp.settings** ——
          // rp.settings 是「全局设置」表单的数据源，保存时会整包 POST 回去。
          // 这两个字段的语义是「键存在 = 已做过决定」，一旦被原样写回，
          // 就等于把「以后自动从证书 SAN 推导」这条路永久关掉了
          // （用户后来才装泛域名证书时，域名就再也不会自动补上了）。
          // 所以它们单独放，只读不随表单提交。
          this.rp.hostBaseDomain = s.base_domain || '';
          this.rp.hostCookieDomain = s.cookie_domain || '';
        }
        // 只有一个证书时自动设为默认。
        //
        // 这个判断必须在 settings 赋值**之后**。放前面的话，读到的是
        // 初始值（default_cert_id 为空串），于是每次新开面板进反代页
        // 都会误判「还没设默认证书」→ 自动调 set-default → 后端
        // _deploy_all_rules 重新生成整份 nginx 配置 → 覆盖掉任何手工
        // 改过的 conf。2026-10-28 在 .233 实测就是这么把 33 条
        // sub_filter 补丁冲成 7 条的：一次「打开面板看看」就够了。
        if (this.rp.certificates.length === 1 && !this.rp.settings.default_cert_id) {
          await this.setDefaultCert(this.rp.certificates[0].id);
        }
        await this.loadDnsProviders();
        // 网关状态一并拉取：开关联入页就能看到，不用再点一次刷新
        await this.loadGatewayStatus();
        // 独立反代规则与认证网关完全分开加载
        await this.loadStandaloneProxy();
      } catch (e) {
        this.showToast('加载反代配置失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    async loadDnsProviders() {
      try {
        const data = await api.get('/api/reverse-proxy/dns-providers');
        this.rp.dnsProviders = data.data.providers || [];
        // 自动选中阿里云（如果存在）
        if (this.rp.dnsProviders.length > 0 && !this.rp.selectedDnsProvider) {
          this.selectDnsProvider(this.rp.dnsProviders[0].id);
        }
      } catch(e) {}
    },

    selectDnsProvider(providerId) {
      this.rp.selectedDnsProvider = providerId;
      if (providerId === 'ali') {
        this.rp.dnsCredentials = {};
        return;
      }
      const provider = this.rp.dnsProviders.find(p => p.id === providerId);
      if (provider && provider.saved_credentials) {
        this.rp.dnsCredentials = { ...provider.saved_credentials };
      } else if (provider && provider.fields) {
        this.rp.dnsCredentials = {};
        provider.fields.forEach(f => { this.rp.dnsCredentials[f.key] = ''; });
      } else {
        this.rp.dnsCredentials = {};
      }
    },

    async loadGatewayStatus() {
      try {
        const d = await api.get('/api/gateway/status');
        const g = d.gateway || d.data || d;
        // /api/gateway/status 返回的键是 enabled / lan_bypass / session_timeout /
        // absolute_timeout，这里原来读的是 gateway_enabled / auth_lan_bypass /
        // auth_session_timeout / auth_absolute_timeout —— 四个键一个都对不上，
        // 于是全部落空，表单一直停在初始值（网关=关闭、两个超时=0）。
        // 保存路径 /api/gateway/config 之前恒 400，把这个错配盖住了；
        // 那个 400 修好之后，点一次「保存网关配置」就会照着这份空表单
        // 把认证网关真的关掉，所以必须一起修。
        // 两个名字都认，老配置/老后端仍能读。
        const pick = (...names) => {
          for (const n of names) if (g[n] !== undefined) return g[n];
          return undefined;
        };
        const enabled = pick('enabled', 'gateway_enabled');
        const sess = pick('session_timeout', 'auth_session_timeout');
        const abs = pick('absolute_timeout', 'auth_absolute_timeout');
        const bypass = pick('lan_bypass', 'auth_lan_bypass');
        const rejectDirect = pick('reject_direct_ip', 'gateway_reject_direct_ip');
        const gwDomain = pick('gateway_domain');
        const suggestedBase = pick('suggested_base_domain');
        if (enabled !== undefined) this.gw.gateway_enabled = !!enabled;
        if (g.gateway_port) this.gw.gateway_port = g.gateway_port;
        if (sess !== undefined) this.gw.auth_session_timeout = sess;
        if (abs !== undefined) this.gw.auth_absolute_timeout = abs;
        if (bypass !== undefined) this.gw.auth_lan_bypass = !!bypass;
        if (rejectDirect !== undefined) this.gw.gateway_reject_direct_ip = rejectDirect === true;
        if (gwDomain !== undefined) this.gw.gateway_domain = String(gwDomain || '');
        if (suggestedBase !== undefined) this.gw.suggested_base_domain = String(suggestedBase || '');
        // 表单现在反映的是服务端值，才允许提交
        this.gwLoaded = true;
        this.gwActual = g.actual || null;
        const n = (g.services_count !== undefined) ? g.services_count
                                                    : (Array.isArray(g.services) ? g.services.length : 0);
        const a = g.actual;
        this.gwStatus = `${enabled ? '已启用' : '已关闭'}`
          + ` · 端口 ${g.gateway_port || '-'}`
          + ` · 已接入服务 ${n} 条`
          + (this.gw.gateway_reject_direct_ip
              ? ` · 禁止 IP 直连（${this.gw.gateway_domain || '未填主域名'}）`
              : '')
          + (g.auth_alive ? ' · 认证服务运行中' : ' · ⚠️ 认证服务未响应')
          // 「已启用」+「端口没人听」= 面板正在骗人。.224 实测就是这个组合，
          // 网关 conf 文件早没了，界面还绿着。
          + (a ? (a.enabled ? ' · 公网入口在线' : ' · ⚠️ 公网入口实际未监听') : '');
      } catch (e) {
        // 读失败就不能提交 —— 否则又回到「拿默认值当用户意图」
        this.gwLoaded = false;
        this.gwActual = null;
        this.gwStatus = '状态读取失败：' + e.message;
      }
    },

    async saveGatewayConfig() {
      if (!this.gwLoaded) {
        this.showToast('网关状态还没加载完成，刷新状态后再保存', 'error');
        return;
      }
      const gwDomain = String(this.gw.gateway_domain || '').trim();
      if (this.gw.gateway_reject_direct_ip && !gwDomain) {
        this.showToast('开启「禁止 IP / 未知域名直连」时必须填写网关主域名', 'error');
        return;
      }
      // 关闭网关 = 摘掉本项目唯一的公网入口，且这个操作**不可逆**：
      // 人不在局域网内就再也回不来了。所以无论有没有服务，都必须显式确认，
      // 并把「这是唯一入口」摆在字面上。原来的条件
      // `if (!enabled && !this.rp.rules.length)` 只在没有任何服务时才问，
      // 恰好漏掉了最危险的「有服务、有人在用」那一种。
      if (!this.gw.gateway_enabled) {
        if (!confirm(
          '关闭认证网关会删除网关 nginx 配置并重载，'
          + '8443 之类的公网入口将立即停止监听。\n\n'
          + '它是本项目唯一的公网入口 —— 一旦关闭，除非你人在局域网内，'
          + '否则将无法再连回这台机器。\n\n确定要关闭吗？'
        )) return;
      }
      // 启用侧的同类确认。
      //
      // 2026-10-16 fresh install 实测：DEFAULT_CONFIG 的 auth_lan_bypass 默认
      // 是 True，setup.sh 又不写这个键，于是全新安装出来的机器天然是
      // 「网关开着 + LAN 内免登录」。这个状态下同一个局域网里的任何设备
      // （访客 Wi-Fi、客人的手机）访问公网入口都不用登录，直通所有已开放的服务 ——
      // 而面板当时一个字都不提，用户根本不知道自己装出了什么。
      //
      // 判据是「本次保存后两个开关是否同时为真」，不是「用户勾了什么」：
      // 只开 bypass 而网关本来就开着，同样要让用户看见这句话。
      if (this.gw.gateway_enabled && this.gw.auth_lan_bypass) {
        if (!confirm(
          '你正在启用「LAN 内免登录」状态下的认证网关。\n\n'
          + '这意味着：同一个局域网里的任何设备（包括访客 Wi-Fi 上的手机、'
          + '临时连进来的访客）访问公网入口时**无需登录**，可直接使用所有已开放的服务。\n\n'
          + '如果这台路由器不对外开放访客网络，这样可以保持现状；'
          + '否则建议先关掉「LAN 内免登录」，让所有设备都需要登录。\n\n'
          + '仍然按当前设置启用吗？'
        )) return;
      }
      this.gwSaving = true;
      try {
        const payload = {
          gateway_enabled: !!this.gw.gateway_enabled,
          gateway_port: parseInt(this.gw.gateway_port, 10),
          auth_session_timeout: parseInt(this.gw.auth_session_timeout, 10) || 0,
          auth_absolute_timeout: parseInt(this.gw.auth_absolute_timeout, 10) || 0,
          auth_lan_bypass: !!this.gw.auth_lan_bypass,
          gateway_reject_direct_ip: !!this.gw.gateway_reject_direct_ip,
          gateway_domain: gwDomain,
        };
        const r = await api.post('/api/gateway/config', payload);
        // 后端也会独立判一次（覆盖 API 客户端与这条 confirm 被绕过的路径），
        // 两边都提示才不漏。
        const warned = (r && r.data && r.data.warning)
          || ((this.gw.gateway_enabled && this.gw.auth_lan_bypass)
              ? '注意：LAN 内免登录仍处于开启状态。' : null);
        this.showToast(warned || '网关配置已保存并下发', warned ? 'warning' : 'success');
        await this.loadGatewayStatus();
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.gwSaving = false;
      }
    },

    /* ── 反代服务（v0.8.1：只走认证网关） ──────────────────────
       规则不再持有 domain / listen_port / ssl_cert_id：
       证书是网关的统一证书，入口是 gateway_port + path 前缀。
       v0.8.2 起额外支持 **host 分发入口**：一条规则可以再加一个对外域名，
       服务挂到那个域名的根路径上（两条入口都过认证）。 */

    // 网关根地址，用于表单里提示用户最终访问哪个地址
    gatewayPreviewUrl() {
      const p = this.gw.gateway_port || 8443;
      return `https://<你的公网地址>:${p}`;
    },

    // host 分发域名的前置提示。返回空字符串表示没问题。
    //
    // 与后端 _sanitize_rp_host 同一套判据 —— 前端只是提前说人话，
    // 真正拦住非法值的是后端（前端校验永远只是体验，不是防线）。
    rpHostConflict(rule) {
      if (!rule) return '';
      const h = String(rule.host || '').trim().toLowerCase();
      if (!h) return '';           // 空 = 不开 host 分发，合法
      if (h.includes('://')) return '只填域名，不要带 http://';
      if (h.includes('/')) return '不要带路径，只填域名';
      if (h.includes(':')) return '不要带端口，端口由网关统一决定';
      if (h.includes('*')) return '不要带 * —— 通配是证书的概念，不是路由的';
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h)) {
        return '域名格式不对，例如 siyuan.example.com';
      }
      const clash = this.rp.rules.find(
        r => r.id !== rule.id && String(r.host || '').trim().toLowerCase() === h);
      if (clash) return `与「${clash.name || clash.path_prefix}」的域名重复`;
      return '';
    },

    // 按「路径前缀 + 基础域名」自动生成 host 分发域名。
    //
    // 基础域名来自默认证书的 SAN（*.example.com → example.com），
    // 所以生成出来的域名**一定**在泛域名证书的覆盖范围内 ——
    // 手填反而容易填出一个证书盖不到的域名，浏览器就是满屏告警。
    rpAutoHost() {
      const r = this.rpEditingRule;
      if (!r) return;
      const bd = String((this.rp && this.rp.hostBaseDomain) || '').trim();
      if (!bd) {
        this.showToast('还没有基础域名：先在证书页把泛域名证书设为默认证书', 'error');
        return;
      }
      const pfx = String(r.path_prefix || '').trim().replace(/^\/+|\/+$/g, '');
      let label = (pfx.split('/')[0] || '').trim();
      if (!label) label = String(r.name || '').trim();
      label = label.toLowerCase()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '');
      if (!label) {
        this.showToast('没法从路径前缀推出域名，请手工填写', 'error');
        return;
      }
      r.host = `${label}.${bd}`;
    },

    // 前缀冲突/非法的前置提示。返回空字符串表示没问题。
    rpPrefixConflict(rule) {
      if (!rule) return '';
      const pfx = (rule.path_prefix || '').trim();
      if (!pfx) return '路径前缀必填';
      if (!pfx.startsWith('/')) return '必须以 / 开头，例如 /nas';
      if (pfx.includes('..') || pfx.includes('//')) return '不能包含 .. 或 //';
      if (['/auth', '/_auth', '/'].includes(pfx.replace(/\/+$/, '') || '/')) {
        return '这是网关保留前缀，不能使用';
      }
      const clash = this.rp.rules.find(
        r => r.id !== rule.id && (r.path_prefix || '').trim() === pfx);
      if (clash) return `与「${clash.name || clash.path_prefix}」的前缀重复`;
      return '';
    },

    rpRuleFormValid() {
      const r = this.rpEditingRule;
      if (!r) return false;
      if (!String(r.name || '').trim()) return false;
      if (this.rpPrefixConflict(r)) return false;
      if (this.rpHostConflict(r)) return false;
      if (!String(r.target_address || '').trim()) return false;
      return true;
    },

    saveRpRule() {
      const rule = { ...this.rpEditingRule };
      // 路径前缀归一：去掉结尾斜杠，输入 /nas/ 和 /nas 等价
      rule.path_prefix = String(rule.path_prefix || '').trim().replace(/\/+$/, '');
      // 域名归一：去空白 + 转小写。DNS 大小写不敏感，
      // 但 nginx 的 server_name 与浏览器的 Cookie 域都按小写比较，
      // 统一小写省掉一类「看着填对了却不生效」的坑。
      rule.host = String(rule.host || '').trim().toLowerCase();
      // 先取下标再删标记：反序会让编辑永远走 push 分支，编辑一条等于追加一条
      const idx = rule._editIndex;
      delete rule._editIndex;
      if (idx !== undefined && this.rp.rules[idx]) {
        // 保留后端分配的 id，saveRpRules 靠它决定走 PUT 还是 POST
        rule.id = this.rp.rules[idx].id;
        this.rp.rules[idx] = rule;
      } else {
        this.rp.rules.push(rule);
      }
      this.rpEditingRule = null;
      this.saveRpRules();
    },

    // 新建一条服务。字段名必须与 _validate_rp_service 的 clean 输出一致，
    // 之前这里内联写了 domain / listen_port / ssl_cert_id —— v0.8.1 已砍掉这三个，
    // 再带着它们提交会被后端忽略，而 path_prefix 反而缺省成 undefined。
    newRpRule() {
      this.rpEditingRule = {
        name: '',
        path_prefix: '',
        target_address: '',
        target_protocol: 'http',
        // 默认 1M（nginx 自己的默认值）—— 公网入口的请求体上限不宜默认「不限」。
        // 需要传大文件时在表单里改大（填 0 = 不限）。
        client_max_body_size: '1M',
        // ⚠️ 这两个字段**不由界面决定**（2026-11-24 起输入框已撤掉）：
        // 新建时后端会探测上游的接口清单与首页正文，自动填好它们
        // （见后端 _rp_autofill_path_rewrite）。这里给的是空值占位。
        api_path_prefix: '',
        // host 分发入口（对外域名）：空 = 不开，只有路径前缀一个入口。
        host: '',
        // 根绝对路径改写：同样交给后端自动探测（这里默认关）。
        rewrite_root_paths: false,
        icon: '',
        enabled: true,
        public_access: false,
        websocket_enabled: true,
      };
    },

    editRpRule(index) {
      const r = { ...this.rp.rules[index], _editIndex: index };
      r.client_max_body_size = r.client_max_body_size || '1M';
      r.api_path_prefix = r.api_path_prefix || '';
      // 布尔必须用 === true 归一：后端只认 true/false，
      // undefined / "false" 这类杂值传过去会被当成关（安全侧降级）。
      r.rewrite_root_paths = r.rewrite_root_paths === true;
      r.path_prefix = r.path_prefix || '';
      r.host = r.host || '';
      r.name = r.name || '';
      r.target_address = r.target_address || '';
      r.target_protocol = r.target_protocol || 'http';
      r.icon = r.icon || '';
      r.enabled = r.enabled !== false;
      this.rpEditingRule = r;
    },

    async deleteRpRule(index) {
      if (!confirm('确定删除此反代规则？')) return;
      const rule = this.rp.rules[index];
      // 如果有 id，先调用后端删除
      if (rule.id) {
        try {
          await api.delete('/api/reverse-proxy/rules/' + rule.id);
        } catch (e) {
          this.showToast('删除失败: ' + e.message, 'error');
          return;
        }
      }
      this.rp.rules.splice(index, 1);
      this.showToast('规则已删除', 'success');
    },

    async saveRpRules() {
      this.rp.loading = true;
      try {
        // Save rules one by one: existing rules use PUT, new rules use POST
        // 注意：POST 必须回写后端返回的 rule_id 到 rp.rules[i].id，否则下次保存会重复创建
        let autofillNote = '';
        for (let i = 0; i < this.rp.rules.length; i++) {
          const { _editIndex, ...clean } = this.rp.rules[i];
          if (clean.id) {
            await api.put('/api/reverse-proxy/rules/' + clean.id, clean);
          } else {
            const resp = await api.post('/api/reverse-proxy/rules', clean);
            // 后端返回 {success, data:{rule_id, ...}}，api.request 只剥顶层，
            // 所以 rule_id 在信封里 —— 直接读 resp.rule_id 永远是 undefined，
            // 新建的规则拿不到后端分配的 id（第十七节）。
            const created = unwrap(resp);
            if (created && created.rule_id) {
              this.rp.rules[i].id = created.rule_id;  // 同步后端分配的 id
            }
            // ⚠️ 这两个字段现在是**后端探测后定的**（界面上没有输入框了），
            //   必须把后端返回的值写回本地对象 —— 否则列表里显示的还是
            //   保存前的空值，界面与实际生效值对不上。
            if (created && created.api_path_prefix !== undefined) {
              this.rp.rules[i].api_path_prefix = created.api_path_prefix;
            }
            if (created && created.rewrite_root_paths !== undefined) {
              this.rp.rules[i].rewrite_root_paths = !!created.rewrite_root_paths;
            }
            if (created && created.autofill_note) {
              autofillNote = created.autofill_note;
            }
          }
        }
        this.showToast('反代规则已保存'
          + (autofillNote ? '（' + autofillNote + '）' : ''), 'success');
        // auto reload nginx
        try {
          await api.post('/api/reverse-proxy/nginx/reload');
          this.showToast('Nginx 已重载', 'success');
        } catch (e) {
          this.showToast('规则已保存，但 Nginx 重载失败: ' + e.message, 'error');
        }
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    // ── 防火墙控制入口（一键添加）────────────────────────────
    //
    // 把**面板自己**经认证网关暴露出来，门户里点一下就能进防火墙控制台。
    //
    // 为什么不让用户自己填一条反代规则：面板的 API 与静态资源都是
    // **根绝对路径**（/api/config、/styles.css、/assets/*…），
    // 走 /fw/ 前缀入口时必须同时打开网关的路径改写
    // （api_path_prefix + rewrite_root_paths），
    // 否则「页面能打开、数据接口全 404」—— 症状极具迷惑性，
    // 用户会以为是自己部署坏了。⇒ 后端直接给一条配好的规则。
    async addFwConsole() {
      this.rp.loading = true;
      try {
        const resp = await api.post('/api/reverse-proxy/fw-console', {});
        const data = unwrap(resp) || {};
        await this.loadReverseProxy();
        this.showToast(data.message || '防火墙控制入口已添加', 'success');
      } catch (e) {
        this.showToast('添加失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    async testRpRule(rule) {
      // v0.8.1 规则恒有 id。旧的 `rule.domain` 兜底是 v0.8.0 残留，
      // 留着会拼出 /rules/nas.test/test 这种必然 404 的路径。
      if (!rule.id) {
        this.showToast('这条服务尚未保存，没有可测试的编号', 'error');
        return;
      }
      try {
        const data = await api.post('/api/reverse-proxy/rules/' + rule.id + '/test');
        this.showToast(unwrap(data).message || '连通性测试成功', 'success');
      } catch (e) {
        this.showToast('测试失败: ' + e.message, 'error');
      }
    },

    async testNginxConfig() {
      this.rp.loading = true;
      try {
        const data = await api.post('/api/reverse-proxy/nginx/test');
        this.showToast(unwrap(data).message || 'Nginx 配置测试通过', 'success');
      } catch (e) {
        this.showToast('配置测试失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    async reloadNginx() {
      this.rp.loading = true;
      try {
        const data = await api.post('/api/reverse-proxy/nginx/reload');
        this.showToast(unwrap(data).message || 'Nginx 已重载', 'success');
      } catch (e) {
        this.showToast('重载失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    async uploadRpCert() {
      if (!this.rpUploadDomain.trim()) { this.showToast('请输入域名', 'error'); return; }
      const certFile = this.$refs.rpCertFile?.files?.[0];
      const keyFile = this.$refs.rpKeyFile?.files?.[0];
      if (!certFile || !keyFile) { this.showToast('请选择证书和私钥文件', 'error'); return; }
      this.rpUploading = true;
      try {
        const fd = new FormData();
        fd.append('domain', this.rpUploadDomain);
        fd.append('cert_file', certFile);
        fd.append('key_file', keyFile);
        const resp = await fetch('/api/reverse-proxy/certificates/upload', { method: 'POST', body: fd });
        const json = await resp.json();
        if (json.success === false) throw new Error(json.message || '上传失败');
        syncConfigRevFromResp(resp);
        // 后端会在同 domain 已有 manual 证书时自动复用 id，replaced=true 表示"原地续期"
        const replaced = json.data && json.data.replaced === true;
        this.showToast(replaced ? '已替换同域名旧证书（引用关系保留）' : '证书上传成功', 'success');
        this.rpUploadDomain = '';
        if (this.$refs.rpCertFile) this.$refs.rpCertFile.value = '';
        if (this.$refs.rpKeyFile) this.$refs.rpKeyFile.value = '';
        await this.loadReverseProxy();
      } catch (e) {
        this.showToast('上传失败: ' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    async requestRpCert() {
      if (!this.rpRequestDomain.trim()) { this.showToast('请输入域名', 'error'); return; }
      if (!this.rp.selectedDnsProvider) { this.showToast('请选择 DNS 提供商', 'error'); return; }
      this.rpUploading = true;
      try {
        const body = {
          domain: this.rpRequestDomain,
          dns_provider: this.rp.selectedDnsProvider,
          wildcard: this.rpRequestWildcard,
          auto_renew: this.rpRequestAutoRenew,
          renew_days: parseInt(this.rpRequestRenewDays, 10) || 60,
        };
        if (this.rp.selectedDnsProvider !== 'ali') {
          body.dns_credentials = this.rp.dnsCredentials;
        }
        const data = await api.post('/api/reverse-proxy/certificates/request', body);
        this.showToast(unwrap(data).message || '证书申请成功', 'success');
        this.rpRequestDomain = '';
        this.rpRequestWildcard = false;
        await this.loadReverseProxy();
      } catch (e) {
        this.showToast('申请失败: ' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    async renewRpCert(cert) {
      if (!confirm('确定续期 ' + (cert.domain || '') + ' 的证书？')) return;
      this.rpUploading = true;
      try {
        const data = await api.post('/api/reverse-proxy/certificates/' + cert.id + '/renew');
        this.showToast(unwrap(data).message || '证书续期成功', 'success');
        await this.loadReverseProxy();
      } catch (e) {
        this.showToast('续期失败: ' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    async deleteRpCert(cert) {
      if (!confirm('确定删除 ' + (cert.domain || '') + ' 的证书？')) return;
      this.rpUploading = true;
      try {
        await api.delete('/api/reverse-proxy/certificates/' + cert.id);
        this.showToast('证书已删除', 'success');
        await this.loadReverseProxy();
      } catch (e) {
        // 证书被反代规则引用时，后端返回 400 + referenced_by + hint
        const detail = e.data && e.data.data;
        if (detail && Array.isArray(detail.referenced_by) && detail.referenced_by.length > 0) {
          const rules = detail.referenced_by.map(r => r.domain).join(', ');
          const useForce = confirm(
            `证书被 ${detail.referenced_by.length} 条反代规则引用（${rules}）。\n\n` +
            `要先上传一个同域名的新证书，让旧证书的引用自动迁移到新证书吗？\n\n` +
            `点击「确定」跳转到上传区，点击「取消」自己处理引用关系。`
          );
          if (useForce) {
            this.rpTab = 'certs';
            this.rpUploadDomain = cert.domain || '';
            // 滚动到上传区（顶部）
            const uploadSection = document.querySelector('[x-ref="rpCertFile"]');
            if (uploadSection) {
              const card = uploadSection.closest('.bg-gray-50');
              if (card) card.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
            this.showToast('请上传同域名的新证书（fullchain + privkey），将自动替换旧证书', 'info');
          }
          return;
        }
        this.showToast('删除失败: ' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    async downloadRpCert(cert) {
      // 导出私钥需要二次认证：后端要求 X-Confirm-Password 头里带面板口令。
      //
      // 口令走**请求头**而不是 query 参数：进 URL 的话会被 nginx access log、
      // 浏览器历史、Referer 头记下来 —— 那等于换个地方又泄露一次。
      const pw = prompt('导出「' + (cert.domain || '') + '」的证书包含私钥。\n\n请输入面板口令以确认：');
      if (pw === null) return;
      if (!pw) { this.showToast('已取消：未输入面板口令', 'error'); return; }
      this.rpUploading = true;
      try {
        const resp = await fetch('/api/reverse-proxy/certificates/' + cert.id + '/download', {
          headers: { 'X-Confirm-Password': pw },
        });
        if (!resp.ok) {
          let msg = '下载失败';
          try {
            const j = await resp.json();
            if (j && j.message) msg = j.message;
          } catch (_) {}
          throw new Error(msg);
        }
        // 从 Content-Disposition 解析文件名，回退默认
        let filename = (cert.domain || cert.id) + '.zip';
        const disp = resp.headers.get('Content-Disposition') || '';
        const m = disp.match(/filename="?([^"]+)"?/);
        if (m) filename = m[1];
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        this.showToast('证书已下载', 'success');
      } catch (e) {
        this.showToast('下载失败: ' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    async setDefaultCert(certId) {
      try {
        const data = await api.post('/api/reverse-proxy/certificates/' + certId + '/set-default');
        this.rp.settings.default_cert_id = certId;
        this.showToast((data.data && data.data.message) || '已设为默认证书', 'success');
      } catch (e) {
        this.showToast('设置失败: ' + e.message, 'error');
      }
    },

    // 手动证书的「续期」：覆盖文件、保留 cert id 与所有引用关系。
    // 这是 v0.8.3 加了证书/私钥配对校验的端点，但界面上从来没有入口 ——
    // 那个校验此前只有 curl 能触发，等于对普通用户不生效。
    rpReuploadTarget: null,
    rpReuploadCertFile: null,
    rpReuploadKeyFile: null,

    pickRpReupload(cert, kind) {
      this.rpReuploadTarget = cert;
      this.rpReuploadCertFile = null;
      this.rpReuploadKeyFile = null;
      // 由页面上的 <input type=file> 触发，用户选完立刻读回来
      this.$nextTick(() => {
        const el = document.getElementById('rp-reupload-' + kind);
        if (el) el.click();
      });
    },

    async submitRpReupload(kind, event) {
      const file = event.target.files && event.target.files[0];
      if (!file || !this.rpReuploadTarget) return;
      if (kind === 'cert') {
        this.rpReuploadCertFile = file;
        this.$nextTick(() => document.getElementById('rp-reupload-key')?.click());
        return;
      }
      const certFile = this.rpReuploadCertFile;
      const keyFile = file;
      if (!certFile) { this.showToast('请先选择证书文件', 'error'); return; }

      this.rpUploading = true;
      try {
        const fd = new FormData();
        fd.append('cert_file', certFile);
        fd.append('key_file', keyFile);
        const resp = await fetch('/api/reverse-proxy/certificates/'
          + this.rpReuploadTarget.id + '/reupload', { method: 'POST', body: fd });
        const json = await resp.json();
        if (json.success === false) throw new Error(json.message || '重新上传失败');
        syncConfigRevFromResp(resp);
        this.showToast((json.data && json.data.message) || '证书已更新', 'success');
        this.rpReuploadTarget = null;
        this.rpReuploadCertFile = null;
        await this.loadReverseProxy();
      } catch (e) {
        // 校验失败时后端会保住原文件不动，这里如实告诉用户「原证书未受影响」
        this.showToast('重新上传失败：' + e.message, 'error');
      } finally {
        this.rpUploading = false;
      }
    },

    // 反代规则生成的 nginx 配置片段预览（调试用）。
    // 配置部署失败时 nginx -t 只会说一句语法错，看不出是哪条规则生成的。
    async previewRpNginx(rule) {
      this.nginxPreview = { show: true, loading: true, name: rule.name || rule.path_prefix || rule.id, content: '', error: '' };
      try {
        const d = await api.get('/api/reverse-proxy/nginx/preview/' + rule.id);
        const data = d.data || d;
        this.nginxPreview.content = data.config_content || '';
      } catch (e) {
        this.nginxPreview.error = e.message || '预览失败';
      } finally {
        this.nginxPreview.loading = false;
      }
    },

    getRpDefaultCert() {
      if (!this.rp.settings.default_cert_id) return null;
      return this.rp.certificates.find(c => c.id == this.rp.settings.default_cert_id);
    },

    // 关闭表单。表单用 x-if 包裹，置 null 即整块卸载；原来这个方法在 app.js 里
    // 根本没有定义，点「取消」直接抛 "cancelRpEdit is not a function"。
    cancelRpEdit() {
      this.rpEditingRule = null;
    },

    // 这个函数以前**根本不存在** —— index.html 里两处 `:class="getRpCertDaysClass(...)"`
    // 一直在求值时抛 "getRpCertDaysClass is not defined"，结果是证书卡片的
    // 「剩余天数」和「状态」两行颜色一直不生效（Alpine 表达式一抛错，
    // 那个元素的 class 就整个绑不上）。
    // 和上面那个 cancelRpEdit 是同一类问题：HTML 引用了，JS 里没实现。
    getRpCertDaysClass(days) {
      if (days === undefined || days === null || days < 0) return 'text-gray-500';
      if (days <= 0) return 'text-red-600 font-semibold';
      if (days <= 15) return 'text-red-600';
      if (days <= 30) return 'text-yellow-600';
      return 'text-green-600';
    },

    getRpCertStatusText(days) {
      if (days === undefined || days === null || days < 0) return '-';
      if (days <= 0) return '🔴 已过期';
      if (days <= 15) return '🟠 即将过期';
      if (days <= 30) return '🟡 需尽快续期';
      return '🟢 有效';
    },

    async saveRpSettings() {
      this.rp.loading = true;
      try {
        await api.post('/api/reverse-proxy/settings', this.rp.settings);
        this.showToast('全局设置已保存', 'success');
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.rp.loading = false;
      }
    },

    // ===== 独立反代（免认证网关登录） =====
    async loadStandaloneProxy() {
      if (!this.sp) {
        this.sp = { rules: [], certificates: [], gateway_port: 8443, loading: false };
      }
      try {
        const resp = await api.get('/api/standalone-proxy/rules');
        const d = unwrap(resp) || {};
        this.sp.rules = Array.isArray(d.rules) ? d.rules : [];
        this.sp.certificates = Array.isArray(d.certificates) ? d.certificates : [];
        this.sp.gateway_port = parseInt(d.gateway_port, 10) || 8443;
      } catch (e) {
        this.showToast('加载独立反代失败: ' + e.message, 'error');
      }
    },

    spAccessModeLabel(mode) {
      if (mode === 'lan_only') return '仅内网';
      if (mode === 'public_direct') return '公网直放';
      return '敲门直连';
    },

    newSpRule() {
      this.spEditingRule = {
        name: '',
        listen_port: '',
        domain: '',
        ssl_enabled: true,
        cert_id: '',
        reject_direct_ip: true,
        access_mode: 'knock_required',
        target_protocol: 'http',
        target_host: '',
        target_port: '',
        websocket: true,
        client_max_body_size: '100m',
        comment: '',
        enabled: true,
      };
    },

    editSpRule(index) {
      const r = { ...this.sp.rules[index], _editIndex: index };
      r.name = r.name || '';
      r.listen_port = r.listen_port !== undefined ? r.listen_port : '';
      r.domain = r.domain || '';
      r.ssl_enabled = r.ssl_enabled !== false;
      r.cert_id = r.cert_id || '';
      r.reject_direct_ip = r.reject_direct_ip !== false;
      r.access_mode = r.access_mode || 'knock_required';
      r.target_protocol = r.target_protocol || 'http';
      r.target_host = r.target_host || '';
      r.target_port = r.target_port !== undefined ? r.target_port : '';
      r.websocket = r.websocket !== false;
      r.client_max_body_size = r.client_max_body_size || '100m';
      r.comment = r.comment || '';
      r.enabled = r.enabled !== false;
      this.spEditingRule = r;
    },

    cancelSpEdit() {
      this.spEditingRule = null;
    },

    spPortConflict(rule) {
      if (!rule) return '';
      const raw = rule.listen_port;
      const s = String(raw === undefined || raw === null ? '' : raw).trim();
      const port = /^\d+$/.test(s) ? parseInt(s, 10) : NaN;
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return '监听端口必须是 1-65535 的整数';
      }
      const spPort = parseInt(this.sp && this.sp.gateway_port, 10);
      const gwPort = parseInt(this.gw && this.gw.gateway_port, 10);
      const gatewayPort = spPort || gwPort || 8443;
      if (port === 5443) return '监听端口不能是 5443（面板 HTTPS 端口）';
      if (port === gatewayPort) return '监听端口不能是 ' + gatewayPort + '（认证网关端口）';
      if (port === 8444) return '监听端口不能是 8444（认证服务内部端口）';

      const ssl = rule.ssl_enabled !== false;
      const dom = String(rule.domain || '').trim().toLowerCase().replace(/\.$/, '');
      const rules = (this.sp && Array.isArray(this.sp.rules)) ? this.sp.rules : [];
      const others = rules.filter((r, i) => {
        if (!r || r.enabled === false) return false;
        if (rule.id && r.id && r.id === rule.id) return false;
        if (rule._editIndex !== undefined && i === rule._editIndex) return false;
        return true;
      });
      const samePort = others.filter(r => Number(r.listen_port) === port);
      if (samePort.length === 0) return '';
      const mixed = samePort.find(r => (r.ssl_enabled !== false) !== ssl);
      if (mixed) {
        return '端口 ' + port + ' 已有' + ((mixed.ssl_enabled !== false) ? 'HTTPS' : 'HTTP')
          + ' 规则，同一端口不能混用 HTTPS 与 HTTP';
      }
      if (!dom) return '端口 ' + port + ' 已有多条规则，每条都必须填写域名';
      const dup = samePort.find(
        r => String(r.domain || '').trim().toLowerCase().replace(/\.$/, '') === dom);
      if (dup) return '端口 ' + port + ' 的域名与「' + (dup.name || dup.id || '已有规则') + '」重复';
      const anyReject = samePort.some(r => r.reject_direct_ip === true)
        || rule.reject_direct_ip === true;
      if (anyReject) {
        if (rule.reject_direct_ip === true
            && samePort.some(r => !String(r.domain || '').trim())) {
          return '端口 ' + port + ' 开启了禁 IP 直连，该端口所有规则都必须填写域名';
        }
      }
      return '';
    },

    spRuleError(rule) {
      if (!rule) return '';
      if (!String(rule.name || '').trim()) return '请填写规则名称';
      const dom = String(rule.domain || '').trim().toLowerCase().replace(/\.$/, '');
      if (dom) {
        if (dom.includes('://') || dom.includes('/') || dom.includes(':')) {
          return '域名只填主机名，不要带协议、端口或路径';
        }
        if (dom.includes('*')) return '域名不能包含通配符 *';
        if (dom.includes('_')) return '域名不能包含下划线';
        if (dom === 'localhost' || dom.endsWith('.localhost')) return '域名不能是 localhost';
        if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(dom)) {
          return '域名格式不对，例如 emby.example.com';
        }
        const tld = dom.split('.').pop();
        if (/^\d+$/.test(tld)) return '域名末段不能是纯数字';
      }
      if (rule.reject_direct_ip === true) {
        if (rule.ssl_enabled === false) return '开启禁 IP 直连时必须启用 HTTPS';
        if (!dom) return '开启禁 IP 直连时必须填写访问域名';
      }
      const host = String(rule.target_host || '').trim();
      if (!host) return '请填写目标主机';
      if (/\s/.test(host)) return '目标主机不能包含空格';
      const tpRaw = String(rule.target_port === undefined || rule.target_port === null ? '' : rule.target_port).trim();
      const tp = /^\d+$/.test(tpRaw) ? parseInt(tpRaw, 10) : NaN;
      if (!Number.isInteger(tp) || tp < 1 || tp > 65535) {
        return '目标端口必须是 1-65535 的整数';
      }
      const bm = String(rule.client_max_body_size || '').trim();
      if (bm && !/^\d+[kKmMgG]?$/.test(bm)) {
        return '请求体上限格式不对，例如 100m、512M、1G';
      }
      return '';
    },

    spRuleFormValid() {
      const r = this.spEditingRule;
      if (!r) return false;
      if (this.spPortConflict(r)) return false;
      if (this.spRuleError(r)) return false;
      return true;
    },

    async saveSpRule() {
      const editing = this.spEditingRule;
      if (!editing || !this.spRuleFormValid()) {
        this.showToast(this.spPortConflict(editing) || this.spRuleError(editing) || '请检查表单', 'error');
        return;
      }
      if (!this.sp) {
        this.sp = { rules: [], certificates: [], gateway_port: 8443, loading: false };
      }
      const rule = { ...editing };
      const idx = rule._editIndex;
      delete rule._editIndex;
      delete rule.access_url;
      rule.listen_port = parseInt(rule.listen_port, 10);
      rule.target_port = parseInt(rule.target_port, 10);
      rule.domain = String(rule.domain || '').trim().toLowerCase().replace(/\.$/, '');
      rule.target_host = String(rule.target_host || '').trim();
      rule.enabled = rule.enabled !== false;
      rule.ssl_enabled = rule.ssl_enabled !== false;
      rule.reject_direct_ip = rule.reject_direct_ip === true;
      rule.websocket = rule.websocket !== false;
      this.sp.loading = true;
      try {
        if (idx !== undefined && this.sp.rules[idx] && this.sp.rules[idx].id) {
          const resp = await api.put('/api/standalone-proxy/rules/' + this.sp.rules[idx].id, rule);
          const d = unwrap(resp) || {};
          this.showToast(d.message || '独立反代规则已更新', 'success');
        } else {
          const resp = await api.post('/api/standalone-proxy/rules', rule);
          const d = unwrap(resp) || {};
          this.showToast(d.message || '独立反代规则已创建', 'success');
        }
        this.spEditingRule = null;
        await this.loadStandaloneProxy();
      } catch (e) {
        this.showToast('保存失败: ' + e.message, 'error');
      } finally {
        this.sp.loading = false;
      }
    },

    async deleteSpRule(rule) {
      if (!rule || !rule.id) {
        this.showToast('规则尚未保存', 'error');
        return;
      }
      if (!confirm('确定删除独立反代规则「' + (rule.name || rule.id) + '」？')) return;
      this.sp.loading = true;
      try {
        const resp = await api.delete('/api/standalone-proxy/rules/' + rule.id);
        const d = unwrap(resp) || {};
        this.showToast(d.message || '独立反代规则已删除', 'success');
        await this.loadStandaloneProxy();
      } catch (e) {
        this.showToast('删除失败: ' + e.message, 'error');
      } finally {
        this.sp.loading = false;
      }
    },

    async toggleSpRule(rule) {
      if (!rule || !rule.id) return;
      const next = rule.enabled === false;
      this.sp.loading = true;
      try {
        const resp = await api.post(
          '/api/standalone-proxy/rules/' + rule.id + '/toggle', { enabled: next });
        const d = unwrap(resp) || {};
        this.showToast(d.message || (next ? '独立反代规则已启用' : '独立反代规则已停用'), 'success');
        await this.loadStandaloneProxy();
      } catch (e) {
        this.showToast('启停失败: ' + e.message, 'error');
      } finally {
        this.sp.loading = false;
      }
    },

  };
}

// 解包后端的 data 信封。
//
// 为什么需要它（第十七节）
// ----------------------
// 后端的返回结构分两种，**逐端点不一致**：
//     信封式  {"success": true, "data": {"presets": [...]}}
//     平铺式  {"success": true, "presets": [...]}
//
// 而 api.request 只剥掉**顶层**的 success/message，data 信封原样留在返回值里。
// 于是前端必须知道每个端点是哪一种：
//     信封式 → x.data.presets
//     平铺式 → x.presets
//
// 写错一层的**后果不是报错**，而是 undefined 被 `|| []` 兜成空值 ——
// 页面上安静地显示「暂无预设」，而数据其实好好地躺在后端。
// 第十七节真机复现过：用户加了预设、toast 也提示「预设已添加」，列表永远空。
//
// unwrap 对两种形状**都**对：有 data 信封就钻进去，没有就原样返回。
// ⚠️ 不要在 api.request 里全局拍平 —— 现在有 5 处（:1537/:1564/:1655/:1977/:2041）
// 正确地写着 `x.data.y`，全局拍平会把它们弄坏。
//
// 契约由 tests/test_api_contract.py 把关：后端每个 (路由,方法) 的返回形状，
// 与前端每个调用点实际取的字段逐一对账，对不上就红。
const unwrap = (r) => {
  if (r && typeof r === 'object' && r.data !== undefined && r.data !== null
      && typeof r.data === 'object') {
    return r.data;
  }
  return r || {};
};

const api = {
  async request(url, options = {}) {
    let resp;
    try {
      resp = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...options });
    } catch (e) {
      const err = new Error('网络请求失败: ' + (e.message || e));
      throw err;
    }
    // 成功写盘响应会带 X-Config-Rev，自动派发事件同步版本号
    syncConfigRevFromResp(resp);

    // 401 未登录：派发全局事件，前端 Alpine 监听后跳登录页
    if (resp.status === 401) {
      let body = null;
      try { body = await resp.json(); } catch (_) {}
      window.dispatchEvent(new CustomEvent('auth-expired', { detail: { url } }));
      const err = new Error((body && body.message) || '未登录');
      err.code = (body && body.code) || 'AUTH_REQUIRED';
      err.data = body;
      err.status = 401;
      throw err;
    }

    // 429 限流：提示用户等待
    if (resp.status === 429) {
      let body = null;
      try { body = await resp.json(); } catch (_) {}
      const retryAfter = resp.headers.get('Retry-After') || '?';
      const err = new Error((body && body.message) || `操作过于频繁，请 ${retryAfter} 秒后再试`);
      err.code = (body && body.code) || 'RATE_LIMITED';
      err.retryAfter = parseInt(retryAfter, 10) || 0;
      throw err;
    }

    const json = await resp.json();
    if (json.success === false) {
      const err = new Error(json.message || '请求失败');
      err.code = json.code;
      err.data = json;
      throw err;
    }
    const { success, message, ...data } = json;
    return data;
  },
  get(url) { return this.request(url); },
  post(url, body) { return this.request(url, { method: 'POST', body: JSON.stringify(body) }); },
  put(url, body) { return this.request(url, { method: 'PUT', body: JSON.stringify(body) }); },
  delete(url) { return this.request(url, { method: 'DELETE' }); }
};

// ============================================================
// x-cloak 兜底清除
// ============================================================
// Alpine 3 自带 x-cloak 指令（alpine.js 里 d("cloak", ...removeAttribute("cloak"))），
// 配合 styles.css 的 [x-cloak]{display:none!important} 用来防首屏闪烁。
// 但 3.15.8 实测：该指令没有真的把 x-cloak 属性摘掉，元素上属性一直在。
// 后果很严重 —— 那条 !important 会把带 x-cloak 的元素永久钉死：
//   登录遮罩 <div x-show="!auth.authenticated && !auth.checking" x-cloak>
// 在未登录时表达式为 true、x-show 也没错，却因为 x-cloak 残留而一直 display:none，
// 用户既看不到登录框、又处于未认证态（接口全部 401）—— 页面直接死锁。
//
// 这里在 Alpine 初始化完成后统一清一遍。alpine:initialized 是 Alpine 3 自身保证
// 会派发的事件；再挂一个 load 兜底，防止个别环境下该事件没派发。
const _stripCloak = () => {
  document.querySelectorAll('[x-cloak]').forEach((el) => el.removeAttribute('x-cloak'));
};
document.addEventListener('alpine:initialized', _stripCloak);
window.addEventListener('load', _stripCloak);
