/* WireGuard VPN 前端测试。
 *
 * 运行: node tests/test_wg_frontend.js
 *
 * 覆盖：
 *   · 页面上没有 x-html，没有外部 CDN（二维码必须走纯离线 data URI 的 img）
 *   · 防火墙状态页包含「当前连接」与「WireGuard VPN 在线设备」，
 *     「当前连接」已从系统信息页迁走
 *   · wg-vpn 页的关键控件、双平台可见、导航顺序、init/loadAllData 加载
 *   · 真跑 WG 方法：配置/状态加载、保存、添加设备、启停/删除、二维码弹窗与清空
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.dirname(__dirname);
const APP_JS = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(ROOT, 'frontend', 'index.html'), 'utf8');

const PASS = [], FAIL = [];
const check = (name, ok, detail = '') => {
  (ok ? PASS : FAIL).push(name);
  console.log((ok ? '  [PASS] ' : '  [FAIL] ') + name + (detail ? '  -- ' + detail : ''));
};
const sec = (t) => console.log('\n=== ' + t + ' ===');

function extractMethod(src, name, prefix) {
  const pat = prefix || ('(?:async\\s+)?' + name + '\\s*\\([^)]*\\)\\s*\\{');
  const re = new RegExp(pat);
  const m = re.exec(src);
  if (!m) return null;
  let i = m.index + m[0].length;
  const start = i;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const c = src[i];
    if (c === "'" || c === '"' || c === '`') {
      const quote = c;
      i++;
      while (i < src.length && src[i] !== quote) {
        if (src[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (c === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') depth--;
    i++;
  }
  return src.slice(start, i - 1);
}

function stripComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

function defaultUnwrap(r) {
  if (r && typeof r === 'object' && r.data !== undefined && r.data !== null
      && typeof r.data === 'object') {
    return r.data;
  }
  return r || {};
}

function defaultWg() {
  return {
    loading: false, loaded: false, saving: false, adding: false,
    error: '', message: '', warning: '',
    enabled: false, interface: 'wg0', port: 51820,
    address: '10.66.0.1/24', endpoint: '', mtu: 1420, dns: '',
    access_mode: 'direct', allow_panel: true,
    uiMode: 'unconfigured', wizardStep: 1, editSnapshot: null,
    peers: [], keys_set: false, server_public_key: '',
    env: { platform: '', wg_installed: false, ip_installed: false, ready: false, install_hint: '' },
    suggested_endpoint: '',
    status: {
      loaded: false, enabled: false, running: false, interface: 'wg0', port: 51820,
      peers: [], online_count: 0, peer_count: 0, error: '',
    },
    newPeer: { name: '', allowed_mode: 'lan' },
    qrModal: {
      show: false, loading: false, error: '', peer_id: '', peer_name: '',
      client_conf: '', qr_data_uri: '',
    },
  };
}

function makeState(overrides = {}) {
  const scrap = [];
  const st = {
    wg: defaultWg(),
    config: {}, rp: { rules: [], certificates: [], settings: {} },
    aliyun: {}, ddns: { services: [] }, networkConfig: {}, knockNotify: {},
    pwModal: {},
    showToast(message, type) { scrap.push({ message, type }); },
    toasts: scrap,
    loadWgStatusCalls: 0,
    async loadWgStatus() { this.loadWgStatusCalls++; },
  };
  if (overrides.wg) st.wg = Object.assign(defaultWg(), overrides.wg);
  if (overrides.toasts) st.toasts = overrides.toasts;
  bindMethod(st, 'isWgConfigured');
  return st;
}

function bindMethod(st, name, env = {}) {
  const re = new RegExp('(async\\s+)?' + name + '\\s*\\(([^)]*)\\)\\s*\\{');
  const m = re.exec(APP_JS);
  if (!m) return false;
  const isAsync = !!m[1];
  const body = extractMethod(APP_JS, name);
  const params = m[2];
  const factory = new Function(
    'api', 'unwrap', 'confirm', 'navigator', 'document', 'URL', 'Blob',
    'return (' + (isAsync ? 'async ' : '') + 'function(' + params + ') {' + body + '});'
  );
  const inner = factory(
    env.api || {}, env.unwrap || defaultUnwrap,
    env.confirm || (() => true), env.navigator || {},
    env.document || {}, env.URL || {}, env.Blob || function () {}
  );
  st[name] = function (...args) { return inner.apply(this, args); };
  return true;
}

function runner(name, env = {}) {
  const re = new RegExp('(?:async\\s+)?' + name + '\\s*\\(([^)]*)\\)\\s*\\{');
  const m = re.exec(APP_JS);
  if (!m) return null;
  const params = m[1];
  const body = extractMethod(APP_JS, name);
  if (body === null) return null;
  const factory = new Function(
    'api', 'unwrap', 'confirm', 'navigator', 'document', 'URL', 'Blob',
    'return (async function(' + params + ') {' + body + '});'
  );
  return factory(
    env.api || {},
    env.unwrap || defaultUnwrap,
    env.confirm || (() => true),
    env.navigator || {},
    env.document || {},
    env.URL || {},
    env.Blob || function () {}
  );
}

(async () => {
  console.log('='.repeat(70));
  console.log('WireGuard VPN 前端测试');
  console.log('='.repeat(70));

  sec('1. 二维码必须纯离线：无 x-html、无外部 CDN');
  check('index.html 不使用 x-html', !/\sx-html[=\s]/.test(INDEX_HTML));
  check('index.html 的脚本不引用外部地址',
    !/<script\b[^>]*\bsrc=["']https?:\/\//i.test(INDEX_HTML));
  check('index.html 的样式不引用外部地址',
    !/<link\b[^>]*\bhref=["']https?:\/\//i.test(INDEX_HTML));
  check('index.html 不含常见 CDN 域名',
    !/(unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com)/i.test(INDEX_HTML));
  check('二维码弹窗使用 img 渲染 data URI',
    /<img\s+:src="wg\.qrModal\.qr_data_uri"\s+alt="WireGuard 二维码"/.test(INDEX_HTML));
  check('配置 textarea 只读且关闭自动补全/拼写检查',
    /<textarea\s+readonly\s+x-model="wg\.qrModal\.client_conf"/.test(INDEX_HTML)
    && /autocomplete="off"\s+spellcheck="false"\s+autocapitalize="off"/.test(INDEX_HTML));
  check('弹窗包含复制、下载、关闭三个动作',
    INDEX_HTML.includes('@click="copyWgClientConf()"')
    && INDEX_HTML.includes('@click="downloadWgClientConf()"')
    && INDEX_HTML.includes('@click="closeWgQrModal()"'));

  sec('2. 防火墙状态页整合「当前连接」与「WireGuard VPN 在线设备」');
  const firewallStart = INDEX_HTML.indexOf("x-show=\"currentNav === 'firewall-status'");
  const systemStart = INDEX_HTML.indexOf("x-show=\"currentNav === 'system-info'");
  const networkStart = INDEX_HTML.indexOf("x-show=\"currentNav === 'network'");
  check('能定位 firewall-status / system-info 页面', firewallStart > 0 && systemStart > 0 && networkStart > 0);
  const firewallHtml = INDEX_HTML.slice(firewallStart, INDEX_HTML.indexOf('<!-- ========== 名单管理', firewallStart));
  const systemHtml = INDEX_HTML.slice(systemStart, networkStart);
  check('「当前连接（已建立的对端地址）」在 firewall-status 页内',
    firewallHtml.includes('当前连接（已建立的对端地址）'));
  check('「当前连接」已从 system-info 页移走',
    !systemHtml.includes('当前连接（已建立的对端地址）') && !systemHtml.includes('当前活跃连接（已建立的对端）'));
  check('当前连接卡片带「刷新连接」按钮（调用 loadDeviceInfo）',
    /刷新连接/.test(firewallHtml) && /@click="loadDeviceInfo\(\)"/.test(firewallHtml));
  check('当前连接卡片渲染 deviceInfo.data.connections',
    firewallHtml.includes('deviceInfo.data.connections'));
  check('防火墙状态页有「WireGuard VPN 在线设备」卡片',
    firewallHtml.includes('WireGuard VPN 在线设备'));
  check('WG 卡片未启用时显示提示与前往配置按钮',
    firewallHtml.includes('WireGuard VPN 未启用')
    && /currentNav = 'wg-vpn';\s*loadWgConfig\(\)/.test(firewallHtml));
  check('WG 卡片展示接口/端口/在线数/总数与刷新按钮',
    firewallHtml.includes('wg.status.interface')
    && firewallHtml.includes('wg.status.port')
    && firewallHtml.includes('wg.status.online_count')
    && firewallHtml.includes('wg.status.peer_count')
    && firewallHtml.includes('@click="loadWgStatus()"'));
  check('WG 状态表使用稳定 key peer.id 并展示握手/流量',
    /x-for="peer in \(wg\.status\.peers \|\| \[\]\)"\s+:key="peer\.id"/.test(firewallHtml)
    && firewallHtml.includes('wgAgoText(peer.last_handshake_ago)')
    && firewallHtml.includes('wgBytesText(peer.rx_bytes)')
    && firewallHtml.includes('wgBytesText(peer.tx_bytes)')
    && firewallHtml.includes('peer.endpoint'));

  sec('3. wg-vpn 页结构与双平台可见');
  const wgPageStart = INDEX_HTML.indexOf("x-show=\"currentNav === 'wg-vpn'");
  check('存在 wg-vpn 页面', wgPageStart > 0);
  const wgHtml = INDEX_HTML.slice(wgPageStart, INDEX_HTML.indexOf('<!-- ========== 名单管理', wgPageStart));
  check('wg-vpn 页面不带 openwrtOnly 限制', wgPageStart > 0 && !/openwrtOnly/.test(wgHtml));
  check('环境提示横幅在缺少 wg 时展示 install_hint',
    wgHtml.includes('!wg.env.wg_installed') && wgHtml.includes('wg.env.install_hint'));
  check('服务端配置包含启用开关、公网地址、UDP 端口',
    wgHtml.includes('wg.enabled = !wg.enabled')
    && wgHtml.includes('x-model="wg.endpoint"')
    && wgHtml.includes('x-model.number="wg.port"'));
  check('公网地址旁有「填入 DDNS 域名」按钮',
    wgHtml.includes('wg.suggested_endpoint && !wg.endpoint')
    && wgHtml.includes('@click="applySuggestedWgEndpoint()"'));
  check('入站放行方式提供 direct 与 knock_required',
    wgHtml.includes('value="direct"') && wgHtml.includes('value="knock_required"')
    && wgHtml.includes('x-model="wg.access_mode"'));
  check('allow_panel 开关存在', wgHtml.includes('wg.allow_panel = !wg.allow_panel'));
  check('高级选项默认收起并包含 address/interface/mtu/dns',
    /<details\b/.test(wgHtml) && !/<details\b[^>]*\bopen\b/.test(wgHtml)
    && wgHtml.includes('x-model="wg.address"')
    && wgHtml.includes('x-model="wg.interface"')
    && wgHtml.includes('x-model.number="wg.mtu"')
    && wgHtml.includes('x-model="wg.dns"'));
  check('向导保存按钮与「到防火墙规则页应用规则」提示存在',
    wgHtml.includes('@click="saveWgWizardStep1(true)"')
    && wgHtml.includes('@click="saveWgWizardStep1(false)"')
    && wgHtml.includes('保存并进入下一步：添加设备')
    && wgHtml.includes('保存修改并返回概览')
    && wgHtml.includes('保存并继续添加设备')
    && wgHtml.includes('请到防火墙规则页点击应用规则使其生效'));
  check('WG 未配置引导态含两步说明与开始配置按钮',
    wgHtml.includes("wg.uiMode === 'unconfigured'")
    && wgHtml.includes('@click="startWgWizard()"')
    && wgHtml.includes('开始配置 WireGuard')
    && wgHtml.includes('步骤 1：填写服务端参数并启用')
    && wgHtml.includes('步骤 2：添加客户端设备并扫码导入'));
  check('WG 向导态含两步进度条、取消与步骤切换',
    wgHtml.includes("wg.uiMode === 'wizard'")
    && wgHtml.includes('步骤 1：服务端参数')
    && wgHtml.includes('步骤 2：添加客户端设备')
    && wgHtml.includes('@click="cancelWgWizard()"')
    && wgHtml.includes('@click="finishWgWizard()"')
    && wgHtml.includes('上一步：修改服务端'));
  check('WG 已配置只读概览态无表单控件且保留修改配置按钮',
    wgHtml.includes("wg.uiMode === 'summary'")
    && wgHtml.includes('@click="editWgConfig()"')
    && wgHtml.includes('修改配置')
    && wgHtml.includes("wg.status.running ? '运行中'")
    && wgHtml.includes("wg.enabled ? '已启用' : '已停用'")
    && wgHtml.includes('允许直连 5443 管理面板')
    && wgHtml.includes('接口与虚拟网段'));
  check('设备表单只有备注名与访问模式，并有添加按钮',
    wgHtml.includes('x-model="wg.newPeer.name"')
    && wgHtml.includes('x-model="wg.newPeer.allowed_mode"')
    && wgHtml.includes('value="lan"') && wgHtml.includes('value="all"')
    && wgHtml.includes('@click="addWgPeer()"'));
  check('设备列表 x-for 使用 :key="peer.id"',
    /<template x-for="peer in wg\.peers" :key="peer\.id">/.test(wgHtml));
  check('设备行包含启停、配置/二维码、删除动作',
    wgHtml.includes('@click="toggleWgPeer(peer)"')
    && wgHtml.includes('@click="openWgPeerQr(peer)"')
    && wgHtml.includes('@click="deleteWgPeer(peer)"'));

  sec('4. 导航、登录加载与锚点');
  const wgLine = APP_JS.split('\n').find(l => l.includes("{ id: 'wg-vpn'"));
  check('navItems 包含 wg-vpn、属远程接入组且不加 openwrtOnly',
    !!wgLine && /label: 'WireGuard VPN'/.test(wgLine)
    && /group: '远程接入'/.test(wgLine) && !/openwrtOnly/.test(wgLine));
  const knockPos = APP_JS.indexOf("{ id: 'knock'");
  const wgPos = APP_JS.indexOf("{ id: 'wg-vpn'");
  const rpPos = APP_JS.indexOf("{ id: 'reverse-proxy'");
  check('wg-vpn 位于远程接入组内 knock 之后、对外服务 reverse-proxy 之前',
    knockPos > 0 && wgPos > knockPos && rpPos > wgPos);
  const navIds = [...APP_JS.matchAll(/\{\s*id:\s*'([^']+)',\s*label:\s*'([^']+)'/g)].map(m => m[1]);
  check('导航前两项仍为 firewall-status / system-info',
    navIds[0] === 'firewall-status' && navIds[1] === 'system-info',
    '实际=' + navIds.slice(0, 2).join(','));
  check('侧边栏点击 wg-vpn 时调用 loadWgConfig',
    /if \(item\.id === 'wg-vpn'\) loadWgConfig\(\);/.test(INDEX_HTML));
  check('init 原有四行调用锚点保持原样',
    APP_JS.includes('      await this.loadFirewallStatus();\n      await this.loadConfig();\n      await this.loadSpaConfig();\n      await this.loadNetworkConfig();'));
  const initBody = extractMethod(APP_JS, 'init');
  const cleanInit = stripComments(initBody || '');
  check('init() 中 loadFirewallStatus 仍排在 loadConfig 前',
    cleanInit.indexOf('loadFirewallStatus') !== -1 && cleanInit.indexOf('loadFirewallStatus') < cleanInit.indexOf('loadConfig'));
  check('init() 加载 deviceInfo 与 WG 状态',
    cleanInit.includes('loadDeviceInfo') && cleanInit.includes('loadWgConfig') && cleanInit.includes('loadWgStatus'));
  const allBody = stripComments(extractMethod(APP_JS, 'loadAllData') || '');
  check('loadAllData() 中 loadFirewallStatus 仍排在 loadConfig 前',
    allBody.indexOf('loadFirewallStatus') !== -1 && allBody.indexOf('loadFirewallStatus') < allBody.indexOf('loadConfig'));
  check('loadAllData() 也加载 deviceInfo 与 WG 状态',
    allBody.includes('loadDeviceInfo') && allBody.includes('loadWgConfig') && allBody.includes('loadWgStatus'));

  sec('5. 真跑：loadWgConfig 成功/失败');
  const envConfig = {
    enabled: true, interface: 'wg0', port: 51820, address: '10.66.0.1/24',
    endpoint: 'vpn.example.com', mtu: 1420, dns: '1.1.1.1',
    access_mode: 'knock_required', allow_panel: false,
    peers: [{ id: 'p1', name: '手机', address: '10.66.0.2/32', allowed_mode: 'lan', enabled: true }],
    keys_set: true, server_public_key: 'SERVERPUB',
    env: { platform: 'linux_server', wg_installed: false, ip_installed: true, ready: false, install_hint: 'apt install -y wireguard-tools' },
    suggested_endpoint: 'vpn.example.com:51820',
    runtime: {
      running: true, interface: 'wg0',
      peers: [{ id: 'p1', name: '手机', online: true, last_handshake_ago: 12, rx_bytes: 2048, tx_bytes: 1258291, endpoint: '1.2.3.4:51820' }],
      online_count: 1, peer_count: 1, error: '',
    },
  };
  let st = makeState();
  let fn = runner('loadWgConfig', { api: { get: async () => ({ data: envConfig }) } });
  check('能抽出 loadWgConfig 方法体', typeof fn === 'function');
  await fn.call(st);
  check('loadWgConfig 解析主配置字段',
    st.wg.enabled === true && st.wg.interface === 'wg0' && st.wg.port === 51820
    && st.wg.endpoint === 'vpn.example.com' && st.wg.mtu === 1420 && st.wg.dns === '1.1.1.1'
    && st.wg.access_mode === 'knock_required' && st.wg.allow_panel === false
    && st.wg.keys_set === true && st.wg.server_public_key === 'SERVERPUB');
  check('loadWgConfig 解析 peers / env / suggested_endpoint',
    st.wg.peers.length === 1 && st.wg.peers[0].id === 'p1'
    && st.wg.env.wg_installed === false
    && st.wg.env.install_hint.includes('apt install')
    && st.wg.suggested_endpoint === 'vpn.example.com:51820');
  check('loadWgConfig 同步 runtime 到 wg.status',
    st.wg.status.loaded === true && st.wg.status.running === true
    && st.wg.status.enabled === true && st.wg.status.peers[0].online === true
    && st.wg.status.online_count === 1 && st.wg.status.peer_count === 1
    && st.wg.status.port === 51820);
  check('loadWgConfig 完成后 loaded=true、loading=false 且已配置进入 summary',
    st.wg.loaded === true && st.wg.loading === false && st.wg.uiMode === 'summary');

  st = makeState();
  fn = runner('loadWgConfig', {
    api: { get: async () => ({ data: {
      enabled: false, interface: 'wg0', port: 51820, address: '10.66.0.1/24',
      endpoint: '', mtu: 1420, dns: '', access_mode: 'direct',
      allow_panel: true, peers: [], keys_set: false,
      env: {}, suggested_endpoint: '', runtime: {},
    } }) },
  });
  await fn.call(st);
  check('loadWgConfig 未配置时进入 unconfigured',
    st.wg.uiMode === 'unconfigured' && st.wg.wizardStep === 1);

  st = makeState({ wg: { uiMode: 'wizard', wizardStep: 2, editSnapshot: { port: 51820 } } });
  st.wg.port = 37980;
  fn = runner('loadWgConfig', {
    api: { get: async () => ({ data: {
      enabled: true, interface: 'wg0', port: 51820, address: '10.66.0.1/24',
      endpoint: 'vpn.example.com', mtu: 1420, dns: '', access_mode: 'direct',
      allow_panel: true, peers: [], keys_set: true,
      env: {}, suggested_endpoint: '', runtime: {},
    } }) },
  });
  await fn.call(st);
  check('loadWgConfig 刷新时不把向导态踢回 summary',
    st.wg.uiMode === 'wizard' && st.wg.wizardStep === 2);

  st = makeState();
  fn = runner('loadWgConfig', { api: { get: async () => { throw new Error('后端 500'); } } });
  await fn.call(st);
  check('loadWgConfig 失败时记录 error 并复位 loading',
    st.wg.error === '后端 500' && st.wg.loading === false && st.wg.loaded === false);

  sec('6. 真跑：loadWgStatus 在线设备');
  st = makeState();
  fn = runner('loadWgStatus', {
    api: {
      get: async () => ({
        data: {
          running: true, enabled: true, interface: 'wg0',
          peers: [
            { id: 'p1', name: '手机', address: '10.66.0.2/32', online: true,
              last_handshake_ago: 12, rx_bytes: 2048, tx_bytes: 1258291, endpoint: '1.2.3.4:51820' },
            { id: 'p2', name: '平板', address: '10.66.0.3/32', online: false,
              last_handshake_ago: null, rx_bytes: 0, tx_bytes: 0, endpoint: '' },
          ],
          online_count: 1, peer_count: 2, error: '',
        },
      }),
    },
  });
  await fn.call(st);
  check('loadWgStatus 写入在线设备列表与计数',
    st.wg.status.loaded === true && st.wg.status.enabled === true && st.wg.status.running === true
    && st.wg.status.peers.length === 2 && st.wg.status.peers[0].online === true
    && st.wg.status.online_count === 1 && st.wg.status.peer_count === 2
    && st.wg.status.peers[0].endpoint === '1.2.3.4:51820');
  st = makeState();
  fn = runner('loadWgStatus', { api: { get: async () => { throw new Error('无响应'); } } });
  await fn.call(st);
  check('loadWgStatus 失败时记录 error 并保持 loaded',
    st.wg.status.error === '无响应' && st.wg.status.loaded === true);

  sec('7. 真跑：saveWgConfig / applySuggestedWgEndpoint');
  st = makeState();
  st.wg.enabled = true;
  st.wg.endpoint = 'vpn.example.com';
  st.wg.suggested_endpoint = 'vpn.example.com:51820';
  st.wg.access_mode = 'knock_required';
  st.wg.allow_panel = false;
  let posted = null;
  fn = runner('saveWgConfig', {
    api: {
      post: async (url, body) => {
        posted = { url, body };
        return { data: { enabled: true, keys_set: true, server_public_key: 'PUB', warning: '缺少 wg 工具', suggested_endpoint: '' } };
      },
    },
  });
  await fn.call(st);
  check('saveWgConfig 提交完整配置载荷',
    posted && posted.url === '/api/wg/config' && posted.body.enabled === true
    && posted.body.endpoint === 'vpn.example.com' && posted.body.port === 51820
    && posted.body.access_mode === 'knock_required' && posted.body.allow_panel === false
    && posted.body.mtu === 1420 && posted.body.interface === 'wg0');
  check('saveWgConfig 展示 warning 并刷新状态',
    st.wg.warning === '缺少 wg 工具' && st.wg.message === '缺少 wg 工具'
    && st.wg.saving === false && st.loadWgStatusCalls === 1);
  st = makeState();
  st.wg.suggested_endpoint = 'vpn.example.com:51820';
  fn = runner('applySuggestedWgEndpoint');
  await fn.call(st);
  check('applySuggestedWgEndpoint 填入推荐 Endpoint',
    st.wg.endpoint === 'vpn.example.com:51820');

  sec('8. 真跑：addWgPeer 添加设备并打开二维码弹窗');
  st = makeState();
  st.wg.newPeer.name = '  我的手机  ';
  st.wg.newPeer.allowed_mode = 'all';
  let postPayload = null;
  fn = runner('addWgPeer', {
    api: {
      post: async (url, body) => {
        postPayload = { url, body };
        return {
          data: {
            peer: { id: 'p2', name: '我的手机', address: '10.66.0.3/32', allowed_mode: 'all', enabled: true },
            client_conf: '[Interface]\nPrivateKey = SECRET\n',
            qr_data_uri: 'data:image/svg+xml;base64,QUJD',
            applied: true, warning: '',
          },
        };
      },
    },
  });
  await fn.call(st);
  check('addWgPeer 提交备注名与访问模式',
    postPayload && postPayload.url === '/api/wg/peers'
    && postPayload.body.name === '我的手机' && postPayload.body.allowed_mode === 'all');
  check('addWgPeer 把新设备追加到列表并清空输入框',
    st.wg.peers.length === 1 && st.wg.peers[0].id === 'p2' && st.wg.newPeer.name === '');
  check('addWgPeer 打开二维码弹窗并写入配置与 data URI',
    st.wg.qrModal.show === true && st.wg.qrModal.peer_id === 'p2'
    && st.wg.qrModal.peer_name === '我的手机'
    && st.wg.qrModal.client_conf.includes('PrivateKey')
    && st.wg.qrModal.qr_data_uri === 'data:image/svg+xml;base64,QUJD');
  check('addWgPeer 刷新状态并复位 adding',
    st.wg.adding === false && st.loadWgStatusCalls === 1);

  st = makeState();
  st.wg.newPeer.name = '   ';
  let postCalled = 0;
  fn = runner('addWgPeer', { api: { post: async () => { postCalled++; return { data: {} }; } } });
  await fn.call(st);
  check('addWgPeer 空备注名被拦下（不发请求）', postCalled === 0 && st.wg.adding === false);

  sec('9. 真跑：openWgPeerQr / closeWgQrModal / clearSensitiveState');
  st = makeState();
  fn = runner('openWgPeerQr', {
    api: {
      get: async () => ({
        data: {
          peer: { id: 'p1', name: '手机' },
          client_conf: '[Interface]\nAddress = 10.66.0.2/32\n',
          qr_data_uri: 'data:image/svg+xml;base64,WFla',
        },
      }),
    },
  });
  await fn.call(st, { id: 'p1', name: '手机' });
  check('openWgPeerQr 拉取并填充二维码弹窗',
    st.wg.qrModal.show === true && st.wg.qrModal.loading === false
    && st.wg.qrModal.error === '' && st.wg.qrModal.peer_id === 'p1'
    && st.wg.qrModal.client_conf.includes('Address = 10.66.0.2/32')
    && st.wg.qrModal.qr_data_uri === 'data:image/svg+xml;base64,WFla');
  fn = runner('closeWgQrModal');
  await fn.call(st);
  check('closeWgQrModal 关闭弹窗并清空明文配置',
    st.wg.qrModal.show === false && st.wg.qrModal.client_conf === ''
    && st.wg.qrModal.qr_data_uri === '' && st.wg.qrModal.peer_id === '');
  st = makeState({
    wg: {
      qrModal: {
        show: true, loading: false, error: '',
        peer_id: 'p1', peer_name: '手机',
        client_conf: 'PRIVATE-KEY-PLAINTEXT', qr_data_uri: 'data:image/svg+xml;base64,QQ==',
      },
    },
  });
  fn = runner('clearSensitiveState');
  await fn.call(st);
  check('clearSensitiveState 清空 wg.qrModal 明文',
    st.wg.qrModal.show === false && st.wg.qrModal.client_conf === ''
    && st.wg.qrModal.qr_data_uri === '');

  sec('10. 真跑：toggleWgPeer / deleteWgPeer 二次确认');
  st = makeState({ wg: { peers: [{ id: 'p1', name: '手机', enabled: true }] } });
  let putReq = null;
  fn = runner('toggleWgPeer', {
    api: {
      put: async (url, body) => {
        putReq = { url, body };
        return { data: { peer: { id: 'p1', name: '手机', enabled: false }, warning: '' } };
      },
    },
  });
  await fn.call(st, { id: 'p1', name: '手机', enabled: true });
  check('toggleWgPeer 发送 PUT 并更新本地启用状态',
    putReq && putReq.url === '/api/wg/peers/p1' && putReq.body.enabled === false
    && st.wg.peers[0].enabled === false);

  st = makeState({ wg: { peers: [{ id: 'p1', name: '手机', enabled: true }] } });
  // confirm 由 runner 注入：取消分支不发请求
  let delCalledFalse = 0;
  const fnNo = runner('deleteWgPeer', {
    confirm: () => false,
    api: { delete: async () => { delCalledFalse++; return { data: {} }; } },
  });
  await fnNo.call(st, { id: 'p1', name: '手机', enabled: true });
  check('deleteWgPeer 取消确认时不发请求',
    delCalledFalse === 0 && st.wg.peers.length === 1);

  st = makeState({ wg: { peers: [{ id: 'p1', name: '手机', enabled: true }] } });
  fn = runner('deleteWgPeer', {
    confirm: () => true,
    api: { delete: async () => ({ data: { removed: 'p1', warning: '', secret_cleared: true } }) },
  });
  await fn.call(st, { id: 'p1', name: '手机', enabled: true });
  check('deleteWgPeer 删除设备并刷新状态',
    st.wg.peers.length === 0 && st.loadWgStatusCalls === 1 && st.wg.error === '');

  sec('11. 真跑：格式化与复制');
  fn = runner('wgAgoText');
  const agoNull = await fn.call({}, null);
  const ago12 = await fn.call({}, 12);
  const ago120 = await fn.call({}, 120);
  const ago7200 = await fn.call({}, 7200);
  check('wgAgoText 格式化从未/秒/分钟/小时',
    agoNull === '从未' && ago12 === '12 秒前' && ago120 === '2 分钟前' && ago7200 === '2 小时前',
    [agoNull, ago12, ago120, ago7200].join(' / '));
  fn = runner('wgBytesText');
  const b0 = await fn.call({}, 0);
  const b1k = await fn.call({}, 1024);
  const b12m = await fn.call({}, 1258291);
  check('wgBytesText 格式化 B/KB/MB',
    b0 === '0 B' && b1k === '1.0 KB' && b12m === '1.2 MB',
    [b0, b1k, b12m].join(' / '));

  st = makeState({ wg: { qrModal: { show: true, loading: false, error: '', peer_id: 'p1', peer_name: '手机', client_conf: 'CONF-TEXT', qr_data_uri: 'data:,' } } });
  let copied = '';
  fn = runner('copyWgClientConf', {
    navigator: { clipboard: { writeText: async (t) => { copied = t; } } },
  });
  await fn.call(st);
  check('copyWgClientConf 复制弹窗里的配置明文', copied === 'CONF-TEXT');

  sec('12. 真跑：WG 三态向导、只读概览与取消还原');
  st = makeState();
  bindMethod(st, 'isWgConfigured');
  bindMethod(st, 'snapshotWgForm');
  bindMethod(st, 'startWgWizard');
  bindMethod(st, 'editWgConfig');
  bindMethod(st, 'cancelWgWizard');
  bindMethod(st, 'finishWgWizard');
  bindMethod(st, 'saveWgWizardStep1');
  check('isWgConfigured 判定启用/地址/设备三种已配置来源',
    st.isWgConfigured() === false
    && (() => { st.wg.endpoint = '  '; return st.isWgConfigured() === false; })()
    && (() => { st.wg.endpoint = 'vpn.example.com'; return st.isWgConfigured() === true; })()
    && (() => { st.wg.endpoint = ''; st.wg.peers = [{ id: 'p1' }]; return st.isWgConfigured() === true; })()
    && (() => { st.wg.peers = []; st.wg.enabled = true; return st.isWgConfigured() === true; })());

  st = makeState({ wg: { enabled: false, endpoint: '', peers: [] } });
  ['isWgConfigured', 'snapshotWgForm', 'startWgWizard', 'cancelWgWizard']
    .forEach(n => bindMethod(st, n));
  st.wg.port = 51820;
  st.startWgWizard();
  check('startWgWizard 拍快照、默认启用并进入步骤 1',
    st.wg.uiMode === 'wizard' && st.wg.wizardStep === 1
    && st.wg.enabled === true && st.wg.editSnapshot
    && st.wg.editSnapshot.enabled === false && st.wg.editSnapshot.port === 51820);
  st.wg.port = 37980;
  st.wg.endpoint = 'changed.example.com';
  st.wg.access_mode = 'knock_required';
  st.cancelWgWizard();
  check('cancelWgWizard 还原快照并退回 unconfigured',
    st.wg.uiMode === 'unconfigured' && st.wg.wizardStep === 1
    && st.wg.enabled === false && st.wg.port === 51820
    && st.wg.endpoint === '' && st.wg.access_mode === 'direct'
    && st.wg.editSnapshot === null);

  st = makeState({ wg: { enabled: true, endpoint: 'vpn.example.com', peers: [{ id: 'p1' }], uiMode: 'summary' } });
  ['isWgConfigured', 'snapshotWgForm', 'editWgConfig', 'cancelWgWizard']
    .forEach(n => bindMethod(st, n));
  st.wg.port = 51820;
  st.editWgConfig();
  check('editWgConfig 进入步骤 1 并拍快照',
    st.wg.uiMode === 'wizard' && st.wg.wizardStep === 1
    && st.wg.editSnapshot && st.wg.editSnapshot.port === 51820);
  st.wg.port = 37980;
  st.cancelWgWizard();
  check('修改后取消还原为原值并回到 summary',
    st.wg.port === 51820 && st.wg.uiMode === 'summary'
    && st.wg.editSnapshot === null);

  st = makeState({ wg: { enabled: true, peers: [], uiMode: 'wizard', wizardStep: 1 } });
  ['saveWgWizardStep1'].forEach(n => bindMethod(st, n));
  st.saveWgConfig = async () => true;
  st.wg.enabled = true;
  await st.saveWgWizardStep1(true);
  check('saveWgWizardStep1(true) 保存成功且启用时进入步骤 2',
    st.wg.uiMode === 'wizard' && st.wg.wizardStep === 2);
  st.saveWgConfig = async () => false;
  st.wg.wizardStep = 1;
  await st.saveWgWizardStep1(true);
  check('saveWgWizardStep1 保存失败时停留在步骤 1',
    st.wg.uiMode === 'wizard' && st.wg.wizardStep === 1);

  st = makeState({ wg: { enabled: true, peers: [{ id: 'p1' }], uiMode: 'wizard', wizardStep: 1 } });
  bindMethod(st, 'saveWgWizardStep1');
  st.saveWgConfig = async () => true;
  await st.saveWgWizardStep1(false);
  check('已有设备时保存修改直接回到 summary 且保留设备',
    st.wg.uiMode === 'summary' && st.wg.wizardStep === 1
    && st.wg.peers.length === 1 && st.wg.editSnapshot === null);

  st = makeState({ wg: { uiMode: 'wizard', wizardStep: 2, editSnapshot: { port: 1 } } });
  bindMethod(st, 'finishWgWizard');
  st.finishWgWizard();
  check('finishWgWizard 进入只读 summary 并清空快照',
    st.wg.uiMode === 'summary' && st.wg.wizardStep === 1 && st.wg.editSnapshot === null);
  check('只读概览态 HTML 服务端卡片不包含输入框或下拉框', (() => {
    const start = INDEX_HTML.indexOf("x-show=\"wg.uiMode === 'summary'\" class=\"bg-gray-50");
    const end = INDEX_HTML.indexOf('客户端设备管理卡片', start);
    const block = start >= 0 && end > start ? INDEX_HTML.slice(start, end) : '';
    return block.length > 0 && !/<input\b|<select\b|<textarea\b/.test(block);
  })());

  console.log('\n' + '='.repeat(70));
  console.log('合计: PASS ' + PASS.length + ' / FAIL ' + FAIL.length);
  if (FAIL.length) {
    console.log('失败项:');
    FAIL.forEach(f => console.log('  - ' + f));
    process.exit(1);
  }
  console.log('全部通过');
})().catch(e => {
  console.log('  [FAIL] 测试自身异常: ' + (e && e.message));
  process.exit(1);
});
