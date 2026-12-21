/* 官方 .fwknoprc 导出 + TOTP 动态端口敲门（含 DrayTek TOTP）前端行为测试
 *
 * 运行: node tests/test_totp_fwknoprc_frontend.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const APP_JS = path.join(ROOT, 'frontend', 'app.js');
const INDEX_HTML = path.join(ROOT, 'frontend', 'index.html');

let P = 0, F = 0;
const failures = [];
const ok = (n, c, x) => {
  if (c) { P++; console.log('  [PASS] ' + n); }
  else { F++; failures.push(n); console.log('  [FAIL] ' + n + (x ? '  ' + x : '')); }
};
const sec = t => console.log('\n=== ' + t + ' ===');

function makeState() {
  const sandbox = {
    console,
    document: {
      addEventListener: () => {},
      querySelectorAll: () => [],
      createElement: (tag) => ({
        tag,
        href: '',
        download: '',
        click() { sandbox.__downloads.push({ tag, href: this.href, download: this.download }); },
      }),
      body: { appendChild: () => {}, removeChild: () => {} },
    },
    window: { addEventListener: () => {} },
    navigator: { clipboard: { writeText: async (txt) => { sandbox.__copied.push(txt); } } },
    Blob: function (parts, opts) { this.parts = parts; this.opts = opts; },
    URL: {
      createObjectURL: (blob) => { sandbox.__lastBlob = blob; return 'blob:test'; },
      revokeObjectURL: () => {},
    },
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: (fn) => { sandbox.__intervalFn = fn; return 123; },
    clearInterval: (id) => { sandbox.__clearedIntervals.push(id); },
    fetch: async () => { throw new Error('测试不应直接调 fetch'); },
    alert: () => {},
    __copied: [],
    __downloads: [],
    __clearedIntervals: [],
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(APP_JS, 'utf8'), ctx, { filename: 'app.js' });
  const state = vm.runInContext('app()', ctx);
  state.showToast = () => {};
  return { ctx, state, sandbox };
}

function stubApi(ctx, responses) {
  const calls = { get: [], post: [] };
  const resp = responses || {};
  ctx.__calls = calls;
  ctx.__resp = resp;
  vm.runInContext(
    "api.get = function (u) {" +
    "  __calls.get.push(u);" +
    "  const v = __resp.get && __resp.get[u];" +
    "  if (v instanceof Error) return Promise.reject(v);" +
    "  return Promise.resolve(v || {});" +
    "};" +
    "api.post = function (u, b) {" +
    "  __calls.post.push({ url: u, body: b });" +
    "  const v = __resp.post && __resp.post[u];" +
    "  if (v instanceof Error) return Promise.reject(v);" +
    "  return Promise.resolve(v || {});" +
    "};", ctx);
  return calls;
}

function setConfirm(ctx, fn) {
  ctx.__confirm = fn;
  vm.runInContext('confirm = function (msg) { return __confirm(msg); };', ctx);
}

const tick = () => new Promise(r => setTimeout(r, 0));

(async () => {
  console.log('='.repeat(74));
  console.log('官方 .fwknoprc 导出与 TOTP 动态端口敲门前端测试');
  console.log('='.repeat(74));

  const html = fs.readFileSync(INDEX_HTML, 'utf8');
  const appjs = fs.readFileSync(APP_JS, 'utf8');
  const bannedRe = new RegExp(['fz', 'yto'].join(''), 'i');
  const emojiRe = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;

  sec('1. 页面静态结构：总览条 + 3 子标签 + 敲门三档模式 + 官方 fwknoprc');
  {
    const knockStart = html.indexOf('<!-- ========== 端口敲门');
    const knockEnd = html.indexOf('<!-- ========== 端口转发', knockStart);
    const knockBlock = knockStart >= 0 && knockEnd > knockStart
      ? html.slice(knockStart, knockEnd) : '';
    ok('端口敲门页面区块存在', knockBlock.length > 0);
    ok('顶部状态总览条含三块状态与并行说明',
      knockBlock.includes('端口敲门当前生效模式')
      && knockBlock.includes('knockModeSummary()')
      && knockBlock.includes('SPA 单包授权')
      && knockBlock.includes('spaSummary()')
      && knockBlock.includes('可与端口敲门并行使用')
      && knockBlock.includes('敲门成功通知')
      && knockBlock.includes('knockNotifySummary()'));
    ok('存在 3 个独立子标签并绑定 knockTab',
      knockBlock.includes("knockTab = 'knock'")
      && knockBlock.includes("knockTab = 'spa'")
      && knockBlock.includes("knockTab = 'notify'")
      && knockBlock.includes("knockTab === 'knock'")
      && knockBlock.includes("knockTab === 'spa'")
      && knockBlock.includes("knockTab === 'notify'"));
    ok('app.js 默认 knockTab=knock、knockMode=static 且带脏标记',
      /knockTab: 'knock'/.test(appjs)
      && /knockMode: 'static'/.test(appjs)
      && /knockDirty: false/.test(appjs)
      && /knockMessage: ''/.test(appjs));
    ok('app.js 声明 savedKnockMode 默认 static 并在清理时重置',
      /savedKnockMode: 'static'/.test(appjs)
      && /this\.savedKnockMode = 'static'/.test(appjs));
    ok('CONFIG_SCOPE_KEYS.knock 包含 knock_enabled',
      /'knock_protocol', 'knock_enabled', 'whitelist_timeout'/.test(appjs));
    ok('端口敲门四选一模式卡片齐全（含关闭端口敲门）',
      knockBlock.includes("selectKnockMode('off')")
      && knockBlock.includes("selectKnockMode('static')")
      && knockBlock.includes("selectKnockMode('ghost_4port')")
      && knockBlock.includes("selectKnockMode('draytek_totp')")
      && knockBlock.includes('关闭端口敲门')
      && knockBlock.includes('固定 4 端口')
      && knockBlock.includes('TOTP 全动态 4 端口')
      && knockBlock.includes('iOS PortKnock（DrayTek TOTP）'));
    ok('四选一模式含互斥说明、生效中/待切换/未启用徽章与返回当前生效模式按钮',
      knockBlock.includes('四选一互斥，同时仅 1 种生效（可彻底关闭）')
      && knockBlock.includes('四种状态互斥，同时仅 1 种生效')
      && knockBlock.includes('生效中')
      && knockBlock.includes('待切换（未保存）')
      && knockBlock.includes('未启用')
      && knockBlock.includes("isKnockModeActive('off')")
      && knockBlock.includes("isKnockModeActive('static')")
      && knockBlock.includes("isKnockModeActive('ghost_4port')")
      && knockBlock.includes("isKnockModeActive('draytek_totp')")
      && knockBlock.includes("isKnockModePending('off')")
      && knockBlock.includes("isKnockModePending('static')")
      && knockBlock.includes("isKnockModePending('ghost_4port')")
      && knockBlock.includes("isKnockModePending('draytek_totp')")
      && knockBlock.includes('backToActiveKnockMode()')
      && knockBlock.includes('knockMode !== savedKnockMode')
      && knockBlock.includes('knockModeLabel(savedKnockMode)')
      && knockBlock.includes('knockModeLabel(knockMode)')
      && knockBlock.includes('返回当前生效模式'));
    ok('关闭端口敲门面板含保存按钮、未保存提示与说明',
      knockBlock.includes('x-show="knockMode === \'off\'"')
      && knockBlock.includes('@click="saveKnockDisabled()"')
      && knockBlock.includes('保存并关闭端口敲门')
      && knockBlock.includes('不影响 SPA 单包授权、WireGuard VPN 与黑白名单')
      && knockBlock.includes('grid-cols-1 md:grid-cols-2 lg:grid-cols-4')
      && knockBlock.includes('x-show="knockMode === \'ghost_4port\' || knockMode === \'draytek_totp\'"'));
    ok('固定 4 端口面板含 4 端口/协议/保存与自动关闭 TOTP 提示',
      knockBlock.includes('x-model.number="config.knock1_port"')
      && knockBlock.includes('x-model.number="config.knock4_port"')
      && knockBlock.includes('x-model="config.knock_protocol"')
      && knockBlock.includes('@click="saveConfig(\'knock\')"')
      && knockBlock.includes('自动关闭 TOTP 动态敲门'));
    ok('动态面板含轮换周期/窗口/端口范围/服务器/协议字段',
      knockBlock.includes('x-model.number="totpKnock.period"')
      && knockBlock.includes('x-model.number="totpKnock.window"')
      && knockBlock.includes('totpKnock.port_min')
      && knockBlock.includes('totpKnock.port_max')
      && knockBlock.includes('x-model.trim="totpKnock.server"')
      && knockBlock.includes('x-model="config.knock_protocol"'));
    ok('DrayTek 模式含前置端口/固定 TCP 纯 SYN 说明/Validate 码/4 步序列',
      knockBlock.includes('x-model.number="totpKnock.prefix_port1"')
      && knockBlock.includes('x-model.number="totpKnock.prefix_port2"')
      && knockBlock.includes('TCP 纯 SYN')
      && knockBlock.includes('Validate 验证码')
      && knockBlock.includes('totpKnock.preview.totp_code_6')
      && knockBlock.includes('knockMode === \'draytek_totp\'')
      && knockBlock.includes('totpKnock.preview.current_ports.join')
      && knockBlock.includes('totpKnock.countdown'));
    const dynStart = knockBlock.indexOf('<!-- 动态模式：TOTP 全动态');
    const dynEnd = knockBlock.indexOf('<!-- 子标签 2：SPA 单包授权', dynStart);
    const dynBlock = dynStart >= 0 && dynEnd > dynStart
      ? knockBlock.slice(dynStart, dynEnd) : '';
    ok('动态模式全区块仅保留唯一 1 个离线二维码 img（activeTotpQrUri）',
      dynBlock.length > 0
      && (dynBlock.match(/<img\b/g) || []).length === 1
      && dynBlock.includes('<img :src="activeTotpQrUri()"')
      && !dynBlock.includes('x-html')
      && !dynBlock.includes('totpKnock.exported.otpauth_qr_data_uri')
      && !dynBlock.includes('totpKnock.generated.otpauth_qr_data_uri')
      && !dynBlock.includes('totpKnock.exported.qr_data_uri')
      && !dynBlock.includes('totpKnock.generated.qr_data_uri'));
    ok('动态模式含三态入口、两步向导与只读概览结构',
      dynBlock.includes("totpKnock.uiMode === 'unconfigured'")
      && dynBlock.includes('@click="startTotpWizard()"')
      && dynBlock.includes("totpKnock.uiMode === 'wizard'")
      && dynBlock.includes("totpKnock.wizardStep === 1")
      && dynBlock.includes("totpKnock.wizardStep === 2")
      && dynBlock.includes('步骤 1：设置参数')
      && dynBlock.includes('步骤 2：密钥与客户端二维码')
      && dynBlock.includes('@click="cancelTotpWizard()"')
      && dynBlock.includes('@click="saveTotpWizardStep1()"')
      && dynBlock.includes('@click="finishTotpWizard()"')
      && dynBlock.includes("totpKnock.uiMode === 'summary'")
      && dynBlock.includes('@click="editTotpConfig()"')
      && dynBlock.includes('1000-2999 · TCP 纯 SYN · 30 秒步长')
      && dynBlock.includes('查看二维码 / 导出客户端')
      && dynBlock.includes('iPhone PortKnock 扫码导入'));
    const sumStart = dynBlock.indexOf("totpKnock.uiMode === 'summary'");
    const sumEnd = dynBlock.indexOf('<!-- 二维码严格去重', sumStart);
    const sumBlock = sumStart >= 0 && sumEnd > sumStart
      ? dynBlock.slice(sumStart, sumEnd) : '';
    ok('TOTP 只读概览态无输入框/下拉框且保留只读脚本预览',
      sumBlock.length > 0
      && !/<input\b|<select\b/.test(sumBlock)
      && (sumBlock.match(/>修改配置<\/button>/g) || []).length === 1
      && sumBlock.includes('密钥状态')
      && sumBlock.includes('轮换线程状态')
      && sumBlock.includes('<details'));
    ok('向导与只读概览均保留下载按钮与 Validate 绑定（避免重复节点掩盖缺失）',
      (dynBlock.match(/<span>下载 totp_knock_client\.py<\/span>/g) || []).length === 2
      && sumBlock.includes('<span>下载 totp_knock_client.py</span>')
      && sumBlock.includes('totpKnock.preview && totpKnock.preview.totp_code_6')
      && (dynBlock.match(/totpKnock\.preview && totpKnock\.preview\.totp_code_6/g) || []).length >= 2);
    ok('唯一二维码卡片导出按钮仅在未加载 URI 时显示，不与切换按钮重复',
      dynBlock.includes('x-show="!activeTotpQrUri()"')
      && !dynBlock.includes('!activeTotpQrUri() || !totpKnock.exported.qr_visible')
      && dynBlock.includes('显示二维码 / 导出客户端'));
    ok('动态模式生成/导出/下载/复制/清空与二维码切换/去重辅助齐全',
      dynBlock.includes('@click="generateTotpSecret()"')
      && dynBlock.includes('@click="exportTotpClient()"')
      && dynBlock.includes('@click="downloadTotpClient()"')
      && dynBlock.includes('<span>下载 totp_knock_client.py</span>')
      && dynBlock.includes('@click="copyTotpClientScript()"')
      && dynBlock.includes('@click="clearGeneratedTotpSecret()"')
      && dynBlock.includes('@click="toggleTotpQr()"')
      && dynBlock.includes('重新生成密钥')
      && dynBlock.includes('清空页面密钥与二维码显示')
      && dynBlock.includes('x-model="totpKnock.generated.otpauth_uri"')
      && dynBlock.includes('activeTotpOtpauthUri()')
      && dynBlock.includes('activeTotpClientScript()'));
    ok('未保存改动提示与保存反馈位置齐全',
      knockBlock.includes('@input="markKnockDirty()"')
      && knockBlock.includes('@change="markKnockDirty()"')
      && (knockBlock.match(/有未保存改动/g) || []).length >= 2
      && knockBlock.includes('x-text="knockMessage"'));
    ok('敲板块不包含 emoji 与禁用域名',
      !emojiRe.test(knockBlock) && !bannedRe.test(knockBlock));

    const spaStart = html.indexOf('SPA 单包授权（fwknop 兼容）');
    const spaEnd = html.indexOf('<!-- 敲门成功通知', spaStart);
    const spaBlock = spaStart >= 0 && spaEnd > spaStart
      ? html.slice(spaStart, spaEnd) : '';
    ok('SPA 卡片默认具名节为 ghost-firewall 且含官方格式说明',
      spaBlock.includes('配置节名（默认 ghost-firewall）')
      && spaBlock.includes('placeholder="ghost-firewall"')
      && spaBlock.includes('空 [default] 全局节')
      && spaBlock.includes('iOS PortKnock 只识别具名节')
      && spaBlock.includes('x-model.trim="spa.server"')
      && spaBlock.includes('x-model.trim="spa.stanza"')
      && spaBlock.includes('spa.suggested_server'));
    ok('SPA 卡片含导出官方 .fwknoprc 按钮且 x-show keys_set',
      spaBlock.includes('exportSpaFwknoprc()')
      && spaBlock.includes('x-show="spa.keys_set"'));
    ok('SPA 导出区含下载/复制/二维码切换与 chmod 600 提示',
      spaBlock.includes('downloadSpaFwknoprc()')
      && spaBlock.includes('copySpaFwknoprc()')
      && spaBlock.includes('copySpaClientCommand()')
      && spaBlock.includes('toggleSpaQr()')
      && spaBlock.includes('chmod 600 ~/.fwknoprc'));
    ok('SPA 二维码使用 img :src 且零 x-html、无 emoji/禁用域名',
      spaBlock.includes('<img :src="spa.exported.qr_data_uri"')
      && spaBlock.includes('<img :src="spa.generated.qr_data_uri"')
      && !spaBlock.includes('x-html')
      && !emojiRe.test(spaBlock)
      && !bannedRe.test(spaBlock));
    ok('整页 index.html 不包含禁用域名且无 x-html',
      !bannedRe.test(html) && !/\sx-html[=\s]/.test(html));
    ok('app.js SPA 默认节名全部为 ghost-firewall 且无旧 default 回落',
      (appjs.match(/stanza: 'ghost-firewall'/g) || []).length >= 3
      && !appjs.includes("stanza || 'default'")
      && !appjs.includes("stanza: 'default'"));
    ok('app.js 在 init 与 loadAllData 都加载 TOTP 配置',
      /await this\.loadTotpKnockConfig\(\);/.test(appjs)
      && (appjs.match(/await this\.loadTotpKnockConfig\(\);/g) || []).length >= 2);
    ok('clearSensitiveState 对 spa/totpKnock 做存在性防御并清理 otpauth 字段',
      /if \(this\.spa\)/.test(appjs)
      && /if \(this\.totpKnock\)/.test(appjs)
      && /this\.spa\.exported = \{/.test(appjs)
      && /this\.totpKnock\.exported = \{/.test(appjs)
      && appjs.includes("otpauth_qr_data_uri: ''")
      && /this\.knockDirty = false;/.test(appjs));
  }

  sec('2. SPA 配置加载、保存与默认节名回落');
  {
    const { ctx, state } = makeState();
    const calls = stubApi(ctx, {
      get: {
        '/api/spa/config': {
          data: {
            enabled: true, port: 62201, allow_ttl: 18000, max_skew: 120,
            source_ip_mode: 'strict_match', use_source_ip: true,
            server: '203.0.113.1', stanza: '',
            suggested_server: 'knock.example.com',
            keys_set: true, runtime: { bound: true, port: 62201 },
            client_command: 'fwknop -n ghost-firewall --rc-file ~/.fwknoprc',
            fwknoprc: '[default]\n\n[ghost-firewall]\nSPA_SERVER 203.0.113.1',
          },
        },
      },
    });
    await state.loadSpaConfig();
    ok('loadSpaConfig 回填 server/stanza 默认回落 ghost-firewall/suggested_server',
      state.spa.server === '203.0.113.1'
      && state.spa.stanza === 'ghost-firewall'
      && state.spa.suggested_server === 'knock.example.com'
      && state.spa.keys_set === true);
    ok('loadSpaConfig 请求 /api/spa/config', calls.get.includes('/api/spa/config'));

    stubApi(ctx, {
      post: {
        '/api/spa/config': {
          data: {
            enabled: false, port: 62201, allow_ttl: 18000, max_skew: 120,
            source_ip_mode: 'source_only', use_source_ip: true,
            server: 'knock.example.com', stanza: 'myhome',
            keys_set: true, runtime: { bound: false },
            client_command: 'fwknop -n myhome --rc-file ~/.fwknoprc',
            fwknoprc: '[default]\n\n[myhome]',
          },
        },
      },
    });
    state.spa.enabled = false;
    state.spa.source_ip_mode = 'source_only';
    state.spa.server = 'knock.example.com';
    state.spa.stanza = 'myhome';
    await state.saveSpaConfig();
    const postCall = ctx.__calls.post.find(x => x.url === '/api/spa/config');
    ok('saveSpaConfig 提交 server/stanza',
      postCall && postCall.body.server === 'knock.example.com'
      && postCall.body.stanza === 'myhome');
    ok('saveSpaConfig 回填新 server/stanza 并提示',
      state.spa.server === 'knock.example.com'
      && state.spa.stanza === 'myhome'
      && state.spa.message.includes('SPA 配置已保存'));
    state.spa.stanza = '';
    await state.saveSpaConfig();
    const emptyStanzaCall = ctx.__calls.post.filter(x => x.url === '/api/spa/config').pop();
    ok('saveSpaConfig 空节名提交 ghost-firewall',
      emptyStanzaCall && emptyStanzaCall.body.stanza === 'ghost-firewall');

    // 顶部总览摘要方法
    state.config = { knock_protocol: 'tcp' };
    state.totpKnock.enabled = false;
    state.spa.enabled = true; state.spa.port = 62201;
    state.knockNotify.enabled = true;
    state.knockNotify.webhook_enabled = true;
    ok('总览摘要：固定模式/SPA 已开启/邮件+Webhook',
      state.knockModeSummary() === '固定 4 端口 (TCP)'
      && state.spaSummary() === '已开启 (UDP 62201)'
      && state.knockNotifySummary() === '邮件 / Webhook');
    state.spa.enabled = false;
    state.knockNotify.enabled = false;
    state.knockNotify.webhook_enabled = false;
    ok('总览摘要：SPA/通知未开启',
      state.spaSummary() === '未开启' && state.knockNotifySummary() === '未开启');
  }

  sec('3. SPA 官方 .fwknoprc 导出、自动带入服务器与二维码交互');
  {
    const { ctx, state, sandbox } = makeState();
    const fwknoprcText = '[default]\n\n[edgehome]\nSPA_SERVER 203.0.113.1\nSPA_SERVER_PORT 62201\nSPA_SERVER_PROTO udp\n';
    const qr = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=';
    const cmd = 'fwknop -n edgehome --rc-file ~/.fwknoprc\nfwknop -A tcp/8443 -s -D 203.0.113.1 -p 62201 --rc-file ~/.fwknoprc';
    stubApi(ctx, {
      post: {
        '/api/spa/export-fwknoprc': {
          data: {
            fwknoprc: fwknoprcText, filename: 'fwknoprc',
            stanza: 'edgehome', server: '203.0.113.1',
            client_command: cmd, qr_data_uri: qr,
            chmod_hint: 'chmod 600 ~/.fwknoprc',
          },
        },
        '/api/spa/generate-keys': {
          data: {
            key_b64: 'KEY', hmac_key_b64: 'HMAC',
            fwknoprc: fwknoprcText, client_command: cmd,
            qr_data_uri: qr, message: '密钥已生成',
          },
        },
      },
    });
    state.spa.server = '203.0.113.1';
    state.spa.stanza = 'edgehome';
    await state.exportSpaFwknoprc();
    const call = ctx.__calls.post.find(x => x.url === '/api/spa/export-fwknoprc');
    ok('exportSpaFwknoprc 提交当前 server/stanza',
      call && call.body.server === '203.0.113.1'
      && call.body.stanza === 'edgehome');
    ok('exportSpaFwknoprc 回填完整 .fwknoprc/命令/二维码',
      state.spa.exported.fwknoprc === fwknoprcText
      && state.spa.exported.client_command === cmd
      && state.spa.exported.stanza === 'edgehome'
      && state.spa.exported.server === '203.0.113.1'
      && state.spa.exported.qr_data_uri === qr
      && state.spa.exported.qr_visible === false);
    state.toggleSpaQr();
    ok('toggleSpaQr 切换显示', state.spa.exported.qr_visible === true);
    state.toggleSpaQr();
    ok('toggleSpaQr 再次切换隐藏', state.spa.exported.qr_visible === false);

    // 服务器地址为空时自动带入 suggested_server
    state.spa.server = '';
    state.spa.suggested_server = 'knock.example.com';
    stubApi(ctx, {
      post: {
        '/api/spa/export-fwknoprc': {
          data: {
            fwknoprc: '[default]\n\n[ghost-firewall]\nSPA_SERVER knock.example.com\n',
            client_command: 'fwknop -n ghost-firewall --rc-file ~/.fwknoprc',
            stanza: 'ghost-firewall', server: 'knock.example.com',
            qr_data_uri: qr, filename: 'fwknoprc',
          },
        },
      },
    });
    state.spa.stanza = '';
    await state.exportSpaFwknoprc();
    const autoCall = ctx.__calls.post.find(x => x.url === '/api/spa/export-fwknoprc');
    ok('exportSpaFwknoprc 服务器为空时自动带入 suggested_server 且节名回落 ghost-firewall',
      state.spa.server === 'knock.example.com'
      && autoCall && autoCall.body.server === 'knock.example.com'
      && autoCall.body.stanza === 'ghost-firewall'
      && state.spa.exported.stanza === 'ghost-firewall');

    // 两者都为空时拒绝导出并提示先填写服务器地址
    state.spa.server = '';
    state.spa.suggested_server = '';
    state.spa.error = '';
    stubApi(ctx, { post: {} });
    await state.exportSpaFwknoprc();
    ok('exportSpaFwknoprc 无服务器地址时提示先填写且不发请求',
      ctx.__calls.post.length === 0
      && state.spa.error.includes('请先填写服务器地址')
      && state.spa.exporting === false);

    stubApi(ctx, {
      post: {
        '/api/spa/export-fwknoprc': {
          data: {
            fwknoprc: fwknoprcText, client_command: cmd,
            stanza: 'edgehome', server: '203.0.113.1',
            qr_data_uri: qr, filename: 'fwknoprc',
          },
        },
        '/api/spa/generate-keys': {
          data: {
            key_b64: 'KEY', hmac_key_b64: 'HMAC',
            fwknoprc: fwknoprcText, client_command: cmd,
            qr_data_uri: qr, message: '密钥已生成',
          },
        },
      },
    });
    state.spa.server = '203.0.113.1';
    state.spa.stanza = 'edgehome';
    await state.exportSpaFwknoprc();
    await state.copySpaFwknoprc();
    await state.copySpaClientCommand();
    ok('copySpaFwknoprc / copySpaClientCommand 写入剪贴板',
      sandbox.__copied.length === 2
      && sandbox.__copied[0] === fwknoprcText
      && sandbox.__copied[1] === cmd);
    state.downloadSpaFwknoprc();
    const dl = sandbox.__downloads[sandbox.__downloads.length - 1];
    ok('downloadSpaFwknoprc 触发 fwknoprc 下载',
      dl && dl.download === 'fwknoprc'
      && sandbox.__lastBlob
      && sandbox.__lastBlob.parts[0] === fwknoprcText);

    let confirmMsg = '';
    setConfirm(ctx, (msg) => { confirmMsg = msg; return true; });
    state.spa.keys_set = true;
    state.spa.exported.qr_visible = true;
    await state.generateSpaKeys();
    ok('generateSpaKeys 二次确认并保存 qr_data_uri',
      confirmMsg.includes('已有 SPA 密钥')
      && state.spa.generated.key_b64 === 'KEY'
      && state.spa.generated.qr_data_uri === qr
      && state.spa.keys_set === true);
    ok('generateSpaKeys 同步清空旧的导出 .fwknoprc/二维码显示',
      state.spa.exported.fwknoprc === ''
      && state.spa.exported.client_command === ''
      && state.spa.exported.server === ''
      && state.spa.exported.qr_data_uri === ''
      && state.spa.exported.qr_visible === false
      && state.spa.exported.stanza === 'edgehome');
    state.clearGeneratedSpaKeys();
    ok('clearGeneratedSpaKeys 清空明文与二维码',
      state.spa.generated.key_b64 === ''
      && state.spa.generated.fwknoprc === ''
      && state.spa.generated.qr_data_uri === '');
  }

  sec('4. TOTP 配置加载、模式切换、倒计时与保存反馈');
  {
    const { ctx, state, sandbox } = makeState();
    stubApi(ctx, {
      get: {
        '/api/totp-knock/config': {
          data: {
            enabled: true, mode: 'draytek_totp', period: 30, window: 1,
            port_min: 20000, port_max: 50000,
            prefix_port1: 5555, prefix_port2: 5556,
            server: '203.0.113.1',
            suggested_server: 'knock.example.com',
            keys_set: true,
            preview: { step: 123, remaining: 20,
                       current_ports: [5555, 5556, 1553, 2056],
                       totp_code_6: '553056' },
            runtime: { running: true, last_error: '' },
          },
        },
      },
    });
    await state.loadTotpKnockConfig();
    ok('loadTotpKnockConfig 回填 mode/prefix/Validate 码/预览/运行状态',
      state.totpKnock.enabled === true
      && state.totpKnock.mode === 'draytek_totp'
      && state.totpKnock.prefix_port1 === 5555
      && state.totpKnock.prefix_port2 === 5556
      && state.totpKnock.server === '203.0.113.1'
      && state.totpKnock.preview.current_ports.join(',') === '5555,5556,1553,2056'
      && state.totpKnock.preview.totp_code_6 === '553056'
      && state.totpKnock.countdown === 20
      && state.totpKnock.runtime.running === true);
    ok('loadTotpKnockConfig 同步 knockMode 并清除脏标记',
      state.knockMode === 'draytek_totp' && state.knockDirty === false);
    ok('loadTotpKnockConfig 按服务端返回同步 savedKnockMode 与三档状态',
      state.savedKnockMode === 'draytek_totp'
      && state.isKnockModeActive('draytek_totp') === true
      && state.isKnockModeActive('ghost_4port') === false
      && state.isKnockModeActive('static') === false
      && state.isKnockModePending('draytek_totp') === false);
    ok('knockModeSummary 显示 DrayTek TOTP',
      state.knockModeSummary() === 'iOS PortKnock (DrayTek TOTP)');
    ok('loadTotpKnockConfig 启动倒计时定时器',
      state._totpTimer === 123 && typeof sandbox.__intervalFn === 'function');

    state.selectKnockMode('ghost_4port');
    ok('selectKnockMode 切换 ghost_4port 并标记未保存改动',
      state.knockMode === 'ghost_4port'
      && state.totpKnock.mode === 'ghost_4port'
      && state.knockDirty === true);
    ok('未保存切换不改变生效模式摘要，active=draytek 且 pending=ghost',
      state.savedKnockMode === 'draytek_totp'
      && state.knockModeSummary() === 'iOS PortKnock (DrayTek TOTP)'
      && state.isKnockModeActive('draytek_totp') === true
      && state.isKnockModeActive('ghost_4port') === false
      && state.isKnockModePending('ghost_4port') === true
      && state.isKnockModePending('draytek_totp') === false && state.isKnockModePending('static') === false);
    ok('knockModeLabel 三档文案正确',
      state.knockModeLabel('static') === '固定 4 端口'
      && state.knockModeLabel('ghost_4port') === 'TOTP 全动态 4 端口'
      && state.knockModeLabel('draytek_totp') === 'iOS PortKnock (DrayTek TOTP)');
    state.knockMessage = 'old';
    state.markKnockDirty();
    ok('markKnockDirty 清除旧保存反馈', state.knockDirty === true && state.knockMessage === '');

    state.totpKnock.preview_expires_at = Date.now() - 1000;
    const beforeGets = ctx.__calls.get.length;
    sandbox.__intervalFn();
    ok('倒计时归零后刷新配置',
      state.totpKnock.countdown === 0
      && ctx.__calls.get.length >= beforeGets);
    await tick();
    ok('loadTotpKnockConfig 在存在未保存改动时不覆盖用户选择的 knockMode',
      state.knockMode === 'ghost_4port' && state.knockDirty === true);

    state.knockMessage = '待切换提示';
    state.backToActiveKnockMode();
    ok('backToActiveKnockMode 返回当前生效模式并清理提示',
      state.knockMode === 'draytek_totp'
      && state.totpKnock.mode === 'draytek_totp'
      && state.knockMessage === ''
      && state.knockDirty === false
      && state.isKnockModePending('ghost_4port') === false);

    const postResp = {
      data: {
        enabled: true, mode: 'draytek_totp', period: 30, window: 2,
        port_min: 22000, port_max: 52000,
        prefix_port1: 5560, prefix_port2: 5561,
        server: 'knock.example.com', suggested_server: 'knock.example.com',
        keys_set: true,
        preview: { step: 999, remaining: 11,
                   current_ports: [5560, 5561, 1111, 2222],
                   totp_code_6: '111222' },
        runtime: { running: true, last_error: '' },
      },
    };
    stubApi(ctx, { post: { '/api/totp-knock/config': postResp } });
    state.selectKnockMode('draytek_totp');
    state.totpKnock.prefix_port1 = 5560;
    state.totpKnock.prefix_port2 = 5561;
    state.totpKnock.window = 2;
    state.totpKnock.port_min = 22000;
    state.totpKnock.port_max = 52000;
    state.totpKnock.server = 'knock.example.com';
    await state.saveTotpKnockConfig();
    const saveCall = ctx.__calls.post.find(x => x.url === '/api/totp-knock/config');
    ok('saveTotpKnockConfig 提交 enabled=true/mode=draytek_totp/period=30/prefix',
      saveCall && saveCall.body.enabled === true
      && saveCall.body.mode === 'draytek_totp'
      && saveCall.body.period === 30
      && saveCall.body.window === 2
      && saveCall.body.port_min === 22000
      && saveCall.body.port_max === 52000
      && saveCall.body.prefix_port1 === 5560
      && saveCall.body.prefix_port2 === 5561
      && saveCall.body.server === 'knock.example.com');
    ok('saveTotpKnockConfig 回填响应、清除脏标记并给出应用规则提示',
      state.totpKnock.mode === 'draytek_totp'
      && state.totpKnock.prefix_port1 === 5560
      && state.totpKnock.countdown === 11
      && state.knockMode === 'draytek_totp'
      && state.knockDirty === false
      && state.totpKnock.message.includes('保存成功')
      && state.totpKnock.message.includes('应用规则'));
    ok('saveTotpKnockConfig 成功后自动恢复 knock_enabled=true',
      state.config.knock_enabled === true);

    stubApi(ctx, { post: { '/api/rules/preview-changes': {
      data: { diff: { added: [], removed: [] }, risks: [], new_rules_text: '' },
    } } });
    state.knockMode = 'static';
    state.config.knock_enabled = false;
    await state.saveConfig('knock');
    ok('saveConfig 在静态模式保存时强制 knock_enabled=true',
      state.config.knock_enabled === true
      && state.diffModal.pendingConfig
      && state.diffModal.pendingConfig.knock_enabled === true);

    // 切回 ghost_4port 保存时提交 mode=ghost_4port 且 enabled=true
    stubApi(ctx, { post: { '/api/totp-knock/config': {
      data: {
        enabled: true, mode: 'ghost_4port', period: 60, window: 1,
        port_min: 20000, port_max: 50000,
        prefix_port1: 5555, prefix_port2: 5556,
        server: '', keys_set: true,
        preview: { step: 1, remaining: 30,
                   current_ports: [20001, 20002, 20003, 20004],
                   totp_code_6: '123456' },
        runtime: { running: true, last_error: '' },
      },
    } } });
    state.selectKnockMode('ghost_4port');
    ok('保存前切换 ghost_4port 仍保持原生效模式与摘要',
      state.savedKnockMode === 'draytek_totp'
      && state.knockModeSummary() === 'iOS PortKnock (DrayTek TOTP)'
      && state.isKnockModePending('ghost_4port') === true);
    state.totpKnock.period = 60;
    state.totpKnock.window = 1;
    await state.saveTotpKnockConfig();
    const ghostCall = ctx.__calls.post.filter(x => x.url === '/api/totp-knock/config').pop();
    ok('saveTotpKnockConfig ghost_4port 提交 enabled=true/mode=ghost_4port/period=60',
      ghostCall && ghostCall.body.enabled === true
      && ghostCall.body.mode === 'ghost_4port'
      && ghostCall.body.period === 60
      && state.knockMode === 'ghost_4port');
    ok('保存成功后 savedKnockMode 与总览摘要才切换为新模式',
      state.savedKnockMode === 'ghost_4port'
      && state.knockModeSummary() === 'TOTP 全动态 4 端口'
      && state.isKnockModeActive('ghost_4port') === true
      && state.isKnockModeActive('draytek_totp') === false
      && state.isKnockModePending('ghost_4port') === false);

    // 静态模式保存成功后的自动关闭 TOTP 与反馈
    stubApi(ctx, { post: { '/api/totp-knock/config': {
      data: {
        enabled: false, mode: 'ghost_4port', period: 30, window: 1,
        port_min: 20000, port_max: 50000,
        prefix_port1: 5555, prefix_port2: 5556,
        server: '', keys_set: true, preview: null,
        runtime: { running: false, last_error: '' },
      },
    } } });
    state.currentNav = 'knock';
    state.selectKnockMode('static');
    state.totpKnock.enabled = true;
    state.totpKnock.mode = 'ghost_4port';
    await state.afterKnockStaticSaved();
    const offCall = ctx.__calls.post.find(x => x.url === '/api/totp-knock/config');
    ok('静态模式保存后自动 POST enabled=false 关闭 TOTP 并给出反馈',
      offCall && offCall.body.enabled === false
      && offCall.body.mode === 'ghost_4port'
      && state.totpKnock.enabled === false
      && state.knockMode === 'static'
      && state.knockDirty === false
      && state.knockMessage.includes('固定 4 端口')
      && state.knockMessage.includes('应用规则'));
    ok('静态模式保存成功后 savedKnockMode 与总览摘要切换为固定 4 端口',
      state.savedKnockMode === 'static'
      && state.knockModeSummary().startsWith('固定 4 端口')
      && state.isKnockModeActive('static') === true
      && state.isKnockModeActive('ghost_4port') === false);

    // 关闭端口敲门模式：选择、返回、保存与关闭后的状态收敛
    state.config.knock_enabled = true;
    state.totpKnock.mode = 'ghost_4port';
    state.selectKnockMode('off');
    ok('selectKnockMode 支持 off 并标记未保存改动',
      state.knockMode === 'off'
      && state.knockDirty === true
      && state.totpKnock.mode === 'ghost_4port'
      && state.isKnockModePending('off') === true);
    ok('knockModeLabel/summary 支持已关闭文案',
      state.knockModeLabel('off') === '已关闭（仅使用 SPA / VPN / 白名单）'
      && state.knockModeLabel('static') === '固定 4 端口');
    state.backToActiveKnockMode();
    ok('backToActiveKnockMode 可从 off 返回当前生效模式',
      state.knockMode === 'static'
      && state.knockDirty === false
      && state.isKnockModePending('off') === false);

    state.applyTotpKnockData({
      enabled: true, mode: 'draytek_totp', period: 30, window: 1,
      port_min: 20000, port_max: 50000,
      prefix_port1: 5555, prefix_port2: 5556, server: '',
      keys_set: true, preview: null, runtime: { running: false, last_error: '' },
    });
    ok('applyTotpKnockData 忽略 TOTP 启用状态：旧配置缺省 knock_enabled 仍视为开启',
      state.savedKnockMode === 'draytek_totp'
      && state.knockMode === 'draytek_totp');
    state.config.knock_enabled = false;
    state.knockDirty = false;
    state.applyTotpKnockData({
      enabled: true, mode: 'draytek_totp', period: 30, window: 1,
      port_min: 20000, port_max: 50000,
      prefix_port1: 5555, prefix_port2: 5556, server: '',
      keys_set: true, preview: null, runtime: { running: false, last_error: '' },
    });
    ok('applyTotpKnockData 在 knock_enabled=false 时收敛为 off（即使 TOTP 曾启用）',
      state.savedKnockMode === 'off'
      && state.knockMode === 'off'
      && state.knockModeSummary() === '已关闭（仅 SPA / VPN / 白名单）'
      && state.isKnockModeActive('off') === true
      && state.isKnockModeActive('draytek_totp') === false);

    let savedScope = null;
    const origSaveConfig = state.saveConfig;
    state.saveConfig = async function (scope) { savedScope = scope; };
    state.config.knock_enabled = true;
    await state.saveKnockDisabled();
    ok('saveKnockDisabled 置 knock_enabled=false 并走 knock scope 保存',
      savedScope === 'knock' && state.config.knock_enabled === false);
    state.saveConfig = origSaveConfig;

    stubApi(ctx, {
      get: {
        '/api/totp-knock/config': {
          data: {
            enabled: false, mode: 'ghost_4port', period: 30, window: 1,
            port_min: 20000, port_max: 50000,
            prefix_port1: 5555, prefix_port2: 5556, server: '',
            keys_set: true, preview: null,
            runtime: { running: false, last_error: '' },
          },
        },
      },
      post: {},
    });
    state.currentNav = 'knock';
    state.knockMode = 'off';
    state.knockDirty = true;
    state.totpKnock.enabled = true;
    state.config.knock_enabled = false;
    if (state.savedConfig) state.savedConfig.knock_enabled = false;
    await state.afterKnockStaticSaved();
    ok('off 模式保存后不发 TOTP POST、收敛为已关闭并刷新 TOTP 状态',
      ctx.__calls.post.length === 0
      && state.savedKnockMode === 'off'
      && state.knockDirty === false
      && state.totpKnock.enabled === false
      && state.knockMessage.includes('端口敲门已关闭')
      && state.config.knock_enabled === false);

    stubApi(ctx, { post: {} });
    state.currentNav = 'firewall';
    state.knockMode = 'static';
    state.totpKnock.enabled = true;
    await state.afterKnockStaticSaved();
    ok('非端口敲门页保存不会误触发 TOTP 关闭',
      ctx.__calls.post.length === 0 && state.totpKnock.enabled === true);

    state.applyTotpKnockData({
      enabled: false, mode: 'ghost_4port', period: 30, window: 0,
      port_min: 20000, port_max: 50000,
      prefix_port1: 5555, prefix_port2: 5556, server: '',
      keys_set: true, preview: null, runtime: { running: false, last_error: '' },
    });
    ok('applyTotpKnockData 保留合法的 window=0', state.totpKnock.window === 0);
  }

  sec('5. TOTP 生成密钥、导出、下载、复制与清理');
  {
    const { ctx, state, sandbox } = makeState();
    const secret = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const scriptText = '#!/usr/bin/env python3\nSECRET = "' + secret + '"\n';
    const uri = 'totpknock://v1?secret=' + secret + '&period=30';
    const otpUri = 'otpauth://totp/GhostFirewall?secret=' + secret + '&issuer=GhostFirewall&algorithm=SHA1&digits=6&period=30';
    const qr = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=';
    const otpQr = 'data:image/svg+xml;base64,PHN2Zz48b3Q+PC9zdmc+';
    stubApi(ctx, {
      post: {
        '/api/totp-knock/generate-secret': {
          data: {
            secret, client_script: scriptText, client_uri: uri,
            filename: 'totp_knock_client.py', qr_data_uri: qr,
            otpauth_uri: otpUri, otpauth_qr_data_uri: otpQr,
            totp_code_6: '553056',
            preview: {
              step: 123, remaining: 17,
              current_ports: [5555, 5556, 1553, 2056],
              totp_code_6: '553056',
            },
            runtime: { running: true, last_error: '' },
            message: '密钥已生成并保存到 0600 文件',
          },
        },
        '/api/totp-knock/export-client': {
          data: {
            client_script: scriptText, client_uri: uri,
            filename: 'totp_knock_client.py', server: '203.0.113.1',
            knock_protocol: 'udp', qr_data_uri: qr,
            mode: 'draytek_totp', secret,
            otpauth_uri: otpUri, otpauth_qr_data_uri: otpQr,
            totp_code_6: '553056',
          },
        },
      },
    });
    let confirmMsg = '';
    setConfirm(ctx, (msg) => { confirmMsg = msg; return true; });
    state.totpKnock.keys_set = true;
    state.totpKnock.preview = {
      step: 1, remaining: 25,
      current_ports: [20001, 20002, 20003, 20004],
      totp_code_6: '000000',
    };
    state.totpKnock.countdown = 25;
    state.totpKnock.preview_expires_at = Date.now() + 25000;
    state.totpKnock.runtime = { running: false, last_error: 'old' };
    await state.generateTotpSecret();
    ok('generateTotpSecret 二次确认并填充一次性密钥/otpauth/二维码',
      confirmMsg.includes('已有 TOTP 密钥')
      && state.totpKnock.generated.secret === secret
      && state.totpKnock.generated.client_script === scriptText
      && state.totpKnock.generated.qr_data_uri === qr
      && state.totpKnock.generated.otpauth_uri === otpUri
      && state.totpKnock.generated.otpauth_qr_data_uri === otpQr
      && state.totpKnock.generated.totp_code_6 === '553056'
      && state.totpKnock.exported.client_script === scriptText
      && state.totpKnock.exported.otpauth_qr_data_uri === otpQr
      && state.totpKnock.exported.qr_visible === true
      && state.totpKnock.keys_set === true);
    ok('generateTotpSecret 立即用新 preview/runtime 刷新端口/验证码/倒计时',
      state.totpKnock.preview
      && state.totpKnock.preview.current_ports.join(',') === '5555,5556,1553,2056'
      && state.totpKnock.preview.totp_code_6 === '553056'
      && state.totpKnock.countdown === 17
      && state.totpKnock.preview_expires_at > Date.now()
      && state.totpKnock.runtime && state.totpKnock.runtime.running === true
      && state._totpTimer === 123);

    state.totpKnock.server = '203.0.113.1';
    await state.exportTotpClient();
    const exCall = ctx.__calls.post.find(x => x.url === '/api/totp-knock/export-client');
    ok('exportTotpClient 提交 server 并回填脚本/URI/otpauth 二维码',
      exCall && exCall.body.server === '203.0.113.1'
      && state.totpKnock.exported.client_script === scriptText
      && state.totpKnock.exported.client_uri === uri
      && state.totpKnock.exported.qr_data_uri === qr
      && state.totpKnock.exported.otpauth_uri === otpUri
      && state.totpKnock.exported.otpauth_qr_data_uri === otpQr
      && state.totpKnock.exported.totp_code_6 === '553056'
      && state.totpKnock.exported.qr_visible === true);
    state.toggleTotpQr();
    ok('toggleTotpQr 切换隐藏', state.totpKnock.exported.qr_visible === false);
    state.toggleTotpQr();
    ok('toggleTotpQr 再次切换显示', state.totpKnock.exported.qr_visible === true);

    sandbox.__copied.length = 0;
    await state.copyTotpClientScript();
    ok('copyTotpClientScript 写入剪贴板',
      sandbox.__copied.length === 1 && sandbox.__copied[0] === scriptText);

    let fetchReq = null;
    sandbox.fetch = async (url, opts) => {
      fetchReq = { url, opts, body: JSON.parse(opts.body) };
      return {
        ok: true,
        blob: async () => new sandbox.Blob([scriptText], { type: 'text/plain' }),
      };
    };
    await state.downloadTotpClient();
    const dl = sandbox.__downloads[sandbox.__downloads.length - 1];
    ok('downloadTotpClient 以 format=file 请求并下载脚本',
      fetchReq && fetchReq.url === '/api/totp-knock/export-client'
      && fetchReq.body.format === 'file'
      && fetchReq.body.server === '203.0.113.1'
      && dl && dl.download === 'totp_knock_client.py'
      && sandbox.__lastBlob.parts[0] === scriptText);

    sandbox.fetch = async () => ({
      ok: false,
      json: async () => ({ message: '尚未生成 TOTP 密钥' }),
    });
    await state.downloadTotpClient();
    ok('downloadTotpClient 失败时显示错误文案',
      state.totpKnock.error.includes('尚未生成'));

    state.clearGeneratedTotpSecret();
    ok('clearGeneratedTotpSecret 清空密钥/脚本/二维码/otpauth',
      state.totpKnock.generated.secret === ''
      && state.totpKnock.generated.client_script === ''
      && state.totpKnock.generated.otpauth_uri === ''
      && state.totpKnock.generated.otpauth_qr_data_uri === ''
      && state.totpKnock.exported.client_script === ''
      && state.totpKnock.exported.qr_data_uri === ''
      && state.totpKnock.exported.otpauth_qr_data_uri === '');

    // preview 缺失的兼容降级：清空旧预览并回退拉取配置
    const fb = makeState();
    stubApi(fb.ctx, {
      post: {
        '/api/totp-knock/generate-secret': {
          data: {
            secret, client_script: scriptText, client_uri: uri,
            filename: 'totp_knock_client.py', qr_data_uri: qr,
            otpauth_uri: otpUri, otpauth_qr_data_uri: otpQr,
            totp_code_6: '654321',
            message: '密钥已生成并保存到 0600 文件',
          },
        },
      },
      get: {
        '/api/totp-knock/config': {
          data: {
            enabled: true, mode: 'ghost_4port', period: 30, window: 1,
            port_min: 20000, port_max: 50000,
            prefix_port1: 5555, prefix_port2: 5556, server: '',
            keys_set: true,
            preview: { step: 456, remaining: 9,
                       current_ports: [20011, 20012, 20013, 20014],
                       totp_code_6: '888999' },
            runtime: { running: true, last_error: '' },
          },
        },
      },
    });
    fb.state.totpKnock.preview = {
      step: 1, remaining: 28,
      current_ports: [11111, 11112, 11113, 11114],
      totp_code_6: '000000',
    };
    fb.state.totpKnock.countdown = 28;
    fb.state.totpKnock.preview_expires_at = Date.now() + 28000;
    fb.state.totpKnock.runtime = { running: false, last_error: 'old' };
    setConfirm(fb.ctx, () => true);
    fb.state.totpKnock.keys_set = true;
    await fb.state.generateTotpSecret();
    const fbGet = fb.ctx.__calls.get.includes('/api/totp-knock/config');
    ok('generateTotpSecret preview 缺失时回退拉取配置并立即刷新预览',
      !!fbGet
      && fb.state.totpKnock.preview
      && fb.state.totpKnock.preview.current_ports.join(',') === '20011,20012,20013,20014'
      && fb.state.totpKnock.preview.totp_code_6 === '888999'
      && fb.state.totpKnock.countdown === 9
      && fb.state.totpKnock.runtime && fb.state.totpKnock.runtime.running === true
      && fb.state.totpKnock.generated.secret === secret);
  }

  sec('5b. TOTP 三态向导、只读概览、防覆盖与二维码去重');
  {
    const { ctx, state } = makeState();
    state.knockMode = 'draytek_totp';
    state.totpKnock.generated = {
      otpauth_qr_data_uri: 'otp-gen', qr_data_uri: 'ghost-gen',
      otpauth_uri: 'otpauth://gen', client_script: 'gen-script',
    };
    state.totpKnock.exported = {
      otpauth_qr_data_uri: 'otp-exp', qr_data_uri: 'ghost-exp',
      otpauth_uri: 'otpauth://exp', client_script: 'exp-script',
    };
    ok('activeTotpQrUri 在 draytek_totp 只输出 otpauth 唯一二维码',
      state.activeTotpQrUri() === 'otp-gen');
    state.totpKnock.generated.otpauth_qr_data_uri = '';
    ok('activeTotpQrUri 在 draytek_totp 回退 exported otpauth 二维码',
      state.activeTotpQrUri() === 'otp-exp');
    state.knockMode = 'ghost_4port';
    ok('activeTotpQrUri 在 ghost_4port 只输出 totpknock 唯一二维码',
      state.activeTotpQrUri() === 'ghost-gen');
    state.totpKnock.generated.qr_data_uri = '';
    ok('activeTotpQrUri 在 ghost_4port 回退 exported 二维码',
      state.activeTotpQrUri() === 'ghost-exp');
    ok('activeTotpOtpauthUri/activeTotpClientScript 去重回退顺序正确',
      state.activeTotpOtpauthUri() === 'otpauth://gen'
      && state.activeTotpClientScript() === 'gen-script'
      && (() => {
        state.totpKnock.generated.otpauth_uri = '';
        state.totpKnock.generated.client_script = '';
        return state.activeTotpOtpauthUri() === 'otpauth://exp'
          && state.activeTotpClientScript() === 'exp-script';
      })());

    state.knockMode = 'ghost_4port';
    state.savedKnockMode = 'ghost_4port';
    state.totpKnock.keys_set = true;
    state.selectKnockMode('draytek_totp');
    ok('selectKnockMode 接受并切换到 draytek_totp',
      state.knockMode === 'draytek_totp'
      && state.totpKnock.mode === 'draytek_totp');

    state.config.knock_enabled = true;
    state.knockDirty = false;
    state.knockMode = 'static';
    state.applyTotpKnockData({
      enabled: true, mode: 'draytek_totp', period: 30, window: 1,
      port_min: 20000, port_max: 50000, prefix_port1: 5555, prefix_port2: 5556,
      server: 'knock.example.com', keys_set: true, preview: null,
      runtime: { running: true, last_error: '' },
    });
    ok('applyTotpKnockData 已配置且生效时进入 summary',
      state.totpKnock.uiMode === 'summary'
      && state.savedKnockMode === 'draytek_totp'
      && state.knockMode === 'draytek_totp');
    state.selectKnockMode('ghost_4port');
    ok('selectKnockMode 切到待切换模式进入 unconfigured',
      state.totpKnock.uiMode === 'unconfigured');
    state.backToActiveKnockMode();
    ok('backToActiveKnockMode 返回已配置生效模式进入 summary',
      state.knockMode === 'draytek_totp' && state.totpKnock.uiMode === 'summary');

    state.knockMode = 'ghost_4port';
    state.savedKnockMode = 'ghost_4port';
    state.totpKnock.keys_set = true;
    state.totpKnock.uiMode = 'wizard';
    state.totpKnock.wizardStep = 1;
    state.totpKnock.period = 60;
    state.totpKnock.window = 1;
    state.totpKnock.port_min = 33333;
    state.totpKnock.server = 'edit.example.com';
    state.totpKnock.preview = null;
    state.totpKnock.countdown = 0;
    state.totpKnock.runtime = { running: false, last_error: '' };
    state.applyTotpKnockData({
      enabled: true, mode: 'ghost_4port', period: 30, window: 2,
      port_min: 20000, port_max: 50000, prefix_port1: 5555, prefix_port2: 5556,
      server: 'server.example.com', keys_set: true,
      preview: { step: 1, remaining: 12,
                 current_ports: [1, 2, 3, 4], totp_code_6: '123456' },
      runtime: { running: true, last_error: '' },
    });
    ok('向导中 applyTotpKnockData 只刷新实时字段，不覆盖表单也不退出向导',
      state.totpKnock.uiMode === 'wizard' && state.totpKnock.wizardStep === 1
      && state.totpKnock.period === 60 && state.totpKnock.window === 1
      && state.totpKnock.port_min === 33333
      && state.totpKnock.server === 'edit.example.com'
      && state.totpKnock.preview && state.totpKnock.preview.remaining === 12
      && state.totpKnock.countdown === 12
      && state.totpKnock.runtime.running === true);

    state.totpKnock.uiMode = 'unconfigured';
    state.knockMode = 'ghost_4port';
    state.savedKnockMode = 'ghost_4port';
    state.totpKnock.keys_set = true;
    state.totpKnock.period = 60;
    state.totpKnock.window = 1;
    state.totpKnock.port_min = 20000;
    state.totpKnock.port_max = 50000;
    state.totpKnock.prefix_port1 = 5555;
    state.totpKnock.prefix_port2 = 5556;
    state.totpKnock.server = 'keep.example.com';
    state.config.knock_protocol = 'tcp';
    state.startTotpWizard();
    ok('startTotpWizard 进入步骤 1 并保存完整快照',
      state.totpKnock.uiMode === 'wizard' && state.totpKnock.wizardStep === 1
      && state.totpKnock.editSnapshot
      && state.totpKnock.editSnapshot.period === 60
      && state.totpKnock.editSnapshot.port_min === 20000
      && state.totpKnock.editSnapshot.server === 'keep.example.com'
      && state.totpKnock.editSnapshot.knock_protocol === 'tcp');
    state.totpKnock.period = 120;
    state.totpKnock.window = 2;
    state.totpKnock.port_min = 21000;
    state.totpKnock.port_max = 51000;
    state.totpKnock.prefix_port1 = 5560;
    state.totpKnock.prefix_port2 = 5561;
    state.totpKnock.server = 'changed.example.com';
    state.config.knock_protocol = 'udp';
    state.cancelTotpWizard();
    ok('cancelTotpWizard 无损还原快照并回到 summary',
      state.totpKnock.period === 60 && state.totpKnock.window === 1
      && state.totpKnock.port_min === 20000 && state.totpKnock.port_max === 50000
      && state.totpKnock.prefix_port1 === 5555 && state.totpKnock.prefix_port2 === 5556
      && state.totpKnock.server === 'keep.example.com'
      && state.config.knock_protocol === 'tcp'
      && state.totpKnock.uiMode === 'summary'
      && state.totpKnock.wizardStep === 1
      && state.totpKnock.editSnapshot === null);

    state.editTotpConfig();
    ok('editTotpConfig 进入向导步骤 1 并拍快照',
      state.totpKnock.uiMode === 'wizard' && state.totpKnock.wizardStep === 1
      && state.totpKnock.editSnapshot !== null);
    state.finishTotpWizard();
    ok('finishTotpWizard 回到 summary 并清空快照',
      state.totpKnock.uiMode === 'summary' && state.totpKnock.wizardStep === 1
      && state.totpKnock.editSnapshot === null);

    stubApi(ctx, { post: { '/api/totp-knock/config': {
      data: {
        enabled: true, mode: 'ghost_4port', period: 60, window: 1,
        port_min: 20000, port_max: 50000,
        prefix_port1: 5555, prefix_port2: 5556,
        server: 'keep.example.com', keys_set: true, preview: null,
        runtime: { running: false, last_error: '' },
      },
    } } });
    state.knockMode = 'ghost_4port';
    state.savedKnockMode = 'static';
    state.totpKnock.uiMode = 'wizard';
    state.totpKnock.wizardStep = 1;
    state.totpKnock.keys_set = true;
    state.totpKnock.period = 60;
    state.totpKnock.window = 1;
    state.totpKnock.port_min = 20000;
    state.totpKnock.port_max = 50000;
    state.totpKnock.prefix_port1 = 5555;
    state.totpKnock.prefix_port2 = 5556;
    state.totpKnock.server = 'keep.example.com';
    state.totpKnock.enabled = false;
    state.totpKnock.mode = 'ghost_4port';
    const saveRet = await state.saveTotpKnockConfig();
    ok('saveTotpKnockConfig 返回 true 且向导保存后仍留在向导态',
      saveRet === true && state.totpKnock.uiMode === 'wizard'
      && state.totpKnock.wizardStep === 1);
    ok('saveTotpKnockConfig 向导保存后内存态同步 enabled/mode/生效模式',
      state.totpKnock.enabled === true && state.totpKnock.mode === 'ghost_4port'
      && state.savedKnockMode === 'ghost_4port' && state.knockMode === 'ghost_4port');
    await state.saveTotpWizardStep1();
    ok('saveTotpWizardStep1 保存成功后进入步骤 2 且更新生效模式',
      state.totpKnock.uiMode === 'wizard'
      && state.totpKnock.wizardStep === 2
      && state.savedKnockMode === 'ghost_4port');
    stubApi(ctx, { post: { '/api/totp-knock/config': Promise.reject(new Error('保存失败')) } });
    state.totpKnock.wizardStep = 1;
    await state.saveTotpWizardStep1();
    ok('saveTotpWizardStep1 保存失败时停留在步骤 1',
      state.totpKnock.uiMode === 'wizard' && state.totpKnock.wizardStep === 1
      && state.totpKnock.error.includes('保存失败'));
  }

  sec('6. 登出清理与防御');
  {
    const { ctx, state, sandbox } = makeState();
    state._totpTimer = 777;
    state.knockDirty = true;
    state.knockMessage = 'saved';
    state.spa.keys_set = true;
    state.spa.client_command = 'fwknop command';
    state.spa.fwknoprc = '[default]\n\n[ghost-firewall]';
    state.spa.generated = {
      key_b64: 'KEY', hmac_key_b64: 'HMAC',
      fwknoprc: '[ghost-firewall]', client_command: 'cmd',
      qr_data_uri: 'data:image/svg+xml;base64,AAA',
    };
    state.spa.exported = {
      fwknoprc: '[ghost-firewall]', client_command: 'cmd',
      stanza: 'ghost-firewall', server: 'x',
      qr_data_uri: 'data:image/svg+xml;base64,BBB',
      qr_visible: true,
    };
    state.totpKnock.generated = {
      secret: 'SECRET', client_script: 'script', client_uri: 'uri',
      filename: 'totp_knock_client.py', qr_data_uri: 'data:image/svg+xml;base64,CCC',
      otpauth_uri: 'otpauth://totp/x', otpauth_qr_data_uri: 'data:image/svg+xml;base64,EEE',
      totp_code_6: '553056',
    };
    state.totpKnock.exported = {
      client_script: 'script', client_uri: 'uri',
      filename: 'totp_knock_client.py',
      qr_data_uri: 'data:image/svg+xml;base64,DDD', qr_visible: true,
      otpauth_uri: 'otpauth://totp/x', otpauth_qr_data_uri: 'data:image/svg+xml;base64,FFF',
      totp_code_6: '553056',
    };
    state.totpKnock.preview = { current_ports: [1, 2, 3, 4], totp_code_6: '553056' };
    state.totpKnock.countdown = 15;
    state.totpKnock.uiMode = 'wizard';
    state.totpKnock.wizardStep = 2;
    state.totpKnock.editSnapshot = { period: 60 };
    state.wg.uiMode = 'wizard';
    state.wg.wizardStep = 2;
    state.wg.editSnapshot = { port: 51820 };
    state.clearSensitiveState();
    ok('clearSensitiveState 重置 wg 与 totpKnock 三态向导字段',
      state.wg.uiMode === 'unconfigured' && state.wg.wizardStep === 1
      && state.wg.editSnapshot === null
      && state.totpKnock.uiMode === 'unconfigured'
      && state.totpKnock.wizardStep === 1
      && state.totpKnock.editSnapshot === null);
    ok('clearSensitiveState 清空 SPA 导出/生成明文与二维码',
      state.spa.generated.key_b64 === ''
      && state.spa.generated.fwknoprc === ''
      && state.spa.generated.qr_data_uri === ''
      && state.spa.exported.fwknoprc === ''
      && state.spa.exported.qr_data_uri === ''
      && state.spa.exported.qr_visible === false
      && state.spa.client_command === ''
      && state.spa.fwknoprc === '');
    ok('clearSensitiveState 清空 TOTP 导出/生成明文/otpauth 与二维码',
      state.totpKnock.generated.secret === ''
      && state.totpKnock.generated.client_script === ''
      && state.totpKnock.generated.otpauth_uri === ''
      && state.totpKnock.generated.otpauth_qr_data_uri === ''
      && state.totpKnock.generated.totp_code_6 === ''
      && state.totpKnock.exported.client_script === ''
      && state.totpKnock.exported.qr_data_uri === ''
      && state.totpKnock.exported.otpauth_qr_data_uri === ''
      && state.totpKnock.exported.otpauth_uri === ''
      && state.totpKnock.exported.qr_visible === false
      && state.totpKnock.preview === null
      && state.totpKnock.countdown === 0);
    ok('clearSensitiveState 清理定时器与脏标记/提示',
      sandbox.__clearedIntervals.includes(777)
      && state._totpTimer === null
      && state.knockDirty === false
      && state.knockMessage === '');

    let noThrow = true;
    try {
      const fake = {
        config: {}, rp: { rules: [], certificates: [], settings: {} },
        spEditingRule: null, aliyun: {}, ddns: { services: [] },
        networkConfig: {}, knockNotify: {}, pwModal: {}, wg: null,
      };
      state.clearSensitiveState.call(fake);
    } catch (e) {
      noThrow = false;
    }
    ok('clearSensitiveState 对缺失 spa/totpKnock 的 fake this 不抛错',
      noThrow === true);
  }

  console.log('\n' + '='.repeat(74));
  console.log(' 合计: PASS=' + P + '  FAIL=' + F);
  if (F > 0) console.log(' 失败: ' + failures.join(' | '));
  else console.log(' 全部通过');
  console.log('='.repeat(74));
  process.exit(F ? 1 : 0);
})();
