/* 配置保存按页隔离 + X-Config-Rev 自动同步 + WireGuard 双导出前端行为测试
 *
 * 运行: node tests/test_config_isolation_and_wg_dual_frontend.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const APP_JS_PATH = path.join(ROOT, 'frontend', 'app.js');
const INDEX_HTML_PATH = path.join(ROOT, 'frontend', 'index.html');
const APP_SRC = fs.readFileSync(APP_JS_PATH, 'utf8');
const HTML = fs.readFileSync(INDEX_HTML_PATH, 'utf8');

let P = 0, F = 0;
const failures = [];
const ok = (n, c, x) => {
  if (c) { P++; console.log('  [PASS] ' + n); }
  else { F++; failures.push(n); console.log('  [FAIL] ' + n + (x ? '  ' + x : '')); }
};
const sec = t => console.log('\n=== ' + t + ' ===');
const clone = o => JSON.parse(JSON.stringify(o));

function makeEnv() {
  const h = {
    listeners: {}, events: [], fetchCalls: [], clipboard: [],
    posts: [], gets: [], postHandler: null, getHandler: null, fetchHandler: null,
    toasts: [],
  };
  const sandbox = {
    console,
    document: {
      addEventListener: () => {},
      querySelectorAll: () => [],
      getElementById: () => null,
      createElement: () => ({ click() {}, style: {}, setAttribute() {} }),
      body: { appendChild() {}, removeChild() {} },
    },
    window: {
      addEventListener: (type, fn) => {
        if (!h.listeners[type]) h.listeners[type] = [];
        h.listeners[type].push(fn);
      },
      dispatchEvent: (ev) => {
        h.events.push(ev);
        (h.listeners[ev.type] || []).forEach(fn => fn(ev));
        return true;
      },
    },
    CustomEvent: class CustomEvent {
      constructor(type, opts) {
        this.type = type;
        this.detail = (opts && opts.detail) || null;
      }
    },
    navigator: {
      clipboard: {
        writeText: async (text) => { h.clipboard.push(text); },
      },
    },
    FormData: class FormData {
      constructor() { this.parts = []; }
      append(k, v) { this.parts.push([k, v]); }
    },
    Blob: class Blob {},
    URL: { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} },
    setTimeout: () => 0,
    clearTimeout: () => {},
    alert: () => {},
    confirm: () => false,
    __h: h,
    fetch: async (url, opts) => {
      h.fetchCalls.push({ url, opts });
      if (h.fetchHandler) return h.fetchHandler(url, opts);
      throw new Error('测试未配置 fetchHandler: ' + url);
    },
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(APP_SRC, ctx, { filename: 'app.js' });
  const state = vm.runInContext('app()', ctx);
  state.showToast = (msg, level) => h.toasts.push({ msg, level });
  return { ctx, h, state };
}

function mkResp(json, headers) {
  const hs = headers || {};
  return {
    status: 200,
    ok: true,
    headers: {
      get: (name) => {
        if (Object.prototype.hasOwnProperty.call(hs, name)) return hs[name];
        const low = String(name).toLowerCase();
        for (const k of Object.keys(hs)) {
          if (k.toLowerCase() === low) return hs[k];
        }
        return null;
      },
    },
    json: async () => json,
  };
}

function stubApi(ctx, h) {
  vm.runInContext(`
    api.get = function (url) {
      __h.gets.push(url);
      if (__h.getHandler) return Promise.resolve(__h.getHandler(url));
      return Promise.resolve({});
    };
    api.post = function (url, body) {
      const copy = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
      __h.posts.push({ url: url, body: copy });
      if (__h.postHandler) return Promise.resolve(__h.postHandler(url, body));
      return Promise.resolve({});
    };
  `, ctx);
}

async function bootWithAuthListener(env) {
  env.h.fetchHandler = async (url) => {
    if (url === '/api/auth/status') {
      return mkResp({ success: true, data: { authenticated: false, password_set: true } }, {});
    }
    return mkResp({ success: true, data: {} }, {});
  };
  await env.state.init();
  return env;
}

(async () => {
  console.log('='.repeat(74));
  console.log('配置保存隔离 + X-Config-Rev 自动同步 + WireGuard 双导出前端测试');
  console.log('='.repeat(74));

  sec('1. 静态接线：按页 scope 按钮 / 脏提示 / 撤销 / 双标签弹窗');
  {
    const scoped = [...HTML.matchAll(/saveConfig\('([a-z]+)'\)/g)].map(m => m[1]);
    ok('7 个保存按钮全部带 scope 参数',
      scoped.length === 7
      && ['network', 'knock', 'forward', 'security', 'log', 'foreign', 'dns']
        .every(s => scoped.includes(s)),
      JSON.stringify(scoped));
    ok('不再存在裸 saveConfig() 调用',
      !/@click="saveConfig\(\)"/.test(HTML) && !/saveConfig\(\)"/.test(HTML));
    ok('7 个页面均有未保存提示与撤销本页改动按钮',
      ['network', 'knock', 'forward', 'security', 'log', 'foreign', 'dns']
        .every(s => HTML.includes("isScopeDirty('" + s + "')")
          && HTML.includes("resetScopeConfig('" + s + "')")));
    const modalStart = HTML.indexOf('WireGuard 配置 / 二维码弹窗');
    const modal = modalStart >= 0 ? HTML.slice(modalStart) : '';
    ok('WG 弹窗有 WireGuard/Shadowrocket 双标签切换',
      modal.includes("wg.qrModal.tab = 'wireguard'")
      && modal.includes("wg.qrModal.tab = 'shadowrocket'")
      && modal.includes('WireGuard（官方客户端）')
      && modal.includes('Shadowrocket（小火箭）'));
    ok('Shadowrocket 标签展示二维码/URI/字段对照/分流规则与复制按钮',
      modal.includes('shadowrocket_qr_data_uri')
      && modal.includes('shadowrocket_uri')
      && modal.includes('shadowrocket_fields')
      && modal.includes('shadowrocket_rules')
      && modal.includes('copyShadowrocketUri()')
      && modal.includes('copyShadowrocketRules()'));
    ok('WireGuard 二维码下方注明 Shadowrocket 可直接复用',
      modal.includes('Shadowrocket（小火箭）也可直接扫描此二维码复用导入；如需分流规则参考，可切换到上方「Shadowrocket（小火箭）」标签。'));
    const emojiRe = /[\u{1F000}-\u{1FAFF}\u2600-\u27BF\uFE0F]/u;
    const hintStart = modal.indexOf('bg-amber-50 border border-amber-200');
    const hintEnd = hintStart >= 0
      ? modal.indexOf('shadowrocket_uri', hintStart) : -1;
    const hintBlock = hintStart >= 0 && hintEnd > hintStart
      ? modal.slice(hintStart, hintEnd) : '';
    ok('Shadowrocket 标签页注明跳过代理与 TUN 旁路路由私网段提示且无 emoji',
      hintBlock.length > 0
      && hintBlock.includes('内网访问提示：')
      && hintBlock.includes('跳过代理')
      && hintBlock.includes('TUN 旁路路由')
      && hintBlock.includes('192.168.0.0/16')
      && hintBlock.includes('10.0.0.0/8')
      && !emojiRe.test(hintBlock));
    ok('WG 弹窗不使用 x-html',
      modal !== '' && !modal.includes('x-html'));
  }

  sec('2. api.request 收到 X-Config-Rev 自动同步版本号');
  {
    const env = await bootWithAuthListener(makeEnv());
    const { ctx, h, state } = env;
    ok('init() 已注册 config-rev-updated 监听',
      typeof state._onConfigRevUpdated === 'function'
      && Array.isArray(h.listeners['config-rev-updated'])
      && h.listeners['config-rev-updated'].length >= 1);
    state.config = { config_rev: 'rev-old' };
    state.savedConfig = { config_rev: 'rev-old' };
    h.fetchHandler = async () => mkResp(
      { success: true, data: { ok: true } }, { 'X-Config-Rev': 'rev-new' });
    await vm.runInContext('api.get("/api/any-write")', ctx);
    ok('响应头 X-Config-Rev 派发 config-rev-updated 事件',
      h.events.some(e => e.type === 'config-rev-updated'
        && e.detail && e.detail.config_rev === 'rev-new'));
    ok('config.config_rev 与 savedConfig.config_rev 自动更新',
      state.config.config_rev === 'rev-new'
      && state.savedConfig.config_rev === 'rev-new',
      JSON.stringify({ c: state.config, s: state.savedConfig }));

    h.fetchHandler = async () => mkResp({ success: true, data: {} }, {});
    await vm.runInContext('api.get("/api/read-only")', ctx);
    ok('响应不带 X-Config-Rev 时保留已有版本号',
      state.config.config_rev === 'rev-new'
      && state.savedConfig.config_rev === 'rev-new');

    // 直接 fetch() 的反代证书上传分支也同步响应头版本号
    state.config.config_rev = 'rev-before-upload';
    state.savedConfig.config_rev = 'rev-before-upload';
    state.rpUploadDomain = 'upload.example.com';
    state.$refs = {
      rpCertFile: { files: [{}], value: '' },
      rpKeyFile: { files: [{}], value: '' },
    };
    state.loadReverseProxy = async () => {};
    h.fetchHandler = async (url) => {
      if (url === '/api/reverse-proxy/certificates/upload') {
        return mkResp(
          { success: true, data: { replaced: false } },
          { 'X-Config-Rev': 'rev-after-upload' });
      }
      return mkResp({ success: true, data: {} }, {});
    };
    await state.uploadRpCert();
    ok('直接 fetch 上传证书成功后也同步版本号',
      state.config.config_rev === 'rev-after-upload'
      && state.savedConfig.config_rev === 'rev-after-upload',
      JSON.stringify({ c: state.config.config_rev, s: state.savedConfig.config_rev }));
  }

  sec('3. 按页隔离保存：只提交当前页改动，其他页草稿不串味');
  {
    const env = makeEnv();
    const { ctx, h, state } = env;
    stubApi(ctx, h);
    state.loadWanDetect = async () => {};
    const base = {
      config_rev: 'rev1',
      wan_if_mode: 'manual', wan_if: 'wan0',
      router_ip4: '192.168.100.1', router_ip6: '',
      knock1_port: 4001, knock2_port: 4002, knock3_port: 4003, knock4_port: 4004,
      knock_protocol: 'udp', whitelist_timeout: 18000,
      forward_rules: [{ name: 'f1' }],
      access_mode: 'lan', trusted_ip4: '192.168.100.1', trusted_ip6: '',
      lan_allowed_ports: '', luci_enabled: false,
      server_ssh_open: false, server_ssh_port: 22,
      ipv6_wan_lan_log: false, wan_drop_log: false, lan_drop_log: false,
      forward_log: false, whitelist_access_log: false,
      china_ip_block: false, foreign_scan_log: false,
      dns_lan_resolver_enabled: false, dns_lan_servers: '',
      dns_lan_log: false, dns_hijack_mode: 'drop', dns_hijack_target: '',
      unrelated_key: 'keep-me',
    };
    state.config = clone(base);
    state.savedConfig = clone(base);

    // A 页（network）与 C 页（log）改草稿但不保存
    state.config.wan_if = 'wanDRAFT';
    state.config.router_ip4 = '10.9.9.1';
    state.config.wan_drop_log = true;
    // B 页（dns）改动并保存
    state.config.dns_lan_resolver_enabled = true;
    state.config.dns_lan_servers = '1.1.1.1';
    state.config.dns_lan_log = true;

    let postConfigResp = { data: { config_rev: 'rev2', risks: [] } };
    h.postHandler = async (url) => {
      if (url === '/api/rules/preview-changes') {
        return { data: { diff: { has_changes: true }, risks: [], new_rules_text: 'x' } };
      }
      if (url === '/api/config') return postConfigResp;
      return {};
    };

    ok('保存前 network/log 脏，dns 也脏',
      state.isScopeDirty('network') === true
      && state.isScopeDirty('log') === true
      && state.isScopeDirty('dns') === true);

    await state.saveConfig('dns');
    const preview = h.posts[0] || {};
    const proposed = (preview.body && preview.body.proposed) || {};
    ok('preview-changes 只含 dns 页改动',
      preview.url === '/api/rules/preview-changes'
      && proposed.dns_lan_resolver_enabled === true
      && proposed.dns_lan_servers === '1.1.1.1'
      && proposed.dns_lan_log === true,
      JSON.stringify(proposed));
    ok('preview-changes 不含其他页未保存草稿',
      proposed.wan_if === 'wan0' && proposed.router_ip4 === '192.168.100.1'
      && proposed.wan_drop_log === false,
      JSON.stringify({ wan_if: proposed.wan_if,
        router_ip4: proposed.router_ip4, wan_drop_log: proposed.wan_drop_log }));
    ok('preview-changes 携带基线未改动字段与最新版本号',
      proposed.unrelated_key === 'keep-me'
      && proposed.forward_rules[0].name === 'f1'
      && proposed.config_rev === 'rev1');
    ok('diffModal 记录 pendingScope=dns',
      state.diffModal.pendingScope === 'dns'
      && !!state.diffModal.pendingConfig);

    await state.confirmSaveConfig();
    const saveCall = h.posts.find(p => p.url === '/api/config') || {};
    const body = saveCall.body || {};
    ok('POST /api/config 请求体只含 dns 页改动 + confirm=true',
      body.confirm === true
      && body.dns_lan_resolver_enabled === true
      && body.dns_lan_servers === '1.1.1.1'
      && body.wan_if === 'wan0'
      && body.wan_drop_log === false
      && body.config_rev === 'rev1',
      JSON.stringify({ dns: body.dns_lan_resolver_enabled,
        wan_if: body.wan_if, wan_drop: body.wan_drop_log }));
    ok('保存成功后版本号更新到 config 与 savedConfig',
      state.config.config_rev === 'rev2'
      && state.savedConfig.config_rev === 'rev2');
    ok('savedConfig 只同步 dns 页，network/log 草稿原样保留',
      state.savedConfig.dns_lan_resolver_enabled === true
      && state.savedConfig.dns_lan_log === true
      && state.savedConfig.wan_if === 'wan0'
      && state.config.wan_if === 'wanDRAFT'
      && state.config.wan_drop_log === true,
      JSON.stringify({ savedWan: state.savedConfig.wan_if,
        draftWan: state.config.wan_if }));
    ok('保存后 network/log 仍脏，dns 已干净',
      state.isScopeDirty('network') === true
      && state.isScopeDirty('log') === true
      && state.isScopeDirty('dns') === false);

    state.resetScopeConfig('network');
    ok('resetScopeConfig(network) 只还原该页字段',
      state.config.wan_if === 'wan0'
      && state.config.router_ip4 === '192.168.100.1'
      && state.config.dns_lan_resolver_enabled === true
      && state.config.wan_drop_log === true);
    ok('重置后 network 干净，dns 仍保持已保存值，log 仍脏',
      state.isScopeDirty('network') === false
      && state.isScopeDirty('dns') === false
      && state.isScopeDirty('log') === true);
  }

  sec('4. knock 页面超时时间脏检测与撤销');
  {
    const env = makeEnv();
    const { state } = env;
    const base = {
      config_rev: 'r1',
      knock1_port: 4001, knock2_port: 4002, knock3_port: 4003, knock4_port: 4004,
      knock_protocol: 'udp', whitelist_timeout: 18000,
    };
    state.config = clone(base);
    state.savedConfig = clone(base);
    state.whitelistTimeoutValue = 5;
    state.whitelistTimeoutUnit = 'h';
    ok('初始 knock 不脏', state.isScopeDirty('knock') === false);
    state.config.knock1_port = 60001;
    state.whitelistTimeoutValue = 30;
    state.whitelistTimeoutUnit = 'm';
    state.knockDirty = true;
    ok('修改端口与超时后 knock 标记为脏', state.isScopeDirty('knock') === true);
    state.resetScopeConfig('knock');
    ok('撤销 knock 同时还原端口、超时显示与脏标记',
      state.config.knock1_port === 4001
      && state.config.whitelist_timeout === 18000
      && state.whitelistTimeoutValue === 5
      && state.whitelistTimeoutUnit === 'h'
      && state.knockDirty === false
      && state.isScopeDirty('knock') === false,
      JSON.stringify({ port: state.config.knock1_port,
        v: state.whitelistTimeoutValue, u: state.whitelistTimeoutUnit }));
  }

  sec('5. WG 弹窗双标签数据填充、复制与敏感清空');
  {
    const env = makeEnv();
    const { ctx, h, state } = env;
    stubApi(ctx, h);
    state.loadWgStatus = async () => {};
    const data = {
      peer: { id: 'p1', name: 'phone' },
      client_conf: '[Interface]\nPrivateKey = WG-PRIVATE',
      qr_data_uri: 'data:image/svg+xml;base64,CONFQR',
      shadowrocket_uri: 'wg://vpn.example.com:51820?privateKey=WG-PRIVATE#phone',
      shadowrocket_qr_data_uri: 'data:image/svg+xml;base64,SRQR',
      shadowrocket_rules: 'IP-CIDR,10.66.0.0/24,phone,no-resolve',
      shadowrocket_fields: { name: 'phone', server: 'vpn.example.com',
        port: 51820, private_key: 'WG-PRIVATE', preshared_key: 'PSK-1',
        ip: '10.66.0.2', mtu: 1420, dns: '1.1.1.1', keepalive: 25 },
    };
    h.getHandler = (url) => {
      if (url === '/api/wg/peers/p1/config') return { data: data };
      return {};
    };
    await state.openWgPeerQr({ id: 'p1', name: 'phone' });
    ok('openWgPeerQr 填充双导出字段并默认 tab=wireguard',
      state.wg.qrModal.show === true
      && state.wg.qrModal.tab === 'wireguard'
      && state.wg.qrModal.client_conf === data.client_conf
      && state.wg.qrModal.qr_data_uri === data.qr_data_uri
      && state.wg.qrModal.shadowrocket_uri === data.shadowrocket_uri
      && state.wg.qrModal.shadowrocket_qr_data_uri === data.shadowrocket_qr_data_uri
      && state.wg.qrModal.shadowrocket_rules === data.shadowrocket_rules
      && state.wg.qrModal.shadowrocket_fields.private_key === 'WG-PRIVATE',
      JSON.stringify(state.wg.qrModal).slice(0, 200));

    state.wg.qrModal.tab = 'shadowrocket';
    ok('可切换到 shadowrocket 标签', state.wg.qrModal.tab === 'shadowrocket');

    await state.copyShadowrocketUri();
    await state.copyShadowrocketRules();
    ok('复制 wg:// 链接与分流规则写入剪贴板',
      h.clipboard[0] === data.shadowrocket_uri
      && h.clipboard[1] === data.shadowrocket_rules,
      JSON.stringify(h.clipboard));

    state.closeWgQrModal();
    ok('closeWgQrModal 清空全部 Shadowrocket 敏感字段并重置标签',
      state.wg.qrModal.show === false
      && state.wg.qrModal.tab === 'wireguard'
      && state.wg.qrModal.client_conf === ''
      && state.wg.qrModal.qr_data_uri === ''
      && state.wg.qrModal.shadowrocket_uri === ''
      && state.wg.qrModal.shadowrocket_qr_data_uri === ''
      && state.wg.qrModal.shadowrocket_rules === ''
      && state.wg.qrModal.shadowrocket_fields === null,
      JSON.stringify(state.wg.qrModal));

    h.postHandler = async (url) => {
      if (url === '/api/wg/peers') {
        return {
          data: {
            peer: { id: 'p2', name: 'tablet' },
            client_conf: '[Interface]\nPrivateKey = NEW',
            qr_data_uri: 'data:image/svg+xml;base64,NEWCONF',
            shadowrocket_uri: 'wg://vpn.example.com:51820?privateKey=NEW#tablet',
            shadowrocket_qr_data_uri: 'data:image/svg+xml;base64,NEWSR',
            shadowrocket_rules: 'IP-CIDR,10.66.0.0/24,tablet,no-resolve',
            shadowrocket_fields: { name: 'tablet', server: 'vpn.example.com' },
          },
        };
      }
      return {};
    };
    state.wg.newPeer.name = 'tablet';
    state.wg.newPeer.allowed_mode = 'lan';
    await state.addWgPeer();
    ok('addWgPeer 新建后立即填充双导出字段',
      state.wg.qrModal.show === true
      && state.wg.qrModal.tab === 'wireguard'
      && state.wg.qrModal.shadowrocket_uri.includes('#tablet')
      && state.wg.qrModal.shadowrocket_qr_data_uri
        === 'data:image/svg+xml;base64,NEWSR'
      && state.wg.qrModal.shadowrocket_rules.includes('tablet')
      && state.wg.qrModal.shadowrocket_fields.name === 'tablet');

    state.savedConfig = { config_rev: 'r-secret' };
    state.clearSensitiveState();
    ok('clearSensitiveState 清空 WG 双导出与 savedConfig',
      state.savedConfig === null
      && state.wg.qrModal.tab === 'wireguard'
      && state.wg.qrModal.shadowrocket_uri === ''
      && state.wg.qrModal.shadowrocket_qr_data_uri === ''
      && state.wg.qrModal.shadowrocket_rules === ''
      && state.wg.qrModal.shadowrocket_fields === null,
      JSON.stringify(state.wg.qrModal));
  }

  console.log('\n' + '='.repeat(74));
  console.log(' 合计: PASS=' + P + '  FAIL=' + F);
  if (F) {
    console.log(' 失败项:');
    failures.forEach(f => console.log('   - ' + f));
    process.exit(1);
  }
  console.log(' 全部通过');
  console.log('='.repeat(74));
})();
