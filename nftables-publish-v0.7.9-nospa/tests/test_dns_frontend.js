#!/usr/bin/env node
/**
 * DNS 设置页前端行为级判据（零外部依赖）。
 * 运行: node tests/test_dns_frontend.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const APP_JS = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(ROOT, 'frontend', 'index.html'), 'utf8');

let pass = 0;
let fail = 0;
function check(name, cond, detail = '') {
  if (cond) {
    pass++;
    console.log('  [PASS] ' + name + (detail ? ' — ' + detail : ''));
  } else {
    fail++;
    console.log('  [FAIL] ' + name + (detail ? ' — ' + detail : ''));
  }
}

// ── 1. HTML 结构与绑定检查 ────────────────────────────────────
console.log('\n=== 1. HTML 结构与 Alpine 绑定 ===');
check('侧边栏切到 dns-lan 时触发 loadDnsConfig()',
  INDEX_HTML.includes("if (item.id === 'dns-lan') loadDnsConfig();"));
check('包含上游 DNS 模式绑定 dnsPanel.upstreamMode',
  INDEX_HTML.includes('x-model="dnsPanel.upstreamMode"'));
check('包含快捷预设 x-for 且带 :key="p.id"',
  INDEX_HTML.includes('x-for="p in dnsPanel.presets" :key="p.id"'));
check('包含本地解析列表 x-for 且带索引 :key="idx"',
  INDEX_HTML.includes('x-for="(item, idx) in dnsPanel.customLocalDomains" :key="idx"'));
check('包含 DHCP Option 6 输入框绑定 dnsPanel.dhcpDnsText',
  INDEX_HTML.includes('x-model="dnsPanel.dhcpDnsText"'));
check('包含防绕过策略选择绑定 config.dns_hijack_mode',
  INDEX_HTML.includes('x-model="config.dns_hijack_mode"'));
check('包含透明劫持目标绑定 config.dns_hijack_target',
  INDEX_HTML.includes('x-model="config.dns_hijack_target"'));
check('包含 DNS 解析测试按钮 @click="runDnsTest()"',
  INDEX_HTML.includes('@click="runDnsTest()"'));

// ── 2. 在沙箱中加载 app.js 并实测各方法 ──────────────────────
console.log('\n=== 2. 前端逻辑行为测试 ===');

const calls = [];
let mockResponses = {};
let confirmAnswer = true;

const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  encodeURIComponent,
  URLSearchParams,
  Array, Object, String, Number, Boolean, Date, Math, JSON, RegExp, Error, Promise,
  window: {
    confirm: () => confirmAnswer,
    location: { href: 'https://192.168.100.1:5443/', pathname: '/', search: '', hash: '', origin: 'https://192.168.100.1:5443' },
    addEventListener: () => {},
  },
  document: {
    addEventListener: () => {},
    querySelector: () => null,
    getElementById: () => null,
    body: { classList: { add: () => {}, remove: () => {} } },
    documentElement: { classList: { add: () => {}, remove: () => {} } },
  },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  navigator: { clipboard: { writeText: async () => {} } },
  fetch: async (url, opts = {}) => {
    const method = (opts.method || 'GET').toUpperCase();
    const body = opts.body ? JSON.parse(opts.body) : null;
    calls.push({ method, url, body });
    const key = method + ' ' + url;
    const handler = mockResponses[key];
    if (!handler) {
      return { ok: true, status: 200, json: async () => ({ success: true, data: {} }), text: async () => '{}' };
    }
    const res = typeof handler === 'function' ? handler(body) : handler;
    return {
      ok: (res.status || 200) < 400,
      status: res.status || 200,
      json: async () => res.body,
      text: async () => JSON.stringify(res.body),
    };
  },
  Alpine: { data: () => {} },
};

vm.createContext(sandbox);
vm.runInContext(APP_JS, sandbox);

const app = sandbox.app();
const toasts = [];
app.showToast = (msg, type) => toasts.push({ msg, type });

(async () => {
  // 2.1 loadDnsConfig
  mockResponses['GET /api/dns/config'] = {
    body: {
      success: true,
      data: {
        uci_available: true,
        upstream: {
          mode: 'custom',
          servers: ['223.5.5.5', '119.29.29.29'],
          conditional_servers: ['/corp.lan/10.0.0.1'],
          wan_servers: ['202.96.128.86'],
          wan_source: '/tmp/resolv.conf.d/resolv.conf.auto',
        },
        local_domains: {
          auto: { domain: 'gw.example.com', ip: '192.168.100.1', entry: '/gw.example.com/192.168.100.1' },
          custom: [
            { domain: 'nas.home', ip: '192.168.100.10', entry: '/nas.home/192.168.100.10', managed: true },
            { domain: 'manual.lan', ip: '192.168.100.50', entry: '/manual.lan/192.168.100.50', managed: false },
          ],
        },
        dhcp_dns: { servers: ['192.168.100.218'], other_options_count: 1, lan_section_exists: true },
        presets: [{ id: 'ali', name: '阿里 DNS', servers: ['223.5.5.5', '223.6.6.6'] }],
      },
    },
  };

  await app.loadDnsConfig();
  check('loadDnsConfig 正确填充上游模式与列表',
    app.dnsPanel.loaded === true
    && app.dnsPanel.upstreamMode === 'custom'
    && app.dnsPanel.upstreamServersText === '223.5.5.5, 119.29.29.29');
  check('loadDnsConfig 正确填充自动和自定义本地解析',
    app.dnsPanel.autoLocalDomain.domain === 'gw.example.com'
    && app.dnsPanel.customLocalDomains.length === 2);
  check('loadDnsConfig 正确填充 DHCP Option 6',
    app.dnsPanel.dhcpDnsText === '192.168.100.218'
    && app.dnsPanel.dhcpOtherOptionsCount === 1);

  // 2.2 applyDnsPreset
  app.dnsPanel.upstreamMode = 'wan';
  app.applyDnsPreset(['1.1.1.1', '1.0.0.1']);
  check('applyDnsPreset 切换 custom 并填充预设',
    app.dnsPanel.upstreamMode === 'custom' && app.dnsPanel.upstreamServersText === '1.1.1.1, 1.0.0.1');

  // 2.3 saveDnsUpstream（reload 失败必须告警）
  mockResponses['POST /api/dns/upstream'] = {
    body: { success: true, data: { mode: 'custom', servers: ['1.1.1.1', '1.0.0.1'], reload: { ok: false, message: 'dnsmasq 未重载' } } },
  };
  await app.saveDnsUpstream();
  check('saveDnsUpstream 在 reload.ok=false 时展示告警信息',
    app.dnsPanel.upstreamMsg.includes('已保存，但') && app.dnsPanel.upstreamMsg.includes('dnsmasq 未重载'));

  // 2.4 deleteCustomLocalDomain 拦截非托管条目
  calls.length = 0;
  await app.deleteCustomLocalDomain({ domain: 'manual.lan', ip: '192.168.100.50', managed: false });
  check('deleteCustomLocalDomain 拒绝删除手工配置条目（不发 DELETE 请求）',
    calls.length === 0 && app.dnsPanel.localError.includes('手工配置'));

  // 2.5 deleteCustomLocalDomain 正常删除托管条目
  mockResponses['DELETE /api/dns/local-domains/nas.home'] = {
    body: { success: true, data: { domain: 'nas.home', reload: { ok: true, message: 'ok' } } },
  };
  await app.deleteCustomLocalDomain({ domain: 'nas.home', ip: '192.168.100.10', managed: true });
  check('deleteCustomLocalDomain 对托管条目发起 DELETE 请求',
    calls.some(c => c.method === 'DELETE' && c.url === '/api/dns/local-domains/nas.home'));

  // 2.6 addCustomLocalDomain 空输入前端拦截
  app.dnsPanel.localForm = { domain: '', ip: '' };
  await app.addCustomLocalDomain();
  check('addCustomLocalDomain 空表单给出提示',
    app.dnsPanel.localError.includes('请填写域名和目标 IP'));

  // 2.7 saveDhcpDns
  mockResponses['POST /api/dns/dhcp-dns'] = {
    body: { success: true, data: { servers: ['192.168.100.218'], reload: { ok: true, message: 'ok' } } },
  };
  app.dnsPanel.dhcpDnsText = '192.168.100.218';
  await app.saveDhcpDns();
  check('saveDhcpDns 发送正确 servers 数组',
    calls.some(c => c.method === 'POST' && c.url === '/api/dns/dhcp-dns'
      && Array.isArray(c.body.servers) && c.body.servers[0] === '192.168.100.218'));

  // 2.8 runDnsTest
  mockResponses['POST /api/dns/test'] = {
    body: { success: true, data: { ok: true, domain: 'www.baidu.com', server: '127.0.0.1:53', answers: ['110.242.68.66'], latency_ms: 12 } },
  };
  await app.runDnsTest();
  check('runDnsTest 正确保存解析测试结果',
    app.dnsPanel.testResult && app.dnsPanel.testResult.ok === true
    && app.dnsPanel.testResult.answers[0] === '110.242.68.66');

  console.log(`\n合计: ✅ ${pass}   ❌ ${fail}`);
  process.exit(fail === 0 ? 0 : 1);
})();
