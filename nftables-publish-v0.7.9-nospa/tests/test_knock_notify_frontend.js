#!/usr/bin/env node
/**
 * 端口敲门成功邮件通知前端行为级判据（零外部依赖）。
 * 运行: node tests/test_knock_notify_frontend.js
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

console.log('\n=== 1. HTML 结构与 Alpine 绑定 ===');
check('侧边栏切到 knock 时触发 loadKnockNotify()',
  INDEX_HTML.includes("if (item.id === 'knock') loadKnockNotify();"));
check('敲门页包含 SMTP 预设 x-for 且带 :key="p.id"',
  INDEX_HTML.includes('x-for="p in knockNotify.presets" :key="p.id"'));
check('包含保存邮件通知与发送测试邮件按钮',
  INDEX_HTML.includes('@click="saveKnockNotify()"') && INDEX_HTML.includes('@click="testKnockNotify()"'));
check('包含授权码输入框且绑定 knockNotify.smtp_password',
  INDEX_HTML.includes('x-model="knockNotify.smtp_password"'));

console.log('\n=== 2. 前端逻辑行为测试 ===');
const calls = [];
let mockResponses = {};

const sandbox = {
  console, setTimeout, clearTimeout, encodeURIComponent, URLSearchParams,
  Array, Object, String, Number, Boolean, Date, Math, JSON, RegExp, Error, Promise,
  window: {
    confirm: () => true,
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
    const handler = mockResponses[method + ' ' + url];
    const res = handler ? (typeof handler === 'function' ? handler(body) : handler) : { status: 200, body: { success: true, data: {} } };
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
app.showToast = () => {};

(async () => {
  mockResponses['GET /api/knock-notify/config'] = {
    body: {
      success: true,
      data: {
        enabled: true,
        wan_only: true,
        smtp_host: 'smtp.qq.com',
        smtp_port: 465,
        smtp_security: 'ssl',
        smtp_user: '123456@qq.com',
        to_email: '',
        cooldown_seconds: 60,
        password_set: true,
        presets: [{ id: 'qq', name: 'QQ 邮箱', smtp_host: 'smtp.qq.com', smtp_port: 465, smtp_security: 'ssl' }],
      },
    },
  };

  await app.loadKnockNotify();
  check('loadKnockNotify 正确填充配置与 password_set',
    app.knockNotify.loaded === true && app.knockNotify.smtp_user === '123456@qq.com' && app.knockNotify.password_set === true);

  app.applySmtpPreset({ smtp_host: 'smtp.163.com', smtp_port: 465, smtp_security: 'ssl' });
  check('applySmtpPreset 正确切换预设服务器',
    app.knockNotify.smtp_host === 'smtp.163.com' && app.knockNotify.smtp_port === 465);

  mockResponses['POST /api/knock-notify/config'] = {
    body: { success: true, data: { password_set: true } },
  };
  app.knockNotify.smtp_password = 'secret16chars';
  await app.saveKnockNotify();
  check('saveKnockNotify 提交授权码后立即清空浏览器明文输入框',
    app.knockNotify.smtp_password === '' && app.knockNotify.password_set === true
    && calls.some(c => c.method === 'POST' && c.url === '/api/knock-notify/config' && c.body && c.body.smtp_password === 'secret16chars'));

  mockResponses['POST /api/knock-notify/test'] = {
    body: { success: true, data: { to: '123456@qq.com' } },
  };
  await app.testKnockNotify();
  check('testKnockNotify 成功记录测试结果',
    app.knockNotify.testResult && app.knockNotify.testResult.ok === true && app.knockNotify.testResult.message.includes('123456@qq.com'));

  app.knockNotify.smtp_password = 'temp-unsaved-secret';
  app.clearSensitiveState();
  check('clearSensitiveState 登出时清空未保存的 SMTP 授权码',
    app.knockNotify.smtp_password === '');

  console.log(`\n合计: ✅ ${pass}   ❌ ${fail}`);
  process.exit(fail === 0 ? 0 : 1);
})();
