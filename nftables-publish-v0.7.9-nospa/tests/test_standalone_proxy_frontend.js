/* 独立反代（免认证网关登录）前端行为测试（Node + vm 沙箱，无 npm 依赖）
 *
 * 运行: node tests/test_standalone_proxy_frontend.js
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
    document: { addEventListener: () => {}, querySelectorAll: () => [] },
    window: { addEventListener: () => {} },
    setTimeout: () => 0,
    clearTimeout: () => {},
    fetch: () => { throw new Error('测试里不应直接调 fetch'); },
    alert: () => {},
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(APP_JS, 'utf8'), ctx, { filename: 'app.js' });
  return { ctx, state: vm.runInContext('app()', ctx) };
}

function stubApi(ctx, responses, errors) {
  const calls = { get: [], post: [], put: [], del: [] };
  ctx.__calls = calls;
  ctx.__resp = responses || {};
  ctx.__err = errors || {};
  vm.runInContext(
    `api.get = function (u) {
       __calls.get.push(u);
       if (__err.get) return Promise.reject(new Error(__err.get));
       return Promise.resolve(__resp.get && __resp.get[u] ? __resp.get[u] : {});
     };
     api.post = function (u, b) {
       __calls.post.push({ url: u, body: b });
       if (__err.post) return Promise.reject(new Error(__err.post));
       return Promise.resolve({});
     };
     api.put = function (u, b) {
       __calls.put.push({ url: u, body: b });
       if (__err.put) return Promise.reject(new Error(__err.put));
       return Promise.resolve({});
     };
     api.delete = function (u) {
       __calls.del.push(u);
       if (__err.del) return Promise.reject(new Error(__err.del));
       return Promise.resolve({});
     };`, ctx);
  return calls;
}

function setConfirm(ctx, fn) {
  ctx.__confirm = fn;
  vm.runInContext('confirm = function (msg) { return __confirm(msg); };', ctx);
}

const tick = () => new Promise(r => setTimeout(r, 0));

(async () => {
  console.log('='.repeat(74));
  console.log('独立反代（免认证网关登录）前端行为测试');
  console.log('='.repeat(74));

  sec('1. 页面标签分离与静态安全');
  {
    const html = fs.readFileSync(INDEX_HTML, 'utf8');
    const tabBlock = html.slice(html.indexOf('<button @click="rpTab = \'rules\'"'),
                                html.indexOf('<div x-show="rpTab === \'rules\'">'));
    ok('四个子标签按钮存在且顺序正确',
      tabBlock.indexOf('rpTab = \'rules\'') >= 0
      && tabBlock.indexOf('rpTab = \'standalone\'') > tabBlock.indexOf('rpTab = \'rules\'')
      && tabBlock.indexOf('rpTab = \'certs\'') > tabBlock.indexOf('rpTab = \'standalone\'')
      && tabBlock.indexOf('rpTab = \'settings\'') > tabBlock.indexOf('rpTab = \'certs\''));
    ok('四个标签文案分别为认证网关规则/独立反代/SSL 证书/全局设置',
      /认证网关规则/.test(tabBlock) && /独立反代/.test(tabBlock)
      && /SSL 证书/.test(tabBlock) && /全局设置/.test(tabBlock));
    ok('独立反代面板只在 rpTab === standalone 显示',
      html.includes('<div x-show="rpTab === \'standalone\'">'));
    ok('认证网关配置卡片只在 rpTab === rules 显示',
      html.includes('x-show="rpTab === \'rules\'"'));
    const start = html.indexOf('<div x-show="rpTab === \'standalone\'">');
    const end = html.indexOf('<div x-show="rpTab === \'certs\'">', start);
    const block = html.slice(start, end);
    ok('独立反代区域包含定位说明文案',
      block.includes('独立端口运行、不经过认证网关登录页')
      && block.includes('默认仍受敲门/SPA 保护'));
    ok('独立反代区域有三档访问模式与说明',
      block.includes('lan_only') && block.includes('knock_required')
      && block.includes('public_direct') && block.includes('spAccessModeLabel'));
    ok('独立反代区域含端口冲突提示与表单错误提示',
      block.includes('spPortConflict') && block.includes('spRuleError'));
    ok('独立反代区域含高风险提示、证书下拉、禁 IP 直连与 WebSocket',
      block.includes('公网直放') && block.includes('sp.certificates')
      && block.includes('reject_direct_ip') && block.includes('websocket')
      && block.includes('client_max_body_size'));
    ok('独立反代区域不含 x-html 与外部链接',
      !block.includes('x-html') && !/<(?:a|script|iframe|link|img)\b/i.test(block)
      && !/\b(?:href|src)\s*=/.test(block));
    ok('独立反代区域不包含 emoji',
      !/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(block));
  }

  sec('2. 初始状态与清理');
  {
    const { state } = makeState();
    ok('sp 初始结构完整',
      state.sp && Array.isArray(state.sp.rules) && Array.isArray(state.sp.certificates)
      && state.sp.gateway_port === 8443 && state.sp.loading === false,
      JSON.stringify(state.sp));
    ok('spEditingRule 初始为 null', state.spEditingRule === null);

    state.sp.rules = [{ id: 'sp_11111111', name: 'Emby' }];
    state.sp.certificates = [{ id: 'cert_001' }];
    state.sp.gateway_port = 9443;
    state.spEditingRule = { name: 'x' };
    state.clearSensitiveState();
    ok('clearSensitiveState 清空独立反代状态',
      state.sp.rules.length === 0 && state.sp.certificates.length === 0
      && state.sp.gateway_port === 8443 && state.sp.loading === false,
      JSON.stringify(state.sp));
    ok('clearSensitiveState 清空编辑态', state.spEditingRule === null);
  }

  sec('3. 加载与访问模式文案');
  {
    const { ctx, state } = makeState();
    const calls = stubApi(ctx, {
      get: {
        '/api/standalone-proxy/rules': {
          data: {
            rules: [{ id: 'sp_11111111', name: 'Emby', listen_port: 8445,
                      domain: 'emby.home.example', access_url: 'https://emby.home.example:8445/' }],
            certificates: [{ id: 'cert_001', domain: 'home.example' }],
            gateway_port: 8445,
          },
        },
      },
    });
    await state.loadStandaloneProxy();
    await tick();
    ok('loadStandaloneProxy 调用正确接口',
      calls.get.length === 1 && calls.get[0] === '/api/standalone-proxy/rules',
      JSON.stringify(calls.get));
    ok('loadStandaloneProxy 解包 data 信封并填充规则与证书',
      state.sp.rules.length === 1 && state.sp.rules[0].id === 'sp_11111111'
      && state.sp.certificates.length === 1 && state.sp.gateway_port === 8445,
      JSON.stringify(state.sp));
    ok('访问模式文案映射正确',
      state.spAccessModeLabel('lan_only') === '仅内网'
      && state.spAccessModeLabel('knock_required') === '敲门直连'
      && state.spAccessModeLabel('public_direct') === '公网直放'
      && state.spAccessModeLabel('unknown') === '敲门直连');

    const { ctx: ctx2, state: s2 } = makeState();
    const toasts = [];
    s2.showToast = (m, t) => toasts.push({ m, t });
    stubApi(ctx2, {}, { get: '网络断了' });
    await s2.loadStandaloneProxy();
    await tick();
    ok('加载失败弹错误提示且不抛异常',
      toasts.length === 1 && toasts[0].t === 'error' && /加载独立反代失败/.test(toasts[0].m),
      JSON.stringify(toasts));
  }

  sec('4. 新建/编辑/取消表单');
  {
    const { state } = makeState();
    state.newSpRule();
    const r = state.spEditingRule;
    ok('newSpRule 默认值安全（HTTPS/禁 IP 直连/敲门/WS 开启）',
      r && r.ssl_enabled === true && r.reject_direct_ip === true
      && r.access_mode === 'knock_required' && r.websocket === true
      && r.client_max_body_size === '100m' && r.enabled === true,
      JSON.stringify(r));
    ok('newSpRule 不自动填端口与目标',
      r.listen_port === '' && r.target_host === '' && r.target_port === '');

    state.sp.rules = [{
      id: 'sp_11111111', name: 'Emby', listen_port: 8445,
      domain: 'emby.home.example', ssl_enabled: false,
      reject_direct_ip: false, websocket: false, access_mode: 'lan_only',
      target_host: '192.168.100.50', target_port: 8096,
      client_max_body_size: '', access_url: 'http://emby.home.example:8445/',
    }];
    state.editSpRule(0);
    ok('editSpRule 复制规则并记录 _editIndex',
      state.spEditingRule._editIndex === 0 && state.spEditingRule.id === 'sp_11111111');
    ok('editSpRule 不修改原规则对象',
      state.sp.rules[0]._editIndex === undefined);
    ok('editSpRule 归一化缺失字段',
      state.spEditingRule.ssl_enabled === false
      && state.spEditingRule.reject_direct_ip === false
      && state.spEditingRule.websocket === false
      && state.spEditingRule.access_mode === 'lan_only'
      && state.spEditingRule.client_max_body_size === '100m');
    state.cancelSpEdit();
    ok('cancelSpEdit 关闭编辑态', state.spEditingRule === null);
  }

  sec('5. 端口冲突前置校验');
  {
    const { state } = makeState();
    state.gw.gateway_port = 8443;
    state.sp.gateway_port = 8443;
    state.sp.rules = [
      { id: 'sp_11111111', name: 'A', listen_port: 8445, ssl_enabled: true,
        enabled: true, domain: 'a.home.example', reject_direct_ip: true },
      { id: 'sp_22222222', name: 'B', listen_port: 8445, ssl_enabled: true,
        enabled: true, domain: 'b.home.example', reject_direct_ip: true },
      { id: 'sp_33333333', name: 'C', listen_port: 8080, ssl_enabled: false,
        enabled: true, domain: '', reject_direct_ip: false },
    ];
    const base = { listen_port: 9443, ssl_enabled: true, domain: 'x.home.example',
                   reject_direct_ip: true, enabled: true };
    ok('端口非数字报错', /1-65535/.test(state.spPortConflict({ ...base, listen_port: 'abc' })));
    ok('端口 0 与 65536 越界报错',
      /1-65535/.test(state.spPortConflict({ ...base, listen_port: 0 }))
      && /1-65535/.test(state.spPortConflict({ ...base, listen_port: 65536 })));
    ok('5443 面板端口冲突报错',
      /5443/.test(state.spPortConflict({ ...base, listen_port: 5443 })));
    ok('8443 认证网关端口冲突报错',
      /8443/.test(state.spPortConflict({ ...base, listen_port: 8443 })));
    ok('8444 认证服务端口冲突报错',
      /8444/.test(state.spPortConflict({ ...base, listen_port: 8444 })));
    ok('sp.gateway_port 优先于 gw.gateway_port',
      /9443/.test(state.spPortConflict({ ...base, listen_port: 9443 }))
      || (state.sp.gateway_port = 9443, /9443/.test(state.spPortConflict({ ...base, listen_port: 9443 }))));
    state.sp.gateway_port = 8443;
    ok('同端口 HTTPS/HTTP 混用报错',
      /不能混用/.test(state.spPortConflict({
        ...base, listen_port: 8080, ssl_enabled: true, domain: 'x.home.example' })));
    ok('同端口多条规则缺域名报错',
      /必须填写域名/.test(state.spPortConflict({
        ...base, listen_port: 8445, domain: '' })));
    ok('同端口域名重复（大小写不敏感）报错',
      /重复/.test(state.spPortConflict({
        ...base, listen_port: 8445, domain: 'A.HOME.EXAMPLE.' })));
    ok('同端口不同域名合法',
      state.spPortConflict({ ...base, listen_port: 8445, domain: 'c.home.example' }) === '');
    ok('编辑自身时不与自己冲突',
      state.spPortConflict({ ...base, id: 'sp_11111111', listen_port: 8445,
        domain: 'a.home.example' }) === '');
    ok('同端口已有规则时缺域名报错',
      /必须填写域名/.test(state.spPortConflict({
        ...base, listen_port: 8080, ssl_enabled: false,
        reject_direct_ip: false, domain: '' })));
    ok('新规则开启禁 IP 直连时同端口已有缺域名规则报错',
      /所有规则都必须填写域名/.test(state.spPortConflict({
        ...base, listen_port: 8080, ssl_enabled: false,
        reject_direct_ip: true, domain: 'x.home.example' })));
  }

  sec('6. 表单字段前置校验');
  {
    const { state } = makeState();
    const good = { name: 'Emby', domain: 'emby.home.example', ssl_enabled: true,
                   reject_direct_ip: true, target_host: '192.168.100.50',
                   target_port: 8096, client_max_body_size: '100m' };
    ok('合法表单无错误', state.spRuleError(good) === '', state.spRuleError(good));
    ok('空名称报错', /名称/.test(state.spRuleError({ ...good, name: '  ' })));
    ok('域名带协议/端口/路径报错',
      /只填主机名/.test(state.spRuleError({ ...good, domain: 'http://a.example' }))
      && /只填主机名/.test(state.spRuleError({ ...good, domain: 'a.example:8445' }))
      && /只填主机名/.test(state.spRuleError({ ...good, domain: 'a.example/x' })));
    ok('通配符与下划线域名报错',
      /[*]/.test(state.spRuleError({ ...good, domain: '*.example.com' }))
      && /下划线/.test(state.spRuleError({ ...good, domain: 'a_b.example.com' })));
    ok('localhost 域名报错',
      /localhost/.test(state.spRuleError({ ...good, domain: 'localhost' }))
      && /localhost/.test(state.spRuleError({ ...good, domain: 'a.localhost' })));
    ok('无点单段名与纯数字 TLD 报错',
      /格式不对/.test(state.spRuleError({ ...good, domain: 'router' }))
      && /纯数字/.test(state.spRuleError({ ...good, domain: 'example.123' })));
    ok('禁 IP 直连缺域名报错',
      /域名/.test(state.spRuleError({ ...good, domain: '' })));
    ok('禁 IP 直连关闭 SSL 报错',
      /HTTPS/.test(state.spRuleError({ ...good, ssl_enabled: false })));
    ok('关闭禁 IP 直连后允许空域名',
      state.spRuleError({ ...good, domain: '', ssl_enabled: false,
        reject_direct_ip: false }) === '');
    ok('目标主机为空或含空格报错',
      /目标主机/.test(state.spRuleError({ ...good, target_host: '' }))
      && /空格/.test(state.spRuleError({ ...good, target_host: 'a b' })));
    ok('目标端口非法报错',
      /目标端口/.test(state.spRuleError({ ...good, target_port: 'abc' }))
      && /目标端口/.test(state.spRuleError({ ...good, target_port: 70000 })));
    ok('请求体上限格式非法报错',
      /请求体上限/.test(state.spRuleError({ ...good, client_max_body_size: '10MB' })));
  }

  sec('7. 保存/删除/启停 API 行为');
  {
    const { ctx, state } = makeState();
    const toasts = [];
    state.showToast = (m, t) => toasts.push({ m, t });
    const calls = stubApi(ctx, {
      get: {
        '/api/standalone-proxy/rules': {
          data: { rules: [], certificates: [], gateway_port: 8443 },
        },
      },
    });
    state.spEditingRule = {
      name: 'Emby', listen_port: '8445', domain: 'Emby.Home.Example.',
      ssl_enabled: true, cert_id: '', reject_direct_ip: true,
      access_mode: 'knock_required', target_protocol: 'http',
      target_host: ' 192.168.100.50 ', target_port: '8096', websocket: true,
      client_max_body_size: '100m', comment: '', enabled: true,
      access_url: 'https://emby.home.example:8445/',
    };
    await state.saveSpRule();
    await tick();
    ok('新建提交 POST /api/standalone-proxy/rules',
      calls.post.length === 1 && calls.post[0].url === '/api/standalone-proxy/rules',
      JSON.stringify(calls.post));
    const b = calls.post[0] && calls.post[0].body;
    ok('提交前规范化端口/域名/主机并删除前端字段',
      b && b.listen_port === 8445 && b.target_port === 8096
      && b.domain === 'emby.home.example' && b.target_host === '192.168.100.50'
      && b._editIndex === undefined && b.access_url === undefined,
      JSON.stringify(b));
    ok('保存成功后关闭编辑态并刷新列表',
      state.spEditingRule === null && calls.get.length === 1,
      JSON.stringify(calls.get));
    ok('保存成功弹提示', toasts.length === 1 && toasts[0].t === 'success',
      JSON.stringify(toasts));

    const { ctx: ctx2, state: s2 } = makeState();
    const calls2 = stubApi(ctx2, {});
    const toasts2 = [];
    s2.showToast = (m, t) => toasts2.push({ m, t });
    s2.spEditingRule = { name: '', listen_port: 'not-a-port' };
    await s2.saveSpRule();
    await tick();
    ok('前置校验失败不发请求',
      calls2.post.length === 0 && calls2.put.length === 0,
      JSON.stringify(calls2));
    ok('前置校验失败弹错误提示',
      toasts2.length === 1 && toasts2[0].t === 'error' && toasts2[0].m.length > 0,
      JSON.stringify(toasts2));

    const { ctx: ctx3, state: s3 } = makeState();
    const calls3 = stubApi(ctx3, {
      get: { '/api/standalone-proxy/rules': { data: { rules: [], certificates: [], gateway_port: 8443 } } },
    });
    s3.sp.rules = [{ id: 'sp_abcdef12', name: 'Old', listen_port: 8445,
                     domain: 'old.home.example', ssl_enabled: true,
                     reject_direct_ip: true, enabled: true }];
    s3.editSpRule(0);
    s3.spEditingRule.listen_port = '8446';
    s3.spEditingRule.domain = 'new.home.example';
    s3.spEditingRule.target_host = '192.168.100.51';
    s3.spEditingRule.target_port = '8097';
    await s3.saveSpRule();
    await tick();
    ok('编辑提交 PUT /api/standalone-proxy/rules/<id>',
      calls3.put.length === 1 && calls3.put[0].url === '/api/standalone-proxy/rules/sp_abcdef12'
      && calls3.post.length === 0,
      JSON.stringify(calls3));
    ok('PUT payload 删除 _editIndex',
      calls3.put[0] && calls3.put[0].body._editIndex === undefined);

    const { ctx: ctx4, state: s4 } = makeState();
    const calls4 = stubApi(ctx4, {
      get: { '/api/standalone-proxy/rules': { data: { rules: [], certificates: [], gateway_port: 8443 } } },
    });
    let prompted = 0;
    setConfirm(ctx4, () => { prompted++; return false; });
    await s4.deleteSpRule({ id: 'sp_abcdef12', name: 'Old' });
    await tick();
    ok('删除前确认取消则不发请求',
      prompted === 1 && calls4.del.length === 0, JSON.stringify(calls4));
    setConfirm(ctx4, () => true);
    await s4.deleteSpRule({ id: 'sp_abcdef12', name: 'Old' });
    await tick();
    ok('确认后发送 DELETE',
      calls4.del.length === 1 && calls4.del[0] === '/api/standalone-proxy/rules/sp_abcdef12'
      && calls4.get.length === 1,
      JSON.stringify(calls4));

    const { ctx: ctx5, state: s5 } = makeState();
    const calls5 = stubApi(ctx5, {
      get: { '/api/standalone-proxy/rules': { data: { rules: [], certificates: [], gateway_port: 8443 } } },
    });
    await s5.toggleSpRule({ id: 'sp_abcdef12', enabled: true });
    await tick();
    ok('toggle 已启用规则发送 enabled=false',
      calls5.post.length === 1
      && calls5.post[0].url === '/api/standalone-proxy/rules/sp_abcdef12/toggle'
      && calls5.post[0].body.enabled === false,
      JSON.stringify(calls5.post));
    await s5.toggleSpRule({ id: 'sp_abcdef12', enabled: false });
    await tick();
    ok('toggle 已停用规则发送 enabled=true',
      calls5.post.length === 2 && calls5.post[1].body.enabled === true,
      JSON.stringify(calls5.post));
    await s5.toggleSpRule({ name: 'no id' });
    await tick();
    ok('缺少 id 时 toggle 不发请求', calls5.post.length === 2);
  }

  console.log('\n' + '='.repeat(74));
  console.log(' 合计: PASS=' + P + '  FAIL=' + F);
  if (F) {
    console.log(' 失败项:');
    failures.forEach(n => console.log('   - ' + n));
  } else {
    console.log(' 全部通过');
  }
  console.log('='.repeat(74));
  process.exit(F ? 1 : 0);
})().catch(e => { console.error('[FAIL] 测试异常: ' + (e && e.stack || e)); process.exit(1); });
