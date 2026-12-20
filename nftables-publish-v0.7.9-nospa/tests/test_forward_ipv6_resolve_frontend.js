/* 端口转发 IPv4 自动匹配 IPv6 前端行为测试
 *
 * 运行: node tests/test_forward_ipv6_resolve_frontend.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const APP_JS = path.join(ROOT, 'frontend', 'app.js');
const INDEX_HTML = path.join(ROOT, 'frontend', 'index.html');
const APP_SRC = fs.readFileSync(APP_JS, 'utf8');
const HTML = fs.readFileSync(INDEX_HTML, 'utf8');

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
      createElement: () => ({ click() {}, style: {}, setAttribute() {} }),
      body: { appendChild: () => {}, removeChild: () => {} },
    },
    window: { addEventListener: () => {} },
    navigator: { clipboard: { writeText: async () => {} } },
    Blob: function () {},
    URL: { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} },
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: () => 0,
    clearInterval: () => {},
    fetch: async () => { throw new Error('测试不应直接调 fetch'); },
    alert: () => {},
    confirm: () => false,
    __gets: [],
    __getHandler: null,
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(APP_SRC, ctx, { filename: 'app.js' });
  const state = vm.runInContext('app()', ctx);
  state.showToast = () => {};
  vm.runInContext(
    'api.get = async function (url) {' +
    '  __gets.push(url);' +
    '  return __getHandler ? __getHandler(url) : ({});' +
    '};', ctx);
  return { ctx, state, sandbox };
}

const clone = o => JSON.parse(JSON.stringify(o));
const RULE_KEYS = ['tcp_ports', 'udp_ports', 'target_ip', 'target_ipv6'];
const hasCleanRuleKeys = r => JSON.stringify(Object.keys(r).sort()) === JSON.stringify(RULE_KEYS.slice().sort());

function responseFor(ip4, overrides) {
  const base = {
    ip4: ip4,
    mac: 'aa:bb:cc:dd:ee:01',
    hostname: 'phone',
    recommended: '2408:8207:1111:2222:aaaa:bbff:fecc:dd60',
    candidates: [
      { address: '2408:8207:1111:2222:aaaa:bbff:fecc:dd60',
        label: '公网 EUI-64', scope: 'global', stable: true,
        source: 'neigh6', suffix: 'aaaa:bbff:fecc:dd60' },
      { address: 'fd00::50', label: 'ULA 内网', scope: 'ula',
        stable: false, source: 'neigh6', suffix: '0000:0000:0000:0050' },
    ],
  };
  return { data: Object.assign(base, overrides || {}) };
}

(async () => {
  console.log('='.repeat(74));
  console.log('端口转发 IPv4 自动匹配 IPv6 前端测试');
  console.log('='.repeat(74));

  sec('1. 界面接线静态检查');
  {
    const start = HTML.indexOf('<!-- ========== 端口转发 ========== -->');
    const end = HTML.indexOf('<!-- ========== 信任IP ========== -->', start);
    const block = start >= 0 && end > start ? HTML.slice(start, end) : '';
    ok('端口转发页面区块存在', block.length > 0);
    ok('IPv4 输入框失焦触发自动匹配',
      block.includes('@blur="resolveForwardIpv6(index)"'));
    ok('提供「按 IPv4 匹配」force 按钮与加载态文案',
      block.includes("resolveForwardIpv6(index, { force: true })")
      && block.includes('按 IPv4 匹配')
      && block.includes('匹配中...'));
    ok('IPv6 输入框手动输入绑定标记方法',
      block.includes('@input="onForwardIpv6ManualInput(index)"')
      && block.includes('x-model="rule.target_ipv6"'));
    ok('候选按钮绑定 pickForwardIpv6Candidate 且展示标签',
      block.includes('pickForwardIpv6Candidate(index, cand.address)')
      && block.includes('forwardIpv6Lookup[index].candidates')
      && block.includes("' · ' + cand.label")
      && block.includes('cand.address'));
    ok('展示匹配提示与错误文案',
      block.includes('forwardIpv6Lookup[index].message')
      && block.includes('forwardIpv6Lookup[index].error'));
  }

  sec('2. 自动填入推荐 IPv6 且不污染 forward_rules');
  {
    const { state, sandbox } = makeState();
    ok('初始 forwardIpv6Lookup 为空对象',
      state.forwardIpv6Lookup && typeof state.forwardIpv6Lookup === 'object'
      && Object.keys(state.forwardIpv6Lookup).length === 0);
    state.config = { forward_rules: [
      { tcp_ports: '8080', udp_ports: '', target_ip: '192.168.1.50', target_ipv6: '' },
      { tcp_ports: '9090', udp_ports: '', target_ip: '192.168.1.51', target_ipv6: 'fd00::99' },
    ]};
    state.savedConfig = clone(state.config);
    state.forwardIpv6Lookup = {};
    sandbox.__getHandler = (url) => {
      const ip4 = decodeURIComponent(url.split('ip4=')[1] || '');
      return Promise.resolve(responseFor(ip4));
    };
    await state.resolveForwardIpv6(0);
    const rule = state.config.forward_rules[0];
    const st = state.forwardIpv6Lookup[0];
    ok('自动填入 recommended IPv6',
      rule.target_ipv6 === '2408:8207:1111:2222:aaaa:bbff:fecc:dd60',
      JSON.stringify(rule));
    ok('记录 autoFilledValue/userEdited=false 与候选列表',
      st && st.autoFilledValue === rule.target_ipv6
      && st.userEdited === false
      && st.mac === 'aa:bb:cc:dd:ee:01'
      && st.hostname === 'phone'
      && Array.isArray(st.candidates) && st.candidates.length === 2);
    ok('提示文案含 MAC 与首选类型标签',
      typeof st.message === 'string'
      && st.message.includes('已按 MAC aa:bb:cc:dd:ee:01 自动匹配')
      && st.message.includes('公网 EUI-64')
      && st.message.includes('可直接手动修改'),
      JSON.stringify(st.message));
    ok('请求接口带 URL 编码的 ip4 参数',
      sandbox.__gets.length === 1
      && sandbox.__gets[0] === '/api/network/resolve-ipv6?ip4=192.168.1.50',
      JSON.stringify(sandbox.__gets));
    ok('forward_rules 规则对象只含干净字段',
      hasCleanRuleKeys(rule), JSON.stringify(Object.keys(rule)));
    ok('forwardIpv6Lookup 不写进 config.forward_rules',
      !Object.keys(rule).some(k => /lookup|mac|hostname|candidates|message|userEdited|autoFilled/.test(k)));

    state.addForwardRule();
    ok('addForwardRule 新增规则也只含干净字段',
      state.config.forward_rules.length === 3
      && hasCleanRuleKeys(state.config.forward_rules[2])
      && state.config.forward_rules[2].target_ipv6 === '');
  }

  sec('3. 用户手改后自动触发绝不覆盖，force=true 可更新');
  {
    const { state, sandbox } = makeState();
    state.config = { forward_rules: [
      { tcp_ports: '8080', udp_ports: '', target_ip: ' 192.168.1.50 ', target_ipv6: '' },
    ]};
    state.savedConfig = clone(state.config);
    sandbox.__getHandler = (url) => {
      const ip4 = decodeURIComponent(url.split('ip4=')[1] || '');
      return Promise.resolve(responseFor(ip4));
    };
    await state.resolveForwardIpv6(0);
    const rule = state.config.forward_rules[0];
    ok('带空格的 IPv4 也按 trim 后请求',
      sandbox.__gets[0] === '/api/network/resolve-ipv6?ip4=192.168.1.50',
      JSON.stringify(sandbox.__gets));

    // 用户手动编辑
    rule.target_ipv6 = 'fd00::777';
    state.onForwardIpv6ManualInput(0);
    ok('手动输入标记 userEdited=true',
      state.forwardIpv6Lookup[0].userEdited === true);
    sandbox.__getHandler = () => Promise.resolve(responseFor('192.168.1.50', {
      recommended: '2408:8207:9999:8888::5',
      candidates: [
        { address: '2408:8207:9999:8888::5', label: '公网 IPv6', scope: 'global',
          stable: false, source: 'neigh6', suffix: '0000:0000:0000:0005' },
      ],
    }));
    const beforeGets = sandbox.__gets.length;
    await state.resolveForwardIpv6(0);
    ok('手动编辑后自动触发仍拉取候选但不覆盖',
      sandbox.__gets.length === beforeGets + 1
      && rule.target_ipv6 === 'fd00::777'
      && state.forwardIpv6Lookup[0].userEdited === true
      && state.forwardIpv6Lookup[0].candidates.length === 1
      && state.forwardIpv6Lookup[0].candidates[0].address === '2408:8207:9999:8888::5');

    // 未触发 input 事件但值已不同（非上次自动值）也不覆盖
    rule.target_ipv6 = 'fd00::888';
    state.forwardIpv6Lookup[0].userEdited = false;
    await state.resolveForwardIpv6(0);
    ok('值不同于 autoFilledValue 时自动触发同样不覆盖',
      rule.target_ipv6 === 'fd00::888');

    // 仍是上次自动值且未手改 -> 允许更新
    rule.target_ipv6 = state.forwardIpv6Lookup[0].autoFilledValue;
    state.forwardIpv6Lookup[0].userEdited = false;
    await state.resolveForwardIpv6(0);
    ok('未手改且仍是上次自动值时自动更新为新推荐',
      rule.target_ipv6 === '2408:8207:9999:8888::5'
      && state.forwardIpv6Lookup[0].autoFilledValue === '2408:8207:9999:8888::5'
      && state.forwardIpv6Lookup[0].userEdited === false);

    // 手动值 + force=true 主动更新
    rule.target_ipv6 = 'fd00::777';
    state.onForwardIpv6ManualInput(0);
    sandbox.__getHandler = () => Promise.resolve(responseFor('192.168.1.50', {
      recommended: '2408:8207:aaaa:bbbb::7',
    }));
    await state.resolveForwardIpv6(0, { force: true });
    ok('force=true 可以主动更新手填内容并重置标记',
      rule.target_ipv6 === '2408:8207:aaaa:bbbb::7'
      && state.forwardIpv6Lookup[0].autoFilledValue === '2408:8207:aaaa:bbbb::7'
      && state.forwardIpv6Lookup[0].userEdited === false);

    // 非法 IPv4
    rule.target_ip = '999.1.2.3';
    const beforeBad = sandbox.__gets.length;
    state.forwardIpv6Lookup[0].error = '';
    await state.resolveForwardIpv6(0);
    ok('自动触发遇到非法 IPv4 静默返回且不发请求',
      sandbox.__gets.length === beforeBad
      && state.forwardIpv6Lookup[0].error === '');
    await state.resolveForwardIpv6(0, { force: true });
    ok('force=true 遇到非法 IPv4 给出错误提示',
      sandbox.__gets.length === beforeBad
      && state.forwardIpv6Lookup[0].error === '请输入合法的 IPv4 地址');
  }

  sec('4. 候选 chip 一键切换与后续不被自动覆盖');
  {
    const { state, sandbox } = makeState();
    state.config = { forward_rules: [
      { tcp_ports: '8080', udp_ports: '', target_ip: '192.168.1.50', target_ipv6: '' },
    ]};
    state.savedConfig = clone(state.config);
    let rec = '2408:8207:1111:2222:aaaa:bbff:fecc:dd60';
    sandbox.__getHandler = () => Promise.resolve(responseFor('192.168.1.50', {
      recommended: rec,
    }));
    await state.resolveForwardIpv6(0);
    state.pickForwardIpv6Candidate(0, 'fd00::50');
    ok('点击候选 chip 填入选中的地址并标记手改',
      state.config.forward_rules[0].target_ipv6 === 'fd00::50'
      && state.forwardIpv6Lookup[0].userEdited === true);
    rec = '2408:8207:3333:4444::1';
    await state.resolveForwardIpv6(0);
    ok('选定候选后自动触发不会覆盖',
      state.config.forward_rules[0].target_ipv6 === 'fd00::50');
  }

  sec('5. 未查到记录提示与不覆盖原值');
  {
    const { state, sandbox } = makeState();
    state.config = { forward_rules: [
      { tcp_ports: '1', udp_ports: '', target_ip: '192.168.1.70', target_ipv6: 'fd00::70' },
    ]};
    state.savedConfig = clone(state.config);
    sandbox.__getHandler = () => Promise.resolve(responseFor('192.168.1.70', {
      mac: '', hostname: '', recommended: '', candidates: [],
    }));
    await state.resolveForwardIpv6(0);
    ok('空候选给出可手动填写的提示且保留原 IPv6',
      state.forwardIpv6Lookup[0].candidates.length === 0
      && state.forwardIpv6Lookup[0].message
        === '未查到该设备的 IPv6 记录（设备可能未启用 IPv6 或暂无 IPv6 通信），可手动填写'
      && state.config.forward_rules[0].target_ipv6 === 'fd00::70');
  }

  sec('6. 索引移位与在 loadConfig / resetScopeConfig / clearSensitiveState 清空');
  {
    const { state, sandbox } = makeState();
    state.config = { forward_rules: [
      { tcp_ports: '1', udp_ports: '', target_ip: '192.168.1.1', target_ipv6: '' },
      { tcp_ports: '2', udp_ports: '', target_ip: '192.168.1.2', target_ipv6: '' },
      { tcp_ports: '3', udp_ports: '', target_ip: '192.168.1.3', target_ipv6: '' },
    ]};
    state.forwardIpv6Lookup = {
      0: { message: 'm0', candidates: [{ address: 'fd00::1' }] },
      1: { message: 'm1', candidates: [] },
      2: { message: 'm2', candidates: [{ address: 'fd00::3' }] },
    };
    state.removeForwardRule(1);
    ok('删除中间规则后 forwardIpv6Lookup 索引正确移位',
      state.config.forward_rules.length === 2
      && state.config.forward_rules[1].target_ip === '192.168.1.3'
      && state.forwardIpv6Lookup[0] && state.forwardIpv6Lookup[0].message === 'm0'
      && state.forwardIpv6Lookup[1] && state.forwardIpv6Lookup[1].message === 'm2'
      && state.forwardIpv6Lookup[2] === undefined,
      JSON.stringify(state.forwardIpv6Lookup));

    state.savedConfig = { forward_rules: [
      { tcp_ports: '1', udp_ports: '', target_ip: '192.168.1.1', target_ipv6: '' },
      { tcp_ports: '3', udp_ports: '', target_ip: '192.168.1.3', target_ipv6: '' },
    ]};
    state.resetScopeConfig('forward');
    ok('resetScopeConfig(forward) 清空 forwardIpv6Lookup',
      Object.keys(state.forwardIpv6Lookup || {}).length === 0
      && state.config.forward_rules[0].target_ip === '192.168.1.1');

    state.forwardIpv6Lookup = { 0: { message: 'x' } };
    state.config.forward_rules = [{ tcp_ports: '9', udp_ports: '', target_ip: '192.168.1.9', target_ipv6: '' }];
    sandbox.__getHandler = () => Promise.resolve({
      forward_rules: [{ tcp_ports: '9', udp_ports: '', target_ip: '192.168.1.9', target_ipv6: 'fd00::9' }],
      config_rev: 'rev1',
    });
    await state.loadConfig();
    ok('loadConfig 清空 forwardIpv6Lookup',
      Object.keys(state.forwardIpv6Lookup || {}).length === 0);

    state.forwardIpv6Lookup = { 0: { message: 'y' } };
    state.clearSensitiveState();
    ok('clearSensitiveState 清空 forwardIpv6Lookup',
      Object.keys(state.forwardIpv6Lookup || {}).length === 0);
    ok('clearSensitiveState 后 config 为空',
      state.config && Object.keys(state.config).length === 0);
  }

  console.log('\n' + '='.repeat(74));
  console.log(' 合计: ' + P + ' PASS / ' + F + ' FAIL');
  if (F) {
    console.log('失败项:');
    failures.forEach(x => console.log('  - ' + x));
  } else {
    console.log('全部通过');
  }
  console.log('='.repeat(74));
  process.exit(F ? 1 : 0);
})().catch(e => {
  console.error('测试自身抛异常:', e);
  process.exit(1);
});
