/* 前端平台自适应（linux_server / openwrt）自检
 *
 * 运行: node tests/test_frontend_platform.js
 *
 * 测什么
 * ------
 *  · app.js 的 platform 状态与 isLinuxServer() 的真实行为（把 app() 抠出来跑）
 *  · index.html 里 OpenWrt 专属菜单/区块的隐藏条件
 *  · 「云服务器 SSH 放行」小节的绑定与端口范围
 *
 * 为什么抠出 app() 来跑，而不是只做文本断言
 * ------------------------------------------
 * 「接口返回 platform 时状态要同步」这种约束，写成 grep 断言的话
 * 把赋值挪到别的分支照样通过。这里用 new Function 把 app() 装进沙箱，
 * 塞一个假的 api 进去，真的调一次 checkAuth 看状态变没变。
 *
 * 只读 frontend/ 下的文件，不碰任何运行环境。
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.dirname(__dirname);
const APP_JS = fs.readFileSync(path.join(ROOT, 'frontend', 'app.js'), 'utf8');
const INDEX_HTML = fs.readFileSync(path.join(ROOT, 'frontend', 'index.html'), 'utf8');

const PASS = [], FAIL = [];
const check = (name, ok, detail = '') => {
  (ok ? PASS : FAIL).push(name);
  console.log((ok ? '  [PASS] ' : '  [FAIL] ') + name + (detail ? '  — ' + detail : ''));
};
const sec = (t) => console.log('\n=== ' + t + ' ===');

// ── 抠出 app()（连同它依赖的 LOG_LEVELS）─────────────────────────
// app() 是文件里唯一第二个顶层语句（第一个是 const LOG_LEVELS），
// 它以列 0 的 "}" 收尾。
function extractAppHead(src) {
  const start = src.indexOf('function app()');
  if (start < 0) return null;
  const end = src.indexOf('\n}\n', start);
  if (end < 0) return null;
  return src.slice(0, end + 3);
}

const head = extractAppHead(APP_JS);
check('能从 app.js 里抠出 app() 定义', !!head);

function makeState(data) {
  const api = { get: async () => ({ data }) };
  const factory = new Function('api', head + '\nreturn app();');
  return factory(api);
}

(async () => {
  sec('运行时行为');
  if (!head) {
    console.log('  [FAIL] app() 抠不出来，后续判定全部跳过');
    return finish();
  }

  const s1 = makeState({ authenticated: true, password_set: true });
  check('初始 platform 是 openwrt', s1.platform === 'openwrt', String(s1.platform));
  check('初始 isLinuxServer() 为假', s1.isLinuxServer() === false);
  await s1.checkAuth();
  check('接口没返回 platform 时仍是 openwrt',
    s1.platform === 'openwrt', String(s1.platform));

  const s2 = makeState({ authenticated: true, password_set: true, platform: 'linux_server' });
  await s2.checkAuth();
  check('接口返回 linux_server 时同步到状态',
    s2.platform === 'linux_server', String(s2.platform));
  check('同步后 isLinuxServer() 为真', s2.isLinuxServer() === true);

  sec('导航项标记');
  const nav = (id) => s2.navItems.find((i) => i.id === id);
  check('网络接口标成 openwrtOnly', nav('network') && nav('network').openwrtOnly === true);
  check('端口转发标成 openwrtOnly', nav('ports') && nav('ports').openwrtOnly === true);
  check('DNS 设置标成 openwrtOnly', nav('dns-lan') && nav('dns-lan').openwrtOnly === true);
  check('端口敲门不是 openwrtOnly（云服务器也要用）',
    nav('knock') && nav('knock').openwrtOnly !== true);

  sec('index.html 的隐藏条件');
  check('导航按钮按 openwrtOnly 隐藏',
    INDEX_HTML.includes('x-show="!item.openwrtOnly || !isLinuxServer()"'));
  check('LuCI 区块仅在非云服务器时显示',
    INDEX_HTML.includes('x-show="!isLinuxServer()"'));
  check('SSH 放行小节仅在云服务器时显示',
    INDEX_HTML.includes('x-show="isLinuxServer()"'));
  check('SSH 放行开关绑定 config.server_ssh_open',
    INDEX_HTML.includes('x-model="config.server_ssh_open"'));
  check('SSH 端口输入绑定 config.server_ssh_port',
    INDEX_HTML.includes('x-model="config.server_ssh_port"'));
  check('SSH 端口输入限制在 1-65535',
    /x-model="config.server_ssh_port"[^>]*min="1"[^>]*max="65535"/.test(INDEX_HTML));
  check('SSH 小节写明留空/关闭时只靠敲门或白名单',
    /敲门|白名单/.test(INDEX_HTML.slice(INDEX_HTML.indexOf('云服务器 SSH 放行'))));
})().then(finish);

function finish() {
  console.log('\n通过 ' + PASS.length + ' / ' + (PASS.length + FAIL.length));
  if (FAIL.length) {
    console.log('失败项:');
    FAIL.forEach((f) => console.log('  - ' + f));
    process.exit(1);
  }
  process.exit(0);
}
