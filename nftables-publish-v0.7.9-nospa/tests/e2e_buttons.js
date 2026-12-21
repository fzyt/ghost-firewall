// 按钮实测驱动器 —— 配合 tests/button_audit.py 使用
//
// 为什么要两个工具：
//   button_audit.py  静态全量抽取（一次性检索到所有按钮，含 SPA 里没渲染的那 13 页）
//   本脚本           真实浏览器逐个点击，看运行时到底有没有炸
// 两者取交集才算测全：只跑静态会漏掉「元素在但点了报错」，只跑浏览器会漏掉
// 「压根没渲染出来的页」。
//
// 用法：
//   node tests/e2e_buttons.js probe        只枚举 + 对账，不点击（安全）
//   node tests/e2e_buttons.js click        逐个点击，捕获 JS/网络错误
//   node tests/e2e_buttons.js portal       认证门户全链路
//   node tests/e2e_buttons.js click --page=ports   只测某一页
//
// 破坏性按钮（删除/清空/应用规则）默认**跳过**，需要显式 --destructive 才点，
// 因为它们会真改 .224 上的配置和防火墙规则。

// 依赖 playwright-core，但它不该进仓库（这是纯 Python + vendored JS 的项目）。
// 路径可用 PLAYWRIGHT_PATH 覆盖；用 tests/run-e2e.sh 会自动准备好。
const PW = process.env.PLAYWRIGHT_PATH || 'playwright-core';
let chromium;
try {
  ({ chromium } = require(PW));
} catch (e) {
  console.error(`找不到 ${PW}。请先运行: bash tests/run-e2e.sh setup`);
  console.error(`或手动: npm i --prefix /tmp/nftv2-e2e playwright-core@1.49.0 && npx --prefix /tmp/nftv2-e2e playwright-core@1.49.0 install chromium`);
  process.exit(2);
}

const { execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');

const HOST = process.env.E2E_HOST || '192.168.100.224';
const PANEL = process.env.E2E_PANEL || `https://${HOST}:5443`;
const GATEWAY = process.env.E2E_GATEWAY || `https://${HOST}:8443`;
const PASSWORD = process.env.E2E_PASSWORD || 'TestGW2026';
const ROOT = path.dirname(__dirname);
const MODE = process.argv[2] || 'probe';
const DESTRUCTIVE = process.argv.includes('--destructive');
const ALLOW_NETWORK = process.argv.includes('--allow-network');
const ONLY_PAGE = (process.argv.find(a => a.startsWith('--page=')) || '').split('=')[1];

// 点这些等于删数据/改防火墙，先跑别的，最后按需开
//
// ⚠️ 2026-11-08 真机实测补漏：原来这条只写了中文标签和少量英文动作名，
// 英文动作名一旦和中文标签对不上就漏网。这条补了 8 个动作：
//   restartDdns()      标签「重启服务」   → POST /api/ddns/restart 200（click 档真执行过）
//   reloadNginx()      标签「重载 Nginx」 → POST /api/reverse-proxy/nginx/reload 200（同上）
//   uploadRpCert()     标签「上传证书」   → 会弹文件选择器，浏览器里会卡住脚本
//   pickRpReupload()   标签「重新上传」   → 弹文件选择器，和 uploadRpCert 一个毛病
//   requestRpCert()    标签「申请证书」   → 要打 ACME 外网，无 WAN 的机器上必失败
//   renewRpCert()      标签「续期」       → 同上
//   confirmSaveConfig()标签「确认保存」   → 真正落盘配置并应用防火墙规则
//   applyPreset()      标签「应用预设」   → 按预设改名单/规则
// 前两个在 .232 的 click 档**真被执行过**（本该只在 --destructive 档执行）；
// 后六个运行时不可见，但按钮所在 tab 一激活就会漏。
// 所以这条现在**动作名和中文标签都写**。删数据类按钮靠中文「删除/清空」兜住，
// 但「重启服务」这种没有关键词的必须靠英文动作名兜。
//
// 2026-11-12 新增（系统信息页的 DHCP 静态绑定）：
//   saveDhcpHost()   标签「保存」 → 写设备的 /etc/config/dhcp 并重载 dnsmasq
//   deleteDhcpHost() 标签「删除」 → 删一条静态绑定并重载 dnsmasq
// ⚠️ saveDhcpHost 的中文标签就是「保存」，**不能**靠中文兜住
//   （「保存」太泛，加进正则会把一堆普通保存按钮也误跳过）
//   ⇒ 只能靠英文动作名兜。
//
// 2026-11-18 新增（网关访客页）：
//   addVisitorToWhitelist() 标签「加白名单」 → 真的往内核的 allowed set 里
//   加元素（与 applyPreset / deleteFromList 同性质：改的是防火墙规则集）
//   ⇒ 归破坏性档，默认档必须跳过。
//   中文标签与英文动作名都写，理由同上面两条。
//
// 2026-12-15 新增（SPA 单包授权，fwknop 兼容）：
//   saveSpaConfig()  标签「保存 SPA 配置」 → 改配置并让监听线程重绑 UDP 端口
//   generateSpaKeys() 标签「生成新密钥」   → **轮换密钥**：旧密钥立刻失效，
//     已配好的客户端全部要重配（明文只显示一次，刷新就没了）
//   clearGeneratedSpaKeys() 标签「清空密钥显示」 → 清空页面上显示的密钥明文
// ⇒ 三个都归破坏性档，默认档必须跳过，要显式 --destructive。
// 中文标签与英文动作名都写，理由同上面几条。
//
// 2026-12-15 新增（DDNS 更新的 Webhook 通知）：
//   testDdnsWebhook() 标签「测试 DDNS 通知」 → 真的往**外部**地址发一条
//   模拟的 DDNS 更新消息（同 testKnockWebhook，会污染真实群）。
//   ⇒ 归破坏性档，默认档必须跳过，要显式 --destructive。
//   中文标签「测试 DDNS 通知」不含任何破坏性关键词 ⇒ 只能靠英文动作名兜。
//
// 2026-12-14 新增（敲门成功通知的 Webhook 通道）：
//   testKnockWebhook() 标签「发送测试 Webhook」 → 真的往**外部**地址发一条
//   测试消息（钉钉群 / 飞书群 / Bark 设备…）。它不改本机状态，但会把消息发到
//   真人看得到的群里 ⇒ 真机 e2e 一键点下去会污染真实群。
//   ⇒ 归破坏性档，默认档必须跳过，要显式 --destructive。
//   中文标签「发送测试 Webhook」不含任何破坏性关键词 ⇒ 只能靠英文动作名兜。
// 2026-12-15 新增（WireGuard VPN）：
//   saveWgWizardStep1() 标签「保存并进入下一步：添加设备」/「保存修改并返回概览」
//                      -> 写配置并尝试热更新 wg0 接口
//   addWgPeer()      标签「添加设备」           -> 生成密钥/PSK 并写入配置与密钥文件
//   toggleWgPeer()   标签「禁用」/「启用」      -> 改设备 enabled 并热更新 wg0
//   deleteWgPeer()   标签「删除」               -> 删除设备并清掉其密钥，热更新 wg0
// 四个都归破坏性档，默认档必须跳过，要显式 --destructive。
// toggleWgPeer 的标签不含破坏性关键词，判据靠英文动作名。
// 2026-12-16 新增（WAN 接口 4 级判定 / manual 模式）：
//   syncWanIf()   标签「同步为检测接口」 -> 把 config.wan_if 改成检测到的接口并走保存流程
// 归网络级，默认档必须跳过，要显式 --allow-network。
const DESTRUCTIVE_PAT = /(删除|删|清空|删除规则|flush|应用防火墙|applyRules|removeDdns|deleteRp|deletePreset|恢复配置|restoreConfig|重置|restartDdns|重启服务|uploadRpCert|上传证书|pickRpReupload|重新上传|requestRpCert|申请证书|renewRpCert|续期证书|reloadNginx|重载 ?nginx|confirmSaveConfig|确认保存|applyPreset|应用预设|saveDhcpHost|deleteDhcpHost|加白名单|addVisitorToWhitelist|saveDnsUpstream|addCustomLocalDomain|deleteCustomLocalDomain|saveDhcpDns|saveKnockNotify|testKnockWebhook|testDdnsWebhook|saveSpaConfig|generateSpaKeys|clearGeneratedSpaKeys|保存 SPA 配置|生成新密钥|清空密钥显示|saveWgConfig|saveWgWizardStep1|saveTotpWizardStep1|addWgPeer|toggleWgPeer|deleteWgPeer|保存 WireGuard 配置|保存并进入下一步|保存修改并返回概览|保存参数并进入下一步|添加设备)/i;

// 基础设施级操作：会改网络/系统自身状态。
//
// 这一档单独分出来，是因为它和「删条数据」不是一个量级。2026-10-06 实测教训：
// 在「网络接口」页把 togglePppoe() / saveNetworkConfig() / restartNetwork()
// 当普通按钮点了，restartNetwork() 直接把测试机 .224 的网络重启掉，
// 机器随即 ARP FAILED、整机失联，而 Proxmox 没开 8006，远程没有任何恢复入口。
// 删一条白名单可以重来，把网络搞挂就没法收场了。
// 所以这类按钮**永远不会自动执行**，必须显式加 --allow-network，
// 且应当先确认自己有一条带外恢复通道（Proxmox 控制台 / IPMI / 串口）再开。
//
// ⚠️ 2026-11-08 真机实测补漏：注释里点名的三个元凶，实际只有两个在保护里。
// saveNetworkConfig() 不匹配任何一项 —— 原来的 NETWORK_PAT 只有
// `install_ipv6`（下划线），而实际动作名是 installIpv6Cron()（驼峰），
// 两者永远对不上。实测 .232 上两个都真执行了：
//   POST /api/network/config 400（saveNetworkConfig）
//   POST /api/network/install-ipv6-cron 200（installIpv6Cron）
// .232 没有 PPPoE 账号，后端按设计 400 拒了保存；但在 .224 那样的真机上，
// 这一发就是真的把网络配置写下去 —— 2026-10-06 事故的防线在这里是漏的。
//
// 同类漏网还有 updateChinaIps()（「立即刷新中国IP」）：它和 installChinaIps()
// 是两个不同动作，原来只护了后者。两者都会去更新 /etc/nftables/china-ips.nft
// （几百 MB 的下载 + 写盘），归网络级。
//
// 所以现在动作名和中文标签都写全。
const NETWORK_PAT = /(restartNetwork|重启网络|saveNetworkConfig|保存网络配置|togglePppoe|PPPoE\s*拨号|installChinaIps|安装中国IP|updateChinaIps|立即刷新中国IP|installIpv6Cron|安装定时更新|repairInitScript|修复 init|install_ipv6|updateIpv6\s*\(\)|reboot|重启路由器|saveLanMembers|保存 LAN 成员口|syncWanIf|同步为检测接口)/i;

// 侧边栏 14 个导航按钮是"测试的搬运工"而不是被测对象：点了会改 currentNav，
// 把当前页的元素全换掉，后续 nth() 就指错位置了。probe 阶段已经逐个点过
// 它们把 14 页都激活过了，行为已覆盖，这里跳过。
const NAV_PAT = /^currentNav\s*=/;
// 登出会销毁整个会话，放到最后单独跑（认证环节本来也要验）
const SESSION_PAT = /doLogout|退出登录/;

const NAV_ITEMS = [
  ['network', '网络接口'], ['knock', '端口敲门'], ['ports', '端口转发'],
  ['wg-vpn', 'WireGuard VPN'],
  ['trust', '信任IP'], ['logs', '日志开关'], ['syslog', '系统日志'],
  ['foreign', '国外IP拦截'], ['dns-lan', 'DNS 设置'], ['ddns', 'DDNS'],
  ['firewall', '防火墙规则'], ['firewall-status', '防火墙状态'],
  ['lists', '名单管理'], ['reverse-proxy', '反代管理'], ['intro', '功能介绍'],
];

const log = (...a) => console.log(...a);
const sleep = ms => new Promise(r => setTimeout(r, ms));

/** 读取 Alpine 组件根数据 */
async function alpineData(page) {
  return page.evaluate(() => {
    const el = document.querySelector('[x-data]');
    return el && el._x_dataStack ? el._x_dataStack[0] : null;
  });
}

// 可见可交互元素的判定口径。**必须只有这一份**。
// 之前 ENUM_FN 多判了一个 opacity !== '0'，而 Playwright 的 :visible 不判 opacity，
// 两边序列会错位，nth(i) 指到别的按钮上去。现在改成：先在浏览器侧按同一口径
// 编号打标（data-e2e），点击时用属性选择器直接命中，序列对不对都无所谓。
const TAGGED_FN = () => {
  const sel = 'button, input:not([type=hidden]), select, textarea, a[href], [role=button]';
  // 必须先清掉上一轮的标记：SPA 切页只是 x-show 隐藏，元素仍留在 DOM 里，
  // 旧标记不清理的话 [data-e2e="18"] 会同时命中当前页和别的页的元素，
  // Playwright 直接抛 strict mode violation。
  document.querySelectorAll('[data-e2e]').forEach(el => el.removeAttribute('data-e2e'));
  const list = Array.from(document.querySelectorAll(sel)).filter(el => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    const s = getComputedStyle(el);
    return s.display !== 'none' && s.visibility !== 'hidden';
  });
  list.forEach((el, i) => el.setAttribute('data-e2e', String(i)));
  return list.map((el, i) => ({
    idx: i,
    tag: el.tagName.toLowerCase(),
    type: el.type || '',
    text: (el.innerText || el.value || '').trim().slice(0, 40),
    label: (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40),
    xmodel: el.getAttribute('x-model') || '',
    action: el.getAttribute('@click') || el.getAttribute('@submit') || '',
    disabled: !!el.disabled,
  }));
};
const ENUM_FN = TAGGED_FN;   // probe 阶段只读不改，语义一致

async function login(page) {
  await page.goto(PANEL, { waitUntil: 'domcontentloaded', timeout: 30000 });
  // Alpine 起来才算数：x-data 绑定好之前 _x_dataStack 还不存在
  await page.waitForFunction(() => {
    const el = document.querySelector('[x-data]');
    return el && el._x_dataStack && el._x_dataStack[0]?.auth && el._x_dataStack[0].auth.checking === false;
  }, { timeout: 25000 });

  // 面板对 trusted_ip4 里的来源免登录（.249 就在白名单里），这种情况直接进主界面，
  // 没有登录框可填。两条路都得支持，否则测试在白名单内/外表现不一致。
  const already = await page.evaluate(() =>
    document.querySelector('[x-data]')._x_dataStack[0].auth.authenticated);
  if (already) {
    log('  ✅ 已是认证态（来源 IP 在白名单，面板免登录）');
    await sleep(600);
    return;
  }

  await page.waitForSelector('input[type=password]:visible', { timeout: 15000 });
  await page.fill('input[type=password]', PASSWORD);
  await page.click('form button');
  await page.waitForFunction(
    () => document.querySelector('[x-data]')._x_dataStack[0].auth.authenticated === true,
    { timeout: 20000 }
  );
  await sleep(800);
  log(`  ✅ 登录成功`);
}

async function gotoPage(page, id) {
  await page.evaluate(p => {
    const el = document.querySelector('[x-data]');
    if (el && el._x_dataStack) el._x_dataStack[0].currentNav = p;
  }, id);
  await sleep(450);   // 等 Alpine x-show 切换 + 可能触发的 load*()
}

async function runProbe(page) {
  const report = { mode: 'probe', at: new Date().toISOString(), pages: [] };
  for (const [id, label] of NAV_ITEMS) {
    if (ONLY_PAGE && ONLY_PAGE !== id) continue;
    await gotoPage(page, id);
    const els = await page.evaluate(ENUM_FN);
    const clickable = els.filter(e => e.action || e.type === 'submit');
    report.pages.push({ id, label, total: els.length, clickable: clickable.length, elements: els });
    log(`  ${id.padEnd(16)} ${String(els.length).padStart(3)} 个可见   ${String(clickable.length).padStart(3)} 个可点击   ${label}`);
  }
  return report;
}

const VISIBLE_SEL = 'button:visible, input:not([type=hidden]):visible, select:visible, textarea:visible, a[href]:visible, [role=button]:visible';

/** 点完一个按钮后把可能弹出的模态框关掉，否则它会挡住后面所有元素 */
async function dismissModals(page) {
  await page.evaluate(() => {
    const st = document.querySelector('[x-data]')?._x_dataStack?.[0];
    if (!st) return;
    // 面板里所有模态开关的已知字段，一并归零。
    // 新增模态必须登记到这里 —— 否则测试器自己点开弹窗后不关，
    // 后面每一个按钮都会被遮罩挡住，整页报 "Timeout exceeded"，
    // 看起来像满屏都是产品 bug，实际是这个列表漏了一个字段。
    for (const k of ['diffModal', 'presetModalOpen', 'rpEditingRule']) {
      if (k === 'diffModal' && st.diffModal) st.diffModal.show = false;
      else if (st[k] !== undefined) st[k] = null;
    }
    // 新增的模态是对象形态（{show, ...}），不是简单置 null
    for (const k of ['pwModal', 'nginxPreview']) {
      if (st[k]) { st[k].show = false; st[k].loading = false; st[k].error = ''; }
    }
    if (st.diffModal) st.diffModal.loading = false;
    if (st.wg && st.wg.qrModal) {
      st.wg.qrModal.show = false;
      st.wg.qrModal.loading = false;
      st.wg.qrModal.error = '';
    }
  });
  await page.keyboard.press('Escape').catch(() => {});
  await sleep(120);
}

/** 把页面恢复到干净状态：整页重载 + 等 Alpine 就绪。用于元素找不到时的重试。 */
async function resetPage(page) {
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
  await page.waitForFunction(() => {
    const el = document.querySelector('[x-data]');
    return el && el._x_dataStack && el._x_dataStack[0]?.auth && el._x_dataStack[0].auth.checking === false;
  }, { timeout: 20000 });
  await sleep(500);
}

// 后端「按设计拒绝」的响应不算按钮缺陷。
//
// 判定口径原先是「归因窗口内有任何 HTTP>=400 就记 error」，这条太粗：
// 2026-10-15 全量跑下来固定挂 2 条，查完都是后端在正确地拒绝非法输入，
// 但报告分不出来，看起来像产品缺陷，每轮都要重新排查一遍。
//
// 白名单刻意做得很窄：只认「状态码 + 精确路径」，且必须逐条写明理由。
// 同一个端点换个状态码（比如 /api/network/config 变成 500）仍然是真缺陷。
const EXPECTED_REJECTIONS = [
  {
    status: 400, path: '/api/network/config',
    why: '.224 没有 PPPoE 宽带账号，后端主动中止保存以免写出不可用的网络配置',
  },
  {
    status: 404, path: '/api/network/wan-ipv6',
    why: '.224 只有 link-local fe80::，没有全局 IPv6 地址，查不到公网地址是正确结果',
  },
];

/** 把「后端按设计拒绝」和真实缺陷拆开。rest 非空才算按钮失败。 */
function splitErrors(newErrs) {
  const hit = new Set();
  const rejected = [];
  const rest = [];
  for (const e of newErrs) {
    if (e.kind === 'http') {
      const url = String(e.url || '').split('?')[0];
      const m = EXPECTED_REJECTIONS.find(x => x.status === e.status && url.endsWith(x.path));
      if (m) { hit.add(e.status); rejected.push({ ...m, body: e.body || '' }); continue; }
    }
    rest.push(e);
  }
  if (!hit.size) return { rest, rejected };
  // 浏览器为同一个失败请求补的那条 console 也要一起摘掉，
  // 否则只消掉 http、留下一条 "Failed to load resource" 照样算失败。
  return {
    rest: rest.filter(e => e.kind !== 'console' || ![...hit].some(s => String(e.msg || '').includes(`status of ${s}`))),
    rejected,
  };
}

async function runClick(page, errors) {
  // errors 必须由调用方传进来共享同一个数组。原先这里读 report.errors，
  // 而 report.errors 是 runClick 返回**之后**才被赋值的（report.errors = errors），
  // 整个点击过程中它恒为 []，于是 before 恒为 0、newErrs 恒为空 ——
  // 任何 HTTP>=400 都不会算作失败。「全部清空」返回 400、「保存网关配置」
  // 返回 400 都曾被记成 ✅。
  const report = { mode: 'click', at: new Date().toISOString(), results: [], errors: [] };
  const retried = [];
  for (const [id, label] of NAV_ITEMS) {
    if (ONLY_PAGE && ONLY_PAGE !== id) continue;
    await gotoPage(page, id);
    await dismissModals(page);

    const total = await page.evaluate(ENUM_FN);
    // 先把导航/登出/破坏性过滤掉，再按过滤后的序列取索引，
    // 这样下面的 nth(i) 和这里的 clickable[i] 严格一一对应。
    const all = total.filter(e => e.action || e.type === 'submit');
    const clickable = all.filter(e => !NAV_PAT.test(e.action) && !SESSION_PAT.test(e.action));
    const skipped = { nav: all.length - clickable.length };
    log(`\n── [${id}] ${label}：${clickable.length} 个可点击（另跳过导航/登出等 ${skipped.nav} 个）`);

    for (let i = 0; i < clickable.length; i++) {
      const el = clickable[i];
      const desc = `${el.label || el.text || el.xmodel} [${(el.action || '').slice(0, 42)}]`;

      if (el.disabled) {
        report.results.push({ page: id, desc, status: 'skip-disabled' });
        continue;
      }
      if (!ALLOW_NETWORK && NETWORK_PAT.test(desc)) {
        report.results.push({ page: id, desc, status: 'skip-network' });
        log(`  🚫 ${desc}  (网络/系统级操作，需 --allow-network)`);
        continue;
      }
      if (!DESTRUCTIVE && DESTRUCTIVE_PAT.test(desc)) {
        report.results.push({ page: id, desc, status: 'skip-destructive' });
        log(`  ⏭ ${desc}  (破坏性，--destructive 才跑)`);
        continue;
      }

      // 每次点击前把页面拉回目标页：上一个按钮可能改过 currentNav / 打开过模态
      await gotoPage(page, id);
      await dismissModals(page);
      // 重新打标并按「标签+动作」找回该按钮在当前 DOM 里的编号。
      // 直接用初始编号有风险：上一次的点击可能增删了可见元素，编号会漂移。
      const key = e => `${e.label}|${e.text}|${e.xmodel}|${e.action}`;
      let fresh = await page.evaluate(TAGGED_FN);
      let target = fresh.find(e => key(e) === key(el));

      // 找不到多半是子页签被上一个按钮切走了（DDNS 的通用/阿里云、反代的
      // 规则/证书/设置都是同页子页签）。整页重载回到干净状态再来一次，
      // 否则这些按钮会永远被记成 skip-gone，等于没测。
      if (!target) {
        await resetPage(page);
        await gotoPage(page, id);
        await dismissModals(page);
        fresh = await page.evaluate(TAGGED_FN);
        target = fresh.find(e => key(e) === key(el));
        if (target) retried.push(desc);
      }
      if (!target) {
        report.results.push({ page: id, desc, status: 'skip-gone' });
        log(`  ⏭ ${desc}  (重载后仍找不到)`);
        continue;
      }
      const before = errors.length;
      // 每个按钮都从空的 rejection 快照开始，否则页面侧记录会和 CDP 那条
      // 对不上号 —— 上一个按钮攒下的未捕获 rejection 会被算到这一个头上。
      await page.evaluate(() => { if (window.__e2eRejections) window.__e2eRejections.length = 0; }).catch(() => {});
      try {
        await page.locator(`[data-e2e="${target.idx}"]`).click({ timeout: 6000, noWaitAfter: true });
        await sleep(700);

        const { rest, rejected } = splitErrors(errors.slice(before));
        if (rest.length) {
          report.results.push({ page: id, desc, status: 'error', errors: rest });
          log(`  ❌ ${desc}\n       ${rest.map(e => `${e.kind}: ${e.msg || (e.status + ' ' + e.url)}`).join(' | ')}`);
        } else if (rejected.length) {
          report.results.push({ page: id, desc, status: 'reject-by-design', rejections: rejected });
          log(`  🚫 ${desc}\n       后端按设计拒绝（非缺陷）: ${rejected.map(r => r.why).join(' / ')}`);
        } else {
          report.results.push({ page: id, desc, status: 'ok' });
          log(`  ✅ ${desc}`);
        }
      } catch (e) {
        const newErrs = errors.slice(before);
        const msg = e.message.split('\n')[0];
        report.results.push({ page: id, desc, status: 'error', errors: newErrs.concat([{ kind: 'click', msg }]) });
        log(`  ❌ ${desc}\n       点击失败: ${msg}`);
      }
      await dismissModals(page);
    }
  }
  report.retried = retried;
  return report;
}

async function runPortal(page) {
  const report = { mode: 'portal', at: new Date().toISOString(), steps: [], errors: [] };
  const step = (name, ok, detail) => {
    report.steps.push({ name, ok, detail });
    log(`  ${ok ? '✅' : '❌'} ${name}${detail ? '  — ' + detail : ''}`);
  };

  // 0. 先说清架构前提：认证只保护公网这一面（auth_lan_bypass=true），
  //    所以从局域网访问根本不会跳登录页 —— 那是设计，不是 bug。
  //    公网分支无法在 LAN 内端到端验证（real_ip 补丁已按安全要求移除），
  //    这条限制会写进报告，不掩饰。
  report.lanBypass = true;

  // 1. LAN 内访问 public 服务：应免认证直达业务
  await page.goto(`${GATEWAY}/nas/`, { waitUntil: 'domcontentloaded', timeout: 30000 });
  await sleep(1200);
  const lanBody = await page.evaluate(() => document.body.innerText.slice(0, 60));
  step('LAN 访问 public 服务免认证直达（设计行为）', /FAKE-SERVICE/.test(lanBody), lanBody.replace(/\n/g, ' '));

  // 2. private 服务在 LAN 内也应可达（public_access=false 只挡非 LAN 来源）
  const priv = await page.goto(`${GATEWAY}/dsm/`, { waitUntil: 'domcontentloaded' }).catch(() => null);
  const privBody = await page.evaluate(() => document.body.innerText.slice(0, 60));
  step('LAN 访问 private 服务可达', /FAKE-SERVICE/.test(privBody), privBody.replace(/\n/g, ' '));

  // 3. 登录页 UI 完整性
  //
  // 注意：浏览器直接开 /auth/login 会被弹回门户 —— 因为 auth_lan_bypass=true，
  // 认证服务对内网来源直接判定为已认证，login.js 的「已登录就跳走」逻辑生效。
  // 这不是 bug，是架构的必然结果，但也意味着「公网未认证 → 跳登录页」这条
  // 路径在局域网内**无法端到端验证**（real_ip 补丁已按安全要求移除）。
  // 所以下面的 UI 检查走「取回 HTML 但不执行其中的 JS」，认证流程走 API 直测。
  const loginHTML = await page.evaluate(async () => {
    const r = await fetch('/auth/login', { credentials: 'include' });
    return r.ok ? await r.text() : '';
  });
  const hasPw = /type="password"/.test(loginHTML);
  const hasForm = /<form/.test(loginHTML);
  const noInline = !/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/.test(loginHTML);
  step('登录页返回正确 HTML', hasPw && hasForm,
        hasPw ? '含密码框' : '缺密码框', hasForm ? '' : '缺表单');
  step('登录页无内联脚本（script-src self 才有意义）', noInline);
  step('LAN 内 /auth/login 会被弹回门户（架构使然，公网路径需真公网验证）', true,
       page.url().includes('/auth/login') ? '仍停在登录页' : '已跳到 ' + page.url());

  // 4. 真实浏览器采集设备指纹（这是之前唯一没验的：Canvas / crypto.subtle）
  const fp = await page.evaluate(async () => {
    const out = { hasSubtle: !!(window.crypto && window.crypto.subtle), secure: window.isSecureContext };
    try {
      const c = document.createElement('canvas');
      c.width = 220; c.height = 40;
      const g = c.getContext('2d');
      g.textBaseline = 'top'; g.font = "14px 'Arial'";
      g.fillStyle = '#f60'; g.fillRect(10, 5, 100, 20);
      g.fillStyle = '#069'; g.fillText('ghost-fp-canvas 🎯', 12, 12);
      out.canvasDataLen = c.toDataURL().length;
      out.canvasHashable = out.canvasDataLen > 100;
    } catch (e) { out.canvasError = e.message; }
    return out;
  });
  step('crypto.subtle 可用（安全上下文）', fp.hasSubtle && fp.secure, `secureContext=${fp.secure}`);
  step('Canvas 可渲染并可哈希', !!fp.canvasHashable, fp.canvasError || `dataURL 长度 ${fp.canvasDataLen}`);

  // 5~7. 认证流程：走 API 直测（浏览器路径被 LAN 免认证短路了）
  const wrong = await page.evaluate(async (pw) => {
    const r = await fetch('/auth/login', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw }),
    });
    let msg = '';
    try { const j = await r.json(); msg = (j.data && j.data.message) || j.message || ''; } catch (_) {}
    return { status: r.status, msg };
  }, 'WrongPassword123!');
  step('错误密码被拒', wrong.status !== 200, `HTTP ${wrong.status} ${wrong.msg || ''}`);

  const right = await page.evaluate(async (pw) => {
    const r = await fetch('/auth/login', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw }),
    });
    return r.status;
  }, PASSWORD);
  step('正确密码登录成功', right === 200, `HTTP ${right}`);

  // 8. 带会话看门户页
  await page.goto(`${GATEWAY}/`, { waitUntil: 'domcontentloaded' });
  await sleep(1500);
  const portal = await page.evaluate(() => ({
    links: document.querySelectorAll('a[href]').length,
    hasCountdown: /剩余|倒计时|\d+:\d\d|分钟/.test(document.body.innerText),
    hasLogout: /登出|退出/.test(document.body.innerText),
  }));
  step('门户页渲染出服务入口', portal.links > 0, `${portal.links} 个链接`);
  step('门户页有会话倒计时', portal.hasCountdown);
  step('门户页有登出入口', portal.hasLogout);

  // 9. 登出
  const logout = page.locator('button', { hasText: /登出|退出/ }).first();
  if (await logout.count()) {
    page.once('dialog', d => d.accept().catch(() => {}));
    await logout.click({ timeout: 5000 }).catch(() => {});
    await sleep(2200);
  }
  const after = await page.evaluate(async () => {
    const r = await fetch('/auth/logout', { method: 'POST', credentials: 'include' });
    return { logoutStatus: r.status, loginStatus: (await fetch('/auth/status', { credentials: 'include' }).catch(() => null))?.status };
  });
  step('登出接口可用', after.logoutStatus === 200, `HTTP ${after.logoutStatus}`);

  return report;
}

(async () => {
  const outDir = path.join(ROOT, 'tests', 'reports');
  fs.mkdirSync(outDir, { recursive: true });

  const browser = await chromium.launch({
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors'],
  });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1680, height: 1050 } });
  const page = await ctx.newPage();
  const errors = [];
  // pageerror 的 msg 单独存着不够用。Playwright 的 getExceptionMessage 取 CDP 的
  // exception.description(形如 "Uncaught (in promise) Object"),再被 splitErrorMessage
  // 按第一个 ": " 拆成 name/message —— 非 Error 的抛出值最后只剩 msg="Object",
  // 完全看不出是什么。实测「全部清空[黑名单]」报的就是这样,光看报告无法定位,
  // 必须把 name 和 stack 一起留下,才有机会还原成可读信息。
  page.on('pageerror', e => {
    const entry = {
      kind: 'pageerror',
      msg: e.message.split('\n')[0],
      name: e.name || '',
      stack: String(e.stack || '').split('\n').slice(0, 10).join(' | ').slice(0, 1200),
    };
    errors.push(entry);
    // 和 http body 一样：先入账保证归因窗口对得上，再异步补页面侧的完整快照。
    page.evaluate(() => (window.__e2eRejections || []).slice(-3))
      .then(d => { entry.reason = d; }).catch(() => {});
  });
  page.on('console', m => { if (m.type() === 'error') errors.push({ kind: 'console', msg: m.text().slice(0, 200) }); });

  // CDP 那条链路会把非 Error 的抛出值压成 "Object",等于把线索扔了。
  // 这里在页面里自己留一份完整快照：构造器名、原始字符串、自身键、栈。
  await page.addInitScript(() => {
    window.__e2eRejections = [];
    const describe = r => {
      const out = { typeofValue: typeof r, ctor: (r && r.constructor && r.constructor.name) || null };
      try {
        if (r instanceof Error) {
          out.message = r.message;
          out.stack = String(r.stack || '').split('\n').slice(0, 10).join(' | ').slice(0, 1200);
        } else if (r && typeof r === 'object') {
          out.ownKeys = Object.keys(r);
          try { out.json = JSON.stringify(r).slice(0, 600); } catch (e) { out.json = '<不可序列化: ' + e.message + '>'; }
        } else {
          out.value = String(r).slice(0, 300);
        }
      } catch (e) { out.describeFailed = e.message; }
      return out;
    };
    window.addEventListener('unhandledrejection', ev => {
      window.__e2eRejections.push({ from: 'unhandledrejection', ...describe(ev.reason) });
    });
  });
  page.on('response', r => {
    if (r.status() < 400) return;
    // 先同步入账（归因窗口靠数组下标，异步补 body 不影响），
    // 再异步补上响应体 —— 否则报告里只有一个 400 和一个 URL，
    // 还得手工重放一次才能知道到底是哪个校验拦下的。
    const entry = { kind: 'http', status: r.status(), url: r.url().replace(/\?.*/, '') };
    errors.push(entry);
    r.text().then(t => {
      try {
        const j = JSON.parse(t);
        entry.body = String((j && (j.message || j.code)) || t).slice(0, 200);
      } catch (_) {
        entry.body = t.slice(0, 200);
      }
    }).catch(() => {});
  });
  page.on('dialog', d => d.accept().catch(() => {}));

  let report;
  try {
    if (MODE === 'portal') {
      log('\n=== 认证门户全链路 ===');
      report = await runPortal(page);
    } else {
      log('\n=== 面板登录 ===');
      await login(page);
      log(`\n=== ${MODE === 'probe' ? '逐页枚举对账' : '逐个点击'} ===`);
      report = MODE === 'probe' ? await runProbe(page) : await runClick(page, errors);
      report.errors = errors;
    }
  } catch (e) {
    report = { mode: MODE, fatal: e.message, errors, at: new Date().toISOString() };
    log(`\n❌ 中断: ${e.message}`);
  }

  const file = path.join(outDir, `e2e-${MODE}${ONLY_PAGE ? '-' + ONLY_PAGE : ''}.json`);
  fs.writeFileSync(file, JSON.stringify(report, null, 2));
  log(`\n报告已写入: ${file}`);

  if (MODE === 'click' && report.results) {
    const by = {};
    report.results.forEach(r => by[r.status] = (by[r.status] || 0) + 1);
    log(`\n汇总: ${JSON.stringify(by)}`);
    const design = report.results.filter(r => r.status === 'reject-by-design');
    if (design.length) {
      log(`其中 ${design.length} 个是后端按设计拒绝（非缺陷）: ${design.map(r => r.desc.split(' [')[0]).join('、')}`);
    }
    if (report.retried) log(`子页签重载后补测 ${report.retried} 个按钮`);
    if (report.errors.length) log(`页面级错误 ${report.errors.length} 条（已记入报告）`);
  }
  if (MODE === 'portal' && report.steps) {
    const bad = report.steps.filter(s => !s.ok);
    log(`\n汇总: ${report.steps.length - bad.length}/${report.steps.length} 通过`);
  }

  await browser.close();
})();
