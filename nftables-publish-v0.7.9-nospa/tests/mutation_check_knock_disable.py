#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""关闭端口敲门 + 四选一互斥 + 导航分组/防火墙状态页重排 变异验证。

运行:
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/mutation_check_knock_disable.py

覆盖三类改动：
  · 后端 knock_enabled 校验/变量渲染/移除敲门跳转/API 关闭与恢复联动
  · 前端四选一模式（off/static/ghost_4port/draytek_totp）与状态收敛
  · 左侧导航 5 分组与 shouldShowNavGroup、防火墙状态页区块顺序

每条变异独立重写源文件，并强制 PYTHONDONTWRITEBYTECODE=1，避免 .pyc 复用。
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
TPL_PY = os.path.join(ROOT, 'backend', 'template_engine.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
PY_TEST = os.path.join(ROOT, 'tests', 'test_knock_disable_and_nav_layout.py')
JS_TOTP = os.path.join(ROOT, 'tests', 'test_totp_fwknoprc_frontend.js')
JS_DEFAULT = os.path.join(ROOT, 'tests', 'test_frontend_default_tab.js')

FILES = [APP_PY, TPL_PY, APP_JS, INDEX_HTML]
ORIG = {p: open(p, encoding='utf-8').read() for p in FILES}

CONN_WG_BLOCK = "        <!-- ── 当前连接（已建立的对端地址）────────────────────── -->\n        <div class=\"bg-gray-50 border rounded-lg p-5 mb-6\">\n          <div class=\"flex items-center justify-between mb-3\">\n            <h2 class=\"font-semibold\">当前连接（已建立的对端地址）</h2>\n            <button type=\"button\" @click=\"loadDeviceInfo()\" :disabled=\"deviceInfo.loading\"\n              class=\"px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50\">\n              <span x-text=\"deviceInfo.loading ? '刷新中…' : '刷新连接'\"></span>\n            </button>\n          </div>\n          <div x-show=\"!deviceInfo.loaded || !deviceInfo.data\"\n               class=\"text-sm text-gray-500\">正在获取连接信息…</div>\n          <div x-show=\"deviceInfo.loaded && deviceInfo.data && !(deviceInfo.data.connections && deviceInfo.data.connections.length)\"\n               class=\"text-sm text-gray-500\">当前没有对外的已建立连接</div>\n          <div class=\"flex flex-wrap gap-1 mt-1\"\n               x-show=\"deviceInfo.loaded && deviceInfo.data && deviceInfo.data.connections && deviceInfo.data.connections.length\">\n            <template x-for=\"(c, idx) in ((deviceInfo.data && deviceInfo.data.connections) || [])\" :key=\"idx\">\n              <span class=\"text-xs bg-white border rounded px-2 py-0.5 font-mono\"\n                    x-text=\"c.ip + ':' + c.port\"></span>\n            </template>\n          </div>\n          <div x-show=\"deviceInfo.error\" class=\"text-xs text-red-600 mt-2\" x-text=\"deviceInfo.error\"></div>\n        </div>\n\n        <!-- ── WireGuard VPN 在线设备 ─────────────────────────── -->\n        <div class=\"bg-gray-50 border rounded-lg p-5 mb-6\">\n          <div class=\"flex items-center justify-between mb-3\">\n            <h2 class=\"font-semibold\">WireGuard VPN 在线设备</h2>\n            <button type=\"button\" @click=\"loadWgStatus()\" :disabled=\"wg.loading\"\n              class=\"px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50\">\n              <span x-text=\"wg.loading ? '刷新中…' : '刷新'\"></span>\n            </button>\n          </div>\n\n          <div x-show=\"wg.status.loaded && !wg.status.enabled\"\n               class=\"flex items-center justify-between gap-3 flex-wrap\">\n            <span class=\"text-sm text-gray-500\">WireGuard VPN 未启用</span>\n            <button type=\"button\" @click=\"currentNav = 'wg-vpn'; loadWgConfig()\"\n              class=\"px-3 py-1 bg-black text-white rounded text-xs hover:bg-gray-800\">前往配置</button>\n          </div>\n\n          <div x-show=\"wg.status.loaded && wg.status.enabled\">\n            <div class=\"flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-gray-600 mb-3\">\n              <span>接口：<span class=\"font-mono\" x-text=\"wg.status.interface || 'wg0'\"></span></span>\n              <span>监听端口：<span class=\"font-mono\" x-text=\"wg.status.port || 51820\"></span></span>\n              <span>在线：<span x-text=\"(wg.status.online_count || 0) + ' / ' + (wg.status.peer_count || 0)\"></span></span>\n            </div>\n            <div x-show=\"wg.status.error\" class=\"text-xs text-red-600 mb-2\" x-text=\"wg.status.error\"></div>\n            <div x-show=\"!wg.status.peers || wg.status.peers.length === 0\"\n                 class=\"text-sm text-gray-500\">还没有添加设备</div>\n            <div class=\"overflow-x-auto\" x-show=\"wg.status.peers && wg.status.peers.length\">\n              <table class=\"w-full text-sm\">\n                <thead>\n                  <tr class=\"text-left text-gray-500 border-b\">\n                    <th class=\"py-2 pr-4 font-normal\">设备</th>\n                    <th class=\"py-2 pr-4 font-normal\">虚拟 IP</th>\n                    <th class=\"py-2 pr-4 font-normal\">状态</th>\n                    <th class=\"py-2 pr-4 font-normal\">对端 Endpoint</th>\n                    <th class=\"py-2 pr-4 font-normal\">最后握手</th>\n                    <th class=\"py-2 pr-4 font-normal\">上传 / 下载</th>\n                  </tr>\n                </thead>\n                <tbody>\n                  <template x-for=\"peer in (wg.status.peers || [])\" :key=\"peer.id\">\n                    <tr class=\"border-b last:border-0\">\n                      <td class=\"py-2 pr-4 font-medium\" x-text=\"peer.name || '未命名'\"></td>\n                      <td class=\"py-2 pr-4 font-mono whitespace-nowrap\" x-text=\"peer.address\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap\">\n                        <span class=\"text-xs px-2 py-0.5 rounded\"\n                              :class=\"peer.online ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-500'\"\n                              x-text=\"peer.online ? '在线' : '离线'\"></span>\n                      </td>\n                      <td class=\"py-2 pr-4 font-mono text-xs whitespace-nowrap\" x-text=\"peer.endpoint || '-'\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap text-gray-600\" x-text=\"wgAgoText(peer.last_handshake_ago)\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap text-gray-600\">\n                        <span x-text=\"wgBytesText(peer.rx_bytes)\"></span> /\n                        <span x-text=\"wgBytesText(peer.tx_bytes)\"></span>\n                      </td>\n                    </tr>\n                  </template>\n                </tbody>\n              </table>\n            </div>\n          </div>\n          <div x-show=\"!wg.status.loaded\" class=\"text-sm text-gray-500\">正在获取 WireGuard 状态…</div>\n        </div>\n"
FW4_CARD_OPEN = "        <div class=\"bg-gray-50 border rounded-lg p-5 space-y-5\" x-show=\"!firewallStatusError\">"
CONN_WG_BEFORE_FW4 = "        <!-- ── 当前连接（已建立的对端地址）────────────────────── -->\n        <div class=\"bg-gray-50 border rounded-lg p-5 mb-6\">\n          <div class=\"flex items-center justify-between mb-3\">\n            <h2 class=\"font-semibold\">当前连接（已建立的对端地址）</h2>\n            <button type=\"button\" @click=\"loadDeviceInfo()\" :disabled=\"deviceInfo.loading\"\n              class=\"px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50\">\n              <span x-text=\"deviceInfo.loading ? '刷新中…' : '刷新连接'\"></span>\n            </button>\n          </div>\n          <div x-show=\"!deviceInfo.loaded || !deviceInfo.data\"\n               class=\"text-sm text-gray-500\">正在获取连接信息…</div>\n          <div x-show=\"deviceInfo.loaded && deviceInfo.data && !(deviceInfo.data.connections && deviceInfo.data.connections.length)\"\n               class=\"text-sm text-gray-500\">当前没有对外的已建立连接</div>\n          <div class=\"flex flex-wrap gap-1 mt-1\"\n               x-show=\"deviceInfo.loaded && deviceInfo.data && deviceInfo.data.connections && deviceInfo.data.connections.length\">\n            <template x-for=\"(c, idx) in ((deviceInfo.data && deviceInfo.data.connections) || [])\" :key=\"idx\">\n              <span class=\"text-xs bg-white border rounded px-2 py-0.5 font-mono\"\n                    x-text=\"c.ip + ':' + c.port\"></span>\n            </template>\n          </div>\n          <div x-show=\"deviceInfo.error\" class=\"text-xs text-red-600 mt-2\" x-text=\"deviceInfo.error\"></div>\n        </div>\n\n        <!-- ── WireGuard VPN 在线设备 ─────────────────────────── -->\n        <div class=\"bg-gray-50 border rounded-lg p-5 mb-6\">\n          <div class=\"flex items-center justify-between mb-3\">\n            <h2 class=\"font-semibold\">WireGuard VPN 在线设备</h2>\n            <button type=\"button\" @click=\"loadWgStatus()\" :disabled=\"wg.loading\"\n              class=\"px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50\">\n              <span x-text=\"wg.loading ? '刷新中…' : '刷新'\"></span>\n            </button>\n          </div>\n\n          <div x-show=\"wg.status.loaded && !wg.status.enabled\"\n               class=\"flex items-center justify-between gap-3 flex-wrap\">\n            <span class=\"text-sm text-gray-500\">WireGuard VPN 未启用</span>\n            <button type=\"button\" @click=\"currentNav = 'wg-vpn'; loadWgConfig()\"\n              class=\"px-3 py-1 bg-black text-white rounded text-xs hover:bg-gray-800\">前往配置</button>\n          </div>\n\n          <div x-show=\"wg.status.loaded && wg.status.enabled\">\n            <div class=\"flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-gray-600 mb-3\">\n              <span>接口：<span class=\"font-mono\" x-text=\"wg.status.interface || 'wg0'\"></span></span>\n              <span>监听端口：<span class=\"font-mono\" x-text=\"wg.status.port || 51820\"></span></span>\n              <span>在线：<span x-text=\"(wg.status.online_count || 0) + ' / ' + (wg.status.peer_count || 0)\"></span></span>\n            </div>\n            <div x-show=\"wg.status.error\" class=\"text-xs text-red-600 mb-2\" x-text=\"wg.status.error\"></div>\n            <div x-show=\"!wg.status.peers || wg.status.peers.length === 0\"\n                 class=\"text-sm text-gray-500\">还没有添加设备</div>\n            <div class=\"overflow-x-auto\" x-show=\"wg.status.peers && wg.status.peers.length\">\n              <table class=\"w-full text-sm\">\n                <thead>\n                  <tr class=\"text-left text-gray-500 border-b\">\n                    <th class=\"py-2 pr-4 font-normal\">设备</th>\n                    <th class=\"py-2 pr-4 font-normal\">虚拟 IP</th>\n                    <th class=\"py-2 pr-4 font-normal\">状态</th>\n                    <th class=\"py-2 pr-4 font-normal\">对端 Endpoint</th>\n                    <th class=\"py-2 pr-4 font-normal\">最后握手</th>\n                    <th class=\"py-2 pr-4 font-normal\">上传 / 下载</th>\n                  </tr>\n                </thead>\n                <tbody>\n                  <template x-for=\"peer in (wg.status.peers || [])\" :key=\"peer.id\">\n                    <tr class=\"border-b last:border-0\">\n                      <td class=\"py-2 pr-4 font-medium\" x-text=\"peer.name || '未命名'\"></td>\n                      <td class=\"py-2 pr-4 font-mono whitespace-nowrap\" x-text=\"peer.address\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap\">\n                        <span class=\"text-xs px-2 py-0.5 rounded\"\n                              :class=\"peer.online ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-500'\"\n                              x-text=\"peer.online ? '在线' : '离线'\"></span>\n                      </td>\n                      <td class=\"py-2 pr-4 font-mono text-xs whitespace-nowrap\" x-text=\"peer.endpoint || '-'\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap text-gray-600\" x-text=\"wgAgoText(peer.last_handshake_ago)\"></td>\n                      <td class=\"py-2 pr-4 whitespace-nowrap text-gray-600\">\n                        <span x-text=\"wgBytesText(peer.rx_bytes)\"></span> /\n                        <span x-text=\"wgBytesText(peer.tx_bytes)\"></span>\n                      </td>\n                    </tr>\n                  </template>\n                </tbody>\n              </table>\n            </div>\n          </div>\n          <div x-show=\"!wg.status.loaded\" class=\"text-sm text-gray-500\">正在获取 WireGuard 状态…</div>\n        </div>\n\n        <div class=\"bg-gray-50 border rounded-lg p-5 space-y-5\" x-show=\"!firewallStatusError\">"


def _judge_capture(rc, out):
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if ('[FAIL]' in s and '[PASS]' not in s) or \
                ('\u274c' in s and '\u2705' not in s):
            return True
    print('      [注意] 测试脚本崩溃（输出里没有断言失败行）=> 不算捕获')
    return False


def _run(cmd, timeout=180):
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    r = subprocess.run(cmd, capture_output=True, text=True,
                       cwd=ROOT, timeout=timeout, env=env)
    return r.returncode, r.stdout + r.stderr


def run_suite(kind):
    if kind == 'py':
        return _run([sys.executable, PY_TEST])
    outs = ''
    for t in (JS_TOTP, JS_DEFAULT):
        rc, out = _run(['node', t])
        outs += '\n--- ' + os.path.basename(t) + ' ---\n' + out
        if rc != 0:
            return rc, outs
    return 0, outs


def restore():
    for path, content in ORIG.items():
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        except OSError:
            pass


def restore_inplace(path, mutated_src, edits):
    try:
        with open(path, encoding='utf-8') as f:
            cur = f.read()
    except OSError:
        return '整体还原失败（读不到文件）'
    if cur == mutated_src:
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(ORIG[path])
            return '整体还原'
        except OSError as e:
            return '整体还原失败: %s' % e
    for old, new in edits:
        if not new:
            continue
        if cur.count(new) != 1:
            return '就地还原失败：锚点出现 %d 次，不是唯一' % cur.count(new)
        cur = cur.replace(new, old, 1)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(cur)
        return '就地还原（保留了并行改动）'
    except OSError as e:
        return '就地还原失败: %s' % e


def _install_fuse():
    def _handler(signum, frame):
        restore()
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _handler)
        except Exception:
            pass
    atexit.register(restore)


MUTATIONS = [
    # ── 后端：关闭敲门开关与渲染/API 联动 ──────────────────────────
    ('B1 generate_rules 不再执行关闭敲门清理',
     TPL_PY,
     [("    # 关闭端口敲门：移除敲门入口跳转（必须排在所有以 jump knock_* 为锚点的注入之后）。\n"
       "    template = _apply_knock_disabled(template, variables)",
       "    # 关闭端口敲门：移除敲门入口跳转（必须排在所有以 jump knock_* 为锚点的注入之后）。\n"
       "    template = template")]),

    ('B2 _apply_knock_disabled 只清理 input 链（漏掉路由器 input_wan/input_lan）',
     TPL_PY,
     [("    for cname in ('input_wan', 'input_lan', 'input'):",
       "    for cname in ('input',):")]),

    ('B3 KNOCK_ENABLED 永远输出 true（关闭敲门不生效）',
     APP_PY,
     [('        "KNOCK_ENABLED": "false" if config.get("knock_enabled") is False else "true",',
       '        "KNOCK_ENABLED": "true",')]),

    ('B4 knock_enabled=false 时不强制 TOTP_KNOCK_ENABLED=false',
     APP_PY,
     [('    if config.get("knock_enabled") is False:\n'
       '        # 关闭端口敲门时，即使 TOTP 配置残留 enabled=true 也不注入动态集合。\n'
       '        variables["TOTP_KNOCK_ENABLED"] = "false"',
       '    if False:\n'
       '        variables["TOTP_KNOCK_ENABLED"] = "false"')]),

    ('B5 validate_config 放行非布尔 knock_enabled',
     APP_PY,
     [("    if 'knock_enabled' in cfg and not isinstance(cfg['knock_enabled'], bool):\n"
       "        errs.append(f\"knock_enabled 必须是布尔值，当前为 {cfg['knock_enabled']!r}\")",
       "    if False:\n"
       "        errs.append(f\"knock_enabled 必须是布尔值，当前为 {cfg['knock_enabled']!r}\")")]),

    ('B6 POST /api/config 关闭敲门不同步 totp_knock.enabled=false',
     APP_PY,
     [("        if new_cfg.get('knock_enabled') is False:\n"
       "            _tk = new_cfg.get('totp_knock')\n"
       "            _tk = dict(_tk) if isinstance(_tk, dict) else dict(totp_knock.DEFAULT_TOTP_KNOCK_CONFIG)\n"
       "            _tk['enabled'] = False\n"
       "            new_cfg['totp_knock'] = _tk",
       "        if False:\n"
       "            _tk = new_cfg.get('totp_knock')\n"
       "            _tk = dict(_tk) if isinstance(_tk, dict) else dict(totp_knock.DEFAULT_TOTP_KNOCK_CONFIG)\n"
       "            _tk['enabled'] = False\n"
       "            new_cfg['totp_knock'] = _tk")]),

    ('B7 关闭敲门后不停止 TOTP 轮换线程',
     APP_PY,
     [("    if new_cfg.get('knock_enabled') is False:\n"
       "        try:\n"
       "            totp_knock.stop_rotator()",
       "    if False:\n"
       "        try:\n"
       "            totp_knock.stop_rotator()")]),

    ('B8 保存 TOTP enabled=true 后不恢复 knock_enabled',
     APP_PY,
     [("    def _mutate(cur):\n"
       "        cur['totp_knock'] = clean\n"
       "        if clean.get('enabled'):\n"
       "            cur['knock_enabled'] = True\n"
       "        return cur",
       "    def _mutate(cur):\n"
       "        cur['totp_knock'] = clean\n"
       "        if False:\n"
       "            cur['knock_enabled'] = True\n"
       "        return cur")]),

    # ── 前端：四选一模式与状态收敛 ──────────────────────────────
    ('K1 selectKnockMode 拒绝 off（无法关闭端口敲门）',
     APP_JS,
     [("      if (!['off', 'static', 'ghost_4port', 'draytek_totp'].includes(mode)) return;",
       "      if (!['static', 'ghost_4port', 'draytek_totp'].includes(mode)) return;")]),

    ('K2 knockModeSummary 把已关闭误报为固定 4 端口',
     APP_JS,
     [("      if (this.savedKnockMode === 'off') return '已关闭（仅 SPA / VPN / 白名单）';",
       "      if (this.savedKnockMode === 'off') return '固定 4 端口';")]),

    ('K3 knockModeLabel 关闭模式文案错误',
     APP_JS,
     [("      if (mode === 'off') return '已关闭（仅使用 SPA / VPN / 白名单）';",
       "      if (mode === 'off') return '固定 4 端口';")]),

    ('K4 applyTotpKnockData 忽略 knock_enabled=false',
     APP_JS,
     [("      const knockOff = !!(this.config && this.config.knock_enabled === false);",
       "      const knockOff = false;")]),

    ('K5 applyTotpKnockData 关闭时不收敛为 off',
     APP_JS,
     [("      this.savedKnockMode = knockOff ? 'off'\n"
       "        : (this.totpKnock.enabled ? this.totpKnock.mode : 'static');",
       "      this.savedKnockMode = this.totpKnock.enabled ? this.totpKnock.mode : 'static';")]),

    ('K6 afterKnockStaticSaved 的 off 分支不生效',
     APP_JS,
     [("      if (this.knockMode === 'off') {\n"
       "        this.knockDirty = false;",
       "      if (false) {\n"
       "        this.knockDirty = false;")]),

    ('K7 saveKnockDisabled 不写 knock_enabled=false',
     APP_JS,
     [("    async saveKnockDisabled() {\n"
       "      this.config.knock_enabled = false;\n"
       "      await this.saveConfig('knock');\n"
       "    },",
       "    async saveKnockDisabled() {\n"
       "      await this.saveConfig('knock');\n"
       "    },")]),

    ('K8 saveConfig 静态模式保存时不再强制 knock_enabled=true',
     APP_JS,
     [("      if ((!scope || scope === 'knock') && this.knockMode === 'static') {\n"
       "        this.config.knock_enabled = true;\n"
       "      }",
       "      if (false) {\n"
       "        this.config.knock_enabled = true;\n"
       "      }")]),

    ('K9 saveTotpKnockConfig 成功后不恢复 knock_enabled=true',
     APP_JS,
     [("        this.knockDirty = false;\n"
       "        this.config.knock_enabled = true;\n"
       "        if (this.savedConfig) this.savedConfig.knock_enabled = true;",
       "        this.knockDirty = false;\n"
       "        if (this.savedConfig) this.savedConfig.knock_enabled = true;")]),

    ('H1 关闭端口敲门卡片点击切到 static（off 入口消失）',
     INDEX_HTML,
     [("            <button type=\"button\" @click=\"selectKnockMode('off')\"",
       "            <button type=\"button\" @click=\"selectKnockMode('static')\"")]),

    ('H2 关闭端口敲门面板按钮不再调用 saveKnockDisabled',
     INDEX_HTML,
     [("              <button type=\"button\" @click=\"saveKnockDisabled()\" :disabled=\"saving\"",
       "              <button type=\"button\" @click=\"saveConfig('knock')\" :disabled=\"saving\"")]),

    # ── 前端：导航 5 分组与防火墙状态页布局 ─────────────────────
    ('N1 shouldShowNavGroup 不跳过当前平台隐藏项',
     APP_JS,
     [("      if (item.openwrtOnly && this.isLinuxServer()) return false;",
       "      if (false) return false;")]),

    ('N2 shouldShowNavGroup 永远不显示分组标题',
     APP_JS,
     [("      return !this.navItems.some((it, i) =>\n"
       "        i < idx && it.group === item.group && (!it.openwrtOnly || !this.isLinuxServer()));",
       "      return false;")]),

    ('N3 导航分组内 knock / wg-vpn 顺序被打乱',
     APP_JS,
     [("      { id: 'knock', label: '端口敲门', group: '远程接入' },\n"
       "      { id: 'wg-vpn', label: 'WireGuard VPN', group: '远程接入' },",
       "      { id: 'wg-vpn', label: 'WireGuard VPN', group: '远程接入' },\n"
       "      { id: 'knock', label: '端口敲门', group: '远程接入' },")]),

    ('N4 导航分组标题退回 x-show（不渲染分组头）',
     INDEX_HTML,
     [('            <template x-if="shouldShowNavGroup(item, idx)">',
       '            <template x-show="shouldShowNavGroup(item, idx)">')]),

    ('N5 防火墙状态页把当前连接/WireGuard 在线设备挪回规则集健康之后',
     INDEX_HTML,
     [(CONN_WG_BLOCK,
       '        <!-- MUTATED_CONN_WG_PLACEHOLDER -->'),
      (FW4_CARD_OPEN,
       CONN_WG_BEFORE_FW4)]),
]


def main():
    _install_fuse()
    print('=' * 66)
    print('关闭敲门 + 四选一 + 导航分组/布局 变异验证')
    print('=' * 66)

    print('\n=== 基线：未变异时测试必须全绿 ===')
    for kind, label in (('py', '后端测试'), ('js', '前端测试')):
        rc, out = run_suite(kind)
        if rc != 0:
            print(out)
            print('\n[FAIL] 基线就不绿（%s）—— 先修好再谈变异' % label)
            return 2
        print('  [PASS] %s 基线通过' % label)

    caught, missed, noanchor = 0, 0, []
    for name, path, edits in MUTATIONS:
        src = ORIG[path]
        ok = True
        for old, new in edits:
            if src.count(old) != 1:
                print(f'  [注意] 锚点未命中 [{name}]: 旧串出现 {src.count(old)} 次')
                ok = False
                break
            src = src.replace(old, new, 1)
        if not ok:
            noanchor.append(name)
            continue

        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(src)
        except OSError as e:
            print(f'  [注意] {name} —— 写不进去: {e}')
            noanchor.append(name)
            continue

        kind = 'py' if path in (APP_PY, TPL_PY) else 'js'
        rc, out = run_suite(kind)
        if _judge_capture(rc, out):
            first = next((l.strip() for l in out.splitlines()
                          if '[FAIL]' in l or '\u274c' in l), '')
            print(f'  [PASS] {name} —— 被捕获')
            if first:
                print(f'      ↓ {first}')
            caught += 1
        else:
            print(f'  [FAIL] {name} —— 漏网（测试照样全绿）')
            missed += 1

        how = restore_inplace(path, src, edits)
        if how.startswith('整体还原失败') or how.startswith('就地还原失败'):
            print(f'      [注意] {how}')

    restore()

    total = len(MUTATIONS)
    print(f'\n变异 {total} 处  捕获 {caught}  锚点未命中 {len(noanchor)}')
    if noanchor:
        print('  锚点未命中:', noanchor)
    if missed or noanchor:
        print('[FAIL] 有漏网或锚点未命中的变异 —— 这些缺陷从此没人守')
        return 1
    print('[PASS] 全部变异均被捕获')
    return 0


if __name__ == '__main__':
    sys.exit(main())
