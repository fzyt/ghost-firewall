#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口转发 IPv4 自动匹配 IPv6 变异验证。

运行:
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/mutation_check_forward_ipv6_resolve.py

覆盖三类改动:
  · 后端 device_info.resolve_ipv6_for_ipv4 的校验、MAC/租约/odhcpd 解析与排序
  · 后端 /api/network/resolve-ipv6 路由鉴权、参数清洗与错误码
  · 前端 forwardIpv6Lookup 交互、手改保护、索引移位、清空与 HTML 接线

每条变异独立重写源文件，并强制 PYTHONDONTWRITEBYTECODE=1，避免 .pyc 复用。
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEV_PY = os.path.join(ROOT, 'backend', 'device_info.py')
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
PY_TEST = os.path.join(ROOT, 'tests', 'test_forward_ipv6_resolve.py')
JS_TEST = os.path.join(ROOT, 'tests', 'test_forward_ipv6_resolve_frontend.js')

FILES = [DEV_PY, APP_PY, APP_JS, INDEX_HTML]
ORIG = {p: open(p, encoding='utf-8').read() for p in FILES}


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
    return _run(['node', JS_TEST])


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
        signal.signal(signal.SIG_DFL)
        os.kill(os.getpid(), signum)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _handler)
        except Exception:
            pass
    atexit.register(restore)


MUTATIONS = [
    # ── 后端解析器 ───────────────────────────────────────────────
    ('P1 IPv4 校验放行未指定/组播地址',
     DEV_PY,
     [("    if addr.is_unspecified or addr.is_multicast:\n"
       "        raise ValueError('invalid IPv4')",
       "    if False:\n"
       "        raise ValueError('invalid IPv4')")]),

    ('P2 IPv6 过滤漏掉链路本地地址',
     DEV_PY,
     [("    if (addr.is_link_local or addr.is_loopback or addr.is_multicast\n"
       "            or addr.is_unspecified or addr.ipv4_mapped is not None):",
       "    if (addr.is_loopback or addr.is_multicast\n"
       "            or addr.is_unspecified or addr.ipv4_mapped is not None):")]),

    ('P3 IPv6 过滤漏掉 ipv4_mapped 地址',
     DEV_PY,
     [("            or addr.is_unspecified or addr.ipv4_mapped is not None):",
       "            or addr.is_unspecified):")]),

    ('P4 MAC 归一化不再拒绝全 0 地址',
     DEV_PY,
     [("    if s == '00:00:00:00:00:00':\n"
       "        return ''",
       "    if False:\n"
       "        return ''")]),

    ('P5 neigh4 不再排除 FAILED/INCOMPLETE',
     DEV_PY,
     [("        if 'FAILED' in toks or 'INCOMPLETE' in toks:\n"
       "            continue",
       "        if False:\n"
       "            continue")]),

    ('P6 租约 hostname 为 * 时仍当主机名使用',
     DEV_PY,
     [("        if h and h != '*' and not hostname:\n"
       "            hostname = h",
       "        if h and not hostname:\n"
       "            hostname = h")]),

    ('P7 odhcpd 地址集合不再把 neigh6 同址标记为 DHCPv6',
     DEV_PY,
     [("        in_dhcp6 = key in odhcpd_set\n"
       "        item = _add(addr, 'neigh6', state, from_dhcpv6=in_dhcp6)",
       "        in_dhcp6 = False\n"
       "        item = _add(addr, 'neigh6', state, from_dhcpv6=in_dhcp6)")]),

    ('P8 odhcpd 主机名匹配失效',
     DEV_PY,
     [("            if not any(_short_hostname(h) == lease_short for h in hosts):\n"
       "                continue",
       "            if True:\n"
       "                continue")]),

    ('P9 稳定性加成完全不生效',
     DEV_PY,
     [("        boost = bool(from_dhcpv6 or is_eui64)",
       "        boost = False")]),

    ('P10 排序忽略邻居状态优先级',
     DEV_PY,
     [("        state_rank = {'REACHABLE': 0, 'STALE': 1}.get(item['state'], 2)",
       "        state_rank = 2")]),

    # ── 后端路由 ─────────────────────────────────────────────────
    ('A1 resolve-ipv6 路由不再校验登录态',
     APP_PY,
     [("    if not _is_authenticated():\n"
       "        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',\n"
       "                        'message': '未登录'}), 401\n"
       "    ip4 = (request.args.get('ip4') or '').strip()",
       "    if False:\n"
       "        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',\n"
       "                        'message': '未登录'}), 401\n"
       "    ip4 = (request.args.get('ip4') or '').strip()")]),

    ('A2 resolve-ipv6 路由不再 strip ip4 参数',
     APP_PY,
     [("    ip4 = (request.args.get('ip4') or '').strip()",
       "    ip4 = (request.args.get('ip4') or '')")]),

    ('A3 resolve-ipv6 路由非法 IPv4 错误码改变',
     APP_PY,
     [("        return jsonify({'success': False, 'code': 'INVALID_IP4',\n"
       "                        'message': '请输入合法的 IPv4 地址'}), 400",
       "        return jsonify({'success': False, 'code': 'INVALID_IPV4',\n"
       "                        'message': '请输入合法的 IPv4 地址'}), 400")]),

    # ── 前端交互 ─────────────────────────────────────────────────
    ('J1 手改保护判断恒为 false（自动触发会覆盖手填值）',
     APP_JS,
     [("        const userCustom = !!cur6 && (st.userEdited === true || cur6 !== autoVal);",
       "        const userCustom = false;")]),

    ('J2 force=true 不再能强制更新手填值',
     APP_JS,
     [("        if (data.recommended && (force || !userCustom)) {",
       "        if (data.recommended && !userCustom) {")]),

    ('J3 自动填入时把临时字段写进 forward_rules 规则对象',
     APP_JS,
     [("          rule.target_ipv6 = data.recommended;\n"
       "          st.autoFilledValue = data.recommended;",
       "          rule.target_ipv6 = data.recommended;\n"
       "          rule.ipv6Lookup = st.mac;\n"
       "          st.autoFilledValue = data.recommended;")]),

    ('J4 IPv6 手动输入不再标记 userEdited',
     APP_JS,
     [("      const st = this._forwardIpv6State(index);\n"
       "      st.userEdited = true;\n"
       "    },\n"
       "\n"
       "    pickForwardIpv6Candidate(index, addr) {",
       "      const st = this._forwardIpv6State(index);\n"
       "      st.userEdited = false;\n"
       "    },\n"
       "\n"
       "    pickForwardIpv6Candidate(index, addr) {")]),

    ('J5 点击候选 chip 不再标记 userEdited',
     APP_JS,
     [("      rule.target_ipv6 = String(addr || '').trim();\n"
       "      st.userEdited = true;\n"
       "    },",
       "      rule.target_ipv6 = String(addr || '').trim();\n"
       "      st.userEdited = false;\n"
       "    },")]),

    ('J6 删除转发规则后 lookup 索引不随其他规则移位',
     APP_JS,
     [("        shifted[i > index ? i - 1 : i] = this.forwardIpv6Lookup[k];",
       "        shifted[i] = this.forwardIpv6Lookup[k];")]),

    ('J7 resetScopeConfig(forward) 不清空 forwardIpv6Lookup',
     APP_JS,
     [("      if (scope === 'forward') {\n"
       "        this.forwardIpv6Lookup = {};\n"
       "      }",
       "      if (false) {\n"
       "        this.forwardIpv6Lookup = {};\n"
       "      }")]),

    ('J8 clearSensitiveState 不清空 forwardIpv6Lookup',
     APP_JS,
     [("      this.config = {};\n"
       "      this.savedConfig = null;\n"
       "      this.forwardIpv6Lookup = {};",
       "      this.config = {};\n"
       "      this.savedConfig = null;")]),

    ('J9 loadConfig 不清空 forwardIpv6Lookup',
     APP_JS,
     [("      this.loading = true;\n"
       "      this.forwardIpv6Lookup = {};\n"
       "      try {",
       "      this.loading = true;\n"
       "      try {")]),

    ('J10 非法 IPv4 不再在前端拦截请求',
     APP_JS,
     [("      if (!validIp4) {\n"
       "        if (force) {",
       "      if (false) {\n"
       "        if (force) {")]),

    ('J11 空候选不再给出手动填写提示',
     APP_JS,
     [("        if (!candidates.length) {\n"
       "          st.message = ",
       "        if (false) {\n"
       "          st.message = ")]),

    # ── 前端 HTML 接线 ───────────────────────────────────────────
    ('H1 IPv4 输入框失焦不再触发自动匹配',
     INDEX_HTML,
     [('                    @blur="resolveForwardIpv6(index)"',
       '                    @blur="resolveForwardIpv6(index, { force: true })"')]),

    ('H2 force 按钮不再传 force=true',
     INDEX_HTML,
     [('                    <button type="button" @click="resolveForwardIpv6(index, { force: true })"',
       '                    <button type="button" @click="resolveForwardIpv6(index)"')]),

    ('H3 IPv6 输入框手动输入不再绑定标记方法',
     INDEX_HTML,
     [('                  <input type="text" x-model="rule.target_ipv6" @input="onForwardIpv6ManualInput(index)"',
       '                  <input type="text" x-model="rule.target_ipv6"')]),

    ('H4 候选 chip 点击传入标签而不是地址',
     INDEX_HTML,
     [('                      <button type="button" @click="pickForwardIpv6Candidate(index, cand.address)"',
       '                      <button type="button" @click="pickForwardIpv6Candidate(index, cand.label)"')]),
]


def main():
    _install_fuse()
    print('=' * 66)
    print('端口转发 IPv4 自动匹配 IPv6 变异验证')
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

        kind = 'py' if path in (DEV_PY, APP_PY) else 'js'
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
