#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""变异验证：WAN 4 级判定、联动与 manual 保护的防线都必须被测试抓住。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/mutation_check_wan_detect.py
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _mutation_guard import MutationGuard  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WAN_PY = os.path.join(ROOT, 'backend', 'wan_detect.py')
APP = os.path.join(ROOT, 'backend', 'app.py')
SETUP = os.path.join(ROOT, 'setup', 'setup.sh')
TEST = os.path.join(ROOT, 'tests', 'test_wan_detect.py')
FILES = {'wan': WAN_PY, 'app': APP, 'setup': SETUP}

ORIG = {k: open(p, encoding='utf-8').read() for k, p in FILES.items()}

# (名称, 目标文件键, 原文, 变异后)
MUTANTS = [
    ('W1  优先级 1 去掉 UCI proto=pppoe 判定', 'wan',
     "    if proto == 'pppoe':\n        return result('pppoe-wan', 'pppoe_uci',",
     "    if False:\n        return result('pppoe-wan', 'pppoe_uci',"),
    ('W2  优先级 1 去掉 sysfs pppoe-wan 接口判定', 'wan',
     "    if os.path.exists(os.path.join(sys_net_dir, 'pppoe-wan')):\n        return result('pppoe-wan', 'pppoe_iface',",
     "    if False:\n        return result('pppoe-wan', 'pppoe_iface',"),
    ('W3  优先级 2 不再采用 UCI wan.device/ifname', 'wan',
     "        dev = (wan_opts.get('device') or wan_opts.get('ifname') or '').strip()",
     "        dev = ''"),
    ('W4  优先级 3 跳过默认路由探测', 'wan',
     "    for route_dev in _default_route_ifaces(proc_route_path):",
     "    for route_dev in []:"),
    ('W5  优先级 4 排序规则被反转（carrier/up/字典序失效）', 'wan',
     "    cands.sort(key=lambda n: (_iface_rank(sys_net_dir, n), n))",
     "    cands.sort(reverse=True)"),
    ('W6  不再排除 LAN 桥成员口', 'wan',
     "    if n in (lan_members or ()):\n        return True",
     "    if False:\n        return True"),
    ('W7  不再排除虚拟接口前缀（wg/docker/veth/br- 等）', 'wan',
     "    return any(n.startswith(p) for p in _VIRTUAL_PREFIXES)",
     "    return False"),
    ('W8  单网卡兜底返回 LAN 桥而非空串', 'wan',
     "    return result('', 'none', '未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内）')",
     "    return result(lan_if, 'none', '未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内）')"),
    ('W9  sync_wan_if_in_config 不再保护 manual 模式', 'wan',
     "    if mode == 'manual' and not force_auto:",
     "    if False:"),
    ('W10 sync_wan_if_in_config 探测为空也覆盖 wan_if', 'wan',
     "    if new_wan and new_wan != old_wan:",
     "    if new_wan != old_wan:"),
    ('A1  POST /api/network/config 开启 PPPoE 不同步 pppoe-wan', 'app',
     "            if data.get('wan_pppoe', False):\n                new_wan = 'pppoe-wan'",
     "            if data.get('wan_pppoe', False):\n                new_wan = ''"),
    ('A2  save_network_config 的 manual 保护失效', 'app',
     "        synced_wan = ''\n        if str(web_config.get('wan_if_mode') or 'auto') != 'manual':\n            lan_if = _safe_iface(web_config.get('lan_if'), 'br-lan')",
     "        synced_wan = ''\n        if True:\n            lan_if = _safe_iface(web_config.get('lan_if'), 'br-lan')"),
    ('A3  save_lan_members 同步后不写回 config.json', 'app',
     "                if changed:\n                    save_config(web_config)\n                    synced_wan = new_wan",
     "                if changed:\n                    pass\n                    synced_wan = new_wan"),
    ('A4  save_lan_members 保存后不自动同步 wan_if', 'app',
     "                changed, new_wan, _note = wan_detect.sync_wan_if_in_config(\n                    web_config, detected)",
     "                changed, new_wan, _note = (False, '', '')"),
    ('A5  启动纠偏不再跳过 manual/linux_server', 'app',
     "    if (platform_mode.is_linux_server(wc)\n            or str(wc.get('wan_if_mode') or 'auto') == 'manual'\n            or str(wc.get('wan_if') or '') != 'pppoe-wan'):\n        return ''",
     "    if False:\n        return ''"),
    ('S1  setup.sh 优先级 1 的 PPPoE 判定失效', 'setup',
     '    if [ "$wan_proto" = "pppoe" ] || [ -e "$sys_net/pppoe-wan" ] || [ -L "$sys_net/pppoe-wan" ]; then',
     '    if false; then'),
    ('S2  setup.sh 优先级 2 的 UCI WAN 判定失效', 'setup',
     '    if [ -n "$wan_proto" ] && [ "$wan_proto" != "pppoe" ]; then',
     '    if false; then'),
    ('S3  setup.sh 优先级 3 的默认路由判定失效', 'setup',
     '    if [ -r "$proc_route" ]; then',
     '    if false; then'),
    ('S4  setup.sh 单网卡兜底写回 pppoe-wan', 'setup',
     "    local best='' best_rank=9 _name _carrier _oper _rank",
     "    local best='pppoe-wan' best_rank=9 _name _carrier _oper _rank"),
    ('S5  setup.sh 不再排除虚拟接口', 'setup',
     '    if _wan_iface_is_virtual "$_name"; then return 0; fi',
     '    if false; then return 0; fi'),
    ('W11 DSA master 不再从候选排除', 'wan',
     "        if _is_dsa_master(sys_net_dir, n):\n            continue",
     "        if False:\n            continue"),
    ('W12 wan/wan0 名称优先级失效', 'wan',
     "    if preferred:\n        cands = preferred + [n for n in cands if not _is_preferred_wan_name(n)]",
     "    if False:\n        cands = preferred + [n for n in cands if not _is_preferred_wan_name(n)]"),
    ('W13 新增虚拟口前缀（tailscale/zt/utun/dummy/miireg）缺失', 'wan',
     "    'tailscale', 'zt', 'utun', 'dummy', 'miireg',",
     "    'unused',"),
    ('S6  setup.sh 不再优先 wan/wan0 名称', 'setup',
     '            if ! _wan_iface_is_preferred_wan "$_name"; then _rank=$((_rank + 3)); fi',
     '            :'),
    ('S7  setup.sh 新增虚拟口前缀缺失', 'setup',
     '        wg*|docker*|veth*|virbr*|tun*|tap*|sit*|gre*|ip6tnl*|ip6gre*|erspan*|ifb*|teql*|br-*|tailscale*|zt*|utun*|dummy*|miireg*) return 0 ;;',
     '        wg*|docker*|veth*|virbr*|tun*|tap*|sit*|gre*|ip6tnl*|ifb*|teql*|br-*) return 0 ;;'),
]


def run_test():
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    return subprocess.run([sys.executable, TEST], capture_output=True,
                          text=True, timeout=300, env=env)


def restore_all():
    for k, p in FILES.items():
        with open(p, 'w', encoding='utf-8') as f:
            f.write(ORIG[k])


def main():
    MutationGuard(ROOT).snapshot()
    print('=' * 74)
    print('变异验证：WAN 4 级判定 / 自动联动 / manual 保护')
    print('=' * 74)
    base = run_test()
    if base.returncode != 0:
        print('[FAIL] 基线未通过：')
        print(base.stdout[-2000:], base.stderr[-2000:])
        return 1
    print('基线通过：%d 条 PASS\n' % base.stdout.count('[PASS]'))

    caught, missed = [], []
    try:
        for name, key, old, new in MUTANTS:
            src = ORIG[key]
            if src.count(old) != 1:
                print(f'  [FAIL] {name} -- 锚点命中 {src.count(old)} 次（要求 1 次）')
                missed.append(name + '（锚点失配）')
                continue
            with open(FILES[key], 'w', encoding='utf-8') as f:
                f.write(src.replace(old, new, 1))
            r = run_test()
            out = r.stdout + r.stderr
            fails = [l.strip() for l in out.splitlines() if '[FAIL]' in l]
            if r.returncode != 0 and fails:
                print(f'  [PASS] 抓住 {name}（{len(fails)} 条断言失败）')
                print(f'         首个失败: {fails[0][:92]}')
                caught.append(name)
            else:
                print(f'  [FAIL] 漏过 {name}')
                if r.returncode != 0 and not fails:
                    tail = out.strip().splitlines()
                    if tail:
                        print('         ', tail[-1][:92])
                missed.append(name)
            restore_all()
    finally:
        restore_all()

    print()
    print('=' * 74)
    print(f'变异 {len(MUTANTS)} 处  捕获 {len(caught)}  漏过 {len(missed)}')
    if missed:
        for m in missed:
            print('  -', m)
        return 1
    print('全部变异均被捕获')
    return 0


if __name__ == '__main__':
    sys.exit(main())
