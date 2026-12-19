#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WAN 口 IPv6 获取放行与三项审计修复的变异验证。

运行:
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/mutation_check_wan_ipv6_acquisition.py
"""
import os
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _mutation_guard import MutationGuard  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TPL = os.path.join(ROOT, 'backend', 'templates', 'nftables.conf')
TEST_PY = os.path.join(ROOT, 'tests', 'test_wan_ipv6_acquisition.py')

ORIG = {TPL: open(TPL, encoding='utf-8').read()}

ND_BLOCK = r"""        iifname $WAN_IF ip6 saddr fe80::/10 ip6 hoplimit 255 icmpv6 type {
            nd-neighbor-solicit,
            nd-neighbor-advert,
            nd-router-solicit,
            nd-router-advert
        } limit rate 10/second burst 20 packets accept"""
MLD_BLOCK = r"""        iifname $WAN_IF ip6 saddr fe80::/10 ip6 hoplimit 1 icmpv6 type {
            mld-listener-query,
            mld-listener-report
        } limit rate 10/second burst 20 packets accept"""
UDP546_ACCEPT = ("        iifname $WAN_IF ip6 saddr fe80::/10 udp dport 546 "
                 "limit rate 15/minute burst 10 packets accept")
WAN_SPOOF_LOG = ('        iifname $WAN_IF ip6 saddr fe80::/10 '
                 'limit rate 5/second burst 10 packets '
                 'log prefix "[WAN-SPOOFED-IP6] "')
WAN_SPOOF_DROP = '        iifname $WAN_IF ip6 saddr fe80::/10 drop'
WAN_546_LOG = ('        iifname $WAN_IF udp dport 546 '
               'limit rate 5/second burst 10 packets '
               'log prefix "[WAN-DHCPv6-546-DROP] " level info')
WAN_546_DROP = '        iifname $WAN_IF udp dport 546 drop'
SPOOF_BLOCK = r"""        iifname $WAN_IF ip6 saddr {
            $ULA_PREFIX6,
            fe80::/10,
            $WAN_PREFIX6
        } limit rate 5/second burst 10 packets log prefix "[SPOOFED-IP6] "
        iifname $WAN_IF ip6 saddr {
            $ULA_PREFIX6,
            fe80::/10,
            $WAN_PREFIX6
        } drop"""
LAN_PU_BLOCK = r"""        iifname $LAN_IF ip6 saddr $WAN_PREFIX6 \
            log prefix "[LAN-PU-IP6] " drop"""
SYN_SETS_BLOCK = r"""    # SYN 洪水防护按源地址分桶限流集合，超限只丢该攻击源
    set syn_flood_rate4 {
        type ipv4_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 30s;
    }
    set syn_flood_rate6 {
        type ipv6_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 30s;
    }"""
SYN_JUMP = ("        iifname $WAN_IF tcp flags & (fin | syn | rst | ack) "
            "== syn jump syn_flood;")
SYN_CHAIN = r"""    chain syn_flood {
        meta nfproto ipv4 add @syn_flood_rate4 { ip saddr limit rate 25/second burst 50 packets } return
        meta nfproto ipv6 add @syn_flood_rate6 { ip6 saddr limit rate 25/second burst 50 packets } return
        drop
    }"""
OLD_SYN_CHAIN = r"""    chain syn_flood {
        limit rate 25/second burst 50 packets return
        drop
    }"""
ICMPV6_TIGHT = r"""        icmpv6 type {
            destination-unreachable,
            parameter-problem,
            packet-too-big,
            time-exceeded
        } iifname $WAN_IF limit rate 10/second burst 20 packets log prefix "[ICMPV6-SCAN-ACCEPT] " accept"""
ICMPV6_OLD = r"""        icmpv6 type {
            nd-neighbor-solicit,
            nd-neighbor-advert,
            destination-unreachable,
            parameter-problem,
            packet-too-big,
            time-exceeded,
            mld-listener-query,
            mld-listener-report,
            nd-router-solicit,
            nd-router-advert
        } iifname $WAN_IF limit rate 10/second burst 20 packets log prefix "[ICMPV6-SCAN-ACCEPT] " accept"""
SPOOF_CTX = ('        } drop\n\n'
             '        #接口分发')
FWD_CTX = ('        ip saddr @blacklist4 limit rate 5/second burst 10 packets '
           'log prefix "[BLACKLIST4-FWD] "\n'
           '        ip saddr @blacklist4 drop\n'
           '        ip6 saddr @blacklist6 limit rate 5/second burst 10 packets '
           'log prefix "[BLACKLIST6-FWD] "\n'
           '        ip6 saddr @blacklist6 drop\n'
           '        ct state { established, related } accept\n'
           '        ct state invalid drop\n')
FWD_ACCEPT_INVALID = ('        ct state { established, related } accept\n'
                      '        ct state invalid drop\n')

MUTATIONS = [
    ('M1 删除 fe80 -> ICMPv6 Hop Limit=255 NDP 放行块',
     TPL, [(ND_BLOCK, '')]),
    ('M2 NDP 放行从 Hop Limit=255 放宽为 64（允许跨跳伪造 RA）',
     TPL, [('ip6 saddr fe80::/10 ip6 hoplimit 255 icmpv6 type {',
            'ip6 saddr fe80::/10 ip6 hoplimit 64 icmpv6 type {')]),
    ('M3 NDP 放行去掉 nd-router-advert 类型',
     TPL, [(ND_BLOCK, ND_BLOCK.replace('            nd-router-advert\n', ''))]),
    ('M4 NDP 放行去掉 nd-router-solicit 类型',
     TPL, [(ND_BLOCK, ND_BLOCK.replace('            nd-router-solicit,\n', ''))]),
    ('M5 MLD 放行从 Hop Limit=1 放宽为 255',
     TPL, [('ip6 saddr fe80::/10 ip6 hoplimit 1 icmpv6 type {',
            'ip6 saddr fe80::/10 ip6 hoplimit 255 icmpv6 type {')]),
    ('M6 MLD 放行把 mld-listener-report 改成 mld-listener-query',
     TPL, [(MLD_BLOCK,
            MLD_BLOCK.replace('mld-listener-report', 'mld-listener-query'))]),
    ('M7 删除 fe80 -> UDP 546 放行规则',
     TPL, [(UDP546_ACCEPT, '')]),
    ('M8 UDP 546 放行去掉 fe80::/10 源限定（公网源也能打 546）',
     TPL, [(UDP546_ACCEPT,
            '        iifname $WAN_IF udp dport 546 '
            'limit rate 15/minute burst 10 packets accept')]),
    ('M9 UDP 546 放行挪到 [WAN-SPOOFED-IP6] 丢弃规则之后',
     TPL, [(UDP546_ACCEPT + '\n' + WAN_SPOOF_LOG + '\n' + WAN_SPOOF_DROP,
            WAN_SPOOF_LOG + '\n' + WAN_SPOOF_DROP + '\n' + UDP546_ACCEPT)]),
    ('M10 [WAN-SPOOFED-IP6] 从 drop 放宽为 accept',
     TPL, [(WAN_SPOOF_DROP,
            WAN_SPOOF_DROP[:-len('drop')] + 'accept')]),
    ('M11 删除 input_wan 的公网源 UDP 546 丢弃规则',
     TPL, [(WAN_546_DROP, '')]),
    ('M12 把重复的 fe80 -> UDP 546 放行规则加回 input_wan',
     TPL, [(WAN_546_LOG + '\n' + WAN_546_DROP,
            UDP546_ACCEPT + '\n' + WAN_546_LOG + '\n' + WAN_546_DROP)]),

    # ── 修复 1：LAN-PU-IP6 与 SPOOFED-IP6 ────────────────────────
    ('M13 把 [LAN-PU-IP6] 误杀规则重新加回 chain input',
     TPL, [(SPOOF_CTX,
            '        } drop\n\n'
            + LAN_PU_BLOCK + '\n\n        #接口分发')]),
    ('M14 [SPOOFED-IP6] 删除 $WAN_PREFIX6（外网伪造 WAN 前缀不再被拦）',
     TPL, [(SPOOF_BLOCK,
            '        iifname $WAN_IF ip6 saddr {\n'
            '            $ULA_PREFIX6,\n'
            '            fe80::/10\n'
            '        } limit rate 5/second burst 10 packets '
            'log prefix "[SPOOFED-IP6] "\n'
            '        iifname $WAN_IF ip6 saddr {\n'
            '            $ULA_PREFIX6,\n'
            '            fe80::/10\n'
            '        } drop')]),

    # ── 修复 2：syn_flood 仅 WAN 且按源分桶 ──────────────────────
    ('M15 SYN 洪水跳转恢复为全局（去掉 iifname $WAN_IF 限定）',
     TPL, [(SYN_JUMP,
            '        tcp flags & (fin | syn | rst | ack) == syn '
            'jump syn_flood;')]),
    ('M16 syn_flood 链退回全局单桶限流',
     TPL, [(SYN_CHAIN, OLD_SYN_CHAIN)]),
    ('M17 syn_flood IPv4 按源限流放宽到 250/second burst 250',
     TPL, [('meta nfproto ipv4 add @syn_flood_rate4 { ip saddr limit rate 25/second burst 50 packets } return',
            'meta nfproto ipv4 add @syn_flood_rate4 { ip saddr limit rate 250/second burst 250 packets } return')]),
    ('M18 syn_flood 链删除 IPv6 按源限流行',
     TPL, [('        meta nfproto ipv6 add @syn_flood_rate6 { ip6 saddr limit rate 25/second burst 50 packets } return\n',
            '')]),
    ('M19 删除 syn_flood_rate4/rate6 集合声明（规则加载失败）',
     TPL, [(SYN_SETS_BLOCK + '\n', '')]),

    # ── 修复 3：input_wan ICMPv6 放行收紧 ────────────────────────
    ('M20 把 6 个 NDP/MLD 类型重新加回 ICMPV6-SCAN-ACCEPT 块',
     TPL, [(ICMPV6_TIGHT, ICMPV6_OLD)]),
    ('M21 ICMPV6-SCAN-ACCEPT 块删除 packet-too-big 类型',
     TPL, [(ICMPV6_TIGHT,
            ICMPV6_TIGHT.replace('            packet-too-big,\n', ''))]),

    # ── forward 链 invalid 状态丢弃 ─────────────────────────────
    ('M22 删除 forward 链的 ct state invalid drop',
     TPL, [(FWD_CTX,
            FWD_CTX.replace('        ct state invalid drop\n', ''))]),
    ('M23 forward 链的 ct state invalid drop 挪到 established accept 之前',
     TPL, [(FWD_ACCEPT_INVALID,
            '        ct state invalid drop\n'
            '        ct state { established, related } accept\n')]),
    ('M24 forward 链的 ct state invalid drop 挪到端口转发动态块之后',
     TPL, [(FWD_ACCEPT_INVALID,
            '        ct state { established, related } accept\n'),
           ('# FORWARD_RULES_BLOCK\n# 以下为固定配置，不要修改。',
            '# FORWARD_RULES_BLOCK\n'
            '        ct state invalid drop\n'
            '# 以下为固定配置，不要修改。')]),
]


def _run(cmd):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    if not env.get('NFT_BIN'):
        cand = '/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft'
        if os.path.isfile(cand):
            env['NFT_BIN'] = cand
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                       timeout=300, env=env)
    return r.returncode, (r.stdout + r.stderr)


def _has_fail_line(out):
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    return False


def restore():
    for path, content in ORIG.items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)


def main():
    guard = MutationGuard(ROOT)
    guard.snapshot()
    try:
        restore()
        print('=== 基线：未变异时 test_wan_ipv6_acquisition.py 必须全绿 ===')
        rc, out = _run([sys.executable, TEST_PY])
        if rc != 0 or _has_fail_line(out):
            print('[FAIL] 基线就不绿，变异验证无意义 —— 先修测试')
            print(out[-3000:])
            return 1
        print('  [PASS] 基线通过')
        print()

        caught = missed = 0
        total = len(MUTATIONS)
        for name, path, edits in MUTATIONS:
            src = ORIG[path]
            bad = []
            for old, _ in edits:
                occur = src.count(old)
                if occur != 1:
                    bad.append((old, occur))
            if bad:
                print('  [FAIL] %s' % name)
                print('      变异锚点未唯一命中（源码变了？），跳过')
                for old, occur in bad:
                    print('        命中 %d 次: %r' % (occur, old[:100]))
                missed += 1
                continue
            try:
                mutated = src
                for old, new in edits:
                    mutated = mutated.replace(old, new)
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(mutated)
                rc, out = _run([sys.executable, TEST_PY])
                if rc != 0 and _has_fail_line(out):
                    first = next((l.strip() for l in out.splitlines()
                                  if '[FAIL]' in l and '[PASS]' not in l), '')
                    print('  [PASS] %s  -- 被捕获' % name)
                    print('      -> %s' % first[:160])
                    caught += 1
                else:
                    print('  [FAIL] %s  -- 漏网！测试没抓住' % name)
                    missed += 1
            finally:
                restore()

        print()
        print('======== 结果：捕获 %d / %d ========' % (caught, total))
        if missed:
            print('源码已全部还原，但有漏网项 —— 上面标 [FAIL] 的测试是假测试')
        else:
            print('源码已全部还原')
        return 0 if missed == 0 else 1
    finally:
        restore()
        guard.restore()


if __name__ == '__main__':
    sys.exit(main())
