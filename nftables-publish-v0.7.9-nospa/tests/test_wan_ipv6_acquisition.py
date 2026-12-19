#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WAN 口 IPv6 获取必需控制报文精准放行与三项审计修复测试。

运行:
  NFT_BIN=/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft \
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
  tests/test_wan_ipv6_acquisition.py

覆盖：
  1. 静态顺序与规则：3 条 fe80::/10 必需控制报文放行规则位于黑名单 /
     ct state invalid 之后，位于 [WAN-SPOOFED-IP6]、[SPOOFED-IP6] 与
     CHINA_IP_FILTER_BLOCK 之前；IPv6 防护规则、ICMPV6-SCAN-ACCEPT 与
     WAN-DHCPv6-546-DROP 保留；input_wan 不再有重复 546 放行；
     修复 1：已移除 [LAN-PU-IP6] 误杀且 [SPOOFED-IP6] 保留；
     修复 2：syn_flood 仅在 WAN 口跳转并按源地址分桶；
     修复 3：input_wan 的 ICMPv6 放行仅保留 4 类公网必需差错报文。
  2. 真 nft -c -f：CHINA_IP_BLOCK=true + SPA + WG + TOTP + 独立反代全开，
     在隔离 netns 里语法检查返回 rc=0。
  3. 真 unshare -Urn 三 netns + veth + 真 nft 真实发包，覆盖
     CHINA_IP_BLOCK=false / true 两种模式：
       原有 6 类：fe80 UDP 546 放行、fe80+HL255 RA/RS 放行、
                 fe80+HL64 伪造 RA 丢弃、fe80 非法端口丢弃、
                 公网源 UDP 546 丢弃；
       修复 A：LAN 口 WAN_PREFIX6 源访问本机放行收到；
               WAN 口 WAN_PREFIX6 伪造源仍被 [SPOOFED-IP6] 拦截 0 收包；
       修复 B：WAN 源 IP1 80 SYN 洪泛打爆自身桶触发丢弃；
               LAN 侧 TCP 连接 100% 成功；WAN 已授权 IP2 TCP 连接 100% 成功；
       修复 C：WAN 公网全局源伪造 RA/NS/MLD 全部拦截 0 收包；
               公网源 packet-too-big / destination-unreachable 放行收到。

本测试不碰任何真机。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")
TPL_PATH = os.path.join(BACKEND, "templates", "nftables.conf")

PASS, FAIL, SKIP = [], [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name +
          (("  — %s" % detail) if detail else ""))


def skip(name, why):
    SKIP.append(name)
    print("  [SKIP] " + name + "  — " + why)


def sec(title):
    print("\n=== %s ===" % title)


sys.path.insert(0, BACKEND)
import template_engine    # noqa: E402

NFT = os.environ.get("NFT_BIN") or shutil.which("nft")
UNSHARE = shutil.which("unshare")
NSENTER = shutil.which("nsenter")


def _vars(china="false", **extra):
    v = {
        "PLATFORM": "openwrt",
        "WAN_IF": '"vsrv"', "LAN_IF": '"vlan"',
        "ROUTER_IP4": "192.168.4.1",
        "KNOCK1_PORT": "10001", "KNOCK2_PORT": "10002",
        "KNOCK3_PORT": "10003", "KNOCK4_PORT": "10004",
        "PORT_SETS_BLOCK": (
            "    set tcp_services {\n"
            "        type inet_service;\n"
            "        flags interval;\n"
            "        elements = { 443, 39000 }\n"
            "    }\n"
            "    set udp_services {\n"
            "        type inet_service;\n"
            "        flags interval;\n"
            "    }"),
        "CHINA_IP_BLOCK": china,
        "SERVER_SSH_RULE_BLOCK": "",
        "ACCESS_MODE": "trusted",
        "DEPLOY_MODE": "openwrt",
        "TRUSTED_IP4": "", "TRUSTED_IP6": "",
    }
    v.update(extra)
    return v


def _chain_span(lines, chain_name):
    hdr = re.compile(r"^\s*chain\s+" + re.escape(chain_name) + r"\s*\{$")
    start = None
    for i, line in enumerate(lines):
        if hdr.match(line):
            start = i
            break
    if start is None:
        return None
    depth = 0
    for j in range(start, len(lines)):
        raw = lines[j]
        if raw.lstrip().startswith("#"):
            continue
        depth += raw.count("{") - raw.count("}")
        if depth <= 0 and j > start:
            return (start, j)
    return None


def _find_code_line(lines, needle, start=0, end=None):
    if end is None:
        end = len(lines)
    for i in range(start, end):
        if lines[i].lstrip().startswith("#"):
            continue
        if needle in lines[i].split("#", 1)[0]:
            return i
    return -1


EXPECTED_ND = (
    "        iifname $WAN_IF ip6 saddr fe80::/10 ip6 hoplimit 255 icmpv6 type {\n"
    "            nd-neighbor-solicit,\n"
    "            nd-neighbor-advert,\n"
    "            nd-router-solicit,\n"
    "            nd-router-advert\n"
    "        } limit rate 10/second burst 20 packets accept"
)
EXPECTED_MLD = (
    "        iifname $WAN_IF ip6 saddr fe80::/10 ip6 hoplimit 1 icmpv6 type {\n"
    "            mld-listener-query,\n"
    "            mld-listener-report\n"
    "        } limit rate 10/second burst 20 packets accept"
)
EXPECTED_546 = (
    "        iifname $WAN_IF ip6 saddr fe80::/10 udp dport 546 "
    "limit rate 15/minute burst 10 packets accept"
)
EXPECTED_SPOOF = (
    "        iifname $WAN_IF ip6 saddr {\n"
    "            $ULA_PREFIX6,\n"
    "            fe80::/10,\n"
    "            $WAN_PREFIX6\n"
    "        } limit rate 5/second burst 10 packets log prefix \"[SPOOFED-IP6] \"\n"
    "        iifname $WAN_IF ip6 saddr {\n"
    "            $ULA_PREFIX6,\n"
    "            fe80::/10,\n"
    "            $WAN_PREFIX6\n"
    "        } drop"
)
EXPECTED_SYN_SETS = (
    "    # SYN 洪水防护按源地址分桶限流集合，超限只丢该攻击源\n"
    "    set syn_flood_rate4 {\n"
    "        type ipv4_addr;\n"
    "        flags dynamic,timeout;\n"
    "        size 65535;\n"
    "        timeout 30s;\n"
    "    }\n"
    "    set syn_flood_rate6 {\n"
    "        type ipv6_addr;\n"
    "        flags dynamic,timeout;\n"
    "        size 65535;\n"
    "        timeout 30s;\n"
    "    }"
)
EXPECTED_SYN_CHAIN = (
    "    chain syn_flood {\n"
    "        meta nfproto ipv4 add @syn_flood_rate4 { ip saddr limit rate 25/second burst 50 packets } return\n"
    "        meta nfproto ipv6 add @syn_flood_rate6 { ip6 saddr limit rate 25/second burst 50 packets } return\n"
    "        drop\n"
    "    }"
)
EXPECTED_ICMPV6_ERRORS = (
    "        icmpv6 type {\n"
    "            destination-unreachable,\n"
    "            parameter-problem,\n"
    "            packet-too-big,\n"
    "            time-exceeded\n"
    '        } iifname $WAN_IF limit rate 10/second burst 20 packets '
    'log prefix "[ICMPV6-SCAN-ACCEPT] " accept'
)


sec("1. 静态顺序、规则内容与 IPv6 防护保留")

_raw_tpl = open(TPL_PATH, encoding="utf-8").read()
check("模板含 3 条精确的 fe80::/10 必需控制报文放行规则",
      _raw_tpl.count(EXPECTED_ND) == 1
      and _raw_tpl.count(EXPECTED_MLD) == 1
      and _raw_tpl.count(EXPECTED_546) == 1)
check("修复 1：模板已移除 [LAN-PU-IP6] 误杀规则",
      "LAN-PU-IP6" not in _raw_tpl
      and "iifname $LAN_IF ip6 saddr $WAN_PREFIX6" not in _raw_tpl)
check("修复 1：[SPOOFED-IP6] 规则原样保留且包含 WAN_PREFIX6",
      _raw_tpl.count(EXPECTED_SPOOF) == 1)
check("修复 2：模板新增按源分桶的 syn_flood 限流集合",
      _raw_tpl.count(EXPECTED_SYN_SETS) == 1)
check("修复 2：SYN 洪水跳转限定 iifname $WAN_IF",
      "        iifname $WAN_IF tcp flags & (fin | syn | rst | ack) == syn jump syn_flood;"
      in _raw_tpl
      and "\n        tcp flags & (fin | syn | rst | ack) == syn jump syn_flood;"
      not in _raw_tpl)
check("修复 2：syn_flood 链按源地址分桶且无全局单桶限流",
      _raw_tpl.count(EXPECTED_SYN_CHAIN) == 1
      and "        limit rate 25/second burst 50 packets return\n        drop"
      not in _raw_tpl)
check("修复 3：input_wan ICMPv6 放行仅保留 4 类差错报文",
      _raw_tpl.count(EXPECTED_ICMPV6_ERRORS) == 1)

_fwd_raw_start = _raw_tpl.index("    chain forward {")
_fwd_raw = _raw_tpl[_fwd_raw_start:_raw_tpl.index("\n    }", _fwd_raw_start)]
_fwd_guard = (
    '        ip saddr @blacklist4 limit rate 5/second burst 10 packets log prefix "[BLACKLIST4-FWD] "\n'
    '        ip saddr @blacklist4 drop\n'
    '        ip6 saddr @blacklist6 limit rate 5/second burst 10 packets log prefix "[BLACKLIST6-FWD] "\n'
    '        ip6 saddr @blacklist6 drop\n'
    '        ct state { established, related } accept\n'
    '        ct state invalid drop\n'
)
check("模板 chain forward 在 established accept 后紧跟 ct state invalid drop",
      _fwd_raw.count(_fwd_guard) == 1)
_fwd_inv_pos = _fwd_raw.index("        ct state invalid drop\n")
check("模板 forward 的 ct state invalid drop 位于端口转发动态块之前",
      all(_fwd_inv_pos < _fwd_raw.index(m) for m in (
          "# DNS_LAN_BLOCK", "# DNS_HIJACK_FWD_BLOCK",
          "# IPV6_FWD_RULES_BLOCK", "# FORWARD_RULES_BLOCK")))

for _mode in ("false", "true"):
    _rules = template_engine.generate_rules(_vars(china=_mode), {})
    _lines = _rules.splitlines()
    _in = _chain_span(_lines, "input")
    _wan = _chain_span(_lines, "input_wan")
    _fwd = _chain_span(_lines, "forward")
    _idx_fwd_acc = _find_code_line(
        _lines, "ct state { established, related } accept",
        _fwd[0], _fwd[1] + 1) if _fwd is not None else -1
    _idx_fwd_inv = _find_code_line(
        _lines, "ct state invalid drop",
        _fwd[0], _fwd[1] + 1) if _fwd is not None else -1

    check("CHINA_IP_BLOCK=%s 渲染含 3 条精确放行规则各一次" % _mode,
          _rules.count(EXPECTED_ND) == 1
          and _rules.count(EXPECTED_MLD) == 1
          and _rules.count(EXPECTED_546) == 1)

    _idx_bl6 = _find_code_line(_lines, 'log prefix "[BLACKLIST6] "')
    _idx_inv = _find_code_line(_lines, "ct state invalid drop")
    _idx_nd = _find_code_line(_lines, "ip6 hoplimit 255 icmpv6 type {")
    _idx_mld = _find_code_line(_lines, "ip6 hoplimit 1 icmpv6 type {")
    _idx_546a = _find_code_line(
        _lines,
        "ip6 saddr fe80::/10 udp dport 546 limit rate 15/minute burst 10 packets accept")
    _idx_wan_drop = _find_code_line(
        _lines, "iifname $WAN_IF ip6 saddr fe80::/10 drop")
    _idx_spoof = _find_code_line(
        _lines, 'log prefix "[SPOOFED-IP6] "')
    _idx_jump = _find_code_line(_lines, "iifname $WAN_IF jump input_wan")
    _idx_546d = _find_code_line(
        _lines, "iifname $WAN_IF udp dport 546 drop")
    _idx_v6drop = (_find_code_line(_lines, "meta nfproto ipv6 drop",
                                  _wan[0], _wan[1] + 1)
                   if _wan is not None else -1)

    check("CHINA_IP_BLOCK=%s 必需放行位于 @blacklist6 / ct state invalid 之后"
          % _mode,
          _idx_bl6 >= 0 and _idx_inv >= 0 and _idx_nd > _idx_inv
          and _idx_bl6 < _idx_inv < _idx_nd)
    check("CHINA_IP_BLOCK=%s forward 链含 ct state invalid drop 且紧跟 established accept"
          % _mode,
          _fwd is not None and _idx_fwd_acc >= 0
          and _idx_fwd_inv == _idx_fwd_acc + 1)
    check("CHINA_IP_BLOCK=%s 必需放行位于 [WAN-SPOOFED-IP6] 之前" % _mode,
          _idx_nd >= 0 and _idx_wan_drop >= 0
          and _idx_nd < _idx_mld < _idx_546a < _idx_wan_drop)
    check("CHINA_IP_BLOCK=%s 必需放行位于 [SPOOFED-IP6] 与 jump input_wan 之前"
          % _mode,
          _idx_spoof >= 0 and _idx_jump >= 0
          and _idx_wan_drop < _idx_spoof < _idx_jump)
    check("CHINA_IP_BLOCK=%s 3 条放行全部位于 chain input 末尾之前" % _mode,
          _in is not None and _in[0] < _idx_nd < _idx_546a < _in[1]
          and _lines[_in[0]].strip().startswith("chain input")
          and "policy drop" in _lines[_in[0] + 1])
    if _mode == "true":
        _idx_foreign = _find_code_line(
            _lines, "iifname $WAN_IF ip saddr != @china_ipv4 drop")
        check("CHINA_IP_BLOCK=true 必需放行位于 CHINA_IP_FILTER_BLOCK 之前",
              _idx_foreign >= 0 and _idx_546a < _idx_foreign
              and _wan is not None and _wan[0] < _idx_foreign < _wan[1])
        check("CHINA_IP_BLOCK=true 渲染含 china_ipv4 集合与 include 片段",
              "set china_ipv4 {" in _rules
              and 'include "/etc/nftables/china-ips.nft"' in _rules)
    else:
        check("CHINA_IP_BLOCK=false 渲染不含中国IP集合与拦截规则",
              "@china_ipv4" not in _rules
              and "china-ips.nft" not in _rules)

    check("CHINA_IP_BLOCK=%s input_wan 无重复 546 放行且保留 546 丢弃"
          % _mode,
          _wan is not None and _idx_546d > 0
          and _wan[0] < _idx_546d < _wan[1]
          and _idx_546a < _wan[0]
          and _idx_546a < _idx_wan_drop < _idx_spoof)
    _wan_code = "\n".join(
        l for l in _lines[_wan[0]:_wan[1] + 1]
        if not l.lstrip().startswith("#"))
    check("CHINA_IP_BLOCK=%s input_wan 不再含 fe80 放行或 546 accept" % _mode,
          _wan is not None and "fe80::/10" not in _wan_code
          and not any("udp dport 546" in l and "accept" in l
                      for l in _wan_code.splitlines()))
    check("CHINA_IP_BLOCK=%s 修复 3：ICMPv6 放行仅 4 类差错报文且不含 NDP/MLD"
          % _mode,
          _rules.count(EXPECTED_ICMPV6_ERRORS) == 1
          and "[ICMPV6-SCAN-ACCEPT]" in _wan_code
          and all(t in _wan_code for t in (
              "destination-unreachable", "parameter-problem",
              "packet-too-big", "time-exceeded"))
          and not any(t in _wan_code for t in (
              "nd-neighbor-solicit", "nd-neighbor-advert",
              "nd-router-solicit", "nd-router-advert",
              "mld-listener-query", "mld-listener-report")))
    check("CHINA_IP_BLOCK=%s 修复 1：无 LAN-PU-IP6 且保留 SPOOFED-IP6" % _mode,
          "LAN-PU-IP6" not in _rules
          and "iifname $LAN_IF ip6 saddr $WAN_PREFIX6" not in _rules
          and _rules.count(EXPECTED_SPOOF) == 1)
    check("CHINA_IP_BLOCK=%s 修复 2：syn_flood 仅 WAN 口且按源分桶" % _mode,
          _rules.count(EXPECTED_SYN_SETS) == 1
          and _rules.count(EXPECTED_SYN_CHAIN) == 1
          and "        iifname $WAN_IF tcp flags & (fin | syn | rst | ack) == syn jump syn_flood;"
          in _rules
          and not any(
              l.strip() == "tcp flags & (fin | syn | rst | ack) == syn jump syn_flood;"
              for l in _lines if not l.lstrip().startswith("#"))
          and not any(
              l.strip() == "limit rate 25/second burst 50 packets return"
              for l in _lines if not l.lstrip().startswith("#")))
    check("CHINA_IP_BLOCK=%s 保留 WAN-SPOOFED-IP6/[SPOOFED-IP6]/默认 IPv6 丢弃"
          % _mode,
          _idx_wan_drop >= 0 and _idx_spoof >= 0 and _idx_v6drop >= 0
          and _wan is not None and _wan[0] < _idx_v6drop < _wan[1]
          and "policy drop" in _lines[_in[0] + 1])
    check("CHINA_IP_BLOCK=%s 没有 WAN 口 fe80::/10 无条件 accept" % _mode,
          "iifname $WAN_IF ip6 saddr fe80::/10 accept" not in _rules)


sec("2. 真 nft -c -f：全功能 OpenWrt 规则集")

if not NFT:
    skip("全功能 OpenWrt 规则集 nft -c -f", "本机没有 nft 命令（可用 NFT_BIN 指定）")
elif not UNSHARE:
    skip("全功能 OpenWrt 规则集 nft -c -f", "本机没有 unshare")
else:
    _full_vars = _vars(
        china="true",
        SPA_ENABLED="true", SPA_PORT="62201",
        WG_ENABLED="true", WG_IFACE="wg0", WG_PORT="51820",
        WG_SUBNET="10.66.0.0/24", WG_ACCESS_MODE="direct",
        TOTP_KNOCK_ENABLED="true",
        TOTP_K1_PORTS="20001, 20002",
        TOTP_K2_PORTS="20003, 20004",
        TOTP_K3_PORTS="20005, 20006",
        TOTP_K4_PORTS="20007, 20008",
        TOTP_ALL_PORTS="20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008",
        STANDALONE_PUBLIC_TCP_PORTS="8443,8444",
        KNOCK_PROTOCOL="udp",
    )
    _full_rules = template_engine.generate_rules(_full_vars, {})
    _markers = [
        "spa-fwknop", "wg-vpn", "totp_knock_all",
        "standalone-rp-public", 'include "/etc/nftables/china-ips.nft"',
        "ip6 hoplimit 255 icmpv6 type {", "set syn_flood_rate4 {",
        "set syn_flood_rate6 {",
    ]
    check("全功能规则含 SPA/WG/TOTP/独立反代/china include/新放行与 syn 集合",
          all(m in _full_rules for m in _markers),
          "缺失: %s" % [m for m in _markers if m not in _full_rules])

    _full_lines = _full_rules.splitlines()
    _ff = _chain_span(_full_lines, "forward")
    _f_idx = {}
    if _ff is not None:
        for _key, _needle in (
                ("bl4", "[BLACKLIST4-FWD]"),
                ("bl6", "[BLACKLIST6-FWD]"),
                ("est", "ct state { established, related } accept"),
                ("inv", "ct state invalid drop"),
                ("wgin", 'comment "wg-vpn-fwd-in"'),
                ("wgout", 'comment "wg-vpn-fwd-out"')):
            _f_idx[_key] = _find_code_line(
                _full_lines, _needle, _ff[0], _ff[1] + 1)
    check("WG 开启时 forward 的 wg-vpn-fwd 严格排在 @blacklist4/6 与 ct state invalid drop 之后",
          _ff is not None and all(v >= 0 for v in _f_idx.values())
          and _f_idx["bl4"] < _f_idx["bl6"] < _f_idx["est"]
          < _f_idx["inv"] < _f_idx["wgin"] < _f_idx["wgout"])

    _td = tempfile.mkdtemp(prefix="wan6-syntax-")
    try:
        _inc = os.path.join(_td, "china-ips.nft")
        with open(_inc, "w", encoding="utf-8") as f:
            f.write("flush set inet fw4 china_ipv4\n"
                    "add element inet fw4 china_ipv4 { 1.0.1.0/24 }\n")
        # 文件系统不在 unshare netns 隔离范围内，仅把 include 路径指向临时片段，
        # 规则正文保持渲染结果逐字节不变。
        _patched = _full_rules.replace(
            'include "/etc/nftables/china-ips.nft"',
            'include "%s"' % _inc)
        _tf = os.path.join(_td, "full.nft")
        with open(_tf, "w", encoding="utf-8") as f:
            f.write(_patched)
        _p = subprocess.run(
            [UNSHARE, "-Urn", "--", NFT, "-c", "-f", _tf],
            capture_output=True, text=True, timeout=120)
        check("全功能 OpenWrt 规则集真 nft -c -f 返回 rc=0",
              _p.returncode == 0,
              "rc=%s err=%s" % (_p.returncode,
                                (getattr(_p, "stderr", "") or "").strip()[:300]))
    finally:
        shutil.rmtree(_td, ignore_errors=True)


NETNS_HARNESS = r'''#!/usr/bin/env python3
import json, os, re, select, socket, subprocess, sys, time


def run(cmd, input_text=None):
    p = subprocess.run(cmd, input=input_text, capture_output=True,
                       text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("cmd failed %r rc=%s out=%s err=%s" % (
            cmd, p.returncode, p.stdout[:300], p.stderr[:300]))
    return p


def drain_udp(sock, wait=0.18):
    out = []
    end = time.time() + wait
    sock.settimeout(0.05)
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            out.append((data, addr[0]))
        except socket.timeout:
            if time.time() >= end:
                break
        except OSError:
            break
    return out


def drain_raw(sock, wait=0.18):
    out = []
    end = time.time() + wait
    sock.settimeout(0.05)
    while True:
        try:
            data, addr = sock.recvfrom(4096)
            if data:
                out.append((data[0], addr[0]))
        except socket.timeout:
            if time.time() >= end:
                break
        except OSError:
            break
    return out


def drain_tcp(sock, wait=0.02):
    out = 0
    end = time.time() + wait
    sock.setblocking(False)
    while True:
        try:
            conn, _ = sock.accept()
            conn.close()
            out += 1
        except BlockingIOError:
            if time.time() >= end:
                break
            time.sleep(0.005)
        except OSError:
            break
    return out


def main():
    scenario = json.load(open(sys.argv[1], encoding="utf-8"))
    nft = scenario["nft"]
    wan_child = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    lan_child = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    udp_socks = {}
    tcp22 = tcp53 = tcp39000 = None
    raw = None
    wan_sink = None
    failures = []
    result = {}
    try:
        time.sleep(0.2)
        # WAN veth: root vsrv <-> wan netns vcli
        run(["ip", "link", "add", "vsrv", "type", "veth",
             "peer", "name", "vcli"])
        run(["ip", "link", "set", "vcli", "netns", str(wan_child.pid)])
        run(["ip", "link", "set", "vsrv", "up"])
        run(["ip", "-6", "addr", "add", "fe80::2/64", "dev", "vsrv", "nodad"])
        run(["ip", "-6", "addr", "add", "2001:db8:1::2/64",
             "dev", "vsrv", "nodad"])
        run(["ip", "addr", "add", "203.0.113.1/24", "dev", "vsrv"])
        # LAN veth: root vlan <-> lan netns vlan_cli
        run(["ip", "link", "add", "vlan", "type", "veth",
             "peer", "name", "vlan_cli"])
        run(["ip", "link", "set", "vlan_cli", "netns", str(lan_child.pid)])
        run(["ip", "link", "set", "vlan", "up"])
        run(["ip", "-6", "addr", "add", "240e:390:4944:b191::2/64",
             "dev", "vlan", "nodad"])
        run(["ip", "addr", "add", "192.168.4.1/24", "dev", "vlan"])
        def if_mac(ns, name):
            out = run(ns + ["ip", "-o", "link", "show", "dev", name]).stdout
            m = re.search(r"link/ether\s+([0-9a-f:]+)", out)
            if not m:
                raise RuntimeError("cannot get mac for %s: %r" % (name, out))
            return m.group(1)

        wan_mac = if_mac([], "vsrv")
        lan_mac = if_mac([], "vlan")

        ns_wan = ["nsenter", "-t", str(wan_child.pid), "-n"]
        ns_lan = ["nsenter", "-t", str(lan_child.pid), "-n"]
        run(ns_wan + ["ip", "link", "set", "lo", "up"])
        run(ns_wan + ["ip", "link", "set", "vcli", "up"])
        for a in ("fe80::1/64", "2001:db8:1::1/64",
                  "240e:390:4944:b191::99/64"):
            run(ns_wan + ["ip", "-6", "addr", "add", a,
                          "dev", "vcli", "nodad"])
        for a in ("203.0.113.11/24", "203.0.113.12/24"):
            run(ns_wan + ["ip", "addr", "add", a, "dev", "vcli"])
        run(ns_wan + ["ip", "-6", "route", "add", "default", "dev", "vcli"])
        run(ns_wan + ["ip", "-6", "neigh", "replace", "2001:db8:1::2",
                      "lladdr", wan_mac, "dev", "vcli", "nud", "permanent"])
        vcli_mac = if_mac(ns_wan, "vcli")
        run(["ip", "-6", "neigh", "replace", "2001:db8:1::1",
             "lladdr", vcli_mac, "dev", "vsrv", "nud", "permanent"])

        run(ns_lan + ["ip", "link", "set", "lo", "up"])
        run(ns_lan + ["ip", "link", "set", "vlan_cli", "up"])
        run(ns_lan + ["ip", "-6", "addr", "add",
                      "240e:390:4944:b191::1234/64",
                      "dev", "vlan_cli", "nodad"])
        run(ns_lan + ["ip", "addr", "add", "192.168.4.10/24",
                      "dev", "vlan_cli"])
        run(ns_lan + ["ip", "-6", "neigh", "replace",
                      "240e:390:4944:b191::2", "lladdr", lan_mac,
                      "dev", "vlan_cli", "nud", "permanent"])

        wan_sink = subprocess.Popen(ns_wan + [
            sys.executable, "-c",
            "import socket,time\n"
            "s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)\n"
            "s.bind(('2001:db8:1::1',5555))\n"
            "time.sleep(120)\n"])
        time.sleep(0.1)

        run([nft, "-f", scenario["rules_path"]])

        for port in (53, 546, 547, 8443):
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(("::", port))
            udp_socks[port] = s
        tcp22 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        tcp22.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp22.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        tcp22.bind(("::", 22))
        tcp22.listen(256)
        tcp53 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp53.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp53.bind(("0.0.0.0", 53))
        tcp53.listen(512)
        tcp39000 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp39000.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp39000.bind(("0.0.0.0", 39000))
        tcp39000.listen(1024)
        raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW,
                            socket.IPPROTO_ICMPV6)
        raw.bind(("::", 0))

        def call(ns, action, **kw):
            cmd = dict(action=action, **kw)
            p = run(ns + [sys.executable, scenario["client_path"],
                          json.dumps(cmd)])
            return json.loads(p.stdout.strip().splitlines()[-1])

        def call_wan(action, **kw):
            return call(ns_wan, action, iface="vcli", **kw)

        def call_lan(action, **kw):
            return call(ns_lan, action, iface="vlan_cli", **kw)

        for s in udp_socks.values():
            drain_udp(s, 0.02)
        drain_raw(raw, 0.02)
        drain_tcp(tcp22, 0.02)
        drain_tcp(tcp53, 0.02)
        drain_tcp(tcp39000, 0.02)

        # 原有 1) fe80 源 -> UDP 546（DHCPv6-PD 响应）
        r = call_wan("udp", src="fe80::1", sport=547, dst="fe80::2",
                     dport=546, data="dhcp6-reply")
        result["send_item1"] = r
        if r.get("sent") != len("dhcp6-reply"):
            failures.append("item1 send failed: %s" % r)
        got = drain_udp(udp_socks[546], 0.18)
        result["item1_udp546_ok"] = any(
            d == b"dhcp6-reply" and src == "fe80::1" for d, src in got)

        # 原有 2) fe80 源 + Hop Limit=255 -> RA(134) / RS(133)
        drain_raw(raw, 0.02)
        r = call_wan("icmpv6", src="fe80::1", dst="fe80::2",
                     type=134, hoplimit=255)
        result["send_ra255"] = r
        got = drain_raw(raw, 0.18)
        result["item2_ra255_ok"] = any(
            t == 134 and src == "fe80::1" for t, src in got)

        r = call_wan("icmpv6", src="fe80::1", dst="fe80::2",
                     type=133, hoplimit=255)
        result["send_rs255"] = r
        got = drain_raw(raw, 0.18)
        result["item2_rs255_ok"] = any(
            t == 133 and src == "fe80::1" for t, src in got)

        # 原有 3) fe80 源 + Hop Limit=64 伪造 RA -> 应被丢弃
        drain_raw(raw, 0.02)
        r = call_wan("icmpv6", src="fe80::1", dst="fe80::2",
                     type=134, hoplimit=64)
        result["send_ra64"] = r
        got = drain_raw(raw, 0.2)
        result["item3_ra64_dropped"] = not any(
            t == 134 and src == "fe80::1" for t, src in got)

        # 原有 4a) fe80 源 -> UDP 8443
        drain_udp(udp_socks[8443], 0.02)
        r = call_wan("udp", src="fe80::1", sport=12345, dst="fe80::2",
                     dport=8443, data="bad8443")
        result["send_udp8443"] = r
        if r.get("sent") != len("bad8443"):
            failures.append("udp8443 send failed: %s" % r)
        got = drain_udp(udp_socks[8443], 0.12)
        result["item4_udp8443_dropped"] = len(got) == 0

        # 原有 4b) fe80 源 -> TCP 22
        r = call_wan("tcp", src="fe80::1", dst="fe80::2",
                     dport=22, timeout=0.1)
        result["send_tcp22"] = r
        if not r.get("attempted"):
            failures.append("tcp22 connect not attempted: %s" % r)
        accepted22 = drain_tcp(tcp22, 0.02)
        result["item4_tcp22_dropped"] = (
            (not r.get("connected")) and accepted22 == 0)

        # 原有 4c) fe80 源 -> UDP 547
        drain_udp(udp_socks[547], 0.02)
        r = call_wan("udp", src="fe80::1", sport=546, dst="fe80::2",
                     dport=547, data="bad547")
        result["send_udp547"] = r
        if r.get("sent") != len("bad547"):
            failures.append("udp547 send failed: %s" % r)
        got = drain_udp(udp_socks[547], 0.12)
        result["item4_udp547_dropped"] = len(got) == 0

        # 原有 5) 公网源 -> UDP 546
        drain_udp(udp_socks[546], 0.02)
        r = call_wan("udp", src="2001:db8:1::1", sport=547,
                     dst="2001:db8:1::2", dport=546, data="pub-546")
        result["send_public546"] = r
        if r.get("sent") != len("pub-546"):
            failures.append("public546 send failed: %s" % r)
        got = drain_udp(udp_socks[546], 0.12)
        result["item5_public546_dropped"] = not any(
            d == b"pub-546" for d, _ in got)

        # 实测 A（修复 1）：LAN 口 WAN_PREFIX6 源访问本机 DNS 53 放行
        drain_udp(udp_socks[53], 0.02)
        r = call_lan("udp", src="240e:390:4944:b191::1234", sport=5353,
                     dst="240e:390:4944:b191::2", dport=53,
                     data="lan-dns6")
        result["send_fix1_lan"] = r
        if r.get("sent") != len("lan-dns6"):
            failures.append("fix1 lan send failed: %s" % r)
        got = drain_udp(udp_socks[53], 0.12)
        result["fix1_lan_wan_prefix_allowed"] = any(
            d == b"lan-dns6" and src == "240e:390:4944:b191::1234"
            for d, src in got)

        # 实测 A（修复 1）：WAN 口 WAN_PREFIX6 伪造源仍被 SPOOFED-IP6 拦截
        drain_udp(udp_socks[53], 0.02)
        r = call_wan("udp", src="240e:390:4944:b191::99", sport=5353,
                     dst="2001:db8:1::2", dport=53, data="wan-spoof6")
        result["send_fix1_wan_spoof"] = r
        if r.get("sent") != len("wan-spoof6"):
            failures.append("fix1 wan spoof send failed: %s" % r)
        got = drain_udp(udp_socks[53], 0.12)
        result["fix1_wan_spoof_blocked"] = not any(
            d == b"wan-spoof6" for d, _ in got)

        # 实测 B（修复 2）：WAN 攻击源 IP1 80 SYN 洪泛；同期 LAN 与 WAN IP2 不受波及
        drain_tcp(tcp53, 0.02)
        drain_tcp(tcp39000, 0.02)
        r1 = call_wan("tcp_batch", src="203.0.113.11",
                      dst="203.0.113.1", dport=39000,
                      count=80, timeout=0.1)
        result["fix2_wan_ip1_flood"] = r1
        if r1.get("attempted") != 80:
            failures.append("fix2 ip1 flood attempted failed: %s" % r1)
        acc_ip1 = drain_tcp(tcp39000, 0.02)
        result["fix2_ip1_accepted"] = acc_ip1

        r2 = call_lan("tcp_batch", src="192.168.4.10",
                      dst="192.168.4.1", dport=53,
                      count=20, timeout=0.1)
        result["fix2_lan_tcp"] = r2
        if r2.get("attempted") != 20:
            failures.append("fix2 lan tcp attempted failed: %s" % r2)
        acc_lan = drain_tcp(tcp53, 0.02)
        result["fix2_lan_accepted"] = acc_lan

        r3 = call_wan("tcp_batch", src="203.0.113.12",
                      dst="203.0.113.1", dport=39000,
                      count=20, timeout=0.1)
        result["fix2_wan_ip2_tcp"] = r3
        if r3.get("attempted") != 20:
            failures.append("fix2 ip2 tcp attempted failed: %s" % r3)
        acc_ip2 = drain_tcp(tcp39000, 0.02)
        result["fix2_ip2_accepted"] = acc_ip2

        # 实测 C（修复 3）：公网全局 IPv6 源伪造 RA/NS/MLD 被拦截；
        # packet-too-big(2) / destination-unreachable(1) 放行命中
        blocked_detail = {}
        for t in (134, 135, 130):
            drain_raw(raw, 0.03)
            r = call_wan("icmpv6", src="2001:db8:1::1",
                         dst="2001:db8:1::2", type=t, hoplimit=64)
            if not r.get("sent"):
                failures.append("fix3 blocked send failed type=%s: %s" % (t, r))
            got = drain_raw(raw, 0.15)
            blocked_detail[str(t)] = not any(
                rt == t and rs == "2001:db8:1::1" for rt, rs in got)
        result["fix3_global_icmpv6_blocked"] = all(blocked_detail.values())
        result["fix3_blocked_detail"] = blocked_detail

        # 先由路由器向 WAN 客户端发一条 UDP 流，形成本机外发 conntrack 条目；
        # 随后 WAN 侧返回的 ICMPv6 差错报文才会被识别为 RELATED 而非 INVALID。
        out_u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        out_u.bind(("2001:db8:1::2", 5555))
        seed = out_u.sendto(b"flow-seed", ("2001:db8:1::1", 5555))
        out_u.close()
        result["fix3_related_seed_sent"] = seed
        time.sleep(0.05)
        drain_raw(raw, 0.02)

        allowed_detail = {}
        for t in (2, 1):
            drain_raw(raw, 0.03)
            r = call_wan("icmpv6", src="2001:db8:1::1",
                         dst="2001:db8:1::2", type=t, hoplimit=64)
            if not r.get("sent"):
                failures.append("fix3 allowed send failed type=%s: %s" % (t, r))
            got = drain_raw(raw, 0.15)
            allowed_detail[str(t)] = any(
                rt == t and rs == "2001:db8:1::1" for rt, rs in got)
        result["fix3_global_icmpv6_allowed"] = all(allowed_detail.values())
        result["fix3_allowed_detail"] = allowed_detail

        print(json.dumps({
            "ok": not failures,
            "failures": failures,
            "result": result,
        }))
    finally:
        for s in udp_socks.values():
            try:
                s.close()
            except OSError:
                pass
        for s in (tcp22, tcp53, tcp39000, raw):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        if wan_sink is not None:
            try:
                wan_sink.terminate()
                wan_sink.wait(timeout=3)
            except Exception:
                pass
        for child in (wan_child, lan_child):
            try:
                child.terminate()
                child.wait(timeout=3)
            except Exception:
                pass


if __name__ == "__main__":
    main()
'''


NETNS_CLIENT = r'''#!/usr/bin/env python3
import errno, json, select, socket, struct, sys, time

cmd = json.loads(sys.argv[1])
iface = cmd.get("iface", "vcli")
scope = socket.if_nametoindex(iface)


def is_v6(addr):
    return ":" in addr


def is_scoped(addr):
    a = addr.lower()
    return a.startswith("fe80:") or a.startswith("ff02:")


def sockaddr(addr, port):
    if is_v6(addr):
        if is_scoped(addr):
            return (addr, port, 0, scope)
        return (addr, port)
    return (addr, port)


def make_socket(kind, proto=0):
    family = socket.AF_INET6 if kind == "v6" else socket.AF_INET
    return socket.socket(family, proto)


if cmd["action"] == "udp":
    s = make_socket("v6" if is_v6(cmd["src"]) else "v4",
                    socket.SOCK_DGRAM)
    try:
        s.bind(sockaddr(cmd["src"], cmd["sport"]))
        n = s.sendto(cmd.get("data", "x").encode(),
                     sockaddr(cmd["dst"], cmd["dport"]))
        print(json.dumps({"sent": n}))
    finally:
        s.close()
elif cmd["action"] == "icmpv6":
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS,
                     int(cmd["hoplimit"]))
        t = int(cmd["type"])
        if t == 133:
            pkt = bytes([133, 0, 0, 0, 0, 0, 0, 0])
        elif t == 134:
            pkt = bytes([134, 0, 0, 0, 64, 0, 0, 0]) + bytes(8)
        elif t == 135:
            target = socket.inet_pton(socket.AF_INET6, cmd["dst"])
            pkt = bytes([135, 0, 0, 0, 0, 0, 0, 0]) + target
        elif t == 130:
            pkt = bytes([130, 0, 0, 0, 3, 232, 0, 0]) + bytes(16)
        elif t in (1, 2):
            # 内嵌一条已存在的本机外发流（2001:db8:1::2:5555 -> 2001:db8:1::1:5555），
            # 让内核 conntrack 将差错报文识别为 RELATED 而不是 INVALID。
            udp = struct.pack("!HHHH", 5555, 5555, 8, 0)
            hdr = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64)
            pkt6 = (hdr + socket.inet_pton(socket.AF_INET6, cmd["dst"])
                    + socket.inet_pton(socket.AF_INET6, cmd["src"])
                    + udp)
            if t == 2:
                pkt = struct.pack("!BBHI", 2, 0, 0, 1280) + pkt6
            else:
                pkt = struct.pack("!BBHI", 1, 0, 0, 0) + pkt6
        else:
            pkt = bytes([t, 0, 0, 0, 0, 0, 0, 0])
        n = s.sendto(pkt, sockaddr(cmd["dst"], 0))
        print(json.dumps({"sent": n}))
    finally:
        s.close()
elif cmd["action"] == "tcp":
    s = make_socket("v6" if is_v6(cmd["src"]) else "v4",
                    socket.SOCK_STREAM)
    attempted = False
    connected = False
    rc = None
    try:
        s.bind(sockaddr(cmd["src"], 0))
        s.setblocking(False)
        rc = s.connect_ex(sockaddr(cmd["dst"], int(cmd["dport"])))
        attempted = rc in (0, errno.EINPROGRESS, errno.EWOULDBLOCK,
                           errno.EAGAIN)
        if rc == 0:
            connected = True
        elif attempted:
            _, wr, _ = select.select([], [s], [], float(cmd.get("timeout", 0.4)))
            if wr:
                soerr = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                connected = soerr == 0
        print(json.dumps({"attempted": attempted, "connected": connected,
                          "errno": rc}))
    finally:
        s.close()
elif cmd["action"] == "tcp_batch":
    count = int(cmd["count"])
    timeout = float(cmd.get("timeout", 0.2))
    socks = []
    sent = 0
    attempted = 0
    try:
        for _ in range(count):
            s = make_socket("v6" if is_v6(cmd["src"]) else "v4",
                            socket.SOCK_STREAM)
            try:
                s.bind(sockaddr(cmd["src"], 0))
                s.setblocking(False)
                rc = s.connect_ex(sockaddr(cmd["dst"], int(cmd["dport"])))
            except OSError:
                s.close()
                continue
            if rc in (0, errno.EINPROGRESS, errno.EWOULDBLOCK,
                      errno.EAGAIN):
                sent += 1
                attempted += 1
                socks.append(s)
            else:
                s.close()
        connected = 0
        failed = 0
        pending = list(socks)
        end = time.time() + timeout
        while pending and time.time() < end:
            _, wr, _ = select.select([], pending, [], end - time.time())
            if not wr:
                break
            for s in wr:
                soerr = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if soerr == 0:
                    connected += 1
                else:
                    failed += 1
                pending.remove(s)
        print(json.dumps({"attempted": attempted, "sent": sent,
                          "connected": connected, "failed": failed,
                          "pending": len(pending)}))
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
else:
    print(json.dumps({"error": "unknown action"}))
'''


sec("3. 真 netns + veth + 真 nft 数据包实测（CHINA_IP_BLOCK=false/true）")

if not (NFT and UNSHARE and NSENTER):
    skip("真 netns IPv6 获取放行/拦截与修复 1/2/3 实测",
         "缺少 nft / unshare / nsenter")
else:
    _td2 = tempfile.mkdtemp(prefix="wan6-live-")
    try:
        _harness = os.path.join(_td2, "harness.py")
        with open(_harness, "w", encoding="utf-8") as f:
            f.write(NETNS_HARNESS)
        _client = os.path.join(_td2, "client.py")
        with open(_client, "w", encoding="utf-8") as f:
            f.write(NETNS_CLIENT)

        for _mode in ("false", "true"):
            _rules = template_engine.generate_rules(
                _vars(china=_mode, WAN_IF='"vsrv"', LAN_IF='"vlan"'), {},
                list_elements={"allowed4": ["203.0.113.11", "203.0.113.12"]})
            _rules_path = os.path.join(_td2, "rules-%s.nft" % _mode)
            if _mode == "true":
                _inc = os.path.join(_td2, "china-ips-%s.nft")
                with open(_inc, "w", encoding="utf-8") as f:
                    f.write("flush set inet fw4 china_ipv4\n"
                            "add element inet fw4 china_ipv4 "
                            "{ 1.0.1.0/24, 203.0.113.0/24 }\n")
                _rules = _rules.replace(
                    'include "/etc/nftables/china-ips.nft"',
                    'include "%s"' % _inc)
            with open(_rules_path, "w", encoding="utf-8") as f:
                f.write(_rules)
            _scen = os.path.join(_td2, "scenario-%s.json" % _mode)
            with open(_scen, "w", encoding="utf-8") as f:
                json.dump({
                    "nft": NFT,
                    "rules_path": _rules_path,
                    "client_path": _client,
                }, f)
            _prefix = "CHINA_IP_BLOCK=%s" % _mode
            try:
                _p = subprocess.run(
                    [UNSHARE, "-Urn", sys.executable, _harness, _scen],
                    capture_output=True, text=True, timeout=180)
                _payload = None
                for _line in reversed((_p.stdout or "").splitlines()):
                    if _line.strip().startswith("{"):
                        _payload = json.loads(_line.strip())
                        break
                if _p.returncode != 0 or _payload is None:
                    detail = "rc=%s err=%s" % (
                        _p.returncode,
                        (getattr(_p, "stderr", "") or "").strip()[:300])
                    for _name in (
                            "原有 6 类 fe80/公网 546 行为",
                            "修复 1 LAN 放行 / WAN 伪造拦截",
                            "修复 2 IP1 洪泛丢弃 / LAN 与 IP2 不受波及",
                            "修复 3 公网 ICMPv6 拦截与 4 类差错放行"):
                        check("%s %s" % (_prefix, _name), False, detail)
                    continue
                _res = _payload.get("result", {})
                _fails = _payload.get("failures", [])
                check("%s 原有：fe80 源 UDP 546 放行且服务端收到" % _prefix,
                      bool(_res.get("item1_udp546_ok")) and not _fails,
                      "result=%s failures=%s" % (
                          _res.get("item1_udp546_ok"), _fails))
                check("%s 原有：fe80+HL255 RA/RS 放行且服务端收到" % _prefix,
                      bool(_res.get("item2_ra255_ok"))
                      and bool(_res.get("item2_rs255_ok")),
                      "ra=%s rs=%s" % (_res.get("item2_ra255_ok"),
                                       _res.get("item2_rs255_ok")))
                check("%s 原有：fe80+HL64 伪造 RA 被精确丢弃" % _prefix,
                      bool(_res.get("item3_ra64_dropped")),
                      "result=%s" % _res.get("item3_ra64_dropped"))
                check("%s 原有：fe80 源 UDP 8443 / TCP 22 / UDP 547 全部丢弃"
                      % _prefix,
                      bool(_res.get("item4_udp8443_dropped"))
                      and bool(_res.get("item4_tcp22_dropped"))
                      and bool(_res.get("item4_udp547_dropped")),
                      "udp8443=%s tcp22=%s udp547=%s" % (
                          _res.get("item4_udp8443_dropped"),
                          _res.get("item4_tcp22_dropped"),
                          _res.get("item4_udp547_dropped")))
                check("%s 原有：公网源 UDP 546 被丢弃且服务端 0 收包" % _prefix,
                      bool(_res.get("item5_public546_dropped")),
                      "result=%s" % _res.get("item5_public546_dropped"))

                check("%s 修复 1：LAN 口 WAN_PREFIX6 源 DNS 放行且服务端收到"
                      % _prefix,
                      bool(_res.get("fix1_lan_wan_prefix_allowed")),
                      "result=%s" % _res.get("fix1_lan_wan_prefix_allowed"))
                check("%s 修复 1：WAN 口 WAN_PREFIX6 伪造源仍被 SPOOFED-IP6 拦截"
                      % _prefix,
                      bool(_res.get("fix1_wan_spoof_blocked")),
                      "result=%s" % _res.get("fix1_wan_spoof_blocked"))

                _ip1 = _res.get("fix2_ip1_accepted")
                _lan = _res.get("fix2_lan_accepted")
                _ip2 = _res.get("fix2_ip2_accepted")
                _r1 = _res.get("fix2_wan_ip1_flood", {})
                _r2 = _res.get("fix2_lan_tcp", {})
                _r3 = _res.get("fix2_wan_ip2_tcp", {})
                check("%s 修复 2：WAN IP1 80 SYN 洪泛触发自身桶丢弃" % _prefix,
                      isinstance(_ip1, int) and 50 <= _ip1 < 80
                      and 80 - _ip1 >= 15,
                      "accepted=%s client=%s" % (_ip1, _r1))
                check("%s 修复 2：同一秒内 LAN 侧 20 TCP 连接 100%% 成功"
                      % _prefix,
                      _lan == 20 and _r2.get("connected") == 20,
                      "server_accept=%s client=%s" % (_lan, _r2))
                check("%s 修复 2：同一秒内 WAN 已授权 IP2 20 TCP 连接 100%% 成功"
                      % _prefix,
                      _ip2 == 20 and _r3.get("connected") == 20,
                      "server_accept=%s client=%s" % (_ip2, _r3))

                check("%s 修复 3：公网源伪造 RA/NS/MLD 全部拦截 0 收包"
                      % _prefix,
                      bool(_res.get("fix3_global_icmpv6_blocked")),
                      "detail=%s" % _res.get("fix3_blocked_detail"))
                check("%s 修复 3：公网源 packet-too-big / destination-unreachable 放行收到"
                      % _prefix,
                      bool(_res.get("fix3_global_icmpv6_allowed")),
                      "detail=%s" % _res.get("fix3_allowed_detail"))
            except Exception as e:
                for _name in (
                        "原有 6 类 fe80/公网 546 行为",
                        "修复 1 LAN 放行 / WAN 伪造拦截",
                        "修复 2 IP1 洪泛丢弃 / LAN 与 IP2 不受波及",
                        "修复 3 公网 ICMPv6 拦截与 4 类差错放行"):
                    check("%s %s" % (_prefix, _name), False,
                          "exception=%s" % e)
    finally:
        shutil.rmtree(_td2, ignore_errors=True)


print("\n======== 汇总：PASS=%d FAIL=%d SKIP=%d ========" % (
    len(PASS), len(FAIL), len(SKIP)))
sys.exit(0 if not FAIL else 1)
