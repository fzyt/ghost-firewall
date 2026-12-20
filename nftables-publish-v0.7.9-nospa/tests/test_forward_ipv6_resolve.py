#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口转发 IPv4 自动匹配 IPv6：device_info 解析与 API 回归测试。

运行:
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/test_forward_ipv6_resolve.py
"""
import importlib.util as ilu
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")
sys.path.insert(0, BACKEND)
import device_info  # noqa: E402

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name
          + (("  - %s" % detail) if detail else ""))


def sec(title):
    print("\n=== %s ===" % title)


def expect_value_error(fn):
    try:
        fn()
    except ValueError:
        return True
    except Exception:
        return False
    return False


TD = tempfile.mkdtemp(prefix="fpv6-resolve-")
APP_CFG = os.path.join(TD, "config.json")
APP_PWD = os.path.join(TD, "password")
APP_SEC = os.path.join(TD, "secret")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")
with open(APP_CFG, "w", encoding="utf-8") as _f:
    json.dump({"lan_subnet4": "127.0.0.0/8"}, _f)
os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(TD, "audit.log"),
})
_spec = ilu.spec_from_file_location("_nftapp_fpv6", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.app.before_request_funcs[None] = []


sec("1. IPv4 严格校验")
for bad in (None, "", "   ", "::1", "2001:db8::1", "1.2.3.4\n5.6.7.8",
            "1.2.3.4; rm -rf /", "1.2.3.256", "192.168.1", "192.168.1.1.1",
            "0.0.0.0", "224.0.0.1", "239.255.255.255", "abc.def.ghi.jkl"):
    try:
        device_info.resolve_ipv6_for_ipv4(
            bad, neigh4_text="", arp_text="", dhcp_leases_text="",
            neigh6_text="", odhcpd_text="")
        ok = False
    except ValueError:
        ok = True
    except Exception:
        ok = False
    check("拒绝非法 IPv4: %r" % (bad,), ok)

res = device_info.resolve_ipv6_for_ipv4(
    " 192.168.1.50 ", neigh4_text="", arp_text="",
    dhcp_leases_text="", neigh6_text="", odhcpd_text="")
check("合法 IPv4 规范化并返回空结果",
      res == {"ip4": "192.168.1.50", "mac": "", "hostname": "",
              "recommended": "", "candidates": []}, repr(res))


sec("2. 仅 ARP 命中（MAC 归一化与全 0/0x0 过滤）")
arp_text = (
    "IP address       HW type     Flags       HW address            Mask     Device\n"
    "192.168.1.50     0x1         0x2         AA:BB:CC:DD:EE:01     *        br-lan\n"
)
neigh6_text = (
    "2408:8207:aaaa:bbbb:cccc:dddd:eeee:0001 dev br-lan "
    "lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
)
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.50", neigh4_text="", arp_text=arp_text,
    dhcp_leases_text="", neigh6_text=neigh6_text, odhcpd_text="")
check("ARP 命中并归一化小写 MAC",
      res["mac"] == "aa:bb:cc:dd:ee:01", repr(res.get("mac")))
check("ARP 命中后经 neigh6 得到候选",
      res["recommended"] == "2408:8207:aaaa:bbbb:cccc:dddd:eeee:1"
      and len(res["candidates"]) == 1
      and res["candidates"][0]["source"] == "neigh6"
      and res["candidates"][0]["label"] == "公网 IPv6",
      repr(res.get("candidates")))
check("候选 suffix 为展开后末 4 段",
      res["candidates"][0]["suffix"] == "cccc:dddd:eeee:0001",
      repr(res["candidates"][0].get("suffix")))

res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.50", neigh4_text="",
    arp_text=("IP address HW type Flags HW address Mask Device\n"
              "192.168.1.50 0x1 0x0 aa:bb:cc:dd:ee:01 * br-lan\n"),
    dhcp_leases_text="", neigh6_text=neigh6_text, odhcpd_text="")
check("ARP Flags=0x0 不算命中", res["mac"] == "" and res["candidates"] == [],
      repr(res))
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.50",
    neigh4_text="192.168.1.50 dev br-lan lladdr 00:00:00:00:00:00 REACHABLE\n",
    arp_text="", dhcp_leases_text="",
    neigh6_text=neigh6_text, odhcpd_text="")
check("全 0 MAC 不算命中", res["mac"] == "" and res["candidates"] == [],
      repr(res))
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.50",
    neigh4_text="192.168.1.50 dev br-lan lladdr aa:bb:cc:dd:ee:01 FAILED\n",
    arp_text="", dhcp_leases_text="", neigh6_text=neigh6_text, odhcpd_text="")
check("neigh4 FAILED 状态不算命中", res["mac"] == "", repr(res.get("mac")))


sec("3. 仅 DHCPv4 租约命中与 odhcpd 主机名补充")
odhcpd_text = (
    "# comment line\n"
    "2408:8207:aaaa:bbbb:cccc:dddd:eeee:0002 iphone.lan\n"
    "2408:8207:aaaa:bbbb:cccc:dddd:eeee:0003 other.lan\n"
)
lease_text = "1700000000 aa:bb:cc:dd:ee:02 192.168.1.51 IPHONE *\n"
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.51", neigh4_text="", arp_text="",
    dhcp_leases_text=lease_text, neigh6_text="", odhcpd_text=odhcpd_text)
check("DHCPv4 租约提供 MAC 与 hostname",
      res["mac"] == "aa:bb:cc:dd:ee:02" and res["hostname"] == "IPHONE",
      repr(res))
check("odhcpd 主机名忽略大小写/本地域后缀命中",
      len(res["candidates"]) == 1
      and res["candidates"][0]["address"] == "2408:8207:aaaa:bbbb:cccc:dddd:eeee:2"
      and res["candidates"][0]["source"] == "odhcpd"
      and res["candidates"][0]["label"] == "DHCPv6 公网"
      and res["candidates"][0]["stable"] is True,
      repr(res.get("candidates")))
check("odhcpd 匹配项 recommended 为首项",
      res["recommended"] == res["candidates"][0]["address"],
      repr(res.get("recommended")))

res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.52", neigh4_text="", arp_text="",
    dhcp_leases_text="1700000000 aa:bb:cc:dd:ee:03 192.168.1.52 * *\n",
    neigh6_text="", odhcpd_text=odhcpd_text)
check("租约 hostname 为 * 时不按主机名匹配 odhcpd",
      res["hostname"] == "" and res["candidates"] == [], repr(res))

neigh6_merge = (
    "2408:8207:aaaa:bbbb:cccc:dddd:eeee:0003 dev br-lan "
    "lladdr aa:bb:cc:dd:ee:04 REACHABLE\n"
)
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.53",
    neigh4_text="192.168.1.53 dev br-lan lladdr aa:bb:cc:dd:ee:04 REACHABLE\n",
    arp_text="", dhcp_leases_text="",
    neigh6_text=neigh6_merge, odhcpd_text=odhcpd_text)
check("odhcpd 集合标记 neigh6 同一地址为 DHCPv6 并合并来源",
      len(res["candidates"]) == 1
      and res["candidates"][0]["source"] == "neigh6+odhcpd"
      and res["candidates"][0]["label"] == "DHCPv6 公网"
      and res["candidates"][0]["stable"] is True,
      repr(res.get("candidates")))


sec("4. 多候选过滤、EUI-64/ULA 分类与稳定性排序")
mac = "aa:bb:cc:dd:ee:60"
neigh6_multi = "\n".join([
    "fe80::1 dev br-lan lladdr %s REACHABLE" % mac,
    "::1 dev lo lladdr %s REACHABLE" % mac,
    "ff02::1 dev br-lan lladdr %s REACHABLE" % mac,
    ":: dev br-lan lladdr %s REACHABLE" % mac,
    "::ffff:192.168.1.60 dev br-lan lladdr %s REACHABLE" % mac,
    "2408:8207:dead:beef::1 dev br-lan lladdr %s FAILED" % mac,
    "2408:8207:dead:beef::2 dev br-lan lladdr %s INCOMPLETE" % mac,
    "2408:8207:1111:2222:aaaa:bbff:fecc:dd60 dev br-lan lladdr %s REACHABLE" % mac,
    "2408:8207:5555:6666::9 dev br-lan lladdr %s REACHABLE" % mac,
    "2408:8207:7777:7777::1 dev br-lan lladdr %s STALE" % mac,
    "2408:8207:6666:6666::1 dev br-lan lladdr %s DELAY" % mac,
    "fd00:1:2:3:aaaa:bbff:fecc:dd60 dev br-lan lladdr %s REACHABLE" % mac,
    "fd00::1 dev br-lan lladdr %s REACHABLE" % mac,
    "fd00:0:0:0:0:0:0:1 dev br-lan lladdr %s STALE" % mac,
])
odhcpd_multi = "2408:8207:5555:6666::9 nas.lan\n"
res = device_info.resolve_ipv6_for_ipv4(
    "192.168.1.60",
    neigh4_text="",
    arp_text=("IP address HW type Flags HW address Mask Device\n"
              "192.168.1.60 0x1 0x2 aa:bb:cc:dd:ee:60 * br-lan\n"),
    dhcp_leases_text="1700000000 aa:bb:cc:dd:ee:60 192.168.1.60 nas *\n",
    neigh6_text=neigh6_multi, odhcpd_text=odhcpd_multi)
cands = res["candidates"]
addrs = [c["address"] for c in cands]
by_addr = {c["address"]: c for c in cands}
for bad in ("fe80::1", "::1", "ff02::1", "::", "::ffff:192.168.1.60",
            "2408:8207:dead:beef::1", "2408:8207:dead:beef::2"):
    check("过滤地址未进入候选: " + bad, bad not in addrs, repr(addrs))
check("ULA 同一地址规范化去重",
      addrs.count("fd00::1") == 1, repr(addrs))
eui = "2408:8207:1111:2222:aaaa:bbff:fecc:dd60"
dhcp = "2408:8207:5555:6666::9"
plain_reach = "2408:8207:7777:7777::1"
plain_delay = "2408:8207:6666:6666::1"
ula_stable = "fd00:1:2:3:aaaa:bbff:fecc:dd60"
ula_plain = "fd00::1"
for a in (eui, dhcp, plain_reach, plain_delay, ula_stable, ula_plain):
    check("候选包含 " + a, a in by_addr, repr(addrs))
if all(a in by_addr for a in (eui, dhcp, plain_reach, plain_delay, ula_stable, ula_plain)):
    check("公网 EUI-64 分类为公网稳定标签与 global/stable",
          by_addr[eui]["label"] == "公网 EUI-64"
          and by_addr[eui]["scope"] == "global"
          and by_addr[eui]["stable"] is True, repr(by_addr[eui]))
    check("DHCPv6 公网标签与合并来源",
          by_addr[dhcp]["label"] == "DHCPv6 公网"
          and by_addr[dhcp]["source"] == "neigh6+odhcpd"
          and by_addr[dhcp]["stable"] is True, repr(by_addr[dhcp]))
    check("普通公网与 ULA 标签正确",
          by_addr[plain_reach]["label"] == "公网 IPv6"
          and by_addr[plain_reach]["stable"] is False
          and by_addr[ula_stable]["label"] == "ULA 稳定"
          and by_addr[ula_stable]["scope"] == "ula"
          and by_addr[ula_stable]["stable"] is True
          and by_addr[ula_plain]["label"] == "ULA 内网"
          and by_addr[ula_plain]["stable"] is False,
          repr([by_addr[plain_reach], by_addr[ula_stable], by_addr[ula_plain]]))
    i_eui, i_dhcp = addrs.index(eui), addrs.index(dhcp)
    i_preach, i_pdelay = addrs.index(plain_reach), addrs.index(plain_delay)
    i_ustable, i_uplain = addrs.index(ula_stable), addrs.index(ula_plain)
    check("排序：公网稳定类优先于普通公网优先于 ULA",
          max(i_eui, i_dhcp) < min(i_preach, i_pdelay) < i_ustable < i_uplain,
          repr(addrs))
    check("普通公网中 REACHABLE/STALE 排在 DELAY 前",
          i_preach < i_pdelay, "reach@%d delay@%d" % (i_preach, i_pdelay))
    check("recommended 等于排序首项",
          res["recommended"] == addrs[0] == eui,
          "%r vs %r" % (res["recommended"], addrs[0]))
    check("每条候选字段齐全且无内部临时键",
          all(set(c.keys()) == {"address", "label", "scope", "stable", "source", "suffix"}
              for c in cands), repr(cands[:1]))


sec("5. /api/network/resolve-ipv6 鉴权与返回码")
client = panel.app.test_client()
HDRS = {"Host": "127.0.0.1:5443"}
ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
r = client.get("/api/network/resolve-ipv6?ip4=192.168.1.50", headers=HDRS, environ_base=ENV)
body = r.get_json() or {}
check("未登录返回 401 AUTH_REQUIRED",
      r.status_code == 401 and body.get("code") == "AUTH_REQUIRED", "%s %r" % (r.status_code, body))

with client.session_transaction(base_url="https://127.0.0.1:5443") as sess:
    sess["authenticated"] = True
    sess["username"] = "admin"
    sess["auth_epoch"] = panel._current_token_epoch()
    sess["last_active"] = time.time()

r = client.get("/api/network/resolve-ipv6?ip4=not-an-ip", headers=HDRS, environ_base=ENV)
body = r.get_json() or {}
check("非法 IPv4 返回 400 INVALID_IP4",
      r.status_code == 400 and body.get("success") is False
      and body.get("code") == "INVALID_IP4"
      and body.get("message") == "请输入合法的 IPv4 地址",
      "%s %r" % (r.status_code, body))

orig_resolve = panel.device_info.resolve_ipv6_for_ipv4
calls = []
def fake_resolve(ip4):
    calls.append(ip4)
    return {"ip4": ip4, "mac": "aa:bb:cc:dd:ee:01", "hostname": "phone",
            "recommended": "2408:8207:aaaa:bbbb:cccc:dddd:eeee:1",
            "candidates": [{"address": "2408:8207:aaaa:bbbb:cccc:dddd:eeee:1",
                            "label": "公网 IPv6", "scope": "global",
                            "stable": False, "source": "neigh6",
                            "suffix": "cccc:dddd:eeee:0001"}]}
panel.device_info.resolve_ipv6_for_ipv4 = fake_resolve
try:
    r = client.get("/api/network/resolve-ipv6?ip4=%20192.168.1.50%20",
                   headers=HDRS, environ_base=ENV)
    body = r.get_json() or {}
    check("合法 IPv4 返回 200 与 data 结构",
          r.status_code == 200 and body.get("success") is True
          and (body.get("data") or {}).get("recommended")
          == "2408:8207:aaaa:bbbb:cccc:dddd:eeee:1"
          and calls == ["192.168.1.50"],
          "%s %r calls=%r" % (r.status_code, body, calls))
    def raising_resolve(ip4):
        calls.append(ip4)
        raise ValueError("invalid IPv4")
    panel.device_info.resolve_ipv6_for_ipv4 = raising_resolve
    r = client.get("/api/network/resolve-ipv6?ip4=1.2.3.500",
                   headers=HDRS, environ_base=ENV)
    body = r.get_json() or {}
    check("解析器抛 ValueError 时路由返回 400 INVALID_IP4",
          r.status_code == 400 and body.get("code") == "INVALID_IP4"
          and body.get("message") == "请输入合法的 IPv4 地址"
          and calls[-1] == "1.2.3.500",
          "%s %r calls=%r" % (r.status_code, body, calls))
finally:
    panel.device_info.resolve_ipv6_for_ipv4 = orig_resolve

try:
    shutil.rmtree(TD, ignore_errors=True)
except OSError:
    pass

print()
print("=" * 60)
print("  通过 %d / 失败 %d" % (len(PASS), len(FAIL)))
if FAIL:
    for f in FAIL:
        print("  [FAIL] " + f)
print("=" * 60)
sys.exit(1 if FAIL else 0)
