#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WireGuard VPN 阶段 1（后端核心 + 离线 SVG 二维码 + nft 双平台联动）测试。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_wg_vpn.py

覆盖：
  · 纯 Python QR：SVG 结构、无外链/脚本、500B WireGuard 配置、UTF-8 往返解码、
    RS 校验、格式/版本信息、超长拒绝
  · 配置校验：接口名注入拒绝、保留端口冲突（含自定义端口）、私网地址、
    endpoint/dns/mtu/access_mode/设备名称与模式
  · 0600 原子密钥文件与脱敏视图（绝不回显私钥/PSK）
  · IP 顺序分配与满网段拒收
  · build_server_wg_conf / build_client_conf（lan 分流 vs all 全局）与
    apply_interface 命令序列/临时文件 0600 用后即删
  · parse_wg_dump 在线判定（<=180s）与运行状态
  · 5443 面板允许网段联动（不影响 fail-closed）
  · OpenWrt/云主机 × direct/knock_required 4 套规则渲染 + 隔离 netns 真 nft 加载
  · WG 关闭时两份模板渲染与 git HEAD 逐字节一致
  · 7 个 /api/wg/* 接口端到端（含未登录 401、密钥不回显、热更新与禁用）

本测试不碰任何真机。
"""
import base64
import importlib.util as ilu
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")

PASS, FAIL, SKIP = [], [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name + (("  — %s" % detail) if detail else ""))


def skip(name, why):
    SKIP.append(name)
    print("  [SKIP] " + name + "  — " + why)


def sec(title):
    print("\n=== %s ===" % title)


def _must_reject(name, fn, exc=Exception):
    try:
        fn()
    except exc as e:
        check(name, True, str(e)[:80])
        return
    except Exception as e:
        check(name, False, "抛的不是预期异常 %s: %r" % (exc.__name__, e))
        return
    check(name, False, "居然通过了")


sys.path.insert(0, BACKEND)

APP_TD = tempfile.mkdtemp(prefix="wg-app-")
APP_CFG = os.path.join(APP_TD, "config.json")
APP_PWD = os.path.join(APP_TD, "password")
APP_SEC = os.path.join(APP_TD, "secret")
WG_SECRET = os.path.join(APP_TD, "wg-secrets.json")
ALIYUN_CFG = os.path.join(APP_TD, "aliyun.json")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")


def _write_cfg(obj):
    with open(APP_CFG, "w", encoding="utf-8") as f:
        json.dump(obj, f)


API_BASE_CFG = {
    "lan_subnet4": "192.168.1.0/24",
    "panel_allowed_nets": "127.0.0.1/32",
    "access_mode": "lan",
}
_write_cfg(API_BASE_CFG)

os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(APP_TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(APP_TD, "audit.log"),
    "NFTWEB_WG_SECRET_FILE": WG_SECRET,
    "NFTABLES_WEB_ALIYUN_CONFIG": ALIYUN_CFG,
})

import qr_svg                # noqa: E402
import wg_vpn                # noqa: E402
import template_engine       # noqa: E402
import platform_mode         # noqa: E402

_spec = ilu.spec_from_file_location("_nftapp_wg", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG


def _reset_nets_cache():
    try:
        panel._NETS_CACHE.update(path=None, mtime=None, nets=None)
    except Exception:
        try:
            panel._NETS_CACHE.clear()
        except Exception:
            pass


def _set_cfg(obj):
    _write_cfg(obj)
    _reset_nets_cache()


# ══════════════════════════════════════════════════════════════════════
sec("1. 离线 QR Code SVG 生成器")

def _finder_ok(modules, size):
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-3, 4):
            for dx in range(-3, 4):
                dist = max(abs(dx), abs(dy))
                expected = dist != 2
                if bool(modules[cy + dy][cx + dx]) != expected:
                    return False
        # 分隔符（距离 4）在板内必须是白块
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if max(abs(dx), abs(dy)) != 4:
                    continue
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size and modules[y][x]:
                    return False
    return True


def _mask_bit(mask, x, y):
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    if mask == 7:
        return ((x + y) % 2 + (x * y) % 3) % 2 == 0
    raise AssertionError("bad mask")


def _gf_mul_ref(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
    return r


def _rs_syndrome_ok(data_bytes, ecc_bytes):
    msg = list(data_bytes) + list(ecc_bytes)
    root = 1
    for _ in range(len(ecc_bytes)):
        val = 0
        for coeff in msg:
            val = _gf_mul_ref(val, root) ^ coeff
        if val != 0:
            return False
        root = _gf_mul_ref(root, 2)
    return True


def _decode_qr(modules):
    """独立解码器：校验图形/格式/版本/RS，并解出 Byte mode 原文。"""
    size = len(modules)
    version = (size - 17) // 4
    assert 1 <= version <= 20 and 17 + 4 * version == size

    def at(x, y):
        return bool(modules[y][x])

    bits = 0
    for i in range(6):
        if at(8, i):
            bits |= 1 << i
    if at(8, 7):
        bits |= 1 << 6
    if at(8, 8):
        bits |= 1 << 7
    if at(7, 8):
        bits |= 1 << 8
    for i in range(9, 15):
        if at(14 - i, 8):
            bits |= 1 << i
    bits2 = 0
    for i in range(8):
        if at(size - 1 - i, 8):
            bits2 |= 1 << i
    for i in range(8, 15):
        if at(8, size - 15 + i):
            bits2 |= 1 << i
    raw = bits ^ 0x5412
    data5 = raw >> 10
    rem_val = raw & 0x3FF
    rem = data5
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    ecl = (data5 >> 3) & 3
    mask = data5 & 7
    format_ok = (rem == rem_val and ecl == 1 and bits == bits2
                 and at(8, size - 8))

    version_ok = True
    if version >= 7:
        vb = 0
        for i in range(18):
            a = size - 11 + i % 3
            b = i // 3
            if at(a, b):
                vb |= 1 << i
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        version_ok = (vb == ((version << 12) | rem))

    positions = qr_svg._ALIGNMENT_POS[version]

    def is_func(x, y):
        if x < 9 and y < 9:
            return True
        if x >= size - 8 and y < 9:
            return True
        if x < 9 and y >= size - 8:
            return True
        if x == 6 or y == 6:
            return True
        if version >= 7 and ((x >= size - 11 and y < 6)
                             or (y >= size - 11 and x < 6)):
            return True
        n = len(positions)
        for i in range(n):
            for j in range(n):
                if (i == 0 and j == 0) or (i == 0 and j == n - 1) \
                        or (i == n - 1 and j == 0):
                    continue
                cx, cy = positions[j], positions[i]
                if abs(x - cx) <= 2 and abs(y - cy) <= 2:
                    return True
        return False

    data_bits = []
    right = size - 1
    upward = True
    while right >= 1:
        if right == 6:
            right = 5
        rows = range(size - 1, -1, -1) if upward else range(size)
        for y in rows:
            for x in (right, right - 1):
                if is_func(x, y):
                    continue
                v = at(x, y)
                if _mask_bit(mask, x, y):
                    v = not v
                data_bits.append(1 if v else 0)
        upward = not upward
        right -= 2

    total_cw = qr_svg._TOTAL_CODEWORDS[version]
    assert len(data_bits) >= total_cw * 8
    cw = []
    for i in range(total_cw):
        val = 0
        for b in data_bits[i * 8:(i + 1) * 8]:
            val = (val << 1) | b
        cw.append(val)

    ecc_len = qr_svg._ECC_PER_BLOCK_L[version]
    num_blocks = qr_svg._NUM_BLOCKS_L[version]
    data_cw = qr_svg._data_codewords(version)
    short = data_cw // num_blocks
    long_count = data_cw % num_blocks
    lens = [short + (1 if i >= num_blocks - long_count else 0)
            for i in range(num_blocks)]
    dblocks = [[] for _ in range(num_blocks)]
    pos = 0
    for i in range(max(lens)):
        for b in range(num_blocks):
            if i < lens[b]:
                dblocks[b].append(cw[pos])
                pos += 1
    eblocks = [[] for _ in range(num_blocks)]
    for i in range(ecc_len):
        for b in range(num_blocks):
            eblocks[b].append(cw[pos])
            pos += 1
    rs_ok = all(_rs_syndrome_ok(dblocks[b], eblocks[b])
                for b in range(num_blocks))

    payload = []
    for b in range(num_blocks):
        payload.extend(dblocks[b])
    bitstr = "".join(format(x, "08b") for x in payload)
    mode = int(bitstr[0:4], 2)
    count_bits = 8 if version <= 9 else 16
    count = int(bitstr[4:4 + count_bits], 2)
    start = 4 + count_bits
    raw_bytes = bytes(int(bitstr[start + i * 8:start + (i + 1) * 8], 2)
                      for i in range(count))
    text = raw_bytes.decode("utf-8")
    return {
        "version": version,
        "size": size,
        "finder_ok": _finder_ok(modules, size),
        "format_ok": format_ok,
        "version_ok": version_ok,
        "mask": mask,
        "rs_ok": rs_ok,
        "mode": mode,
        "text": text,
    }


def _svg_viewbox(svg):
    m = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


_short_svg = qr_svg.make_qr_svg("hello-wg")
_root = ET.fromstring(_short_svg)
_tags = [el.tag.split("}")[-1] for el in list(_root)]
_vb = _svg_viewbox(_short_svg)
_low = _short_svg.lower()
check("短串 SVG 是合法 XML 且 viewBox 为正方形",
      _vb is not None and _vb[0] == _vb[1] and _vb[0] == 29,
      "viewBox=%r" % (_vb,))
check("SVG 只含白底 rect 与单个黑色 path",
      _tags.count("rect") == 1 and _tags.count("path") == 1
      and len(_tags) == 2, "tags=%r" % (_tags,))
check("SVG 无脚本/外链/内联事件（仅 xmlns 一个 http 字样）",
      "<script" not in _low and "javascript:" not in _low
      and "href" not in _low and "url(" not in _low and "<image" not in _low
      and "<iframe" not in _low and "<link" not in _low
      and _root.tag == "{http://www.w3.org/2000/svg}svg"
      and _short_svg.count("http") == 1,
      "http 出现次数=%d" % _short_svg.count("http"))
_uri = qr_svg.make_qr_data_uri("hello-wg")
check("data URI 为 base64 编码且解码等于原始 SVG",
      _uri.startswith("data:image/svg+xml;base64,")
      and base64.b64decode(_uri.split(",", 1)[1]).decode("utf-8") == _short_svg,
      _uri[:48])

_dec_short = _decode_qr(qr_svg.encode_qr("hello-wg"))
check("短串 QR 独立解码往返一致且图形/格式/RS 校验通过",
      _dec_short["text"] == "hello-wg" and _dec_short["finder_ok"]
      and _dec_short["format_ok"] and _dec_short["version_ok"]
      and _dec_short["rs_ok"] and _dec_short["mode"] == 4,
      "version=%s mask=%s" % (_dec_short["version"], _dec_short["mask"]))

_utf8_text = "中文测试 / WireGuard 客户端配置 ok"
_dec_utf8 = _decode_qr(qr_svg.encode_qr(_utf8_text))
check("UTF-8 Byte mode 往返一致", _dec_utf8["text"] == _utf8_text
      and _dec_utf8["format_ok"] and _dec_utf8["rs_ok"])

_key_a = "A" * 43 + "="
_key_b = "B" * 43 + "="
_key_c = "C" * 43 + "="
_wg_conf_500 = "\n".join([
    "[Interface]",
    "PrivateKey = %s" % _key_a,
    "Address = 10.66.0.2/32",
    "MTU = 1420",
    "DNS = 1.1.1.1",
    "",
    "[Peer]",
    "PublicKey = %s" % _key_b,
    "PresharedKey = %s" % _key_c,
    "Endpoint = vpn.example.com:51820",
    "AllowedIPs = 10.66.0.0/24, 192.168.1.0/24",
    "PersistentKeepalive = 25",
])
while len(_wg_conf_500.encode("utf-8")) < 500:
    _wg_conf_500 += "\n# padding " + "x" * 40
_conf_bytes = len(_wg_conf_500.encode("utf-8"))
_svg_500 = qr_svg.make_qr_svg(_wg_conf_500)
_vb_500 = _svg_viewbox(_svg_500)
_size_500 = _vb_500[0] - 8 if _vb_500 else 0
_ver_500 = (_size_500 - 17) // 4
ET.fromstring(_svg_500)
_dec_500 = _decode_qr(qr_svg.encode_qr(_wg_conf_500))
check("500B 完整 WireGuard 配置生成 Version 1..20 的合法 SVG",
      500 <= _conf_bytes <= 560 and 1 <= _ver_500 <= 20
      and _vb_500[0] == _vb_500[1],
      "bytes=%d version=%d viewBox=%r" % (_conf_bytes, _ver_500, _vb_500))
check("500B 配置 QR 独立解码往返一致（含 RS/格式校验）",
      _dec_500["text"] == _wg_conf_500 and _dec_500["rs_ok"]
      and _dec_500["format_ok"] and _dec_500["version_ok"]
      and _dec_500["finder_ok"] and _dec_500["version"] == _ver_500,
      "decoded=%d bytes rs=%s" % (len(_dec_500["text"].encode("utf-8")),
                                  _dec_500["rs_ok"]))
check("500B SVG 同样无脚本/外链",
      "<script" not in _svg_500.lower() and "href" not in _svg_500.lower()
      and "url(" not in _svg_500.lower() and _svg_500.count("http") == 1)

_must_reject("超过 Version 20 容量（811 字节）抛 ValueError",
             lambda: qr_svg.make_qr_svg("a" * 811), ValueError)
_vb_810 = _svg_viewbox(qr_svg.make_qr_svg("a" * 810))
check("810 字节（Version 20 上限）可生成",
      _vb_810 is not None and _vb_810[0] == 97 + 8,
      "viewBox=%r" % (_vb_810,))


# ══════════════════════════════════════════════════════════════════════
sec("2. 配置校验：接口名注入、端口冲突、地址/端点/MTU/DNS/设备名")

_def = wg_vpn.validate_wg_config({})
check("默认配置校验通过且归一化",
      _def["enabled"] is False and _def["interface"] == "wg0"
      and _def["port"] == 51820 and _def["address"] == "10.66.0.1/24"
      and _def["mtu"] == 1420 and _def["access_mode"] == "direct"
      and _def["allow_panel"] is True and _def["peers"] == [])

for _bad_if in ("eth0", "wg", "wg100", "wg0; rm -rf /", "wg0\n", "WG0", ""):
    _must_reject("拒绝非法接口名 %r" % (_bad_if,),
                 lambda v=_bad_if: wg_vpn.validate_wg_config({"interface": v}),
                 wg_vpn.WgError)

_DEFAULT_RESERVED = (5443, 8443, 8444, 22, 53, 1, 2, 3, 4, 62201)
for _rp in _DEFAULT_RESERVED:
    _must_reject("拒绝与默认保留端口冲突 %d" % _rp,
                 lambda v=_rp: wg_vpn.validate_wg_config({"port": v}),
                 wg_vpn.WgError)

_MAIN = {"gateway_port": 18443, "auth_api_port": 18444,
         "knock1_port": 18001, "knock2_port": 18002,
         "knock3_port": 18003, "knock4_port": 18004,
         "server_ssh_port": 2222, "spa": {"port": 162201}}
for _rp in (18443, 18444, 18001, 18002, 18003, 18004, 2222, 162201,
            5443, 22, 53):
    _must_reject("拒绝与自定义配置端口冲突 %d" % _rp,
                 lambda v=_rp: wg_vpn.validate_wg_config(
                     {"port": v}, _MAIN), wg_vpn.WgError)
for _bp in (0, 65536, -1, "abc", True, "51820.5"):
    _must_reject("拒绝非法端口值 %r" % (_bp,),
                 lambda v=_bp: wg_vpn.validate_wg_config({"port": v}),
                 wg_vpn.WgError)

for _good_addr in ("10.66.0.1/24", "172.16.5.1/24", "192.168.50.1/29",
                   "10.0.0.1/16"):
    _c = wg_vpn.validate_wg_config({"address": _good_addr})
    check("接受合法私网 CIDR %s" % _good_addr, _c["address"] == _good_addr)
for _bad_addr in ("10.66.0.0/24", "10.66.0.255/24", "8.8.8.1/24",
                  "10.66.0.1/30", "10.66.0.1/15", "fd00::1/64",
                  "10.66.0.1", "10.66.0.1/24;id", "0.0.0.0/24"):
    _must_reject("拒绝非法 address %r" % (_bad_addr,),
                 lambda v=_bad_addr: wg_vpn.validate_wg_config({"address": v}),
                 wg_vpn.WgError)

for _good_ep in ("", "vpn.example.com", "vpn.example.com:51820",
                 "203.0.113.10", "[2001:db8::1]:51820", "2001:db8::1",
                 "my-host.example.org"):
    _c = wg_vpn.validate_wg_config({"endpoint": _good_ep})
    check("接受合法 endpoint %r" % (_good_ep,),
          _c["endpoint"] == _good_ep.strip())
for _bad_ep in ("bad host", "vpn.example.com;id", "x\nline",
                "host:99999", "host:0", "-bad.example.com",
                "[notipv6]:123", "a/b", "host\x00x"):
    _must_reject("拒绝非法 endpoint %r" % (_bad_ep,),
                 lambda v=_bad_ep: wg_vpn.validate_wg_config({"endpoint": v}),
                 wg_vpn.WgError)

for _good_mtu in (1280, 1420, 1500):
    check("接受合法 MTU %d" % _good_mtu,
          wg_vpn.validate_wg_config({"mtu": _good_mtu})["mtu"] == _good_mtu)
for _bad_mtu in (1279, 1501, "1420x", True):
    _must_reject("拒绝非法 MTU %r" % (_bad_mtu,),
                 lambda v=_bad_mtu: wg_vpn.validate_wg_config({"mtu": v}),
                 wg_vpn.WgError)

check("接受逗号分隔合法 DNS（IPv4 + IPv6）",
      wg_vpn.validate_wg_config(
          {"dns": "1.1.1.1, 2606:4700:4700::1111"})["dns"]
      == "1.1.1.1, 2606:4700:4700::1111")
for _bad_dns in ("1.1.1.1;id", "not-an-ip", "1.1.1.1, 999.1.1.1"):
    _must_reject("拒绝非法 DNS %r" % (_bad_dns,),
                 lambda v=_bad_dns: wg_vpn.validate_wg_config({"dns": v}),
                 wg_vpn.WgError)

for _bad_mode in ("anything", None, "DIRECT"):
    _must_reject("拒绝非法 access_mode %r" % (_bad_mode,),
                 lambda v=_bad_mode: wg_vpn.validate_wg_config(
                     {"access_mode": v}), wg_vpn.WgError)
for _bad_bool in ("true", 1, None):
    _must_reject("拒绝非布尔 enabled %r" % (_bad_bool,),
                 lambda v=_bad_bool: wg_vpn.validate_wg_config(
                     {"enabled": v}), wg_vpn.WgError)
    _must_reject("拒绝非布尔 allow_panel %r" % (_bad_bool,),
                 lambda v=_bad_bool: wg_vpn.validate_wg_config(
                     {"allow_panel": v}), wg_vpn.WgError)

check("设备名称 48 字符边界可接受、默认模式 lan",
      wg_vpn.validate_peer_payload(
          {"name": "a" * 48})["allowed_mode"] == "lan")
for _bad_name in ("", "   ", "a" * 49, "bad\nname", "bad\x00name",
                  "bad\tname", None):
    _must_reject("拒绝非法设备名称 %r" % (_bad_name,),
                 lambda v=_bad_name: wg_vpn.validate_peer_payload(
                     {"name": v}), wg_vpn.WgError)
_must_reject("拒绝非法 allowed_mode",
             lambda: wg_vpn.validate_peer_payload(
                 {"name": "phone", "allowed_mode": "everywhere"}),
             wg_vpn.WgError)
_must_reject("拒绝非法设备地址",
             lambda: wg_vpn.validate_peer(
                 {"id": "p1", "name": "phone", "address": "999.1.1.1/32",
                  "public_key": "PUB", "allowed_mode": "lan",
                  "enabled": True}), wg_vpn.WgError)
check("validate_peer 归一化 /32 地址",
      wg_vpn.validate_peer(
          {"id": "p1", "name": "phone", "address": "10.66.0.2/32",
           "public_key": "PUB", "allowed_mode": "lan",
           "enabled": True})["address"] == "10.66.0.2/32")

check("validate_config 兼容合法 wg_vpn 段",
      not any("wg_vpn" in e for e in panel.validate_config({
          "access_mode": "lan", "router_ip4": "192.168.1.1",
          "wg_vpn": dict(wg_vpn.DEFAULT_WG_CONFIG, enabled=True,
                         port=51820)})))
check("validate_config 拒绝 wg_vpn 保留端口冲突",
      any("wg_vpn" in e for e in panel.validate_config({
          "access_mode": "lan", "router_ip4": "192.168.1.1",
          "wg_vpn": dict(wg_vpn.DEFAULT_WG_CONFIG, enabled=True,
                         port=5443)})))


# ══════════════════════════════════════════════════════════════════════
sec("3. 0600 原子密钥隔离与脱敏视图")

_sec_dir = tempfile.mkdtemp(prefix="wg-sec-", dir=APP_TD)
_sec_path = os.path.join(_sec_dir, "wg-secrets.json")
_secrets = {
    "server_private_key": "SERVERPRIV-XYZ",
    "server_public_key": "SERVERPUB-ABC",
    "peers": {
        "p1": {"private_key": "PEERPRIV-XYZ", "preshared_key": "PEERPSK-XYZ"},
    },
}
wg_vpn.save_wg_secrets(_secrets, _sec_path)
check("密钥文件权限为 0600",
      stat.S_IMODE(os.stat(_sec_path).st_mode) == 0o600,
      "mode=%o" % stat.S_IMODE(os.stat(_sec_path).st_mode))
check("同目录无残留 mkstemp 临时文件",
      os.listdir(_sec_dir) == ["wg-secrets.json"],
      "files=%r" % os.listdir(_sec_dir))
_loaded = wg_vpn.load_wg_secrets(_sec_path)
check("密钥文件 JSON 结构与写入一致",
      _loaded == _secrets, "loaded=%r" % (_loaded,))
_secrets2 = dict(_secrets, server_public_key="SERVERPUB-NEW")
wg_vpn.save_wg_secrets(_secrets2, _sec_path)
check("覆盖写入仍为 0600 且内容更新",
      stat.S_IMODE(os.stat(_sec_path).st_mode) == 0o600
      and wg_vpn.load_wg_secrets(_sec_path)["server_public_key"]
      == "SERVERPUB-NEW")
check("WG_SECRET_PATH 来自环境变量",
      wg_vpn.WG_SECRET_PATH == WG_SECRET,
      "path=%s" % wg_vpn.WG_SECRET_PATH)

_cfg_view = {
    "wg_vpn": {
        "enabled": False,
        "interface": "wg0",
        "port": 51820,
        "address": "10.66.0.1/24",
        "peers": [{
            "id": "p1", "name": "phone", "address": "10.66.0.2/32",
            "public_key": "PEERPUB-1", "allowed_mode": "lan",
            "enabled": True, "created_at": 1,
        }],
    }
}
_view = wg_vpn.get_wg_view(_cfg_view, secrets=_secrets)
_view_blob = json.dumps(_view, ensure_ascii=False)
check("普通配置视图绝不回显服务端/设备私钥与 PSK",
      all(s not in _view_blob for s in
          ("SERVERPRIV-XYZ", "PEERPRIV-XYZ", "PEERPSK-XYZ"))
      and _view["keys_set"] is True and _view["peers"][0]["name"] == "phone"
      and _view["peers"][0]["public_key"] == "PEERPUB-1"
      and "private_key" not in _view_blob,
      "keys_set=%s" % _view.get("keys_set"))


# ══════════════════════════════════════════════════════════════════════
sec("4. IP 分配、配置生成、apply_interface、状态解析")

check("顺序分配下一个空闲 IP（跳过已占用）",
      wg_vpn.allocate_peer_ip(
          "10.66.0.1/24",
          [{"address": "10.66.0.2/32"},
           {"address": "10.66.0.7/32"}]) == "10.66.0.3/32")
check("空列表分配到 .2/32",
      wg_vpn.allocate_peer_ip("10.66.0.1/24", []) == "10.66.0.2/32")
_full_peers = [{"address": "10.66.0.%d/32" % i} for i in range(2, 7)]
_must_reject("网段地址分配完抛 WgError",
             lambda: wg_vpn.allocate_peer_ip("10.66.0.1/29", _full_peers),
             wg_vpn.WgError)

_PEER_PUB = {
    "p1": "PUBKEY-P1",
    "p2": "PUBKEY-P2",
    "p3": "PUBKEY-P3",
}
_KEYS = {
    "server_private_key": "SERVERPRIVKEY-1",
    "server_public_key": "SERVERPUBKEY-1",
    "peers": {
        "p1": {"private_key": "PEER1PRIV-1", "preshared_key": "PSK-1"},
        "p2": {"private_key": "PEER2PRIV-2", "preshared_key": "PSK-2"},
        "p3": {"private_key": "PEER3PRIV-3", "preshared_key": "PSK-3"},
    },
}
_peer1 = {"id": "p1", "name": "phone", "address": "10.66.0.2/32",
          "public_key": "PUBKEY-P1", "allowed_mode": "lan",
          "enabled": True, "created_at": 1}
_peer2 = {"id": "p2", "name": "laptop", "address": "10.66.0.3/32",
          "public_key": "PUBKEY-P2", "allowed_mode": "all",
          "enabled": True, "created_at": 2}
_peer3 = {"id": "p3", "name": "offline", "address": "10.66.0.4/32",
          "public_key": "PUBKEY-P3", "allowed_mode": "lan",
          "enabled": False, "created_at": 3}
_WG_CFG = wg_vpn.validate_wg_config({
    "enabled": True,
    "interface": "wg0",
    "port": 51820,
    "address": "10.66.0.1/24",
    "endpoint": "vpn.example.com",
    "mtu": 1420,
    "dns": "1.1.1.1, 2606:4700:4700::1111",
    "access_mode": "direct",
    "allow_panel": True,
    "peers": [_peer1, _peer2, _peer3],
})
_srv_conf = wg_vpn.build_server_wg_conf(_WG_CFG, _KEYS)
check("服务端 wg setconf 配置含 [Interface] 私钥/端口与启用 peer",
      "[Interface]" in _srv_conf
      and "PrivateKey = SERVERPRIVKEY-1" in _srv_conf
      and "ListenPort = 51820" in _srv_conf
      and "PublicKey = PUBKEY-P1" in _srv_conf
      and "PresharedKey = PSK-1" in _srv_conf
      and "AllowedIPs = 10.66.0.2/32" in _srv_conf
      and "PUBKEY-P2" in _srv_conf)
check("服务端配置不包含已禁用 peer，也不含设备私钥",
      "PUBKEY-P3" not in _srv_conf and "PEER1PRIV-1" not in _srv_conf
      and "PEER2PRIV-2" not in _srv_conf)

_cli_lan = wg_vpn.build_client_conf(_WG_CFG, _peer1, _KEYS,
                                    lan_cidr="192.168.1.0/24")
check("lan 模式客户端配置字段完整且 AllowedIPs 为 WG 网段 + LAN",
      "[Interface]" in _cli_lan
      and "PrivateKey = PEER1PRIV-1" in _cli_lan
      and "Address = 10.66.0.2/32" in _cli_lan
      and "MTU = 1420" in _cli_lan
      and "DNS = 1.1.1.1, 2606:4700:4700::1111" in _cli_lan
      and "PublicKey = SERVERPUBKEY-1" in _cli_lan
      and "PresharedKey = PSK-1" in _cli_lan
      and "Endpoint = vpn.example.com:51820" in _cli_lan
      and "AllowedIPs = 10.66.0.0/24, 192.168.1.0/24" in _cli_lan
      and "PersistentKeepalive = 25" in _cli_lan
      and "SERVERPRIVKEY-1" not in _cli_lan)
_cli_all = wg_vpn.build_client_conf(_WG_CFG, _peer2, _KEYS)
check("all 模式客户端配置 AllowedIPs 为 0.0.0.0/0, ::/0",
      "AllowedIPs = 0.0.0.0/0, ::/0" in _cli_all
      and "AllowedIPs = 10.66.0.0/24" not in _cli_all)
_cfg_no_dns = dict(_WG_CFG, dns="")
_cli_nodns = wg_vpn.build_client_conf(_cfg_no_dns, _peer1, _KEYS)
check("DNS 为空时客户端配置不写 DNS 行",
      "DNS =" not in _cli_nodns)
_cfg_ep_port = dict(_WG_CFG, endpoint="vpn.example.com:12345")
check("Endpoint 已带端口时原样保留",
      "Endpoint = vpn.example.com:12345" in
      wg_vpn.build_client_conf(_cfg_ep_port, _peer1, _KEYS))
_cfg_ep_v6 = dict(_WG_CFG, endpoint="2001:db8::1")
check("IPv6 Endpoint 自动加方括号与端口",
      "Endpoint = [2001:db8::1]:51820" in
      wg_vpn.build_client_conf(_cfg_ep_v6, _peer1, _KEYS))
_must_reject("未配置 Endpoint 时生成客户端配置抛 WgError",
             lambda: wg_vpn.build_client_conf(
                 dict(_WG_CFG, endpoint=""), _peer1, _KEYS),
             wg_vpn.WgError)
_must_reject("缺少设备私钥生成客户端配置抛 WgError",
             lambda: wg_vpn.build_client_conf(
                 _WG_CFG, dict(_peer1, id="pX"), _KEYS),
             wg_vpn.WgError)
_must_reject("缺少服务端私钥生成服务端配置抛 WgError",
             lambda: wg_vpn.build_server_wg_conf(_WG_CFG, {}),
             wg_vpn.WgError)


class _Runner:
    def __init__(self, show_rc=1, fail_substr=None):
        self.calls = []
        self.show_rc = show_rc
        self.fail_substr = fail_substr
        self.setconf_files = []

    def __call__(self, cmd, input_text=None):
        self.calls.append(list(cmd))
        if cmd[:2] == ["wg", "setconf"]:
            path = cmd[3]
            self.setconf_files.append(
                (path, stat.S_IMODE(os.stat(path).st_mode),
                 open(path, encoding="utf-8").read()))
            if self.fail_substr and self.fail_substr in " ".join(cmd):
                return 1, "", "simulated failure"
            return 0, "", ""
        if self.fail_substr and self.fail_substr in " ".join(cmd):
            return 1, "", "simulated failure"
        if cmd[:3] == ["ip", "link", "show"]:
            return self.show_rc, "", "Device does not exist"
        return 0, "", ""


_r1 = _Runner(show_rc=1)
_res1 = wg_vpn.apply_interface(_WG_CFG, _KEYS, runner=_r1)
check("启用接口：不存在时先 ip link add，再 wg setconf + 地址/MTU/up",
      _res1["applied"] and _res1["created"]
      and ["ip", "link", "add", "dev", "wg0", "type", "wireguard"] in _r1.calls
      and any(c[:2] == ["wg", "setconf"] for c in _r1.calls)
      and ["ip", "addr", "replace", "10.66.0.1/24", "dev", "wg0"] in _r1.calls
      and ["ip", "link", "set", "dev", "wg0", "mtu", "1420", "up"] in _r1.calls,
      "calls=%s" % _r1.calls)
check("wg setconf 临时文件权限 0600、内容完整且用后立即删除",
      len(_r1.setconf_files) == 1
      and _r1.setconf_files[0][1] == 0o600
      and "PrivateKey = SERVERPRIVKEY-1" in _r1.setconf_files[0][2]
      and not os.path.exists(_r1.setconf_files[0][0]))

_r2 = _Runner(show_rc=0)
_res2 = wg_vpn.apply_interface(_WG_CFG, _KEYS, runner=_r2)
check("启用接口：已存在时不重复 ip link add（幂等热更新）",
      _res2["applied"] and not _res2["created"]
      and not any(c[:3] == ["ip", "link", "add"] for c in _r2.calls)
      and any(c[:2] == ["wg", "setconf"] for c in _r2.calls))

_r3 = _Runner(show_rc=1, fail_substr="setconf")
_must_reject("wg setconf 失败抛 WgError",
             lambda: wg_vpn.apply_interface(_WG_CFG, _KEYS, runner=_r3),
             wg_vpn.WgError)
check("wg setconf 失败时临时文件也被清理",
      len(_r3.setconf_files) == 1
      and not os.path.exists(_r3.setconf_files[0][0]))

_r4 = _Runner(show_rc=0)
_res4 = wg_vpn.apply_interface(dict(_WG_CFG, enabled=False), _KEYS, runner=_r4)
check("禁用时接口存在则安全删除",
      _res4["applied"] and _res4["removed"]
      and ["ip", "link", "del", "dev", "wg0"] in _r4.calls)
_r5 = _Runner(show_rc=1)
_res5 = wg_vpn.apply_interface(dict(_WG_CFG, enabled=False), _KEYS, runner=_r5)
check("禁用时接口不存在不算错（不调用 del）",
      _res5["applied"] and not _res5["removed"]
      and not any(c[:3] == ["ip", "link", "del"] for c in _r5.calls))

# -- restore_interface_if_enabled 与 Linux ip_forward --
_restore_sec_path = os.path.join(APP_TD, "wg-restore-secrets.json")
wg_vpn.save_wg_secrets(_KEYS, _restore_sec_path)
_restore_cfg = {"wg_vpn": _WG_CFG}
_orig_detect_wg_env = wg_vpn.detect_wg_env
_orig_apply_iface = wg_vpn.apply_interface


def _restore_fake_apply(cfg, sec, runner=None):
    _restore_calls.append((dict(cfg), sec))
    return {"applied": True, "enabled": True,
            "interface": cfg.get("interface", "wg0"), "created": False}


_restore_calls = []
wg_vpn.detect_wg_env = lambda config=None, which=None: {"ready": True}
wg_vpn.apply_interface = _restore_fake_apply
try:
    _rr_on1 = wg_vpn.restore_interface_if_enabled(_restore_cfg,
                                                   _restore_sec_path)
    _rr_on2 = wg_vpn.restore_interface_if_enabled(_restore_cfg,
                                                   _restore_sec_path)
finally:
    wg_vpn.detect_wg_env = _orig_detect_wg_env
    wg_vpn.apply_interface = _orig_apply_iface
check("restore_interface_if_enabled 启用时自动幂等拉起接口并加载全部 peer",
      _rr_on1.get("restored") is True and _rr_on2.get("restored") is True
      and _rr_on1.get("interface") == "wg0"
      and len(_restore_calls) == 2
      and all(c[0].get("enabled") is True for c in _restore_calls)
      and all(c[1].get("server_private_key") == _KEYS["server_private_key"]
              for c in _restore_calls),
      "res=%r calls=%d" % (_rr_on1, len(_restore_calls)))

_restore_calls = []
wg_vpn.detect_wg_env = lambda config=None, which=None: {"ready": True}
wg_vpn.apply_interface = _restore_fake_apply
try:
    _rr_off = wg_vpn.restore_interface_if_enabled(
        {"wg_vpn": dict(_WG_CFG, enabled=False)}, _restore_sec_path)
finally:
    wg_vpn.detect_wg_env = _orig_detect_wg_env
    wg_vpn.apply_interface = _orig_apply_iface
check("restore_interface_if_enabled 未启用时跳过（不调用 apply_interface）",
      _rr_off.get("restored") is False
      and _rr_off.get("reason") == "disabled" and _restore_calls == [])

_restore_calls = []
wg_vpn.detect_wg_env = lambda config=None, which=None: {"ready": True}
wg_vpn.apply_interface = _restore_fake_apply
try:
    _rr_nokey = wg_vpn.restore_interface_if_enabled(
        _restore_cfg, os.path.join(APP_TD, "wg-restore-missing.json"))
finally:
    wg_vpn.detect_wg_env = _orig_detect_wg_env
    wg_vpn.apply_interface = _orig_apply_iface
check("restore_interface_if_enabled 缺服务端私钥时跳过",
      _rr_nokey.get("restored") is False
      and _rr_nokey.get("reason") == "missing_server_key"
      and _restore_calls == [])

_restore_calls = []
wg_vpn.detect_wg_env = (lambda config=None, which=None:
                        {"ready": False, "wg_installed": False})
wg_vpn.apply_interface = _restore_fake_apply
try:
    _rr_notool = wg_vpn.restore_interface_if_enabled(_restore_cfg,
                                                     _restore_sec_path)
finally:
    wg_vpn.detect_wg_env = _orig_detect_wg_env
    wg_vpn.apply_interface = _orig_apply_iface
check("restore_interface_if_enabled 缺 wg 工具时跳过",
      _rr_notool.get("restored") is False
      and _rr_notool.get("reason") == "environment_not_ready"
      and _restore_calls == [])


def _restore_boom_apply(cfg, sec, runner=None):
    raise wg_vpn.WgError("boom-apply")


wg_vpn.detect_wg_env = lambda config=None, which=None: {"ready": True}
wg_vpn.apply_interface = _restore_boom_apply
try:
    _rr_err = wg_vpn.restore_interface_if_enabled(_restore_cfg,
                                                  _restore_sec_path)
finally:
    wg_vpn.detect_wg_env = _orig_detect_wg_env
    wg_vpn.apply_interface = _orig_apply_iface
check("restore_interface_if_enabled 应用异常时兜底返回错误不崩",
      _rr_err.get("restored") is False
      and _rr_err.get("reason") == "error"
      and "boom-apply" in _rr_err.get("error", ""))

# Linux 云主机启用 IPv4 转发；OpenWrt 不动，写失败不中断接口应用
_ipf_file = os.path.join(APP_TD, "ip_forward")
with open(_ipf_file, "w", encoding="ascii") as _f:
    _f.write("0\n")
_orig_ipf_path = wg_vpn.IP_FORWARD_PATH
_orig_is_linux = platform_mode.is_linux_server
try:
    wg_vpn.IP_FORWARD_PATH = _ipf_file
    platform_mode.is_linux_server = lambda config=None: True
    _res_lin = wg_vpn.apply_interface(_WG_CFG, _KEYS,
                                      runner=_Runner(show_rc=1))
    with open(_ipf_file, encoding="ascii") as _f:
        _ipf_linux = _f.read()
    with open(_ipf_file, "w", encoding="ascii") as _f:
        _f.write("0\n")
    platform_mode.is_linux_server = lambda config=None: False
    _res_ow = wg_vpn.apply_interface(_WG_CFG, _KEYS,
                                     runner=_Runner(show_rc=1))
    with open(_ipf_file, encoding="ascii") as _f:
        _ipf_openwrt = _f.read()
    platform_mode.is_linux_server = lambda config=None: True
    _res_nopeer = wg_vpn.apply_interface(
        dict(_WG_CFG, peers=[_peer3]), _KEYS, runner=_Runner(show_rc=1))
    with open(_ipf_file, encoding="ascii") as _f:
        _ipf_nopeer = _f.read()
    wg_vpn.IP_FORWARD_PATH = os.path.join(APP_TD, "no-such-dir", "ip_forward")
    _res_ipfail = wg_vpn.apply_interface(_WG_CFG, _KEYS,
                                         runner=_Runner(show_rc=1))
finally:
    wg_vpn.IP_FORWARD_PATH = _orig_ipf_path
    platform_mode.is_linux_server = _orig_is_linux
check("Linux 云主机启用接口且有启用 peer 时写入 ip_forward=1",
      _res_lin.get("applied") is True and _ipf_linux.strip() == "1",
      "value=%r" % _ipf_linux)
check("OpenWrt 或无启用 peer 时不修改 ip_forward",
      _res_ow.get("applied") is True and _ipf_openwrt.strip() == "0"
      and _res_nopeer.get("applied") is True
      and _ipf_nopeer.strip() == "0",
      "openwrt=%r nopeer=%r" % (_ipf_openwrt, _ipf_nopeer))
check("写 ip_forward 失败只告警，不中断接口应用",
      _res_ipfail.get("applied") is True)

_orig_plat_env = os.environ.pop(platform_mode.PLATFORM_ENV, None)
try:
    _env1 = wg_vpn.detect_wg_env({"platform": "openwrt"},
                                 which=lambda _n: None)
    _env2 = wg_vpn.detect_wg_env({"platform": "linux_server"},
                                 which=lambda _n: None)
    _env3 = wg_vpn.detect_wg_env({"platform": "openwrt"},
                                 which=lambda n: "/usr/bin/" + n)
finally:
    if _orig_plat_env is not None:
        os.environ[platform_mode.PLATFORM_ENV] = _orig_plat_env
check("OpenWrt 缺工具时给出 apk/opkg 安装指引且 ready=False",
      not _env1["ready"] and not _env1["wg_installed"]
      and "apk add kmod-wireguard wireguard-tools" in _env1["install_hint"]
      and "opkg install kmod-wireguard wireguard-tools"
      in _env1["install_hint"])
check("Debian/Ubuntu 缺工具时给出 apt 安装指引",
      not _env2["ready"]
      and "apt install -y wireguard-tools" in _env2["install_hint"])
check("工具齐全时 ready=True 且无提示",
      _env3["ready"] and _env3["wg_installed"] and _env3["ip_installed"]
      and _env3["install_hint"] == "")

_now = 1700000000
_rt_peers = [
    {"id": "p1", "name": "phone", "address": "10.66.0.2/32",
     "public_key": "PUBKEY-P1", "allowed_mode": "lan", "enabled": True,
     "created_at": 1},
    {"id": "p2", "name": "laptop", "address": "10.66.0.3/32",
     "public_key": "PUBKEY-P2", "allowed_mode": "all", "enabled": True,
     "created_at": 2},
    {"id": "p3", "name": "offline", "address": "10.66.0.4/32",
     "public_key": "PUBKEY-P3", "allowed_mode": "lan", "enabled": True,
     "created_at": 3},
]
_rt_cfg = {"enabled": True, "interface": "wg0", "peers": _rt_peers}
_dump = (
    "IFACE_PRIV_KEY\tIFACE_PUB_KEY\t51820\toff\n"
    "PUBKEY-P1\tPSK-P1\t203.0.113.5:51820\t10.66.0.2/32\t%d\t100\t200\t25\n"
    "PUBKEY-P2\t(none)\t(none)\t10.66.0.3/32\t%d\t0\t0\toff\n"
    "UNKNOWN-PUB\t(none)\t(none)\t10.66.0.9/32\t%d\t1\t1\toff\n"
    % (_now - 180, _now - 181, _now)
)
_parsed = wg_vpn.parse_wg_dump(_dump, _rt_cfg, now=_now)
_p1_rt = [p for p in _parsed["peers"] if p["id"] == "p1"][0]
_p2_rt = [p for p in _parsed["peers"] if p["id"] == "p2"][0]
_p3_rt = [p for p in _parsed["peers"] if p["id"] == "p3"][0]
check("parse_wg_dump：握手 180 秒内 online=True（含边界）",
      _p1_rt["online"] is True and _p1_rt["last_handshake"] == _now - 180
      and _p1_rt["last_handshake_ago"] == 180
      and _p1_rt["rx_bytes"] == 100 and _p1_rt["tx_bytes"] == 200
      and _p1_rt["endpoint"] == "203.0.113.5:51820")
check("parse_wg_dump：181 秒前握手为离线，未握手设备置零",
      _p2_rt["online"] is False and _p2_rt["last_handshake_ago"] == 181
      and _p2_rt["endpoint"] == "" and _p3_rt["online"] is False
      and _p3_rt["last_handshake"] == 0
      and _p3_rt["last_handshake_ago"] is None)
check("parse_wg_dump：按公钥匹配备注名/IP，统计 online_count/peer_count",
      _p1_rt["name"] == "phone" and _p1_rt["address"] == "10.66.0.2/32"
      and _parsed["online_count"] == 1 and _parsed["peer_count"] == 3
      and "IFACE_PRIV_KEY" not in json.dumps(_parsed))
_rt_run_calls = []
_rt_res = wg_vpn.get_runtime_status(
    _rt_cfg, runner=lambda cmd, inp=None: (_rt_run_calls.append(cmd)
                                           or (0, _dump, "")), now=_now)
check("get_runtime_status 解析 wg show dump 并报告 running=True",
      _rt_res["running"] is True and _rt_res["online_count"] == 1
      and any(c[:3] == ["wg", "show", "wg0"] for c in _rt_run_calls))
_dis_calls = []
_dis_res = wg_vpn.get_runtime_status(
    dict(_rt_cfg, enabled=False),
    runner=lambda cmd, inp=None: (_dis_calls.append(cmd) or (0, "", "")))
check("get_runtime_status：未启用时不调用 wg，返回 running=False",
      _dis_res["running"] is False and _dis_calls == [])
_bad_res = wg_vpn.get_runtime_status(
    _rt_cfg, runner=lambda cmd, inp=None: (1, "", "wg show failed"))
check("get_runtime_status：wg 执行失败返回 error 而不是崩",
      _bad_res["running"] is False and "wg show failed" in _bad_res["error"])


# ══════════════════════════════════════════════════════════════════════
sec("5. 5443 面板允许网段联动（含 fail-closed 保护）")

CFG_WH = {
    "lan_subnet4": "192.168.10.0/24",
    "panel_allowed_nets": "",
    "access_mode": "lan",
    "wg_vpn": {"enabled": True, "allow_panel": True,
               "address": "10.66.0.1/24"},
}
_set_cfg(CFG_WH)
_nets = panel._panel_allowed_networks()
check("wg_vpn 启用 + allow_panel 时 WG 网段进入面板允许网段",
      ipaddress.ip_network("10.66.0.0/24") in _nets,
      "nets=%r" % [str(n) for n in _nets])

_set_cfg(dict(CFG_WH, wg_vpn=dict(CFG_WH["wg_vpn"], allow_panel=False)))
check("allow_panel=False 时 WG 网段不进入面板允许网段",
      ipaddress.ip_network("10.66.0.0/24")
      not in panel._panel_allowed_networks())

_set_cfg(dict(CFG_WH, wg_vpn=dict(CFG_WH["wg_vpn"], enabled=False)))
check("wg_vpn 未启用时 WG 网段不进入面板允许网段",
      ipaddress.ip_network("10.66.0.0/24")
      not in panel._panel_allowed_networks())

_set_cfg(dict(CFG_WH, wg_vpn=dict(CFG_WH["wg_vpn"],
                                  address="not-a-private-cidr")))
check("wg_subnet 非法时不追加且不崩",
      ipaddress.ip_network("10.66.0.0/24")
      not in panel._panel_allowed_networks())

_set_cfg(CFG_WH)
with open(APP_CFG, encoding="utf-8") as _f:
    _saved_cfg_text = _f.read()
os.unlink(APP_CFG)
_reset_nets_cache()
_deg_nets = panel._panel_allowed_networks()
check("配置丢失降级时继承 fail-closed，不追加 WG 网段",
      ipaddress.ip_network("10.66.0.0/24") not in _deg_nets,
      "nets=%r" % [str(n) for n in _deg_nets])
with open(APP_CFG, "w", encoding="utf-8") as _f:
    _f.write(_saved_cfg_text)
_reset_nets_cache()
panel._panel_allowed_networks()


# ══════════════════════════════════════════════════════════════════════
sec("6. nft 双平台联动：4 套渲染 + 关闭逐字节一致 + 真 nft 加载")


def _vars(platform, **extra):
    v = {
        "PLATFORM": platform,
        "WAN_IF": '"pppoe-wan"', "LAN_IF": '"br-lan"',
        "ROUTER_IP4": "192.168.100.1",
        "KNOCK1_PORT": "10001", "KNOCK2_PORT": "10002",
        "KNOCK3_PORT": "10003", "KNOCK4_PORT": "10004",
        "PORT_SETS_BLOCK": ("    set tcp_services {\n"
                            "        type inet_service;\n"
                            "        flags interval;\n"
                            "        elements = { 443 }\n"
                            "    }\n"
                            "    set udp_services {\n"
                            "        type inet_service;\n"
                            "        flags interval;\n"
                            "    }"),
        "CHINA_IP_BLOCK": "false",
        "SERVER_SSH_RULE_BLOCK": "",
        "ACCESS_MODE": "trusted",
        "DEPLOY_MODE": "openwrt",
        "TRUSTED_IP4": "", "TRUSTED_IP6": "",
    }
    v.update(extra)
    return v


_HEAD_CACHE = {}


def _head_render(platform, variables):
    if platform not in _HEAD_CACHE:
        try:
            src = subprocess.check_output(
                ["git", "-C", ROOT, "show", "HEAD:./backend/template_engine.py"],
                stderr=subprocess.DEVNULL).decode("utf-8")
            tpls = {}
            for n in ("nftables.conf", "nftables-server.conf"):
                tpls[n] = subprocess.check_output(
                    ["git", "-C", ROOT, "show",
                     "HEAD:./backend/templates/" + n],
                    stderr=subprocess.DEVNULL).decode("utf-8")
        except Exception as e:
            print("    （拿不到 git HEAD 版本：%s）" % e)
            _HEAD_CACHE[platform] = None
            return None
        td = tempfile.mkdtemp(prefix="wg-head-", dir=APP_TD)
        os.makedirs(os.path.join(td, "backend", "templates"))
        eng = os.path.join(td, "backend", "template_engine.py")
        with open(eng, "w", encoding="utf-8") as f:
            f.write(src)
        for n, txt in tpls.items():
            with open(os.path.join(td, "backend", "templates", n), "w",
                      encoding="utf-8") as f:
                f.write(txt)
        spec = ilu.spec_from_file_location(
            "_wg_head_engine_%s" % platform, eng)
        mod = ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _HEAD_CACHE[platform] = mod
    mod = _HEAD_CACHE[platform]
    if mod is None:
        return None
    return mod.generate_rules(variables, {})


def _chain_block(lines, chain_name):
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


_CFG_MIN = {
    "platform": "openwrt",
    "wan_if": "eth0", "lan_if": "br-lan",
    "access_mode": "lan", "router_ip4": "192.168.1.1",
    "router_ip6": "",
    "knock1_port": 1, "knock2_port": 2,
    "knock3_port": 3, "knock4_port": 4,
    "knock_protocol": "udp",
    "china_ip_block": False,
    "trusted_ip4": "", "trusted_ip6": "",
    "deploy_mode": "openwrt",
    "server_ssh_open": False, "server_ssh_port": 22,
    "forward_rules": [],
}

for _plat in ("openwrt", "linux_server"):
    _v = _vars(_plat)
    _head = _head_render(_plat, dict(_v))
    _off = template_engine.generate_rules(dict(_v), {})
    _off2 = template_engine.generate_rules(
        dict(_v, WG_ENABLED="false", WG_IFACE="", WG_PORT="",
             WG_SUBNET="", WG_ACCESS_MODE="direct"), {})
    if _head is None:
        skip("%s WG 关闭渲染逐字节一致" % _plat, "拿不到 git HEAD 版本")
    else:
        check("%s WG 关闭（无 WG 变量）与改动前逐字节一致" % _plat,
              _off == _head and "wg-vpn" not in _off
              and "define WG_" not in _off)
        check("%s WG 关闭（显式 false）与改动前逐字节一致" % _plat,
              _off2 == _head)
    _cfg_a = dict(_CFG_MIN, platform=_plat)
    _cfg_b = dict(_cfg_a, wg_vpn=dict(wg_vpn.DEFAULT_WG_CONFIG, peers=[]))
    _ca = panel.config_to_variables(_cfg_a)
    _cb = panel.config_to_variables(_cfg_b)
    check("%s config_to_variables：未配置 wg_vpn 与默认关闭配置渲染一致" % _plat,
          _ca["WG_ENABLED"] == "false"
          and template_engine.generate_rules(_ca, {})
          == template_engine.generate_rules(_cb, {}))
    if _head is not None:
        check("%s config_to_variables（WG 关闭）与改动前逐字节一致" % _plat,
              template_engine.generate_rules(_ca, {})
              == _head_render(_plat, dict(_ca)))

# config_to_variables：WG 变量与 knock_required 并入 @udp_services
for _plat in ("openwrt", "linux_server"):
    _cfg_kn = dict(
        _CFG_MIN, platform=_plat,
        wg_vpn=dict(wg_vpn.DEFAULT_WG_CONFIG, enabled=True, port=51820,
                    address="10.66.0.1/24", access_mode="knock_required"))
    _vk = panel.config_to_variables(_cfg_kn)
    _udp_block = _vk["PORT_SETS_BLOCK"].split("set udp_services", 1)[1]
    check("%s config_to_variables 输出 WG_* 且 knock_required 把端口并入 "
          "@udp_services" % _plat,
          _vk["WG_ENABLED"] == "true" and _vk["WG_IFACE"] == "wg0"
          and _vk["WG_PORT"] == "51820"
          and _vk["WG_SUBNET"] == "10.66.0.0/24"
          and _vk["WG_ACCESS_MODE"] == "knock_required"
          and "51820" in _udp_block,
          "udp_block=%s" % _udp_block.replace("\n", " ")[:120])
    _cfg_dir = dict(_cfg_kn, wg_vpn=dict(_cfg_kn["wg_vpn"],
                                         access_mode="direct"))
    _vd = panel.config_to_variables(_cfg_dir)
    check("%s direct 模式不把 WG 端口并入 @udp_services" % _plat,
          "51820" not in _vd["PORT_SETS_BLOCK"].split(
              "set udp_services", 1)[1])
    _cfg_dis = dict(_cfg_kn, wg_vpn=dict(_cfg_kn["wg_vpn"], enabled=False))
    _vx = panel.config_to_variables(_cfg_dis)
    check("%s WG 关闭时不在 @udp_services 且 WG_ENABLED=false" % _plat,
          _vx["WG_ENABLED"] == "false"
          and "51820" not in _vx["PORT_SETS_BLOCK"].split(
              "set udp_services", 1)[1])

_nft_bin = os.environ.get("NFT_BIN") or shutil.which("nft")
_unshare = shutil.which("unshare")
for _plat in ("openwrt", "linux_server"):
    for _mode in ("direct", "knock_required"):
        _wv = dict(_vars(_plat), WG_ENABLED="true", WG_IFACE="wg0",
                   WG_PORT="51820", WG_SUBNET="10.66.0.0/24",
                   WG_ACCESS_MODE=_mode)
        _out = template_engine.generate_rules(_wv, {})
        _lines = _out.split("\n")
        if _plat == "openwrt":
            _span_wan = _chain_block(_lines, "input_wan")
            _j4 = next((i for i in range(_span_wan[0], _span_wan[1])
                        if "jump knock_wan_v4" in _lines[i]), None)
            _i4 = next((i for i in range(_span_wan[0], _span_wan[1])
                        if 'comment "wg-vpn-v4"' in _lines[i]), None)
            _i6 = next((i for i in range(_span_wan[0], _span_wan[1])
                        if 'comment "wg-vpn-v6"' in _lines[i]), None)
            _span_in = _chain_block(_lines, "input")
            _jin = next((i for i in range(_span_in[0], _span_in[1])
                         if "jump input_lan" in _lines[i]), None)
            _iin = next((i for i in range(_span_in[0], _span_in[1])
                         if 'iifname "wg0" accept comment "wg-vpn-input"'
                         in _lines[i]), None)
            _span_fwd = _chain_block(_lines, "forward")
            _fwd_in = next((i for i in range(_span_fwd[0], _span_fwd[1])
                            if 'comment "wg-vpn-fwd-in"' in _lines[i]), None)
            _fwd_out = next((i for i in range(_span_fwd[0], _span_fwd[1])
                             if 'comment "wg-vpn-fwd-out"' in _lines[i]), None)
            _fwd_bl4 = next((i for i in range(_span_fwd[0], _span_fwd[1])
                             if "[BLACKLIST4-FWD]" in _lines[i] and
                             not _lines[i].lstrip().startswith("#")), None)
            _fwd_bl6 = next((i for i in range(_span_fwd[0], _span_fwd[1])
                             if "[BLACKLIST6-FWD]" in _lines[i] and
                             not _lines[i].lstrip().startswith("#")), None)
            _fwd_est = next((i for i in range(_span_fwd[0], _span_fwd[1])
                             if _lines[i].strip() ==
                             "ct state { established, related } accept"), None)
            _fwd_inv = next((i for i in range(_span_fwd[0], _span_fwd[1])
                             if _lines[i].strip() == "ct state invalid drop"),
                            None)
            _span_post = _chain_block(_lines, "postrouting")
            _nat = next((i for i in range(_span_post[0], _span_post[1])
                         if 'ip saddr 10.66.0.0/24 oifname $WAN_IF '
                            'masquerade comment "wg-vpn-nat"' in _lines[i]),
                        None)
            if _mode == "direct":
                check("OpenWrt direct：input_wan 在 jump knock_wan_v4 前直放 "
                      "WG v4/v6",
                      _i4 is not None and _i6 is not None and _j4 is not None
                      and _i4 < _j4 and _i6 < _j4
                      and 'udp dport 51820 accept comment "wg-vpn-v4"'
                      in _out
                      and 'udp dport 51820 accept comment "wg-vpn-v6"'
                      in _out)
            else:
                check("OpenWrt knock_required：不注入 WAN 直放行（走敲门白名单）",
                      'comment "wg-vpn-v4"' not in _out
                      and 'comment "wg-vpn-v6"' not in _out)
            check("OpenWrt %s：input/forward/nat 注入位置正确" % _mode,
                  _iin is not None and _jin is not None and _iin < _jin
                  and _fwd_in is not None and _fwd_out is not None
                  and _nat is not None
                  and 'iifname "wg0" accept comment "wg-vpn-fwd-in"' in _out
                  and 'oifname "wg0" ct state established,related accept '
                      'comment "wg-vpn-fwd-out"' in _out)
            check("OpenWrt %s：forward 的 wg-vpn-fwd 严格排在 "
                  "@blacklist4/6 与 ct state invalid drop 之后" % _mode,
                  _fwd_bl4 is not None and _fwd_bl6 is not None
                  and _fwd_est is not None and _fwd_inv is not None
                  and _fwd_in is not None and _fwd_out is not None
                  and _fwd_bl4 < _fwd_bl6 < _fwd_est < _fwd_inv
                  < _fwd_in < _fwd_out)
        else:
            _span = _chain_block(_lines, "input")
            _j4 = next((i for i in range(_span[0], _span[1])
                        if "jump knock_v4" in _lines[i]), None)
            _iin = next((i for i in range(_span[0], _span[1])
                         if 'iifname "wg0" accept comment "wg-vpn-input"'
                         in _lines[i]), None)
            _idir = next((i for i in range(_span[0], _span[1])
                          if 'udp dport 51820 accept comment "wg-vpn"'
                          in _lines[i]), None)
            if _mode == "direct":
                check("云主机 direct：input 链在 jump knock_v4 前直放 WG 端口",
                      _idir is not None and _j4 is not None and _idir < _j4
                      and 'udp dport 51820 accept comment "wg-vpn"' in _out)
            else:
                check("云主机 knock_required：不注入 WG 端口直放行",
                      'udp dport 51820 accept comment "wg-vpn"' not in _out)
            check("云主机 %s：input 链放行 wg 接口且不建额外 NAT 表" % _mode,
                  _iin is not None and _j4 is not None and _iin < _j4
                  and "wg-vpn-nat" not in _out
                  and "table ip nat" not in _out
                  and "table inet ghost_fw {" in _out)
        if not _nft_bin or not _unshare:
            skip("%s/%s 真 nft 加载" % (_plat, _mode),
                 "缺少 nft 或 unshare（可用 NFT_BIN 指定）")
        else:
            _tf = os.path.join(APP_TD, "wg-%s-%s.nft" % (_plat, _mode))
            with open(_tf, "w", encoding="utf-8") as f:
                f.write(_out)
            _pr = subprocess.run(
                [_unshare, "-Urn", "--", _nft_bin, "-f", _tf],
                capture_output=True, text=True, timeout=120)
            check("%s/%s 带 WireGuard 规则在隔离 netns 用真 nft 加载 rc=0"
                  % (_plat, _mode),
                  _pr.returncode == 0 and "wg-vpn" in _out,
                  "rc=%s stderr=%s" % (
                      _pr.returncode, (_pr.stderr or "").strip()[:240]))

# WG direct 模式停机隐身输出链（SPA 关闭时也要注入；knock_required 不注入）
for _plat in ("openwrt", "linux_server"):
    _oif = "oifname $WAN_IF" if _plat == "openwrt" else 'oifname != "lo"'
    _wd = dict(_vars(_plat), WG_ENABLED="true", WG_IFACE="wg0",
               WG_PORT="51820", WG_SUBNET="10.66.0.0/24",
               WG_ACCESS_MODE="direct")
    _wdir = template_engine.generate_rules(_wd, {})
    check("%s WG direct + SPA 关闭时注入单条 output_spa_stealth" % _plat,
          _wdir.count("chain output_spa_stealth {") == 1
          and ('%s icmp type destination-unreachable icmp code port-unreachable '
               'drop comment "spa-stealth-v4"' % _oif) in _wdir
          and ('%s icmpv6 type destination-unreachable icmpv6 code '
               'port-unreachable drop comment "spa-stealth-v6"' % _oif) in _wdir,
          "count=%s" % _wdir.count("chain output_spa_stealth {"))
    _wknr = template_engine.generate_rules(
        dict(_wd, WG_ACCESS_MODE="knock_required"), {})
    check("%s WG knock_required + SPA 关闭时不注入 output_spa_stealth" % _plat,
          "output_spa_stealth" not in _wknr)
    _wbothr = template_engine.generate_rules(
        dict(_wd, SPA_ENABLED="true", SPA_PORT="62201"), {})
    check("%s SPA + WG direct 同时开启只注入一条 output_spa_stealth" % _plat,
          _wbothr.count("chain output_spa_stealth {") == 1
          and 'comment "spa-fwknop-v4"' in _wbothr
          and 'comment "wg-vpn' in _wbothr)


# ══════════════════════════════════════════════════════════════════════
sec("7. /api/wg/* 端到端（鉴权、保存、设备、状态、配置、删除）")

# 假 wg / ip 可执行文件，走真实 subprocess 路径
_FAKE_STATE = os.path.join(APP_TD, "fake-state")
os.makedirs(_FAKE_STATE, exist_ok=True)
_FAKE_DUMP = os.path.join(APP_TD, "wg-dump.txt")
_FAKE_BIN = os.path.join(APP_TD, "fakebin")
os.makedirs(_FAKE_BIN, exist_ok=True)

_wg_script = "#!" + sys.executable + """
import base64, hashlib, os, sys
state = os.environ.get("FAKE_WG_STATE", "/tmp")
counter_file = os.path.join(state, "counter")
def next_counter():
    n = 0
    try:
        with open(counter_file) as f:
            n = int((f.read().strip() or "0"))
    except Exception:
        n = 0
    n += 1
    with open(counter_file, "w") as f:
        f.write(str(n))
    return n
def key(label):
    return base64.b64encode(hashlib.sha256(label.encode()).digest()).decode()
args = sys.argv[1:]
if not args:
    sys.exit(1)
cmd = args[0]
if cmd == "genkey":
    print(key("priv-%d" % next_counter()))
elif cmd == "genpsk":
    print(key("psk-%d" % next_counter()))
elif cmd == "pubkey":
    priv = sys.stdin.read().strip()
    print(key("pub-%s" % priv))
elif cmd == "setconf":
    sys.exit(0)
elif cmd == "show":
    if len(args) >= 3 and args[2] == "dump":
        dump_path = os.environ.get("FAKE_WG_DUMP", "")
        if dump_path and os.path.exists(dump_path):
            sys.stdout.write(open(dump_path).read())
            sys.exit(0)
        ifaces_file = os.path.join(state, "ifaces")
        ifaces = open(ifaces_file).read().split() if os.path.exists(ifaces_file) else []
        if args[1] not in ifaces:
            sys.stderr.write("Unable to access interface: No such device\\n")
            sys.exit(1)
        print("IFACE_PRIVATE_KEY\\tIFACE_PUBLIC_KEY\\t51820\\toff")
        sys.exit(0)
sys.exit(0)
"""
_ip_script = "#!" + sys.executable + """
import os, sys
state = os.environ.get("FAKE_WG_STATE", "/tmp")
ifaces_file = os.path.join(state, "ifaces")
def read():
    try:
        return set(open(ifaces_file).read().split())
    except Exception:
        return set()
def write(s):
    with open(ifaces_file, "w") as f:
        f.write(" ".join(sorted(s)))
args = sys.argv[1:]
if len(args) >= 4 and args[0] == "link" and args[1] == "show" and args[2] == "dev":
    if args[3] in read():
        sys.exit(0)
    sys.stderr.write("Device does not exist\\n")
    sys.exit(1)
if len(args) >= 5 and args[0] == "link" and args[1] == "add" and args[2] == "dev":
    s = read()
    s.add(args[3])
    write(s)
    sys.exit(0)
if len(args) >= 4 and args[0] == "link" and args[1] == "del" and args[2] == "dev":
    s = read()
    s.discard(args[3])
    write(s)
    sys.exit(0)
sys.exit(0)
"""
for _name, _body in (("wg", _wg_script), ("ip", _ip_script)):
    _bp = os.path.join(_FAKE_BIN, _name)
    with open(_bp, "w", encoding="utf-8") as f:
        f.write(_body)
    os.chmod(_bp, 0o755)
_old_path = os.environ.get("PATH", "")
os.environ["PATH"] = _FAKE_BIN + os.pathsep + _old_path
os.environ["FAKE_WG_STATE"] = _FAKE_STATE
os.environ["FAKE_WG_DUMP"] = _FAKE_DUMP

# 重置 API 环境
for _clean_p in (WG_SECRET, _FAKE_DUMP):
    try:
        os.unlink(_clean_p)
    except FileNotFoundError:
        pass
for _clean_p in (os.path.join(_FAKE_STATE, "ifaces"),
                 os.path.join(_FAKE_STATE, "counter")):
    try:
        os.unlink(_clean_p)
    except FileNotFoundError:
        pass
try:
    os.unlink(ALIYUN_CFG)
except FileNotFoundError:
    pass
_set_cfg(API_BASE_CFG)

client = panel.app.test_client()
LOOP_ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
LOOP_HDR = {"Host": "127.0.0.1:5443"}
with client.session_transaction(base_url="https://127.0.0.1:5443") as _sess:
    _sess["authenticated"] = True
    _sess["username"] = "admin"
    _sess["auth_epoch"] = panel._current_token_epoch()
    _sess["last_active"] = time.time()

_anon = panel.app.test_client()
_anon_calls = [
    ("get", "/api/wg/config"),
    ("post", "/api/wg/config", {"enabled": False}),
    ("get", "/api/wg/status"),
    ("post", "/api/wg/peers", {"name": "x"}),
    ("put", "/api/wg/peers/x", {"name": "y"}),
    ("delete", "/api/wg/peers/x"),
    ("get", "/api/wg/peers/x/config"),
]
_anon_ok = True
for _item in _anon_calls:
    _m, _url = _item[0], _item[1]
    _kw = {"headers": LOOP_HDR, "environ_base": LOOP_ENV}
    if len(_item) > 2:
        _kw["json"] = _item[2]
    _rr = getattr(_anon, _m)(_url, **_kw)
    if _rr.status_code != 401:
        _anon_ok = False
        print("    anon %s %s -> %s" % (_m, _url, _rr.status_code))
check("7 个 /api/wg/* 未登录访问全部返回 401", _anon_ok)

# 建议 endpoint：阿里云优先，其次通用 DDNS
with open(ALIYUN_CFG, "w", encoding="utf-8") as _f:
    json.dump({"domain": "example.com",
               "records": [{"rr": "home", "type": "A"}]}, _f)
_orig_parse_ddns = panel._parse_ddns_config
panel._parse_ddns_config = lambda: [{
    "name": "s1", "enabled": True,
    "main_domain": "ddns.net", "sub_domain": "wg", "domain": "wg.ddns.net",
}]
try:
    _sug1 = panel._wg_suggested_endpoint({}, 51820)
    os.unlink(ALIYUN_CFG)
    _sug2 = panel._wg_suggested_endpoint({}, 51820)
finally:
    panel._parse_ddns_config = _orig_parse_ddns
check("suggested_endpoint 优先阿里云 DDNS 域名，其次通用 DDNS 域名",
      _sug1 == "home.example.com:51820" and _sug2 == "wg.ddns.net:51820",
      "ali=%r ddns=%r" % (_sug1, _sug2))

_r = client.get("/api/wg/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
_rb = _r.get_data(as_text=True)
check("GET /api/wg/config 返回 200 + 脱敏配置 + env/runtime/suggested_endpoint",
      _r.status_code == 200 and _d.get("enabled") is False
      and _d.get("port") == 51820 and isinstance(_d.get("env"), dict)
      and isinstance(_d.get("runtime"), dict)
      and "suggested_endpoint" in _d and _d.get("keys_set") is False
      and "private_key" not in _rb,
      "status=%s" % _r.status_code)

_r = client.post("/api/wg/config",
                 json={"enabled": True, "port": 5443,
                       "address": "10.66.0.1/24"},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/wg/config 拒绝保留端口 5443",
      _r.status_code == 400
      and (_r.get_json() or {}).get("code") == "WG_INVALID",
      "status=%s" % _r.status_code)

_r = client.post("/api/wg/config",
                 json={"enabled": True, "interface": "wg0", "port": 51820,
                       "address": "10.66.0.1/24",
                       "endpoint": "vpn.example.com", "mtu": 1420,
                       "dns": "1.1.1.1", "access_mode": "direct",
                       "allow_panel": True},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
_rb = _r.get_data(as_text=True)
check("POST /api/wg/config 保存并应用：自动生成密钥、落盘 0600、白名单更新",
      _r.status_code == 200 and _d.get("enabled") is True
      and _d.get("keys_set") is True and _d.get("applied") is True
      and _d.get("warning") == "" and "private_key" not in _rb
      and os.path.exists(WG_SECRET)
      and stat.S_IMODE(os.stat(WG_SECRET).st_mode) == 0o600,
      "status=%s body=%s" % (_r.status_code, _rb[:200]))
with open(WG_SECRET, encoding="utf-8") as _f:
    _sec_disk = json.load(_f)
with open(APP_CFG, encoding="utf-8") as _f:
    _cfg_disk = json.load(_f)
check("服务端私钥只落 0600 密钥文件，不写 config.json",
      bool(_sec_disk.get("server_private_key"))
      and bool(_sec_disk.get("server_public_key"))
      and "server_private_key" not in json.dumps(
          _cfg_disk.get("wg_vpn", {})))
_srv_priv = _sec_disk["server_private_key"]
check("fake ip 已创建 wg0 接口（apply_interface 生效）",
      "wg0" in open(os.path.join(_FAKE_STATE, "ifaces")).read().split())
check("服务端启用 + allow_panel 时面板允许网段含 WG 网段",
      ipaddress.ip_network("10.66.0.0/24")
      in panel._panel_allowed_networks())

# 新增两台设备：顺序分配 .2 / .3，返回配置与二维码
_r = client.post("/api/wg/peers", json={"name": "", "allowed_mode": "lan"},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/wg/peers 拒绝空设备名",
      _r.status_code == 400
      and (_r.get_json() or {}).get("code") == "WG_INVALID")
_r = client.post("/api/wg/peers",
                 json={"name": "phone", "allowed_mode": "lan"},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
_p1 = _d.get("peer") or {}
_p1_conf = _d.get("client_conf", "")
check("POST /api/wg/peers 生成设备、分配 10.66.0.2/32、返回 conf + SVG + data URI",
      _r.status_code == 200 and _p1.get("name") == "phone"
      and _p1.get("address") == "10.66.0.2/32"
      and bool(_p1.get("public_key")) and _p1.get("allowed_mode") == "lan"
      and "PrivateKey = " in _p1_conf
      and "Address = 10.66.0.2/32" in _p1_conf
      and "Endpoint = vpn.example.com:51820" in _p1_conf
      and "AllowedIPs = 10.66.0.0/24, 192.168.1.0/24" in _p1_conf
      and _d.get("qr_svg", "").startswith(
          '<svg xmlns="http://www.w3.org/2000/svg"')
      and _d.get("qr_data_uri", "").startswith(
          "data:image/svg+xml;base64,")
      and base64.b64decode(_d["qr_data_uri"].split(",", 1)[1]).decode("utf-8")
      == _d["qr_svg"]
      and "private_key" not in _p1,
      "status=%s warning=%s" % (_r.status_code, _d.get("warning")))
_p1_id = _p1.get("id")
_p1_svg = _d.get("qr_svg", "")
_p1_uri = _d.get("qr_data_uri", "")

_r = client.post("/api/wg/peers",
                 json={"name": "tablet", "allowed_mode": "lan"},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d2 = (_r.get_json() or {}).get("data") or {}
_p2 = _d2.get("peer") or {}
check("第二台设备顺序分配 10.66.0.3/32",
      _r.status_code == 200 and _p2.get("address") == "10.66.0.3/32",
      "address=%r" % _p2.get("address"))
_p2_id = _p2.get("id")

with open(WG_SECRET, encoding="utf-8") as _f:
    _sec_disk = json.load(_f)
check("设备私钥/PSK 写入 0600 密钥文件且密钥仍为 0600",
      _p1_id in _sec_disk.get("peers", {})
      and bool(_sec_disk["peers"][_p1_id].get("private_key"))
      and bool(_sec_disk["peers"][_p1_id].get("preshared_key"))
      and stat.S_IMODE(os.stat(WG_SECRET).st_mode) == 0o600)

_r = client.get("/api/wg/peers/%s/config" % _p1_id,
                headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("GET /api/wg/peers/<id>/config 返回同样的配置与二维码",
      _r.status_code == 200
      and _d.get("client_conf") == _p1_conf
      and _d.get("qr_svg") == _p1_svg
      and _d.get("qr_data_uri") == _p1_uri
      and (_d.get("peer") or {}).get("id") == _p1_id,
      "status=%s" % _r.status_code)
_r = client.get("/api/wg/peers/no-such-peer/config",
                headers=LOOP_HDR, environ_base=LOOP_ENV)
check("GET 不存在设备的配置返回 404",
      _r.status_code == 404
      and (_r.get_json() or {}).get("code") == "WG_PEER_NOT_FOUND")

# POST config 保留已有设备
_server_priv_before = _srv_priv
_r = client.post("/api/wg/config",
                 json={"enabled": True, "interface": "wg0", "port": 51820,
                       "address": "10.66.0.1/24",
                       "endpoint": "vpn2.example.com", "mtu": 1420,
                       "dns": "", "access_mode": "knock_required",
                       "allow_panel": True},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("POST /api/wg/config 保留已有设备且不重新生成服务端密钥",
      _r.status_code == 200 and len(_d.get("peers") or []) == 2
      and _d.get("access_mode") == "knock_required",
      "peers=%d" % len(_d.get("peers") or []))
with open(WG_SECRET, encoding="utf-8") as _f:
    _sec_disk = json.load(_f)
check("再次保存配置复用已有服务端私钥",
      _sec_disk.get("server_private_key") == _server_priv_before)

# 新增 iphone 后修改服务端端口：apply_interface 收到的配置必须保留该设备
_r = client.post("/api/wg/peers",
                 json={"name": "iphone", "allowed_mode": "lan"},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
_iphone = _d.get("peer") or {}
_iphone_id = _iphone.get("id")
_captured_apply = {}
_orig_apply_iface2 = wg_vpn.apply_interface
def _capture_apply_iface(wg_cfg, secrets, runner=None):
    _captured_apply["cfg"] = wg_cfg
    _captured_apply["secrets"] = secrets
    return _orig_apply_iface2(wg_cfg, secrets, runner=runner)
wg_vpn.apply_interface = _capture_apply_iface
try:
    _r = client.post("/api/wg/config",
                     json={"enabled": True, "interface": "wg0", "port": 37980,
                           "address": "10.66.0.1/24",
                           "endpoint": "vpn2.example.com", "mtu": 1420,
                           "dns": "", "access_mode": "direct",
                           "allow_panel": True},
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
finally:
    wg_vpn.apply_interface = _orig_apply_iface2
_d = (_r.get_json() or {}).get("data") or {}
_cap = _captured_apply.get("cfg") or {}
_cap_peers = {p.get("id"): p for p in (_cap.get("peers") or [])
              if isinstance(p, dict)}
_cap_ip = _cap_peers.get(_iphone_id) or {}
_cap_conf = wg_vpn.build_server_wg_conf(
    _cap, _captured_apply.get("secrets") or {})
check("POST /api/wg/config 改端口后 apply_interface 收到的配置完整保留已有设备",
      _r.status_code == 200 and _cap.get("port") == 37980
      and _cap_ip.get("public_key") == _iphone.get("public_key")
      and _cap_ip.get("address") == _iphone.get("address")
      and _cap_ip.get("enabled") is True
      and "[Peer]" in _cap_conf
      and ("PublicKey = %s" % _iphone.get("public_key")) in _cap_conf,
      "cfg_peers=%d port=%r" % (len(_cap_peers), _cap.get("port")))
_r = client.delete("/api/wg/peers/%s" % _iphone_id,
                   headers=LOOP_HDR, environ_base=LOOP_ENV)
check("清理临时 iphone 设备成功", _r.status_code == 200)

# PUT 更新设备
_r = client.put("/api/wg/peers/%s" % _p1_id,
                json={"enabled": "yes"},
                headers=LOOP_HDR, environ_base=LOOP_ENV)
check("PUT 拒绝非布尔 enabled", _r.status_code == 400
      and (_r.get_json() or {}).get("code") == "WG_INVALID")
_r = client.put("/api/wg/peers/%s" % _p1_id,
                json={"name": "laptop", "allowed_mode": "all",
                      "enabled": False},
                headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("PUT /api/wg/peers/<id> 更新 name/allowed_mode/enabled 并热更新",
      _r.status_code == 200 and _d.get("peer", {}).get("name") == "laptop"
      and _d.get("peer", {}).get("allowed_mode") == "all"
      and _d.get("peer", {}).get("enabled") is False
      and _d.get("applied") is True,
      "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:160]))
_r = client.get("/api/wg/peers/%s/config" % _p1_id,
                headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("更新为 all 模式后客户端配置 AllowedIPs 变为 0.0.0.0/0, ::/0",
      _r.status_code == 200
      and "AllowedIPs = 0.0.0.0/0, ::/0" in _d.get("client_conf", ""))
_r = client.put("/api/wg/peers/no-such-peer", json={"name": "x"},
                headers=LOOP_HDR, environ_base=LOOP_ENV)
check("PUT 不存在设备返回 404", _r.status_code == 404)

# GET status：在线判定与字段
_r = client.get("/api/wg/status", headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("GET /api/wg/status 启用且无握手时 running=True、在线 0",
      _r.status_code == 200 and _d.get("running") is True
      and _d.get("enabled") is True and _d.get("online_count") == 0
      and _d.get("peer_count") == 2,
      "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:200]))
_hs = int(time.time()) - 60
with open(_FAKE_DUMP, "w", encoding="utf-8") as _f:
    _f.write("IFACE_PRIVATE_KEY\tIFACE_PUBLIC_KEY\t51820\toff\n")
    _f.write("%s\t(none)\t203.0.113.9:12345\t10.66.0.2/32\t%d\t111\t222\t25\n"
             % (_p1.get("public_key"), _hs))
_r = client.get("/api/wg/status", headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
_pp = [p for p in (_d.get("peers") or []) if p.get("id") == _p1_id]
_rb = _r.get_data(as_text=True)
check("GET /api/wg/status 解析在线设备（握手<=180s）、流量/端点与计数",
      _r.status_code == 200 and _d.get("online_count") == 1
      and len(_pp) == 1 and _pp[0].get("online") is True
      and _pp[0].get("rx_bytes") == 111 and _pp[0].get("tx_bytes") == 222
      and _pp[0].get("endpoint") == "203.0.113.9:12345"
      and _pp[0].get("last_handshake") == _hs
      and isinstance(_pp[0].get("last_handshake_ago"), int)
      and "IFACE_PRIVATE_KEY" not in _rb,
      "online=%s peers=%r" % (_d.get("online_count"), _pp[:1]))

# DELETE 两台设备
_r = client.delete("/api/wg/peers/%s" % _p1_id,
                   headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("DELETE /api/wg/peers/<id> 删除设备并清除密钥",
      _r.status_code == 200 and _d.get("removed") == _p1_id
      and _d.get("secret_cleared") is True)
with open(APP_CFG, encoding="utf-8") as _f:
    _cfg_disk = json.load(_f)
with open(WG_SECRET, encoding="utf-8") as _f:
    _sec_disk = json.load(_f)
check("删除后 config 与密钥文件中均已移除该设备",
      _p1_id not in [p.get("id") for p in
                     _cfg_disk.get("wg_vpn", {}).get("peers", [])]
      and _p1_id not in _sec_disk.get("peers", {}))
_r = client.delete("/api/wg/peers/%s" % _p1_id,
                   headers=LOOP_HDR, environ_base=LOOP_ENV)
check("重复 DELETE 返回 404", _r.status_code == 404)
_r = client.delete("/api/wg/peers/%s" % _p2_id,
                   headers=LOOP_HDR, environ_base=LOOP_ENV)
check("删除第二台设备成功",
      _r.status_code == 200
      and (_r.get_json() or {}).get("data", {}).get("removed") == _p2_id)

# POST config 禁用：安全删除接口
_r = client.post("/api/wg/config",
                 json={"enabled": False, "interface": "wg0", "port": 51820,
                       "address": "10.66.0.1/24",
                       "endpoint": "vpn2.example.com", "mtu": 1420,
                       "dns": "", "access_mode": "direct",
                       "allow_panel": True},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("POST /api/wg/config enabled=false 应用并删除 wg0 接口",
      _r.status_code == 200 and _d.get("enabled") is False
      and _d.get("applied") is True
      and "wg0" not in open(os.path.join(_FAKE_STATE, "ifaces")).read().split())
_r = client.get("/api/wg/status", headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = (_r.get_json() or {}).get("data") or {}
check("GET /api/wg/status 禁用后 running=False",
      _r.status_code == 200 and _d.get("running") is False
      and _d.get("enabled") is False)

# 无 wg 工具时保存配置不崩且返回明确提示
_old_path2 = os.environ.get("PATH", "")
_empty_bin = os.path.join(APP_TD, "emptybin")
os.makedirs(_empty_bin, exist_ok=True)
os.environ["PATH"] = _empty_bin
try:
    _r = client.post("/api/wg/config",
                     json={"enabled": True, "interface": "wg0",
                           "port": 51820, "address": "10.66.0.1/24",
                           "endpoint": "vpn.example.com", "mtu": 1420,
                           "dns": "", "access_mode": "direct",
                           "allow_panel": True},
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
    _d = (_r.get_json() or {}).get("data") or {}
finally:
    os.environ["PATH"] = _old_path2
check("无 wg 工具时 POST /api/wg/config 仍保存成功并给出安装提示",
      _r.status_code == 200 and _d.get("enabled") is True
      and _d.get("applied") is False
      and ("缺少 WireGuard 工具" in _d.get("warning", "")
           or "apt install" in _d.get("warning", "")
           or "apk add" in _d.get("warning", "")),
      "status=%s warning=%r" % (_r.status_code, _d.get("warning")))


# ══════════════════════════════════════════════════════════════════════
sec("8. _wg_lan_cidr：客户端 AllowedIPs / 小火箭分流优先真实 LAN 网段")

with open(APP_CFG, encoding="utf-8") as _f:
    _saved_lan_cfg = _f.read()
_orig_auto_lan = panel._auto_detect_network
_lan_base_cfg = {
    "lan_subnet4": "192.168.4.0/24",
    "router_ip4": "192.168.1.1",
    "panel_allowed_nets": "127.0.0.1/32",
    "access_mode": "lan",
    "wg_vpn": dict(wg_vpn.DEFAULT_WG_CONFIG, enabled=False, port=51820,
                   address="10.66.0.1/24", endpoint="vpn.example.com",
                   mtu=1420, dns="", access_mode="direct",
                   allow_panel=True, peers=[]),
}
_lan_peer_id = None
try:
    _set_cfg(_lan_base_cfg)
    panel._auto_detect_network = lambda cfg=None: {
        "LAN_SUBNET4": "192.168.100.0/24"}
    _r = client.post("/api/wg/peers",
                     json={"name": "lan-phone", "allowed_mode": "lan"},
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
    _d = (_r.get_json() or {}).get("data") or {}
    _lp = _d.get("peer") or {}
    _lan_peer_id = _lp.get("id")
    _conf = _d.get("client_conf", "")
    _rules = _d.get("shadowrocket_rules", "")
    check("场景1 POST /api/wg/peers 客户端配置与小火箭规则用真实探测 LAN 网段",
          _r.status_code == 200
          and "AllowedIPs = 10.66.0.0/24, 192.168.100.0/24" in _conf
          and "192.168.4.0/24" not in _conf
          and "IP-CIDR,192.168.100.0/24,lan-phone,no-resolve" in _rules
          and "192.168.4.0/24" not in _rules,
          "status=%s conf=%r rules=%r" % (
              _r.status_code, _conf[-80:], _rules))
    _r2 = client.get("/api/wg/peers/%s/config" % _lan_peer_id,
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
    _d2 = (_r2.get_json() or {}).get("data") or {}
    _conf2 = _d2.get("client_conf", "")
    _rules2 = _d2.get("shadowrocket_rules", "")
    check("场景1 GET /api/wg/peers/<id>/config 同样用真实探测 LAN 网段",
          _r2.status_code == 200
          and "AllowedIPs = 10.66.0.0/24, 192.168.100.0/24" in _conf2
          and "192.168.4.0/24" not in _conf2
          and "IP-CIDR,192.168.100.0/24,lan-phone,no-resolve" in _rules2
          and "192.168.4.0/24" not in _rules2,
          "status=%s" % _r2.status_code)

    panel._auto_detect_network = lambda cfg=None: {}
    _c2 = panel._wg_lan_cidr(
        {"lan_subnet4": "192.168.4.0/24", "router_ip4": "192.168.100.1"})
    check("场景2 无探测结果时默认网段从 router_ip4 推导真实 /24",
          _c2 == "192.168.100.0/24", "got=%r" % _c2)
    _c3 = panel._wg_lan_cidr(
        {"lan_subnet4": "192.168.50.0/24", "router_ip4": "192.168.100.1"})
    check("场景3 显式配置的 lan_subnet4 优先保留并规范化",
          _c3 == "192.168.50.0/24", "got=%r" % _c3)
    _c4a = panel._wg_lan_cidr({"lan_subnet4": "", "router_ip4": ""})
    _c4b = panel._wg_lan_cidr(
        {"lan_subnet4": "not-a-cidr", "router_ip4": "999.1.1.1"})
    _c4c = panel._wg_lan_cidr({"lan_subnet4": "", "router_ip4": "8.8.8.8"})
    _c4d = panel._wg_lan_cidr({"lan_subnet4": "", "router_ip4": "127.0.0.1"})
    _c4e = panel._wg_lan_cidr(
        {"lan_subnet4": "192.168.4.0/24", "router_ip4": "192.168.4.1"})
    check("场景4 空/非法配置安全回落 192.168.1.0/24（同网段 router 不推导）",
          _c4a == "192.168.1.0/24" and _c4b == "192.168.1.0/24"
          and _c4c == "192.168.1.0/24" and _c4d == "192.168.1.0/24"
          and _c4e == "192.168.4.0/24",
          "a=%r b=%r c=%r d=%r e=%r" % (_c4a, _c4b, _c4c, _c4d, _c4e))
finally:
    if _lan_peer_id:
        _rd = client.delete("/api/wg/peers/%s" % _lan_peer_id,
                            headers=LOOP_HDR, environ_base=LOOP_ENV)
        if _rd.status_code != 200:
            print("    [WARN] 清理临时 lan-phone 设备失败: %s"
                  % _rd.status_code)
    panel._auto_detect_network = _orig_auto_lan
    with open(APP_CFG, "w", encoding="utf-8") as _f:
        _f.write(_saved_lan_cfg)
    _reset_nets_cache()


# ══════════════════════════════════════════════════════════════════════
print("\n" + "=" * 60)
print("合计: PASS %d / FAIL %d / SKIP %d" % (len(PASS), len(FAIL), len(SKIP)))
print("=" * 60)
if FAIL:
    print("失败项:")
    for _nm in FAIL:
        print("  - " + _nm)
sys.exit(1 if FAIL else 0)
