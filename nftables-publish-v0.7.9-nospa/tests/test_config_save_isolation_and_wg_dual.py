#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""配置保存隔离 + X-Config-Rev 自动同步 + WireGuard 双导出测试。

运行: PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
        tests/test_config_save_isolation_and_wg_dual.py
"""
import copy
import importlib.util as ilu
import json
import os
import shutil
import sys
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name
          + (("  -- %s" % detail) if detail else ""))


def sec(title):
    print("\n=== %s ===" % title)


TD = tempfile.mkdtemp(prefix="cfg-iso-")
CFG_PATH = os.path.join(TD, "config.json")
PWD_PATH = os.path.join(TD, "password")
SEC_PATH = os.path.join(TD, "secret")
for _p in (PWD_PATH, SEC_PATH):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")

os.environ.update({
    "AUTH_CONFIG_PATH": CFG_PATH,
    "AUTH_PASSWORD_FILE": PWD_PATH,
    "AUTH_SECRET_FILE": SEC_PATH,
    "AUTH_RATELIMIT_FILE": os.path.join(TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(TD, "audit.log"),
    "NFTWEB_WG_SECRET_FILE": os.path.join(TD, "wg-secrets.json"),
    "NFTWEB_SPA_SECRET_FILE": os.path.join(TD, "spa-secret"),
    "NFTWEB_SPA_REPLAY_FILE": os.path.join(TD, "spa-replay.json"),
    "NFTWEB_SMTP_SECRET_FILE": os.path.join(TD, "smtp-secret"),
    "NFTWEB_WEBHOOK_SECRET_FILE": os.path.join(TD, "webhook-secret"),
    "NFTWEB_CONFIG_FILE": CFG_PATH,
    "NFTABLES_WEB_ALIYUN_CONFIG": os.path.join(TD, "aliyun.json"),
})
sys.path.insert(0, BACKEND)

import wg_vpn  # noqa: E402

_spec = ilu.spec_from_file_location("_nftapp_cfgiso", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = CFG_PATH

# 关闭真实系统副作用
panel._luci_actual_state = lambda: False
panel._apply_luci_toggle = lambda enabled: (True, "ok")
panel._gateway_port_alive = lambda port=None, config=None: True
panel._deploy_standalone_proxy_nginx = lambda config=None: (True, "")
panel._apply_ruleset = lambda config=None: (True, "")


def base_config():
    cfg = dict(getattr(panel, "DEFAULT_CONFIG", {}))
    cfg.update({
        "lan_subnet4": "192.168.100.0/24",
        "panel_allowed_nets": "127.0.0.1/32",
        "trusted_ip4": "192.168.100.1",
        "access_mode": "lan",
        "luci_enabled": False,
        "reverse_proxy": {
            "settings": {"default_cert_id": "cert_001", "tls_min_version": "TLSv1.2"},
            "certificates": [{
                "id": "cert_001",
                "domain": "home.example",
                "source": "manual",
                "cert_path": "/etc/nginx/ssl/home.example/fullchain.pem",
                "key_path": "/etc/nginx/ssl/home.example/privkey.pem",
                "wildcard": True,
            }],
            "rules": [],
        },
        "standalone_proxy": {"rules": []},
    })
    return cfg


def write_config(obj):
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)


def read_disk():
    with open(CFG_PATH, encoding="utf-8") as f:
        return json.load(f)


write_config(base_config())
client = panel.app.test_client()
ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
HDR = {"Host": "127.0.0.1:5443"}
with client.session_transaction(base_url="https://127.0.0.1:5443") as sess:
    sess["authenticated"] = True
    sess["username"] = "admin"
    sess["auth_epoch"] = panel._current_token_epoch()
    sess["last_active"] = time.time()


def post(path, payload):
    return client.post(path, json=payload, headers=HDR, environ_base=ENV)


def current_rev():
    return panel._config_rev(panel.load_config())


def full_snapshot(rev=None):
    cfg = copy.deepcopy(panel.load_config())
    cfg["config_rev"] = rev if rev is not None else current_rev()
    return cfg


# ══════════════════════════════════════════════════════════════════════
sec("1. 独立写接口自动回传 X-Config-Rev，拿该 rev 保存主配置不报 409")

_orig_detect = wg_vpn.detect_wg_env
wg_vpn.detect_wg_env = lambda config=None, which=None: {
    "ready": False, "install_hint": "test"}
try:
    rb = client.post("/api/wg/config", json={
        "enabled": False, "interface": "wg0", "port": 51820,
        "address": "10.66.0.1/24", "endpoint": "vpn.example.com",
        "mtu": 1420, "dns": "1.1.1.1", "access_mode": "direct",
    }, headers=HDR, environ_base=ENV)
finally:
    wg_vpn.detect_wg_env = _orig_detect
check("WG /api/wg/config 保存成功", rb.status_code == 200,
      "status=%s" % rb.status_code)

standalone_rule = {
    "name": "Emby",
    "enabled": True,
    "listen_port": 8445,
    "domain": "emby.home.example",
    "ssl_enabled": True,
    "cert_id": "",
    "reject_direct_ip": True,
    "access_mode": "public_direct",
    "target_protocol": "http",
    "target_host": "192.168.100.50",
    "target_port": 8096,
    "websocket": True,
    "client_max_body_size": "100m",
    "comment": "",
}
endpoints = [
    ("SPA", "/api/spa/config", {"enabled": False, "port": 62202,
                                "server": "203.0.113.1"}),
    ("TOTP", "/api/totp-knock/config", {"enabled": False}),
    ("敲门通知", "/api/knock-notify/config", {"enabled": False}),
    ("独立反代", "/api/standalone-proxy/rules", standalone_rule),
]
for label, path, payload in endpoints:
    r = post(path, payload)
    rev = r.headers.get("X-Config-Rev", "")
    ok = (r.status_code == 200 and bool(rev)
          and rev == current_rev())
    check("%s 写接口响应头带最新 X-Config-Rev" % label, ok,
          "status=%s rev=%r now=%r" % (r.status_code, rev, current_rev()))
    r2 = post("/api/config", full_snapshot(rev))
    check("%s 之后用响应头 rev 保存 /api/config 成功（不 409）" % label,
          r2.status_code == 200 and bool(r2.headers.get("X-Config-Rev")),
          "status=%s body=%s" % (r2.status_code,
                                 r2.get_data(as_text=True)[:160]))

# WG 接口单独补一次（该接口没有进入上面的端点表，单独验证响应头）
r_wg = client.post("/api/wg/config", json={
    "enabled": False, "interface": "wg0", "port": 51820,
    "address": "10.66.0.1/24", "endpoint": "vpn.example.com:51821",
    "mtu": 1420, "dns": "1.1.1.1", "access_mode": "direct",
}, headers=HDR, environ_base=ENV)
wg_rev = r_wg.headers.get("X-Config-Rev", "")
check("WG 写接口响应头带最新 X-Config-Rev",
      r_wg.status_code == 200 and wg_rev and wg_rev == current_rev(),
      "status=%s rev=%r" % (r_wg.status_code, wg_rev))
r_after_wg = post("/api/config", full_snapshot(wg_rev))
check("WG 之后用响应头 rev 保存 /api/config 成功（不 409）",
      r_after_wg.status_code == 200,
      "status=%s body=%s" % (r_after_wg.status_code,
                             r_after_wg.get_data(as_text=True)[:160]))

# ══════════════════════════════════════════════════════════════════════
sec("2. 旧 rev / 缺 rev 仍严格 409 拦截")

cur = current_rev()
r_stale = post("/api/config", full_snapshot("stale-rev-value"))
check("旧 config_rev 返回 409 CONFIG_STALE",
      r_stale.status_code == 409
      and (r_stale.get_json() or {}).get("code") == "CONFIG_STALE",
      "status=%s body=%s" % (r_stale.status_code,
                             r_stale.get_data(as_text=True)[:160]))
snap = full_snapshot()
snap.pop("config_rev", None)
r_missing = post("/api/config", snap)
check("缺 config_rev 返回 409 CONFIG_REV_REQUIRED",
      r_missing.status_code == 409
      and (r_missing.get_json() or {}).get("code") == "CONFIG_REV_REQUIRED",
      "status=%s body=%s" % (r_missing.status_code,
                             r_missing.get_data(as_text=True)[:160]))
check("被 409 拒绝的响应不带 X-Config-Rev",
      not r_stale.headers.get("X-Config-Rev")
      and not r_missing.headers.get("X-Config-Rev"))

# ══════════════════════════════════════════════════════════════════════
sec("3. POST /api/config 与 preview-changes 剔除 SPA/WG/敲门通知专属字段")

# 先通过独立接口保存当前值
r_spa = post("/api/spa/config", {"enabled": False, "port": 62203,
                                 "server": "203.0.113.2"})
r_kn = post("/api/knock-notify/config", {"enabled": False})
r_wg2 = client.post("/api/wg/config", json={
    "enabled": False, "interface": "wg0", "port": 51820,
    "address": "10.66.0.1/24", "endpoint": "vpn.example.com",
    "mtu": 1420, "dns": "1.1.1.1", "access_mode": "direct",
}, headers=HDR, environ_base=ENV)
check("独立模块保存前置成功",
      r_spa.status_code == 200 and r_kn.status_code == 200
      and r_wg2.status_code == 200)
disk_before = read_disk()
spa_before = copy.deepcopy(disk_before.get("spa"))
wg_before = copy.deepcopy(disk_before.get("wg_vpn"))
kn_before = copy.deepcopy(disk_before.get("knock_notify"))

stale_snapshot = full_snapshot()
stale_snapshot["spa"] = {"enabled": True, "port": 62201, "server": "198.51.100.9"}
stale_snapshot["wg_vpn"] = {"enabled": True, "port": 51820,
                            "endpoint": "evil.example.com", "peers": []}
stale_snapshot["wg"] = {"enabled": True}
stale_snapshot["knock_notify"] = {"enabled": True, "webhook_enabled": True}
stale_snapshot["wan_if"] = "eth-test"
r_iso = post("/api/config", stale_snapshot)
disk_after = read_disk()
data_iso = (r_iso.get_json() or {}).get("data") or {}
check("POST /api/config 成功且业务字段已保存",
      r_iso.status_code == 200
      and disk_after.get("wan_if") == "eth-test",
      "status=%s" % r_iso.status_code)
check("旧快照里的 spa 不覆盖已保存的 SPA 配置",
      disk_after.get("spa") == spa_before,
      "disk=%r before=%r" % (disk_after.get("spa"), spa_before))
check("旧快照里的 wg_vpn/wg 不覆盖已保存的 WireGuard 配置",
      disk_after.get("wg_vpn") == wg_before and "wg" not in disk_after,
      "disk=%r" % (disk_after.get("wg_vpn"),))
check("旧快照里的 knock_notify 不覆盖已保存的敲门通知配置",
      disk_after.get("knock_notify") == kn_before,
      "disk=%r before=%r" % (disk_after.get("knock_notify"), kn_before))
check("响应 data 如实返回三类被忽略字段",
      data_iso.get("ignored_spa_fields") == ["spa"]
      and data_iso.get("ignored_wg_fields") == ["wg", "wg_vpn"]
      and data_iso.get("ignored_knock_notify_fields") == ["knock_notify"],
      "spa=%r wg=%r kn=%r" % (data_iso.get("ignored_spa_fields"),
                             data_iso.get("ignored_wg_fields"),
                             data_iso.get("ignored_knock_notify_fields")))

# preview-changes 用 spy 截获实际参与规则的配置
captured = []
_orig_build_rules = panel.build_rules


def _spy_build_rules(cfg):
    captured.append(copy.deepcopy(cfg))
    return ""


panel.build_rules = _spy_build_rules
try:
    preview = post("/api/rules/preview-changes", {"proposed": {
        "spa": {"enabled": True, "port": 62201},
        "wg_vpn": {"enabled": True, "endpoint": "evil.example.com"},
        "wg": {"enabled": True},
        "knock_notify": {"enabled": True},
        "wan_if": "eth-preview",
    }})
finally:
    panel.build_rules = _orig_build_rules
check("preview-changes 成功",
      preview.status_code == 200 and len(captured) == 1,
      "status=%s" % preview.status_code)
if captured:
    seen = captured[0]
    check("preview-changes 不把旧 spa/wg_vpn/knock_notify 纳入预览配置",
          seen.get("spa") == spa_before
          and seen.get("wg_vpn") == wg_before
          and seen.get("knock_notify") == kn_before
          and seen.get("wan_if") == "eth-preview",
          "spa=%r wg=%r kn=%r" % (seen.get("spa"), seen.get("wg_vpn"),
                                  seen.get("knock_notify")))

# ══════════════════════════════════════════════════════════════════════
sec("4. Shadowrocket wg:// URI 与参数对照")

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
_WG_CFG = wg_vpn.validate_wg_config({
    "enabled": True, "interface": "wg0", "port": 51820,
    "address": "10.66.0.1/24", "endpoint": "vpn.example.com",
    "mtu": 1420, "dns": "1.1.1.1, 2606:4700:4700::1111",
    "access_mode": "direct", "allow_panel": True,
    "peers": [_peer1, _peer2],
})

uri = wg_vpn.build_shadowrocket_uri(_WG_CFG, _peer1, _KEYS)
sp = urlsplit(uri)
qs = parse_qs(sp.query)
check("IPv4/域名生成 wg://host:port?...#name",
      uri.startswith("wg://vpn.example.com:51820?")
      and unquote(sp.fragment) == "phone",
      uri[:120])
check("URI 参数完整：公钥/私钥/PSK/ip/mtu/keepalive/dns/udp",
      qs.get("publicKey") == ["SERVERPUBKEY-1"]
      and qs.get("privateKey") == ["PEER1PRIV-1"]
      and qs.get("presharedKey") == ["PSK-1"]
      and qs.get("ip") == ["10.66.0.2"]
      and qs.get("mtu") == ["1420"]
      and qs.get("keepalive") == ["25"]
      and qs.get("dns") == ["1.1.1.1, 2606:4700:4700::1111"]
      and qs.get("udp") == ["1"],
      sp.query[:200])

_fields = wg_vpn.build_shadowrocket_fields(_WG_CFG, _peer1, _KEYS)
check("build_shadowrocket_fields 返回完整明文对照字段",
      _fields == {
          "name": "phone", "server": "vpn.example.com", "port": 51820,
          "private_key": "PEER1PRIV-1", "public_key": "SERVERPUBKEY-1",
          "preshared_key": "PSK-1", "ip": "10.66.0.2", "mtu": 1420,
          "dns": "1.1.1.1, 2606:4700:4700::1111", "keepalive": 25,
      },
      json.dumps(_fields, ensure_ascii=False))

_keys_nopsk = copy.deepcopy(_KEYS)
_keys_nopsk["peers"]["p1"].pop("preshared_key", None)
_uri_nopsk = wg_vpn.build_shadowrocket_uri(_WG_CFG, _peer1, _keys_nopsk)
_qs_nopsk = parse_qs(urlsplit(_uri_nopsk).query, keep_blank_values=True)
check("无 PSK 时不输出 presharedKey 参数",
      "presharedKey" not in _qs_nopsk
      and "presharedKey=" not in _uri_nopsk
      and _fields.get("preshared_key") == "PSK-1")
check("build_shadowrocket_fields 无 PSK 时为空串",
      wg_vpn.build_shadowrocket_fields(
          _WG_CFG, _peer1, _keys_nopsk).get("preshared_key") == "")

_cfg_nodns = dict(_WG_CFG, dns="")
_uri_nodns = wg_vpn.build_shadowrocket_uri(_cfg_nodns, _peer1, _KEYS)
check("无 DNS 时不输出 dns 参数",
      "dns" not in parse_qs(urlsplit(_uri_nodns).query))

_special = copy.deepcopy(_KEYS)
_special["server_public_key"] = "pub+key/with=chars=="
_special["peers"]["p1"] = {"private_key": "priv+key/with=chars==",
                           "preshared_key": "psk+key/with=chars=="}
_uri_special = wg_vpn.build_shadowrocket_uri(_WG_CFG, _peer1, _special)
_qs_special = parse_qs(urlsplit(_uri_special).query)
check("特殊字符 + / = 经 URL 编码且可无损解码",
      "%2B" in _uri_special and "%2F" in _uri_special
      and "%3D" in _uri_special
      and _qs_special.get("publicKey") == ["pub+key/with=chars=="]
      and _qs_special.get("privateKey") == ["priv+key/with=chars=="]
      and _qs_special.get("presharedKey") == ["psk+key/with=chars=="])

_cfg_v6 = dict(_WG_CFG, endpoint="2001:db8::1")
_uri_v6 = wg_vpn.build_shadowrocket_uri(_cfg_v6, _peer1, _KEYS)
check("IPv6 Endpoint 使用 [host]:port",
      _uri_v6.startswith("wg://[2001:db8::1]:51820?"),
      _uri_v6[:80])

_cfg_ep_port = dict(_WG_CFG, endpoint="vpn.example.com:12345")
_uri_ep_port = wg_vpn.build_shadowrocket_uri(_cfg_ep_port, _peer1, _KEYS)
check("Endpoint 自带端口时优先使用该端口",
      _uri_ep_port.startswith("wg://vpn.example.com:12345?"))

_cn_peer = dict(_peer1, name="我的 手机")
_uri_cn = wg_vpn.build_shadowrocket_uri(_WG_CFG, _cn_peer, _KEYS)
check("节点名做 URL 片段编码",
      unquote(urlsplit(_uri_cn).fragment) == "我的 手机"
      and "%" in urlsplit(_uri_cn).fragment)

# ══════════════════════════════════════════════════════════════════════
sec("5. Shadowrocket 分流规则")

_rules_lan = wg_vpn.build_shadowrocket_rules(
    _WG_CFG, _peer1, lan_cidr="192.168.1.0/24")
check("lan 模式输出 WG 网段与 LAN 网段两条规则",
      _rules_lan.splitlines() == [
          "IP-CIDR,10.66.0.0/24,phone,no-resolve",
          "IP-CIDR,192.168.1.0/24,phone,no-resolve",
      ], repr(_rules_lan))
check("lan 模式支持自定义 lan_cidr",
      "IP-CIDR,192.168.100.0/24,phone,no-resolve"
      in wg_vpn.build_shadowrocket_rules(_WG_CFG, _peer1,
                                         lan_cidr="192.168.100.0/24"))
_rules_all = wg_vpn.build_shadowrocket_rules(_WG_CFG, _peer2)
check("all 模式给出全局模式说明与 FINAL 节点名",
      "全局代理模式" in _rules_all and "FINAL,laptop" in _rules_all,
      repr(_rules_all))
_bad_rules = False
try:
    wg_vpn.build_shadowrocket_rules(
        _WG_CFG, {"id": "p1", "name": "x", "allowed_mode": "bogus"})
except wg_vpn.WgError:
    _bad_rules = True
check("非法 allowed_mode 抛 WgError", _bad_rules)

# ══════════════════════════════════════════════════════════════════════
sec("6. /api/wg/peers/<id>/config 双导出与 no-store")

cfg_wg = base_config()
cfg_wg["wg_vpn"] = _WG_CFG
write_config(cfg_wg)
wg_vpn.save_wg_secrets(_KEYS)

r_qr = client.get("/api/wg/peers/p1/config", headers=HDR, environ_base=ENV)
d_qr = (r_qr.get_json() or {}).get("data") or {}
rb = r_qr.get_data(as_text=True)
check("接口返回标准 WireGuard 与 Shadowrocket 双导出字段",
      r_qr.status_code == 200
      and isinstance(d_qr.get("client_conf"), str)
      and d_qr.get("qr_data_uri", "").startswith("data:image/svg+xml")
      and d_qr.get("shadowrocket_uri", "").startswith("wg://")
      and d_qr.get("shadowrocket_qr_data_uri", "").startswith("data:image/svg+xml")
      and "IP-CIDR,10.66.0.0/24,phone,no-resolve" in d_qr.get("shadowrocket_rules", "")
      and (d_qr.get("shadowrocket_fields") or {}).get("private_key") == "PEER1PRIV-1",
      "status=%s keys=%s" % (r_qr.status_code, sorted(d_qr.keys())))
check("Shadowrocket 二维码与 WireGuard 二维码不同源",
      d_qr.get("shadowrocket_qr_data_uri")
      and d_qr.get("shadowrocket_qr_data_uri") != d_qr.get("qr_data_uri"))
check("响应带 Cache-Control: no-store 且不泄露服务端私钥",
      r_qr.headers.get("Cache-Control") == "no-store"
      and "SERVERPRIVKEY-1" not in rb)

# POST /api/wg/peers 也带双导出字段
_orig_kp, _orig_psk = wg_vpn.generate_keypair, wg_vpn.generate_psk
wg_vpn.generate_keypair = lambda runner=None: {
    "private_key": "NEWPRIV+KEY/==", "public_key": "NEWPUB+KEY/=="}
wg_vpn.generate_psk = lambda runner=None: "NEWPSK+KEY/=="
_orig_detect = wg_vpn.detect_wg_env
wg_vpn.detect_wg_env = lambda config=None, which=None: {
    "ready": False, "install_hint": "test"}
try:
    r_new = client.post("/api/wg/peers", json={"name": "tablet",
                                               "allowed_mode": "lan"},
                        headers=HDR, environ_base=ENV)
finally:
    wg_vpn.generate_keypair = _orig_kp
    wg_vpn.generate_psk = _orig_psk
    wg_vpn.detect_wg_env = _orig_detect
d_new = (r_new.get_json() or {}).get("data") or {}
new_uri = d_new.get("shadowrocket_uri", "")
new_qs = parse_qs(urlsplit(new_uri).query)
check("POST /api/wg/peers 返回 Shadowrocket 链接/二维码/规则/字段",
      r_new.status_code == 200
      and new_uri.startswith("wg://vpn.example.com:51820?")
      and new_qs.get("privateKey") == ["NEWPRIV+KEY/=="]
      and new_qs.get("presharedKey") == ["NEWPSK+KEY/=="]
      and d_new.get("shadowrocket_qr_data_uri", "").startswith("data:image/svg+xml")
      and "IP-CIDR,10.66.0.0/24,tablet,no-resolve" in d_new.get("shadowrocket_rules", "")
      and (d_new.get("shadowrocket_fields") or {}).get("name") == "tablet",
      "status=%s body=%s" % (r_new.status_code, r_new.get_data(as_text=True)[:200]))

# ══════════════════════════════════════════════════════════════════════
shutil.rmtree(TD, ignore_errors=True)
print("\n" + "=" * 66)
print(" 合计: PASS=%d  FAIL=%d" % (len(PASS), len(FAIL)))
if FAIL:
    print(" 失败项:")
    for f in FAIL:
        print("   - " + f)
    sys.exit(1)
print(" 全部通过")
print("=" * 66)
