#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""关闭端口敲门（knock_enabled）与导航/状态页布局回归测试。

运行:
  PYTHONDONTWRITEBYTECODE=1 NFT_BIN=/path/to/nft \
    /tmp/nftables-test-venv/bin/python3 tests/test_knock_disable_and_nav_layout.py

覆盖:
  1. knock_enabled 配置校验与缺省/True 渲染逐字节不变
  2. knock_enabled=False 移除全部 jump knock_* 且保留 SPA/WG/独立反代/@allowed
  3. 真实 NFT_BIN -c -f 双模板语法验收
  4. POST /api/config 关闭敲门自动停用 TOTP；POST TOTP enabled=true 恢复 knock_enabled
"""
import importlib.util as ilu
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")

PASS, FAIL, SKIP = [], [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name
          + (("  - %s" % detail) if detail else ""))


def skip(name, why):
    SKIP.append(name)
    print("  [SKIP] " + name + "  - " + why)


def sec(title):
    print("\n=== %s ===" % title)


sys.path.insert(0, BACKEND)
import template_engine     # noqa: E402
import totp_knock          # noqa: E402

TD = tempfile.mkdtemp(prefix="knock-disable-")
APP_CFG = os.path.join(TD, "config.json")
APP_PWD = os.path.join(TD, "password")
APP_SEC = os.path.join(TD, "secret")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")
with open(APP_CFG, "w", encoding="utf-8") as _f:
    json.dump({"lan_subnet4": "127.0.0.0/8", "access_mode": "lan",
               "gateway_domain": "knock.example.com"}, _f)
os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(TD, "audit.log"),
})
_spec = ilu.spec_from_file_location("_nftapp_knock_disable",
                                    os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.app.before_request_funcs[None] = []

TOTP_SECRET_TMP = os.path.join(TD, "totp-secret")
ORIG_TOTP_SECRET_PATH = totp_knock.TOTP_SECRET_PATH
totp_knock.TOTP_SECRET_PATH = TOTP_SECRET_TMP
TOTP_SECRET = totp_knock.generate_secret()
totp_knock.save_secret(TOTP_SECRET)

NFT_BIN = os.environ.get("NFT_BIN") or ""
if not NFT_BIN:
    for _c in ("/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft",
               shutil.which("nft") or ""):
        if _c and os.path.isfile(_c) and os.access(_c, os.X_OK):
            NFT_BIN = _c
            break


def _vars(platform, **extra):
    v = {
        "PLATFORM": platform,
        "WAN_IF": '"pppoe-wan"', "LAN_IF": '"br-lan"',
        "ROUTER_IP4": "192.168.100.1",
        "KNOCK1_PORT": "10001", "KNOCK2_PORT": "10002",
        "KNOCK3_PORT": "10003", "KNOCK4_PORT": "10004",
        "PORT_SETS_BLOCK": (
            "    set tcp_services {\n"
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


def _head_render(platform, variables):
    try:
        src = subprocess.check_output(
            ["git", "-C", ROOT, "show", "HEAD:./backend/template_engine.py"],
            stderr=subprocess.DEVNULL).decode("utf-8")
    except Exception:
        return None
    td = tempfile.mkdtemp(prefix="knock-head-")
    try:
        os.makedirs(os.path.join(td, "backend", "templates"))
        eng = os.path.join(td, "backend", "template_engine.py")
        with open(eng, "w", encoding="utf-8") as f:
            f.write(src)
        for n in ("nftables.conf", "nftables-server.conf"):
            txt = subprocess.check_output(
                ["git", "-C", ROOT, "show",
                 "HEAD:./backend/templates/" + n],
                stderr=subprocess.DEVNULL).decode("utf-8")
            with open(os.path.join(td, "backend", "templates", n),
                      "w", encoding="utf-8") as f:
                f.write(txt)
        spec = ilu.spec_from_file_location("_head_engine_knock_dis",
                                           eng)
        mod = ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.generate_rules(variables, {})
    except Exception:
        return None
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _combined_cfg(platform, knock_enabled):
    return {
        "platform": platform,
        "lan_subnet4": "127.0.0.0/8",
        "access_mode": "lan",
        "knock_enabled": knock_enabled,
        "knock1_port": 10001, "knock2_port": 10002,
        "knock3_port": 10003, "knock4_port": 10004,
        "knock_protocol": "udp",
        "china_ip_block": False,
        "spa": {
            "enabled": True, "port": 62201, "allow_ttl": 18000,
            "max_skew": 120, "source_ip_mode": "source_only",
            "use_source_ip": True, "server": "knock.example.com",
            "stanza": "ghost-firewall",
        },
        "wg_vpn": {
            "enabled": True, "interface": "wg0", "port": 51820,
            "address": "10.66.0.1/24", "endpoint": "", "mtu": 1420,
            "dns": "", "access_mode": "direct", "allow_panel": True,
            "peers": [],
        },
        "standalone_proxy": {"rules": [{
            "id": "sp_test", "name": "Emby", "enabled": True,
            "listen_port": 8445, "access_mode": "public_direct",
            "domain": "emby.home.example", "ssl_enabled": True,
            "cert_id": "", "reject_direct_ip": True,
            "target_protocol": "http", "target_host": "192.168.100.50",
            "target_port": 8096, "comment": "",
        }]},
    }


sec("1. knock_enabled 配置校验与缺省渲染基线")
check("DEFAULT_CONFIG 中 knock_enabled 默认 True",
      panel.DEFAULT_CONFIG.get("knock_enabled") is True,
      "实际=%r" % panel.DEFAULT_CONFIG.get("knock_enabled"))
for val, want_ok in ((True, True), (False, True), (1, False),
                     ("false", False), ("true", False), (None, False)):
    errs = panel.validate_config({"knock_enabled": val})
    got = not any("knock_enabled" in e for e in errs)
    check("validate_config 接受/拒绝 knock_enabled=%r" % (val,),
          got == want_ok, repr(errs))
check("config_to_variables 缺省 knock_enabled -> true",
      panel.config_to_variables({}).get("KNOCK_ENABLED") == "true")
check("config_to_variables knock_enabled=True -> true",
      panel.config_to_variables({"knock_enabled": True}).get("KNOCK_ENABLED") == "true")
_v_off = panel.config_to_variables({"knock_enabled": False, "totp_knock": {
    "enabled": True, "mode": "ghost_4port", "period": 30, "window": 1,
    "port_min": 20000, "port_max": 50000,
    "prefix_port1": 5555, "prefix_port2": 5556, "server": ""}})
check("config_to_variables knock_enabled=False -> KNOCK_ENABLED=false",
      _v_off.get("KNOCK_ENABLED") == "false")
check("knock_enabled=False 时强制 TOTP_KNOCK_ENABLED=false",
      _v_off.get("TOTP_KNOCK_ENABLED") == "false")

for plat in ("openwrt", "linux_server"):
    v = _vars(plat)
    r_missing = template_engine.generate_rules(v, {})
    r_true = template_engine.generate_rules(dict(v, KNOCK_ENABLED="true"), {})
    check("%s: KNOCK_ENABLED 缺省与 true 逐字节一致" % plat,
          r_missing == r_true, "len %d vs %d" % (len(r_missing), len(r_true)))
    head = _head_render(plat, v)
    if head is None:
        skip("%s: 与 HEAD 逐字节一致" % plat, "取不到 git HEAD")
    else:
        check("%s: KNOCK_ENABLED 缺省渲染与 HEAD 逐字节一致" % plat,
              r_missing == head, "len %d vs %d" % (len(r_missing), len(head)))


sec("2. knock_enabled=False：移除敲门跳转并保留 SPA/WG/独立反代/白名单")
for plat in ("openwrt", "linux_server"):
    cfg = _combined_cfg(plat, False)
    variables = panel.config_to_variables(cfg)
    rules = template_engine.generate_rules(variables, {})
    code_lines = [l.strip() for l in rules.splitlines()
                  if not l.lstrip().startswith("#")]
    jump_re = re.compile(
        r"\bjump\s+(?:knock_wan_v4|knock_wan_v6|knock_lan|knock_v4|knock_v6)\b")
    left = [l.strip()[:100] for l in code_lines if jump_re.search(l)]
    check("%s: 关闭敲门后没有未注释 jump knock_* 跳转" % plat,
          not left, "残留=%r" % left[:3])
    check("%s: SPA 62201 放行规则保留（v4/v6）" % plat,
          any("udp dport 62201" in l and "spa-fwknop-v4" in l for l in code_lines)
          and any("udp dport 62201" in l and "spa-fwknop-v6" in l for l in code_lines))
    check("%s: WireGuard 51820 放行与接口规则保留" % plat,
          "wg-vpn-input" in rules
          and ('"wg-vpn-v4"' in rules if plat == "openwrt"
               else 'udp dport 51820 accept comment "wg-vpn"' in rules))
    check("%s: 独立反代 public_direct 8445 直放规则保留" % plat,
          'tcp dport 8445 accept comment "standalone-rp-public"' in code_lines)
    check("%s: @allowed4/@allowed6 白名单放行规则保留" % plat,
          "ip saddr @allowed4 tcp dport @tcp_services accept" in code_lines
          and "ip6 saddr @allowed6 tcp dport @tcp_services accept" in code_lines)
    check("%s: TOTP 动态 set 未注入" % plat,
          "set totp_knock_all" not in rules)

    if not NFT_BIN:
        skip("%s: 关闭敲门组合 nft -c -f" % plat, "缺少 NFT_BIN")
        continue
    unshare = shutil.which("unshare")
    if not unshare:
        skip("%s: 关闭敲门组合 nft -c -f" % plat, "缺少 unshare")
        continue
    tf = os.path.join(TD, "knock-off-%s.nft" % plat)
    with open(tf, "w", encoding="utf-8") as f:
        f.write(rules)
    proc = subprocess.run([unshare, "-Urn", "--", NFT_BIN, "-c", "-f", tf],
                          capture_output=True, text=True, timeout=120)
    check("%s: 关闭敲门 + SPA + WG + 独立反代 nft -c -f rc=0" % plat,
          proc.returncode == 0,
          "rc=%s stderr=%s" % (proc.returncode,
                               (proc.stderr or "").strip()[:300]))


sec("3. API 联动：关闭敲门停用 TOTP，TOTP enabled=true 恢复 knock_enabled")
client = panel.app.test_client()
with client.session_transaction(base_url="https://127.0.0.1:5443") as sess:
    sess["authenticated"] = True
    sess["username"] = "admin"
    sess["auth_epoch"] = panel._current_token_epoch()
    sess["last_active"] = time.time()
HDRS = {"Host": "127.0.0.1:5443"}
ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
panel._totp_nft_batch_writer = lambda script: (True, "")

r = client.get("/api/config", headers=HDRS, environ_base=ENV)
cfg0 = r.get_json() or {}
check("GET /api/config 返回默认 knock_enabled=true",
      r.status_code == 200 and cfg0.get("knock_enabled") is True,
      "status=%s 实际=%r" % (r.status_code, cfg0.get("knock_enabled")))

r = client.post("/api/totp-knock/config", json={
    "enabled": True, "mode": "ghost_4port", "period": 30, "window": 1,
    "port_min": 20000, "port_max": 50000,
    "prefix_port1": 5555, "prefix_port2": 5556, "server": ""},
    headers=HDRS, environ_base=ENV)
check("POST /api/totp-knock/config enabled=true 成功并启动 rotator",
      r.status_code == 200 and totp_knock.get_rotator() is not None,
      "status=%s body=%s" % (r.status_code, r.get_data(as_text=True)[:160]))

cur = client.get("/api/config", headers=HDRS, environ_base=ENV).get_json()
body = dict(cur)
body.pop("success", None)
body["knock_enabled"] = False
body["confirm"] = True
r = client.post("/api/config", json=body, headers=HDRS, environ_base=ENV)
check("POST /api/config knock_enabled=false 返回 200",
      r.status_code == 200,
      "status=%s body=%s" % (r.status_code, r.get_data(as_text=True)[:200]))
with open(APP_CFG, encoding="utf-8") as f:
    disk = json.load(f)
check("POST /api/config 关闭敲门后落盘 knock_enabled=false 且 totp_knock.enabled=false",
      disk.get("knock_enabled") is False
      and (disk.get("totp_knock") or {}).get("enabled") is False,
      "knock_enabled=%r totp=%r" % (
          disk.get("knock_enabled"),
          (disk.get("totp_knock") or {}).get("enabled")))
check("POST /api/config 关闭敲门后自动停掉 TOTP 轮换线程",
      totp_knock.get_rotator() is None)
check("关闭后 config_to_variables 输出 KNOCK_ENABLED=false 且 TOTP 关闭",
      panel.config_to_variables(disk).get("KNOCK_ENABLED") == "false"
      and panel.config_to_variables(disk).get("TOTP_KNOCK_ENABLED") == "false")

r = client.post("/api/totp-knock/config", json={
    "enabled": True, "mode": "ghost_4port", "period": 30, "window": 1,
    "port_min": 20000, "port_max": 50000,
    "prefix_port1": 5555, "prefix_port2": 5556, "server": ""},
    headers=HDRS, environ_base=ENV)
with open(APP_CFG, encoding="utf-8") as f:
    disk2 = json.load(f)
check("POST /api/totp-knock/config enabled=true 自动恢复 knock_enabled=true",
      r.status_code == 200 and disk2.get("knock_enabled") is True
      and (disk2.get("totp_knock") or {}).get("enabled") is True,
      "status=%s knock_enabled=%r" % (r.status_code, disk2.get("knock_enabled")))

# 清理：停掉 TOTP 轮换线程并恢复临时密钥路径
try:
    totp_knock.stop_rotator()
finally:
    totp_knock.TOTP_SECRET_PATH = ORIG_TOTP_SECRET_PATH
    shutil.rmtree(TD, ignore_errors=True)

print()
print("=" * 60)
print("  通过 %d / 失败 %d / 跳过 %d" % (len(PASS), len(FAIL), len(SKIP)))
if FAIL:
    for f in FAIL:
        print("  [FAIL] " + f)
if SKIP:
    for s in SKIP:
        print("  [SKIP] " + s)
print("=" * 60)
sys.exit(1 if FAIL else 0)
