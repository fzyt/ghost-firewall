#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""方案 A：官方 .fwknoprc 完整导出 + TOTP 动态端口敲门。

运行:
  PYTHONDONTWRITEBYTECODE=1 NFT_BIN=/path/to/nft \
    /tmp/nftables-test-venv/bin/python3 tests/test_totp_knock_and_fwknoprc.py

覆盖：
  1. totp_knock 纯标准库派生 / 密钥文件 / 配置校验 / 轮换线程 / 客户端导出
  2. 模板引擎默认关闭逐字节不变 + 开启后 5 个 set 注入 + 真 nft 四组合语法
  3. 真隔离 netns 动态敲门全链路（过期窗口、当前窗口、原子刷新、容忍窗口、错序）
  4. 官方 .fwknoprc 导出接口 + 真官方 fwknop 2.6.11 零手改实测
  5. TOTP API 与 SPA 导出 API 的认证、no-store、脱敏与独占字段保护

本测试不碰任何真机，全部在临时目录 / 隔离 netns 中完成。
"""
import base64
import importlib.util as ilu
import json
import os
import re
import shutil
import socket
import stat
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
import template_engine    # noqa: E402
import totp_knock         # noqa: E402
import spa_fwknop         # noqa: E402
import qr_svg             # noqa: E402

TD = tempfile.mkdtemp(prefix="totp-fwk-")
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
_spec = ilu.spec_from_file_location("_nftapp_totp_fwk", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.app.before_request_funcs[None] = []

SPA_SECRET_TMP = os.path.join(TD, "spa-secret")
TOTP_SECRET_TMP = os.path.join(TD, "totp-secret")
ORIG_TOTP_SECRET_PATH = totp_knock.TOTP_SECRET_PATH
spa_fwknop.SPA_SECRET_PATH = SPA_SECRET_TMP
totp_knock.TOTP_SECRET_PATH = TOTP_SECRET_TMP


def _detect_bin(env_name, known, name):
    cands = []
    if os.environ.get(env_name):
        cands.append(os.environ[env_name])
    cands.append(known)
    w = shutil.which(name)
    if w:
        cands.append(w)
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return ""


def _nft_bin():
    return _detect_bin(
        "NFT_BIN",
        "/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft",
        "nft")


def _fwknop_bin():
    return _detect_bin(
        "FWKNOP_BIN",
        "/home/kirito/.orca/bots/bot/tmp/fwknopdl/root/usr/bin/fwknop",
        "fwknop")


def _fwknop_env(home_dir):
    env = dict(os.environ)
    binp = _fwknop_bin()
    lib_dir = os.environ.get("FWKNOP_LIB_DIR")
    if not lib_dir and binp:
        cand = os.path.normpath(os.path.join(
            os.path.dirname(binp), "..", "lib", "x86_64-linux-gnu"))
        if os.path.isdir(cand):
            lib_dir = cand
    if lib_dir:
        old = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = lib_dir + ((":" + old) if old else "")
    os.makedirs(home_dir, exist_ok=True)
    env["HOME"] = home_dir
    return env


def _wait_until(fn, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.05)
    return False


class FakeNft:
    def __init__(self):
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        return True, ""


# ── 1. totp_knock 模块单元测试 ─────────────────────────────────────────

sec("1. totp_knock 密钥、端口派生与配置校验")

secret = totp_knock.generate_secret()
check("generate_secret 返回 32 位无填充 Base32",
      len(secret) == 32 and re.fullmatch(r"[A-Z2-7]{32}", secret) is not None,
      secret)
check("validate_secret 接受标准 Base32",
      totp_knock.validate_secret(secret) == secret)

for bad in ("", "abc", "A" * 24, "1" * 32, "A" * 15 + "=", 123, None):
    raised = False
    try:
        totp_knock.validate_secret(bad)
    except totp_knock.TotpKnockError:
        raised = True
    check("validate_secret 拒绝非法输入 %r" % (bad,), raised)

p1 = totp_knock.derive_ports(secret, 12345)
p2 = totp_knock.derive_ports(secret, 12345)
check("derive_ports 确定性一致", p1 == p2)
check("derive_ports 返回 4 个互异整数且在 [20000,50000]",
      len(p1) == 4 and len(set(p1)) == 4
      and all(isinstance(x, int) and 20000 <= x <= 50000 for x in p1),
      repr(p1))
all_a = set()
all_b = set()
for st in range(1000, 1050):
    ps = totp_knock.derive_ports(secret, st)
    check_ok = len(ps) == 4 and len(set(ps)) == 4
    if not check_ok:
        break
    all_a.update(ps)
for st in range(1000, 1050):
    all_b.update(totp_knock.derive_ports(secret, st))
check("derive_ports 多步无重复且稳定", all_a == all_b and len(all_a) > 100)

wrong = totp_knock.derive_ports(secret, 12345, 1024, 5000)
check("derive_ports 支持自定义范围",
      all(1024 <= x <= 5000 for x in wrong))

ws = totp_knock.window_port_sets(secret, now=3000.0, period=30, window=1,
                                 port_min=20000, port_max=50000)
check("window_port_sets step=100 remaining=30",
      ws["step"] == 100 and ws["remaining"] == 30, repr(ws))
check("window_port_sets current_ports 4 个互异",
      len(ws["current_ports"]) == 4 and len(set(ws["current_ports"])) == 4)
want_steps = [totp_knock.derive_ports(secret, s) for s in (99, 100, 101)]
check("window_port_sets k1..k4 为窗口内对应端口集合",
      ws["k1"] == sorted({p[0] for p in want_steps})
      and ws["k2"] == sorted({p[1] for p in want_steps})
      and ws["k3"] == sorted({p[2] for p in want_steps})
      and ws["k4"] == sorted({p[3] for p in want_steps}))
check("window_port_sets all 为并集",
      ws["all"] == sorted(set().union(*[set(p) for p in want_steps])))

for period in (30, 60, 120):
    w = totp_knock.window_port_sets(secret, now=123.0, period=period, window=0)
    check("window_port_sets period=%d 可计算" % period,
          w["step"] == int(123.0 // period))
for bad_period in (15, 45, 0, True, "30"):
    raised = False
    try:
        totp_knock.window_port_sets(secret, now=1.0, period=bad_period, window=1)
    except totp_knock.TotpKnockError:
        raised = True
    check("window_port_sets 拒绝非法 period %r" % (bad_period,), raised)
for bad_window in (3, -1, True, "1"):
    raised = False
    try:
        totp_knock.window_port_sets(secret, now=1.0, period=30, window=bad_window)
    except totp_knock.TotpKnockError:
        raised = True
    check("window_port_sets 拒绝非法 window %r" % (bad_window,), raised)

# ── DrayTek / iOS PortKnock（RFC 6238）黄金向量与模式测试 ──
GOLD_SECRET = "JBSWY3DPEHPK3PXP"
GOLD_STEP = 59921952
GOLD_CODE = totp_knock.rfc6238_totp_code(GOLD_SECRET, GOLD_STEP)
check("RFC6238 黄金向量 secret=JBSWY3DPEHPK3PXP step=59921952 -> 553056",
      GOLD_CODE == "553056", GOLD_CODE)
gold_ports = totp_knock.derive_draytek_ports(
    GOLD_SECRET, GOLD_STEP, 5555, 5556)
check("derive_draytek_ports 黄金向量 -> (5555, 5556, 1553, 2056)",
      gold_ports == (5555, 5556, 1553, 2056), repr(gold_ports))
dws = totp_knock.window_port_sets(
    GOLD_SECRET, now=GOLD_STEP * 30 + 5.0, period=60, window=1,
    mode="draytek_totp", prefix_port1=5555, prefix_port2=5556)
want_k3 = sorted({totp_knock.derive_draytek_ports(
    GOLD_SECRET, s, 5555, 5556)[2] for s in (GOLD_STEP - 1, GOLD_STEP, GOLD_STEP + 1)})
want_k4 = sorted({totp_knock.derive_draytek_ports(
    GOLD_SECRET, s, 5555, 5556)[3] for s in (GOLD_STEP - 1, GOLD_STEP, GOLD_STEP + 1)})
check("draytek window_port_sets 固定 30 秒步长与黄金 4 端口序列",
      dws["step"] == GOLD_STEP and dws["remaining"] == 25
      and tuple(dws["current_ports"]) == (5555, 5556, 1553, 2056)
      and dws["totp_code_6"] == "553056", repr(dws))
check("draytek window_port_sets k1/k2 固定前置端口、k3/k4 为窗口动态集合",
      dws["k1"] == [5555] and dws["k2"] == [5556]
      and dws["k3"] == want_k3 and dws["k4"] == want_k4
      and 5555 in dws["all"] and 5556 in dws["all"]
      and set(dws["k3"] + dws["k4"]).issubset(set(dws["all"])))
otp_uri_gold = totp_knock.build_otpauth_uri(GOLD_SECRET)
check("build_otpauth_uri 生成标准 otpauth:// URI",
      otp_uri_gold == ("otpauth://totp/GhostFirewall?secret=JBSWY3DPEHPK3PXP"
                       "&issuer=GhostFirewall&algorithm=SHA1&digits=6&period=30"),
      otp_uri_gold)
conf_dt = totp_knock.validate_totp_knock_config(
    {"enabled": False, "mode": "draytek_totp", "period": 60,
     "prefix_port1": 5555, "prefix_port2": 5556},
    {"gateway_port": 8443, "auth_api_port": 8444,
     "spa": {"port": 62201}}, require_secret=False)
check("draytek 配置校验通过且周期强制固定 30 秒",
      conf_dt["mode"] == "draytek_totp" and conf_dt["period"] == 30
      and conf_dt["prefix_port1"] == 5555
      and conf_dt["prefix_port2"] == 5556)
for label, raw_cfg, main_cfg in (
        ("mode 非法", {"mode": "other"}, None),
        ("prefix 落在动态区间 1553",
         {"mode": "draytek_totp", "prefix_port1": 1553}, None),
        ("prefix 落在动态区间上界 2999",
         {"mode": "draytek_totp", "prefix_port2": 2999}, None),
        ("prefix 低于 1024",
         {"mode": "draytek_totp", "prefix_port1": 1023}, None),
        ("两前置端口相同",
         {"mode": "draytek_totp", "prefix_port1": 5555,
          "prefix_port2": 5555}, None),
        ("前置端口与 5443 冲突",
         {"mode": "draytek_totp", "prefix_port1": 5443}, None),
        ("前置端口与 gateway_port 冲突",
         {"mode": "draytek_totp", "prefix_port1": 5555},
         {"gateway_port": 5555}),
        ("前置端口与 auth_api_port 冲突",
         {"mode": "draytek_totp", "prefix_port2": 5556},
         {"auth_api_port": 5556}),
        ("前置端口与 spa.port 冲突",
         {"mode": "draytek_totp", "prefix_port1": 5555},
         {"spa": {"port": 5555}}),
):
    raised = False
    try:
        totp_knock.validate_totp_knock_config(
            raw_cfg, main_cfg, require_secret=False)
    except totp_knock.TotpKnockError:
        raised = True
    check("draytek 配置校验拒绝 %s" % label, raised)
dt_script = totp_knock.build_client_script_python(
    {"enabled": False, "mode": "draytek_totp",
     "prefix_port1": 5555, "prefix_port2": 5556,
     "server": "203.0.113.1"}, secret, knock_protocol="udp")
check("draytek 客户端脚本按 RFC6238 + TCP SYN 生成",
      "rfc6238_code" in dt_script
      and "PREFIX_PORT1 = 5555" in dt_script
      and "PREFIX_PORT2 = 5556" in dt_script
      and "connect_ex" in dt_script
      and "SOCK_STREAM" in dt_script
      and "SOCK_DGRAM" not in dt_script)
dt_client_path = os.path.join(TD, "draytek_client_test.py")
with open(dt_client_path, "w", encoding="utf-8") as f:
    f.write(dt_script)
dt_step = 56000000
p_dt_cli = subprocess.run(
    [sys.executable, dt_client_path, "--now", str(dt_step * 30 + 5)],
    capture_output=True, text=True, timeout=20)
want_dt_cli = totp_knock.derive_draytek_ports(secret, dt_step, 5555, 5556)
check("draytek 客户端脚本 --now 输出与黄金算法一致",
      p_dt_cli.returncode == 0
      and p_dt_cli.stdout.strip() == "ports: %d %d %d %d" % want_dt_cli,
      "rc=%s out=%r err=%s" % (
          p_dt_cli.returncode, p_dt_cli.stdout, p_dt_cli.stderr[:120]))

# 密钥文件 0600
sp = os.path.join(TD, "test-totp-secret")
totp_knock.save_secret(secret, sp)
check("save_secret 落盘 0600",
      stat.S_IMODE(os.stat(sp).st_mode) == 0o600)
check("load_secret 读回一致", totp_knock.load_secret(sp) == secret)
check("load_secret 文件不存在返回空串",
      totp_knock.load_secret(os.path.join(TD, "no-such-secret")) == "")

# 配置校验
conf_default = totp_knock.validate_totp_knock_config(
    {"enabled": False, "period": 30, "window": 1,
     "port_min": 20000, "port_max": 50000, "server": ""})
check("默认 TOTP 配置合法", conf_default["enabled"] is False
      and conf_default["period"] == 30 and conf_default["window"] == 1)
check("DEFAULT_TOTP_KNOCK_CONFIG 字段完整",
      totp_knock.DEFAULT_TOTP_KNOCK_CONFIG == {
          "enabled": False, "mode": "ghost_4port", "period": 30, "window": 1,
          "port_min": 20000, "port_max": 50000,
          "prefix_port1": 5555, "prefix_port2": 5556, "server": ""})
check("TOTP_SECRET_PATH 默认值正确",
      ORIG_TOTP_SECRET_PATH == "/etc/nftables/totp-knock-secret")

for name, bad_cfg in (
        ("period=45", {"period": 45}),
        ("window=3", {"window": 3}),
        ("port_min=True", {"port_min": True}),
        ("port_min=80", {"port_min": 80}),
        ("port_max=70000", {"port_max": 70000}),
        ("span<1000", {"port_min": 20000, "port_max": 20500}),
        ("server 换行", {"server": "a.example\n[b]"}),
        ("server 引号/空格", {"server": "a b"}),
        ("server 分号", {"server": "a;b"}),
        ("enabled 非布尔", {"enabled": "maybe"}),
):
    raised = False
    try:
        totp_knock.validate_totp_knock_config(bad_cfg, require_secret=False)
    except totp_knock.TotpKnockError:
        raised = True
    check("配置校验拒绝 %s" % name, raised)

for good_server in ("", "203.0.113.10", "2001:db8::1", "knock.example.com"):
    ok = True
    try:
        totp_knock.validate_totp_knock_config(
            {"enabled": False, "server": good_server}, require_secret=False)
    except totp_knock.TotpKnockError:
        ok = False
    check("配置校验接受 server=%r" % good_server, ok)

raised = False
try:
    totp_knock.validate_totp_knock_config(
        {"enabled": True}, secret_path=os.path.join(TD, "missing-secret"))
except totp_knock.TotpKnockError as e:
    raised = "生成密钥" in str(e)
check("enabled=True 且未生成密钥时给出清晰错误", raised)

# nft 刷新脚本
sets = {"all": [20001, 20002], "k1": [20001], "k2": [20002],
        "k3": [20003], "k4": [20004]}
refresh_script = totp_knock.build_nft_refresh_script("inet fw4", sets)
check("build_nft_refresh_script 含 5 个 flush set",
      refresh_script.count("flush set inet fw4 totp_knock") == 5
      and refresh_script.count("add element inet fw4 totp_knock") == 5)
check("build_nft_refresh_script 5 个集合名齐全",
      all(("totp_knock%s" % s) in refresh_script
          for s in ("_all", "1", "2", "3", "4")))
for bad_table in ("inet other", "fw4; delete table inet fw4", ""):
    raised = False
    try:
        totp_knock.build_nft_refresh_script(bad_table, sets)
    except totp_knock.TotpKnockError:
        raised = True
    check("build_nft_refresh_script 拒绝表名 %r" % bad_table, raised)

# 客户端脚本独立执行与服务端一致
cli = totp_knock.build_client_script_python(
    conf_default, secret, knock_protocol="udp", server_override="203.0.113.1")
cli_path = os.path.join(TD, "totp_knock_client_test.py")
with open(cli_path, "w", encoding="utf-8") as f:
    f.write(cli)
os.chmod(cli_path, 0o755)
fixed_now = 123456.0
fixed_step = int(fixed_now // 30)
proc = subprocess.run([sys.executable, cli_path, "--now", str(fixed_now)],
                      capture_output=True, text=True, timeout=15)
cli_ports = []
if proc.returncode == 0:
    m = re.search(r"ports:\s+([0-9 ]+)", proc.stdout or "")
    if m:
        cli_ports = [int(x) for x in m.group(1).split()]
srv_ports = list(totp_knock.derive_ports(secret, fixed_step))
check("导出的纯 Python 客户端脚本可独立算出与服务端一致的 4 端口",
      proc.returncode == 0 and cli_ports == srv_ports,
      "rc=%s out=%s err=%s" % (proc.returncode, (proc.stdout or "")[:120],
                               (proc.stderr or "")[:120]))
check("客户端脚本零第三方依赖（只 import 标准库）",
      all(imp in ("argparse", "base64", "hashlib", "hmac",
                  "socket", "struct", "time")
          for imp in re.findall(r"^import\s+(\w+)", cli, re.M)))

uri = totp_knock.build_client_uri(conf_default, secret,
                                  knock_protocol="tcp",
                                  server_override="203.0.113.1")
check("build_client_uri 含 secret/period/server/proto",
      "totpknock://v1?" in uri and ("secret=" + secret) in uri
      and "period=30" in uri and "server=203.0.113.1" in uri
      and "proto=tcp" in uri)

# 轮换线程
rot_secret_path = os.path.join(TD, "rot-secret")
totp_knock.save_secret(secret, rot_secret_path)
old_global_secret = totp_knock.TOTP_SECRET_PATH
totp_knock.TOTP_SECRET_PATH = rot_secret_path
try:
    rot_conf = {"totp_knock": {"enabled": True, "period": 30, "window": 1,
                               "port_min": 20000, "port_max": 50000,
                               "server": "203.0.113.1"}}
    writes = []

    def fake_writer(script):
        writes.append(script)
        return True, ""

    rot = totp_knock.TotpKnockRotator(lambda: dict(rot_conf), fake_writer)
    rot.start()
    ok_ref = _wait_until(lambda: bool(writes), 3.0)
    st = rot.status()
    rot.stop()
    st_after = rot.status()
    check("TotpKnockRotator 启动后自动刷新一次",
          ok_ref and st_after["running"] is False
          and st["last_step"] is not None and st["last_refresh_ts"] > 0
          and st["last_error"] == "",
          "writes=%d status=%r after=%r" % (len(writes), st, st_after))
    check("TotpKnockRotator 刷新脚本为 5 set 单事务",
          bool(writes) and writes[0].count("flush set inet fw4 totp_knock") == 5)
    # refresh_now 同步失败记录 last_error
    writes.clear()
    good = totp_knock.TotpKnockRotator(lambda: dict(rot_conf), fake_writer)
    good.refresh_now()
    check("TotpKnockRotator.refresh_now 同步刷新",
          len(writes) == 1 and good.status()["last_step"] is not None)
    bad = totp_knock.TotpKnockRotator(
        lambda: dict(rot_conf), lambda script: (False, "nft failed"))
    bad.refresh_now()
    check("TotpKnockRotator 记录写入失败 last_error",
          bad.status()["last_error"] == "nft failed")
finally:
    totp_knock.TOTP_SECRET_PATH = old_global_secret


# ── 2. 模板引擎与真 nft 四组合语法 ───────────────────────────────────

sec("2. 模板渲染：默认逐字节一致 + TOTP 开启注入 5 个 set")


def knock_vars(platform, totp_vars=None, proto="udp", wan='"pppoe-wan"'):
    v = {
        "PLATFORM": platform,
        "WAN_IF": wan, "LAN_IF": '"br-lan"',
        "ROUTER_IP4": "192.168.100.1",
        "KNOCK1_PORT": "10001", "KNOCK2_PORT": "10002",
        "KNOCK3_PORT": "10003", "KNOCK4_PORT": "10004",
        "KNOCK_PROTOCOL": proto,
        "PORT_SETS_BLOCK": (
            "    set tcp_services {\n        type inet_service;\n"
            "        flags interval;\n        elements = { 443, 39000 }\n"
            "    }\n    set udp_services {\n        type inet_service;\n"
            "        flags interval;\n        elements = { 39000 }\n    }"),
        "CHINA_IP_BLOCK": "false",
        "SERVER_SSH_RULE_BLOCK": "",
        "ACCESS_MODE": "trusted",
        "DEPLOY_MODE": "openwrt",
        "TRUSTED_IP4": "", "TRUSTED_IP6": "",
    }
    if totp_vars:
        v.update(totp_vars)
    return v


def totp_vars_for(secret_b32, now, period=30, window=1,
                  port_min=20000, port_max=50000,
                  mode="ghost_4port", prefix_port1=5555, prefix_port2=5556):
    ws = totp_knock.window_port_sets(secret_b32, now=now, period=period,
                                     window=window, port_min=port_min,
                                     port_max=port_max, mode=mode,
                                     prefix_port1=prefix_port1,
                                     prefix_port2=prefix_port2)
    return {
        "TOTP_KNOCK_ENABLED": "true",
        "TOTP_K1_PORTS": ", ".join(str(p) for p in ws["k1"]),
        "TOTP_K2_PORTS": ", ".join(str(p) for p in ws["k2"]),
        "TOTP_K3_PORTS": ", ".join(str(p) for p in ws["k3"]),
        "TOTP_K4_PORTS": ", ".join(str(p) for p in ws["k4"]),
        "TOTP_ALL_PORTS": ", ".join(str(p) for p in ws["all"]),
    }


def head_generate(variables):
    try:
        src = subprocess.check_output(
            ["git", "-C", ROOT, "show", "HEAD:./backend/template_engine.py"],
            stderr=subprocess.DEVNULL).decode("utf-8")
        tpls = {}
        for n in ("nftables.conf", "nftables-server.conf"):
            tpls[n] = subprocess.check_output(
                ["git", "-C", ROOT,
                 "show", "HEAD:./backend/templates/" + n],
                stderr=subprocess.DEVNULL).decode("utf-8")
    except Exception:
        return None
    hd = tempfile.mkdtemp(prefix="totp-head-")
    os.makedirs(os.path.join(hd, "backend", "templates"))
    eng = os.path.join(hd, "backend", "template_engine.py")
    with open(eng, "w", encoding="utf-8") as f:
        f.write(src)
    for n, txt in tpls.items():
        with open(os.path.join(hd, "backend", "templates", n),
                  "w", encoding="utf-8") as f:
            f.write(txt)
    spec = ilu.spec_from_file_location("_head_engine_totp", eng)
    mod = ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_rules(variables, {})


for plat in ("openwrt", "linux_server"):
    vcur = panel.config_to_variables({})
    check("%s: config_to_variables 关闭时 TOTP 变量为空" % plat,
          vcur.get("TOTP_KNOCK_ENABLED") == "false"
          and vcur.get("TOTP_K1_PORTS") == "" and vcur.get("TOTP_ALL_PORTS") == "")
    v = knock_vars(plat)
    cur_rules = template_engine.generate_rules(v, {})
    head_rules = head_generate(v)
    if head_rules is None:
        skip("%s: 默认渲染与 HEAD 逐字节一致" % plat, "取不到 git HEAD")
    else:
        check("%s: 默认渲染与 HEAD 逐字节一致" % plat,
              cur_rules == head_rules,
              "len %d vs %d" % (len(cur_rules), len(head_rules)))
    # 默认 config_to_variables 渲染后也不含 totp set
    cur_def = template_engine.generate_rules(vcur, {})
    check("%s: 默认配置渲染不含 totp_knock set" % plat,
          "set totp_knock" not in cur_def)

# 面板默认配置渲染结果（不含 china include）
for plat in ("openwrt", "linux_server"):
    conf_plat = {"platform": plat} if plat == "linux_server" else {}
    tv = panel.config_to_variables(conf_plat)
    rules = template_engine.generate_rules(tv, {})
    check("%s: 面板默认配置不含 totp set" % plat,
          "set totp_knock" not in rules)

# 开启注入
for plat in ("openwrt", "linux_server"):
    for proto in ("udp", "tcp"):
        v = knock_vars(plat, totp_vars_for(secret, now=1000000.0),
                       proto=proto)
        rules = template_engine.generate_rules(v, {})
        code = [l for l in rules.splitlines()
                if not l.lstrip().startswith("#")]
        check("%s/%s: 注入 5 个 totp_knock set 且含 elements" % (plat, proto),
              len([l for l in code if re.match(r"\s*set totp_knock", l)]) == 5
              and "set totp_knock_all {" in rules
              and "elements = { " in rules)
        leftover = [l for l in code if "$KNOCK" in l]
        check("%s/%s: 非注释行不再残留 $KNOCK 引用" % (plat, proto),
              leftover == [], repr(leftover[:2]))
        check("%s/%s: 敲门入口/链已改为 @totp_knock_all / @totp_knockN"
              % (plat, proto),
              "@totp_knock_all" in rules
              and all(("@totp_knock%d" % i) in rules for i in (1, 2, 3, 4)))
        tws = totp_knock.window_port_sets(secret, now=1000000.0)
        set_blocks_ok = True
        for sname, skey in (("totp_knock_all", "all"),
                            ("totp_knock1", "k1"), ("totp_knock2", "k2"),
                            ("totp_knock3", "k3"), ("totp_knock4", "k4")):
            want_block = (
                "    set %s {\n"
                "        type inet_service;\n"
                "        flags interval;\n"
                "        elements = { %s }\n"
                "    }" % (sname, ", ".join(str(x) for x in tws[skey])))
            if want_block not in rules:
                set_blocks_ok = False
                break
        check("%s/%s: 5 个 set 的元素与窗口端口映射完全一致"
              % (plat, proto), set_blocks_ok)
        check("%s/%s: define KNOCKx_PORT 行保留原样" % (plat, proto),
              "define KNOCK1_PORT = 10001" in rules)
        check("%s/%s: 注释里的 UDP 示例保持原样（不改注释）" % (plat, proto),
              ("#udp dport {$KNOCK1_PORT, $KNOCK2_PORT, $KNOCK3_PORT, "
               "$KNOCK4_PORT}") in rules
              if plat == "openwrt" else True)

# 非法变量时原样返回
vbad = knock_vars("openwrt")
vbad.update({"TOTP_KNOCK_ENABLED": "true", "TOTP_K1_PORTS": "1,2;rm",
             "TOTP_K2_PORTS": "2", "TOTP_K3_PORTS": "3",
             "TOTP_K4_PORTS": "4", "TOTP_ALL_PORTS": "1,2,3,4"})
base_raw = template_engine.load_template("openwrt")
check("非法 TOTP 端口变量时渲染原样返回",
      template_engine._apply_totp_knock_mode(base_raw, vbad) == base_raw)

# 真 nft 四组合语法
_nft = _nft_bin()
_unshare = shutil.which("unshare")
if not _nft or not _unshare:
    skip("真 nft 四组合语法验收", "缺少 nft 或 unshare")
else:
    for plat in ("openwrt", "linux_server"):
        for proto in ("udp", "tcp"):
            v = knock_vars(plat, totp_vars_for(secret, now=1000000.0),
                           proto=proto)
            rules = template_engine.generate_rules(v, {})
            tf = os.path.join(TD, "totp-syntax-%s-%s.nft" % (plat, proto))
            with open(tf, "w", encoding="utf-8") as f:
                f.write(rules)
            p = subprocess.run([_unshare, "-Urn", "--", _nft, "-f", tf],
                               capture_output=True, text=True, timeout=120)
            check("%s/%s TOTP 规则真 nft 加载 rc=0" % (plat, proto),
                  p.returncode == 0,
                  "rc=%s err=%s" % (p.returncode,
                                    (p.stderr or "").strip()[:200]))


# ── 3. 真隔离 netns 动态敲门全链路 ────────────────────────────────────

NETNS_HARNESS = r'''#!/usr/bin/env python3
import json, os, socket, subprocess, sys, threading, time

def run(cmd, input_text=None):
    p = subprocess.run(cmd, input=input_text, capture_output=True,
                       text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("cmd failed %r rc=%s out=%s err=%s" % (
            cmd, p.returncode, p.stdout[:300], p.stderr[:300]))
    return p

def nft_elems(nft, table_spec, set_name):
    p = run([nft, "-j", "list", "set"] + table_spec.split() + [set_name])
    data = json.loads(p.stdout)
    out = []
    for obj in data.get("nftables", []):
        st = obj.get("set")
        if not st or st.get("name") != set_name:
            continue
        for item in st.get("elem") or []:
            if isinstance(item, (int, str)):
                out.append(item)
            elif isinstance(item, dict):
                inner = item.get("elem")
                if isinstance(inner, dict):
                    val = inner.get("val")
                    if isinstance(val, int) or isinstance(val, str):
                        out.append(val)
                elif isinstance(inner, int):
                    out.append(inner)
    return out

class Echo(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.2)
        self.stop = False
    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.sock.sendto(data, addr)
            except OSError:
                pass
    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass

def main():
    scenario = json.load(open(sys.argv[1], encoding="utf-8"))
    nft = scenario["nft"]
    table_spec = scenario["table_spec"]
    proto = scenario["proto"]
    rules_path = scenario["rules_path"]
    client_path = scenario["client_path"]
    server_ip = scenario["server_ip"]
    service_port = scenario["service_port"]
    ips = scenario["ips"]
    ports = {k: [int(x) for x in v] for k, v in scenario["ports"].items()}
    failures = []
    notes = []

    child = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    echo = None
    try:
        time.sleep(0.3)
        if_srv = "vsrv"
        if_cli = "vcli"
        run(["ip", "link", "add", if_srv, "type", "veth",
             "peer", "name", if_cli])
        run(["ip", "link", "set", if_cli, "netns", str(child.pid)])
        run(["ip", "addr", "add", server_ip + "/24", "dev", if_srv])
        run(["ip", "link", "set", if_srv, "up"])
        ns = ["nsenter", "-t", str(child.pid), "-n"]
        run(ns + ["ip", "link", "set", "lo", "up"])
        run(ns + ["ip", "link", "set", if_cli, "up"])
        for ip in ips.values():
            run(ns + ["ip", "addr", "add", ip + "/24", "dev", if_cli])
        run([nft, "-f", rules_path])
        if scenario.get("initial_sets"):
            for name, key in (("totp_knock_all", "all"),
                              ("totp_knock1", "k1"), ("totp_knock2", "k2"),
                              ("totp_knock3", "k3"), ("totp_knock4", "k4")):
                want = sorted(int(x) for x in scenario["initial_sets"][key])
                got = sorted(x for x in nft_elems(nft, table_spec, name)
                             if isinstance(x, int))
                if got != want:
                    failures.append("initial %s mismatch got=%s want=%s" % (
                        name, got, want))

        echo = Echo(service_port)
        echo.start()

        def knock(src, port_list):
            cmd = {"action": "knock", "proto": proto, "src": src,
                   "server": server_ip, "ports": port_list}
            run(ns + [sys.executable, client_path, json.dumps(cmd)])

        def probe(src):
            cmd = {"action": "probe", "src": src, "server": server_ip,
                   "service_port": service_port}
            p = run(ns + [sys.executable, client_path, json.dumps(cmd)])
            return bool(json.loads(p.stdout.strip().splitlines()[-1])["ok"])

        def in_allowed(ip):
            return ip in nft_elems(nft, table_spec, "allowed4")

        def expect_probe(label, src, port_list, want_allowed):
            knock(src, port_list)
            time.sleep(0.35)
            allowed = in_allowed(src)
            got = probe(src)
            notes.append("%s allowed=%s probe=%s" % (label, allowed, got))
            if allowed != want_allowed:
                failures.append("%s allowed4=%s want=%s" % (
                    label, allowed, want_allowed))
            if got != want_allowed:
                failures.append("%s probe=%s want=%s" % (
                    label, got, want_allowed))

        # 1) T-2 过期窗口不放行
        expect_probe("T-2-expired", ips["expired"], ports["T_minus_2"], False)
        # 2) 当前 T 窗口 4 端口放行
        expect_probe("T-current", ips["current"], ports["T"], True)
        # 3) T-1 / T+1 窗口容忍
        expect_probe("T-minus1-tolerance", ips["tol_minus"], ports["T_minus_1"], True)
        expect_probe("T-plus1-tolerance", ips["tol_plus"], ports["T_plus_1"], True)

        before_allowed = set(nft_elems(nft, table_spec, "allowed4"))
        # 4) 单事务刷新 5 个 set（推进到 T+1，window=1 => T,T+1,T+2）
        run([nft, "-f", "-"], input_text=scenario["refresh_script"])
        for name, key in (("totp_knock_all", "all"),
                          ("totp_knock1", "k1"), ("totp_knock2", "k2"),
                          ("totp_knock3", "k3"), ("totp_knock4", "k4")):
            want = sorted(int(x) for x in scenario["refresh_sets"][key])
            got = sorted(x for x in nft_elems(nft, table_spec, name)
                         if isinstance(x, int))
            if got != want:
                failures.append("refresh %s mismatch got=%s want=%s" % (
                    name, got, want))
        after_allowed = set(nft_elems(nft, table_spec, "allowed4"))
        if before_allowed != after_allowed:
            failures.append("refresh cleared allowed4 before=%s after=%s" % (
                sorted(before_allowed), sorted(after_allowed)))
        if not all(ips[k] in after_allowed
                   for k in ("current", "tol_minus", "tol_plus")):
            failures.append("allowed4 lost prior entries after refresh")

        # 5) 刷新后：旧 T-1 端口失效；新 T+1 / T+2 端口生效
        expect_probe("T-1-expired-after-refresh", ips["expired2"],
                     ports["T_minus_1"], False)
        expect_probe("T+1-new-current-after-refresh", ips["new_cur"],
                     ports["T_plus_1"], True)
        expect_probe("T+2-new-window-after-refresh", ips["new_fwd"],
                     ports["T_plus_2"], True)

        # 6) 错序敲门：先打第 2 端口触发 error_ips4，再打一次进 blacklist4
        bad_ip = ips["wrong_order"]
        knock(bad_ip, [ports["T"][1]])
        time.sleep(0.35)
        errs = nft_elems(nft, table_spec, "error_ips4")
        if bad_ip not in errs:
            failures.append("wrong-order not in error_ips4: %s" % errs)
        knock(bad_ip, [ports["T"][0]])
        time.sleep(0.35)
        bl = nft_elems(nft, table_spec, "blacklist4")
        if bad_ip not in bl:
            failures.append("wrong-order not in blacklist4: %s" % bl)
        if bad_ip in nft_elems(nft, table_spec, "allowed4"):
            failures.append("wrong-order unexpectedly allowed")

        if scenario.get("draytek_extra"):
            udp_ip = ips["udp_blocked"]
            udp_cmd = {"action": "knock", "proto": "udp", "src": udp_ip,
                       "server": server_ip, "ports": ports["T"]}
            run(ns + [sys.executable, client_path, json.dumps(udp_cmd)])
            time.sleep(0.35)
            if in_allowed(udp_ip):
                failures.append("udp knock unexpectedly allowed")
            if probe(udp_ip):
                failures.append("udp knock probe unexpectedly succeeded")
            silent_cmd = {"action": "silent", "proto": "tcp",
                          "src": ips["silent"], "server": server_ip,
                          "port": ports["T"][2]}
            sp = run(ns + [sys.executable, client_path,
                           json.dumps(silent_cmd)])
            silent_res = json.loads(sp.stdout.strip().splitlines()[-1])
            if not silent_res.get("ok"):
                failures.append("tcp knock port replied: %s" % silent_res)
            notes.append("draytek udp_blocked=%s silent=%s" % (
                in_allowed(udp_ip), silent_res))

        print(json.dumps({"ok": not failures, "failures": failures,
                          "notes": notes}, ensure_ascii=False))
    finally:
        if echo is not None:
            echo.close()
        try:
            child.terminate()
            child.wait(timeout=3)
        except Exception:
            pass

if __name__ == "__main__":
    main()
'''

CLIENT_SRC = r'''#!/usr/bin/env python3
import json, select, socket, sys, time

def knock(cmd):
    src = cmd["src"]; server = cmd["server"]; proto = cmd["proto"]
    for p in cmd["ports"]:
        if proto == "tcp":
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind((src, 0))
                s.setblocking(False)
                try:
                    s.connect_ex((server, int(p)))
                except OSError:
                    pass
            finally:
                s.close()
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((src, 0))
                s.sendto(b"knock", (server, int(p)))
            except OSError:
                pass
            finally:
                s.close()
        time.sleep(0.08)
    return {"ok": True}

def probe(cmd):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((cmd["src"], 0))
        s.settimeout(0.35)
        s.sendto(b"probe", (cmd["server"], int(cmd["service_port"])))
        data, _ = s.recvfrom(64)
        return {"ok": data == b"probe"}
    except OSError:
        return {"ok": False}
    finally:
        s.close()

def silent(cmd):
    proto = cmd["proto"]
    if proto == "tcp":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((cmd["src"], 0))
            s.setblocking(False)
            try:
                s.connect_ex((cmd["server"], int(cmd["port"])))
            except OSError:
                pass
            _, w, _ = select.select([], [s], [], 0.25)
            return {"ok": len(w) == 0}
        except OSError as e:
            return {"ok": False, "reply": str(e)}
        finally:
            s.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((cmd["src"], 0))
        s.connect((cmd["server"], int(cmd["port"])))
        s.send(b"silent")
        r, _, _ = select.select([s], [], [], 0.25)
        if not r:
            return {"ok": True}
        try:
            data = s.recv(64)
            return {"ok": False, "reply": len(data)}
        except OSError:
            return {"ok": False, "reply": "err"}
    except OSError as e:
        return {"ok": False, "reply": str(e)}
    finally:
        s.close()

cmd = json.loads(sys.argv[1])
if cmd["action"] == "knock":
    res = knock(cmd)
elif cmd["action"] == "probe":
    res = probe(cmd)
else:
    res = silent(cmd)
print(json.dumps(res))
'''

if (_nft and _unshare and shutil.which("nsenter")
        and not os.environ.get("TOTP_TEST_SKIP_LIVE")):
    harness_path = os.path.join(TD, "totp_netns_harness.py")
    client_path = os.path.join(TD, "totp_netns_client.py")
    with open(harness_path, "w", encoding="utf-8") as f:
        f.write(NETNS_HARNESS)
    with open(client_path, "w", encoding="utf-8") as f:
        f.write(CLIENT_SRC)
    FIX_SECRET = totp_knock.generate_secret()
    PERIOD = 30
    T_STEP = 56000000
    T_NOW = T_STEP * PERIOD + 5.0
    init_sets = totp_knock.window_port_sets(
        FIX_SECRET, now=T_NOW, period=PERIOD, window=1)
    next_sets = totp_knock.window_port_sets(
        FIX_SECRET, now=(T_STEP + 1) * PERIOD + 5.0,
        period=PERIOD, window=1)
    ports_map = {}
    for label, step in (("T_minus_2", T_STEP - 2),
                        ("T_minus_1", T_STEP - 1),
                        ("T", T_STEP),
                        ("T_plus_1", T_STEP + 1),
                        ("T_plus_2", T_STEP + 2)):
        ports_map[label] = list(totp_knock.derive_ports(FIX_SECRET, step))
    refresh_script = totp_knock.build_nft_refresh_script(
        "inet ghost_fw", next_sets)
    ips = {
        "expired": "203.0.113.10",
        "current": "203.0.113.11",
        "tol_minus": "203.0.113.12",
        "tol_plus": "203.0.113.13",
        "expired2": "203.0.113.14",
        "new_cur": "203.0.113.15",
        "new_fwd": "203.0.113.16",
        "wrong_order": "203.0.113.17",
    }
    for plat, table_spec, wan_if in (
            ("openwrt", "inet fw4", '"vsrv"'),
            ("linux_server", "inet ghost_fw", '"pppoe-wan"')):
        for proto in ("udp", "tcp"):
            v = knock_vars(plat, totp_vars_for(FIX_SECRET, now=T_NOW),
                           proto=proto, wan=wan_if)
            rules = template_engine.generate_rules(v, {})
            rules_path = os.path.join(
                TD, "totp-live-%s-%s.nft" % (plat, proto))
            with open(rules_path, "w", encoding="utf-8") as f:
                f.write(rules)
            # 刷新脚本使用该平台对应的表名
            refresh_script_plat = totp_knock.build_nft_refresh_script(
                table_spec, next_sets)
            scenario = {
                "nft": _nft,
                "table_spec": table_spec,
                "proto": proto,
                "rules_path": rules_path,
                "client_path": client_path,
                "server_ip": "203.0.113.1",
                "service_port": 39000,
                "ips": ips,
                "ports": ports_map,
                "refresh_script": refresh_script_plat,
                "refresh_sets": {
                    "all": next_sets["all"], "k1": next_sets["k1"],
                    "k2": next_sets["k2"], "k3": next_sets["k3"],
                    "k4": next_sets["k4"],
                },
            }
            scen_path = os.path.join(
                TD, "totp-scenario-%s-%s.json" % (plat, proto))
            with open(scen_path, "w", encoding="utf-8") as f:
                json.dump(scenario, f)
            p = subprocess.run(
                [_unshare, "-Urn", sys.executable, harness_path, scen_path],
                capture_output=True, text=True, timeout=120)
            result = None
            for line in reversed((p.stdout or "").splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        result = json.loads(line)
                        break
                    except ValueError:
                        pass
            if result is None:
                check("%s/%s 隔离 netns 动态敲门全链路" % (plat, proto),
                      False,
                      "rc=%s out=%s err=%s" % (
                          p.returncode, (p.stdout or "")[-300:],
                          (p.stderr or "")[-300:]))
            else:
                check("%s/%s 隔离 netns 动态敲门全链路" % (plat, proto),
                      bool(result.get("ok")),
                      "failures=%s notes=%s" % (result.get("failures"),
                                               result.get("notes")))
    # DrayTek TOTP：2 个前置固定 TCP 端口 + 2 个 RFC 6238 动态 TCP 端口
    DT_SECRET = totp_knock.generate_secret()
    DT_STEP = 56000000
    DT_NOW = DT_STEP * 30 + 5.0
    dt_init_sets = totp_knock.window_port_sets(
        DT_SECRET, now=DT_NOW, period=30, window=1,
        mode="draytek_totp", prefix_port1=5555, prefix_port2=5556)
    dt_next_sets = totp_knock.window_port_sets(
        DT_SECRET, now=(DT_STEP + 1) * 30 + 5.0, period=30, window=1,
        mode="draytek_totp", prefix_port1=5555, prefix_port2=5556)
    dt_ports_map = {}
    for label, step in (("T_minus_2", DT_STEP - 2),
                        ("T_minus_1", DT_STEP - 1),
                        ("T", DT_STEP),
                        ("T_plus_1", DT_STEP + 1),
                        ("T_plus_2", DT_STEP + 2)):
        dt_ports_map[label] = list(totp_knock.derive_draytek_ports(
            DT_SECRET, step, 5555, 5556))
    check("draytek 测试向量前置端口为 5555/5556",
          dt_ports_map["T"][0] == 5555 and dt_ports_map["T"][1] == 5556
          and 1000 <= dt_ports_map["T"][2] <= 1999
          and 2000 <= dt_ports_map["T"][3] <= 2999,
          repr(dt_ports_map["T"]))
    dt_ips = {
        "expired": "203.0.113.30",
        "current": "203.0.113.31",
        "tol_minus": "203.0.113.32",
        "tol_plus": "203.0.113.33",
        "expired2": "203.0.113.34",
        "new_cur": "203.0.113.35",
        "new_fwd": "203.0.113.36",
        "wrong_order": "203.0.113.37",
        "udp_blocked": "203.0.113.38",
        "silent": "203.0.113.39",
    }
    for plat, table_spec, wan_if in (
            ("openwrt", "inet fw4", '"vsrv"'),
            ("linux_server", "inet ghost_fw", '"pppoe-wan"')):
        v = knock_vars(
            plat,
            totp_vars_for(DT_SECRET, now=DT_NOW, mode="draytek_totp",
                          prefix_port1=5555, prefix_port2=5556),
            proto="tcp", wan=wan_if)
        rules = template_engine.generate_rules(v, {})
        rules_path = os.path.join(TD, "totp-draytek-live-%s.nft" % plat)
        with open(rules_path, "w", encoding="utf-8") as f:
            f.write(rules)
        scenario = {
            "nft": _nft,
            "table_spec": table_spec,
            "proto": "tcp",
            "rules_path": rules_path,
            "client_path": client_path,
            "server_ip": "203.0.113.1",
            "service_port": 39000,
            "ips": dt_ips,
            "ports": dt_ports_map,
            "refresh_script": totp_knock.build_nft_refresh_script(
                table_spec, dt_next_sets),
            "refresh_sets": {
                "all": dt_next_sets["all"], "k1": dt_next_sets["k1"],
                "k2": dt_next_sets["k2"], "k3": dt_next_sets["k3"],
                "k4": dt_next_sets["k4"],
            },
            "initial_sets": {
                "all": dt_init_sets["all"], "k1": dt_init_sets["k1"],
                "k2": dt_init_sets["k2"], "k3": dt_init_sets["k3"],
                "k4": dt_init_sets["k4"],
            },
            "draytek_extra": True,
        }
        scen_path = os.path.join(
            TD, "totp-draytek-scenario-%s.json" % plat)
        with open(scen_path, "w", encoding="utf-8") as f:
            json.dump(scenario, f)
        p = subprocess.run(
            [_unshare, "-Urn", sys.executable, harness_path, scen_path],
            capture_output=True, text=True, timeout=120)
        result = None
        for line in reversed((p.stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    result = json.loads(line)
                    break
                except ValueError:
                    pass
        if result is None:
            check("%s draytek_totp 4 步 TCP 纯 SYN 隔离 netns 实测" % plat,
                  False,
                  "rc=%s out=%s err=%s" % (
                      p.returncode, (p.stdout or "")[-300:],
                      (p.stderr or "")[-300:]))
        else:
            check("%s draytek_totp 4 步 TCP 纯 SYN 隔离 netns 实测" % plat,
                  bool(result.get("ok")),
                  "failures=%s notes=%s" % (result.get("failures"),
                                           result.get("notes")))
else:
    skip("隔离 netns 动态敲门全链路", "缺少 nft / unshare / nsenter 或已跳过")


# ── 4. SPA 导出接口 + 官方 .fwknoprc 零手改实测 ───────────────────────

sec("4. SPA .fwknoprc 导出与真官方 fwknop 零手改实测")


def make_client():
    c = panel.app.test_client()
    with c.session_transaction(base_url="https://127.0.0.1:5443") as sess:
        sess["authenticated"] = True
        sess["username"] = "admin"
        sess["auth_epoch"] = panel._current_token_epoch()
        sess["last_active"] = time.time()
    return c


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


client = make_client()
HDRS = {"Host": "127.0.0.1:5443"}
ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}

# 校验 server / stanza 规则
check("validate_spa_server 接受空串/IPv4/IPv6/域名",
      spa_fwknop.validate_spa_server("") == ""
      and spa_fwknop.validate_spa_server("203.0.113.10") == "203.0.113.10"
      and spa_fwknop.validate_spa_server("2001:db8::1") == "2001:db8::1"
      and spa_fwknop.validate_spa_server("knock.example.com") == "knock.example.com")
for bad in ("a b", "a\n[b]", "a;b", "a[default]", "a/b", "a\\b", 123):
    raised = False
    try:
        spa_fwknop.validate_spa_server(bad)
    except spa_fwknop.SpaError:
        raised = True
    check("validate_spa_server 拒绝 %r" % (bad,), raised)
check("validate_spa_stanza 空值/default 回落 ghost-firewall 且拒绝非法字符",
      spa_fwknop.validate_spa_stanza("") == "ghost-firewall"
      and spa_fwknop.validate_spa_stanza("default") == "ghost-firewall"
      and spa_fwknop.validate_spa_stanza("edge.home-1") == "edge.home-1")
for bad in ("a b", "a]", "x" * 49, "a\nb", 123):
    raised = False
    try:
        spa_fwknop.validate_spa_stanza(bad)
    except spa_fwknop.SpaError:
        raised = True
    check("validate_spa_stanza 拒绝 %r" % (bad,), raised)

# 未登录导出必须 401
c_noauth = panel.app.test_client()
r_noauth = c_noauth.post("/api/spa/export-fwknoprc", json={},
                         headers=HDRS, environ_base=ENV)
check("未登录导出 .fwknoprc 返回 401",
      r_noauth.status_code == 401)

# 未生成密钥时导出 400
old_spa_secret = spa_fwknop.SPA_SECRET_PATH
spa_fwknop.SPA_SECRET_PATH = os.path.join(TD, "no-spa-secret-yet")
try:
    r_nokey = client.post("/api/spa/export-fwknoprc", json={},
                          headers=HDRS, environ_base=ENV)
    check("未生成密钥时导出 .fwknoprc 返回 400 并提示先生成",
          r_nokey.status_code == 400
          and "生成" in ((r_nokey.get_json() or {}).get("message") or ""))
finally:
    spa_fwknop.SPA_SECRET_PATH = old_spa_secret

# 生成密钥
r_gen = client.post("/api/spa/generate-keys", json={},
                    headers=HDRS, environ_base=ENV)
gen_data = ((r_gen.get_json() or {}).get("data") or {})
check("生成 SPA 密钥返回 key/hmac/fwknoprc/命令/qr_data_uri",
      r_gen.status_code == 200
      and bool(gen_data.get("key_b64"))
      and bool(gen_data.get("hmac_key_b64"))
      and "[default]" in (gen_data.get("fwknoprc") or "")
      and str(gen_data.get("qr_data_uri", "")).startswith(
          "data:image/svg+xml;base64,"))
check("generate-keys 响应 Cache-Control: no-store",
      r_gen.headers.get("Cache-Control") == "no-store")
check("generate-keys 写入的密钥文件权限为 0600",
      stat.S_IMODE(os.stat(SPA_SECRET_TMP).st_mode) == 0o600)
qr_svg_decoded = base64.b64decode(
    gen_data["qr_data_uri"].split(",", 1)[1]).decode("utf-8")
check("generate-keys 二维码可解码还原 SVG 原文",
      qr_svg_decoded == qr_svg.make_qr_svg(gen_data["fwknoprc"]))

# 保存 SPA 配置（测试 server + stanza + source_only）
spa_port = free_udp_port()
r_save = client.post("/api/spa/config", json={
    "enabled": False,
    "port": spa_port,
    "allow_ttl": 18000,
    "max_skew": 120,
    "source_ip_mode": "source_only",
    "use_source_ip": True,
    "server": "127.0.0.1",
    "stanza": "edgehome",
}, headers=HDRS, environ_base=ENV)
check("POST /api/spa/config 保存 server/stanza",
      r_save.status_code == 200
      and ((r_save.get_json() or {}).get("data") or {}).get("server")
      == "127.0.0.1"
      and ((r_save.get_json() or {}).get("data") or {}).get("stanza")
      == "edgehome")

# GET 脱敏，不泄露密钥明文
r_get = client.get("/api/spa/config", headers=HDRS, environ_base=ENV)
get_data = ((r_get.get_json() or {}).get("data") or {})
get_text = r_get.get_data(as_text=True)
check("GET /api/spa/config 返回 server/stanza/suggested_server",
      r_get.status_code == 200
      and get_data.get("server") == "127.0.0.1"
      and get_data.get("stanza") == "edgehome"
      and get_data.get("suggested_server") == "knock.example.com")
check("GET /api/spa/config 绝不泄露 key_b64 / hmac_key_b64 明文",
      gen_data.get("key_b64") not in get_text
      and gen_data.get("hmac_key_b64") not in get_text
      and "<面板生成的 key_b64>" in (get_data.get("fwknoprc") or ""))

# 导出 JSON
r_exp = client.post("/api/spa/export-fwknoprc", json={},
                    headers=HDRS, environ_base=ENV)
exp_data = ((r_exp.get_json() or {}).get("data") or {})
exp_text = exp_data.get("fwknoprc") or ""
check("POST /api/spa/export-fwknoprc 返回完整官方 .fwknoprc",
      r_exp.status_code == 200
      and exp_data.get("filename") == "fwknoprc"
      and exp_data.get("stanza") == "edgehome"
      and exp_data.get("server") == "127.0.0.1"
      and exp_data.get("chmod_hint") == "chmod 600 ~/.fwknoprc"
      and exp_text.startswith("[default]\n\n[edgehome]\n")
      and "SPA_SERVER 127.0.0.1" in exp_text
      and "SPA_SERVER_PROTO udp" in exp_text
      and ("SPA_SERVER_PORT %d" % spa_port) in exp_text
      and ("KEY_BASE64 %s" % gen_data["key_b64"]) in exp_text
      and ("HMAC_KEY_BASE64 %s" % gen_data["hmac_key_b64"]) in exp_text
      and "USE_HMAC Y" in exp_text
      and "HMAC_DIGEST_TYPE sha256" in exp_text
      and "DIGEST_TYPE sha256" in exp_text
      and "-n edgehome" in (exp_data.get("client_command") or ""))
check("export-fwknoprc 响应 Cache-Control: no-store",
      r_exp.headers.get("Cache-Control") == "no-store")
r_ov = client.post("/api/spa/export-fwknoprc",
                   json={"server": "198.51.100.9", "stanza": "override"},
                   headers=HDRS, environ_base=ENV)
ov = ((r_ov.get_json() or {}).get("data") or {})
ov_txt = ov.get("fwknoprc") or ""
check("export-fwknoprc 支持 server/stanza 覆盖且不落盘",
      r_ov.status_code == 200
      and ov.get("server") == "198.51.100.9"
      and ov.get("stanza") == "override"
      and ov_txt.startswith("[default]\n\n[override]\n")
      and "SPA_SERVER 198.51.100.9" in ov_txt
      and "SPA_SERVER_PROTO udp" in ov_txt
      and "-n override" in (ov.get("client_command") or "")
      and "-D 198.51.100.9" in (ov.get("client_command") or "")
      and ((panel.load_config().get("spa") or {}).get("server"))
      == "127.0.0.1")
exp_qr_ok = False
if str(exp_data.get("qr_data_uri", "")).startswith(
        "data:image/svg+xml;base64,"):
    try:
        svg = base64.b64decode(
            exp_data["qr_data_uri"].split(",", 1)[1]).decode("utf-8")
        exp_qr_ok = (svg == qr_svg.make_qr_svg(exp_text)
                     and svg.startswith("<svg "))
    except Exception:
        exp_qr_ok = False
check("export-fwknoprc 的离线二维码可解码还原 SVG",
      exp_qr_ok)

# 导出 file 下载
r_file = client.post("/api/spa/export-fwknoprc",
                     json={"format": "file", "server": "127.0.0.1",
                           "stanza": "edgehome"},
                     headers=HDRS, environ_base=ENV)
check("export-fwknoprc format=file 返回纯文本下载",
      r_file.status_code == 200
      and r_file.get_data(as_text=True) == exp_text
      and r_file.headers.get("Content-Type") == "text/plain; charset=utf-8"
      and r_file.headers.get("Content-Disposition")
      == 'attachment; filename="fwknoprc"'
      and r_file.headers.get("Cache-Control") == "no-store")

# 真实 fwknop 源发包（source_only，零手改文件）
FwkNft = FakeNft()
watcher_results = []
watcher = spa_fwknop.SpaWatcher(
    lambda: {"spa": dict(panel.load_config().get("spa") or {},
                         enabled=True)},
    nft_writer=FwkNft,
    notify=lambda *a, **k: None,
    secret_path=SPA_SECRET_TMP,
    replay_path=os.path.join(TD, "spa-replay-sourceonly.json"))
_orig_handle = watcher.handle_packet


def _wrapped_handle(data, src):
    res = _orig_handle(data, src)
    watcher_results.append(res)
    return res


watcher.handle_packet = _wrapped_handle
watcher.start()
bound = _wait_until(lambda: watcher.status().get("bound"), 5.0)
_fwknop = _fwknop_bin()
if not bound:
    skip("真实 fwknop source_only 零手改测试", "watcher 绑定失败")
elif not _fwknop:
    skip("真实 fwknop source_only 零手改测试", "未找到 fwknop 二进制")
else:
    rc_path = os.path.join(TD, "exported-sourceonly.fwknoprc")
    with open(rc_path, "w", encoding="utf-8") as f:
        f.write(exp_text)
    os.chmod(rc_path, 0o600)
    env = _fwknop_env(os.path.join(TD, "home1"))
    p_fwk = subprocess.run(
        [_fwknop, "-n", "edgehome", "--rc-file", rc_path],
        capture_output=True, text=True, timeout=20, env=env)
    got = _wait_until(lambda: bool(watcher_results), 5.0)
    watcher.stop()
    call_text = " ".join(" ".join(x) for x in FwkNft.calls)
    check("真实 fwknop 2.6.11 零手改 .fwknoprc 发包（source_only）验签通过并写 allowed4",
          p_fwk.returncode == 0 and got
          and watcher_results[0].get("ok") is True
          and watcher_results[0].get("ip") == "127.0.0.1"
          and watcher_results[0].get("set") == "allowed4"
          and "allowed4" in call_text and "127.0.0.1" in call_text,
          "rc=%s res=%s err=%s calls=%s" % (
              p_fwk.returncode, watcher_results[:1],
              (p_fwk.stderr or "").strip()[:120],
              str(FwkNft.calls[:1])[:160]))

# 默认具名节 ghost-firewall：API 导出官方结构后零手改直接 fwknop -n ghost-firewall
if not _fwknop:
    skip("真实 fwknop ghost-firewall 零手改测试", "未找到 fwknop 二进制")
else:
    gw_port = free_udp_port()
    r_gw_save = client.post("/api/spa/config", json={
        "enabled": False,
        "port": gw_port,
        "allow_ttl": 18000,
        "max_skew": 120,
        "source_ip_mode": "source_only",
        "use_source_ip": True,
        "server": "127.0.0.1",
        "stanza": "default",
    }, headers=HDRS, environ_base=ENV)
    r_gw_exp = client.post("/api/spa/export-fwknoprc", json={},
                           headers=HDRS, environ_base=ENV)
    gw_data = ((r_gw_exp.get_json() or {}).get("data") or {})
    gw_text = gw_data.get("fwknoprc") or ""
    check("stanza=default 自动规范化 ghost-firewall 且导出 [default]+具名节",
          r_gw_save.status_code == 200
          and ((r_gw_save.get_json() or {}).get("data") or {}).get("stanza")
          == "ghost-firewall"
          and gw_data.get("stanza") == "ghost-firewall"
          and gw_text.startswith("[default]\n\n[ghost-firewall]\n")
          and "SPA_SERVER 127.0.0.1" in gw_text
          and ("SPA_SERVER_PORT %d" % gw_port) in gw_text
          and "SPA_SERVER_PROTO udp" in gw_text,
          repr(gw_text[:120]))
    GwNft = FakeNft()
    gw_results = []
    gw_watcher = spa_fwknop.SpaWatcher(
        lambda: {"spa": dict(panel.load_config().get("spa") or {},
                             enabled=True)},
        nft_writer=GwNft,
        notify=lambda *a, **k: None,
        secret_path=SPA_SECRET_TMP,
        replay_path=os.path.join(TD, "spa-replay-gw.json"))
    _orig_gw = gw_watcher.handle_packet

    def _wrapped_gw(data, src, _orig=_orig_gw, _res=gw_results):
        res = _orig(data, src)
        _res.append(res)
        return res

    gw_watcher.handle_packet = _wrapped_gw
    gw_watcher.start()
    gw_bound = _wait_until(lambda: gw_watcher.status().get("bound"), 5.0)
    if not gw_bound:
        skip("真实 fwknop ghost-firewall 零手改测试", "watcher 绑定失败")
    else:
        rc_gw = os.path.join(TD, "exported-ghost-firewall.fwknoprc")
        with open(rc_gw, "w", encoding="utf-8") as f:
            f.write(gw_text)
        os.chmod(rc_gw, 0o600)
        env_gw = _fwknop_env(os.path.join(TD, "home-gw"))
        p_gw = subprocess.run(
            [_fwknop, "-n", "ghost-firewall", "--rc-file", rc_gw],
            capture_output=True, text=True, timeout=20, env=env_gw)
        got_gw = _wait_until(lambda: bool(gw_results), 5.0)
        gw_watcher.stop()
        check("真实 fwknop 2.6.11 -n ghost-firewall 零手改验签开门",
              p_gw.returncode == 0 and got_gw
              and gw_results[0].get("ok") is True
              and gw_results[0].get("ip") == "127.0.0.1"
              and gw_results[0].get("set") == "allowed4"
              and stat.S_IMODE(os.stat(rc_gw).st_mode) == 0o600
              and GwNft.calls,
              "rc=%s res=%s err=%s" % (
                  p_gw.returncode, gw_results[:1],
                  (p_gw.stderr or "").strip()[:120]))

# strict_match：导出的 .fwknoprc 零手改，用真实 fwknop 发包后抓包验签
if not _fwknop:
    skip("真实 fwknop strict_match 零手改测试", "未找到 fwknop 二进制")
else:
    strict_port = free_udp_port()
    r_strict_save = client.post("/api/spa/config", json={
        "enabled": False,
        "port": strict_port,
        "allow_ttl": 18000,
        "max_skew": 120,
        "source_ip_mode": "strict_match",
        "use_source_ip": True,
        "server": "127.0.0.1",
        "stanza": "strictstanza",
    }, headers=HDRS, environ_base=ENV)
    r_strict_exp = client.post("/api/spa/export-fwknoprc", json={},
                               headers=HDRS, environ_base=ENV)
    strict_data = ((r_strict_exp.get_json() or {}).get("data") or {})
    strict_text = strict_data.get("fwknoprc") or ""
    check("strict_match 导出的 .fwknoprc 含 ALLOW_IP resolve 与自定义节名",
          r_strict_save.status_code == 200
          and r_strict_exp.status_code == 200
          and strict_text.startswith("[default]\n\n[strictstanza]\n")
          and "SPA_SERVER_PROTO udp" in strict_text
          and "ALLOW_IP resolve" in strict_text
          and ("SPA_SERVER_PORT %d" % strict_port) in strict_text)
    cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cap.bind(("127.0.0.1", strict_port))
    cap.settimeout(5.0)
    try:
        rc_strict = os.path.join(TD, "exported-strict.fwknoprc")
        with open(rc_strict, "w", encoding="utf-8") as f:
            f.write(strict_text)
        os.chmod(rc_strict, 0o600)
        env = _fwknop_env(os.path.join(TD, "home2"))
        p_strict = subprocess.run(
            [_fwknop, "-n", "strictstanza", "--rc-file", rc_strict],
            capture_output=True, text=True, timeout=20, env=env)
        cap_packet = b""
        try:
            cap_packet, _addr = cap.recvfrom(4096)
        except socket.timeout:
            cap_packet = b""
    finally:
        cap.close()
    check("strict_match 真实 fwknop 零手改发包成功并抓到包",
          p_strict.returncode == 0 and len(cap_packet) > 0,
          "rc=%s len=%d err=%s" % (p_strict.returncode, len(cap_packet),
                                   (p_strict.stderr or "")[:120]))
    if cap_packet:
        keys_loaded = spa_fwknop.load_spa_keys(SPA_SECRET_TMP)
        packet_txt = cap_packet.decode("ascii")
        try:
            wire, mac_b64, full = spa_fwknop.verify_spa_hmac(
                packet_txt, keys_loaded["hmac_key_b64"])
            hmac_ok = bool(wire and mac_b64 and full)
        except Exception:
            hmac_ok = False
        try:
            info = spa_fwknop.decode_spa_packet(
                packet_txt, keys_loaded["key_b64"],
                keys_loaded["hmac_key_b64"], max_skew=120)
            embedded_ip = info.get("access_ip") or ""
        except Exception:
            embedded_ip = ""
        check("strict_match 抓包 HMAC 与明文摘要验签通过",
              hmac_ok and bool(embedded_ip),
              "embedded_ip=%r" % embedded_ip)
        StrictNft = FakeNft()
        strict_res = []
        sw = spa_fwknop.SpaWatcher(
            lambda: {"spa": dict(panel.load_config().get("spa") or {},
                                 enabled=True)},
            nft_writer=StrictNft,
            notify=lambda *a, **k: None,
            secret_path=SPA_SECRET_TMP,
            replay_path=os.path.join(TD, "spa-replay-strict.json"))
        orig_sh = sw.handle_packet

        def _wrapped_sh(data, src):
            res = orig_sh(data, src)
            strict_res.append(res)
            return res

        sw.handle_packet = _wrapped_sh
        calls_before = len(StrictNft.calls)
        res_loop = sw.handle_packet(cap_packet, "127.0.0.1")
        calls_after_loop = len(StrictNft.calls)
        pk_pub = spa_fwknop.build_spa_packet(
            keys_loaded["key_b64"], keys_loaded["hmac_key_b64"],
            access="203.0.113.9,tcp/8443")
        res_bad = sw.handle_packet(pk_pub.encode("ascii"), "203.0.113.10")
        res_ok = sw.handle_packet(pk_pub.encode("ascii"), "203.0.113.9")
        call_text = " ".join(" ".join(x) for x in StrictNft.calls)
        check("SpaWatcher strict_match 真实官方回环包被禁止放行地址拒绝",
              res_loop.get("ok") is False
              and "禁止放行地址" in (res_loop.get("reason") or "")
              and calls_after_loop == calls_before,
              repr(res_loop))
        check("SpaWatcher strict_match 拒绝源 IP 不等于包内 IP",
              res_bad.get("ok") is False
              and "strict_match" in (res_bad.get("reason") or ""),
              repr(res_bad))
        check("SpaWatcher strict_match 公网同源包验签通过并写 allowed4",
              res_ok.get("ok") is True
              and res_ok.get("ip") == "203.0.113.9"
              and res_ok.get("set") == "allowed4"
              and "allowed4" in call_text and "203.0.113.9" in call_text,
              "res=%r calls=%s" % (res_ok, str(StrictNft.calls[:1])[:160]))
    else:
        skip("strict_match 抓包验签与 SpaWatcher 放行", "未抓到官方数据包")


# ── 5. TOTP API 与 SPA 导出保护 ───────────────────────────────────────

sec("5. TOTP API：脱敏、no-store、密钥文件、导出与配置独占")

# 清空独立临时密钥与配置
if os.path.exists(TOTP_SECRET_TMP):
    os.unlink(TOTP_SECRET_TMP)
panel.update_config(lambda c: {**c, "totp_knock": dict(
    totp_knock.DEFAULT_TOTP_KNOCK_CONFIG)})

# GET 初始未设置
r = client.get("/api/totp-knock/config", headers=HDRS, environ_base=ENV)
d = ((r.get_json() or {}).get("data") or {})
check("GET /api/totp-knock/config 默认关闭且无密钥",
      r.status_code == 200 and d.get("enabled") is False
      and d.get("keys_set") is False and d.get("preview") is None
      and "suggested_server" in d and "runtime" in d)

# 未生成密钥启用 -> 400
r = client.post("/api/totp-knock/config", json={
    "enabled": True, "period": 30, "window": 1,
    "port_min": 20000, "port_max": 50000, "server": ""},
    headers=HDRS, environ_base=ENV)
check("POST /api/totp-knock/config 无密钥启用返回 400",
      r.status_code == 400
      and "生成密钥" in ((r.get_json() or {}).get("message") or ""))

# 非法周期/端口范围 -> 400
for bad_body in (
        {"enabled": False, "period": 45, "window": 1,
         "port_min": 20000, "port_max": 50000},
        {"enabled": False, "period": 30, "window": 3,
         "port_min": 20000, "port_max": 50000},
        {"enabled": False, "period": 30, "window": 1,
         "port_min": 20000, "port_max": 20500},
        {"enabled": False, "period": 30, "window": 1,
         "port_min": 20000, "port_max": 50000, "server": "a;b"}):
    r = client.post("/api/totp-knock/config", json=bad_body,
                    headers=HDRS, environ_base=ENV)
    check("TOTP 配置拒绝非法输入 %s" % json.dumps(bad_body, ensure_ascii=False)[:60],
          r.status_code == 400)

# 未生成密钥导出 -> 400；未登录 -> 401
r = client.post("/api/totp-knock/export-client", json={},
                headers=HDRS, environ_base=ENV)
check("未生成 TOTP 密钥导出客户端返回 400",
      r.status_code == 400
      and "尚未生成" in ((r.get_json() or {}).get("message") or ""))
r_no = panel.app.test_client().post(
    "/api/totp-knock/export-client", json={}, headers=HDRS, environ_base=ENV)
check("未登录导出 TOTP 客户端返回 401", r_no.status_code == 401)

# 生成密钥
r_gen = client.post("/api/totp-knock/generate-secret", json={},
                    headers=HDRS, environ_base=ENV)
td = ((r_gen.get_json() or {}).get("data") or {})
totp_secret = td.get("secret") or ""
check("POST generate-secret 返回密钥/脚本/URI/二维码",
      r_gen.status_code == 200
      and len(totp_secret) == 32
      and re.fullmatch(r"[A-Z2-7]{32}", totp_secret) is not None
      and "derive_ports" in (td.get("client_script") or "")
      and totp_secret in (td.get("client_script") or "")
      and str(td.get("client_uri", "")).startswith("totpknock://v1?")
      and str(td.get("qr_data_uri", "")).startswith(
          "data:image/svg+xml;base64,"))
check("generate-secret 响应 Cache-Control: no-store",
      r_gen.headers.get("Cache-Control") == "no-store")
check("TOTP 密钥文件 0600 且仅含 Base32",
      stat.S_IMODE(os.stat(TOTP_SECRET_TMP).st_mode) == 0o600
      and open(TOTP_SECRET_TMP, encoding="utf-8").read().strip() == totp_secret)
qr_t = base64.b64decode(
    td["qr_data_uri"].split(",", 1)[1]).decode("utf-8")
check("TOTP 离线二维码可解码还原 SVG",
      qr_t == qr_svg.make_qr_svg(td["client_uri"]))
gen_otp_uri = td.get("otpauth_uri") or ""
check("generate-secret 返回标准 otpauth:// URI、离线二维码与 6 位验证码",
      gen_otp_uri == totp_knock.build_otpauth_uri(totp_secret)
      and str(td.get("otpauth_qr_data_uri", "")).startswith(
          "data:image/svg+xml;base64,")
      and re.fullmatch(r"[0-9]{6}", td.get("totp_code_6") or "") is not None
      and td.get("totp_code_6") == totp_knock.rfc6238_totp_code(
          totp_secret, int(time.time() // 30)),
      repr({k: td.get(k) for k in ("otpauth_uri", "totp_code_6")}))
qr_otp = base64.b64decode(
    td["otpauth_qr_data_uri"].split(",", 1)[1]).decode("utf-8")
check("otpauth 离线二维码可解码还原 SVG",
      qr_otp == qr_svg.make_qr_svg(gen_otp_uri) and qr_otp.startswith("<svg "))

# config_to_variables：draytek_totp 模式自动对齐为 TCP 纯 SYN
base_cfg_dt = json.loads(json.dumps(panel.load_config()))
base_cfg_dt["knock_protocol"] = "udp"
base_cfg_dt["totp_knock"] = {
    "enabled": True, "mode": "draytek_totp", "period": 30,
    "window": 1, "port_min": 20000, "port_max": 50000,
    "prefix_port1": 5555, "prefix_port2": 5556, "server": "",
}
v_dt = panel.config_to_variables(base_cfg_dt)
check("config_to_variables draytek_totp 自动把 KNOCK_PROTOCOL 设为 tcp",
      v_dt.get("KNOCK_PROTOCOL") == "tcp"
      and v_dt.get("TOTP_KNOCK_ENABLED") == "true"
      and v_dt.get("TOTP_K1_PORTS") == "5555"
      and v_dt.get("TOTP_K2_PORTS") == "5556",
      repr({k: v_dt.get(k) for k in (
          "KNOCK_PROTOCOL", "TOTP_KNOCK_ENABLED", "TOTP_K1_PORTS",
          "TOTP_K2_PORTS")}))
cfg_ghost = json.loads(json.dumps(base_cfg_dt))
cfg_ghost["totp_knock"]["mode"] = "ghost_4port"
check("config_to_variables ghost_4port 仍遵循用户 knock_protocol=udp",
      panel.config_to_variables(cfg_ghost).get("KNOCK_PROTOCOL") == "udp")
cfg_off_dt = json.loads(json.dumps(base_cfg_dt))
cfg_off_dt["totp_knock"]["enabled"] = False
cfg_off_dt["knock_protocol"] = "udp"
check("config_to_variables TOTP 关闭时不强制改协议",
      panel.config_to_variables(cfg_off_dt).get("KNOCK_PROTOCOL") == "udp")

# GET 脱敏 + 预览
r = client.get("/api/totp-knock/config", headers=HDRS, environ_base=ENV)
body_txt = r.get_data(as_text=True)
d = ((r.get_json() or {}).get("data") or {})
check("GET TOTP 配置绝不泄露密钥明文",
      totp_secret not in body_txt and d.get("keys_set") is True)
preview = d.get("preview") or {}
check("GET TOTP 配置返回当前窗口 4 端口预览与剩余秒数",
      isinstance(preview.get("current_ports"), list)
      and len(preview["current_ports"]) == 4
      and len(set(preview["current_ports"])) == 4
      and all(20000 <= p <= 50000 for p in preview["current_ports"])
      and 1 <= int(preview.get("remaining", 0)) <= 30,
      repr(preview))

# 导出客户端 JSON / file
r = client.post("/api/totp-knock/export-client", json={"server": "203.0.113.1"},
                headers=HDRS, environ_base=ENV)
ed = ((r.get_json() or {}).get("data") or {})
check("export-client 返回带密钥脚本、URI、二维码且 no-store",
      r.status_code == 200
      and totp_secret in (ed.get("client_script") or "")
      and ed.get("filename") == "totp_knock_client.py"
      and ed.get("server") == "203.0.113.1"
      and "server=203.0.113.1" in (ed.get("client_uri") or "")
      and str(ed.get("qr_data_uri", "")).startswith(
          "data:image/svg+xml;base64,")
      and r.headers.get("Cache-Control") == "no-store")
check("export-client 同时返回 secret / otpauth URI / 离线二维码 / totp_code_6",
      ed.get("secret") == totp_secret
      and ed.get("otpauth_uri") == totp_knock.build_otpauth_uri(totp_secret)
      and str(ed.get("otpauth_qr_data_uri", "")).startswith(
          "data:image/svg+xml;base64,")
      and re.fullmatch(r"[0-9]{6}", ed.get("totp_code_6") or "") is not None
      and ed.get("mode") == "ghost_4port")
qr_ed_otp = base64.b64decode(
    ed["otpauth_qr_data_uri"].split(",", 1)[1]).decode("utf-8")
check("export-client otpauth 二维码可解码还原 SVG",
      qr_ed_otp == qr_svg.make_qr_svg(ed["otpauth_uri"]))
r = client.post("/api/totp-knock/export-client",
                json={"format": "file", "server": "203.0.113.1"},
                headers=HDRS, environ_base=ENV)
check("export-client format=file 返回纯文本下载",
      r.status_code == 200
      and r.get_data(as_text=True) == ed.get("client_script")
      and r.headers.get("Content-Type") == "text/plain; charset=utf-8"
      and r.headers.get("Content-Disposition")
      == 'attachment; filename="totp_knock_client.py"'
      and r.headers.get("Cache-Control") == "no-store")

# 保存启用配置并把 rotator 写入替换成 fake nft
fake_calls = []
panel._totp_nft_batch_writer = lambda script: (fake_calls.append(script)
                                               or (True, ""))
try:
    r = client.post("/api/totp-knock/config", json={
        "enabled": True, "period": 30, "window": 1,
        "port_min": 20000, "port_max": 50000,
        "server": "203.0.113.1",
    }, headers=HDRS, environ_base=ENV)
    d = ((r.get_json() or {}).get("data") or {})
    check("POST TOTP 配置保存并同步启动 rotator",
          r.status_code == 200 and d.get("enabled") is True
          and d.get("server") == "203.0.113.1"
          and bool((d.get("runtime") or {}).get("running")))
    ok_refresh = _wait_until(lambda: bool(fake_calls), 3.0)
    check("rotator 启动后调用 nft 批处理刷新 5 set",
          ok_refresh and fake_calls[0].count(
              "flush set inet fw4 totp_knock") == 5)
    # DrayTek TOTP 配置与导出
    r_dt = client.post("/api/totp-knock/config", json={
        "enabled": True, "mode": "draytek_totp", "period": 60, "window": 1,
        "port_min": 20000, "port_max": 50000,
        "prefix_port1": 5555, "prefix_port2": 5556,
        "server": "203.0.113.1",
    }, headers=HDRS, environ_base=ENV)
    d_dt = ((r_dt.get_json() or {}).get("data") or {})
    check("POST TOTP draytek_totp 配置保存且周期强制 30 秒",
          r_dt.status_code == 200 and d_dt.get("enabled") is True
          and d_dt.get("mode") == "draytek_totp"
          and d_dt.get("period") == 30
          and d_dt.get("prefix_port1") == 5555
          and d_dt.get("prefix_port2") == 5556,
          "status=%s data=%r" % (r_dt.status_code, d_dt)[:200])
    dt_prev = d_dt.get("preview") or {}
    check("GET/POST draytek 视图含 6 位验证码与 4 步序列预览",
          re.fullmatch(r"[0-9]{6}", dt_prev.get("totp_code_6") or "") is not None
          and isinstance(dt_prev.get("current_ports"), list)
          and len(dt_prev["current_ports"]) == 4
          and dt_prev["current_ports"][:2] == [5555, 5556]
          and 1000 <= dt_prev["current_ports"][2] <= 1999
          and 2000 <= dt_prev["current_ports"][3] <= 2999,
          repr(dt_prev))
    fake_calls.clear()
    check("draytek rotator 刷新脚本写入固定前置端口 5555/5556",
          totp_knock.get_rotator().refresh_now()
          and bool(fake_calls)
          and "totp_knock1 { 5555 }" in fake_calls[-1]
          and "totp_knock2 { 5556 }" in fake_calls[-1]
          and "totp_knock3 {" in fake_calls[-1],
          (fake_calls[-1][:200] if fake_calls else ""))
    r_get_dt = client.get("/api/totp-knock/config",
                          headers=HDRS, environ_base=ENV)
    check("GET TOTP draytek 视图仍不泄露密钥明文",
          totp_secret not in r_get_dt.get_data(as_text=True))
    r_exp_dt = client.post("/api/totp-knock/export-client",
                           json={"server": "203.0.113.1"},
                           headers=HDRS, environ_base=ENV)
    ed_dt = ((r_exp_dt.get_json() or {}).get("data") or {})
    check("draytek export-client 返回 RFC6238 TCP SYN 脚本与 otpauth",
          r_exp_dt.status_code == 200
          and ed_dt.get("mode") == "draytek_totp"
          and ed_dt.get("knock_protocol") == "tcp"
          and "rfc6238_code" in (ed_dt.get("client_script") or "")
          and "PREFIX_PORT1 = 5555" in (ed_dt.get("client_script") or "")
          and ed_dt.get("otpauth_uri") == totp_knock.build_otpauth_uri(totp_secret)
          and ed_dt.get("secret") == totp_secret
          and re.fullmatch(r"[0-9]{6}", ed_dt.get("totp_code_6") or "") is not None,
          "status=%s mode=%r proto=%r" % (
              r_exp_dt.status_code, ed_dt.get("mode"),
              ed_dt.get("knock_protocol")))
    for label, bad_dt in (
            ("mode 非法", {"mode": "bad"}),
            ("prefix 落在动态区间", {"mode": "draytek_totp",
                                    "prefix_port1": 1553}),
            ("prefix 与 5443 冲突", {"mode": "draytek_totp",
                                    "prefix_port1": 5443}),
    ):
        b = {"enabled": True, "period": 30, "window": 1,
             "port_min": 20000, "port_max": 50000,
             "prefix_port1": 5555, "prefix_port2": 5556, "server": ""}
        b.update(bad_dt)
        rb = client.post("/api/totp-knock/config", json=b,
                         headers=HDRS, environ_base=ENV)
        check("POST TOTP draytek 配置拒绝 %s" % label,
              rb.status_code == 400, "status=%s" % rb.status_code)
finally:
    r = client.post("/api/totp-knock/config", json={
        "enabled": False, "period": 30, "window": 1,
        "port_min": 20000, "port_max": 50000,
        "server": "203.0.113.1",
    }, headers=HDRS, environ_base=ENV)
    d = ((r.get_json() or {}).get("data") or {})
    totp_knock.stop_rotator()
    check("POST TOTP 关闭配置同步停止 rotator",
          r.status_code == 200 and d.get("enabled") is False
          and not ((d.get("runtime") or {}).get("running")))

# 连续两次重新生成密钥：第二次响应返回新密钥 preview/runtime 且验证码一致
r_g1 = client.post("/api/totp-knock/generate-secret", json={},
                   headers=HDRS, environ_base=ENV)
d_g1 = ((r_g1.get_json() or {}).get("data") or {})
r_g2 = client.post("/api/totp-knock/generate-secret", json={},
                   headers=HDRS, environ_base=ENV)
d_g2 = ((r_g2.get_json() or {}).get("data") or {})
p_g1 = d_g1.get("preview") or {}
p_g2 = d_g2.get("preview") or {}
conf_g = totp_knock.merge_totp_knock_config(panel.load_config())
if p_g2.get("step") is None:
    expect_g2_ports = []
elif conf_g["mode"] == "draytek_totp":
    expect_g2_ports = list(totp_knock.derive_draytek_ports(
        d_g2.get("secret") or "", p_g2.get("step"),
        conf_g["prefix_port1"], conf_g["prefix_port2"]))
else:
    expect_g2_ports = list(totp_knock.derive_ports(
        d_g2.get("secret") or "", p_g2.get("step"),
        conf_g["port_min"], conf_g["port_max"]))
check("重复 generate-secret 返回新 preview/runtime 且验证码与预览一致",
      r_g1.status_code == 200 and r_g2.status_code == 200
      and bool(d_g1.get("secret")) and bool(d_g2.get("secret"))
      and d_g1.get("secret") != d_g2.get("secret")
      and isinstance(p_g2, dict) and bool(p_g2)
      and isinstance(d_g2.get("runtime"), dict)
      and p_g2.get("totp_code_6") == d_g2.get("totp_code_6")
      and re.fullmatch(r"[0-9]{6}", p_g2.get("totp_code_6") or "") is not None,
      repr({"p2": p_g2, "code": d_g2.get("totp_code_6"),
            "runtime": d_g2.get("runtime")}))
check("重复 generate-secret 的 preview 端口与新密钥一致且不同于旧密钥",
      expect_g2_ports == list(p_g2.get("current_ports") or [])
      and list(p_g1.get("current_ports") or []) != list(p_g2.get("current_ports") or []),
      "old=%r new=%r expect=%r actual=%r" % (
          p_g1.get("current_ports"), p_g2.get("current_ports"),
          expect_g2_ports, p_g2.get("current_ports")))

# _apply_ruleset_locked 成功后自动刷新 TOTP 内核集合
class _FakeRotator:
    def __init__(self):
        self.calls = 0

    def refresh_now(self):
        self.calls += 1
        return True


_fake_rot = _FakeRotator()
_orig_get_rotator = totp_knock.get_rotator
_orig_build_rules = panel.build_rules
_orig_rules_path = panel.RULES_PATH
_orig_perm_guard = panel._ruleset_perm_guard
_orig_ipv6_cron = panel._ensure_ipv6_cron
_orig_run = panel.subprocess.run


class _FakeProc:
    def __init__(self):
        self.returncode = 0
        self.stdout = ""
        self.stderr = ""


_expect_dir = os.path.join(TD, "apply-refresh")
os.makedirs(_expect_dir, exist_ok=True)
panel.RULES_PATH = os.path.join(_expect_dir, "rules.nft")
panel.build_rules = lambda cfg: "table inet fw4 {}\n"
panel._ruleset_perm_guard = lambda: (True, "")
panel._ensure_ipv6_cron = lambda: None
panel.subprocess.run = lambda *a, **kw: _FakeProc()
totp_knock.get_rotator = lambda: _fake_rot
try:
    cfg_apply = json.loads(json.dumps(panel.load_config()))
    cfg_apply["china_ip_block"] = False
    cfg_apply["totp_knock"] = {
        "enabled": True, "mode": "ghost_4port", "period": 30,
        "window": 1, "port_min": 20000, "port_max": 50000,
        "prefix_port1": 5555, "prefix_port2": 5556, "server": "",
    }
    ok_apply, msg_apply = panel._apply_ruleset_locked(cfg_apply)
    check("_apply_ruleset_locked 成功后自动调用 rotator.refresh_now",
          ok_apply and _fake_rot.calls == 1,
          "ok=%s msg=%s calls=%d" % (ok_apply, msg_apply,
                                     _fake_rot.calls))
    cfg_apply["totp_knock"]["enabled"] = False
    ok_apply2, msg_apply2 = panel._apply_ruleset_locked(cfg_apply)
    check("_apply_ruleset_locked 在 TOTP 关闭时不调用 refresh_now",
          ok_apply2 and _fake_rot.calls == 1,
          "ok=%s msg=%s calls=%d" % (ok_apply2, msg_apply2,
                                     _fake_rot.calls))
finally:
    totp_knock.get_rotator = _orig_get_rotator
    panel.build_rules = _orig_build_rules
    panel.RULES_PATH = _orig_rules_path
    panel._ruleset_perm_guard = _orig_perm_guard
    panel._ensure_ipv6_cron = _orig_ipv6_cron
    panel.subprocess.run = _orig_run

# 独占字段与 /api/config 剥除保护
check("TOTP_KNOCK_OWNED_CONFIG_KEYS 含 totp_knock",
      "totp_knock" in panel.TOTP_KNOCK_OWNED_CONFIG_KEYS)
preview_keys_src = ""
try:
    src = open(os.path.join(BACKEND, "app.py"), encoding="utf-8").read()
    i_preview = src.index("def preview_rules_changes")
    i_next = src.index("\n@app.route", i_preview + 10)
    preview_keys_src = src[i_preview:i_next]
except Exception:
    preview_keys_src = ""
check("preview-changes 剥除 TOTP_KNOCK_OWNED_CONFIG_KEYS",
      "for k in TOTP_KNOCK_OWNED_CONFIG_KEYS" in preview_keys_src)
app_src = open(os.path.join(BACKEND, "app.py"), encoding="utf-8").read()
i_w = app_src.index("def _totp_nft_batch_writer(")
i_w_end = app_src.index("\ndef _totp_view_data", i_w)
writer_src = app_src[i_w:i_w_end]
check("_totp_nft_batch_writer 在 _FW_APPLY_LOCK 内调用 nft -f -",
      "with _FW_APPLY_LOCK:" in writer_src
      and "['nft', '-f', '-']" in writer_src)
deploy_src = open(os.path.join(ROOT, "tools", "deploy.sh"),
                  encoding="utf-8").read()
check("deploy.sh 独立校验 backend/totp_knock.py（既有模块循环行未改）",
      '_totp_mod_real="$APP_DIR/backend/totp_knock.py"' in deploy_src
      and 'md5sum "$SRC/backend/totp_knock.py"' in deploy_src
      and "for _extra_mod in wg_vpn.py qr_svg.py spa_fwknop.py platform_mode.py wan_detect.py standalone_proxy.py; do" in deploy_src)


print("\n" + "=" * 60)
print("  通过 %d / 失败 %d / 跳过 %d" % (len(PASS), len(FAIL), len(SKIP)))
if SKIP:
    for s in SKIP:
        print("  [SKIP] " + s)
print("=" * 60)
sys.exit(1 if FAIL else 0)
