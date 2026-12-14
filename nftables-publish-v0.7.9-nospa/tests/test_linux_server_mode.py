#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux 云服务器模式（阶段 1：后端平台适配层）的行为级判据。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_linux_server_mode.py

覆盖：
  · 平台判定（默认 openwrt / 显式触发才切 linux_server）
  · 云服务器规则模板渲染（不整机清空、不做私网反伪造、SSH 放行开关、敲门状态机）
  · 面板回环放行、/api/auth/status 的 platform 字段、/api/config 的 SSH 配置读写
  · knock_notify 的 journalctl 适配
  · nft 语法预检（本机有 nft 命令才跑）

本测试不碰任何真机：所有外部命令（systemctl / nginx / nft）都用替身执行或跳过。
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

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name + (("  — %s" % detail) if detail else ""))


def sec(title):
    print("\n=== %s ===" % title)


sys.path.insert(0, BACKEND)
import platform_mode      # noqa: E402
import template_engine    # noqa: E402
import knock_notify       # noqa: E402


sec("1. 平台判定：默认 openwrt，显式触发才切 linux_server")

_orig_env = os.environ.pop(platform_mode.PLATFORM_ENV, None)
try:
    check("默认平台是 openwrt", platform_mode.get_platform() == "openwrt")
    check("判定不依赖 /etc/openwrt_release（开发机是 Ubuntu 也不会误切）",
          platform_mode.get_platform() == "openwrt",
          "本机是否存在该文件: %s" % os.path.exists("/etc/openwrt_release"))
    check("配置里 platform=linux_server 触发切换",
          platform_mode.get_platform({"platform": "linux_server"}) == "linux_server")
    check("配置里其它值或缺省都不触发切换",
          platform_mode.get_platform({"platform": "openwrt"}) == "openwrt"
          and platform_mode.get_platform({"platform": "bogus"}) == "openwrt"
          and platform_mode.get_platform({}) == "openwrt"
          and platform_mode.get_platform(None) == "openwrt")
    os.environ[platform_mode.PLATFORM_ENV] = "linux_server"
    check("环境变量触发切换", platform_mode.get_platform() == "linux_server",
          "环境变量 %s" % platform_mode.PLATFORM_ENV)
    os.environ[platform_mode.PLATFORM_ENV] = "bogus"
    check("环境变量值不合法时不切换", platform_mode.get_platform() == "openwrt")
    check("is_linux_server 与 get_platform 口径一致",
          platform_mode.is_linux_server({"platform": "linux_server"}) is True
          and platform_mode.is_linux_server() is False
          and platform_mode.is_linux_server({"platform": "openwrt"}) is False)
    check("表名：linux_server → ghost_fw，openwrt → fw4",
          platform_mode.nft_table_name({"platform": "linux_server"}) == "ghost_fw"
          and platform_mode.nft_table_name() == "fw4"
          and platform_mode.nft_table_name({"platform": "openwrt"}) == "fw4")
finally:
    os.environ.pop(platform_mode.PLATFORM_ENV, None)
    if _orig_env is not None:
        os.environ[platform_mode.PLATFORM_ENV] = _orig_env


sec("2. 平台辅助函数：sshd 端口 / journalctl / nginx systemd")

_sshd_td = tempfile.mkdtemp(prefix="sshd-cfg-")
_sshd_path = os.path.join(_sshd_td, "sshd_config")
with open(_sshd_path, "w", encoding="utf-8") as _f:
    _f.write("#Port 2222\nPort 2022\n")
check("detect_sshd_port 跳过被注释的端口，取下一个有效值",
      platform_mode.detect_sshd_port(_sshd_path) == 2022,
      "实际=%s" % platform_mode.detect_sshd_port(_sshd_path))

with open(_sshd_path, "w", encoding="utf-8") as _f:
    _f.write("Port 2222\nPort 2200\n")
check("多个 Port 取第一个", platform_mode.detect_sshd_port(_sshd_path) == 2222)

with open(_sshd_path, "w", encoding="utf-8") as _f:
    _f.write("Port 0\nPort 70000\nPort abc\n")
check("越界或非数字的端口一律跳过，回落 22",
      platform_mode.detect_sshd_port(_sshd_path) == 22,
      "实际=%s" % platform_mode.detect_sshd_port(_sshd_path))

check("sshd_config 不存在时回落 22",
      platform_mode.detect_sshd_port(os.path.join(_sshd_td, "nope")) == 22)

_jout, _jerr = platform_mode.read_kernel_logs_journalctl(limit=5)
if shutil.which("journalctl"):
    check("read_kernel_logs_journalctl 返回 (文本, 空错误)",
          isinstance(_jout, str) and _jerr == "",
          "err=%r" % _jerr)
else:
    check("journalctl 不存在时返回错误信息而不是崩", _jerr != "",
          "err=%r" % _jerr)


class _FakeProc:
    def __init__(self, rc, err=""):
        self.returncode = rc
        self.stderr = err
        self.stdout = ""


_calls = []


def _fake_run_factory(plan):
    def _fake_run(cmd, **kw):
        _calls.append(list(cmd))
        return plan.get(cmd[0], _FakeProc(1, "boom"))
    return _fake_run


_orig_run = platform_mode.subprocess.run
try:
    platform_mode.subprocess.run = _fake_run_factory({"systemctl": _FakeProc(0)})
    _calls.clear()
    _ok, _msg = platform_mode.reload_nginx_systemd()
    check("systemctl reload nginx 成功即返回成功",
          _ok is True and _calls[0][:3] == ["systemctl", "reload", "nginx"],
          "调用=%s" % _calls)

    platform_mode.subprocess.run = _fake_run_factory({})
    _calls.clear()
    _ok2, _msg2 = platform_mode.reload_nginx_systemd()
    check("systemctl 与 nginx -s reload 都失败时返回失败",
          _ok2 is False and isinstance(_msg2, str) and _msg2 != "",
          "msg=%r" % _msg2)
finally:
    platform_mode.subprocess.run = _orig_run


sec("3. 云服务器规则模板渲染")


def _vars(platform, **extra):
    v = {
        "PLATFORM": platform,
        "KNOCK1_PORT": "1", "KNOCK2_PORT": "2",
        "KNOCK3_PORT": "3", "KNOCK4_PORT": "4",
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
    }
    v.update(extra)
    return v


def _code_lines(rules):
    """去掉注释与空行，只留可执行语句（注释里出现关键字不算数）。"""
    out = []
    for line in rules.splitlines():
        s = line.split("#", 1)[0].strip()
        if s:
            out.append(s)
    return out


srv_rules = template_engine.generate_rules(_vars("linux_server"), {})
srv_code = _code_lines(srv_rules)

check("渲染结果以独立表原子重建开头（add / delete / table）",
      "add table inet ghost_fw" in srv_code
      and "delete table inet ghost_fw" in srv_code
      and "table inet ghost_fw {" in srv_code,
      "前 6 行可执行语句=%s" % srv_code[:6])
check("渲染结果里没有清空整机规则集的语句",
      not any("flush ruleset" in s for s in srv_code)
      and not any(s.startswith("flush table") for s in srv_code),
      "整机清空会把 Docker / Tailscale 的表一起清掉")
check("没有私网反伪造 drop（10/8、172.16/12、192.168/16、169.254/16）",
      not any(("10.0.0.0/8" in s or "172.16.0.0/12" in s
               or "192.168.0.0/16" in s or "169.254.0.0/16" in s)
              for s in srv_code),
      "云主机上这些段是合法来源，不能一刀切")
check("没有转发链 / NAT 链 / masquerade",
      not any(re.match(r"'chain\s+(forward|prerouting|postrouting)\b", s)
              for s in srv_code)
      and not any("masquerade" in s for s in srv_code),
      "云服务器自己就是终点，不改宿主机 NAT")
check("没有 PPPoE 相关规则",
      not any(("0x8863" in s or "0x8864" in s or "0xc021" in s)
              for s in srv_code))
check("input 链是 filter hook + policy drop",
      any("hook input priority filter; policy drop;" in s for s in srv_code))
check("放行回环 iifname lo",
      any('iifname "lo" accept' in s for s in srv_code))
check("放行云厂商元数据 169.254.169.254",
      any("ip saddr 169.254.169.254 accept" in s for s in srv_code))
check("established/related 放行 + invalid 丢弃",
      any("ct state { established, related } accept" in s for s in srv_code)
      and any("ct state invalid drop" in s for s in srv_code))
check("ICMP / ICMPv6 有限速放行",
      any("icmp type" in s and "limit rate" in s for s in srv_code)
      and any("icmpv6 type" in s and "limit rate" in s for s in srv_code))
check("放行 DHCP 客户端 68 / 546",
      any("udp dport 68 accept" in s for s in srv_code)
      and any("udp dport 546 accept" in s for s in srv_code))
check("恶意扫描端口拦截与 OpenWrt 一致",
      any("tcp dport { 25, 135, 139, 445, 1433, 3389 }" in s for s in srv_code)
      and any("udp dport { 137, 123, 138, 1900, 5353 }" in s for s in srv_code))
check("黑名单拦截存在（@blacklist4 / @blacklist6）",
      any("@blacklist4" in s and s.endswith("drop") for s in srv_code)
      and any("@blacklist6" in s and s.endswith("drop") for s in srv_code))
_bi4 = next((i for i, s in enumerate(srv_code) if "@blacklist4" in s), -1)
_est = next((i for i, s in enumerate(srv_code) if "established, related" in s), -1)
check("黑名单排在 established accept 之前（否则拉黑对进行中的会话无效）",
      _bi4 >= 0 and _est >= 0 and _bi4 < _est,
      "blacklist@%d established@%d" % (_bi4, _est))
check("白名单放行（allowed4/6 → tcp_services / udp_services）",
      any("ip saddr @allowed4 tcp dport @tcp_services accept" in s for s in srv_code)
      and any("ip saddr @allowed4 udp dport @udp_services accept" in s for s in srv_code)
      and any("ip6 saddr @allowed6 tcp dport @tcp_services accept" in s for s in srv_code)
      and any("ip6 saddr @allowed6 udp dport @udp_services accept" in s for s in srv_code))
check("敲门规则不绑 iifname（云主机网卡名不稳定）",
      not any("iifname" in s and "knock" in s.lower() for s in srv_code)
      and any("jump knock_v4" in s for s in srv_code)
      and any("jump knock_v6" in s for s in srv_code))
check("敲门状态机 4 步齐全（knock1_done4 到 knock3_done4 / knock1_done6 到 knock3_done6）",
      all(("@knock%d_done4" % i) in srv_rules for i in (1, 2, 3))
      and all(("@knock%d_done6" % i) in srv_rules for i in (1, 2, 3)))
check("敲门限流集合是 dynamic,timeout 2m",
      "flags dynamic,timeout;\n        timeout 2m;" in srv_rules)
check("白名单集合 5 小时",
      "flags timeout;\n        timeout 5h;" in srv_rules)
check("没有遗留的占位符",
      not any(p in srv_rules for p in ("# PORT_SETS_BLOCK", "# SERVER_SSH_RULE_BLOCK",
                                       "# CHINA_IP_FILTER_BLOCK", "# CHINA_IP_SET_BLOCK",
                                       "# ALLOWED4_ELEMENTS", "# BLACKLIST4_ELEMENTS")),
      "占位符残留会让 nft 加载失败或留下无效规则")

_prefixes = set(re.findall(r'log prefix "(\[[^"]+KNOCK4-SUCCEED\])\s*"', srv_rules))
check("模板里的敲门成功日志前缀与 knock_notify 正则一致",
      _prefixes == {"[WAN-KNOCK4-SUCCEED]"}
      and any('log prefix "[WAN-KNOCK4-SUCCEED] "' in s for s in srv_code),
      "模板里的前缀=%s" % sorted(_prefixes))
_ev_prefix = (knock_notify.parse_knock_log_line(
    "kernel: %s IN=eth0 SRC=203.0.113.9" % list(_prefixes)[0])
    if _prefixes else None)
check("用模板里的前缀造一条内核日志，通知器能解析出敲门成功事件",
      _ev_prefix is not None and _ev_prefix["src_ip"] == "203.0.113.9",
      "实际=%r" % (_ev_prefix,))

_ssh_on = template_engine.generate_rules(
    _vars("linux_server", SERVER_SSH_RULE_BLOCK=
          '        tcp dport 22 accept comment "server-ssh"'), {})
_ssh_off = template_engine.generate_rules(
    _vars("linux_server", SERVER_SSH_RULE_BLOCK=""), {})
_ssh_2222 = template_engine.generate_rules(
    _vars("linux_server", SERVER_SSH_RULE_BLOCK=
          '        tcp dport 2222 accept comment "server-ssh"'), {})
check("SSH 直放打开时生成 tcp dport 22 accept",
      'tcp dport 22 accept comment "server-ssh"' in _ssh_on)
check("SSH 直放关闭时不生成任何 SSH 放行",
      "server-ssh" not in _ssh_off
      and not any(re.search(r"tcp dport \d+ accept", s) for s in _code_lines(_ssh_off)))
check("自定义端口 2222 生效",
      'tcp dport 2222 accept comment "server-ssh"' in _ssh_2222
      and "tcp dport 22 accept" not in _ssh_2222)

_ow_rules = template_engine.generate_rules(_vars("openwrt"), {})
_ow_code = _code_lines(_ow_rules)
check("OpenWrt 模式仍然用 fw4 表 + 整机接管",
      "table inet fw4 {" in _ow_code and "flush ruleset" in _ow_code)
check("OpenWrt 模式不含云服务器的 SSH 直放",
      "server-ssh" not in _ow_rules)


sec("4. 面板：回环放行、auth status 的 platform、SSH 配置读写")

APP_TD = tempfile.mkdtemp(prefix="linux-server-app-")
APP_CFG = os.path.join(APP_TD, "config.json")
APP_PWD = os.path.join(APP_TD, "password")
APP_SEC = os.path.join(APP_TD, "secret")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")

_srv_cfg = {
    "platform": "linux_server",
    "lan_subnet4": "192.168.100.0/24",
    "access_mode": "lan",
    "knock_notify": dict(knock_notify.DEFAULT_NOTIFY_CONFIG),
}
with open(APP_CFG, "w", encoding="utf-8") as _f:
    json.dump(_srv_cfg, _f)

os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(APP_TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(APP_TD, "audit.log"),
})

_spec = ilu.spec_from_file_location("_nftapp_linux_server",
                                   os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG

# china-ips 片段脚本必须跟规则集用同一个表名：写死 fw4 的话，云服务器
# （表名 ghost_fw）加载规则集时 include 会报「No such file or directory」。
check("china-ips 片段脚本不再写死 inet fw4 表名",
      "flush set inet fw4 china_ipv4" not in panel.CHINA_IPS_SCRIPT
      and "add element inet fw4 china_ipv4" not in panel.CHINA_IPS_SCRIPT)
check("china-ips 片段脚本支持按平台指定表名",
      "CHINA_IPS_NFT_TABLE" in panel.CHINA_IPS_SCRIPT
      and 'os.environ.get("NFT_TABLE", "fw4")' in panel.CHINA_IPS_SCRIPT)
check("云服务器的平台表名是 ghost_fw（片段与规则集同表）",
      platform_mode.nft_table_name({"platform": "linux_server"}) == "ghost_fw")

client = panel.app.test_client()
# Host 头必须与 session 的 base_url 一致，否则浏览器端不会带上会话 cookie
LOOP_ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
LOOP_HDR = {"Host": "127.0.0.1:5443"}

panel._NETS_CACHE.update(path=None, mtime=None, nets=None)
_nets = panel._panel_allowed_networks()
_nets_str = [str(n) for n in _nets]
check("云服务器模式默认放行 127.0.0.1/32",
      "127.0.0.1/32" in _nets_str,
      "实际网段=%s" % _nets_str)

_r = client.get("/api/auth/status", headers=LOOP_HDR, environ_base=LOOP_ENV)
_j = _r.get_json()
check("/api/auth/status 返回 platform=linux_server",
      _r.status_code == 200 and _j.get("data", {}).get("platform") == "linux_server",
      "返回=%s" % json.dumps(_j.get("data", {}), ensure_ascii=False)[:200])

with client.session_transaction(base_url="https://127.0.0.1:5443") as _sess:
    _sess["authenticated"] = True
    _sess["username"] = "admin"
    _sess["auth_epoch"] = panel._current_token_epoch()
    _sess["last_active"] = time.time()

_r = client.get("/api/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
_cfg = _r.get_json()
check("/api/config 返回 server_ssh_open / server_ssh_port",
      _cfg.get("server_ssh_open") is True and _cfg.get("server_ssh_port") == 22,
      "实际=%r / %r" % (_cfg.get("server_ssh_open"), _cfg.get("server_ssh_port")))
check("/api/config 返回 platform", _cfg.get("platform") == "linux_server")

def _fresh_rev():
    """每次 POST 前取一份最新的 config_rev（版本闸要求带）。"""
    _g = client.get("/api/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
    return _g.get_json().get("config_rev", "")


_post = dict(_cfg)
_post.pop("success", None)
_post.pop("config_rev", None)
_post["server_ssh_open"] = False
_post["server_ssh_port"] = 2200
_post["config_rev"] = _cfg["config_rev"]
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/config 保存 server_ssh_open=False / server_ssh_port=2200",
      _r.status_code == 200,
      "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:160]))
with open(APP_CFG, encoding="utf-8") as _f:
    _disk = json.load(_f)
check("SSH 配置已落盘",
      _disk.get("server_ssh_open") is False and _disk.get("server_ssh_port") == 2200,
      "实际=%r / %r" % (_disk.get("server_ssh_open"), _disk.get("server_ssh_port")))

_post["server_ssh_port"] = 70000
_post["config_rev"] = _fresh_rev()
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("server_ssh_port 越界被拒（400）",
      _r.status_code == 400,
      "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:160]))

_post["server_ssh_port"] = "abc"
_post["config_rev"] = _fresh_rev()
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("server_ssh_port 非数字被拒（400）", _r.status_code == 400,
      "status=%s" % _r.status_code)

_post["server_ssh_open"] = "yes"
_post["server_ssh_port"] = 22
_post["config_rev"] = _fresh_rev()
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("server_ssh_open 非布尔被拒（400）", _r.status_code == 400,
      "status=%s" % _r.status_code)

_disk["server_ssh_open"] = True
_disk["server_ssh_port"] = 2200
_disk_rules = panel.build_rules(_disk)
check("规则里按配置渲染 SSH 直放端口",
      'tcp dport 2200 accept comment "server-ssh"' in _disk_rules
      and "tcp dport 22 accept" not in _disk_rules)
_disk["server_ssh_open"] = False
_disk_rules2 = panel.build_rules(_disk)
check("关掉直放后规则里没有 SSH 直放", "server-ssh" not in _disk_rules2)
check("OpenWrt 配置不受影响（仍走 fw4 表）",
      "table inet fw4 {" in panel.build_rules(dict(_disk, platform="openwrt")))


sec("5. knock_notify：journalctl 适配")

_n_server = knock_notify.KnockNotifier(config_loader=lambda: {"platform": "linux_server"})
_n_ow = knock_notify.KnockNotifier(config_loader=lambda: {})
check("云服务器模式下日志来源是 journalctl",
      _n_server._log_source() == "journalctl",
      "实际=%s" % _n_server._log_source())
check("OpenWrt 模式仍是 logread（本机无 logread 时按 journalctl 兜底）",
      _n_ow._log_source() in ("logread", "journalctl"),
      "实际=%s" % _n_ow._log_source())
_st = _n_server.status()
check("status 里有 log_source 字段", _st.get("log_source") == "journalctl")
check("status 保留 logread_available 字段（旧前端兼容）",
      "logread_available" in _st)
check("全局 status（未启动监听器）也带 log_source",
      "log_source" in knock_notify.get_watcher_status())

_ev = knock_notify.parse_knock_log_line(
    "Dec 14 09:14:00 srv kernel: [WAN-KNOCK4-SUCCEED] IN=eth0 OUT= "
    "SRC=203.0.113.9 DST=10.0.0.5 PROTO=UDP")
check("journalctl 格式的敲门成功日志能解析出事件",
      _ev is not None and _ev["src_ip"] == "203.0.113.9" and _ev["scope"] == "WAN",
      "实际=%r" % (_ev,))

_jc = shutil.which("journalctl")
if not _jc:
    check("本机没有 journalctl → 跳过监听命令检查", True, "跳过")
else:
    _captured = {}
    _orig_popen = knock_notify.subprocess.Popen

    def _fake_popen(cmd, **kw):
        _captured["cmd"] = list(cmd)
        _n_server._stop.set()
        raise OSError("测试用替身")

    knock_notify.subprocess.Popen = _fake_popen
    try:
        _n_server._watcher_loop()
    finally:
        knock_notify.subprocess.Popen = _orig_popen
    check("云服务器下监听命令是 journalctl -k -f -n 0 --no-pager",
          _captured.get("cmd") == [_jc, "-k", "-f", "-n", "0", "--no-pager"],
          "实际=%s" % _captured.get("cmd"))


sec("6. nft 语法预检（本机有 nft 命令才跑）")

_nft = shutil.which("nft")
if not _nft:
    # nft 常装在 /usr/sbin（非 root 用户的 PATH 里通常没有）
    for _p in ("/usr/sbin/nft", "/sbin/nft"):
        if os.path.isfile(_p) and os.access(_p, os.X_OK):
            _nft = _p
            break
if not _nft:
    check("本机没有 nft 命令 → 跳过语法预检", True, "跳过")
else:
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False,
                                     encoding="utf-8") as _tf:
        _tf.write(srv_rules)
        _nft_path = _tf.name
    try:
        _proc = subprocess.run([_nft, "-c", "-f", _nft_path],
                               capture_output=True, text=True, timeout=30)
        if _proc.returncode == 0:
            check("nft -c -f 语法检查通过", True)
        elif "Operation not permitted" in (_proc.stderr or ""):
            # 没有 root：nft 要连 netlink 初始化缓存。用隔离的网络命名空间拿
            # 一份假 root 做完整校验 —— 一次性命名空间，**不影响宿主机规则**。
            _unshare = shutil.which("unshare")
            if not _unshare:
                check("nft -c -f 需要 root → 跳过（不是语法问题）", True,
                      (_proc.stderr or "").strip()[:120])
            else:
                _p2 = subprocess.run([_unshare, "-Urn", _nft, "-c", "-f", _nft_path],
                                     capture_output=True, text=True, timeout=30)
                if _p2.returncode == 0:
                    check("nft -c -f 在隔离网络命名空间内语法检查通过", True,
                          "（一次性命名空间，不影响宿主机规则）")
                else:
                    check("nft -c -f 语法检查通过", False,
                          (_p2.stderr or "").strip()[:300])
        else:
            check("nft -c -f 语法检查通过", False,
                  (_proc.stderr or "").strip()[:300])
    finally:
        os.unlink(_nft_path)


sec("7. 防锁死：linux_server 模式跳过启动自动恢复 + 按平台查表")


class _FakeProc:
    def __init__(self, rc=0, out=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = ""


class _FakeSub:
    """app.subprocess 的替身：把每次 nft 调用记下来。"""

    TimeoutExpired = TimeoutError
    OSError = OSError

    def __init__(self, rec, rc=0, out=""):
        self.rec = rec
        self.rc = rc
        self.out = out

    def run(self, cmd, *a, **kw):
        self.rec.append(list(cmd))
        return _FakeProc(self.rc, self.out)


_orig_sub = panel.subprocess
_orig_lockdown = panel._apply_basic_lockdown
_orig_is_empty = panel._ruleset_is_empty
_orig_cfg_path = panel.CONFIG_PATH
_orig_rules_path = panel.RULES_PATH
_orig_load_cfg = panel.load_config
_orig_corrupted = panel._config_corrupted
_orig_apply_rs = panel._apply_ruleset
_orig_try_apply = panel._try_apply_rules_file
_saved_env = os.environ.pop(platform_mode.PLATFORM_ENV, None)

# 两份配置：云服务器（platform=linux_server）与 OpenWrt（没有 platform 字段）
_SRV_CFG = os.path.join(APP_TD, "srv-platform-config.json")
_OW_CFG = os.path.join(APP_TD, "openwrt-config.json")
with open(_SRV_CFG, "w", encoding="utf-8") as _f:
    json.dump({"platform": "linux_server", "lan_if": "eth0"}, _f)
with open(_OW_CFG, "w", encoding="utf-8") as _f:
    json.dump({"lan_if": "br-lan"}, _f)

# ── 7.1 环境变量触发：linux_server 直接跳过，连表都不查 ──────────
_rec = []
_lock = []
panel.CONFIG_PATH = _SRV_CFG
panel.subprocess = _FakeSub(_rec, rc=1)
panel._apply_basic_lockdown = lambda *a, **k: (_lock.append(1), True)[1]
os.environ[platform_mode.PLATFORM_ENV] = "linux_server"
try:
    panel._auto_recover_ruleset_if_empty()
finally:
    os.environ.pop(platform_mode.PLATFORM_ENV, None)
    panel.subprocess = _orig_sub
    panel._apply_basic_lockdown = _orig_lockdown
check("linux_server 模式跳过启动自动恢复（不发 nft、不装 basic lockdown）",
      not _rec and not _lock,
      "nft 调用=%s lockdown=%s" % (_rec, _lock))

# ── 7.2 配置里的 platform=linux_server 同样跳过（不靠环境变量）──
_rec2 = []
_lock2 = []
panel.CONFIG_PATH = _SRV_CFG
panel.subprocess = _FakeSub(_rec2, rc=1)
panel._apply_basic_lockdown = lambda *a, **k: (_lock2.append(1), True)[1]
try:
    panel._auto_recover_ruleset_if_empty()
finally:
    panel.subprocess = _orig_sub
    panel._apply_basic_lockdown = _orig_lockdown
check("配置里 platform=linux_server 也跳过启动自动恢复",
      not _rec2 and not _lock2,
      "nft 调用=%s lockdown=%s" % (_rec2, _lock2))

# ── 7.3 linux_server 查表用 ghost_fw ────────────────────────────
panel.CONFIG_PATH = _SRV_CFG
_rec3 = []
panel.subprocess = _FakeSub(_rec3, rc=1)
try:
    panel._ruleset_is_empty()
    panel._ruleset_is_functional()
finally:
    panel.subprocess = _orig_sub
check("linux_server 模式查的是 inet ghost_fw（不是 fw4）",
      _rec3 == [["nft", "list", "table", "inet", "ghost_fw"]] * 2,
      "调用=%s" % _rec3)

# ── 7.4 OpenWrt 模式仍然查 fw4 ──────────────────────────────────
panel.CONFIG_PATH = _OW_CFG
_rec4 = []
panel.subprocess = _FakeSub(_rec4, rc=1)
try:
    panel._ruleset_is_empty()
    panel._ruleset_is_functional()
finally:
    panel.subprocess = _orig_sub
check("OpenWrt 模式仍然查 inet fw4",
      _rec4 == [["nft", "list", "table", "inet", "fw4"]] * 2,
      "调用=%s" % _rec4)

# ── 7.5 OpenWrt 模式不被这条「跳过」逻辑误伤：恢复链照旧执行 ────
panel.CONFIG_PATH = _OW_CFG
panel.RULES_PATH = os.path.join(APP_TD, "rules-not-exist.nft")
_seen = []
_lock3 = []
panel._ruleset_is_empty = lambda: (_seen.append("is_empty"), True)[1]
panel._try_apply_rules_file = lambda p: False
panel._apply_ruleset = lambda cfg: (False, "桩")
panel.load_config = lambda: {"lan_if": "br-lan"}
panel._config_corrupted = lambda: (False, "")
panel._apply_basic_lockdown = lambda *a, **k: (_lock3.append(1), True)[1]
try:
    panel._auto_recover_ruleset_if_empty()
finally:
    panel._ruleset_is_empty = _orig_is_empty
    panel._try_apply_rules_file = _orig_try_apply
    panel._apply_ruleset = _orig_apply_rs
    panel.load_config = _orig_load_cfg
    panel._config_corrupted = _orig_corrupted
    panel._apply_basic_lockdown = _orig_lockdown
    panel.CONFIG_PATH = _orig_cfg_path
    panel.RULES_PATH = _orig_rules_path
check("OpenWrt 模式不被跳过（启动恢复链照旧执行到底）",
      "is_empty" in _seen and bool(_lock3),
      "探测=%s lockdown=%s" % (_seen, _lock3))

panel.CONFIG_PATH = _orig_cfg_path
panel.RULES_PATH = _orig_rules_path
if _saved_env is not None:
    os.environ[platform_mode.PLATFORM_ENV] = _saved_env


shutil.rmtree(_sshd_td, ignore_errors=True)
shutil.rmtree(APP_TD, ignore_errors=True)

print("\n合计: [PASS] %d   [FAIL] %d" % (len(PASS), len(FAIL)))
sys.exit(0 if not FAIL else 1)
