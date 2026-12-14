#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口敲门支持 TCP / UDP 协议自选（批次 2）。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_knock_protocol.py

覆盖：
  1. 配置字段与校验（validate_config / config_to_variables / DEFAULT_CONFIG）
  2. UDP 模式与改动前逐字节一致（两份模板）
  3. TCP 模式：全部敲门规则切换，其它 UDP 规则（DHCP/DNS/BOTNET-UDP）不动
  4. 真 nft 语法验收（本机有 nft 且支持 unshare -Urn 才跑，否则跳过）
  5. 面板 API：/api/config 读写、/api/knock-info 返回

本测试不碰任何真机。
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
    print(("  [PASS] " if ok else "  [FAIL] ") + name + (("  — %s" % detail) if detail else ""))


def skip(name, why):
    SKIP.append(name)
    print("  [SKIP] " + name + "  — " + why)


def sec(title):
    print("\n=== %s ===" % title)


sys.path.insert(0, BACKEND)
import template_engine    # noqa: E402

# TCP 模式下敲门规则必须长这样：只匹配纯 SYN，链尾仍然 drop。
TCP_MATCH = "tcp flags & (fin|syn|rst|ack) == syn tcp dport "

# 模板里「敲门用的 udp dport」长什么样（与实现无关，独立判据）。
KNOCK_UDP_RE = re.compile(
    r"udp dport\s+(\{\s*\$KNOCK1_PORT\s*,\s*\$KNOCK2_PORT\s*,\s*"
    r"\$KNOCK3_PORT\s*,\s*\$KNOCK4_PORT\s*\}|\$KNOCK[1-4]_PORT)(?![A-Za-z0-9_])")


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


def _code_lines(rules):
    """去掉注释与空行，只留可执行语句。"""
    out = []
    for line in rules.splitlines():
        s = line.split("#", 1)[0].strip()
        if s:
            out.append(s)
    return out


def _template_knock_lines(platform):
    """模板里所有「敲门的 udp dport」行（含缩进，原样）。"""
    path = os.path.join(BACKEND, "templates",
                        "nftables-server.conf" if platform == "linux_server" else "nftables.conf")
    with open(path, encoding="utf-8") as f:
        raw = f.read()
    out = []
    for line in raw.split("\n"):
        if line.lstrip().startswith("#"):
            continue          # 注释行不改（模板里的 UDP 敲门示例保持原样）
        if KNOCK_UDP_RE.search(line):
            out.append(line)
    return out


def _head_render(platform, variables):
    """用 git HEAD 里的模板引擎 + 模板渲染一次（= 改动前的效果）。

    拿不到 git / HEAD 里没有这些文件时返回 None ⇒ 该判据跳过。
    """
    try:
        src = subprocess.check_output(
            ["git", "-C", ROOT, "show", "HEAD:./backend/template_engine.py"],
            stderr=subprocess.DEVNULL).decode("utf-8")
        tpls = {}
        for n in ("nftables.conf", "nftables-server.conf"):
            tpls[n] = subprocess.check_output(
                ["git", "-C", ROOT, "show", "HEAD:./backend/templates/" + n],
                stderr=subprocess.DEVNULL).decode("utf-8")
    except Exception as e:
        print("    （拿不到 git HEAD 版本：%s）" % e)
        return None

    td = tempfile.mkdtemp(prefix="knock-head-")
    os.makedirs(os.path.join(td, "backend", "templates"))
    eng = os.path.join(td, "backend", "template_engine.py")
    with open(eng, "w", encoding="utf-8") as f:
        f.write(src)
    for n, txt in tpls.items():
        with open(os.path.join(td, "backend", "templates", n), "w", encoding="utf-8") as f:
            f.write(txt)
    spec = ilu.spec_from_file_location("_head_engine", eng)
    mod = ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_rules(variables, {})


sec("1. 配置字段与校验")

# ── 面板模块（validate_config / config_to_variables 都在里面）──────────────
APP_TD = tempfile.mkdtemp(prefix="knock-proto-app-")
APP_CFG = os.path.join(APP_TD, "config.json")
APP_PWD = os.path.join(APP_TD, "password")
APP_SEC = os.path.join(APP_TD, "secret")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")

# 故意**不写** knock_protocol：模拟「已装机的旧配置」（存量部署不该被改行为）
with open(APP_CFG, "w", encoding="utf-8") as _f:
    json.dump({"lan_subnet4": "127.0.0.0/8", "access_mode": "lan"}, _f)

os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(APP_TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(APP_TD, "audit.log"),
})

_spec = ilu.spec_from_file_location("_nftapp_knock_proto", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG

check("DEFAULT_CONFIG 里有 knock_protocol 且默认 udp",
      panel.DEFAULT_CONFIG.get("knock_protocol") == "udp",
      "实际=%r" % panel.DEFAULT_CONFIG.get("knock_protocol"))

for val, want_ok in (("udp", True), ("tcp", True), ("TCP", True), ("Tcp", True),
                      ("udp ", True), ("sctp", False), ("", False), ("http", False), (None, False)):
    errs = panel.validate_config({"knock_protocol": val})
    ok = not any("knock_protocol" in e for e in errs)
    check("validate_config 接受/拒绝 %r" % (val,), ok == want_ok,
          "错误列表=%r" % [e for e in errs if "knock_protocol" in e])

errs = panel.validate_config({"knock1_port": 1})
check("缺省 knock_protocol 不报错（老配置照样过校验）",
      not any("knock_protocol" in e for e in errs))

for val, want in (("udp", "udp"), ("tcp", "tcp"), ("TCP", "tcp"), (" tcp ", "tcp"),
                   ("sctp", "udp"), ("", "udp"), (None, "udp")):
    got = panel.config_to_variables({"knock_protocol": val}).get("KNOCK_PROTOCOL")
    check("config_to_variables(%r) → %r" % (val, want), got == want, "实际=%r" % got)

got = panel.config_to_variables({}).get("KNOCK_PROTOCOL")
check("config_to_variables 缺省 → udp", got == "udp", "实际=%r" % got)


sec("2. UDP 模式：与改动前逐字节一致")

for plat in ("openwrt", "linux_server"):
    v = _vars(plat)
    udp_rules = template_engine.generate_rules(dict(v, KNOCK_PROTOCOL="udp"), {})
    nokey_rules = template_engine.generate_rules(dict(v), {})
    check("%s: KNOCK_PROTOCOL=udp 与不传该键逐字节一致" % plat,
          udp_rules == nokey_rules,
          "长度 %d vs %d" % (len(udp_rules), len(nokey_rules)))
    check("%s: UDP 模式下没有任何 tcp flags 敲门行" % plat,
          TCP_MATCH not in udp_rules)
    check("%s: UDP 模式下敲门规则仍是 udp dport" % plat,
          all("udp dport" in l for l in _code_lines(udp_rules)
              if KNOCK_UDP_RE.search(l) and l.strip().startswith(("udp", "meta", "iifname"))))
    check("%s: UDP 模式下模板里的敲门行一条不少" % plat,
          len([l for l in _code_lines(udp_rules) if KNOCK_UDP_RE.search(l)])
          == len(_template_knock_lines(plat)),
          "模板 %d 条 / 渲染 %d 条" % (
              len(_template_knock_lines(plat)),
              len([l for l in _code_lines(udp_rules) if KNOCK_UDP_RE.search(l)])))

    head = _head_render(plat, dict(v, KNOCK_PROTOCOL="udp"))
    if head is None:
        skip("%s: 与 git HEAD（改动前）逐字节一致" % plat, "取不到 git HEAD 版本")
    else:
        check("%s: 与 git HEAD（改动前）逐字节一致" % plat, udp_rules == head,
              "长度 %d vs %d" % (len(udp_rules), len(head)))


sec("3. TCP 模式：敲门规则全切，其它 UDP 规则不动")

for plat in ("openwrt", "linux_server"):
    v = _vars(plat)
    tcp_rules = template_engine.generate_rules(dict(v, KNOCK_PROTOCOL="tcp"), {})
    tcp_code = _code_lines(tcp_rules)
    tpl_lines = _template_knock_lines(plat)

    # 每一条模板里的敲门行，渲染后都必须变成 TCP 纯 SYN 写法
    missing = []
    for line in tpl_lines:
        m = KNOCK_UDP_RE.search(line)
        # 渲染后的样子：'udp dport <端口表达式>' → 'TCP 纯 SYN 写法 <同一个端口表达式>'
        head = line[:m.start()] + TCP_MATCH + m.group(1)
        if head not in tcp_rules:
            missing.append(head.strip()[:90])
    check("%s: 全部 %d 条敲门规则都切成 TCP 纯 SYN" % (plat, len(tpl_lines)),
          not missing, "没切到: %s" % missing[:3])

    left = [l.strip()[:90] for l in tcp_code if KNOCK_UDP_RE.search(l)]
    check("%s: TCP 模式下没有残留的 udp 敲门规则" % plat, not left, "残留: %s" % left[:3])

    n_tcp = len([l for l in tcp_code if TCP_MATCH in l])
    check("%s: TCP 敲门行数量与模板一致（%d）" % (plat, len(tpl_lines)),
          n_tcp == len(tpl_lines), "实际 %d 条" % n_tcp)

    # 其它 UDP 规则必须原样保留（DHCP / DNS / BOTNET-UDP / port1900 / @udp_services）
    udp_rules = template_engine.generate_rules(dict(v, KNOCK_PROTOCOL="udp"), {})
    keeps = ["udp dport 53 accept", "[BOTNET-UDP]", "udp dport 1900", "@udp_services"]
    if plat == "openwrt":
        keeps += ["udp dport {67,68,547} accept", "udp dport 546", "udp dport {137,138}"]
    else:
        keeps += ["udp dport 68 accept", "udp dport 546 accept"]
    bad = [k for k in keeps if k in udp_rules and k not in tcp_rules]
    check("%s: DHCP/DNS/BOTNET-UDP 等非敲门 UDP 规则未被误伤" % plat, not bad, "被改坏: %s" % bad)

    # 模板里被注释掉的 UDP 敲门示例不许改（改了会让注释与实际规则对不上）
    tpl_raw = open(os.path.join(BACKEND, "templates",
                                "nftables-server.conf" if plat == "linux_server"
                                else "nftables.conf"), encoding="utf-8").read()
    cmt = [l for l in tpl_raw.split("\n")
           if l.lstrip().startswith("#") and KNOCK_UDP_RE.search(l)]
    check("%s: 注释里的 UDP 敲门示例保持原样（%d 条）" % (plat, len(cmt)),
          all(c in tcp_rules for c in cmt),
          "被改的: %s" % [c.strip()[:60] for c in cmt if c not in tcp_rules])

    # 隐身：TCP 模式下敲门链里不能出现 accept / reject（只 drop）
    knock_chains = re.findall(r"chain (knock_\w+) \{(.*?)\n    \}", tcp_rules, re.S)
    leaks = []
    for cname, body in knock_chains:
        for l in _code_lines(body):
            if re.search(r"\baccept\b|reject", l):
                leaks.append(cname + ": " + l[:70])
    check("%s: 敲门链只 drop、不 accept/reject（对外保持隐身）" % plat,
          not leaks and len(knock_chains) >= 2, "泄漏: %s" % leaks[:3])

    # 云主机模板的两个链叫 knock_v4 / knock_v6，OpenWrt 的是 knock_wan_v4/v6 + knock_lan
    names = sorted(c for c, _ in knock_chains)
    want = (["knock_lan", "knock_wan_v4", "knock_wan_v6"] if plat == "openwrt"
            else ["knock_v4", "knock_v6"])
    check("%s: 敲门链齐全 %s" % (plat, want), names == want, "实际=%s" % names)


sec("4. 真 nft 语法验收")

# nft 二进制：默认找系统里的；也可用 NFT_BIN 指定（自编译/解包的 nft）。
_nft = os.environ.get("NFT_BIN") or shutil.which("nft")
if not _nft:
    skip("OpenWrt TCP 模式规则 nft 语法", "本机没有 nft 命令（可用 NFT_BIN 指定）")
    skip("Linux 云主机 TCP 模式规则 nft 语法", "本机没有 nft 命令（可用 NFT_BIN 指定）")
else:
    _unshare = shutil.which("unshare")
    if not _unshare:
        skip("真 nft 语法验收", "本机没有 unshare")
    else:
        for plat in ("openwrt", "linux_server"):
            v = _vars(plat)
            rules = template_engine.generate_rules(dict(v, KNOCK_PROTOCOL="tcp"), {})
            tf = os.path.join(APP_TD, "rules-%s.nft" % plat)
            with open(tf, "w", encoding="utf-8") as f:
                f.write(rules)
            p = subprocess.run([_unshare, "-Urn", "--", _nft, "-f", tf],
                               capture_output=True, text=True, timeout=120)
            check("%s TCP 模式规则在隔离 netns 里加载 0 语法错误" % plat,
                  p.returncode == 0,
                  "rc=%s stderr=%s" % (p.returncode, (p.stderr or "").strip()[:300]))


sec("5. 面板 API：/api/config 读写 + /api/knock-info")

client = panel.app.test_client()
LOOP_ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
LOOP_HDR = {"Host": "127.0.0.1:5443"}

with client.session_transaction(base_url="https://127.0.0.1:5443") as _sess:
    _sess["authenticated"] = True
    _sess["username"] = "admin"
    _sess["auth_epoch"] = panel._current_token_epoch()
    _sess["last_active"] = time.time()

_r = client.get("/api/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
_cfg = _r.get_json()
check("旧配置（没有 knock_protocol）GET /api/config 回落 udp",
      _r.status_code == 200 and _cfg.get("knock_protocol") == "udp",
      "status=%s 实际=%r" % (_r.status_code, _cfg.get("knock_protocol")))

_post = dict(_cfg)
_post.pop("success", None)
_post["knock_protocol"] = "tcp"
_post["config_rev"] = _cfg.get("config_rev", "")
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/config 保存 knock_protocol=tcp",
      _r.status_code == 200,
      "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:160]))
with open(APP_CFG, encoding="utf-8") as _f:
    _disk = json.load(_f)
check("knock_protocol=tcp 已落盘", _disk.get("knock_protocol") == "tcp",
      "实际=%r" % _disk.get("knock_protocol"))

_g = client.get("/api/config", headers=LOOP_HDR, environ_base=LOOP_ENV).get_json()
check("GET /api/config 读回 knock_protocol=tcp",
      _g.get("knock_protocol") == "tcp", "实际=%r" % _g.get("knock_protocol"))

_post["knock_protocol"] = "sctp"
_post["config_rev"] = _g.get("config_rev", "")
_r = client.post("/api/config", json=_post, headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/config 拒绝非法 knock_protocol（400）",
      _r.status_code == 400, "status=%s body=%s" % (_r.status_code, _r.get_data(as_text=True)[:160]))

_r = client.get("/api/knock-info", headers=LOOP_HDR, environ_base=LOOP_ENV)
_ki = _r.get_json()
check("GET /api/knock-info 返回 knock_protocol",
      _r.status_code == 200 and _ki.get("data", {}).get("knock_protocol") == "tcp",
      "status=%s 返回=%s" % (_r.status_code, json.dumps(_ki, ensure_ascii=False)[:200]))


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
