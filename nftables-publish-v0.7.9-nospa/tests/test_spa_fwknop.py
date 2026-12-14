#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权（fwknop 兼容，批次 3）。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_spa_fwknop.py

覆盖：
  1. Encrypt-then-MAC 加解密闭环（剥掉 U2FsdGVkX1 前缀 / 带前缀两种都收）
  2. 篡改密文、篡改 HMAC、错误密钥、过期时间戳、重放二次提交 —— 全部必拒
  3. use_source_ip=True 时强制按 UDP 真实源 IP 放行（无视包内伪造 IP）
  4. 校验成功后触发 nft add element（表名兼容 fw4 / ghost_fw）
     并触发 knock_notify.enqueue_event(method='spa_fwknop')
  5. 密钥文件 0600 权限；API 绝不回显已有密钥明文
  6. 两份模板在 spa_enabled=False 时逐字节不变；True 时正确注入限速放行规则
     （本机有 nft 且支持 unshare -Urn 才做真机语法验收，否则跳过）
  7. /api/spa/config 与 /api/spa/generate-keys 完整接口测试

本测试不碰任何真机，也不碰真实防火墙规则（nft 写入走 mock）。
"""
import base64
import hashlib
import hmac
import importlib.util as ilu
import json
import os
import random
import shutil
import socket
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

# ── 面板模块的环境准备（必须在 import app.py 之前设好）──────────────────
APP_TD = tempfile.mkdtemp(prefix="spa-app-")
APP_CFG = os.path.join(APP_TD, "config.json")
APP_PWD = os.path.join(APP_TD, "password")
APP_SEC = os.path.join(APP_TD, "secret")
SPA_SECRET = os.path.join(APP_TD, "spa-secret")
for _p in (APP_PWD, APP_SEC):
    with open(_p, "w", encoding="utf-8") as _f:
        _f.write("x")
with open(APP_CFG, "w", encoding="utf-8") as _f:
    json.dump({"lan_subnet4": "127.0.0.0/8", "access_mode": "lan"}, _f)

os.environ.update({
    "AUTH_CONFIG_PATH": APP_CFG,
    "AUTH_PASSWORD_FILE": APP_PWD,
    "AUTH_SECRET_FILE": APP_SEC,
    "AUTH_RATELIMIT_FILE": os.path.join(APP_TD, "ratelimit.json"),
    "AUTH_AUDIT_LOG": os.path.join(APP_TD, "audit.log"),
    # 密钥文件路径：必须在 import spa_fwknop 之前设（模块级常量）。
    "NFTWEB_SPA_SECRET_FILE": SPA_SECRET,
})

import spa_fwknop            # noqa: E402
import template_engine        # noqa: E402

_spec = ilu.spec_from_file_location("_nftapp_spa", os.path.join(BACKEND, "app.py"))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG


# ── 工具 ──────────────────────────────────────────────────────────────


def _b64e(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64e_nopad(raw):
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _pack_with_prefix(packet, hmac_key_b64):
    """把包里剥掉前缀的密文段换回带 U2FsdGVkX1 前缀的版本，并重算 HMAC。"""
    wire = packet[:-43]
    full = "U2FsdGVkX1" + wire
    mac = _b64e_nopad(hmac.new(base64.b64decode(hmac_key_b64),
                              full.encode("ascii"), hashlib.sha256).digest())
    return full + mac


class FakeNft:
    """记录 nft 写入调用的假实现。"""

    def __init__(self):
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        return True, ""


class FakeNotify:
    """记录通知调用的假实现。"""

    def __init__(self):
        self.calls = []

    def __call__(self, **kw):
        self.calls.append(kw)
        return True


def _watcher(cfg=None, nft=None, notify=None, secret=None):
    conf = {"enabled": True, "port": 62201, "allow_ttl": 18000,
            "max_skew": 120, "use_source_ip": True}
    conf.update(cfg or {})
    return spa_fwknop.SpaWatcher(
        lambda: {"spa": conf},
        nft_writer=nft or FakeNft(),
        notify=notify or FakeNotify(),
        secret_path=secret or SPA_SECRET,
    )


# ══════════════════════════════════════════════════════════════════════
sec("1. Encrypt-then-MAC 加解密闭环")

KEYS = spa_fwknop.generate_spa_keys()
PK = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                  access="0.0.0.0,tcp/8443", username="ghost")

check("包体长度合理（密文段 + 43 字符 HMAC）",
      len(PK) > 43 and len(PK) % 43 != 0, "len=%d" % len(PK))

info = spa_fwknop.decode_spa_packet(PK, KEYS["key_b64"], KEYS["hmac_key_b64"])
check("标准形式（已剥 U2FsdGVkX1 前缀）能解出明文",
      info["user"] == "ghost" and info["access"] == "0.0.0.0,tcp/8443",
      "user=%r access=%r" % (info["user"], info["access"]))
check("明文段数为 7 且消息类型为 1",
      info["msg_type"] == "1" and info["version"] == "2",
      "msg_type=%r version=%r" % (info["msg_type"], info["version"]))
check("访问串解析出 IP 与服务",
      info["access_ip"] == "0.0.0.0" and info["access_service"] == "tcp/8443",
      "%r / %r" % (info["access_ip"], info["access_service"]))

PK2 = _pack_with_prefix(PK, KEYS["hmac_key_b64"])
info2 = spa_fwknop.decode_spa_packet(PK2, KEYS["key_b64"], KEYS["hmac_key_b64"])
check("带 U2FsdGVkX1 前缀的形式同样能解",
      info2["user"] == "ghost" and info2["access"] == "0.0.0.0,tcp/8443",
      "user=%r" % info2["user"])

# OpenSSL 侧一致性：让 openssl 自己按「口令 + 指定盐」派生并加密，
# 再用本模块的 EVP_BytesToKey 派生的 key/iv 去解密 —— 能还原就说明两条
# 派生路径同源（这正是「跨 OpenSSL 1.1/3.x 一致」的根据）。
_pass = b"spa-test-passphrase"
_salt = bytes(range(8))
_k, _iv = spa_fwknop.evp_bytes_to_key(_pass, _salt)
try:
    _p = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-md", "md5", "-k",
         _pass.decode("latin-1"), "-S", _salt.hex()],
        input=b"probe", capture_output=True, timeout=15)
    if _p.returncode != 0:
        raise RuntimeError((_p.stderr or b"").decode("utf-8", "replace")[:150])
    _pt = spa_fwknop._openssl_decrypt(_p.stdout, _k, _iv)
    check("EVP_BytesToKey 与 openssl 口令派生同源（能互相解开）",
          _pt == b"probe", "解出=%r" % _pt[:20])
except Exception as e:
    skip("EVP_BytesToKey 与 openssl 口令派生对账", str(e)[:120])

# ══════════════════════════════════════════════════════════════════════
sec("2. 篡改 / 错密钥 / 过期时间戳 / 重放 —— 全部必拒")


def _must_reject(name, fn):
    try:
        fn()
    except spa_fwknop.SpaError as e:
        check(name, True, str(e)[:60])
        return
    except Exception as e:
        check(name, False, "抛的不是 SpaError: %r" % e)
        return
    check(name, False, "居然通过了")


_must_reject("篡改密文（改中间一个字符）被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 PK[:-44] + ("A" if PK[-44] != "A" else "B") + PK[-43:],
                 KEYS["key_b64"], KEYS["hmac_key_b64"]))
_must_reject("篡改 HMAC 段被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 PK[:-43] + ("A" if PK[-43] != "A" else "B"),
                 KEYS["key_b64"], KEYS["hmac_key_b64"]))
_must_reject("错误密钥被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 PK, spa_fwknop.generate_spa_keys()["key_b64"],
                 KEYS["hmac_key_b64"]))
_must_reject("错误 HMAC 密钥被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 PK, KEYS["key_b64"],
                 spa_fwknop.generate_spa_keys()["hmac_key_b64"]))
_must_reject("包太短被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 "abc", KEYS["key_b64"], KEYS["hmac_key_b64"]))

_OLD = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                    timestamp=int(time.time()) - 1000)
_must_reject("过期时间戳被拒（漂移 1000 秒 > 窗口 120 秒）",
             lambda: spa_fwknop.decode_spa_packet(
                 _OLD, KEYS["key_b64"], KEYS["hmac_key_b64"], max_skew=120))
_FUTURE = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                      timestamp=int(time.time()) + 1000)
_must_reject("未来时间戳被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 _FUTURE, KEYS["key_b64"], KEYS["hmac_key_b64"], max_skew=120))

# 重放：同一个包提交两次，第二次必须被内存缓存拦下。
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], SPA_SECRET)
_nft = FakeNft()
_notify = FakeNotify()
_w = _watcher(nft=_nft, notify=_notify)
_r1 = _w.handle_packet(PK.encode("latin-1"), "203.0.113.9")
_r2 = _w.handle_packet(PK.encode("latin-1"), "203.0.113.9")
check("同一个包第一次放行", _r1.get("ok") is True, str(_r1)[:120])
check("重放攻击第二次必被拒", _r2.get("ok") is False, str(_r2)[:120])
check("重放被拒时没有第二次 nft 写入", len(_nft.calls) == 1,
      "调用 %d 次" % len(_nft.calls))

# ══════════════════════════════════════════════════════════════════════
sec("3. use_source_ip 强制按真实源 IP 放行")

_FAKE_IP_PK = spa_fwknop.build_spa_packet(
    KEYS["key_b64"], KEYS["hmac_key_b64"],
    access="1.2.3.4,tcp/22", username="ghost")
_nft2 = FakeNft()
_w2 = _watcher(nft=_nft2, notify=FakeNotify())
_r = _w2.handle_packet(_FAKE_IP_PK.encode("latin-1"), "203.0.113.9")
check("use_source_ip=True 时无视包内伪造 IP，按真实源 IP 放行",
      _r.get("ok") and _r.get("ip") == "203.0.113.9",
      "实际=%r" % _r.get("ip"))
check("nft 写入里也是真实源 IP",
      _nft2.calls and "203.0.113.9" in _nft2.calls[0],
      str(_nft2.calls[:1]))

_nft3 = FakeNft()
_w3 = _watcher({"use_source_ip": False}, nft=_nft3, notify=FakeNotify())
_r = _w3.handle_packet(_FAKE_IP_PK.encode("latin-1"), "203.0.113.9")
check("use_source_ip=False 时用包内合法 IP",
      _r.get("ok") and _r.get("ip") == "1.2.3.4",
      "实际=%r" % _r.get("ip"))

_nft4 = FakeNft()
_w4 = _watcher({"use_source_ip": False}, nft=_nft4, notify=FakeNotify())
_anyip = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                     access="0.0.0.0,tcp/22")
_r = _w4.handle_packet(_anyip.encode("latin-1"), "203.0.113.9")
check("use_source_ip=False 且包内为 0.0.0.0 时回落到真实源 IP",
      _r.get("ok") and _r.get("ip") == "203.0.113.9",
      "实际=%r" % _r.get("ip"))

# ══════════════════════════════════════════════════════════════════════
sec("4. nft 放行命令 + 通知触发")


def _nft_args_check(platform, want_table, want_set):
    nft = FakeNft()
    notify = FakeNotify()
    cfg = {"enabled": True, "port": 62201, "allow_ttl": 18000,
           "max_skew": 120, "use_source_ip": True}
    if platform == "linux_server":
        cfg["platform"] = "linux_server"
    w = spa_fwknop.SpaWatcher(
        lambda: {"spa": cfg, "platform": platform},
        nft_writer=nft, notify=notify, secret_path=SPA_SECRET)
    pk = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                      access="0.0.0.0,tcp/8443")
    res = w.handle_packet(pk.encode("latin-1"), "203.0.113.9")
    ok = bool(res.get("ok")) and len(nft.calls) == 1
    args = nft.calls[0] if nft.calls else []
    ok = ok and args[:4] == ["add", "element", "inet", want_table]
    ok = ok and args[4] == want_set
    ok = ok and "203.0.113.9" in args
    ok = ok and ("timeout" in args and "18000s" in args)
    check("%s 平台放行命令正确（inet %s %s）" % (platform, want_table, want_set),
          ok, "args=%s" % args)
    check("%s 平台触发 knock_notify.enqueue_event(method='spa_fwknop')" % platform,
          len(notify.calls) == 1
          and notify.calls[0].get("method") == "spa_fwknop"
          and notify.calls[0].get("scope") == "WAN"
          and notify.calls[0].get("src_ip") == "203.0.113.9",
          "notify=%s" % notify.calls)


_nft_args_check("openwrt", "fw4", "allowed4")
_nft_args_check("linux_server", "ghost_fw", "allowed4")

# IPv6 来源走 allowed6
_nft6 = FakeNft()
_w6 = _watcher(nft=_nft6, notify=FakeNotify())
_pk6 = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"])
_r = _w6.handle_packet(_pk6.encode("latin-1"), "2001:db8::1")
check("IPv6 来源写入 allowed6",
      _r.get("ok") and _nft6.calls and _nft6.calls[0][4] == "allowed6",
      "args=%s" % (_nft6.calls[:1]))

# 校验失败的包：不写 nft、不发通知
_nft7 = FakeNft()
_notify7 = FakeNotify()
_w7 = _watcher(nft=_nft7, notify=_notify7)
_r = _w7.handle_packet(b"X" * 200, "203.0.113.9")
check("非法包被静默丢弃（不写 nft、不通知）",
      _r.get("ok") is False and not _nft7.calls and not _notify7.calls,
      str(_r)[:80])

# ══════════════════════════════════════════════════════════════════════
sec("5. 密钥文件 0600 + API 不回显明文")

_kd = tempfile.mkdtemp(prefix="spa-key-")
_kf = os.path.join(_kd, "spa-secret")
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], _kf)
_mode = os.stat(_kf).st_mode & 0o777
check("密钥文件权限 0600", _mode == 0o600, "实际=%s" % oct(_mode))
_loaded = spa_fwknop.load_spa_keys(_kf)
check("密钥文件能读回且内容一致",
      _loaded.get("key_b64") == KEYS["key_b64"]
      and _loaded.get("hmac_key_b64") == KEYS["hmac_key_b64"])

_bad = False
try:
    spa_fwknop.save_spa_keys("not-base64!!!", KEYS["hmac_key_b64"], _kf)
except spa_fwknop.SpaError:
    _bad = True
check("非法 key_b64 被拒", _bad)

# ══════════════════════════════════════════════════════════════════════
sec("6. 模板注入（关闭逐字节不变 / 开启正确注入）")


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


def _head_render(platform, variables):
    """用 git HEAD 里的模板引擎渲染一次（= 改动前的效果）。"""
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
    td = tempfile.mkdtemp(prefix="spa-head-")
    os.makedirs(os.path.join(td, "backend", "templates"))
    eng = os.path.join(td, "backend", "template_engine.py")
    with open(eng, "w", encoding="utf-8") as f:
        f.write(src)
    for n, txt in tpls.items():
        with open(os.path.join(td, "backend", "templates", n), "w",
                  encoding="utf-8") as f:
            f.write(txt)
    spec = ilu.spec_from_file_location("_spa_head_engine", eng)
    mod = ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_rules(variables, {})


for plat in ("openwrt", "linux_server"):
    _v = _vars(plat)
    _head = _head_render(plat, dict(_v))
    if _head is None:
        skip("%s 关闭时逐字节不变" % plat, "拿不到 git HEAD 版本")
    else:
        _off = template_engine.generate_rules(
            dict(_v, SPA_ENABLED="false", SPA_PORT="62201"), {})
        check("%s 模板 spa_enabled=False 时与改动前逐字节一致" % plat,
              _off == _head,
              "长度 %d vs %d" % (len(_off), len(_head)))

    _on = template_engine.generate_rules(
        dict(_v, SPA_ENABLED="true", SPA_PORT="62201"), {})
    _lines = _on.splitlines()
    _hit = [i for i, l in enumerate(_lines) if "spa-fwknop" in l]
    check("%s spa_enabled=True 时注入限速放行规则" % plat,
          len(_hit) == 1
          and _lines[_hit[0]].strip() ==
          'udp dport 62201 limit rate 5/second burst 10 packets accept comment "spa-fwknop"',
          "行=%s" % ([_lines[i].strip() for i in _hit],))
    check("%s 注入行排在敲门跳转之前" % plat,
          bool(_hit) and "jump knock" in _lines[_hit[0] + 1],
          "下一行=%s" % (_lines[_hit[0] + 1].strip()[:70] if _hit else ""))

    _bad = template_engine.generate_rules(
        dict(_v, SPA_ENABLED="true", SPA_PORT="abc"), {})
    check("%s 端口非法时不注入任何规则" % plat, "spa-fwknop" not in _bad)

    _tcp = template_engine.generate_rules(
        dict(_v, SPA_ENABLED="true", SPA_PORT="62201",
             KNOCK_PROTOCOL="tcp"), {})
    check("%s TCP 敲门模式下 SPA 规则仍在" % plat,
          "spa-fwknop" in _tcp)

# 真 nft 语法验收
_nft_bin = os.environ.get("NFT_BIN") or shutil.which("nft")
if not _nft_bin:
    skip("SPA 规则真 nft 语法验收（OpenWrt 模板）", "本机没有 nft 命令（可用 NFT_BIN 指定）")
    skip("SPA 规则真 nft 语法验收（云主机模板）", "本机没有 nft 命令（可用 NFT_BIN 指定）")
else:
    _unshare = shutil.which("unshare")
    if not _unshare:
        skip("SPA 规则真 nft 语法验收", "本机没有 unshare")
    else:
        for plat in ("openwrt", "linux_server"):
            _rules = template_engine.generate_rules(
                dict(_vars(plat), SPA_ENABLED="true", SPA_PORT="62201"), {})
            _tf = os.path.join(APP_TD, "spa-rules-%s.nft" % plat)
            with open(_tf, "w", encoding="utf-8") as f:
                f.write(_rules)
            _pr = subprocess.run([_unshare, "-Urn", "--", _nft_bin, "-f", _tf],
                                 capture_output=True, text=True, timeout=120)
            check("%s SPA 规则在隔离 netns 里加载 0 语法错误" % plat,
                  _pr.returncode == 0,
                  "rc=%s stderr=%s" % (_pr.returncode,
                                      (_pr.stderr or "").strip()[:300]))

# ══════════════════════════════════════════════════════════════════════
sec("7. 面板 API：/api/spa/config + /api/spa/generate-keys")

client = panel.app.test_client()
LOOP_ENV = {"REMOTE_ADDR": "127.0.0.1", "wsgi.url_scheme": "https"}
LOOP_HDR = {"Host": "127.0.0.1:5443"}

with client.session_transaction(base_url="https://127.0.0.1:5443") as _sess:
    _sess["authenticated"] = True
    _sess["username"] = "admin"
    _sess["auth_epoch"] = panel._current_token_epoch()
    _sess["last_active"] = time.time()

_r = client.get("/api/spa/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
_d = _r.get_json()
check("GET /api/spa/config 返回 200 且带脱敏视图",
      _r.status_code == 200 and _d.get("success") is True
      and isinstance(_d["data"].get("keys_set"), bool)
      and _d["data"].get("port") == 62201
      and "runtime" in _d["data"]
      and "client_command" in _d["data"],
      "status=%s" % _r.status_code)

_r = client.post("/api/spa/config",
                 json={"enabled": True, "port": 62201, "allow_ttl": 18000,
                       "max_skew": 120, "use_source_ip": True},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/spa/config 保存成功",
      _r.status_code == 200 and _r.get_json()["data"].get("enabled") is True,
      "status=%s body=%s" % (_r.status_code,
                             _r.get_data(as_text=True)[:160]))
with open(APP_CFG, encoding="utf-8") as _f:
    _disk = json.load(_f)
check("SPA 配置已落盘 config.json",
      isinstance(_disk.get("spa"), dict)
      and _disk["spa"].get("enabled") is True
      and _disk["spa"].get("port") == 62201,
      "实际=%r" % (_disk.get("spa"),))

for bad in ({"enabled": True, "port": 0},
            {"enabled": True, "port": 70000},
            {"enabled": True, "allow_ttl": 10},
            {"enabled": True, "max_skew": 5},
            {"enabled": True, "max_skew": 9999}):
    _b = dict(bad)
    _b.setdefault("port", 62201)
    _b.setdefault("allow_ttl", 18000)
    _b.setdefault("max_skew", 120)
    _r = client.post("/api/spa/config", json=_b, headers=LOOP_HDR,
                     environ_base=LOOP_ENV)
    check("POST /api/spa/config 拒绝越界参数 %r" % (bad,),
          _r.status_code == 400, "status=%s" % _r.status_code)

_r = client.post("/api/spa/generate-keys", json={}, headers=LOOP_HDR,
                 environ_base=LOOP_ENV)
_gd = _r.get_json()
check("POST /api/spa/generate-keys 返回 200 且带明文",
      _r.status_code == 200 and _gd.get("success") is True
      and _gd["data"].get("key_b64") and _gd["data"].get("hmac_key_b64")
      and _gd["data"].get("fwknoprc") and _gd["data"].get("client_command"),
      "status=%s" % _r.status_code)
_key_plain = _gd["data"]["key_b64"]
_hmac_plain = _gd["data"]["hmac_key_b64"]
check("生成密钥的密钥文件权限 0600",
      os.path.exists(SPA_SECRET)
      and (os.stat(SPA_SECRET).st_mode & 0o777) == 0o600,
      "实际=%s" % oct(os.stat(SPA_SECRET).st_mode & 0o777))

_r = client.get("/api/spa/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
_body = _r.get_data(as_text=True)
check("GET /api/spa/config 回显 keys_set=True", '"keys_set": true' in _body
      or '"keys_set":true' in _body)
check("GET /api/spa/config 绝不回显 key_b64 明文",
      _key_plain not in _body and _hmac_plain not in _body)

_r = client.post("/api/spa/generate-keys", json={}, headers=LOOP_HDR,
                 environ_base=LOOP_ENV)
check("重复生成密钥会换出新的 key_b64",
      _r.status_code == 200
      and _r.get_json()["data"]["key_b64"] != _key_plain)

_r = client.post("/api/spa/config",
                 json={"enabled": True, "port": 62201,
                       "key_b64": _key_plain},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/spa/config 只给 key_b64 不给 hmac_key_b64 必拒",
      _r.status_code == 400, "status=%s" % _r.status_code)

_r = client.post("/api/spa/config",
                 json={"enabled": True, "port": 62201,
                       "key_b64": _key_plain, "hmac_key_b64": _hmac_plain},
                 headers=LOOP_HDR, environ_base=LOOP_ENV)
check("POST /api/spa/config 成对给出两把密钥可保存",
      _r.status_code == 200, "status=%s" % _r.status_code)

# 未登录必须 401
_anon = panel.app.test_client()
_r = _anon.get("/api/spa/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
check("未登录访问 /api/spa/config 返回 401", _r.status_code == 401,
      "status=%s" % _r.status_code)

# ══════════════════════════════════════════════════════════════════════
sec("8. 真实 UDP 监听（端到端）")

_port = random.randint(40000, 59000)
_cfg = {"enabled": True, "port": _port, "allow_ttl": 18000,
        "max_skew": 120, "use_source_ip": True}
_nft8 = FakeNft()
_notify8 = FakeNotify()
_w8 = spa_fwknop.SpaWatcher(lambda: {"spa": _cfg}, nft_writer=_nft8,
                             notify=_notify8, secret_path=SPA_SECRET)
_w8.start()
_bound = False
for _i in range(50):
    time.sleep(0.1)
    if _w8.status().get("bound"):
        _bound = True
        break
if not _bound:
    skip("真实 UDP 监听端到端", "端口 %d 绑定失败（可能被占用）" % _port)
else:
    _pk = spa_fwknop.build_spa_packet(
        spa_fwknop.load_spa_keys(SPA_SECRET)["key_b64"],
        spa_fwknop.load_spa_keys(SPA_SECRET)["hmac_key_b64"])
    _sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _sk.sendto(_pk.encode("latin-1"), ("127.0.0.1", _port))
    finally:
        _sk.close()
    _got = False
    for _i in range(50):
        time.sleep(0.1)
        if _nft8.calls:
            _got = True
            break
    check("真实 UDP 包到达后触发 nft 放行", _got,
          "nft 调用=%s" % (_nft8.calls[:1],))
    check("真实 UDP 包触发通知",
          bool(_notify8.calls)
          and _notify8.calls[0].get("method") == "spa_fwknop",
          "notify=%s" % (_notify8.calls[:1],))
    _w8.stop()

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
