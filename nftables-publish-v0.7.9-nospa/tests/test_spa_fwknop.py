#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权（libfko/fwknop v2.6 线缆格式）回归与安全加固测试。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_spa_fwknop.py

覆盖：
  1. libfko 线缆格式：HMAC 覆盖带 U2FsdGVkX1 前缀的完整 Base64 密文，
     SHA-256/SHA-512 明文摘要、msg_type=1/5（含 client_timeout 8 段）、
     版本/随机数/用户名/访问串白名单、篡改/错密钥/过期/未来时间戳拒绝
  2. M1/L4：验签通过后解密前按 HMAC 查重（重放不启动 openssl）；
     nft 失败不提前封死重试；nft writer 抛异常不冒泡
  3. H2/M6：非 ASCII/非法字符/越界包在解码前静默丢弃；
     handle_packet 最外层兜底；配置/密钥缓存；密钥原子写与损坏保留快照
  4. M2：use_source_ip=False 时拒绝 ::/回环/组播/链路本地/保留/%;
     真实 source_ip 同样拒绝未指定/组播/%（保留 127.0.0.1 本地测试）
  5. nft 放行命令（fw4/ghost_fw、allowed4/allowed6）、通知、allow_ttl 封顶
  6. H1/H3：模板关闭逐字节不变；开启时 SPA 只注入 WAN/input 链、
     位于 jump knock 之前、不在 input_lan；spa_rate4/6 逐源集合存在；
     真 nft 1.1.3 隔离 netns 加载 rc=0
  7. M3/M7：保留端口拒绝；fwknoprc 键名与客户端命令参数对齐上游
  8. L3/L4：面板 API 完整流程、密钥回滚、前端静态安全属性
  9. M5：独占绑定（无 SO_REUSEADDR）、reload/stop 无泄漏、真实 UDP 端到端

本测试不碰任何真机，也不碰真实防火墙规则（nft 写入走 mock；
模板语法验收用 unshare -Urn 隔离 netns）。
"""
import base64
import builtins
import contextlib
import hashlib
import hmac
import importlib.util as ilu
import io
import json
import os
import random
import re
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


def _must_reject(name, fn):
    try:
        fn()
    except spa_fwknop.SpaError as e:
        check(name, True, str(e)[:70])
        return
    except Exception as e:
        check(name, False, "抛的不是 SpaError: %r" % e)
        return
    check(name, False, "居然通过了")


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
    """把线上密文段换成带 U2FsdGVkX1 前缀的完整 Base64 密文并重算 HMAC。

    libfko 的 HMAC 覆盖带前缀的 full_enc_b64，所以这个变换等价于
    「客户端把前缀也放回线上密文段」；服务端 add_salted_str 规则应接受。
    """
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


class FlakyNft:
    """第一次失败、之后成功的 nft 写入假实现（验证失败可重试）。"""

    def __init__(self):
        self.calls = []
        self.results = [False, True]

    def __call__(self, args):
        self.calls.append(list(args))
        ok = self.results.pop(0) if self.results else True
        return ok, ("" if ok else "temporary nft error")


class RaisingNft:
    def __call__(self, args):
        raise subprocess.TimeoutExpired("nft", 10)


class FakeNotify:
    """记录通知调用的假实现。"""

    def __init__(self):
        self.calls = []

    def __call__(self, **kw):
        self.calls.append(kw)
        return True


def _watcher(cfg=None, nft=None, notify=None, secret=None, loader=None,
             platform=None):
    conf = {"enabled": True, "port": 62201, "allow_ttl": 18000,
            "max_skew": 120, "use_source_ip": True}
    conf.update(cfg or {})

    def _default_loader():
        raw = {"spa": dict(conf)}
        if platform:
            raw["platform"] = platform
        return raw

    return spa_fwknop.SpaWatcher(
        loader if loader is not None else _default_loader,
        nft_writer=nft or FakeNft(),
        notify=notify or FakeNotify(),
        secret_path=secret or SPA_SECRET,
    )


# ══════════════════════════════════════════════════════════════════════
sec("1. libfko 线缆格式、HMAC 与明文字段白名单")

KEYS = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], SPA_SECRET)
PK = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                  access="0.0.0.0,tcp/8443", username="ghost")

check("包体长度在合法范围内且由密文段 + 43 字符 HMAC 组成",
      spa_fwknop.MIN_SPA_PACKET_BYTES <= len(PK) <= spa_fwknop.MAX_SPA_PACKET_BYTES
      and len(PK) > 43, "len=%d" % len(PK))
_wire_enc = PK[:-43]
check("线上密文段不带 U2FsdGVkX1 前缀", not _wire_enc.startswith("U2FsdGVkX1"),
      _wire_enc[:16])
_full_enc = "U2FsdGVkX1" + _wire_enc
_hmac_expect = _b64e_nopad(hmac.new(
    base64.b64decode(KEYS["hmac_key_b64"]), _full_enc.encode("ascii"),
    hashlib.sha256).digest())
check("HMAC-SHA256 覆盖带 U2FsdGVkX1 前缀的完整 Base64 密文",
      PK[-43:] == _hmac_expect)

info = spa_fwknop.decode_spa_packet(PK, KEYS["key_b64"], KEYS["hmac_key_b64"])
check("标准 7 段形式能解出明文",
      info["user"] == "ghost" and info["access"] == "0.0.0.0,tcp/8443",
      "user=%r access=%r" % (info["user"], info["access"]))
check("标准消息类型为 1、摘要为 sha256",
      info["msg_type"] == "1" and info["digest_type"] == "sha256"
      and info["version"] == "2",
      "msg_type=%r version=%r" % (info["msg_type"], info["version"]))
check("访问串解析出 IP 与服务",
      info["access_ip"] == "0.0.0.0" and info["access_service"] == "tcp/8443",
      "%r / %r" % (info["access_ip"], info["access_service"]))

PK2 = _pack_with_prefix(PK, KEYS["hmac_key_b64"])
info2 = spa_fwknop.decode_spa_packet(PK2, KEYS["key_b64"], KEYS["hmac_key_b64"])
check("带 U2FsdGVkX1 前缀的线上形式同样能解（add_salted_str 兼容）",
      info2["user"] == "ghost" and info2["access"] == "0.0.0.0,tcp/8443",
      "user=%r" % info2["user"])

# OpenSSL 侧一致性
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

# SHA-512 明文摘要
PK512 = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                     access="0.0.0.0,tcp/8443",
                                     digest_type="sha512")
_INFO512 = None
_ERR512 = None
try:
    _INFO512 = spa_fwknop.decode_spa_packet(PK512, KEYS["key_b64"],
                                            KEYS["hmac_key_b64"])
except Exception as _e:
    _ERR512 = _e
check("SHA-512 明文摘要（86 字符）可解且被识别",
      _INFO512 is not None and _INFO512.get("digest_type") == "sha512"
      and _INFO512.get("user") == "ghost",
      "err=%r" % (_ERR512,))

# msg_type=5 + client_timeout 8 段扩展
PK5 = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                   access="1.2.3.4,udp/53", msg_type="5",
                                   client_timeout=600)
_INFO5 = None
_ERR5 = None
try:
    _INFO5 = spa_fwknop.decode_spa_packet(PK5, KEYS["key_b64"],
                                          KEYS["hmac_key_b64"])
except Exception as _e:
    _ERR5 = _e
check("msg_type=5 的 8 段扩展（含 client_timeout）可解",
      _INFO5 is not None and _INFO5.get("msg_type") == "5"
      and _INFO5.get("client_timeout") == 600
      and _INFO5.get("access") == "1.2.3.4,udp/53",
      "err=%r" % (_ERR5,))

for _ver in ("2", "2.6.10", "3.0"):
    _pv = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       version=_ver)
    _iv_info = spa_fwknop.decode_spa_packet(_pv, KEYS["key_b64"],
                                             KEYS["hmac_key_b64"])
    check("版本字段 %r 被接受" % _ver, _iv_info["version"] == _ver)

# 篡改 / 错密钥 / 过期时间戳 / 重放等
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

# L1：字段白名单
_bad_vers = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                         version="2.x")
_must_reject("非法 version 字段被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 _bad_vers, KEYS["key_b64"], KEYS["hmac_key_b64"]))
_bad_rand = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                         rand16="123")
_must_reject("非 16 位数字 rand16 被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 _bad_rand, KEYS["key_b64"], KEYS["hmac_key_b64"]))
for _bad_user in ("evil\n## md\nforged", "a" * 65, "bad user", "u:ser"):
    _pu = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       username=_bad_user)
    _must_reject("非法用户名 %r 被拒" % _bad_user[:16],
                 lambda _p=_pu: spa_fwknop.decode_spa_packet(
                     _p, KEYS["key_b64"], KEYS["hmac_key_b64"]))
_good_user = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                          username="user.name@host-1_2")
_gu = spa_fwknop.decode_spa_packet(_good_user, KEYS["key_b64"],
                                    KEYS["hmac_key_b64"])
check("合法用户名白名单字符被接受", _gu["user"] == "user.name@host-1_2")

for _bad_access in ("1.2.3.4,tcp/0", "1.2.3.4,tcp/65536",
                    "1.2.3.4,icmp/8", "1.2.3.4,tcp/22;drop",
                    "1.2.3.4,tcp/22\n#x"):
    _pa = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       access=_bad_access)
    _must_reject("非法访问串 %r 被拒" % _bad_access[:24],
                 lambda _p=_pa: spa_fwknop.decode_spa_packet(
                     _p, KEYS["key_b64"], KEYS["hmac_key_b64"]))
_pmulti = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       access="1.2.3.4,tcp/22,udp/53")
_pmi = spa_fwknop.decode_spa_packet(_pmulti, KEYS["key_b64"],
                                     KEYS["hmac_key_b64"])
check("多端口访问串 tcp/22,udp/53 被接受",
      _pmi["access_service"] == "tcp/22,udp/53")
_pct = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                    access="fe80::1%eth0,tcp/8443")
_must_reject("访问串 IP 带 % 作用域被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 _pct, KEYS["key_b64"], KEYS["hmac_key_b64"]))
_must_reject("parse_access 直接拒绝 % 作用域",
             lambda: spa_fwknop.parse_access("fe80::1%eth0,tcp/8443"))
_bad_msg = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                        msg_type="2")
_must_reject("不支持的消息类型被拒",
             lambda: spa_fwknop.decode_spa_packet(
                 _bad_msg, KEYS["key_b64"], KEYS["hmac_key_b64"]))

# ══════════════════════════════════════════════════════════════════════
sec("2. 重放防护（解密前拦截）与 nft 失败重试/异常兜底")

_orig_dec = spa_fwknop._openssl_decrypt
_dec_calls = []


def _counted_decrypt(*a, **kw):
    _dec_calls.append(1)
    return _orig_dec(*a, **kw)


_nft1 = FakeNft()
_notify1 = FakeNotify()
_w1 = _watcher(nft=_nft1, notify=_notify1)
spa_fwknop._openssl_decrypt = _counted_decrypt
try:
    _r1 = _w1.handle_packet(PK.encode("ascii"), "203.0.113.9")
    _r2 = _w1.handle_packet(PK.encode("ascii"), "203.0.113.9")
finally:
    spa_fwknop._openssl_decrypt = _orig_dec
check("同一个包第一次放行", _r1.get("ok") is True, str(_r1)[:120])
check("重放攻击第二次必被拒", _r2.get("ok") is False, str(_r2)[:120])
check("重放被拒时没有第二次 nft 写入", len(_nft1.calls) == 1,
      "调用 %d 次" % len(_nft1.calls))
check("M1：重放包在解密前被拦下，不再次调用 openssl",
      len(_dec_calls) == 1, "openssl 解密调用 %d 次" % len(_dec_calls))

# L4：nft 瞬时失败不应提前把包记入重放缓存，允许重试
_flaky = FlakyNft()
_wf = _watcher(nft=_flaky)
_rf1 = _wf.handle_packet(PK.encode("ascii"), "203.0.113.9")
_rf2 = _wf.handle_packet(PK.encode("ascii"), "203.0.113.9")
check("L4：nft 首次失败后同一包可重试成功",
      _rf1.get("ok") is False and _rf2.get("ok") is True
      and len(_flaky.calls) == 2,
      "r1=%s r2=%s calls=%d" % (_rf1.get("ok"), _rf2.get("ok"),
                                len(_flaky.calls)))

# L4：nft writer 抛异常不冒泡
_wr = _watcher(nft=RaisingNft())
try:
    _r_raise = _wr.handle_packet(PK.encode("ascii"), "203.0.113.9")
    _no_bubble = _r_raise.get("ok") is False
except Exception as e:
    _no_bubble = False
    _r_raise = str(e)
check("L4：nft writer 抛异常被 handle_packet 吞掉并返回失败", _no_bubble,
      str(_r_raise)[:120])
check("L4：异常丢弃计入 dropped_count",
      _wr.status().get("dropped_count", 0) >= 1)

# ══════════════════════════════════════════════════════════════════════
sec("3. 远程 DoS 防护、配置/密钥缓存与密钥原子写")

_nft_bad = FakeNft()
_notify_bad = FakeNotify()
_wbad = _watcher(nft=_nft_bad, notify=_notify_bad)
_orig_decode = spa_fwknop.decode_spa_packet
_decode_calls = []


def _counted_decode(*a, **kw):
    _decode_calls.append(1)
    return _orig_decode(*a, **kw)


_bad_packets = [
    ("非 ASCII 百字节包", b"\xff" * 100, "ASCII"),
    ("44 字节非 ASCII 混合包", b"A" * 43 + b"\xff", "长度"),
    ("非 ASCII 混合包（大于下限）", b"A" * 80 + b"\xff" * 10, "ASCII"),
    ("超长 3000 字节包", b"A" * 3000, "长度"),
    ("非法字符包", b"\x01" * 60, "ASCII"),
    ("少于 54 字节的包", b"AAAA" * 10, "长度"),
]
_t0 = time.monotonic()
spa_fwknop.decode_spa_packet = _counted_decode
try:
    _bad_results = []
    for _name, _payload, _kw in _bad_packets:
        try:
            _rr = _wbad.handle_packet(_payload, "203.0.113.9")
            _reason = str(_rr.get("reason", ""))
            _bad_results.append(
                (_name, _rr.get("ok") is False and _kw in _reason,
                 "reason=%r" % _reason[:80]))
        except Exception as _e:
            _bad_results.append(
                (_name, False, "异常冒泡: %s: %s" % (type(_e).__name__, _e)))
finally:
    spa_fwknop.decode_spa_packet = _orig_decode
_bad_elapsed = time.monotonic() - _t0
for _name, _ok, _detail in _bad_results:
    check("H2 坏包被静默丢弃：%s" % _name, _ok, _detail)
check("H2 坏包在进入解码前被拦下（不启动 openssl）",
      len(_decode_calls) == 0, "decode 调用 %d 次" % len(_decode_calls))
check("H2 坏包处理不阻塞（不触发 wait(1.0)）",
      _bad_elapsed < 1.0, "耗时 %.3fs" % _bad_elapsed)
check("H2 坏包不写 nft、不发通知",
      not _nft_bad.calls and not _notify_bad.calls)
check("H2 坏包丢弃计入 dropped_count",
      _wbad.status().get("dropped_count", 0) >= len(_bad_packets),
      "dropped=%d" % _wbad.status().get("dropped_count", 0))

# H2 最外层兜底：未预期异常绝不冒泡
_orig_load = spa_fwknop.load_spa_keys


def _boom_load(*a, **kw):
    raise RuntimeError("boom")


spa_fwknop.load_spa_keys = _boom_load
try:
    _r_outer = _wbad.handle_packet(PK.encode("ascii"), "203.0.113.9")
    _outer_ok = _r_outer.get("ok") is False
except Exception as e:
    _outer_ok = False
    _r_outer = str(e)
finally:
    spa_fwknop.load_spa_keys = _orig_load
check("H2 handle_packet 最外层兜底捕获未预期异常", _outer_ok,
      str(_r_outer)[:120])

# M6：配置按周期/事件缓存，不每包读盘
_loader_calls = []


def _counting_loader():
    _loader_calls.append(1)
    return {"spa": {"enabled": True, "port": 62201, "allow_ttl": 18000,
                    "max_skew": 120, "use_source_ip": True}}


_nft_cache = FakeNft()
_wcache = _watcher(loader=_counting_loader, nft=_nft_cache)
_cache_ok = True
for _i in range(4):
    _pc = spa_fwknop.build_spa_packet(
        KEYS["key_b64"], KEYS["hmac_key_b64"],
        access="0.0.0.0,tcp/%d" % (8000 + _i))
    _rc = _wcache.handle_packet(_pc.encode("ascii"), "203.0.113.9")
    if not _rc.get("ok"):
        _cache_ok = False
check("M6：多包处理时配置只加载一次（每包不重复读配置）",
      _cache_ok and len(_loader_calls) == 1,
      "loader 调用 %d 次 ok=%s" % (len(_loader_calls), _cache_ok))

# M4/M6：密钥原子写、0600、缓存、解析失败保留快照
_kd = tempfile.mkdtemp(prefix="spa-key-")
_kf = os.path.join(_kd, "spa-secret")
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], _kf)
_mode = os.stat(_kf).st_mode & 0o777
check("密钥文件权限 0600", _mode == 0o600, "实际=%s" % oct(_mode))
_loaded = spa_fwknop.load_spa_keys(_kf)
check("密钥文件能读回且内容一致",
      _loaded.get("key_b64") == KEYS["key_b64"]
      and _loaded.get("hmac_key_b64") == KEYS["hmac_key_b64"])

# 命中缓存时不应再次 open
_orig_open = builtins.open


def _deny_open(*a, **kw):
    raise AssertionError("命中缓存后不应重新打开密钥文件")


builtins.open = _deny_open
try:
    _cached = spa_fwknop.load_spa_keys(_kf)
finally:
    builtins.open = _orig_open
check("M6：同一 (mtime_ns, size) 命中密钥缓存，不重复读盘",
      _cached.get("key_b64") == KEYS["key_b64"])

# 同目录临时文件 + os.replace 原子替换
_replace_calls = []
_orig_replace = os.replace


def _wrap_replace(src, dst):
    _replace_calls.append((src, dst))
    return _orig_replace(src, dst)


_NEWKEYS = spa_fwknop.generate_spa_keys()
os.replace = _wrap_replace
try:
    spa_fwknop.save_spa_keys(_NEWKEYS["key_b64"], _NEWKEYS["hmac_key_b64"], _kf)
finally:
    os.replace = _orig_replace
check("M4：保存密钥走同目录临时文件 + os.replace 原子替换",
      len(_replace_calls) == 1
      and os.path.dirname(_replace_calls[0][0]) == _kd
      and os.path.dirname(_replace_calls[0][1]) == _kd,
      "replace=%r" % (_replace_calls[:1],))
check("M4：原子替换后新密钥生效",
      spa_fwknop.load_spa_keys(_kf).get("key_b64") == _NEWKEYS["key_b64"])

# os.replace 失败时旧文件不被破坏、临时文件被清理
_orig_replace = os.replace


def _fail_replace(src, dst):
    raise OSError("simulated replace failure")


os.replace = _fail_replace
_rejected = False
try:
    spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], _kf)
except OSError:
    _rejected = True
finally:
    os.replace = _orig_replace
check("M4：os.replace 失败时抛错", _rejected)
check("M4：替换失败不破坏旧密钥文件",
      spa_fwknop.load_spa_keys(_kf).get("key_b64") == _NEWKEYS["key_b64"])
check("M4：替换失败不残留同目录临时文件",
      os.listdir(_kd) == ["spa-secret"], str(os.listdir(_kd)))

# 非法 key_b64 被拒
_bad = False
try:
    spa_fwknop.save_spa_keys("not-base64!!!", KEYS["hmac_key_b64"], _kf)
except spa_fwknop.SpaError:
    _bad = True
check("非法 key_b64 被拒", _bad)

# 密钥文件损坏：保留上次有效快照并告警
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], _kf)
spa_fwknop.load_spa_keys(_kf)
with open(_kf, "w", encoding="utf-8") as _f:
    _f.write("{broken-json")
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    _fallback = spa_fwknop.load_spa_keys(_kf)
check("M6：密钥文件解析失败保留上次有效快照",
      _fallback.get("key_b64") == KEYS["key_b64"]
      and _fallback.get("hmac_key_b64") == KEYS["hmac_key_b64"])
check("M6：解析失败记录告警（不静默清空）", "[WARN]" in _buf.getvalue(),
      _buf.getvalue().strip()[:100])
spa_fwknop.save_spa_keys(_NEWKEYS["key_b64"], _NEWKEYS["hmac_key_b64"], _kf)
check("M6：文件修复后可读到新密钥",
      spa_fwknop.load_spa_keys(_kf).get("key_b64") == _NEWKEYS["key_b64"])

# 恢复主测试用密钥文件
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], SPA_SECRET)

# ══════════════════════════════════════════════════════════════════════
sec("4. use_source_ip 与 M2 地址安全")

_FAKE_IP_PK = spa_fwknop.build_spa_packet(
    KEYS["key_b64"], KEYS["hmac_key_b64"],
    access="1.2.3.4,tcp/22", username="ghost")
_nft2 = FakeNft()
_w2 = _watcher(nft=_nft2)
_r = _w2.handle_packet(_FAKE_IP_PK.encode("ascii"), "203.0.113.9")
check("use_source_ip=True 时无视包内伪造 IP，按真实源 IP 放行",
      _r.get("ok") and _r.get("ip") == "203.0.113.9",
      "实际=%r" % _r.get("ip"))
check("nft 写入里也是真实源 IP",
      _nft2.calls and "203.0.113.9" in _nft2.calls[0],
      str(_nft2.calls[:1]))

_nft3 = FakeNft()
_w3 = _watcher({"use_source_ip": False}, nft=_nft3)
_r = _w3.handle_packet(_FAKE_IP_PK.encode("ascii"), "203.0.113.9")
check("use_source_ip=False 时用包内合法 IP",
      _r.get("ok") and _r.get("ip") == "1.2.3.4",
      "实际=%r" % _r.get("ip"))

_nft4 = FakeNft()
_w4 = _watcher({"use_source_ip": False}, nft=_nft4)
_anyip = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                     access="0.0.0.0,tcp/22")
_r = _w4.handle_packet(_anyip.encode("ascii"), "203.0.113.9")
check("use_source_ip=False 且包内为 0.0.0.0 时回落到真实源 IP",
      _r.get("ok") and _r.get("ip") == "203.0.113.9",
      "实际=%r" % _r.get("ip"))

for _bad_access in ("::,tcp/8443", "::1,tcp/8443", "127.0.0.1,tcp/8443",
                    "127.0.0.5,tcp/8443", "224.0.0.1,tcp/8443",
                    "fe80::1,tcp/8443", "fe80::1%eth0,tcp/8443",
                    "0.0.0.0%bad,tcp/8443"):
    _nb = FakeNft()
    _wb = _watcher({"use_source_ip": False}, nft=_nb)
    _pb = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       access=_bad_access)
    _rb = _wb.handle_packet(_pb.encode("ascii"), "203.0.113.9")
    check("M2：use_source_ip=False 拒绝危险包内地址 %r" % _bad_access[:24],
          _rb.get("ok") is False and not _nb.calls,
          str(_rb.get("reason"))[:80])

for _bad_src in ("0.0.0.0", "::", "224.0.0.1", "ff02::1",
                 "2001:db8::1%eth0"):
    _ns = FakeNft()
    _ws = _watcher(nft=_ns)
    _rs = _ws.handle_packet(PK.encode("ascii"), _bad_src)
    check("M2：拒绝危险真实源 IP %r" % _bad_src,
          _rs.get("ok") is False and not _ns.calls,
          str(_rs.get("reason"))[:80])

_nloop = FakeNft()
_wloop = _watcher(nft=_nloop)
_rloop = _wloop.handle_packet(PK.encode("ascii"), "127.0.0.1")
check("保留本地回环源 IP 127.0.0.1 兼容（用于本地测试）",
      _rloop.get("ok") is True and _rloop.get("ip") == "127.0.0.1",
      str(_rloop)[:100])

# ══════════════════════════════════════════════════════════════════════
sec("5. nft 放行命令 + 通知触发 + allow_ttl 封顶")


def _nft_args_check(platform, want_table, want_set):
    nft = FakeNft()
    notify = FakeNotify()
    w = _watcher(platform=platform, nft=nft, notify=notify)
    pk = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                      access="0.0.0.0,tcp/8443")
    res = w.handle_packet(pk.encode("ascii"), "203.0.113.9")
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
_w6 = _watcher(nft=_nft6)
_pk6 = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"])
_r = _w6.handle_packet(_pk6.encode("ascii"), "2001:db8::1")
check("IPv6 来源写入 allowed6",
      _r.get("ok") and _nft6.calls and _nft6.calls[0][4] == "allowed6",
      "args=%s" % (_nft6.calls[:1]))

# 非法包：不写 nft、不发通知
_nft7 = FakeNft()
_notify7 = FakeNotify()
_w7 = _watcher(nft=_nft7, notify=_notify7)
_r = _w7.handle_packet(b"X" * 200, "203.0.113.9")
check("非法包被静默丢弃（不写 nft、不通知）",
      _r.get("ok") is False and not _nft7.calls and not _notify7.calls,
      str(_r)[:80])

# msg_type=5 的 client_timeout 不能突破服务端 allow_ttl 封顶
_nft_cap = FakeNft()
_wcap = _watcher({"allow_ttl": 300}, nft=_nft_cap)
_pk5cap = spa_fwknop.build_spa_packet(KEYS["key_b64"], KEYS["hmac_key_b64"],
                                       access="0.0.0.0,tcp/8443", msg_type="5",
                                       client_timeout=6000)
_rcap = _wcap.handle_packet(_pk5cap.encode("ascii"), "203.0.113.9")
_cap_args = _nft_cap.calls[0] if _nft_cap.calls else []
check("msg_type=5 的放行时长仍由服务端 allow_ttl 封顶",
      _rcap.get("ok") and "300s" in _cap_args and "6000s" not in _cap_args,
      "args=%s" % _cap_args)

# ══════════════════════════════════════════════════════════════════════
sec("6. 模板注入（关闭逐字节不变 / H1 WAN 链定位 / H3 逐源限速）")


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
    _hit4 = [i for i, l in enumerate(_lines) if 'comment "spa-fwknop-v4"' in l]
    _hit6 = [i for i, l in enumerate(_lines) if 'comment "spa-fwknop-v6"' in l]
    _rule4 = ('meta nfproto ipv4 udp dport 62201 add @spa_rate4 '
              '{ ip saddr limit rate 5/minute burst 5 packets } '
              'accept comment "spa-fwknop-v4"')
    _rule6 = ('meta nfproto ipv6 udp dport 62201 add @spa_rate6 '
              '{ ip6 saddr limit rate 5/minute burst 5 packets } '
              'accept comment "spa-fwknop-v6"')
    check("%s spa_enabled=True 时注入按源分桶的 v4/v6 放行规则" % plat,
          len(_hit4) == 1 and len(_hit6) == 1
          and _lines[_hit4[0]].strip() == _rule4
          and _lines[_hit6[0]].strip() == _rule6,
          "v4=%s v6=%s" % ([_lines[i].strip() for i in _hit4],
                           [_lines[i].strip() for i in _hit6]))
    check("%s 不再使用全局单桶限速规则" % plat,
          "udp dport 62201 limit rate 5/second burst 10 packets" not in _on)
    _set4_ok = bool(re.search(
        r"set spa_rate4 \{\s*type ipv4_addr;\s*flags dynamic,timeout;\s*timeout 2m;\s*\}",
        _on))
    _set6_ok = bool(re.search(
        r"set spa_rate6 \{\s*type ipv6_addr;\s*flags dynamic,timeout;\s*timeout 2m;\s*\}",
        _on))
    check("%s 注入逐源动态限速集合 spa_rate4/spa_rate6" % plat,
          _set4_ok and _set6_ok)

    if plat == "openwrt":
        _wan = _chain_block(_lines, "input_wan")
        _lan = _chain_block(_lines, "input_lan")
        _j4 = next((i for i, l in enumerate(_lines)
                    if "jump knock_wan_v4" in l), None)
        _j6 = next((i for i, l in enumerate(_lines)
                    if "jump knock_wan_v6" in l), None)
        check("H1 OpenWrt SPA v4 规则只注入 input_wan 链且在 jump knock_wan_v4 之前",
              _wan is not None and _hit4 and _j4 is not None
              and _wan[0] < _hit4[0] < _wan[1] and _hit4[0] < _j4)
        check("H1 OpenWrt SPA v6 规则只注入 input_wan 链且在 jump knock_wan_v6 之前",
              _wan is not None and _hit6 and _j6 is not None
              and _wan[0] < _hit6[0] < _wan[1] and _hit6[0] < _j6)
        check("H1 OpenWrt input_lan 链内绝无 SPA 规则",
              _lan is not None and not any(
                  "spa-fwknop" in l or "@spa_rate" in l
                  for l in _lines[_lan[0]:_lan[1] + 1]))
    else:
        _inp = _chain_block(_lines, "input")
        _j4 = next((i for i, l in enumerate(_lines)
                    if "jump knock_v4" in l), None)
        _j6 = next((i for i, l in enumerate(_lines)
                    if "jump knock_v6" in l), None)
        check("H1 云主机 SPA v4 规则注入 chain input 且在 jump knock_v4 之前",
              _inp is not None and _hit4 and _j4 is not None
              and _inp[0] < _hit4[0] < _inp[1] and _hit4[0] < _j4)
        check("H1 云主机 SPA v6 规则注入 chain input 且在 jump knock_v6 之前",
              _inp is not None and _hit6 and _j6 is not None
              and _inp[0] < _hit6[0] < _inp[1] and _hit6[0] < _j6)

    _bad = template_engine.generate_rules(
        dict(_v, SPA_ENABLED="true", SPA_PORT="abc"), {})
    check("%s 端口非法时不注入任何规则/集合" % plat,
          "spa-fwknop" not in _bad and "spa_rate4" not in _bad
          and "spa_rate6" not in _bad)

    _tcp = template_engine.generate_rules(
        dict(_v, SPA_ENABLED="true", SPA_PORT="62201",
             KNOCK_PROTOCOL="tcp"), {})
    check("%s TCP 敲门模式下 SPA 规则仍在（UDP 放行不受影响）" % plat,
          'comment "spa-fwknop-v4"' in _tcp
          and 'comment "spa-fwknop-v6"' in _tcp)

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
sec("7. 配置校验、保留端口与 fwknop 客户端兼容")


def _spa_conf_ok(port, main_config=None):
    spa_fwknop.validate_spa_config(
        {"enabled": True, "port": port, "allow_ttl": 18000, "max_skew": 120,
         "use_source_ip": True}, main_config)


for _rp in (5443, 8443, 8444, 22, 53, 1, 2, 3, 4):
    _rej = False
    try:
        _spa_conf_ok(_rp)
    except spa_fwknop.SpaError:
        _rej = True
    check("M3：validate_spa_config 拒绝保留端口 %d" % _rp, _rej)

_MAIN = {"gateway_port": 18443, "auth_api_port": 18444,
         "knock1_port": 18001, "knock2_port": 18002,
         "knock3_port": 18003, "knock4_port": 18004,
         "server_ssh_port": 2222}
for _rp in (18443, 18444, 18001, 18002, 18003, 18004, 2222):
    _rej = False
    try:
        _spa_conf_ok(_rp, _MAIN)
    except spa_fwknop.SpaError:
        _rej = True
    check("M3：按主配置拒绝冲突端口 %d" % _rp, _rej)
_spa_conf_ok(62201, _MAIN)
check("M3：非保留端口 62201 在自定义主配置下合法", True)

_conf = spa_fwknop.validate_spa_config(
    {"enabled": True, "port": 62201, "allow_ttl": 18000, "max_skew": 120,
     "use_source_ip": True})

# M7：fwknoprc 使用上游真实键名
_rc = spa_fwknop.build_fwknoprc(_conf, KEYS)
for _token in ("[default]",
               "SPA_SERVER <服务器地址>",
               "SPA_SERVER_PORT 62201",
               "ACCESS tcp/8443",
               "ALLOW_IP source",
               "KEY_BASE64 " + KEYS["key_b64"],
               "HMAC_KEY_BASE64 " + KEYS["hmac_key_b64"],
               "USE_HMAC Y",
               "HMAC_DIGEST_TYPE sha256",
               "DIGEST_TYPE sha256"):
    check("M7：fwknoprc 包含 %s" % _token.split(" ")[0], _token in _rc)
check("M7：fwknoprc 不再使用错误的 ENCRYPTION_KEY_BASE64 / SPA_PORT 键名",
      "ENCRYPTION_KEY_BASE64" not in _rc
      and "\nSPA_PORT " not in "\n" + _rc)
_rc_nokeys = spa_fwknop.build_fwknoprc(_conf)
check("M7：未生成密钥时 fwknoprc 不回显真实密钥",
      KEYS["key_b64"] not in _rc_nokeys
      and "KEY_BASE64 <面板生成的 key_b64>" in _rc_nokeys)

# M7：客户端命令使用上游真实参数
_cmd = spa_fwknop.build_client_command(_conf)
check("M7：客户端命令含 fwknop -n default --rc-file ~/.fwknoprc",
      "fwknop -n default --rc-file ~/.fwknoprc" in _cmd)
check("M7：显式命令行使用 -A/-s/-D/-p/--rc-file",
      ("fwknop -A tcp/8443 -s -D <服务器地址> -p 62201 "
       "--rc-file ~/.fwknoprc") in _cmd)
check("M7：客户端命令不再出现错误的 -m 1 / -u ghost / -f 用法",
      "-m 1" not in _cmd and "-u ghost" not in _cmd and " -f " not in _cmd)

# ══════════════════════════════════════════════════════════════════════
sec("8. 面板 API、密钥回滚与前端静态安全")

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

for _bad in ({"enabled": True, "port": 0},
             {"enabled": True, "port": 70000},
             {"enabled": True, "allow_ttl": 10},
             {"enabled": True, "max_skew": 5},
             {"enabled": True, "max_skew": 9999}):
    _b = dict(_bad)
    _b.setdefault("port", 62201)
    _b.setdefault("allow_ttl", 18000)
    _b.setdefault("max_skew", 120)
    _r = client.post("/api/spa/config", json=_b, headers=LOOP_HDR,
                     environ_base=LOOP_ENV)
    check("POST /api/spa/config 拒绝越界参数 %r" % (_bad,),
          _r.status_code == 400, "status=%s" % _r.status_code)

for _cp in (5443, 8443, 8444, 22, 53, 1, 2, 3, 4):
    _r = client.post("/api/spa/config",
                     json={"enabled": True, "port": _cp, "allow_ttl": 18000,
                           "max_skew": 120},
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
    check("POST /api/spa/config 拒绝保留端口 %d" % _cp,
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
_gd_rc = _gd["data"]["fwknoprc"]
_gd_cmd = _gd["data"]["client_command"]
check("M7：API 返回的 fwknoprc 使用上游键名并带两把新密钥",
      "KEY_BASE64 " + _key_plain in _gd_rc
      and "HMAC_KEY_BASE64 " + _hmac_plain in _gd_rc
      and "USE_HMAC Y" in _gd_rc
      and "SPA_SERVER <服务器地址>" in _gd_rc
      and "SPA_SERVER_PORT 62201" in _gd_rc
      and "HMAC_DIGEST_TYPE sha256" in _gd_rc
      and "DIGEST_TYPE sha256" in _gd_rc)
check("M7：API 返回的客户端命令参数正确",
      "fwknop -n default --rc-file ~/.fwknoprc" in _gd_cmd
      and "-A tcp/8443 -s -D <服务器地址> -p 62201" in _gd_cmd)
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

# L4：配置落盘失败时回滚密钥
_old_keys = spa_fwknop.load_spa_keys(SPA_SECRET)
_new_rollback = spa_fwknop.generate_spa_keys()
_orig_update = panel.update_config


def _boom_update(mutator):
    raise RuntimeError("simulated config write failure")


panel.update_config = _boom_update
try:
    _r = client.post("/api/spa/config",
                     json={"enabled": True, "port": 62201,
                           "key_b64": _new_rollback["key_b64"],
                           "hmac_key_b64": _new_rollback["hmac_key_b64"]},
                     headers=LOOP_HDR, environ_base=LOOP_ENV)
    _rb_status = _r.status_code
finally:
    panel.update_config = _orig_update
_after_keys = spa_fwknop.load_spa_keys(SPA_SECRET)
check("L4：配置写盘失败返回 500 且密钥回滚到旧值",
      _rb_status == 500
      and _after_keys.get("key_b64") == _old_keys.get("key_b64")
      and _after_keys.get("hmac_key_b64") == _old_keys.get("hmac_key_b64"),
      "status=%s key_same=%s" % (
          _rb_status,
          _after_keys.get("key_b64") == _old_keys.get("key_b64")))

# 未登录必须 401
_anon = panel.app.test_client()
_r = _anon.get("/api/spa/config", headers=LOOP_HDR, environ_base=LOOP_ENV)
check("未登录访问 /api/spa/config 返回 401", _r.status_code == 401,
      "status=%s" % _r.status_code)

# 停止 API 保存时按需启动的全局 watcher，避免占用端口影响后续测试
try:
    _gw = spa_fwknop.get_watcher()
    if _gw is not None:
        _gw.stop()
except Exception:
    pass

# L3：前端密钥展示与确认
with open(os.path.join(ROOT, "frontend", "index.html"), encoding="utf-8") as _f:
    _html = _f.read()
with open(os.path.join(ROOT, "frontend", "app.js"), encoding="utf-8") as _f:
    _appjs = _f.read()
_spa_textareas = re.findall(r"<textarea[^>]*spa\.generated\.[^>]*>", _html)
check("L3：三个 SPA 密钥展示 textarea 都带 autocomplete/spellcheck/autocapitalize",
      len(_spa_textareas) >= 3
      and all('autocomplete="off"' in t and 'spellcheck="false"' in t
              and 'autocapitalize="off"' in t for t in _spa_textareas),
      "textarea 数量=%d" % len(_spa_textareas))
check("L3：存在「清空密钥显示」按钮并调用 clearGeneratedSpaKeys()",
      '@click="clearGeneratedSpaKeys()"' in _html
      and "清空密钥显示" in _html)
_spa_fn_start = _appjs.find("async generateSpaKeys()")
_spa_fn_end = _appjs.find("clearGeneratedSpaKeys()", _spa_fn_start)
_spa_gen_src = _appjs[_spa_fn_start:_spa_fn_end]
check("L3：generateSpaKeys 在 keys_set=True 时要求 confirm 二次确认",
      _spa_fn_start != -1 and "this.spa.keys_set && !confirm(" in _spa_gen_src)
check("L3：clearGeneratedSpaKeys 清空 generated 明文状态",
      _spa_fn_end != -1
      and "this.spa.generated = { key_b64: '', hmac_key_b64: '', fwknoprc: '', client_command: '' }"
      in _appjs[_spa_fn_end:_spa_fn_end + 300])

# ══════════════════════════════════════════════════════════════════════
sec("9. socket 独占绑定、reload/stop 无泄漏与真实 UDP 端到端")

# 独占绑定：不再设置 SO_REUSEADDR
_port_reuse = random.randint(40000, 59000)
_socks_reuse = []
try:
    _socks_reuse = spa_fwknop.SpaWatcher._make_sockets(_port_reuse)
    _reuse_zero = all(
        s.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
        for s in _socks_reuse)
    check("M3：_make_sockets 不设置 SO_REUSEADDR（独占绑定）",
          bool(_socks_reuse) and _reuse_zero,
          "选项=%s" % [s.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR)
                       for s in _socks_reuse])
except OSError as e:
    skip("M3：_make_sockets 独占绑定检查", str(e)[:100])
finally:
    for _s in _socks_reuse:
        try:
            _s.close()
        except OSError:
            pass

# reload/stop 无泄漏
_port_r = random.randint(40000, 59000)
_cfg_r = {"enabled": True, "port": _port_r, "allow_ttl": 18000,
          "max_skew": 120, "use_source_ip": True}
_wr2 = spa_fwknop.SpaWatcher(lambda: {"spa": _cfg_r},
                             nft_writer=FakeNft(), notify=FakeNotify(),
                             secret_path=SPA_SECRET)
_wr2.start()
_bound_r = False
for _i in range(50):
    time.sleep(0.1)
    if _wr2.status().get("bound"):
        _bound_r = True
        break
if not _bound_r:
    skip("M5：reload/stop 无泄漏", "端口 %d 绑定失败" % _port_r)
else:
    _reloaded_ok = True
    for _i in range(3):
        _wr2.reload()
        _b = False
        for _j in range(50):
            time.sleep(0.05)
            if _wr2.status().get("bound"):
                _b = True
                break
        if not _b:
            _reloaded_ok = False
    check("M5：多次 reload 后监听仍能重新绑定且 status 反映实际状态",
          _reloaded_ok)

    # reload 必须真的重读配置并重绑新端口：换端口后旧端口应释放。
    _port_r_new = random.randint(40000, 59000)
    while _port_r_new == _port_r:
        _port_r_new = random.randint(40000, 59000)
    _cfg_r["port"] = _port_r_new
    _wr2.reload()
    _switched = False
    _old_port_free = False
    _new_port_busy = False
    for _j in range(60):
        time.sleep(0.05)
        _old_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            _old_probe.bind(("0.0.0.0", _port_r))
            _old_port_free = True
        except OSError:
            _old_port_free = False
        finally:
            _old_probe.close()
        _new_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            _new_probe.bind(("0.0.0.0", _port_r_new))
            _new_port_busy = False
        except OSError:
            _new_port_busy = True
        finally:
            _new_probe.close()
        if _old_port_free and _new_port_busy:
            _switched = True
            break
    check("M5：reload 后按新配置重绑端口并释放旧端口",
          _switched and _wr2.status().get("port") == _port_r_new,
          "switched=%s old_free=%s new_busy=%s"
          % (_switched, _old_port_free, _new_port_busy))
    _wr2.stop()
    check("M5：stop 后 status.bound 为 False",
          _wr2.status().get("bound") is False)
    check("M5：stop 后 watcher 线程已退出",
          not _wr2._thread.is_alive(),
          "thread alive=%s" % _wr2._thread.is_alive())
    _rebind_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _rebind_sock.bind(("0.0.0.0", _port_r_new))
        _port_free = True
    except OSError:
        _port_free = False
    finally:
        _rebind_sock.close()
    check("M5：stop 后端口可重新绑定（无 socket 泄漏）", _port_free)

# 真实 UDP 监听端到端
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
    _keys8 = spa_fwknop.load_spa_keys(SPA_SECRET)
    _pk = spa_fwknop.build_spa_packet(
        _keys8["key_b64"], _keys8["hmac_key_b64"])
    _sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _sk.sendto(_pk.encode("ascii"), ("127.0.0.1", _port))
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
