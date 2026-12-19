#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权 9 维度对抗性安全测试。

运行:
  PYTHONDONTWRITEBYTECODE=1 \
  NFT_BIN=/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft \
  FWKNOP_BIN=/home/kirito/.orca/bots/bot/tmp/fwknopdl/root/usr/bin/fwknop \
  /tmp/nftables-test-venv/bin/python3 tests/test_spa_adversarial_security.py

覆盖:
  维度 1：固定种子 >=2000 样本 fuzz 与极端二进制畸形载荷
  维度 2：密码学篡改、延展性与算法降级
  维度 3：防重放抗变体与进程重启持久化
  维度 4：时间戳窗口边界与畸形数字
  维度 5：来源 IP 欺骗与特殊地址全矩阵（三档 source_ip_mode）
  维度 6：解密后明文字段注入
  维度 7：并发竞态、密钥热轮换与删除自愈压测
  维度 8：真实本地 UDP 端到端压测 + 官方 fwknop 2.6.11 互操作
  维度 9：真实 netns + nft 1.1.3 双层限速与停机隐身实证
  收口边界：4 处深层修复的定点回归
"""
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")
sys.path.insert(0, BACKEND)

PASS, FAIL = [], []
SECTION = "初始化"
SECTION_STATS = {}
SECTION_ORDER = []


def sec(title):
    global SECTION
    SECTION = title
    if title not in SECTION_STATS:
        SECTION_STATS[title] = [0, 0]
        SECTION_ORDER.append(title)
    print("\n=== %s ===" % title)


def check(name, ok, detail=""):
    bucket = SECTION_STATS.setdefault(SECTION, [0, 0])
    if ok:
        PASS.append(name)
        bucket[0] += 1
    else:
        FAIL.append(name)
        bucket[1] += 1
    line = ("  [PASS] " if ok else "  [FAIL] ") + name
    if detail:
        line += "  — %s" % detail
    print(line)


TD = tempfile.mkdtemp(prefix="spa-adversarial-")

AUTH_CFG = os.path.join(TD, "auth-config.json")
AUTH_PWD = os.path.join(TD, "auth-password")
AUTH_SEC = os.path.join(TD, "auth-secret")
AUTH_RL = os.path.join(TD, "auth-ratelimit.json")
AUTH_LOG = os.path.join(TD, "auth-audit.log")
SPA_SECRET = os.path.join(TD, "spa-secret")
SPA_REPLAY = os.path.join(TD, "spa-replay.json")

_auth_salt = "a1b2c3d4"
_auth_digest = hashlib.pbkdf2_hmac(
    "sha256", b"test1234", _auth_salt.encode("ascii"), 200000).hex()
with open(AUTH_PWD, "w", encoding="utf-8") as _f:
    json.dump({"hash": "pbkdf2_sha256$200000$%s$%s"
               % (_auth_salt, _auth_digest)}, _f)
with open(AUTH_SEC, "w", encoding="utf-8") as _f:
    _f.write("test-secret-key-0123456789")
with open(AUTH_CFG, "w", encoding="utf-8") as _f:
    json.dump({
        "auth_session_timeout": 1800,
        "auth_absolute_timeout": 0,
        "auth_lan_bypass": True,
        "auth_lan_bypass_loopback": False,
        "lan_subnet4": "192.168.100.0/24",
        "lan_subnet6": "",
        "auth_token_epoch": 0,
        "reverse_proxy": {"rules": []},
    }, _f, ensure_ascii=False)

os.environ.update({
    "AUTH_CONFIG_PATH": AUTH_CFG,
    "AUTH_PASSWORD_FILE": AUTH_PWD,
    "AUTH_SECRET_FILE": AUTH_SEC,
    "AUTH_RATELIMIT_FILE": AUTH_RL,
    "AUTH_AUDIT_LOG": AUTH_LOG,
    "AUTH_API_PORT": "18449",
    "NFTWEB_SPA_SECRET_FILE": SPA_SECRET,
    "NFTWEB_SPA_REPLAY_FILE": SPA_REPLAY,
})

import spa_fwknop            # noqa: E402
import template_engine       # noqa: E402
import auth_gateway as ag    # noqa: E402


def _detect_bin(env_name, fallback):
    p = os.environ.get(env_name)
    if p and os.path.isfile(p) and os.access(p, os.X_OK):
        return p
    return shutil.which(fallback)


NFT = _detect_bin("NFT_BIN", "nft")
FWKNOP = _detect_bin("FWKNOP_BIN", "fwknop")
UNSHARE = shutil.which("unshare")
NSENTER = shutil.which("nsenter")


class FakeNft:
    def __init__(self, fail_times=0):
        self.calls = []
        self._lock = threading.Lock()
        self.fail_times = int(fail_times)

    def __call__(self, args):
        with self._lock:
            self.calls.append(list(args))
            if self.fail_times > 0:
                self.fail_times -= 1
                return False, "nft 瞬时失败"
        return True, ""


class FakeNotify:
    def __init__(self):
        self.calls = []
        self._lock = threading.Lock()

    def __call__(self, **kw):
        with self._lock:
            self.calls.append(kw)
        return True


class CountedOpenssl:
    """统计 _run_openssl 调用次数，仍执行真实 openssl。"""
    def __init__(self):
        self.calls = 0
        self._orig = None

    def __enter__(self):
        self._orig = spa_fwknop._run_openssl
        orig = self._orig

        def _wrap(args, data):
            self.calls += 1
            return orig(args, data)

        spa_fwknop._run_openssl = _wrap
        return self

    def __exit__(self, *exc):
        spa_fwknop._run_openssl = self._orig
        return False


def _wait_until(fn, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.03)
    return False


_WSEQ = [0]


def _fresh_replay(tag="rp"):
    _WSEQ[0] += 1
    return os.path.join(TD, "replay-%s-%d.json" % (tag, _WSEQ[0]))


def _watcher(conf_extra=None, *, nft=None, notify=None, secret=None,
             replay=None, tag="w"):
    nft = nft if nft is not None else FakeNft()
    notify = notify if notify is not None else FakeNotify()
    conf = {
        "enabled": True, "port": 62201, "allow_ttl": 18000,
        "max_skew": 120, "source_ip_mode": "source_only",
    }
    conf.update(conf_extra or {})
    if replay is None:
        replay = _fresh_replay(tag)
    w = spa_fwknop.SpaWatcher(
        lambda: {"spa": dict(conf)},
        nft_writer=nft,
        notify=notify,
        secret_path=secret or SPA_SECRET,
        replay_path=replay,
    )
    return w, nft, notify


def _legal_packet(keys, **kw):
    return spa_fwknop.build_spa_packet(
        keys["key_b64"], keys["hmac_key_b64"], **kw)


def _seal_plaintext(plain, keys):
    key_bytes = spa_fwknop._b64d(keys["key_b64"])
    hmac_bytes = spa_fwknop._b64d(keys["hmac_key_b64"])
    salt = os.urandom(8)
    aes_key, iv = spa_fwknop.evp_bytes_to_key(key_bytes, salt)
    raw = b"Salted__" + salt + spa_fwknop._openssl_encrypt(plain, aes_key, iv)
    full = spa_fwknop._b64e_nopad(raw)
    mac = spa_fwknop._b64e_nopad(
        hmac.new(hmac_bytes, full.encode("ascii"), hashlib.sha256).digest())
    prefix = "U2FsdGVkX1"
    wire = full[len(prefix):] if full.startswith(prefix) else full
    return wire + mac


def _plain_from_fields(fields, digest_type="sha256", digest_override=None):
    head = ":".join(fields)
    if digest_override is not None:
        digest = digest_override
    elif digest_type == "sha256":
        digest = spa_fwknop._b64e_nopad(
            hashlib.sha256(head.encode("utf-8")).digest())
    elif digest_type == "sha512":
        digest = spa_fwknop._b64e_nopad(
            hashlib.sha512(head.encode("utf-8")).digest())
    elif digest_type == "md5":
        digest = spa_fwknop._b64e_nopad(
            hashlib.md5(head.encode("utf-8")).digest())
    elif digest_type == "sha1":
        digest = spa_fwknop._b64e_nopad(
            hashlib.sha1(head.encode("utf-8")).digest())
    else:
        raise ValueError(digest_type)
    return head + ":" + digest


def _seal_fields(keys, fields, digest_type="sha256", digest_override=None):
    plain = _plain_from_fields(fields, digest_type=digest_type,
                               digest_override=digest_override)
    return _seal_plaintext(plain.encode("utf-8"), keys)


def _mk_fields(rand16="1234567890123456", user="ghost", timestamp=None,
               version="2", msg_type="1", access="0.0.0.0,tcp/8443",
               client_timeout=None, user_bytes=None, access_bytes=None):
    ts_s = str(int(time.time())) if timestamp is None else str(timestamp)
    if user_bytes is not None:
        ub = spa_fwknop._b64e_nopad(user_bytes)
    else:
        ub = spa_fwknop._b64e_nopad(str(user).encode("utf-8"))
    if access_bytes is not None:
        ab = spa_fwknop._b64e_nopad(access_bytes)
    else:
        ab = spa_fwknop._b64e_nopad(str(access).encode("utf-8"))
    fields = [str(rand16), ub, ts_s, str(version), str(msg_type), ab]
    if client_timeout is not None:
        fields.append(str(client_timeout))
    return fields


KEYS = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(KEYS["key_b64"], KEYS["hmac_key_b64"], SPA_SECRET)


# ══════════════════════════════════════════════════════════════════════
sec("维度 1：大样本随机模糊测试与极端二进制畸形载荷")

w1, nft1, notif1 = _watcher(tag="fuzz")
rng = random.Random(0x5A17C0DE)
B64_ALPHABET = ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz0123456789+/=")
boundary_lens = [0, 1, 53, 54, 2048, 2049, 4096, 65535]

special_samples = []
special_samples.append(("spec:zero54", b"\x00" * 54))
special_samples.append(("spec:zero200", b"\x00" * 200))
special_samples.append(("spec:ff64", b"\xff" * 64))
special_samples.append(("spec:ff2048", b"\xff" * 2048))
special_samples.append(("spec:ctrl", bytes(range(32)) * 4))
special_samples.append(("spec:ctrl54", (bytes(range(1, 10)) * 7)[:54]))
special_samples.append(("spec:utf8trunc1", b"\xc3\x28" * 40))
special_samples.append(("spec:utf8trunc2", b"\xe2\x82" * 30))
special_samples.append(("spec:utf8trunc3", b"AAAA" + b"\xf0\x9f\x92" * 30))
for _idx, _tok in enumerate(["; id", "$(reboot)", "\u0060uname\u0060", "| sh"]):
    special_samples.append(("spec:shell%d" % _idx,
                            (b"AAAA" + _tok.encode("ascii") + b"A" * 60)[:300]))
special_samples.append(("spec:nft_inject",
                        b"1.2.3.4 }; flush ruleset; #" + b"A" * 70))
special_samples.append(("spec:nft_inject2",
                        b"AAAA" * 20 + b"}; flush ruleset;" + b"AAAA" * 20))
special_samples.append(("spec:bytearray", bytearray(b"A" * 60)))

bin_samples = []
for _i in range(800):
    _mode = _i % 8
    if _mode == 0:
        _n = rng.choice(boundary_lens)
    elif _mode in (1, 2):
        _n = rng.randrange(0, 64)
    elif _mode in (3, 4, 5):
        _n = rng.randrange(54, 300)
    else:
        _n = rng.randrange(0, 2049)
    if _n > 4096 and _i % 20 != 0:
        _n = 300
    bin_samples.append(("rndbin:%d" % _i, rng.randbytes(_n)))

b64_samples = []
for _i in range(600):
    _n = rng.choice([rng.randrange(0, 64),
                     rng.randrange(54, 650),
                     rng.randrange(0, 300)])
    _text = "".join(rng.choice(B64_ALPHABET) for _ in range(_n))
    b64_samples.append(("rndb64:%d" % _i, _text.encode("ascii")))

mixed_tokens = ["; id", "$(reboot)", "\u0060uname\u0060", "| sh",
                "1.2.3.4 }; flush ruleset; #", "\r\n", "\t", " "]
mixed_samples = []
for _i in range(500):
    if _i % 2 == 0:
        _base = rng.randbytes(rng.randrange(0, 200))
    else:
        _base = "".join(
            rng.choice(B64_ALPHABET + " ;$'\"|&()#")
            for _ in range(rng.randrange(0, 300))).encode("ascii")
    if _i % 5 == 0:
        _base = _base + rng.choice(mixed_tokens).encode("ascii")
    mixed_samples.append(("rndmix:%d" % _i, _base))

ascii_samples = []
for _i in range(400):
    _n = rng.randrange(0, 300)
    _text = "".join(rng.choice(B64_ALPHABET + " ;$'\"|&()#\r\n\t")
                    for _ in range(_n))
    ascii_samples.append(("rndascii:%d" % _i, _text.encode("ascii")))

total_samples_fed = [0]
total_samples_rejected = [0]
total_samples_exc = [0]
accepted_samples = []


def _feed_samples(samples):
    rejected = 0
    exc = 0
    accepted = []
    for label, data in samples:
        try:
            res = w1.handle_packet(data, "203.0.113.9")
        except Exception as e:
            exc += 1
            accepted.append((label, "未捕获异常: %s" % type(e).__name__))
            continue
        if isinstance(res, dict) and res.get("ok") is False:
            rejected += 1
        else:
            accepted.append((label, res))
    total_samples_fed[0] += len(samples)
    total_samples_rejected[0] += rejected
    total_samples_exc[0] += exc
    accepted_samples.extend(accepted)
    return len(samples), rejected, exc, accepted


with CountedOpenssl() as co1:
    for _n in boundary_lens:
        _t, _r, _e, _a = _feed_samples([("boundary:%d" % _n, b"A" * _n)])
        check("维度 1 边界长度 %d 字节静默丢弃" % _n,
              _t == 1 and _r == 1 and _e == 0 and not _a,
              "total=%d rej=%d exc=%d acc=%r" % (_t, _r, _e, _a[:1]))
    for _cat_name, _cat_samples in (
            ("特殊字节", special_samples),
            ("随机二进制", bin_samples),
            ("随机 Base64 垃圾", b64_samples),
            ("混合注入载荷", mixed_samples),
            ("随机 ASCII 垃圾", ascii_samples)):
        _t, _r, _e, _a = _feed_samples(_cat_samples)
        check("维度 1 %s %d 个样本全部静默丢弃" % (_cat_name, _t),
              _r == _t and _e == 0 and not _a,
              "总=%d 拒=%d 异常=%d 误放=%r" % (_t, _r, _e, _a[:1]))
    for _idx, _bad_type in enumerate([None, 123, "AAAA" * 20, object()]):
        try:
            _res_t = w1.handle_packet(_bad_type, "203.0.113.9")
            _type_ok = isinstance(_res_t, dict) and _res_t.get("ok") is False
        except Exception as _e:
            _type_ok = False
            _res_t = "异常: %s" % type(_e).__name__
        check("维度 1 非字节包类型 #%d 被静默拒收" % _idx, _type_ok, repr(_res_t))

_total_fuzz = len(boundary_lens) + len(special_samples) + len(bin_samples) \
    + len(b64_samples) + len(mixed_samples) + len(ascii_samples)
check("维度 1 固定种子样本总数 >= 2000", _total_fuzz >= 2000,
      "samples=%d" % _total_fuzz)
_seed_peek = random.Random(0x12345678)
_seed_a = [_seed_peek.randbytes(8) for _ in range(4)]
_seed_peek2 = random.Random(0x12345678)
_seed_b = [_seed_peek2.randbytes(8) for _ in range(4)]
check("维度 1 随机样本固定种子可复现", _seed_a == _seed_b)
check("维度 1 全部样本 ok=False 且 0 未捕获异常",
      total_samples_rejected[0] == total_samples_fed[0]
      and total_samples_exc[0] == 0 and not accepted_samples,
      "fed=%d rej=%d exc=%d acc=%r"
      % (total_samples_fed[0], total_samples_rejected[0],
         total_samples_exc[0], accepted_samples[:1]))
check("维度 1 fuzz 期间 0 次调用 openssl", co1.calls == 0,
      "openssl 调用 %d 次" % co1.calls)
check("维度 1 fuzz 期间 0 次调用 nft_writer 与 0 次触发通知",
      not nft1.calls and not notif1.calls,
      "nft=%d notify=%d" % (len(nft1.calls), len(notif1.calls)))


# ══════════════════════════════════════════════════════════════════════
sec("维度 2：密码学篡改、延展性与算法降级")

w2, nft2, notif2 = _watcher(tag="crypto")
now2 = int(time.time())
pkt2 = _legal_packet(KEYS, access="203.0.113.9,tcp/8443", timestamp=now2)
wire2, mac2 = pkt2[:-43], pkt2[-43:]
raw2 = spa_fwknop._b64d(spa_fwknop._full_enc_b64(wire2))
PREFIX = "U2FsdGVkX1"


def _rewire_from_raw(raw_bytes, mac_value):
    full = spa_fwknop._b64e_nopad(bytes(raw_bytes))
    wire = full[len(PREFIX):] if full.startswith(PREFIX) else full
    return wire + mac_value


for _pos_label, _pos in (("首", 16), ("中", len(raw2) // 2),
                         ("尾", len(raw2) - 1)):
    _mut = bytearray(raw2)
    _mut[_pos] ^= 0x01
    _pk = _rewire_from_raw(_mut, mac2)
    with CountedOpenssl() as _co:
        _r = w2.handle_packet(_pk.encode("ascii"), "203.0.113.9")
    check("维度 2 密文%s字节 bit-flip 在 openssl 前被 HMAC 拒绝" % _pos_label,
          _r.get("ok") is False and "HMAC" in (_r.get("reason") or "")
          and _co.calls == 0,
          "res=%r openssl=%d" % (_r, _co.calls))

for _idx, _pos in enumerate((0, 21, 42)):
    _repl = "A" if mac2[_pos] != "A" else "B"
    _new_mac = mac2[:_pos] + _repl + mac2[_pos + 1:]
    with CountedOpenssl() as _co:
        _r = w2.handle_packet((wire2 + _new_mac).encode("ascii"),
                              "203.0.113.9")
    check("维度 2 HMAC 段第 %d 位篡改在 openssl 前被拒绝" % _pos,
          _r.get("ok") is False and "HMAC" in (_r.get("reason") or "")
          and _co.calls == 0,
          "res=%r openssl=%d" % (_r, _co.calls))

_ct2 = raw2[16:]
_swap_raw = raw2[:16] + _ct2[16:32] + _ct2[0:16] + _ct2[32:]
_swap_unsigned = _rewire_from_raw(_swap_raw, mac2)
with CountedOpenssl() as _co:
    _r = w2.handle_packet(_swap_unsigned.encode("ascii"), "203.0.113.9")
check("维度 2 AES-CBC 16 字节块交换（未重签）在 openssl 前被拒绝",
      _r.get("ok") is False and _co.calls == 0,
      "res=%r openssl=%d" % (_r, _co.calls))

_full_swap = spa_fwknop._full_enc_b64(_swap_unsigned[:-43])
_swap_mac = spa_fwknop._b64e_nopad(
    hmac.new(spa_fwknop._b64d(KEYS["hmac_key_b64"]),
             _full_swap.encode("ascii"), hashlib.sha256).digest())
_swap_signed_wire = _full_swap[len(PREFIX):] \
    if _full_swap.startswith(PREFIX) else _full_swap
_swap_signed = _swap_signed_wire + _swap_mac
with CountedOpenssl() as _co:
    _r = w2.handle_packet(_swap_signed.encode("ascii"), "203.0.113.9")
check("维度 2 AES-CBC 块交换（重签合法 HMAC）解密后仍被摘要/明文校验拒绝",
      _r.get("ok") is False and _co.calls >= 1,
      "res=%r openssl=%d" % (_r, _co.calls))

for _label, _pk_str in (("截断 1 字节", pkt2[:-1]),
                        ("追加 1 字节", pkt2 + "A")):
    with CountedOpenssl() as _co:
        _r = w2.handle_packet(_pk_str.encode("ascii"), "203.0.113.9")
    check("维度 2 %s在 openssl 前被 HMAC 拒绝" % _label,
          _r.get("ok") is False and _co.calls == 0,
          "res=%r openssl=%d" % (_r, _co.calls))

keys2 = spa_fwknop.generate_spa_keys()
secret2 = os.path.join(TD, "spa-secret-2")
spa_fwknop.save_spa_keys(keys2["key_b64"], keys2["hmac_key_b64"], secret2)
w2k, nft2k, notif2k = _watcher(secret=secret2, tag="crypto-key2")
with CountedOpenssl() as _co:
    _r = w2k.handle_packet(pkt2.encode("ascii"), "203.0.113.9")
check("维度 2 用另一套密钥解密被 HMAC 拒绝且不调 openssl",
      _r.get("ok") is False and "HMAC" in (_r.get("reason") or "")
      and _co.calls == 0 and not nft2k.calls and not notif2k.calls,
      "res=%r openssl=%d" % (_r, _co.calls))

for _mt in ("0", "2", "3", "4", "6"):
    _pkg = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                         timestamp=now2, msg_type=_mt)
    with CountedOpenssl() as _co:
        _r = w2.handle_packet(_pkg.encode("ascii"), "203.0.113.9")
    check("维度 2 危险/降级消息类型 msg_type=%s 100%% 拒收" % _mt,
          _r.get("ok") is False
          and "消息类型" in (_r.get("reason") or "")
          and not nft2.calls and not notif2.calls,
          "res=%r" % _r)

for _dt in ("md5", "sha1"):
    _fields = _mk_fields(rand16="2222222222222222", timestamp=now2,
                         access="203.0.113.9,tcp/8443")
    _pkg = _seal_fields(KEYS, _fields, digest_type=_dt)
    _r = w2.handle_packet(_pkg.encode("ascii"), "203.0.113.9")
    check("维度 2 短摘要 %s（非 43/86 字符）被拒收" % _dt,
          _r.get("ok") is False
          and "摘要长度" in (_r.get("reason") or "")
          and not nft2.calls and not notif2.calls,
          "res=%r" % _r)

_fields_wrong_dig = _mk_fields(rand16="3333333333333333", timestamp=now2,
                               access="203.0.113.9,tcp/8443")
_pkg_wrong = _seal_fields(KEYS, _fields_wrong_dig,
                          digest_override="A" * 43)
_r = w2.handle_packet(_pkg_wrong.encode("ascii"), "203.0.113.9")
check("维度 2 明文摘要错误（长度 43 合法但值不对）被拒收",
      _r.get("ok") is False
      and "摘要校验失败" in (_r.get("reason") or "")
      and not nft2.calls and not notif2.calls,
      "res=%r" % _r)

_fields_base = _mk_fields(rand16="4444444444444444", timestamp=now2,
                          version="2", access="203.0.113.9,tcp/8443")
_plain_base = _plain_from_fields(_fields_base)
_base_digest = _plain_base.rsplit(":", 1)[1]
_mut_access_fields = _mk_fields(rand16="4444444444444444", timestamp=now2,
                                version="2", access="203.0.113.10,tcp/8443")
_pkg_mut_a = _seal_plaintext(
    (":".join(_mut_access_fields) + ":" + _base_digest).encode("utf-8"), KEYS)
with CountedOpenssl():
    _r = w2.handle_packet(_pkg_mut_a.encode("ascii"), "203.0.113.9")
check("维度 2 篡改明文 access 但不改摘要被拒收",
      _r.get("ok") is False
      and "摘要校验失败" in (_r.get("reason") or "")
      and not nft2.calls and not notif2.calls,
      "res=%r" % _r)

_mut_ver_fields = _mk_fields(rand16="4444444444444444", timestamp=now2,
                             version="3", access="203.0.113.9,tcp/8443")
_pkg_mut_v = _seal_plaintext(
    (":".join(_mut_ver_fields) + ":" + _base_digest).encode("utf-8"), KEYS)
with CountedOpenssl():
    _r = w2.handle_packet(_pkg_mut_v.encode("ascii"), "203.0.113.9")
check("维度 2 篡改明文 version 但不改摘要被拒收",
      _r.get("ok") is False
      and "摘要校验失败" in (_r.get("reason") or "")
      and not nft2.calls and not notif2.calls,
      "res=%r" % _r)

_p5_ok = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                       timestamp=now2, msg_type="5", client_timeout=600)
with CountedOpenssl() as _co:
    _r = w2.handle_packet(_p5_ok.encode("ascii"), "203.0.113.9")
check("维度 2 合法 msg_type=5 带数字超时仍放行（阳性对照）",
      _r.get("ok") is True and _co.calls >= 1
      and len(nft2.calls) == 1 and len(notif2.calls) == 1,
      "res=%r openssl=%d" % (_r, _co.calls))


# ══════════════════════════════════════════════════════════════════════
sec("维度 3：防重放抗变体与进程重启持久化")

rp3 = _fresh_replay("replay")
w3, nft3, notif3 = _watcher(replay=rp3, tag="replay")
p3 = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                   timestamp=int(time.time()))
r1 = w3.handle_packet(p3.encode("ascii"), "203.0.113.9")
check("维度 3 合法包首次放行并登记重放缓存",
      r1.get("ok") is True and len(nft3.calls) == 1
      and len(notif3.calls) == 1,
      "res=%r" % r1)

with CountedOpenssl() as _co:
    _r = w3.handle_packet(p3.encode("ascii"), "203.0.113.9")
check("维度 3 原样重放在 openssl 前被拦截",
      _r.get("ok") is False and "重放" in (_r.get("reason") or "")
      and _co.calls == 0 and len(nft3.calls) == 1
      and len(notif3.calls) == 1,
      "res=%r openssl=%d" % (_r, _co.calls))

_p_pref = "U2FsdGVkX1" + p3
with CountedOpenssl() as _co:
    _r = w3.handle_packet(_p_pref.encode("ascii"), "203.0.113.9")
check("维度 3 补 U2FsdGVkX1 前缀重放在 openssl 前被拦截",
      _r.get("ok") is False and "重放" in (_r.get("reason") or "")
      and _co.calls == 0 and len(nft3.calls) == 1,
      "res=%r openssl=%d" % (_r, _co.calls))

for _label, _sep in (("空格", " "), ("制表符", "\t"), ("CRLF", "\r\n")):
    _mut = p3[:10] + _sep + p3[10:]
    with CountedOpenssl() as _co:
        _r = w3.handle_packet(_mut.encode("ascii"), "203.0.113.9")
    check("维度 3 插入%s变体重放在 openssl 前被拦截" % _label,
          _r.get("ok") is False and "重放" in (_r.get("reason") or "")
          and _co.calls == 0 and len(nft3.calls) == 1,
          "res=%r openssl=%d" % (_r, _co.calls))

ts3 = int(time.time())
_fixed_rand = "9876543210123456"
_pa = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                    timestamp=ts3, rand16=_fixed_rand)
_pb = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                    timestamp=ts3, rand16=_fixed_rand)
check("维度 3 同一明文用不同随机盐生成两个不同密文包", _pa != _pb)
_ra = w3.handle_packet(_pa.encode("ascii"), "203.0.113.9")
check("维度 3 不同盐新包首次放行",
      _ra.get("ok") is True and len(nft3.calls) == 2,
      "res=%r" % _ra)
with CountedOpenssl() as _co:
    _rb = w3.handle_packet(_pb.encode("ascii"), "203.0.113.9")
check("维度 3 不同盐重放触发摘要级去重（openssl 已调用但被拒）",
      _rb.get("ok") is False and "重放" in (_rb.get("reason") or "")
      and _co.calls == 1 and len(nft3.calls) == 2,
      "res=%r openssl=%d" % (_rb, _co.calls))
check("维度 3 重放缓存持久化文件已落盘", os.path.isfile(rp3))

w3b, nft3b, notif3b = _watcher(replay=rp3, tag="replay-restart")
with CountedOpenssl() as _co:
    _r = w3b.handle_packet(p3.encode("ascii"), "203.0.113.9")
check("维度 3 模拟进程重启后原重放包仍被拒（持久化生效）",
      _r.get("ok") is False and "重放" in (_r.get("reason") or "")
      and _co.calls == 0 and not nft3b.calls and not notif3b.calls,
      "res=%r openssl=%d" % (_r, _co.calls))
_p_new = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                       timestamp=int(time.time()))
_r = w3b.handle_packet(_p_new.encode("ascii"), "203.0.113.9")
check("维度 3 重启后全新合法包仍可正常放行",
      _r.get("ok") is True and len(nft3b.calls) == 1
      and len(notif3b.calls) == 1,
      "res=%r" % _r)

_fail_nft = FakeNft(fail_times=1)
w3f, nft3f, notif3f = _watcher(nft=_fail_nft, tag="replay-fail")
_pf = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                    timestamp=int(time.time()))
_r_fail = w3f.handle_packet(_pf.encode("ascii"), "203.0.113.9")
check("维度 3 nft 瞬时失败时不提前污染重放缓存",
      _r_fail.get("ok") is False and len(_fail_nft.calls) == 1
      and not notif3f.calls and not w3f._hmac_replay._items
      and not w3f._replay._items,
      "res=%r calls=%d" % (_r_fail, len(_fail_nft.calls)))
_r_retry = w3f.handle_packet(_pf.encode("ascii"), "203.0.113.9")
check("维度 3 nft 恢复后同一包重试成功放行",
      _r_retry.get("ok") is True and len(_fail_nft.calls) == 2
      and len(notif3f.calls) == 1,
      "res=%r" % _r_retry)
with CountedOpenssl() as _co:
    _r_after = w3f.handle_packet(_pf.encode("ascii"), "203.0.113.9")
check("维度 3 重试成功后同一包再发被 pre-HMAC 拦截",
      _r_after.get("ok") is False and "重放" in (_r_after.get("reason") or "")
      and _co.calls == 0 and len(_fail_nft.calls) == 2,
      "res=%r openssl=%d" % (_r_after, _co.calls))

for _idx, (_label, _content) in enumerate((
        ("半截 JSON", '{"broken": '),
        ("非对象 JSON 数组", "[]"),
        ("非对象 JSON 字符串", '"just-a-string"'))):
    _rp_bad = os.path.join(TD, "replay-corrupt-%d.json" % _idx)
    with open(_rp_bad, "w", encoding="utf-8") as _f:
        _f.write(_content)
    try:
        _wbad, _nftbad, _notifbad = _watcher(replay=_rp_bad,
                                             tag="replay-corrupt")
        _pc = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                            timestamp=int(time.time()))
        _rbad = _wbad.handle_packet(_pc.encode("ascii"), "203.0.113.9")
        _construct_ok = True
    except Exception as _e:
        _construct_ok = False
        _rbad = {"ok": False, "reason": "构造抛异常 %s" % _e}
    check("维度 3 损坏重放文件（%s）不崩溃且新包正常放行" % _label,
          _construct_ok and _rbad.get("ok") is True,
          "res=%r" % _rbad)


# ══════════════════════════════════════════════════════════════════════
sec("维度 4：时间戳窗口边界与畸形数字")

now4 = 1700000000
skew4 = 120
for _label, _ts, _want in (
        ("now-max_skew", now4 - skew4, True),
        ("now-max_skew-1", now4 - skew4 - 1, False),
        ("now+max_skew", now4 + skew4, True),
        ("now+max_skew+1", now4 + skew4 + 1, False)):
    _pkg = _legal_packet(KEYS, timestamp=_ts)
    try:
        _info = spa_fwknop.decode_spa_packet(
            _pkg, KEYS["key_b64"], KEYS["hmac_key_b64"],
            max_skew=skew4, now=now4)
        _dec_ok = True
        _got_ts = _info.get("timestamp")
        _reason = ""
    except spa_fwknop.SpaError as _e:
        _dec_ok = False
        _got_ts = None
        _reason = str(_e)
    check("维度 4 时间戳 %s（差 %+d）%s" % (
        _label, _ts - now4, "放行" if _want else "拒收"),
        _dec_ok == _want and (not _want or _got_ts == _ts),
        "got_ok=%s ts=%r reason=%r" % (_dec_ok, _got_ts, _reason))

for _ts_s, _want_reason in (
        ("0", "时间戳超出允许漂移窗口"),
        ("-1", "时间戳非法"),
        ("9999999999999999999", "时间戳超出允许漂移窗口"),
        ("+1700000000", "时间戳非法"),
        ("１７００００００００", "时间戳非法"),
        ("abc", "时间戳非法")):
    _fields = _mk_fields(rand16="5555555555555555", timestamp=_ts_s,
                         version="2", msg_type="1",
                         access="0.0.0.0,tcp/8443")
    _pkg = _seal_fields(KEYS, _fields)
    try:
        spa_fwknop.decode_spa_packet(
            _pkg, KEYS["key_b64"], KEYS["hmac_key_b64"],
            max_skew=skew4, now=now4)
        _reason = None
    except spa_fwknop.SpaError as _e:
        _reason = str(_e)
    check("维度 4 畸形时间戳 %r 被拒（%s）" % (_ts_s, _want_reason),
          _reason is not None and _want_reason in _reason,
          "reason=%r" % _reason)

w4, nft4, notif4 = _watcher(tag="time-window")
for _label, _delta, _want in (
        ("过期 121 秒", -121, False),
        ("新鲜 1 秒", -1, True)):
    _pkg = _legal_packet(KEYS, access="0.0.0.0,tcp/8443",
                         timestamp=int(time.time()) + _delta)
    _r = w4.handle_packet(_pkg.encode("ascii"), "203.0.113.9")
    check("维度 4 watcher 时间戳%s%s" % (_label, "放行" if _want else "拒收"),
          _r.get("ok") is _want,
          "res=%r" % _r)
check("维度 4 时间窗口拒绝包不写 nft 且不放行通知",
      len(nft4.calls) == 1 and len(notif4.calls) == 1,
      "nft=%d notify=%d" % (len(nft4.calls), len(notif4.calls)))


# ══════════════════════════════════════════════════════════════════════
sec("维度 5：来源 IP 欺骗与特殊地址全矩阵（三档 source_ip_mode）")

BAD_ADDRS = ["0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1",
             "ff02::1", "169.254.1.1", "fe80::1", "fe80::1%eth0",
             "240.0.0.1", "::ffff:1.2.3.4"]


def _resolve_result(src, access, mode):
    try:
        val = spa_fwknop.resolve_allowed_ip(
            src, access, source_ip_mode=mode)
        return True, val
    except spa_fwknop.SpaError as _e:
        return False, str(_e)


for _bad in BAD_ADDRS:
    _okv, _detail = _resolve_result("198.51.100.7", _bad, "packet_ip")
    check("维度 5 packet_ip 拒绝危险包内地址 %s" % _bad,
          _okv is False, "结果=%r" % (_detail,))

for _bad in BAD_ADDRS:
    _okv, _detail = _resolve_result(_bad, _bad, "strict_match")
    check("维度 5 strict_match 拒绝危险地址 %s（包内与来源双向）" % _bad,
          _okv is False, "结果=%r" % (_detail,))

for _bad in BAD_ADDRS:
    _okv, _detail = _resolve_result(_bad, "0.0.0.0", "source_only")
    if _bad == "127.0.0.1":
        check("维度 5 source_only 保留本地回环 127.0.0.1 兼容",
              _okv is True and _detail == "127.0.0.1",
              "结果=%r" % (_detail,))
    else:
        check("维度 5 source_only 拒绝危险源地址 %s" % _bad,
              _okv is False, "结果=%r" % (_detail,))

_okv, _reason = _resolve_result("203.0.113.9", "127.0.0.1", "strict_match")
check("维度 5 strict_match 明确拒绝包内回环 127.0.0.1（禁止放行地址）",
      _okv is False and "包内 IP 属于禁止放行地址" in _reason, _reason)
_okv, _reason = _resolve_result("127.0.0.1", "203.0.113.9", "strict_match")
check("维度 5 strict_match 明确拒绝来源回环 127.0.0.1（来源禁止放行地址）",
      _okv is False and "来源 IP 属于禁止放行地址" in _reason, _reason)
for _mode, _src, _acc in (
        ("strict_match", "203.0.113.9", "::ffff:1.2.3.4"),
        ("packet_ip", "198.51.100.7", "::ffff:1.2.3.4")):
    _okv, _reason = _resolve_result(_src, _acc, _mode)
    check("维度 5 %s 明确拒绝 IPv4-mapped IPv6（包内）" % _mode,
          _okv is False and "IPv4-mapped" in _reason and "包内" in _reason,
          _reason)

for _label, _src, _acc in (
        ("IPv4 不等", "203.0.113.9", "203.0.113.10"),
        ("IPv6 不等", "2001:db8::1", "2001:db8::2"),
        ("v4 源 vs v6 包内", "203.0.113.9", "2001:db8::1"),
        ("v6 源 vs v4 包内", "2001:db8::1", "203.0.113.9")):
    _okv, _reason = _resolve_result(_src, _acc, "strict_match")
    check("维度 5 strict_match 拒绝源与包内不一致（%s）" % _label,
          _okv is False and "strict_match" in _reason, _reason)

for _label, _src, _acc, _mode, _want in (
        ("strict IPv4", "203.0.113.9", "203.0.113.9",
         "strict_match", "203.0.113.9"),
        ("strict IPv6", "2001:db8::1", "2001:db8::1",
         "strict_match", "2001:db8::1"),
        ("packet IPv4", "198.51.100.7", "203.0.113.5",
         "packet_ip", "203.0.113.5"),
        ("packet IPv6", "198.51.100.7", "2001:db8::5",
         "packet_ip", "2001:db8::5"),
        ("source_only IPv4", "203.0.113.9", "0.0.0.0",
         "source_only", "203.0.113.9"),
        ("source_only IPv6", "2001:db8::1", "0.0.0.0",
         "source_only", "2001:db8::1")):
    _okv, _detail = _resolve_result(_src, _acc, _mode)
    check("维度 5 正常公网地址放行（%s）" % _label,
          _okv is True and _detail == _want, "结果=%r" % (_detail,))

nft5 = FakeNft()
notif5 = FakeNotify()
w5, _, _ = _watcher({"source_ip_mode": "strict_match"},
                    nft=nft5, notify=notif5, tag="ip-strict")
_p5v4 = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                      timestamp=int(time.time()))
_r = w5.handle_packet(_p5v4.encode("ascii"), "203.0.113.9")
check("维度 5 watcher strict_match 公网 IPv4 放行写 allowed4",
      _r.get("ok") is True and _r.get("ip") == "203.0.113.9"
      and _r.get("set") == "allowed4" and len(nft5.calls) == 1
      and "allowed4" in nft5.calls[0] and "203.0.113.9" in nft5.calls[0],
      "res=%r" % _r)
_p5v6 = _legal_packet(KEYS, access="2001:db8::1,tcp/8443",
                      timestamp=int(time.time()))
_r = w5.handle_packet(_p5v6.encode("ascii"), "2001:db8::1")
check("维度 5 watcher strict_match 公网 IPv6 放行写 allowed6",
      _r.get("ok") is True and _r.get("ip") == "2001:db8::1"
      and _r.get("set") == "allowed6" and len(nft5.calls) == 2
      and "allowed6" in nft5.calls[1] and "2001:db8::1" in nft5.calls[1],
      "res=%r" % _r)
_p5m = _legal_packet(KEYS, access="203.0.113.9,tcp/8443",
                     timestamp=int(time.time()))
_r = w5.handle_packet(_p5m.encode("ascii"), "203.0.113.10")
check("维度 5 watcher strict_match 中间人换源抢跑 100% 拒收且不写 nft",
      _r.get("ok") is False and len(nft5.calls) == 2
      and len(notif5.calls) == 2,
      "res=%r" % _r)


# ══════════════════════════════════════════════════════════════════════
sec("维度 6：解密后明文字段注入")

w6, nft6, notif6 = _watcher(tag="fields")
now6 = int(time.time())
_fseq6 = [0]


def _f6(**kw):
    _fseq6[0] += 1
    base = {
        "rand16": "%016d" % (6000000000000000 + _fseq6[0]),
        "timestamp": now6,
        "version": "2",
        "msg_type": "1",
        "access": "0.0.0.0,tcp/8443",
    }
    base.update(kw)
    return _mk_fields(**base)


def _send_fields(fields, digest_type="sha256", digest_override=None):
    try:
        pkg = _seal_fields(KEYS, fields, digest_type=digest_type,
                           digest_override=digest_override)
        return w6.handle_packet(pkg.encode("ascii"), "203.0.113.9")
    except Exception as _e:
        return {"ok": None, "reason": "未捕获异常 %s: %s"
                % (type(_e).__name__, _e)}


for _label, _kw in (
        ("超长 65 字符", {"user": "a" * 65}),
        ("空串", {"user": ""}),
        ("含空格", {"user": "ghost user"}),
        ("含分号", {"user": "ghost;id"}),
        ("含换行", {"user": "ghost\nroot"})):
    _fields = _f6(**_kw)
    _r = _send_fields(_fields)
    check("维度 6 拒绝非法 username（%s）" % _label,
          _r.get("ok") is False
          and "用户名" in (_r.get("reason") or ""),
          "res=%r" % _r)
_r = _send_fields(_f6(user_bytes=b"\xff\xfe"))
check("维度 6 拒绝非 UTF-8 username",
      _r.get("ok") is False and "用户名" in (_r.get("reason") or ""),
      "res=%r" % _r)

for _label, _bad_access in (
        ("含 ; flush ruleset 注入", "0.0.0.0,tcp/8443; flush ruleset"),
        ("端口 0", "1.2.3.4,tcp/0"),
        ("端口 65536", "1.2.3.4,tcp/65536"),
        ("非 tcp/udp 协议", "1.2.3.4,icmp/8"),
        ("超过 256 字节", "1.2.3.4,tcp/8443" + "A" * 300),
        ("缺少逗号", "1.2.3.4 tcp/8443")):
    _fields = _f6(access=_bad_access)
    _r = _send_fields(_fields)
    check("维度 6 拒绝非法 access（%s）" % _label,
          _r.get("ok") is False
          and "访问串" in (_r.get("reason") or ""),
          "res=%r" % _r)

for _label, _ct in (("-1", "-1"), ("65537", "65537"), ("abc", "abc")):
    _fields = _f6(msg_type="5", client_timeout=_ct)
    _r = _send_fields(_fields)
    check("维度 6 msg_type=5 拒绝非法 client_timeout（%s）" % _label,
          _r.get("ok") is False
          and "client_timeout" in (_r.get("reason") or ""),
          "res=%r" % _r)
_r = _send_fields(_f6(msg_type="5"))
check("维度 6 msg_type=5 缺失 client_timeout 段被拒",
      _r.get("ok") is False
      and "client_timeout" in (_r.get("reason") or ""),
      "res=%r" % _r)
_r = _send_fields(_f6(msg_type="1", client_timeout="600"))
check("维度 6 msg_type=1 多出第 8 段被拒",
      _r.get("ok") is False
      and "client_timeout" in (_r.get("reason") or ""),
      "res=%r" % _r)

for _label, _rv in (
        ("过短", "123"),
        ("过长 17 位", "12345678901234567"),
        ("含字母", "123456789012345a"),
        ("全角数字 16 位", "１" * 16)):
    _fields = _mk_fields(rand16=_rv, timestamp=now6, version="2",
                         msg_type="1", access="0.0.0.0,tcp/8443")
    _r = _send_fields(_fields)
    check("维度 6 拒绝非法 rand16（%s）" % _label,
          _r.get("ok") is False
          and "随机数格式非法" in (_r.get("reason") or ""),
          "res=%r" % _r)

_r_ok1 = _send_fields(_f6())
check("维度 6 合法字段包正常放行（阳性对照 msg_type=1）",
      _r_ok1.get("ok") is True and len(nft6.calls) == 1
      and len(notif6.calls) == 1,
      "res=%r" % _r_ok1)
_r_ok5 = _send_fields(_f6(msg_type="5", client_timeout="600"))
check("维度 6 合法 msg_type=5 字段包正常放行（阳性对照）",
      _r_ok5.get("ok") is True and len(nft6.calls) == 2
      and len(notif6.calls) == 2,
      "res=%r" % _r_ok5)


# ══════════════════════════════════════════════════════════════════════
sec("维度 7：并发竞态、密钥热轮换与删除自愈压测")

conc_secret = os.path.join(TD, "spa-secret-conc")
conc_replay = _fresh_replay("conc")
keys_a = spa_fwknop.generate_spa_keys()
keys_b = spa_fwknop.generate_spa_keys()
keys_c = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(keys_a["key_b64"], keys_a["hmac_key_b64"],
                         conc_secret)
nft7 = FakeNft()
notif7 = FakeNotify()
w7, _, _ = _watcher({"source_ip_mode": "source_only"},
                    nft=nft7, notify=notif7, secret=conc_secret,
                    replay=conc_replay, tag="conc")
_p_init = _legal_packet(keys_a, access="0.0.0.0,tcp/8443",
                        timestamp=int(time.time()))
_r_init = w7.handle_packet(_p_init.encode("ascii"), "203.0.113.9")
check("维度 7 并发轮换前初始密钥包可放行",
      _r_init.get("ok") is True, "res=%r" % _r_init)

_ts7 = int(time.time())
_pool_a = [_legal_packet(keys_a, access="0.0.0.0,tcp/8443",
                         timestamp=_ts7) for _ in range(8)]
_pool_b = [_legal_packet(keys_b, access="0.0.0.0,tcp/8443",
                         timestamp=_ts7) for _ in range(8)]
_garbage_pool = [b"", b"A", b"A" * 54, b"\x00" * 80,
                 b"bad;packet" * 10, b"\xff" * 100, b"QUJD" * 40]
_crit = threading.Lock()
_stop_evt = threading.Event()
_worker_errors = []


def _worker(tid):
    rngw = random.Random(7000 + tid)
    try:
        for _i in range(20000):
            if _stop_evt.is_set():
                break
            _pick = _i % 3
            if _pick == 0:
                data = rngw.choice(_garbage_pool)
            elif _pick == 1:
                data = rngw.choice(_pool_a)
            else:
                data = rngw.choice(_pool_b)
            try:
                with _crit:
                    res = w7.handle_packet(data, "203.0.113.9")
                if not isinstance(res, dict) or "ok" not in res:
                    _worker_errors.append("tid=%d 非法返回 %r" % (tid, res))
            except Exception as _e:
                _worker_errors.append("tid=%d 调用异常 %s: %s"
                                      % (tid, type(_e).__name__, _e))
            time.sleep(0.001)
    except Exception as _e:
        _worker_errors.append("tid=%d 线程异常 %s: %s"
                              % (tid, type(_e).__name__, _e))


_rot_old_invalid = []
_rot_new_ok = []
_rot_chmod_ok = []
_rot_del_fail = []
_rot_corrupt_fail = []
_rot_restore_ok = []
_main_errors = []


def _rotate_cycle(old_keys, new_keys, label):
    try:
        pk_old = _legal_packet(old_keys, access="0.0.0.0,tcp/8443",
                               timestamp=int(time.time())).encode("ascii")
        pk_new = _legal_packet(new_keys, access="0.0.0.0,tcp/8443",
                               timestamp=int(time.time())).encode("ascii")
        with _crit:
            spa_fwknop.save_spa_keys(
                new_keys["key_b64"], new_keys["hmac_key_b64"], conc_secret)
            w7.reload()
            r_old = w7.handle_packet(pk_old, "203.0.113.9")
            r_new = w7.handle_packet(pk_new, "203.0.113.9")
        _rot_old_invalid.append(r_old.get("ok") is False)
        _rot_new_ok.append(r_new.get("ok") is True)

        pk_ch = _legal_packet(new_keys, access="0.0.0.0,tcp/8443",
                              timestamp=int(time.time())).encode("ascii")
        with _crit:
            os.chmod(conc_secret, 0o644)
            r_ch = w7.handle_packet(pk_ch, "203.0.113.9")
            mode_seen = (w7._keys_stat[4]
                         if w7._keys_stat and len(w7._keys_stat) == 5
                         else None)
        _rot_chmod_ok.append(
            r_ch.get("ok") is True and mode_seen is not None
            and stat.S_IMODE(mode_seen) == 0o644)

        pk_del = _legal_packet(new_keys, access="0.0.0.0,tcp/8443",
                               timestamp=int(time.time())).encode("ascii")
        with _crit:
            os.chmod(conc_secret, 0o600)
            os.unlink(conc_secret)
            r_del = w7.handle_packet(pk_del, "203.0.113.9")
            _rot_del_fail.append(
                r_del.get("ok") is False
                and r_del.get("reason") == "未配置密钥")
            with open(conc_secret, "w", encoding="utf-8") as _f:
                _f.write('{"key_b64": "broken", "hmac_key_b64": ')
            os.chmod(conc_secret, 0o600)
            pk_cor_new = _legal_packet(
                new_keys, access="0.0.0.0,tcp/8443",
                timestamp=int(time.time())).encode("ascii")
            r_cor_new = w7.handle_packet(pk_cor_new, "203.0.113.9")
            pk_cor_old = _legal_packet(
                old_keys, access="0.0.0.0,tcp/8443",
                timestamp=int(time.time())).encode("ascii")
            r_cor_old = w7.handle_packet(pk_cor_old, "203.0.113.9")
            _rot_corrupt_fail.append(
                r_cor_new.get("ok") is False and r_cor_old.get("ok") is False)

        pk_res = _legal_packet(new_keys, access="0.0.0.0,tcp/8443",
                               timestamp=int(time.time())).encode("ascii")
        with _crit:
            spa_fwknop.save_spa_keys(
                new_keys["key_b64"], new_keys["hmac_key_b64"], conc_secret)
            w7.reload()
            r_res = w7.handle_packet(pk_res, "203.0.113.9")
        _rot_restore_ok.append(r_res.get("ok") is True)
    except Exception as _e:
        _main_errors.append("%s: %s: %s" % (label, type(_e).__name__, _e))


_threads7 = [threading.Thread(target=_worker, args=(_i,), daemon=True)
             for _i in range(4)]
for _t in _threads7:
    _t.start()
time.sleep(0.05)
_rotate_cycle(keys_a, keys_b, "cycle1")
time.sleep(0.05)
_rotate_cycle(keys_b, keys_c, "cycle2")
time.sleep(0.05)
_stop_evt.set()
for _t in _threads7:
    _t.join(timeout=10.0)
_alive7 = [_t.name for _t in _threads7 if _t.is_alive()]

check("维度 7 4 并发线程压测 0 异常",
      not _worker_errors and not _main_errors,
      "worker=%r main=%r" % (_worker_errors[:3], _main_errors[:3]))
check("维度 7 4 并发线程压测 0 死锁（全部按时退出）",
      not _alive7, "alive=%r" % _alive7)
check("维度 7 旧密钥热轮换后立即失效",
      len(_rot_old_invalid) == 2 and all(_rot_old_invalid),
      "%r" % _rot_old_invalid)
check("维度 7 新密钥热轮换后立即生效",
      len(_rot_new_ok) == 2 and all(_rot_new_ok), "%r" % _rot_new_ok)
check("维度 7 chmod 修改权限触发缓存失效并重检",
      len(_rot_chmod_ok) == 2 and all(_rot_chmod_ok), "%r" % _rot_chmod_ok)
check("维度 7 删除密钥文件后 fail-closed 拒收",
      len(_rot_del_fail) == 2 and all(_rot_del_fail), "%r" % _rot_del_fail)
check("维度 7 删除密钥后写入损坏 JSON 不复活旧缓存密钥",
      len(_rot_corrupt_fail) == 2 and all(_rot_corrupt_fail),
      "%r" % _rot_corrupt_fail)
check("维度 7 恢复新密钥后立即生效",
      len(_rot_restore_ok) == 2 and all(_rot_restore_ok),
      "%r" % _rot_restore_ok)
_st7 = w7.status()
check("维度 7 并发期间合法放行与垃圾丢弃均被计数",
      _st7.get("allowed_count", 0) > 0
      and _st7.get("dropped_count", 0) > 0, "%r" % _st7)


# ══════════════════════════════════════════════════════════════════════
sec("维度 8：真实本地 UDP 端到端压测与官方 fwknop 2.6.11 互操作")


def _fwknop_env(home_dir):
    env = dict(os.environ)
    lib_dir = os.environ.get("FWKNOP_LIB_DIR")
    if not lib_dir and FWKNOP:
        cand = os.path.normpath(os.path.join(
            os.path.dirname(FWKNOP), "..", "lib", "x86_64-linux-gnu"))
        if os.path.isdir(cand):
            lib_dir = cand
    if lib_dir:
        old = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = lib_dir + ((":" + old) if old else "")
    os.makedirs(home_dir, exist_ok=True)
    env["HOME"] = home_dir
    return env


check("维度 8 真实 nft 与官方 fwknop 2.6.11 二进制可用",
      bool(FWKNOP) and bool(os.path.isfile(FWKNOP or "")),
      "fwknop=%r" % (FWKNOP,))
check("维度 8 真实 nft/隔离工具可用",
      bool(NFT and os.path.isfile(NFT)) and bool(UNSHARE) and bool(NSENTER),
      "nft=%r unshare=%r nsenter=%r" % (NFT, UNSHARE, NSENTER))

w8 = None
_client8 = None
port8 = None
_thread8 = None
try:
    for _attempt in range(5):
        _probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            _probe.bind(("127.0.0.1", 0))
            port8 = _probe.getsockname()[1]
        finally:
            _probe.close()
        nft8 = FakeNft()
        notif8 = FakeNotify()

        def _loader8(_port=port8):
            return {"spa": {
                "enabled": True, "port": _port, "allow_ttl": 18000,
                "max_skew": 120, "source_ip_mode": "source_only",
            }}

        w8 = spa_fwknop.SpaWatcher(
            _loader8, nft_writer=nft8, notify=notif8,
            secret_path=SPA_SECRET, replay_path=_fresh_replay("udp"))
        results8 = []
        res_lock8 = threading.Lock()
        orig8 = w8.handle_packet

        def _wrap8(data, src, _orig=orig8, _results=results8,
                   _lock=res_lock8):
            res = _orig(data, src)
            with _lock:
                _results.append((bytes(data), src, res))
            return res

        w8.handle_packet = _wrap8
        w8.start()
        if _wait_until(lambda: w8.status().get("bound"), 5.0):
            break
        w8.stop()
        w8 = None
    check("维度 8 真实 SpaWatcher 绑定本地高位 UDP 端口",
          w8 is not None and bool(port8), "port=%r" % (port8,))
    if w8 is None:
        raise RuntimeError("SpaWatcher 本地 UDP 绑定失败")
    _thread8 = w8._thread
    _client8 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _client8.bind(("127.0.0.1", 0))

    _rng8 = random.Random(0xBEEF1234)
    garbage8 = []
    for _i in range(500):
        _mode = _i % 5
        if _mode == 0:
            _n = _rng8.choice([0, 1, 53, 2049, 3000])
            _data = _rng8.randbytes(_n)
        elif _mode == 1:
            _data = _rng8.randbytes(_rng8.randrange(1, 400))
        elif _mode == 2:
            _n = _rng8.randrange(54, 260)
            _data = "".join(_rng8.choice(B64_ALPHABET)
                            for _ in range(_n)).encode("ascii")
        elif _mode == 3:
            _n = _rng8.randrange(54, 2048)
            _s = "".join(_rng8.choice(B64_ALPHABET) for _ in range(_n))
            _k = _rng8.randrange(len(_s))
            _data = (_s[:_k] + ";" + _s[_k + 1:]).encode("ascii")
        else:
            _data = _rng8.choice([
                b"\x00" * 80, b"\xff" * 120,
                b"AAAA }; flush ruleset; #" + b"A" * 60,
                b"\r\n\t" * 30])
        garbage8.append(_data)

    def _wait_results8(n, timeout=15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with res_lock8:
                if len(results8) >= n:
                    return True
            time.sleep(0.02)
        return False

    def _ok_true_count8():
        with res_lock8:
            return sum(1 for _d, _s, _r in results8
                       if isinstance(_r, dict) and _r.get("ok") is True)

    def _send_batch8(batch):
        for _data in batch:
            _client8.sendto(_data, ("127.0.0.1", port8))
            time.sleep(0.0008)

    _fwk_home = os.path.join(TD, "fwk-home")
    _fwk_env = _fwknop_env(_fwk_home)
    _rc8 = os.path.join(TD, "adv.fwknoprc")
    with open(_rc8, "w", encoding="utf-8") as _f:
        _f.write(spa_fwknop.build_fwknoprc(
            {"port": port8, "source_ip_mode": "source_only",
             "server": "127.0.0.1"}, KEYS) + "\n")
    os.chmod(_rc8, 0o600)

    _send_batch8(garbage8[0:100])
    _rc_sha256 = -999
    _stderr_sha256 = ""
    if FWKNOP:
        _p256 = subprocess.run(
            [FWKNOP, "-n", "ghost-firewall", "-A", "tcp/8443", "-s",
             "-D", "127.0.0.1", "-p", str(port8), "--rc-file", _rc8],
            capture_output=True, text=True, timeout=20, env=_fwk_env)
        _rc_sha256 = _p256.returncode
        _stderr_sha256 = (_p256.stderr or "").strip()[:160]
    _wait_until(lambda: _ok_true_count8() >= 1, 5.0)
    check("维度 8 官方 fwknop SHA256 真实加密包经 UDP 放行",
          _rc_sha256 == 0 and _ok_true_count8() >= 1,
          "rc=%s stderr=%s ok=%d" % (_rc_sha256, _stderr_sha256,
                                     _ok_true_count8()))

    _send_batch8(garbage8[100:250])
    _rc_sha512 = -999
    _stderr_sha512 = ""
    if FWKNOP:
        _p512 = subprocess.run(
            [FWKNOP, "-n", "ghost-firewall", "-A", "tcp/8443", "-s",
             "-D", "127.0.0.1", "-p", str(port8), "-m", "sha512",
             "--rc-file", _rc8],
            capture_output=True, text=True, timeout=20, env=_fwk_env)
        _rc_sha512 = _p512.returncode
        _stderr_sha512 = (_p512.stderr or "").strip()[:160]
    _wait_until(lambda: _ok_true_count8() >= 2, 5.0)
    check("维度 8 官方 fwknop SHA512 真实加密包经 UDP 放行",
          _rc_sha512 == 0 and _ok_true_count8() >= 2,
          "rc=%s stderr=%s ok=%d" % (_rc_sha512, _stderr_sha512,
                                     _ok_true_count8()))

    _send_batch8(garbage8[250:350])
    _p_mt5 = _legal_packet(KEYS, access="0.0.0.0,tcp/8443",
                           timestamp=int(time.time()), msg_type="5",
                           client_timeout=600)
    _client8.sendto(_p_mt5.encode("ascii"), ("127.0.0.1", port8))
    _wait_until(lambda: _ok_true_count8() >= 3, 5.0)
    check("维度 8 项目约定 msg_type=5 + 数字 timeout 合法包经 UDP 放行",
          _ok_true_count8() >= 3, "ok=%d" % _ok_true_count8())

    _send_batch8(garbage8[350:500])
    _got_all8 = _wait_results8(503, 15.0)
    with res_lock8:
        _results_snapshot = list(results8)
    _ok8 = [(d, r) for d, _s, r in _results_snapshot
            if isinstance(r, dict) and r.get("ok") is True]
    _fail8 = [r for _d, _s, r in _results_snapshot
              if isinstance(r, dict) and r.get("ok") is False]
    check("维度 8 500 个畸形/垃圾 UDP 数据报全部丢弃",
          _got_all8 and len(_results_snapshot) == 503
          and len(_fail8) == 500 and len(_ok8) == 3,
          "got=%s total=%d ok=%d fail=%d"
          % (_got_all8, len(_results_snapshot), len(_ok8), len(_fail8)))
    check("维度 8 穿插的合法包 100% 放行并写入 allowed4 127.0.0.1",
          len(_ok8) == 3
          and all(r.get("ip") == "127.0.0.1"
                  and r.get("set") == "allowed4" for _d, r in _ok8)
          and len(nft8.calls) == 3
          and all("127.0.0.1" in _c for _c in nft8.calls)
          and len(notif8.calls) == 3,
          "ok=%r nft=%d notify=%d"
          % ([r for _d, r in _ok8], len(nft8.calls), len(notif8.calls)))
    _st8 = w8.status()
    check("维度 8 运行时计数 allowed=3 dropped=500",
          _st8.get("allowed_count") == 3
          and _st8.get("dropped_count") == 500,
          "%r" % _st8)

    _client8.settimeout(0.3)
    responses8 = []
    while True:
        try:
            _resp, _ = _client8.recvfrom(4096)
            responses8.append(_resp)
        except socket.timeout:
            break
        except OSError:
            break
    check("维度 8 UDP 客户端收到 0 个回包（完全静默）",
          len(responses8) == 0, "收到 %d 包" % len(responses8))

    w8.stop()
    time.sleep(0.05)
    _st8_after = w8.status()
    check("维度 8 stop() 后监听线程退出且 socket 清空",
          _thread8 is not None and not _thread8.is_alive()
          and _st8_after.get("bound") is False
          and _st8_after.get("running") is False
          and w8._socks == [],
          "alive=%s status=%r socks=%d"
          % (_thread8.is_alive() if _thread8 else None,
             _st8_after, len(w8._socks)))
    check("维度 8 stop() 后无残留 spa-watcher 线程",
          not any(t.name == "spa-watcher" and t.is_alive()
                  for t in threading.enumerate()))
    _rebind8 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _rebind8.bind(("0.0.0.0", port8))
        _rebind_ok8 = True
        _rebind_err8 = ""
    except OSError as _e:
        _rebind_ok8 = False
        _rebind_err8 = str(_e)
    finally:
        _rebind8.close()
    check("维度 8 stop() 后 UDP 端口可立即重新绑定（无泄漏）",
          _rebind_ok8, _rebind_err8)
finally:
    if _client8 is not None:
        try:
            _client8.close()
        except OSError:
            pass
    if w8 is not None and w8.status().get("running"):
        w8.stop()


# ══════════════════════════════════════════════════════════════════════
sec("维度 9：真实 netns + nft 1.1.3 双层限速与停机隐身实证")


def _tpl_vars9(platform, **extra):
    v = {
        "PLATFORM": platform,
        "WAN_IF": '"srv0"', "LAN_IF": '"br-lan"',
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


def _extract_block9(lines, head_re):
    start = None
    for _i, _line in enumerate(lines):
        if re.match(head_re, _line):
            start = _i
            break
    if start is None:
        return None
    depth = 0
    for _j in range(start, len(lines)):
        _raw = lines[_j]
        if _raw.lstrip().startswith("#"):
            continue
        depth += _raw.count("{") - _raw.count("}")
        if depth <= 0 and _j > start:
            return lines[start:_j + 1]
    return None


rendered9 = template_engine.generate_rules(
    dict(_tpl_vars9("openwrt"), SPA_ENABLED="true", SPA_PORT="62201"), {})
lines9 = rendered9.splitlines()
set4_9 = _extract_block9(lines9, r"^\s*set spa_rate4 \{\s*$")
set6_9 = _extract_block9(lines9, r"^\s*set spa_rate6 \{\s*$")
stealth9 = _extract_block9(lines9, r"^\s*chain output_spa_stealth \{\s*$")
rule4_9 = [l for l in lines9
           if 'comment "spa-fwknop-v4"' in l
           and not l.lstrip().startswith("#")]
rule6_9 = [l for l in lines9
           if 'comment "spa-fwknop-v6"' in l
           and not l.lstrip().startswith("#")]
defines9 = [l for l in lines9 if l.startswith("define ")]
_extract_ok9 = (
    set4_9 is not None and set6_9 is not None and stealth9 is not None
    and len(rule4_9) == 1 and len(rule6_9) == 1
    and any("size 65535;" in l for l in set4_9)
    and any("timeout 60s;" in l for l in set4_9)
    and any("size 65535;" in l for l in set6_9)
    and any("timeout 60s;" in l for l in set6_9)
    and any("spa-stealth-v4" in l for l in stealth9)
    and any("spa-stealth-v6" in l for l in stealth9))
check("维度 9 从渲染 OpenWrt 规则提取 SPA 双层限速集合与隐身链",
      _extract_ok9,
      "set4=%s set6=%s stealth=%s r4=%d r6=%d"
      % (set4_9 is not None, set6_9 is not None,
         stealth9 is not None, len(rule4_9), len(rule6_9)))
if _extract_ok9:
    _all_rules9 = "\n".join(rule4_9 + rule6_9)
    _pos_add4_9 = _all_rules9.find("add @spa_rate4")
    _pos_glo4_9 = _all_rules9.find("limit rate 30/second burst 60 packets")
    _pos_add6_9 = _all_rules9.find("add @spa_rate6")
    _pos_glo6_9 = _all_rules9.find(
        "limit rate 30/second burst 60 packets",
        _pos_add6_9 + 1 if _pos_add6_9 >= 0 else 0)
    check("维度 9 渲染 SPA 规则逐源限速在前、全局总上限在后",
          0 <= _pos_add4_9 < _pos_glo4_9
          and 0 <= _pos_add6_9 < _pos_glo6_9
          and "limit rate 5/minute burst 5 packets" in rule4_9[0]
          and "limit rate 5/minute burst 5 packets" in rule6_9[0],
          "v4=%r v6=%r" % (rule4_9[0].strip(), rule6_9[0].strip()))

NETNS_SERVER9 = r'''#!/usr/bin/env python3
import json, socket, sys, time
out_path = sys.argv[1]
dur = float(sys.argv[2])
port = int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", port))
s.settimeout(0.1)
counts = {}
end = time.time() + dur
while time.time() < end:
    try:
        data, addr = s.recvfrom(4096)
    except socket.timeout:
        continue
    key = addr[0]
    counts[key] = counts.get(key, 0) + 1
s.close()
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(counts, f)
'''

NETNS_CLIENT9 = r'''#!/usr/bin/env python3
import json, socket, sys, time
src, count, dst, port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 0))
for _ in range(count):
    s.sendto(b"x" * 60, (dst, port))
    time.sleep(0.005)
s.close()
print(json.dumps({"sent": count}))
'''

NETNS_ICMP9 = r'''#!/usr/bin/env python3
import json, socket, sys
src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 0))
s.connect((dst, port))
s.settimeout(1.0)
s.send(b"x" * 60)
res = "timeout"
try:
    data = s.recv(4096)
    res = "reply:%d" % len(data)
except ConnectionRefusedError:
    res = "refused"
except socket.timeout:
    res = "timeout"
except OSError as e:
    res = "oserror:%s" % type(e).__name__
s.close()
print(json.dumps({"result": res}))
'''

NETNS_HARNESS9 = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, time


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("cmd failed %r rc=%s out=%s err=%s" % (
            cmd, p.returncode, p.stdout[:300], p.stderr[:300]))
    return p


def main():
    sc = json.load(open(sys.argv[1], encoding="utf-8"))
    nft = sc["nft"]
    child = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    result = {"ok": False, "error": "", "sent": {}, "counts": {},
              "stealth": None, "control": None}
    server = None
    try:
        time.sleep(0.2)
        run(["ip", "link", "add", "srv0", "address", "02:00:00:00:00:01",
             "type", "veth", "peer", "name", "cli0",
             "address", "02:00:00:00:00:02"])
        run(["ip", "link", "set", "cli0", "netns", str(child.pid)])
        run(["ip", "link", "set", "srv0", "up"])
        run(["ip", "addr", "add", "203.0.113.1/24", "dev", "srv0"])
        ns = ["nsenter", "-t", str(child.pid), "-n"]
        run(ns + ["ip", "link", "set", "lo", "up"])
        run(ns + ["ip", "link", "set", "cli0", "up"])
        for ip_s in ("203.0.113.2", "203.0.113.3",
                     "203.0.113.4", "203.0.113.5"):
            run(ns + ["ip", "addr", "add", ip_s + "/24", "dev", "cli0"])
        run(ns + ["ip", "neigh", "replace", "203.0.113.1",
                  "lladdr", "02:00:00:00:00:01", "dev", "cli0",
                  "nud", "permanent"])
        for ip_s in ("203.0.113.2", "203.0.113.3",
                     "203.0.113.4", "203.0.113.5"):
            run(["ip", "neigh", "replace", ip_s,
                 "lladdr", "02:00:00:00:00:02", "dev", "srv0",
                 "nud", "permanent"])
        run([nft, "-f", sc["rules_path"]])
        counts_path = os.path.join(sc["work_dir"], "counts.json")
        server = subprocess.Popen([
            sys.executable, sc["server_path"], counts_path, "2.2",
            str(sc["port"])])
        time.sleep(0.25)
        if server.poll() is not None:
            raise RuntimeError("server exited early rc=%s" % server.returncode)
        p_a = run(ns + [sys.executable, sc["client_path"],
                        "203.0.113.2", "25", "203.0.113.1", str(sc["port"])])
        result["sent"]["a"] = json.loads(
            p_a.stdout.strip().splitlines()[-1]).get("sent")
        p_b = run(ns + [sys.executable, sc["client_path"],
                        "203.0.113.3", "5", "203.0.113.1", str(sc["port"])])
        result["sent"]["b"] = json.loads(
            p_b.stdout.strip().splitlines()[-1]).get("sent")
        server.wait(timeout=10)
        server = None
        result["counts"] = json.load(open(counts_path, encoding="utf-8"))
        p_st = run(ns + [sys.executable, sc["icmp_path"],
                         "203.0.113.4", "203.0.113.1", str(sc["port"])])
        result["stealth"] = json.loads(
            p_st.stdout.strip().splitlines()[-1]).get("result")
        run([nft, "delete", "chain", "inet", "spat", "output_spa_stealth"])
        p_ctl = run(ns + [sys.executable, sc["icmp_path"],
                          "203.0.113.5", "203.0.113.1", str(sc["port"])])
        result["control"] = json.loads(
            p_ctl.stdout.strip().splitlines()[-1]).get("result")
        result["ok"] = True
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        if server is not None:
            try:
                server.terminate()
                server.wait(timeout=5)
            except Exception:
                pass
        try:
            child.terminate()
            child.wait(timeout=5)
        except Exception:
            pass
    print(json.dumps(result))


if __name__ == "__main__":
    main()
'''

if not (NFT and UNSHARE and NSENTER) or not _extract_ok9:
    check("维度 9 真 netns 加载渲染 SPA 规则并实测限速/隐身",
          False, "缺少 nft/unshare/nsenter 或规则提取失败")
else:
    rules9 = ("\n".join(defines9) + "\n\n"
              + "table inet spat {\n"
              + "\n".join(set4_9) + "\n"
              + "\n".join(set6_9) + "\n"
              + "    chain input {\n"
              + "        type filter hook input priority filter; policy accept;\n"
              + rule4_9[0] + "\n"
              + rule6_9[0] + "\n"
              + "        meta nfproto ipv6 drop\n"
              + "        meta nfproto ipv4 drop\n"
              + "    }\n"
              + "\n".join(stealth9) + "\n"
              + "}\n")
    _work9 = tempfile.mkdtemp(prefix="spa-netns-")
    try:
        _rules9_path = os.path.join(_work9, "rules.nft")
        with open(_rules9_path, "w", encoding="utf-8") as _f:
            _f.write(rules9)
        _server9_path = os.path.join(_work9, "server.py")
        _client9_path = os.path.join(_work9, "client.py")
        _icmp9_path = os.path.join(_work9, "icmp.py")
        _harness9_path = os.path.join(_work9, "harness.py")
        for _p, _txt in ((_server9_path, NETNS_SERVER9),
                         (_client9_path, NETNS_CLIENT9),
                         (_icmp9_path, NETNS_ICMP9),
                         (_harness9_path, NETNS_HARNESS9)):
            with open(_p, "w", encoding="utf-8") as _f:
                _f.write(_txt)
        _scen9 = os.path.join(_work9, "scenario.json")
        with open(_scen9, "w", encoding="utf-8") as _f:
            json.dump({"nft": NFT, "rules_path": _rules9_path,
                       "server_path": _server9_path,
                       "client_path": _client9_path,
                       "icmp_path": _icmp9_path,
                       "work_dir": _work9, "port": 62201}, _f)
        _p9 = subprocess.run(
            [UNSHARE, "-Urn", sys.executable, _harness9_path, _scen9],
            capture_output=True, text=True, timeout=120)
        _payload9 = None
        for _line in reversed((_p9.stdout or "").splitlines()):
            if _line.strip().startswith("{"):
                try:
                    _payload9 = json.loads(_line.strip())
                except ValueError:
                    _payload9 = None
                break
        if _p9.returncode != 0 or not _payload9:
            check("维度 9 真 netns 加载渲染 SPA 规则并实测限速/隐身",
                  False, "rc=%s stderr=%s payload=%s"
                  % (_p9.returncode,
                     (_p9.stderr or "").strip()[:300], _payload9))
        else:
            _ok9 = bool(_payload9.get("ok"))
            _counts9 = _payload9.get("counts") or {}
            _sent9 = _payload9.get("sent") or {}
            check("维度 9 真 netns 真实 nft 1.1.3 加载渲染 SPA 规则成功",
                  _ok9, _payload9.get("error") or "")
            check("维度 9 攻击源连发 25 包仅前 5 通过（逐源限速生效）",
                  _sent9.get("a") == 25
                  and _counts9.get("203.0.113.2") == 5,
                  "sent=%r counts=%r" % (_sent9, _counts9))
            check("维度 9 另一正常源立即 5/5 通过（单源未耗干全局桶）",
                  _sent9.get("b") == 5
                  and _counts9.get("203.0.113.3") == 5,
                  "sent=%r counts=%r" % (_sent9, _counts9))
            check("维度 9 端口无监听时外部收到 0 个 ICMP Port Unreachable",
                  _payload9.get("stealth") == "timeout",
                  "stealth=%r" % (_payload9.get("stealth"),))
            check("维度 9 删除隐身链正对照恢复 ICMP Port Unreachable",
                  _payload9.get("control") == "refused",
                  "control=%r" % (_payload9.get("control"),))
    finally:
        shutil.rmtree(_work9, ignore_errors=True)


# ══════════════════════════════════════════════════════════════════════
sec("收口边界回归：4 处深层修复")

# 修复 1：SpaWatcher._load_keys_cached 签名包含 ctime/mode，chmod 立即失效
sig_secret = os.path.join(TD, "spa-secret-sig")
keys_sig = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(keys_sig["key_b64"], keys_sig["hmac_key_b64"],
                         sig_secret)
w_sig, _, _ = _watcher(secret=sig_secret, tag="sig")
_sig_calls = {"n": 0}
_real_load_sig = spa_fwknop.load_spa_keys


def _count_load_sig(path=None):
    _sig_calls["n"] += 1
    return _real_load_sig(path)


_dummy_pkt = b"QUJD" * 20
try:
    spa_fwknop.load_spa_keys = _count_load_sig
    _r_s1 = w_sig.handle_packet(_dummy_pkt, "203.0.113.9")
    _r_s2 = w_sig.handle_packet(_dummy_pkt, "203.0.113.9")
    _calls_hit = _sig_calls["n"]
    _sig_len = len(w_sig._keys_stat) if w_sig._keys_stat else 0
    os.chmod(sig_secret, 0o644)
    _r_s3 = w_sig.handle_packet(_dummy_pkt, "203.0.113.9")
    _calls_chmod = _sig_calls["n"]
    _mode_after = (stat.S_IMODE(w_sig._keys_stat[4])
                   if w_sig._keys_stat and len(w_sig._keys_stat) >= 5
                   else None)
    os.chmod(sig_secret, 0o600)
    _r_s4 = w_sig.handle_packet(_dummy_pkt, "203.0.113.9")
    _calls_restore = _sig_calls["n"]
finally:
    spa_fwknop.load_spa_keys = _real_load_sig

check("收口 watcher 密钥缓存签名是含 ctime/mode 的 5 元组",
      _sig_len == 5, "len=%d" % _sig_len)
check("收口 watcher 连续命中缓存不重复调用 load_spa_keys",
      _calls_hit == 1 and _r_s1.get("ok") is False
      and _r_s2.get("ok") is False,
      "calls=%d" % _calls_hit)
check("收口 watcher chmod 修改权限后立即失效重读",
      _calls_chmod == _calls_hit + 1 and _mode_after == 0o644
      and _r_s3.get("ok") is False,
      "calls=%d->%d mode=%r" % (_calls_hit, _calls_chmod, _mode_after))
check("收口 watcher chmod 恢复权限后再次失效重读",
      _calls_restore == _calls_chmod + 1 and _r_s4.get("ok") is False,
      "calls=%d->%d" % (_calls_chmod, _calls_restore))

# 修复 2：模块级 _KEY_CACHE 签名 + 文件删除时 pop 缓存，损坏 JSON 不复活
mod_secret = os.path.join(TD, "spa-secret-mod")
keys_mod = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(keys_mod["key_b64"], keys_mod["hmac_key_b64"],
                         mod_secret)
abs_mod = os.path.abspath(mod_secret)
_loaded_mod = spa_fwknop.load_spa_keys(mod_secret)
_ent1 = spa_fwknop._KEY_CACHE.get(abs_mod)
check("收口模块级 _KEY_CACHE 签名是含 ctime/ino/mode 的 5 元组",
      bool(_ent1) and len(_ent1.get("sig", ())) == 5
      and _loaded_mod.get("key_b64") == keys_mod["key_b64"],
      "sig=%r" % (_ent1.get("sig") if _ent1 else None,))
_old_sig = _ent1["sig"] if _ent1 else ()
os.chmod(mod_secret, 0o644)
_loaded_mod2 = spa_fwknop.load_spa_keys(mod_secret)
_ent2 = spa_fwknop._KEY_CACHE.get(abs_mod)
check("收口模块级密钥缓存 chmod 后签名变化并重新读取",
      bool(_ent2) and _ent2.get("sig") != _old_sig
      and len(_ent2.get("sig", ())) == 5
      and stat.S_IMODE(_ent2["sig"][4]) == 0o644
      and _loaded_mod2.get("key_b64") == keys_mod["key_b64"],
      "old=%r new=%r" % (_old_sig, _ent2.get("sig") if _ent2 else None))
os.unlink(mod_secret)
_loaded_del = spa_fwknop.load_spa_keys(mod_secret)
check("收口模块级 load_spa_keys 文件不存在时 pop 缓存并返回空",
      _loaded_del == {} and abs_mod not in spa_fwknop._KEY_CACHE,
      "loaded=%r in_cache=%s" % (_loaded_del,
                                 abs_mod in spa_fwknop._KEY_CACHE))
with open(mod_secret, "w", encoding="utf-8") as _f:
    _f.write('{"key_b64": "broken"')
_loaded_corrupt = spa_fwknop.load_spa_keys(mod_secret)
check("收口模块级文件删除后写损坏 JSON 不复活旧缓存密钥",
      _loaded_corrupt == {}, "loaded=%r" % (_loaded_corrupt,))
try:
    os.unlink(mod_secret)
except OSError:
    pass
spa_fwknop.clear_spa_key_cache(mod_secret)

# 修复 3：strict_match 回环 / IPv4-mapped 拒绝（定点复核）
_okv, _reason = _resolve_result("127.0.0.1", "127.0.0.1", "strict_match")
check("收口 strict_match 回环 127.0.0.1 即使源相同也拒绝",
      _okv is False and "禁止放行地址" in _reason, _reason)
_okv, _reason = _resolve_result("198.51.100.7", "::ffff:1.2.3.4",
                                "packet_ip")
check("收口 packet_ip 拒绝 IPv4-mapped IPv6",
      _okv is False and "IPv4-mapped" in _reason, _reason)
_okv, _reason = _resolve_result("::ffff:1.2.3.4", "0.0.0.0", "source_only")
check("收口 source_only 拒绝 IPv4-mapped IPv6 来源",
      _okv is False, _reason)

# 修复 4：auth_gateway device_id_from_request / fingerprint ASCII 收口
ag._config_cache["mtime"] = None
with ag.app.test_request_context(
        "/auth/verify", headers={"X-Real-IP": "192.168.100.50"}):
    ag.request.cookies = {ag.COOKIE_DEVICE: "devValid1234"}
    _dev_ok = ag.device_id_from_request()
check("收口 device_id_from_request 合法 ASCII Cookie 原样透传",
      _dev_ok == "devValid1234", repr(_dev_ok))

with ag.app.test_request_context(
        "/auth/verify", headers={"X-Real-IP": "192.168.100.50"}):
    ag.request.cookies = {ag.COOKIE_DEVICE: "d\u00e9vice12345"}
    _dev_bad = ag.device_id_from_request()
check("收口 device_id_from_request 拒绝非 ASCII 字母数字 Cookie（isascii）",
      _dev_bad != "d\u00e9vice12345" and _dev_bad.isascii()
      and len(_dev_bad) >= 16, repr(_dev_bad))

with ag.app.test_request_context(
        "/auth/verify", headers={ag.HEADER_FINGERPRINT: "fp_ABC-123"}):
    _fp_ok = ag.fingerprint()
check("收口 fingerprint 合法 ASCII 指纹原样透传",
      _fp_ok == "fp_ABC-123", repr(_fp_ok))

with ag.app.test_request_context(
        "/auth/verify", headers={ag.HEADER_FINGERPRINT: "d\u00e9vice12345"}):
    _fp_bad = ag.fingerprint()
check("收口 fingerprint 拒绝非 ASCII 指纹（isascii）",
      _fp_bad == "", repr(_fp_bad))


# ══════════════════════════════════════════════════════════════════════
shutil.rmtree(TD, ignore_errors=True)

print("\n" + "=" * 66)
for _title in SECTION_ORDER:
    _p, _f = SECTION_STATS[_title]
    print("  %s：通过 %d / 失败 %d" % (_title, _p, _f))
print("  总计：通过 %d / 失败 %d / 跳过 0" % (len(PASS), len(FAIL)))
if FAIL:
    for _f in FAIL:
        print("  [FAIL] " + _f)
print("=" * 66)
sys.exit(1 if FAIL else 0)
