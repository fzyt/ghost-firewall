#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本批安全加固专项测试。

运行:
  PYTHONDONTWRITEBYTECODE=1 NFT_BIN=/path/to/nft \
      /tmp/nftables-test-venv/bin/python3 tests/test_security_hardening_batch.py

覆盖:
  1. SpaWatcher 密钥内存缓存：连续 10 包只读盘 1 次；文件修改与 reload()
     立即失效重读；密钥文件删除后立即清缓存并拒收（fail-closed）
  2. 两份模板的高频拦截日志全部拆成「限速 log + 独立无条件 drop」，
     syn_flood_rate4/6 与 spa_rate4/6 均带 size 65535，SPA 规则逐源在前、
     全局 30/second burst 60 在后，并用真实 nft -c -f 验收
  3. 真网络命名空间 + 真 nft 发包：高频命中 [BOTNET-PORT] /
     [WAN-SPOOFED-IP4] 超过 5/s 后第 6~20 个包仍然 100% 被 drop
  4. auth_gateway LAN 免认证分支 X-Auth-Device 字符集收口
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, "backend")

PASS, FAIL, SKIP = [], [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [PASS] " if ok else "  [FAIL] ") + name
          + (("  — %s" % detail) if detail else ""))


def skip(name, why):
    SKIP.append(name)
    print("  [SKIP] " + name + "  — " + why)


def sec(title):
    print("\n=== %s ===" % title)


sys.path.insert(0, BACKEND)

TD = tempfile.mkdtemp(prefix="hardening-batch-")
AUTH_CFG = os.path.join(TD, "config.json")
AUTH_PWD = os.path.join(TD, "password")
AUTH_SEC = os.path.join(TD, "secret")
AUTH_RL = os.path.join(TD, "ratelimit.json")
AUTH_LOG = os.path.join(TD, "audit.log")
SPA_SECRET = os.path.join(TD, "spa-secret")
SPA_REPLAY = os.path.join(TD, "spa-replay.json")

salt = "aabbccdd"
digest = hashlib.pbkdf2_hmac(
    "sha256", b"test1234", salt.encode("ascii"), 200000).hex()
with open(AUTH_PWD, "w", encoding="utf-8") as f:
    json.dump({"hash": "pbkdf2_sha256$200000$%s$%s" % (salt, digest)}, f)
with open(AUTH_SEC, "w", encoding="utf-8") as f:
    f.write("test-secret-key-0123456789")
with open(AUTH_CFG, "w", encoding="utf-8") as f:
    json.dump({
        "auth_session_timeout": 1800,
        "auth_absolute_timeout": 0,
        "auth_lan_bypass": True,
        "auth_lan_bypass_loopback": False,
        "lan_subnet4": "192.168.100.0/24",
        "lan_subnet6": "",
        "auth_token_epoch": 0,
        "reverse_proxy": {"rules": []},
    }, f, ensure_ascii=False)

os.environ.update({
    "AUTH_CONFIG_PATH": AUTH_CFG,
    "AUTH_PASSWORD_FILE": AUTH_PWD,
    "AUTH_SECRET_FILE": AUTH_SEC,
    "AUTH_RATELIMIT_FILE": AUTH_RL,
    "AUTH_AUDIT_LOG": AUTH_LOG,
    "AUTH_API_PORT": "18448",
    "NFTWEB_SPA_SECRET_FILE": SPA_SECRET,
    "NFTWEB_SPA_REPLAY_FILE": SPA_REPLAY,
})

import spa_fwknop            # noqa: E402
import template_engine        # noqa: E402
import auth_gateway as ag     # noqa: E402


class FakeNft:
    def __init__(self):
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        return True, ""


class FakeNotify:
    def __init__(self):
        self.calls = []

    def __call__(self, **kw):
        self.calls.append(kw)
        return True


NFT = os.environ.get("NFT_BIN") or shutil.which("nft")
UNSHARE = shutil.which("unshare")
NSENTER = shutil.which("nsenter")


# ══════════════════════════════════════════════════════════════════════
sec("1. SpaWatcher 密钥内存缓存与失效")

cache_td = tempfile.mkdtemp(prefix="hardening-cache-")
cache_secret = os.path.join(cache_td, "spa-secret")
keys_a = spa_fwknop.generate_spa_keys()
spa_fwknop.save_spa_keys(keys_a["key_b64"], keys_a["hmac_key_b64"],
                         cache_secret)

calls = {"n": 0}
_real_load = spa_fwknop.load_spa_keys


def _counting_load(path=None):
    calls["n"] += 1
    return _real_load(path)


def _loader():
    return {"spa": {"enabled": True, "port": 62201, "allow_ttl": 18000,
                    "max_skew": 120, "use_source_ip": True}}


nft = FakeNft()
watcher = spa_fwknop.SpaWatcher(
    _loader, nft_writer=nft, notify=FakeNotify(),
    secret_path=cache_secret,
    replay_path=os.path.join(cache_td, "replay.json"),
)

try:
    spa_fwknop.load_spa_keys = _counting_load
    dummy = b"QUJD" * 40
    results = [watcher.handle_packet(dummy, "203.0.113.9") for _ in range(10)]
    check("连续处理 10 个包只触发 1 次 load_spa_keys 读盘",
          calls["n"] == 1 and all(r.get("ok") is False for r in results),
          "calls=%d results=%s" % (calls["n"], [r.get("ok") for r in results]))
    check("缓存命中后内存里保存的是当前密钥",
          isinstance(watcher._keys_cache, dict)
          and watcher._keys_cache.get("key_b64") == keys_a["key_b64"])

    keys_b = spa_fwknop.generate_spa_keys()
    spa_fwknop.save_spa_keys(keys_b["key_b64"], keys_b["hmac_key_b64"],
                             cache_secret)
    pk_b = spa_fwknop.build_spa_packet(
        keys_b["key_b64"], keys_b["hmac_key_b64"],
        access="0.0.0.0,tcp/8443", username="ghost")
    r_mod = watcher.handle_packet(pk_b.encode("ascii"), "203.0.113.9")
    check("密钥文件被替换后立即重新读盘并接受新密钥包",
          calls["n"] == 2 and r_mod.get("ok") is True
          and watcher._keys_cache.get("key_b64") == keys_b["key_b64"],
          "calls=%d res=%s" % (calls["n"], r_mod))

    before_reload = calls["n"]
    watcher.reload()
    pk_b2 = spa_fwknop.build_spa_packet(
        keys_b["key_b64"], keys_b["hmac_key_b64"],
        access="0.0.0.0,tcp/8443", username="ghost")
    r_reload = watcher.handle_packet(pk_b2.encode("ascii"), "203.0.113.9")
    check("reload() 清空密钥缓存后下一包立即重新读盘",
          calls["n"] == before_reload + 1 and r_reload.get("ok") is True,
          "calls=%d->%d res=%s" % (before_reload, calls["n"], r_reload))

    os.unlink(cache_secret)
    before_del = calls["n"]
    pk_b3 = spa_fwknop.build_spa_packet(
        keys_b["key_b64"], keys_b["hmac_key_b64"],
        access="0.0.0.0,tcp/8443", username="ghost")
    r_del = watcher.handle_packet(pk_b3.encode("ascii"), "203.0.113.9")
    check("密钥文件删除后立即清空缓存并拒收（fail-closed）",
          r_del.get("ok") is False and r_del.get("reason") == "未配置密钥"
          and watcher._keys_cache is None and watcher._keys_stat is None
          and calls["n"] == before_del,
          "res=%s cache=%r calls=%d" % (
              r_del, watcher._keys_cache, calls["n"]))
finally:
    spa_fwknop.load_spa_keys = _real_load
    shutil.rmtree(cache_td, ignore_errors=True)


# ══════════════════════════════════════════════════════════════════════
sec("2. 模板高频日志拆分与 SPA 双层限速结构")

OPENWRT_PREFIXES = [
    "[port1900-drop]",
    "[BOTNET-PORT]", "[BOTNET-UDP]",
    "[BLACKLIST4]", "[BLACKLIST6]",
    "[FRAG-ATTACK]", "[IPV6-FRAG-ATTACK]",
    "[LAND-ATTACK-IP4]", "[LAND-ATTACK-IP6]",
    "[XMAS-SCAN]", "[NULL-SCAN]",
    "[WAN-SPOOFED-IP6]", "[WAN-SPOOFED-IP4]", "[SPOOFED-IP6]",
    "[WAN-DHCPv6-546-DROP]",
    "[BLACKLIST4-FWD]", "[BLACKLIST6-FWD]",
]
SERVER_PREFIXES = [
    "[BLACKLIST4]", "[BLACKLIST6]",
    "[BOTNET-PORT]", "[BOTNET-UDP]",
]


def _vars(platform, **extra):
    v = {
        "PLATFORM": platform,
        "WAN_IF": '"eth0"', "LAN_IF": '"br-lan"',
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


def _norm(s):
    return re.sub(r"\s+", " ", s).strip().rstrip(";").strip()


def _find_rule_pair(lines, prefix):
    needle = 'log prefix "%s "' % prefix
    hits = [i for i, l in enumerate(lines)
            if needle in l and not l.lstrip().startswith("#")]
    if len(hits) != 1:
        return None, None, "log prefix 命中 %d 次" % len(hits)
    i = hits[0]
    starts = ("iifname ", "udp ", "ip ", "ip6 ", "meta ", "tcp ")
    start = i
    while start > 0 and not lines[start].lstrip().startswith(starts):
        start -= 1
    if not lines[start].lstrip().startswith(starts):
        return None, None, "找不到日志规则起点"
    log_lines = lines[start:i + 1]
    j = i + 1
    while j < len(lines) and lines[j].strip() == "":
        j += 1
    if j >= len(lines) or not lines[j].lstrip().startswith(starts):
        return None, None, "找不到 drop 规则起点"
    k = j
    while k < len(lines) and not lines[k].rstrip().rstrip(";").endswith("drop"):
        k += 1
    if k >= len(lines):
        return None, None, "找不到 drop 规则终点"
    return log_lines, lines[j:k + 1], ""


def _check_template_split(platform, text, prefixes):
    lines = text.splitlines()
    for prefix in prefixes:
        log_lines, drop_lines, why = _find_rule_pair(lines, prefix)
        if log_lines is None:
            check("%s 高频规则 %s 存在且成对" % (platform, prefix),
                  False, why)
            continue
        log_text = _norm("\n".join(log_lines))
        drop_text = _norm("\n".join(drop_lines))
        has_limit = (" limit rate 5/second burst 10 packets log prefix "
                     '"%s "' % prefix) in log_text
        expected_match = log_text.replace(
            " limit rate 5/second burst 10 packets", "")
        expected_match = re.sub(
            r' log prefix "[^"]*"(?: level info)?$', "", expected_match)
        ok = (has_limit and " drop" not in log_text
              and drop_text == expected_match + " drop"
              and "limit rate" not in drop_text
              and "log prefix" not in drop_text)
        check("%s 高频规则 %s 为限速 log + 独立无条件 drop" % (platform, prefix),
              ok, "log=%r drop=%r" % (log_text[:120], drop_text[:120]))
    bad = []
    for l in lines:
        if l.lstrip().startswith("#"):
            continue
        bare = re.sub(r'"[^"]*"', '""', l)
        if (re.search(r"\blimit\b", bare)
                and "log prefix" in bare
                and re.search(r"\bdrop\b", bare)):
            bad.append(l.strip())
    check("%s 不存在 limit + log + drop 同行规则" % platform, not bad,
          str(bad[:2]))


openwrt_on = template_engine.generate_rules(
    dict(_vars("openwrt"), SPA_ENABLED="true", SPA_PORT="62201"), {})
server_on = template_engine.generate_rules(
    dict(_vars("linux_server"), SPA_ENABLED="true", SPA_PORT="62201"), {})

_check_template_split("openwrt", openwrt_on, OPENWRT_PREFIXES)
_check_template_split("linux_server", server_on, SERVER_PREFIXES)

for _plat, _text in (("openwrt", openwrt_on), ("linux_server", server_on)):
    for _knock in ("[WAN-KNOCK4-SUCCEED]", "[LAN-KNOCK4-SUCCEED]"):
        _kn = [l for l in _text.splitlines()
               if 'log prefix "%s "' % _knock in l
               and not l.lstrip().startswith("#")]
        check("%s 敲门成功日志 %s 不限速" % (_plat, _knock),
              not any("limit rate" in l for l in _kn),
              str([l.strip() for l in _kn][:2]))

for _set in ("syn_flood_rate4", "syn_flood_rate6"):
    _m = re.search(r"set %s \{[^}]*\}" % _set, openwrt_on)
    check("openwrt %s 带显式容量上限 size 65535" % _set,
          _m is not None and "size 65535;" in _m.group(0),
          _m.group(0) if _m else "集合不存在")

for _plat, _text in (("openwrt", openwrt_on), ("linux_server", server_on)):
    _lines = _text.splitlines()
    _hit4 = [i for i, l in enumerate(_lines)
             if 'comment "spa-fwknop-v4"' in l]
    _hit6 = [i for i, l in enumerate(_lines)
             if 'comment "spa-fwknop-v6"' in l]
    check("%s SPA v4/v6 规则各注入一条" % _plat,
          len(_hit4) == 1 and len(_hit6) == 1,
          "v4=%d v6=%d" % (len(_hit4), len(_hit6)))
    if len(_hit4) == 1 and len(_hit6) == 1:
        l4 = _lines[_hit4[0]]
        l6 = _lines[_hit6[0]]
        check("%s SPA 规则逐源限速在前、全局总上限在后" % _plat,
              "add @spa_rate4" in l4 and "add @spa_rate6" in l6
              and 0 <= l4.find("add @spa_rate4")
              < l4.find("limit rate 30/second burst 60 packets")
              and 0 <= l6.find("add @spa_rate6")
              < l6.find("limit rate 30/second burst 60 packets")
              and "limit rate 5/minute burst 5 packets" in l4
              and "limit rate 5/minute burst 5 packets" in l6,
              "v4=%r v6=%r" % (l4.strip(), l6.strip()))
    _set4 = re.search(r"set spa_rate4 \{[^}]*\}", _text)
    _set6 = re.search(r"set spa_rate6 \{[^}]*\}", _text)
    check("%s spa_rate4/6 均带 size 65535 与 timeout 60s" % _plat,
          _set4 is not None and _set6 is not None
          and "size 65535;" in _set4.group(0)
          and "size 65535;" in _set6.group(0)
          and "timeout 60s;" in _set4.group(0)
          and "timeout 60s;" in _set6.group(0),
          "%s | %s" % (_set4.group(0) if _set4 else None,
                       _set6.group(0) if _set6 else None))

if not (NFT and UNSHARE):
    skip("两份模板渲染结果真实 nft -c -f 验收",
         "缺少 nft 或 unshare（可用 NFT_BIN 指定）")
else:
    for _plat, _text in (("openwrt", openwrt_on), ("linux_server", server_on)):
        _rf = os.path.join(TD, "rendered-%s.nft" % _plat)
        with open(_rf, "w", encoding="utf-8") as f:
            f.write(_text)
        _p = subprocess.run([UNSHARE, "-Urn", "--", NFT, "-c", "-f", _rf],
                            capture_output=True, text=True, timeout=120)
        check("%s 渲染结果真实 nft -c -f 返回 rc=0" % _plat,
              _p.returncode == 0,
              "rc=%s stderr=%s" % (_p.returncode,
                                   (_p.stderr or "").strip()[:300]))


# ══════════════════════════════════════════════════════════════════════
sec("3. 真网络命名空间验证超限后仍 100% drop")

NETNS_HARNESS = r'''#!/usr/bin/env python3
import json, socket, subprocess, sys, time


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("cmd failed %r rc=%s out=%s err=%s" % (
            cmd, p.returncode, p.stdout[:300], p.stderr[:300]))
    return p


def counters(nft):
    p = run([nft, "-j", "list", "chain", "inet", "tasktest", "input"])
    data = json.loads(p.stdout)
    out = {}
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule or not rule.get("comment"):
            continue
        pkts = None
        for e in rule.get("expr", []):
            if "counter" in e:
                pkts = e["counter"].get("packets", 0)
        if pkts is not None:
            out[rule["comment"]] = pkts
    return out


def main():
    sc = json.load(open(sys.argv[1], encoding="utf-8"))
    nft = sc["nft"]
    child = subprocess.Popen(["unshare", "-n", "sleep", "90"])
    result = {"sent": {}, "counters": {}, "error": ""}
    try:
        time.sleep(0.2)
        run(["ip", "link", "add", "srv0", "address", "02:00:00:00:00:01",
             "type", "veth", "peer", "name", "cli0",
             "address", "02:00:00:00:00:02"])
        run(["ip", "link", "set", "cli0", "netns", str(child.pid)])
        run(["ip", "link", "set", "srv0", "up"])
        run(["ip", "addr", "add", "203.0.113.1/24", "dev", "srv0"])
        run(["ip", "route", "add", "10.0.0.0/24", "dev", "srv0"])
        ns = ["nsenter", "-t", str(child.pid), "-n"]
        run(ns + ["ip", "link", "set", "lo", "up"])
        run(ns + ["ip", "link", "set", "cli0", "up"])
        run(ns + ["ip", "addr", "add", "203.0.113.2/24", "dev", "cli0"])
        run(ns + ["ip", "addr", "add", "10.0.0.5/24", "dev", "cli0"])
        run(ns + ["ip", "neigh", "replace", "203.0.113.1",
                  "lladdr", "02:00:00:00:00:01", "dev", "cli0",
                  "nud", "permanent"])
        run(["ip", "neigh", "replace", "10.0.0.5",
             "lladdr", "02:00:00:00:00:02", "dev", "srv0",
             "nud", "permanent"])
        run([nft, "-f", sc["rules_path"]])

        def send(action):
            p = run(ns + [sys.executable, sc["client_path"], action])
            line = p.stdout.strip().splitlines()[-1]
            result["sent"][action] = json.loads(line).get("sent")

        send("control")
        time.sleep(0.2)
        result["counters"]["control"] = counters(nft).get("probe-control", 0)
        send("botnet")
        time.sleep(0.2)
        result["counters"]["botnet"] = counters(nft).get("probe-botnet", 0)
        send("spoof")
        time.sleep(0.2)
        result["counters"]["spoof"] = counters(nft).get("probe-spoof", 0)
        result["ok"] = True
    except Exception as e:
        result["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        try:
            child.terminate()
            child.wait(timeout=5)
        except Exception:
            pass
    print(json.dumps(result))


if __name__ == "__main__":
    main()
'''

NETNS_CLIENT = r'''#!/usr/bin/env python3
import json, socket, sys, time

BATCH = {
    "control": [("203.0.113.2", 9999)],
    "botnet": [("203.0.113.2", 445)] * 20,
    "spoof": [("10.0.0.5", 9999)] * 20,
}
action = sys.argv[1]
items = BATCH[action]
socks = []
for src, port in items:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    s.bind((src, 0))
    s.connect_ex(("203.0.113.1", port))
    socks.append(s)
time.sleep(0.25)
print(json.dumps({"sent": len(socks)}))
'''

if not (NFT and UNSHARE and NSENTER):
    skip("真 netns 验证第 6~20 个包仍 100% drop",
         "缺少 nft / unshare / nsenter")
else:
    _live = template_engine.generate_rules(
        _vars("openwrt", WAN_IF='"srv0"', LAN_IF='"br-lan"'), {})
    _live_lines = _live.splitlines()
    _blk_bot_log, _blk_bot_drop, _why1 = _find_rule_pair(
        _live_lines, "[BOTNET-PORT]")
    _blk_sp_log, _blk_sp_drop, _why2 = _find_rule_pair(
        _live_lines, "[WAN-SPOOFED-IP4]")
    if _blk_bot_log is None or _blk_sp_log is None:
        check("真 netns 验证第 6~20 个包仍 100% drop", False,
              "提取规则失败: %s / %s" % (_why1, _why2))
    else:
        _defines = [l for l in _live_lines if l.startswith("define ")]
        _rules = (
            "\n".join(_defines) + "\n\n"
            "table inet tasktest {\n"
            "    chain input {\n"
            "        type filter hook input priority filter; policy accept;\n"
            + "\n".join(_blk_bot_log + _blk_bot_drop) + "\n"
            + "\n".join(_blk_sp_log + _blk_sp_drop) + "\n"
            '        iifname "srv0" tcp dport 445 counter accept '
            'comment "probe-botnet"\n'
            '        iifname "srv0" ip saddr 10.0.0.5 counter accept '
            'comment "probe-spoof"\n'
            '        iifname "srv0" tcp dport 9999 counter accept '
            'comment "probe-control"\n'
            "    }\n"
            "}\n"
        )
        _live_td = tempfile.mkdtemp(prefix="hardening-live-")
        try:
            _rules_path = os.path.join(_live_td, "rules.nft")
            with open(_rules_path, "w", encoding="utf-8") as f:
                f.write(_rules)
            _harness = os.path.join(_live_td, "harness.py")
            with open(_harness, "w", encoding="utf-8") as f:
                f.write(NETNS_HARNESS)
            _client = os.path.join(_live_td, "client.py")
            with open(_client, "w", encoding="utf-8") as f:
                f.write(NETNS_CLIENT)
            _scen = os.path.join(_live_td, "scenario.json")
            with open(_scen, "w", encoding="utf-8") as f:
                json.dump({"nft": NFT, "rules_path": _rules_path,
                           "client_path": _client}, f)
            _p = subprocess.run(
                [UNSHARE, "-Urn", sys.executable, _harness, _scen],
                capture_output=True, text=True, timeout=120)
            _payload = None
            for _line in reversed((_p.stdout or "").splitlines()):
                if _line.strip().startswith("{"):
                    _payload = json.loads(_line.strip())
                    break
            if _p.returncode != 0 or not _payload or not _payload.get("ok"):
                check("真 netns 验证第 6~20 个包仍 100% drop", False,
                      "rc=%s err=%s payload=%s" % (
                          _p.returncode,
                          (_p.stderr or "").strip()[:300], _payload))
            else:
                _c = _payload.get("counters", {})
                _s = _payload.get("sent", {})
                check("真 netns 控制组连通且 counter 正常计数",
                      _c.get("control", 0) >= 1,
                      "counters=%s sent=%s" % (_c, _s))
                check("真 netns [BOTNET-PORT] 20 包超过 5/s 后仍 100% 被 drop",
                      _s.get("botnet") == 20 and _c.get("botnet", -1) == 0,
                      "sent=%s counters=%s" % (_s.get("botnet"), _c))
                check("真 netns [WAN-SPOOFED-IP4] 20 包超过 5/s 后仍 100% 被 drop",
                      _s.get("spoof") == 20 and _c.get("spoof", -1) == 0,
                      "sent=%s counters=%s" % (_s.get("spoof"), _c))
        finally:
            shutil.rmtree(_live_td, ignore_errors=True)


# ══════════════════════════════════════════════════════════════════════
sec("4. auth_gateway LAN 免认证 X-Auth-Device 字符集收口")

ag._config_cache["mtime"] = None
BASE_HDR = {"Host": "192.168.100.224:8443",
            "X-Real-IP": "192.168.100.50"}


def _lan_verify(cookie_val=None):
    # Werkzeug 3.1 测试客户端会丢弃显式 Cookie 头，必须写入 cookie jar。
    c = ag.app.test_client()
    if cookie_val is not None:
        c.set_cookie(ag.COOKIE_DEVICE, cookie_val, domain="192.168.100.224")
    return c.get("/auth/verify", headers=dict(BASE_HDR))


_r = _lan_verify("devValid1234")
check("合法设备 Cookie 在 LAN 免认证分支透传",
      _r.status_code == 200 and _r.headers.get("X-Auth-Device") == "devValid1234",
      "status=%s device=%r" % (_r.status_code, _r.headers.get("X-Auth-Device")))

_r = _lan_verify()
check("无设备 Cookie 时返回空串且仍 200",
      _r.status_code == 200 and _r.headers.get("X-Auth-Device") == "",
      "status=%s device=%r" % (_r.status_code, _r.headers.get("X-Auth-Device")))

for _label, _val in (
        ("过短", "abc"),
        ("超长", "a" * 65),
        ("特殊符号", "dev!ce@1234"),
        ("非 ASCII", "d\u00e9vice12345")):
    _r = _lan_verify(_val)
    check("非法设备 Cookie（%s）被收口为空串且正常 200" % _label,
          _r.status_code == 200 and _r.headers.get("X-Auth-Device") == "",
          "status=%s device=%r" % (_r.status_code,
                                   _r.headers.get("X-Auth-Device")))

with ag.app.test_request_context(
        "/auth/verify", headers={"X-Real-IP": "192.168.100.50"}):
    ag.request.cookies = {
        ag.COOKIE_DEVICE: "devValid1234\r\nX-Injected: 1"}
    _resp = ag._verify_or_deny()
    check("含 CRLF 的设备 Cookie 被收口为空串且不抛异常",
          _resp.status_code == 200
          and _resp.headers.get("X-Auth-Device") == "",
          "status=%s device=%r" % (
              _resp.status_code, _resp.headers.get("X-Auth-Device")))

shutil.rmtree(TD, ignore_errors=True)

print("\n" + "=" * 60)
print("  通过 %d / 失败 %d / 跳过 %d" % (len(PASS), len(FAIL), len(SKIP)))
print("=" * 60)
sys.exit(1 if FAIL else 0)
