#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 对抗性安全测试变异验证。

运行:
  PYTHONDONTWRITEBYTECODE=1 \
  NFT_BIN=/path/to/nft FWKNOP_BIN=/path/to/fwknop \
  /tmp/nftables-test-venv/bin/python3 tests/mutation_check_spa_adversarial.py

每条变异重新写源文件并跑 tests/test_spa_adversarial_security.py；
只有输出里出现 [FAIL] 断言失败行才算捕获。
"""
import os
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SPA = os.path.join(ROOT, 'backend', 'spa_fwknop.py')
TPL = os.path.join(ROOT, 'backend', 'template_engine.py')
GW = os.path.join(ROOT, 'backend', 'auth_gateway.py')
TEST = os.path.join(ROOT, 'tests', 'test_spa_adversarial_security.py')
VENV_PY = '/tmp/nftables-test-venv/bin/python3'
PYTHON = VENV_PY if os.path.exists(VENV_PY) else sys.executable

sys.path.insert(0, HERE)
from _mutation_guard import MutationGuard  # noqa: E402

ORIG = {
    SPA: open(SPA, encoding='utf-8').read(),
    TPL: open(TPL, encoding='utf-8').read(),
    GW: open(GW, encoding='utf-8').read(),
}

MUTATIONS = [
    # ── 收口修复 1：watcher 密钥缓存签名 ctime/mode ─────────────────
    ('CACHE watcher 签名退回 (mtime,size,ino)（chmod 后不失效）', SPA,
     [("        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino,\n"
       "               st.st_mode)\n"
       "        with self._lock:\n"
       "            if self._keys_cache is not None and self._keys_stat == sig:",
       "        sig = (st.st_mtime_ns, st.st_size, st.st_ino)\n"
       "        with self._lock:\n"
       "            if self._keys_cache is not None and self._keys_stat == sig:")]),

    # ── 收口修复 2：模块级 _KEY_CACHE 签名与删除 pop ────────────────
    ('CACHE 模块级签名退回 (mtime,size)（chmod 不失效）', SPA,
     [("    try:\n"
       "        st = os.stat(path)\n"
       "        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino,\n"
       "               st.st_mode)\n"
       "    except OSError:",
       "    try:\n"
       "        st = os.stat(path)\n"
       "        sig = (st.st_mtime_ns, st.st_size)\n"
       "    except OSError:"),
      ("            fst = os.fstat(f.fileno())\n"
       "            sig = (fst.st_mtime_ns, fst.st_ctime_ns, fst.st_size,\n"
       "                   fst.st_ino, fst.st_mode)",
       "            fst = os.fstat(f.fileno())\n"
       "            sig = (fst.st_mtime_ns, fst.st_size)")]),

    ('CACHE 文件不存在时不 pop 模块级缓存（损坏 JSON 复活旧密钥）', SPA,
     [("    except OSError:\n"
       "        with _KEY_CACHE_LOCK:\n"
       "            _KEY_CACHE.pop(abs_path, None)\n"
       "        return {}",
       "    except OSError:\n"
       "        return {}")]),

    ('CACHE watcher 删除密钥时不清模块级缓存（损坏 JSON 复活旧密钥）', SPA,
     [("            clear_spa_key_cache(self._secret_path)\n"
       "            return {}",
       "            return {}")]),

    # ── 收口修复 3：IP 地址矩阵与 mapped / loopback ─────────────────
    ('VALIDATE source IP 去掉 IPv4-mapped 拒绝', SPA,
     [("    if (addr.is_unspecified or addr.is_multicast or addr.is_link_local\n"
       "            or addr.is_reserved\n"
       "            or getattr(addr, 'ipv4_mapped', None) is not None):",
       "    if (addr.is_unspecified or addr.is_multicast or addr.is_link_local\n"
       "            or addr.is_reserved):")]),

    ('VALIDATE source IP 退回只拒未指定/组播（放行 link-local/reserved）', SPA,
     [("    if (addr.is_unspecified or addr.is_multicast or addr.is_link_local\n"
       "            or addr.is_reserved\n"
       "            or getattr(addr, 'ipv4_mapped', None) is not None):",
       "    if addr.is_unspecified or addr.is_multicast:")]),

    ('STRICT 包内 IP 去掉 loopback 拒绝', SPA,
     [("        if (caddr.is_unspecified or caddr.is_loopback\n"
       "                or caddr.is_multicast or caddr.is_link_local\n"
       "                or caddr.is_reserved):",
       "        if (caddr.is_unspecified\n"
       "                or caddr.is_multicast or caddr.is_link_local\n"
       "                or caddr.is_reserved):")]),

    ('STRICT 来源 IP 去掉 loopback 拒绝', SPA,
     [("        if (saddr.is_link_local or saddr.is_reserved\n"
       "                or saddr.is_unspecified or saddr.is_multicast\n"
       "                or saddr.is_loopback):",
       "        if (saddr.is_link_local or saddr.is_reserved\n"
       "                or saddr.is_unspecified or saddr.is_multicast):")]),

    ('STRICT 包内 IP 去掉 IPv4-mapped 拒绝', SPA,
     [("        if getattr(caddr, 'ipv4_mapped', None) is not None:\n"
       "            raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)",
       "        if False and getattr(caddr, 'ipv4_mapped', None) is not None:\n"
       "            raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)")]),

    ('PACKET_IP 包内 IP 去掉 IPv4-mapped 拒绝', SPA,
     [("            if getattr(addr, 'ipv4_mapped', None) is not None:\n"
       "                raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)",
       "            if False and getattr(addr, 'ipv4_mapped', None) is not None:\n"
       "                raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)")]),

    ('STRICT 去掉包内 IP 与真实源 IP 相等校验（MITM 抢跑）', SPA,
     [("        if saddr != caddr:\n"
       "            raise SpaError('strict_match 包内 IP 与真实源 IP 不一致')",
       "        if False and saddr != caddr:\n"
       "            raise SpaError('strict_match 包内 IP 与真实源 IP 不一致')")]),

    # ── 收口修复 4：auth_gateway ASCII 收口 ─────────────────────────
    ('GW device_id_from_request 去掉 isascii 校验', GW,
     [("    if did and did.isascii() and 8 <= len(did) <= 64 and all(",
       "    if did and 8 <= len(did) <= 64 and all(")]),

    ('GW fingerprint 去掉 isascii 校验', GW,
     [("    return (fp[:64] if fp and fp.isascii()\n"
       "            and all(c.isalnum() or c in \"-_\" for c in fp) else \"\")",
       "    return (fp[:64] if fp\n"
       "            and all(c.isalnum() or c in \"-_\" for c in fp) else \"\")")]),

    # ── 维度 2/4/6：解码器协议收口 ──────────────────────────────────
    ('DECODE 允许危险 msg_type=0（远程命令类型）', SPA,
     [("_ALLOWED_MSG_TYPES = ('1', '5')",
       "_ALLOWED_MSG_TYPES = ('0', '1', '5')")]),

    ('DECODE 去掉明文摘要校验', SPA,
     [("    if not hmac.compare_digest(expect_digest, digest_b64):\n"
       "        raise SpaError('明文摘要校验失败')",
       "    if False and not hmac.compare_digest(expect_digest, digest_b64):\n"
       "        raise SpaError('明文摘要校验失败')")]),

    ('DECODE 时间窗口边界 > 改成 >=', SPA,
     [("    if abs(now - ts) > int(max_skew):",
       "    if abs(now - ts) >= int(max_skew):")]),

    ('DECODE 时间戳去掉 isascii 校验（全角数字绕过）', SPA,
     [("    if not (ts_s.isascii() and ts_s.isdigit()):\n"
       "        raise SpaError('时间戳非法')",
       "    if not ts_s.isdigit():\n"
       "        raise SpaError('时间戳非法')")]),

    ('DECODE client_timeout 去掉 65536 上限', SPA,
     [("        if client_timeout < 0 or client_timeout > 65536:",
       "        if client_timeout < 0:")]),

    ('DECODE rand16 正则放宽为任意长度数字', SPA,
     [("_RAND16_RE = re.compile(r'^[0-9]{16}$')",
       "_RAND16_RE = re.compile(r'^[0-9]+$')")]),

    ('DECODE username 正则放宽为任意 100 字符', SPA,
     [("_USERNAME_RE = re.compile(r'^[A-Za-z0-9._@-]{1,64}$')",
       "_USERNAME_RE = re.compile(r'^.{1,100}$')")]),

    # ── 维度 3：重放与持久化 ────────────────────────────────────────
    ('HANDLE 去掉解密前 HMAC 重放查重（重放也调 openssl）', SPA,
     [("            if self._hmac_replay.has(mac_b64):\n"
       "                return self._reject('重放包已丢弃')",
       "            if False and self._hmac_replay.has(mac_b64):\n"
       "                return self._reject('重放包已丢弃')")]),

    ('HANDLE nft 失败时也提前记入重放缓存（重试被封死）', SPA,
     [("            if not ok:\n"
       "                with self._lock:\n"
       "                    self._last_error = detail or 'nft 放行失败'\n"
       "                return self._reject(detail or 'nft 放行失败')",
       "            if not ok:\n"
       "                with self._lock:\n"
       "                    self._last_error = detail or 'nft 放行失败'\n"
       "                self._hmac_replay.remember(mac_b64, ttl)\n"
       "                return self._reject(detail or 'nft 放行失败')")]),

    ('REPLAY _load 去掉 JSON 顶层对象校验（非对象 JSON 崩溃）', SPA,
     [("        if not isinstance(data, dict):\n"
       "            return",
       "        if False and not isinstance(data, dict):\n"
       "            return")]),

    ('REPLAY remember 不再持久化到磁盘（重启后重放生效）', SPA,
     [("            snapshot = dict(self._items)\n"
       "        self._persist(snapshot)",
       "            snapshot = dict(self._items)\n"
       "        pass  # mutant: skip persist")]),

    # ── 维度 9：双层限速与停机隐身 ──────────────────────────────────
    ('TEMPLATE 去掉 output_spa_stealth 隐身链注入', TPL,
     [("    lines[table_close:table_close] = (\n"
       "        _SPA_STEALTH_CHAIN_FMT % (oif, oif)).split('\\n')",
       "    lines[table_close:table_close] = []")]),

    ('TEMPLATE SPA v4 规则去掉逐源限速（仅保留全局桶）', TPL,
     [("_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '\n"
       "                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '\n"
       "                    'limit rate 30/second burst 60 packets '\n"
       "                    'accept comment \"spa-fwknop-v4\"')",
       "_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '\n"
       "                    'limit rate 30/second burst 60 packets '\n"
       "                    'accept comment \"spa-fwknop-v4\"')")]),
]


def run_test():
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    try:
        r = subprocess.run([PYTHON, TEST], capture_output=True, text=True,
                           cwd=ROOT, timeout=240, env=env)
    except subprocess.TimeoutExpired:
        return 1, 'TIMEOUT'
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def _judge_capture(rc, out):
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    return False


def restore():
    for path, content in ORIG.items():
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        except OSError:
            pass


def restore_inplace(path, mutated_src, edits):
    try:
        with open(path, encoding='utf-8') as f:
            cur = f.read()
    except OSError:
        return '整体还原失败（读不到文件）'
    if cur == mutated_src:
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(ORIG[path])
            return '整体还原'
        except OSError as e:
            return '整体还原失败: %s' % e
    for old, new in edits:
        if not new:
            continue
        if cur.count(new) != 1:
            return '就地还原失败：锚点出现 %d 次，不是唯一' % cur.count(new)
        cur = cur.replace(new, old, 1)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(cur)
        return '就地还原（保留了并行改动）'
    except OSError as e:
        return '就地还原失败: %s' % e


def main():
    guard = MutationGuard(ROOT)
    guard.snapshot()
    try:
        print('=' * 66)
        print('SPA 对抗性安全变异验证')
        print('=' * 66)
        print('\n=== 基线：未变异时测试必须全绿 ===')
        rc, out = run_test()
        if rc != 0:
            print(out)
            print('\n[FAIL] 基线就不绿 —— 先修好再谈变异')
            return 2
        print('  [PASS] 基线通过')

        caught, missed, noanchor = 0, 0, []
        for name, path, edits in MUTATIONS:
            src = ORIG[path]
            ok = True
            for old, new in edits:
                if src.count(old) != 1:
                    print('  [FAIL] 锚点未命中 [%s]: 旧串出现 %d 次'
                          % (name, src.count(old)))
                    ok = False
                    break
                src = src.replace(old, new, 1)
            if not ok:
                noanchor.append(name)
                continue
            try:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(src)
            except OSError as e:
                print('  [FAIL] %s —— 写不进去: %s' % (name, e))
                noanchor.append(name)
                continue

            rc, out = run_test()
            if _judge_capture(rc, out):
                first = next((l.strip() for l in out.splitlines()
                              if '[FAIL]' in l and '[PASS]' not in l), '')
                print('  [PASS] %s —— 被捕获' % name)
                if first:
                    print('      %s' % first[:170])
                caught += 1
            else:
                print('  [FAIL] %s —— 漏网（测试未产生断言失败行）' % name)
                missed += 1

            how = restore_inplace(path, src, edits)
            if how.startswith('整体还原失败') or how.startswith('就地还原失败'):
                print('      [注意] %s' % how)

        total = len(MUTATIONS)
        print('\n变异 %d 处  捕获 %d  漏网 %d  锚点未命中 %d'
              % (total, caught, missed, len(noanchor)))
        if noanchor:
            print('  锚点未命中:', noanchor)
        if caught == total and not noanchor and not missed:
            print('[PASS] 全部变异均被捕获')
            return 0
        print('[FAIL] 有漏网或锚点未命中的变异')
        return 1
    finally:
        restore()
        guard.restore()


if __name__ == '__main__':
    sys.exit(main())
