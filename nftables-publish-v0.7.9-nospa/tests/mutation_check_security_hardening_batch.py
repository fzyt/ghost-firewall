#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本批安全加固专项变异验证。

运行:
    PYTHONDONTWRITEBYTECODE=1 NFT_BIN=/path/to/nft \
        /tmp/nftables-test-venv/bin/python3 tests/mutation_check_security_hardening_batch.py

每条变异重新写源文件并跑 tests/test_security_hardening_batch.py；
只有输出里出现 [FAIL] 断言失败行才算捕获。
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SPA = os.path.join(ROOT, 'backend', 'spa_fwknop.py')
TPL = os.path.join(ROOT, 'backend', 'template_engine.py')
CONF = os.path.join(ROOT, 'backend', 'templates', 'nftables.conf')
SERVER = os.path.join(ROOT, 'backend', 'templates', 'nftables-server.conf')
GW = os.path.join(ROOT, 'backend', 'auth_gateway.py')
TEST = os.path.join(ROOT, 'tests', 'test_security_hardening_batch.py')
VENV_PY = '/tmp/nftables-test-venv/bin/python3'
PYTHON = VENV_PY if os.path.exists(VENV_PY) else sys.executable

sys.path.insert(0, HERE)
from _mutation_guard import MutationGuard  # noqa: E402

ORIG = {
    SPA: open(SPA, encoding='utf-8').read(),
    TPL: open(TPL, encoding='utf-8').read(),
    CONF: open(CONF, encoding='utf-8').read(),
    SERVER: open(SERVER, encoding='utf-8').read(),
    GW: open(GW, encoding='utf-8').read(),
}

MUTATIONS = [
    # ── SPA 密钥缓存 ──────────────────────────────────────────────
    ('CACHE 命中条件永远失效（每包都读盘）', SPA,
     [("            if self._keys_cache is not None and self._keys_stat == sig:\n"
       "                return dict(self._keys_cache)",
       "            if False and self._keys_cache is not None and self._keys_stat == sig:\n"
       "                return dict(self._keys_cache)")]),

    ('CACHE 不比较文件签名（修改密钥文件后仍用旧缓存）', SPA,
     [("            if self._keys_cache is not None and self._keys_stat == sig:\n"
       "                return dict(self._keys_cache)",
       "            if self._keys_cache is not None:\n"
       "                return dict(self._keys_cache)")]),

    ('CACHE reload() 不清空密钥缓存', SPA,
     [("            self._conf_cache = None\n"
       "            self._conf_at = 0.0\n"
       "            self._keys_cache = None\n"
       "            self._keys_stat = None",
       "            self._conf_cache = None\n"
       "            self._conf_at = 0.0")]),

    ('CACHE 密钥文件删除后不清缓存（fail-open 继续用旧密钥）', SPA,
     [("        try:\n"
       "            st = os.stat(self._secret_path)\n"
       "        except OSError:\n"
       "            with self._lock:\n"
       "                self._keys_cache = None\n"
       "                self._keys_stat = None\n"
       "            clear_spa_key_cache(self._secret_path)\n"
       "            return {}",
       "        try:\n"
       "            st = os.stat(self._secret_path)\n"
       "        except OSError:\n"
       "            with self._lock:\n"
       "                if self._keys_cache is not None:\n"
       "                    return dict(self._keys_cache)\n"
       "            return {}")]),

    # ── 模板日志拆分与容量上限 ────────────────────────────────────
    ('TPL OpenWrt [BOTNET-PORT] 合并成 limit + log + drop 同行', CONF,
     [('        iifname $WAN_IF tcp dport { 25, 135, 139, 445, 1433, 3389 } limit rate 5/second burst 10 packets log prefix "[BOTNET-PORT] "\n'
       '        iifname $WAN_IF tcp dport { 25, 135, 139, 445, 1433, 3389 } drop',
       '        iifname $WAN_IF tcp dport { 25, 135, 139, 445, 1433, 3389 } limit rate 5/second burst 10 packets log prefix "[BOTNET-PORT] " drop')]),

    ('TPL 云主机 [BLACKLIST4] 合并成 limit + log + drop 同行', SERVER,
     [('        ip saddr @blacklist4 limit rate 5/second burst 10 packets log prefix "[BLACKLIST4] "\n'
       '        ip saddr @blacklist4 drop',
       '        ip saddr @blacklist4 limit rate 5/second burst 10 packets log prefix "[BLACKLIST4] " drop')]),

    ('TPL syn_flood_rate4 去掉 size 65535 容量上限', CONF,
     [("    set syn_flood_rate4 {\n"
       "        type ipv4_addr;\n"
       "        flags dynamic,timeout;\n"
       "        size 65535;\n"
       "        timeout 30s;\n"
       "    }",
       "    set syn_flood_rate4 {\n"
       "        type ipv4_addr;\n"
       "        flags dynamic,timeout;\n"
       "        timeout 30s;\n"
       "    }")]),

    ('TPL spa_rate4 去掉 size 65535 容量上限', TPL,
     [("    set spa_rate4 {\n"
       "        type ipv4_addr;\n"
       "        flags dynamic,timeout;\n"
       "        size 65535;\n"
       "        timeout 60s;\n"
       "    }",
       "    set spa_rate4 {\n"
       "        type ipv4_addr;\n"
       "        flags dynamic,timeout;\n"
       "        timeout 60s;\n"
       "    }")]),

    ('TPL SPA 规则全局总上限挪到逐源限速之前', TPL,
     [("_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '\n"
       "                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '\n"
       "                    'limit rate 30/second burst 60 packets '\n"
       "                    'accept comment \"spa-fwknop-v4\"')",
       "_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '\n"
       "                    'limit rate 30/second burst 60 packets '\n"
       "                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '\n"
       "                    'accept comment \"spa-fwknop-v4\"')")]),

    # ── 网关设备头收口 ────────────────────────────────────────────
    ('GW 设备头去掉 ASCII 校验（非 ASCII 字母数字可透传）', GW,
     [("    if (did.isascii() and 8 <= len(did) <= 64\n"
       "            and all(c.isalnum() or c in \"-_\" for c in did)):",
       "    if (8 <= len(did) <= 64\n"
       "            and all(c.isalnum() or c in \"-_\" for c in did)):")]),

    ('GW 设备头不做字符集/长度收口直接回原始 Cookie', GW,
     [("    if (did.isascii() and 8 <= len(did) <= 64\n"
       "            and all(c.isalnum() or c in \"-_\" for c in did)):\n"
       "        return did\n"
       "    return \"\"",
       "    return did")]),

    ('GW LAN 免认证响应头改用未收口的原始 Cookie', GW,
     [('                "X-Auth-Device": _sanitized_device_cookie(),',
       '                "X-Auth-Device": request.cookies.get(COOKIE_DEVICE, ""),')]),
]


def run_test():
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    try:
        r = subprocess.run([PYTHON, TEST], capture_output=True, text=True,
                           cwd=ROOT, timeout=180, env=env)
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
        print('本批安全加固变异验证')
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
                    print('      %s' % first[:160])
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
