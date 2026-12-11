#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DNS 综合配置与防绕过策略的变异验证。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/mutation_check_dns_config.py
"""
import atexit
import hashlib
import os
import py_compile
import signal
import subprocess
import sys
import tempfile

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {
    'dns': os.path.join(ROOT, 'backend', 'dns_config.py'),
    'app': os.path.join(ROOT, 'backend', 'app.py'),
}
TEST = os.path.join(ROOT, 'tests', 'test_dns_config.py')

ORIG = {k: open(v, encoding='utf-8').read() for k, v in FILES.items()}
ORIG_SHA = {k: hashlib.sha256(s.encode('utf-8')).hexdigest()
            for k, s in ORIG.items()}

MUTATIONS = [
    ('DNS-1 写上游时误删用户域名条件转发', 'dns',
     [('        plain_current = [s for s in current_servers if not _is_conditional_server(s)]',
       '        plain_current = list(current_servers)')]),

    ('DNS-2 custom 模式允许空上游（会导致整机断解析）', 'dns',
     [("        if not clean_servers:\n"
       "            raise dhcp_hosts.DhcpWriteError('自定义上游模式至少需要填写 1 个有效的 DNS 服务器')",
       "        pass")]),

    ('DNS-3 custom 模式不设 noresolv=1', 'dns',
     [("                rc, out = dhcp_hosts._run_uci(['set', 'dhcp.%s.noresolv=1' % section])",
       "                rc, out = 0, ''")]),

    ('DNS-4 切回 wan 模式不恢复 noresolv=0', 'dns',
     [("                rc, out = dhcp_hosts._run_uci(['set', 'dhcp.%s.noresolv=0' % section])",
       "                rc, out = 0, ''")]),

    ('DNS-5 允许覆盖证书自动维护的本地解析', 'dns',
     [("        if auto_marker and norm_domain == auto_marker:\n"
       "            raise dhcp_hosts.DhcpWriteError(\n"
       "                '域名「%s」由反代证书自动维护，请勿在此重复添加' % norm_domain\n"
       "            )",
       "        pass")]),

    ('DNS-6 允许覆盖用户手工写的本地解析', 'dns',
     [("        if existing_for_domain and norm_domain not in managed:\n"
       "            raise dhcp_hosts.DhcpWriteError(\n"
       "                '域名「%s」已在 /etc/config/dhcp 中手工配置，为防误覆盖已拒绝修改'\n"
       "                % norm_domain\n"
       "            )",
       "        pass")]),

    ('DNS-7 允许删除非面板托管的本地解析', 'dns',
     [("        if norm_domain not in managed_list:\n"
       "            raise dhcp_hosts.DhcpWriteError(\n"
       "                '域名「%s」不是本面板托管的自定义解析，拒绝删除' % norm_domain\n"
       "            )",
       "        pass")]),

    ('DNS-8 DHCP Option 6 写入时误删其他 dhcp_option', 'dns',
     [("        opt6_existing = [\n"
       "            o for o in current_opts\n"
       "            if o.strip() and o.strip().split(',', 1)[0].strip() == '6'\n"
       "        ]",
       "        opt6_existing = list(current_opts)")]),

    ('DNS-9 DHCP Option 6 允许 IPv6 地址', 'dns',
     [("        ok, norm_ip = _validate_ipv4(item)",
       "        ok, norm_ip = _validate_ip_any(item)")]),

    ('DNS-10 写上游 DNS 前不备份', 'dns',
     [("        backup = dhcp_hosts._make_backup('dns-upstream')",
       "        backup = os.path.join(dhcp_hosts.BACKUP_DIR, 'never.bak')")]),

    ('DNS-11 commit 写坏时不回滚备份', 'dns',
     [("        rolled = dhcp_hosts._restore(backup)",
       "        rolled = True")]),

    ('DNS-12 写上游 DNS 后不重载 dnsmasq', 'dns',
     [("        _commit_and_verify(backup)\n"
       "        reload_result = dhcp_hosts.reload_dnsmasq()\n\n"
       "    return {\n"
       "        'mode': mode,",
       "        _commit_and_verify(backup)\n"
       "        reload_result = {'ok': True, 'message': 'skipped'}\n\n"
       "    return {\n"
       "        'mode': mode,")]),

    ('DNS-13 DNAT 劫持到内网 DNS 时去掉 ip saddr != target 防死循环', 'app',
     [('                f"        iifname $LAN_IF ip saddr != {hijack_target} ip daddr != {hijack_target} "',
       '                f"        iifname $LAN_IF ip daddr != {hijack_target} "')]),

    ('DNS-14 drop 模式漏掉 TCP 53 拦截', 'app',
     [('            "        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv4 tcp dport 53 "\n'
       '            "ip daddr != $ROUTER_IP4 drop comment \\"DNS-HIJACK-DROP-TCP4\\""',
       '            ""')]),

    ('DNS-15 /api/dns/upstream 写失败时误返 200 而不是 400', 'app',
     [("    except dhcp_hosts.DhcpWriteError as e:\n"
       "        print(f'[ERROR] 保存上游 DNS 失败: {e}', flush=True)\n"
       "        return jsonify({\n"
       "            'success': False,\n"
       "            'code': 'DNS_WRITE_FAILED',\n"
       "            'message': str(e),\n"
       "            'rolled_back': e.rolled_back,\n"
       "        }), 400",
       "    except dhcp_hosts.DhcpWriteError as e:\n"
       "        return jsonify({'success': True, 'data': {}}), 200")]),

    ('DNS-16 validate_config 放行非法 dns_hijack_mode', 'app',
     [("    if dh_mode is not None and dh_mode not in ('off', 'drop', 'redirect'):",
       "    if False:")]),
]


def restore():
    for k, path in FILES.items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(ORIG[k])


atexit.register(restore)
for _sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(_sig, lambda s, f: (restore(), sys.exit(128 + s)))


def run_test():
    r = subprocess.run([sys.executable, TEST], capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def main():
    print('=== 基准运行（未变异源码） ===')
    rc, out = run_test()
    if rc != 0:
        print('  [FAIL] 基准测试未通过:\n' + out)
        return 1
    print('  [PASS] 基准测试通过')

    caught = 0
    missed = []
    for name, fkey, pairs in MUTATIONS:
        src = ORIG[fkey]
        mut = src
        anchor_ok = True
        for old, new in pairs:
            if old not in mut:
                print(f'  [FAIL] 锚点未命中: {name}')
                anchor_ok = False
                break
            mut = mut.replace(old, new, 1)
        if not anchor_ok:
            missed.append((name, '锚点未命中'))
            continue

        # 语法预检
        with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False, encoding='utf-8') as tf:
            tf.write(mut)
            tmp_path = tf.name
        try:
            py_compile.compile(tmp_path, doraise=True)
        except py_compile.PyCompileError as e:
            print(f'  [FAIL] 变异产生语法错误: {name} — {e}')
            missed.append((name, '语法错误'))
            continue
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        try:
            with open(FILES[fkey], 'w', encoding='utf-8') as f:
                f.write(mut)
            rc, _ = run_test()
        finally:
            restore()

        if rc != 0:
            caught += 1
            print(f'  [PASS] 已捕获: {name}')
        else:
            print(f'  [FAIL] 漏网: {name}')
            missed.append((name, '漏网'))

    # 校验源码还原指纹
    for k, path in FILES.items():
        cur_sha = hashlib.sha256(open(path, encoding='utf-8').read().encode('utf-8')).hexdigest()
        if cur_sha != ORIG_SHA[k]:
            print(f'  [FAIL] 源码未还原干净: {path}')
            return 1

    print(f'\n变异捕获: {caught} / {len(MUTATIONS)}')
    if missed:
        for n, reason in missed:
            print(f'  漏网/失败: {n} ({reason})')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
