#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真机沙箱验证 dns_config.py 的写盘路径 —— 只读真机配置，绝不写它。

做法：
  1. 把真机 /etc/config/dhcp 复制到 /tmp/dnssbx/dhcp；
  2. 所有 uci 调用强制加 `-c /tmp/dnssbx`（uci 把该目录当配置根，文件名必须叫 dhcp）；
  3. 备份目录、写锁指向沙箱；dnsmasq 重载替换成空操作（不动真机服务）；
  4. 跑完校验：真机 /etc/config/dhcp 的 md5 未变、真机 uci 无未提交 delta、
     dnsmasq 进程没被重启。
"""
import hashlib
import os
import shutil
import subprocess
import sys

SBX = '/tmp/dnssbx'
REAL = '/etc/config/dhcp'
BACKEND = os.environ.get('NWB_BACKEND', '/opt/nftables-web-v2/backend')
sys.path.insert(0, BACKEND)

OK = True


def chk(name, cond, extra=''):
    global OK
    OK = OK and bool(cond)
    print(('[PASS] ' if cond else '[FAIL] ') + name + ((' | ' + str(extra)) if extra else ''))


def md5(path):
    with open(path, 'rb') as f:
        return hashlib.md5(f.read()).hexdigest()


def uci(args, cfg=None):
    cmd = ['uci'] + (['-c', cfg] if cfg else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def pid_of(name):
    r = subprocess.run(['pidof', name], capture_output=True, text=True, timeout=10)
    return r.stdout.strip()


real_md5_before = md5(REAL)
dnsmasq_before = pid_of('dnsmasq')

shutil.rmtree(SBX, ignore_errors=True)
os.makedirs(SBX)
shutil.copy2(REAL, os.path.join(SBX, 'dhcp'))
os.chmod(os.path.join(SBX, 'dhcp'), 0o600)

import dhcp_hosts
import dns_config

_orig_run_uci = dhcp_hosts._run_uci
dhcp_hosts._run_uci = lambda args, config_dir=None: _orig_run_uci(args, config_dir=SBX)
dhcp_hosts.DHCP_CONFIG_PATH = os.path.join(SBX, 'dhcp')
dhcp_hosts.BACKUP_DIR = os.path.join(SBX, 'backups')
os.makedirs(dhcp_hosts.BACKUP_DIR, exist_ok=True)
dhcp_hosts.reload_dnsmasq = lambda: {'ok': True, 'message': 'sandbox：未重载 dnsmasq'}


def sbx_text():
    with open(os.path.join(SBX, 'dhcp'), encoding='utf-8', errors='replace') as f:
        return f.read()


# ---- 1. 读路径：真 uci 上能不能读出 DNS 面板视图 ----
cfg = dns_config.get_dns_config()
chk('get_dns_config() 在真 uci 上成功', isinstance(cfg, dict) and cfg.get('uci_available') is True,
    'uci_available=%s' % cfg.get('uci_available'))

# ---- 2. 预置「用户手写」条目，验证不被误删 ----
uci(['set', 'dhcp.@dnsmasq[0].noresolv=1'], SBX)
uci(['add_list', 'dhcp.@dnsmasq[0].server=/corp.lan/10.0.0.1'], SBX)
uci(['add_list', 'dhcp.@dnsmasq[0].address=/manual.lan/10.1.1.1'], SBX)
uci(['add_list', 'dhcp.lan.dhcp_option=3,192.168.100.1'], SBX)
uci(['commit', 'dhcp'], SBX)
t = sbx_text()
chk('预置条目写入沙箱', '/corp.lan/10.0.0.1' in t and '/manual.lan/10.1.1.1' in t and '3,192.168.100.1' in t)

# ---- 3. 上游 DNS：custom 写入，且不动条件转发 ----
dns_config.set_upstream_dns('custom', ['223.5.5.5', '119.29.29.29'])
t = sbx_text()
chk('custom 写入上游 DNS', '223.5.5.5' in t and '119.29.29.29' in t)
chk("custom 置 noresolv '1'", "noresolv '1'" in t)
chk('条件转发 /corp.lan/10.0.0.1 未被误删', '/corp.lan/10.0.0.1' in t)

# ---- 4. 切回 wan：清普通上游、保留条件转发 ----
dns_config.set_upstream_dns('wan')
t = sbx_text()
chk('wan 模式清掉普通上游', '223.5.5.5' not in t and '119.29.29.29' not in t)
chk("wan 模式 noresolv '0'", "noresolv '0'" in t)
chk('wan 模式仍保留条件转发', '/corp.lan/10.0.0.1' in t)

# ---- 5. 本地解析：拒改手工域名；托管域名可增可删 ----
try:
    dns_config.add_custom_local_domain('manual.lan', '10.2.2.2')
    chk('手工配置的 manual.lan 被拒绝修改', False, '居然写成功了')
except dhcp_hosts.DhcpWriteError as e:
    chk('手工配置的 manual.lan 被拒绝修改', True, str(e)[:50])

dns_config.add_custom_local_domain('t.lan', '192.168.100.88')
t = sbx_text()
chk('新增托管本地解析 t.lan', '/t.lan/192.168.100.88' in t)
chk('托管标记 nftweb_custom_domains 写入', 'nftweb_custom_domains' in t)
chk('手工 list address 未被动过', '/manual.lan/10.1.1.1' in t)

dns_config.delete_custom_local_domain('t.lan')
t = sbx_text()
chk('删除托管本地解析 t.lan', '/t.lan/192.168.100.88' not in t)
chk('删除后手工 address 仍在', '/manual.lan/10.1.1.1' in t)

# ---- 6. DHCP Option 6：写入并保留其它 dhcp_option ----
dns_config.set_dhcp_dns(['192.168.100.193', '223.5.5.5'])
t = sbx_text()
chk('写入 Option 6', '6,192.168.100.193,223.5.5.5' in t)
chk('保留其它 dhcp_option（3,...）', '3,192.168.100.1' in t)

# ---- 7. 失败路径：空上游必须被拒，且配置不变 ----
m1 = md5(os.path.join(SBX, 'dhcp'))
try:
    dns_config.set_upstream_dns('custom', [])
    chk('custom 空上游被拒绝', False, '居然写成功了')
except dhcp_hosts.DhcpWriteError as e:
    chk('custom 空上游被拒绝', True, str(e)[:50])
chk('失败后沙箱配置未变', md5(os.path.join(SBX, 'dhcp')) == m1)

# ---- 8. 真机必须毫发无损 ----
chk('真机 /etc/config/dhcp 未被改动', md5(REAL) == real_md5_before,
    '%s -> %s' % (real_md5_before[:8], md5(REAL)[:8]))
rc, out = uci(['changes', 'dhcp'])
chk('真机 uci 无未提交 delta', rc == 0 and not out.strip(), out.strip()[:120])
chk('dnsmasq 未被重启', pid_of('dnsmasq') == dnsmasq_before,
    '%s -> %s' % (dnsmasq_before, pid_of('dnsmasq')))

shutil.rmtree(SBX, ignore_errors=True)
print('RESULT=' + ('PASS' if OK else 'FAIL'))
sys.exit(0 if OK else 1)
