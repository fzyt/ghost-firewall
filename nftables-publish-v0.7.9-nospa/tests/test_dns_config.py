#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""路由器 DNS 综合配置与防绕过策略的行为级判据（沙箱内跑，绝不碰真机）。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_dns_config.py
"""
import importlib.util as ilu
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, 'backend')

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    print(('  [PASS] ' if ok else '  [FAIL] ') + name +
          (('  — %s' % detail) if detail else ''))


def sec(title):
    print('\n=== %s ===' % title)


# ── 沙箱准备 ──────────────────────────────────────────────────
SANDBOX = tempfile.mkdtemp(prefix='dns-config-test-')
CFG_DIR = os.path.join(SANDBOX, 'etc', 'config')
CFG = os.path.join(CFG_DIR, 'dhcp')
BACKUP_DIR = os.path.join(SANDBOX, 'backup')
BIN_DIR = os.path.join(SANDBOX, 'bin')
INITD = os.path.join(SANDBOX, 'init.d')
DNSMASQ_INIT = os.path.join(INITD, 'dnsmasq')
WAN_RESOLV = os.path.join(SANDBOX, 'resolv.conf.auto')

for _d in (CFG_DIR, BACKUP_DIR, BIN_DIR, INITD):
    os.makedirs(_d, mode=0o700)

shutil.copy2(os.path.join(HERE, 'fixtures', 'fake_uci.py'),
             os.path.join(BIN_DIR, 'uci'))
os.chmod(os.path.join(BIN_DIR, 'uci'), 0o755)

with open(DNSMASQ_INIT, 'w', encoding='utf-8') as f:
    f.write('#!/bin/sh\nexit ${FAKE_DNSMASQ_RC:-0}\n')
os.chmod(DNSMASQ_INIT, 0o755)

with open(WAN_RESOLV, 'w', encoding='utf-8') as f:
    f.write('# Interface wan\nnameserver 202.96.128.86\nnameserver 202.96.134.133\n')

os.environ['FAKE_UCI_DIR'] = CFG_DIR
os.environ['FAKE_UCI_DELTA'] = os.path.join(SANDBOX, 'uci_delta.json')
os.environ['PATH'] = BIN_DIR + os.pathsep + os.environ.get('PATH', '')
os.environ.pop('FAKE_UCI_FAIL_COMMIT', None)
os.environ.pop('FAKE_UCI_CORRUPT_COMMIT', None)
os.environ.pop('FAKE_DNSMASQ_RC', None)

sys.path.insert(0, BACKEND)
import dhcp_hosts  # noqa: E402
import dns_config  # noqa: E402

dhcp_hosts.DHCP_CONFIG_PATH = CFG
dhcp_hosts.BACKUP_DIR = BACKUP_DIR
dhcp_hosts.DNSMASQ_INIT = DNSMASQ_INIT
dns_config.WAN_RESOLV_CANDIDATES = (WAN_RESOLV,)

BASE_DHCP = """\
config dnsmasq
\toption domainneeded '1'
\toption localise_queries '1'
\toption rebind_protection '1'
\toption local '/lan/'
\toption domain 'lan'
\toption resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'
\toption nftweb_local_domain 'gw.example.com'
\tlist address '/gw.example.com/192.168.100.1'
\tlist address '/manual.lan/192.168.100.50'
\tlist server '/corp.internal/10.0.0.53'

config dhcp 'lan'
\toption interface 'lan'
\toption start '100'
\toption limit '150'
\toption leasetime '12h'
\tlist dhcp_option '3,192.168.100.1'
"""


def reset_dhcp(content=BASE_DHCP):
    with open(CFG, 'w', encoding='utf-8') as f:
        f.write(content)
    os.chmod(CFG, 0o600)
    if os.path.exists(os.environ['FAKE_UCI_DELTA']):
        os.unlink(os.environ['FAKE_UCI_DELTA'])
    for name in os.listdir(BACKUP_DIR):
        p = os.path.join(BACKUP_DIR, name)
        if os.path.isfile(p) and not name.endswith('.lock'):
            os.unlink(p)


def read_dhcp():
    with open(CFG, 'r', encoding='utf-8') as f:
        return f.read()


# ══════════════════════════════════════════════════════════════
sec('1. 只读总览与 WAN resolv 解析')
# ══════════════════════════════════════════════════════════════
reset_dhcp()
info = dns_config.get_dns_config()
check('uci_available 为 True', info['uci_available'] is True)
check('默认上游模式为 wan', info['upstream']['mode'] == 'wan')
check('读出 WAN 自动 DNS',
      info['upstream']['wan_servers'] == ['202.96.128.86', '202.96.134.133'],
      str(info['upstream']['wan_servers']))
check('保留并识别出域名条件转发',
      info['upstream']['conditional_servers'] == ['/corp.internal/10.0.0.53'])
check('识别出证书自动维护本地解析',
      info['local_domains']['auto'] and info['local_domains']['auto']['domain'] == 'gw.example.com')
check('手工本地解析标记 managed=False',
      len(info['local_domains']['custom']) == 1
      and info['local_domains']['custom'][0]['domain'] == 'manual.lan'
      and info['local_domains']['custom'][0]['managed'] is False)
check('DHCP Option 6 初始为空且计数其他 option=1',
      info['dhcp_dns']['servers'] == [] and info['dhcp_dns']['other_options_count'] == 1)
check('内置常用预设不为空', len(info['presets']) >= 4)


# ══════════════════════════════════════════════════════════════
sec('2. 上游 DNS 写入、条件转发保留、切回与校验')
# ══════════════════════════════════════════════════════════════
reset_dhcp()
res = dns_config.set_upstream_dns('custom', ['223.5.5.5', '192.168.100.218#5353', '2400:3200::1'])
check('custom 模式写入成功且 reload.ok=True',
      res['mode'] == 'custom' and res['reload']['ok'] is True)
txt = read_dhcp()
check('写入 noresolv=1', "option noresolv '1'" in txt)
check('写入 IPv4 / IP#port / IPv6 上游',
      "list server '223.5.5.5'" in txt
      and "list server '192.168.100.218#5353'" in txt
      and "list server '2400:3200::1'" in txt)
check('保留了用户原有的域名条件转发',
      "list server '/corp.internal/10.0.0.53'" in txt)
check('写前产生了备份文件',
      any(n.startswith('dhcp.') and 'dns-upstream' in n for n in os.listdir(BACKUP_DIR)))

after = dns_config.get_dns_config()
check('重新读取上游模式为 custom', after['upstream']['mode'] == 'custom')
check('重新读取上游列表一致',
      after['upstream']['servers'] == ['223.5.5.5', '192.168.100.218#5353', '2400:3200::1'])

# 切回 WAN 模式
res_wan = dns_config.set_upstream_dns('wan', [])
check('切回 wan 模式成功', res_wan['mode'] == 'wan' and res_wan['reload']['ok'] is True)
txt_wan = read_dhcp()
check('切回 wan 后 noresolv=0', "option noresolv '0'" in txt_wan)
check('切回 wan 后普通上游已清除', '223.5.5.5' not in txt_wan)
check('切回 wan 后仍保留用户域名条件转发',
      "list server '/corp.internal/10.0.0.53'" in txt_wan)

# 校验拦截
for bad_desc, fn in [
    ('非法模式被拒', lambda: dns_config.set_upstream_dns('invalid', ['1.1.1.1'])),
    ('custom 空列表被拒', lambda: dns_config.set_upstream_dns('custom', [])),
    ('带斜杠条件转发注入被拒', lambda: dns_config.set_upstream_dns('custom', ['/evil.com/1.2.3.4'])),
    ('非法端口被拒', lambda: dns_config.set_upstream_dns('custom', ['1.1.1.1#99999'])),
    ('非法 IP 被拒', lambda: dns_config.set_upstream_dns('custom', ['not-an-ip'])),
    ('超过上限数量被拒', lambda: dns_config.set_upstream_dns('custom', [f'1.1.1.{i}' for i in range(1, 12)])),
]:
    raised = False
    try:
        fn()
    except dhcp_hosts.DhcpWriteError:
        raised = True
    check(bad_desc, raised)

# 回滚验证（commit 写坏文件）
reset_dhcp()
orig_before = read_dhcp()
os.environ['FAKE_UCI_CORRUPT_COMMIT'] = '1'
try:
    rolled_err = None
    try:
        dns_config.set_upstream_dns('custom', ['223.5.5.5'])
    except dhcp_hosts.DhcpWriteError as e:
        rolled_err = e
    check('commit 写坏时抛错并回滚', rolled_err is not None and rolled_err.rolled_back is True)
    check('回滚后磁盘内容与写前逐字节一致', read_dhcp() == orig_before)
finally:
    os.environ.pop('FAKE_UCI_CORRUPT_COMMIT', None)

# 重载失败不伪装成成功
reset_dhcp()
os.environ['FAKE_DNSMASQ_RC'] = '1'
try:
    r_fail = dns_config.set_upstream_dns('custom', ['223.5.5.5'])
    check('dnsmasq 重载失败时 reload.ok=False', r_fail['reload']['ok'] is False)
finally:
    os.environ.pop('FAKE_DNSMASQ_RC', None)


# ══════════════════════════════════════════════════════════════
sec('3. 自定义本地域名解析（增删 + 保护自动与手工条目）')
# ══════════════════════════════════════════════════════════════
reset_dhcp()
r_add = dns_config.add_custom_local_domain('NAS.Home.', '192.168.100.10')
check('新增托管本地解析成功且域名归一化',
      r_add['domain'] == 'nas.home' and r_add['ip'] == '192.168.100.10' and r_add['reload']['ok'])
check('磁盘写入 /nas.home/192.168.100.10 且打托管标记',
      "list address '/nas.home/192.168.100.10'" in read_dhcp()
      and "list nftweb_custom_domains 'nas.home'" in read_dhcp())

# 支持 IPv6
r_v6 = dns_config.add_custom_local_domain('ipv6.home', 'fd00::10')
check('新增 IPv6 本地解析成功', r_v6['ip'] == 'fd00::10')

# 更新已有托管域名
r_upd = dns_config.add_custom_local_domain('nas.home', '192.168.100.11')
txt_upd = read_dhcp()
check('更新托管域名后旧 IP 已替换',
      '/nas.home/192.168.100.11' in txt_upd and '/nas.home/192.168.100.10' not in txt_upd)

# 保护证书自动维护条目 & 手工条目
err_auto_add = ''
try:
    dns_config.add_custom_local_domain('gw.example.com', '1.2.3.4')
except dhcp_hosts.DhcpWriteError as e:
    err_auto_add = str(e)
check('禁止覆盖证书自动维护域名（并明确提示自动维护）', '自动维护' in err_auto_add, err_auto_add)

for desc, fn in [
    ('禁止覆盖手工配置的本地解析', lambda: dns_config.add_custom_local_domain('manual.lan', '1.2.3.4')),
    ('禁止删除证书自动维护域名', lambda: dns_config.delete_custom_local_domain('gw.example.com')),
    ('禁止删除手工配置的本地解析', lambda: dns_config.delete_custom_local_domain('manual.lan')),
    ('禁止非法域名', lambda: dns_config.add_custom_local_domain('bad/domain', '1.2.3.4')),
    ('禁止无点单段域名', lambda: dns_config.add_custom_local_domain('localhost', '1.2.3.4')),
    ('禁止非法 IP', lambda: dns_config.add_custom_local_domain('ok.lan', '999.1.1.1')),
]:
    raised = False
    try:
        fn()
    except dhcp_hosts.DhcpWriteError:
        raised = True
    check(desc, raised)

# 正常删除托管条目
r_del = dns_config.delete_custom_local_domain('nas.home')
txt_del = read_dhcp()
check('删除托管条目成功且清除标记',
      r_del['domain'] == 'nas.home'
      and '/nas.home/' not in txt_del
      and "list nftweb_custom_domains 'nas.home'" not in txt_del)
check('删除托管条目不影响自动条目和手工条目',
      '/gw.example.com/192.168.100.1' in txt_del
      and '/manual.lan/192.168.100.50' in txt_del)


# ══════════════════════════════════════════════════════════════
sec('4. DHCP 下发 DNS（Option 6）读写与保护')
# ══════════════════════════════════════════════════════════════
reset_dhcp()
r_opt6 = dns_config.set_dhcp_dns(['192.168.100.218', '192.168.100.1'])
txt_opt6 = read_dhcp()
check('写入 Option 6 成功',
      r_opt6['servers'] == ['192.168.100.218', '192.168.100.1']
      and "list dhcp_option '6,192.168.100.218,192.168.100.1'" in txt_opt6)
check('保留了 dhcp.lan 原有的 Option 3',
      "list dhcp_option '3,192.168.100.1'" in txt_opt6)
check('只读总览读出 Option 6',
      dns_config.get_dns_config()['dhcp_dns']['servers'] == ['192.168.100.218', '192.168.100.1'])

# 清空恢复默认
r_opt6_clr = dns_config.set_dhcp_dns([])
txt_clr = read_dhcp()
check('清空 Option 6 成功且保留 Option 3',
      r_opt6_clr['servers'] == []
      and '6,192.168.100.218' not in txt_clr
      and "list dhcp_option '3,192.168.100.1'" in txt_clr)

for desc, fn in [
    ('Option 6 拒绝 IPv6', lambda: dns_config.set_dhcp_dns(['2400:3200::1'])),
    ('Option 6 拒绝非法 IP', lambda: dns_config.set_dhcp_dns(['abc'])),
    ('Option 6 拒绝超过 4 个', lambda: dns_config.set_dhcp_dns(['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4', '5.5.5.5'])),
]:
    raised = False
    try:
        fn()
    except dhcp_hosts.DhcpWriteError:
        raised = True
    check(desc, raised)


# ══════════════════════════════════════════════════════════════
sec('5. 真实 UDP DNS 解析测试（本地回环假 DNS 服务器）')
# ══════════════════════════════════════════════════════════════
def _start_fake_dns_server(answer_ip='93.184.216.34', rcode=0):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(('127.0.0.1', 0))
    port = srv.getsockname()[1]
    srv.settimeout(3.0)

    def _serve():
        try:
            data, addr = srv.recvfrom(4096)
            txid = struct.unpack('!H', data[:2])[0]
            # 提取 question 段
            q_end = dns_config._skip_dns_name(data, 12) + 4
            question = data[12:q_end]
            if rcode == 0 and answer_ip:
                flags = 0x8180
                hdr = struct.pack('!HHHHHH', txid, flags, 1, 1, 0, 0)
                ans = struct.pack('!HHHIH', 0xC00C, 1, 1, 60, 4) + socket.inet_aton(answer_ip)
                srv.sendto(hdr + question + ans, addr)
            else:
                flags = 0x8180 | (rcode & 0x0F)
                hdr = struct.pack('!HHHHHH', txid, flags, 1, 0, 0, 0)
                srv.sendto(hdr + question, addr)
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, t


port_ok, t1 = _start_fake_dns_server('192.168.100.88', rcode=0)
r_dns_ok = dns_config.test_dns_resolution('demo.example.com', f'127.0.0.1#{port_ok}')
t1.join(timeout=2)
check('UDP DNS 解析成功返回正确 A 记录',
      r_dns_ok['ok'] is True and r_dns_ok['answers'] == ['192.168.100.88'] and r_dns_ok['rcode'] == 'NOERROR',
      str(r_dns_ok))

port_nx, t2 = _start_fake_dns_server('', rcode=3)
r_dns_nx = dns_config.test_dns_resolution('nope.example.com', f'127.0.0.1#{port_nx}')
t2.join(timeout=2)
check('UDP DNS NXDOMAIN 正确识别为失败',
      r_dns_nx['ok'] is False and r_dns_nx['rcode'] == 'NXDOMAIN',
      str(r_dns_nx))

r_dns_bad = dns_config.test_dns_resolution('bad/domain', '127.0.0.1#53')
check('非法测试域名直接拦截', r_dns_bad['ok'] is False)


# ══════════════════════════════════════════════════════════════
sec('6. nftables 防绕过/透明劫持规则 + Flask API 路由鉴权与全链路')
# ══════════════════════════════════════════════════════════════
APP_TD = tempfile.mkdtemp(prefix='dns-app-test-')
APP_CFG = os.path.join(APP_TD, 'config.json')
APP_PWD = os.path.join(APP_TD, 'password')
APP_SEC = os.path.join(APP_TD, 'secret')
for _p in (APP_PWD, APP_SEC):
    with open(_p, 'w', encoding='utf-8') as _f:
        _f.write('x')
with open(APP_CFG, 'w', encoding='utf-8') as _f:
    _f.write('{"lan_subnet4": "192.168.100.0/24", "access_mode": "lan"}')

os.environ.update({
    'AUTH_CONFIG_PATH': APP_CFG,
    'AUTH_PASSWORD_FILE': APP_PWD,
    'AUTH_SECRET_FILE': APP_SEC,
    'AUTH_RATELIMIT_FILE': os.path.join(APP_TD, 'ratelimit.json'),
    'AUTH_AUDIT_LOG': os.path.join(APP_TD, 'audit.log'),
    'AUTH_API_PORT': '18449',
})

_spec = ilu.spec_from_file_location('_nftapp_dns', os.path.join(BACKEND, 'app.py'))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG


def strip_comments(text):
    return '\n'.join(l for l in text.splitlines() if not l.lstrip().startswith('#'))


def build_with(patch):
    cfg = dict(panel.DEFAULT_CONFIG)
    cfg.update({
        'lan_subnet4': '192.168.100.0/24',
        'router_ip4': '192.168.100.1',
        'router_ip6': 'fe80::1',
        'reverse_proxy': {'rules': []},
    })
    cfg.update(patch)
    return strip_comments(panel.build_rules(cfg))


r_off = build_with({'dns_hijack_mode': 'off'})
check('hijack_mode=off 时无劫持/拦截规则',
      'DNS-HIJACK-' not in r_off)
check('DHCPv6 全局不再宽放 {546,547}',
      'udp dport {546,547}' not in r_off)
check('DHCPv6 WAN 口仅允许 fe80::/10 到 UDP 546',
      'iifname $WAN_IF ip6 saddr fe80::/10 udp dport 546' in r_off)
check('DHCPv6 LAN 口仅保留服务端 547（不含 546）',
      'udp dport {67,68,547} accept' in r_off)

r_drop = build_with({'dns_hijack_mode': 'drop'})
check('hijack_mode=drop 生成 IPv4 UDP/TCP 53 拦截',
      'DNS-HIJACK-DROP-UDP4' in r_drop and 'DNS-HIJACK-DROP-TCP4' in r_drop)
check('hijack_mode=drop 生成 IPv6 UDP/TCP 53 拦截',
      'DNS-HIJACK-DROP-UDP6' in r_drop and 'DNS-HIJACK-DROP-TCP6' in r_drop)

r_redir_self = build_with({'dns_hijack_mode': 'redirect', 'dns_hijack_target': ''})
check('hijack_mode=redirect(本机) 生成 prerouting DNAT 到 $ROUTER_IP4:53',
      'dnat to $ROUTER_IP4:53' in r_redir_self and 'DNS-HIJACK-DNAT-UDP' in r_redir_self and 'DNS-HIJACK-DNAT-TCP' in r_redir_self)

r_redir_lan = build_with({'dns_hijack_mode': 'redirect', 'dns_hijack_target': '192.168.100.218'})
check('hijack_mode=redirect(内网DNS) 包含 ip saddr != target 防死循环',
      'ip saddr != 192.168.100.218 ip daddr != 192.168.100.218 udp dport 53 dnat to 192.168.100.218:53' in r_redir_lan
      and 'ip saddr != 192.168.100.218 ip daddr != 192.168.100.218 tcp dport 53 dnat to 192.168.100.218:53' in r_redir_lan)
check('hijack_mode=redirect(内网DNS) 生成 LAN→LAN forward 放行',
      'DNS-HIJACK-FWD-UDP' in r_redir_lan and 'DNS-HIJACK-FWD-TCP' in r_redir_lan)

# 配置校验
errs_bad_mode = panel.validate_config({**panel.DEFAULT_CONFIG, 'dns_hijack_mode': 'hack'})
errs_bad_tgt = panel.validate_config({**panel.DEFAULT_CONFIG, 'dns_hijack_target': 'not-an-ip'})
errs_ok = panel.validate_config({**panel.DEFAULT_CONFIG, 'dns_hijack_mode': 'redirect', 'dns_hijack_target': '192.168.100.218'})
check('validate_config 拒绝非法 dns_hijack_mode', any('dns_hijack_mode' in e for e in errs_bad_mode))
check('validate_config 拒绝非法 dns_hijack_target', any('dns_hijack_target' in e for e in errs_bad_tgt))
check('validate_config 放行合法 redirect 配置', not any('dns_hijack' in e for e in errs_ok))

# HTTP API 鉴权 + 全链路（模拟 LAN 客户端 192.168.100.2 访问面板）
reset_dhcp()
client = panel.app.test_client()
LAN_ENV = {'REMOTE_ADDR': '192.168.100.2', 'wsgi.url_scheme': 'https'}
LAN_HDR = {'Origin': 'https://192.168.100.1:5443', 'Host': '192.168.100.1:5443'}
for method, path, payload in [
    ('GET', '/api/dns/config', None),
    ('POST', '/api/dns/upstream', {'mode': 'wan'}),
    ('POST', '/api/dns/local-domains', {'domain': 'a.lan', 'ip': '192.168.100.9'}),
    ('DELETE', '/api/dns/local-domains/a.lan', None),
    ('POST', '/api/dns/dhcp-dns', {'servers': []}),
    ('POST', '/api/dns/test', {'domain': 'example.com'}),
]:
    resp = client.open(path, method=method, json=payload, headers=LAN_HDR, environ_base=LAN_ENV)
    check(f'未登录调用 {method} {path} 返回 401', resp.status_code == 401, f'status={resp.status_code}')

# 登录态全链路
with client.session_transaction(base_url='https://192.168.100.1:5443') as sess:
    sess['authenticated'] = True
    sess['username'] = 'admin'
    sess['auth_epoch'] = panel._current_token_epoch()
    sess['last_active'] = __import__('time').time()

r_get = client.get('/api/dns/config', headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 GET /api/dns/config 返回 200',
      r_get.status_code == 200 and r_get.get_json()['success'] is True, f'status={r_get.status_code}')

r_up = client.post('/api/dns/upstream', json={'mode': 'custom', 'servers': ['223.5.5.5']},
                   headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 POST /api/dns/upstream 返回 200',
      r_up.status_code == 200 and r_up.get_json()['data']['mode'] == 'custom', f'status={r_up.status_code}')

r_up_bad = client.post('/api/dns/upstream', json={'mode': 'custom', 'servers': []},
                       headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 POST /api/dns/upstream 空列表返回 400 + DNS_WRITE_FAILED',
      r_up_bad.status_code == 400 and r_up_bad.get_json().get('code') == 'DNS_WRITE_FAILED',
      f'status={r_up_bad.status_code}')

r_ld = client.post('/api/dns/local-domains', json={'domain': 'pve.home', 'ip': '192.168.100.20'},
                   headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 POST /api/dns/local-domains 返回 200',
      r_ld.status_code == 200 and r_ld.get_json()['data']['domain'] == 'pve.home', f'status={r_ld.status_code}')

r_ld_del = client.delete('/api/dns/local-domains/pve.home', headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 DELETE /api/dns/local-domains/pve.home 返回 200',
      r_ld_del.status_code == 200 and r_ld_del.get_json()['success'] is True, f'status={r_ld_del.status_code}')

r_dh = client.post('/api/dns/dhcp-dns', json={'servers': ['192.168.100.218']},
                   headers=LAN_HDR, environ_base=LAN_ENV)
check('登录后 POST /api/dns/dhcp-dns 返回 200',
      r_dh.status_code == 200 and r_dh.get_json()['data']['servers'] == ['192.168.100.218'], f'status={r_dh.status_code}')

port_api, t_api = _start_fake_dns_server('10.20.30.40', rcode=0)
r_tst = client.post('/api/dns/test', json={'domain': 'api.test.local', 'server': f'127.0.0.1#{port_api}'},
                    headers=LAN_HDR, environ_base=LAN_ENV)
t_api.join(timeout=2)
check('登录后 POST /api/dns/test 返回真实解析结果',
      r_tst.status_code == 200 and r_tst.get_json()['data']['answers'] == ['10.20.30.40'], f'status={r_tst.status_code}')

shutil.rmtree(SANDBOX, ignore_errors=True)
shutil.rmtree(APP_TD, ignore_errors=True)

print(f'\n合计: ✅ {len(PASS)}   ❌ {len(FAIL)}')
sys.exit(0 if not FAIL else 1)
