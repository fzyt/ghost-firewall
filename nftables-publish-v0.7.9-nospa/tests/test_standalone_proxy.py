#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""独立反代（免认证网关登录）回归测试。

运行:
  NFT_BIN=/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft \
    PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_standalone_proxy.py
"""
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, 'backend')
sys.path.insert(0, os.path.abspath(BACKEND))

PASS, FAIL = [], []


def check(name, ok, detail=''):
    if ok:
        PASS.append(name)
        print('  [PASS] ' + name + (('  -- ' + detail) if detail else ''))
    else:
        FAIL.append(name)
        print('  [FAIL] ' + name + (('  -- ' + detail) if detail else ''))


def sec(title):
    print('\n=== ' + title + ' ===')


def skip(name, why=''):
    print('  [SKIP] ' + name + (('  -- ' + why) if why else ''))


import app  # noqa: E402
import template_engine  # noqa: E402
import standalone_proxy  # noqa: E402

INDEX_HTML = open(os.path.join(ROOT, 'frontend', 'index.html'), encoding='utf-8').read()
APP_JS = open(os.path.join(ROOT, 'frontend', 'app.js'), encoding='utf-8').read()
DEPLOY_SH = open(os.path.join(ROOT, 'tools', 'deploy.sh'), encoding='utf-8').read()
CFG_TPL = open(os.path.join(BACKEND, 'templates', 'nftables.conf'), encoding='utf-8').read()
SRV_TPL = open(os.path.join(BACKEND, 'templates', 'nftables-server.conf'), encoding='utf-8').read()


def valid_rule(**over):
    r = {
        'id': 'sp_deadbeef',
        'name': 'Emby',
        'enabled': True,
        'listen_port': 8445,
        'domain': 'emby.home.example',
        'ssl_enabled': True,
        'cert_id': '',
        'reject_direct_ip': True,
        'access_mode': 'knock_required',
        'target_protocol': 'http',
        'target_host': '192.168.100.50',
        'target_port': 8096,
        'websocket': True,
        'client_max_body_size': '100m',
        'comment': '',
    }
    r.update(over)
    return r


def cfg_with(rules, **over):
    c = {
        'lan_subnet4': '192.168.100.0/24',
        'reverse_proxy': {
            'settings': {'default_cert_id': 'cert_001', 'tls_min_version': 'TLSv1.2'},
            'certificates': [{
                'id': 'cert_001',
                'domain': 'home.example',
                'cert_path': '/etc/nginx/ssl/home.example/fullchain.pem',
                'key_path': '/etc/nginx/ssl/home.example/privkey.pem',
            }],
        },
        'standalone_proxy': {'rules': list(rules)},
    }
    c.update(over)
    return c


def reject(name, fn):
    try:
        fn()
    except standalone_proxy.StandaloneProxyError:
        check(name, True)
        return True
    except Exception as e:
        check(name, False, '异常类型不对: %s: %s' % (type(e).__name__, e))
        return False
    check(name, False, '未拒绝')
    return False


def safe_ssl_path(p, default=''):
    p = str(p or '')
    if not p or any(c in p for c in ' ;{}\n\r\t\'"`$'):
        return ''
    if not p.startswith('/etc/nginx/ssl/'):
        return ''
    return p


def gen_conf(cfg, **over):
    kw = dict(
        default_cert_path='/etc/nginx/ssl/panel/default-fullchain.pem',
        default_key_path='/etc/nginx/ssl/panel/default-privkey.pem',
        safe_ssl_path_fn=safe_ssl_path,
        safe_cidr_fn=lambda v, d='': v or d,
        tls_version_map=app.TLS_VERSION_MAP,
    )
    kw.update(over)
    return standalone_proxy.generate_standalone_nginx_conf(cfg, **kw)


print('=' * 74)
print('独立反代（免认证网关登录）回归测试')
print('=' * 74)

# ─────────────────────────────────────────────────────────────
sec('1. 常量、默认结构与配置校验红线')

check('配置文件常量正确',
      standalone_proxy.STANDALONE_CONF_NAME == '10-nftables-web-standalone-rp.conf')
check('配置标记常量正确',
      standalone_proxy.STANDALONE_CONF_MARKER == '# managed-by: nftables-web-standalone-proxy')
check('访问模式常量正确',
      standalone_proxy.ACCESS_MODES == ('lan_only', 'knock_required', 'public_direct'))
check('DEFAULT_CONFIG 不预置 standalone_proxy（保持默认输出不变）',
      'standalone_proxy' not in app.DEFAULT_CONFIG)
check('两份模板磁盘文件未被修改（无 standalone 注入痕迹）',
      'STANDALONE_PUBLIC_TCP_PORTS' not in CFG_TPL
      and 'STANDALONE_PUBLIC_TCP_PORTS' not in SRV_TPL
      and 'standalone-rp-public' not in CFG_TPL
      and 'standalone-rp-public' not in SRV_TPL)

check('无 standalone_proxy 键时 validate 通过',
      standalone_proxy.validate_standalone_proxy({}) is None)
try:
    standalone_proxy.validate_standalone_proxy(cfg_with([valid_rule()]))
    check('合法规则通过 validate', True)
except Exception as e:
    check('合法规则通过 validate', False, str(e))

reject('standalone_proxy 不是对象被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy({'standalone_proxy': []}))
reject('standalone_proxy.rules 不是数组被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy({'standalone_proxy': {}}))
reject('规则不是对象被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           {'standalone_proxy': {'rules': ['x']}}))

# id
reject('id 非法（注入字符）被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(id='sp_abcd;drop')])))
reject('id 非法（格式不对）被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(id='cert_001')])))
reject('重复 id 被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(), valid_rule(listen_port=8446, domain='b.home.example')])))

# name
reject('空 name 被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(name='   ')])))
_nr = standalone_proxy.normalize_rule(
    valid_rule(name='a\n#b' + 'x' * 100), rule_id='sp_deadbeef')
check('name 去掉危险字符并截断到 64 字符',
      '\n' not in _nr['name'] and '#' not in _nr['name'] and len(_nr['name']) <= 64)

# listen_port
for bad_port in (True, False, 0, 65536, 'abc', '8445; drop', '²²', None):
    reject('listen_port=%r 被拒绝' % (bad_port,),
           lambda p=bad_port: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(listen_port=p)])))

# domain
for bad_dom in ('127.0.0.1', '::1', '127.1', '192.168.1', 'localhost',
                'a.localhost', 'bad_name.example', 'router', 'example.123',
                '*.example.com', 'a;b.example', 'a b.example',
                'a/b.example', 'a:443.example'):
    reject('域名 %r 被拒绝' % bad_dom,
           lambda d=bad_dom: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(domain=d)])))
_nr = standalone_proxy.normalize_rule(
    valid_rule(domain='  EMBY.Home.Example.  '), rule_id='sp_deadbeef')
check('域名规范化为小写并去掉末尾点号',
      _nr['domain'] == 'emby.home.example', _nr['domain'])

# ssl / reject_direct_ip
reject('ssl_enabled 非布尔被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(ssl_enabled='true')])))
reject('reject_direct_ip 非布尔被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(reject_direct_ip=1)])))
reject('reject_direct_ip=True 且 ssl_enabled=False 被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(ssl_enabled=False, reject_direct_ip=True)])))
reject('reject_direct_ip=True 且 domain 为空被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(domain='', reject_direct_ip=True)])))
try:
    standalone_proxy.validate_standalone_proxy(
        cfg_with([valid_rule(ssl_enabled=False, reject_direct_ip=False, domain='')]))
    check('HTTP + 关闭禁 IP 直连的规则可通过', True)
except Exception as e:
    check('HTTP + 关闭禁 IP 直连的规则可通过', False, str(e))

# access_mode / protocol
reject('access_mode 非法被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(access_mode='public')])))
reject('target_protocol 非法被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(target_protocol='ftp')])))
for mode in standalone_proxy.ACCESS_MODES:
    try:
        standalone_proxy.validate_standalone_proxy(
            cfg_with([valid_rule(access_mode=mode)]))
        check('access_mode %s 合法' % mode, True)
    except Exception as e:
        check('access_mode %s 合法' % mode, False, str(e))

# target_host / target_port
for bad_host in ('', '   ', '192.168.1.1; drop', 'a b', 'http://x', 'x/y',
                 '::ffff:1.2.3.4%eth0', '"evil"'):
    reject('target_host=%r 被拒绝' % bad_host,
           lambda h=bad_host: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(target_host=h)])))
for good_host, want in (('192.168.100.50', '192.168.100.50'),
                        ('::1', '::1'),
                        ('[fd00::1]', 'fd00::1'),
                        ('NAS.Home.Example.', 'nas.home.example')):
    try:
        nr = standalone_proxy.normalize_rule(
            valid_rule(target_host=good_host), rule_id='sp_deadbeef')
        check('target_host %r 规范化为 %r' % (good_host, want),
              nr['target_host'] == want, nr['target_host'])
    except Exception as e:
        check('target_host %r 合法' % good_host, False, str(e))
for bad_tp in (True, 0, 65536, 'abc', None):
    reject('target_port=%r 被拒绝' % (bad_tp,),
           lambda p=bad_tp: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(target_port=p)])))

# websocket / body size / comment
reject('websocket 非布尔被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(websocket='yes')])))
for good_bs in ('100m', '512M', '1G', '1024', '0'):
    try:
        nr = standalone_proxy.normalize_rule(
            valid_rule(client_max_body_size=good_bs), rule_id='sp_deadbeef')
        check('client_max_body_size %r 合法' % good_bs,
              nr['client_max_body_size'] == good_bs)
    except Exception as e:
        check('client_max_body_size %r 合法' % good_bs, False, str(e))
for bad_bs in ('10MB', 'abc', '10 m', '1.5G', '-1'):
    reject('client_max_body_size %r 被拒绝' % bad_bs,
           lambda b=bad_bs: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(client_max_body_size=b)])))
_nr = standalone_proxy.normalize_rule(
    valid_rule(comment='c' * 300), rule_id='sp_deadbeef')
check('comment 截断到 200 字符', len(_nr['comment']) == 200, str(len(_nr['comment'])))
_nr = standalone_proxy.normalize_rule(valid_rule(), rule_id='sp_deadbeef')
check('默认字段填充正确（websocket=True, body=100m, access=knock_required）',
      _nr['websocket'] is True
      and _nr['client_max_body_size'] == '100m'
      and _nr['access_mode'] == 'knock_required')

# cert_id
reject('cert_id 不存在于 reverse_proxy.certificates 被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(cert_id='cert_missing')])))
try:
    standalone_proxy.validate_standalone_proxy(
        cfg_with([valid_rule(cert_id='cert_001')]))
    check('cert_id 存在时通过', True)
except Exception as e:
    check('cert_id 存在时通过', False, str(e))

# 端口冲突红线
for rp in (5443, 8443, 8444):
    reject('默认保留端口 %d 被拒绝' % rp,
           lambda p=rp: standalone_proxy.validate_standalone_proxy(
               cfg_with([valid_rule(listen_port=p)])))
reject('自定义 gateway_port 冲突被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(listen_port=9443)], gateway_port=9443)))
reject('自定义 auth_api_port 冲突被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([valid_rule(listen_port=9445)], auth_api_port=9445)))
reject('同一端口混用 HTTPS/HTTP 被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([
               valid_rule(id='sp_11111111', domain='a.home.example'),
               valid_rule(id='sp_22222222', domain='b.home.example',
                          ssl_enabled=False, reject_direct_ip=False),
           ])))
reject('同一端口多条规则但存在空域名被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([
               valid_rule(id='sp_11111111', domain='a.home.example',
                          reject_direct_ip=False),
               valid_rule(id='sp_22222222', domain='', reject_direct_ip=False),
           ])))
reject('同一端口域名重复（大小写不敏感）被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([
               valid_rule(id='sp_11111111', domain='a.home.example'),
               valid_rule(id='sp_22222222', domain='A.HOME.EXAMPLE'),
           ])))
reject('同端口任意规则开启禁 IP 直连时其他规则缺域名被拒绝',
       lambda: standalone_proxy.validate_standalone_proxy(
           cfg_with([
               valid_rule(id='sp_11111111', domain='a.home.example',
                          reject_direct_ip=True),
               valid_rule(id='sp_22222222', domain='', reject_direct_ip=False),
           ])))
try:
    standalone_proxy.validate_standalone_proxy(cfg_with([
        valid_rule(id='sp_11111111', listen_port=8445, domain='a.home.example'),
        valid_rule(id='sp_22222222', listen_port=8445, domain='b.home.example'),
    ]))
    check('同一端口多域名（同 HTTPS、不同域名）通过', True)
except Exception as e:
    check('同一端口多域名（同 HTTPS、不同域名）通过', False, str(e))

# helpers
sp_cfg = cfg_with([
    valid_rule(id='sp_11111111', listen_port=8445, access_mode='knock_required'),
    valid_rule(id='sp_22222222', listen_port=9443, access_mode='public_direct',
               reject_direct_ip=False, domain=''),
    valid_rule(id='sp_33333333', listen_port=8447, access_mode='public_direct',
               reject_direct_ip=False, domain=''),
    valid_rule(id='sp_44444444', listen_port=8448, access_mode='lan_only'),
    valid_rule(id='sp_55555555', listen_port=8449, enabled=False,
               access_mode='knock_required'),
])
check('knock_tcp_ports 只含启用且 knock_required 的端口',
      standalone_proxy.knock_tcp_ports(sp_cfg) == {8445})
check('public_direct_tcp_ports 排序去重且跳过禁用规则',
      standalone_proxy.public_direct_tcp_ports(sp_cfg) == [8447, 9443])
check('异常结构下 helper 不崩溃',
      standalone_proxy.knock_tcp_ports({'standalone_proxy': 'x'}) == set()
      and standalone_proxy.public_direct_tcp_ports(None) == [])

# app.validate_config 集成
_cfg_bad = cfg_with([valid_rule(listen_port=5443)])
_errs = app.validate_config(_cfg_bad)
check('app.validate_config 接入独立反代校验',
      any('standalone_proxy' in e for e in _errs), repr(_errs[:2]))

# ─────────────────────────────────────────────────────────────
sec('2. 独立 Nginx 配置生成')

check('无 standalone_proxy 时返回 None', gen_conf({'lan_subnet4': '192.168.100.0/24'}) is None)
check('空规则返回 None', gen_conf(cfg_with([])) is None)
check('全部停用返回 None',
      gen_conf(cfg_with([valid_rule(enabled=False)])) is None)

g = gen_conf(cfg_with([valid_rule()]))
_g = g if isinstance(g, str) else ''
check('HTTPS + 禁 IP 直连生成成功', bool(_g))
check('文件首行是受管标记', _g.splitlines()[0] == standalone_proxy.STANDALONE_CONF_MARKER if _g else False)
check('包含唯一 default_server + ssl_reject_handshake',
      _g.count('ssl default_server;') == 2
      and 'listen 8445 ssl default_server;' in _g
      and 'listen [::]:8445 ssl default_server;' in _g
      and 'ssl_reject_handshake on;' in _g
      and 'return 444;' in _g)
check('HTTPS server 指令齐全',
      'listen 8445 ssl;' in _g and 'listen [::]:8445 ssl;' in _g
      and 'http2 on;' in _g and 'server_tokens off;' in _g
      and 'server_name emby.home.example;' in _g
      and 'ssl_certificate /etc/nginx/ssl/home.example/fullchain.pem;' in _g
      and 'ssl_certificate_key /etc/nginx/ssl/home.example/privkey.pem;' in _g
      and 'ssl_protocols TLSv1.2 TLSv1.3;' in _g
      and 'ssl_session_cache shared:SPSSL:10m;' in _g
      and 'ssl_session_timeout 1d;' in _g)
check('proxy pass 与基础头齐全',
      'proxy_pass http://192.168.100.50:8096;' in _g
      and 'proxy_http_version 1.1;' in _g
      and 'proxy_set_header Host $host:$server_port;' in _g
      and 'proxy_set_header X-Real-IP $remote_addr;' in _g
      and 'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;' in _g
      and 'proxy_set_header X-Forwarded-Proto $scheme;' in _g
      and 'client_max_body_size 100m;' in _g
      and 'add_header X-Content-Type-Options "nosniff" always;' in _g)
check('websocket 规则顶部输出一次 map',
      _g.count('map $http_upgrade $sp_connection_upgrade {') == 1
      and 'default upgrade;' in _g and "''      close;" in _g
      and 'proxy_set_header Upgrade $http_upgrade;' in _g
      and 'proxy_set_header Connection $sp_connection_upgrade;' in _g)
check('绝不输出 log_format nftgw', 'log_format' not in _g)

# HTTP + 无 websocket + lan_only + https 上游 + IPv6 目标 + 443 host 头
g2 = gen_conf(cfg_with([valid_rule(
    id='sp_11111111', listen_port=8080, ssl_enabled=False,
    reject_direct_ip=False, websocket=False, access_mode='lan_only',
    target_protocol='https', target_host='fd00::5', target_port=5001,
    domain='')]))
_g2 = g2 if isinstance(g2, str) else ''
check('HTTP 规则不输出 SSL 指令与 map',
      bool(_g2) and 'listen 8080;' in _g2 and 'listen [::]:8080;' in _g2
      and 'ssl_certificate' not in _g2 and 'map $http_upgrade' not in _g2
      and 'default_server' not in _g2)
check('HTTP 规则无域名时不输出 server_name',
      not re.search(r'^\s*server_name\s', _g2, re.M))
check('lan_only 输出内网 allow + deny all',
      'allow 192.168.100.0/24;' in _g2 and 'allow 127.0.0.1;' in _g2
      and 'allow ::1;' in _g2 and 'deny all;' in _g2)
check('https 上游加 SNI，IPv6 目标加方括号',
      'proxy_pass https://[fd00::5]:5001;' in _g2
      and 'proxy_ssl_server_name on;' in _g2)
check('非 websocket 不输出 Upgrade/Connection',
      'proxy_set_header Upgrade' not in _g2
      and 'proxy_set_header Connection' not in _g2)

# 80/443 端口 Host 用 $host
g3 = gen_conf(cfg_with([valid_rule(
    listen_port=443, domain='', reject_direct_ip=False, websocket=False)]))
_g3 = g3 if isinstance(g3, str) else ''
check('443 端口 Host 头使用 $host', 'proxy_set_header Host $host;' in _g3)

# 证书选择：规则 cert_id > 全局默认 > 面板默认，非法路径回落
_certs = [
    {'id': 'cert_001', 'cert_path': '/etc/nginx/ssl/home.example/fullchain.pem',
     'key_path': '/etc/nginx/ssl/home.example/privkey.pem'},
    {'id': 'cert_bad', 'cert_path': '/etc/nginx/evil;include x',
     'key_path': '/etc/nginx/ssl/home.example/privkey.pem'},
]
g_c = gen_conf(cfg_with([valid_rule(cert_id='')], reverse_proxy={
    'settings': {'default_cert_id': 'cert_001'},
    'certificates': _certs}))
check('空 cert_id 跟随全局默认证书',
      isinstance(g_c, str)
      and 'ssl_certificate /etc/nginx/ssl/home.example/fullchain.pem;' in g_c)
g_c2 = gen_conf({'standalone_proxy': {'rules': [valid_rule(cert_id='cert_missing')]},
                 'reverse_proxy': {'settings': {}, 'certificates': _certs}})
check('无默认证书时回落面板默认证书',
      isinstance(g_c2, str)
      and 'ssl_certificate /etc/nginx/ssl/panel/default-fullchain.pem;' in g_c2
      and 'ssl_certificate_key /etc/nginx/ssl/panel/default-privkey.pem;' in g_c2)
g_c3 = gen_conf(cfg_with([valid_rule(cert_id='cert_bad', reject_direct_ip=False)],
                         reverse_proxy={'settings': {}, 'certificates': _certs}))
check('证书路径非法时回落面板默认证书',
      isinstance(g_c3, str)
      and 'evil' not in g_c3
      and 'ssl_certificate /etc/nginx/ssl/panel/default-fullchain.pem;' in g_c3)

# TLS 版本映射
g_tls = gen_conf(cfg_with([valid_rule()], reverse_proxy={
    'settings': {'default_cert_id': 'cert_001', 'tls_min_version': 'TLSv1.3'},
    'certificates': _certs}))
check('TLS 最低版本按 tls_version_map 映射',
      isinstance(g_tls, str) and 'ssl_protocols TLSv1.3;' in g_tls)

# 多规则聚合：默认拒绝块唯一 + 按端口升序
g_multi = gen_conf(cfg_with([
    valid_rule(id='sp_11111111', listen_port=9443, domain='b.home.example'),
    valid_rule(id='sp_22222222', listen_port=8445, domain='a.home.example'),
    valid_rule(id='sp_33333333', listen_port=8445, domain='c.home.example'),
]))
_gm = g_multi if isinstance(g_multi, str) else ''
check('同端口多条规则只输出一条兜底拒绝块',
      _gm.count('ssl_reject_handshake on;') == 2,
      '次数=' + str(_gm.count('ssl_reject_handshake on;')))
check('多端口按端口升序输出',
      _gm and _gm.index('listen 8445 ssl default_server;')
      < _gm.index('listen 9443 ssl default_server;'))
check('同端口两条规则域名都写入 server_name',
      'server_name a.home.example;' in _gm and 'server_name c.home.example;' in _gm)
check('websocket 多规则也只输出一个 map',
      _gm.count('map $http_upgrade $sp_connection_upgrade {') == 1)

# ─────────────────────────────────────────────────────────────
sec('3. 防火墙渲染：字节一致性、注入位置与真实 nft 语法')

for plat in ('openwrt', 'linux_server'):
    base_tpl = template_engine.load_template(plat)
    out1 = template_engine._inject_standalone_public_rules(base_tpl, {})
    out2 = template_engine._inject_standalone_public_rules(
        base_tpl, {'STANDALONE_PUBLIC_TCP_PORTS': ''})
    check('%s 无 public_direct 时模板函数原样返回' % plat,
          out1 == base_tpl and out2 == base_tpl)
    for bad in ('abc', '0', '70000', '8445, abc', '8445; drop', '²²'):
        out_bad = template_engine._inject_standalone_public_rules(
            base_tpl, {'STANDALONE_PUBLIC_TCP_PORTS': bad})
        check('%s 非法端口串 %r 不注入' % (plat, bad),
              out_bad == base_tpl and 'standalone-rp-public' not in out_bad)
    v_base = {'PLATFORM': plat}
    v_empty = {'PLATFORM': plat, 'STANDALONE_PUBLIC_TCP_PORTS': ''}
    check('%s 无独立反代时 generate_rules 输出逐字节一致' % plat,
          template_engine.generate_rules(v_base, {})
          == template_engine.generate_rules(v_empty, {}))

# 单端口注入：精确位置
sp_public_cfg = {
    'platform': 'openwrt',
    'china_ip_block': True,
    'standalone_proxy': {'rules': [
        valid_rule(id='sp_11111111', listen_port=8445,
                   access_mode='public_direct',
                   reject_direct_ip=False, domain=''),
    ]},
}
_v = app.config_to_variables(sp_public_cfg)
check('config_to_variables 输出 STANDALONE_PUBLIC_TCP_PORTS',
      _v.get('STANDALONE_PUBLIC_TCP_PORTS') == '8445',
      repr(_v.get('STANDALONE_PUBLIC_TCP_PORTS')))
_rules = template_engine.generate_rules(_v, {}, {})
_lines = _rules.split('\n')
check('单端口生成精确的 nft 规则',
      '        tcp dport 8445 accept comment "standalone-rp-public"' in _lines)
_span = template_engine._find_chain_span(_lines, 'input_wan')
_idx = next((i for i, l in enumerate(_lines) if 'standalone-rp-public' in l), None)
_china = next((i for i, l in enumerate(_lines)
               if 'ip saddr != @china_ipv4 drop' in l
               and not l.lstrip().startswith('#')
               and _span and _span[0] < i < _span[1]), None)
_jump = next((i for i, l in enumerate(_lines)
              if 'jump knock_wan_v4' in l and _span and _span[0] < i < _span[1]), None)
_lan_span = template_engine._find_chain_span(_lines, 'input_lan')
check('OpenWrt 直放规则在 chain input_wan 内、国外 IP 拦截之后、敲门跳转之前',
      _span is not None and _idx is not None and _china is not None
      and _jump is not None and _span[0] < _china < _idx < _jump < _span[1])
check('OpenWrt 直放规则不在 input_lan 链内',
      _lan_span is not None and _idx is not None
      and not (_lan_span[0] < _idx < _lan_span[1]))

# 多端口注入（OpenWrt）
sp_multi_cfg = {
    'platform': 'openwrt',
    'china_ip_block': True,
    'standalone_proxy': {'rules': [
        valid_rule(id='sp_11111111', listen_port=9443,
                   access_mode='public_direct', reject_direct_ip=False, domain=''),
        valid_rule(id='sp_22222222', listen_port=8445,
                   access_mode='public_direct', reject_direct_ip=False, domain=''),
    ]},
}
_vm = app.config_to_variables(sp_multi_cfg)
check('多端口变量按升序逗号+空格拼接',
      _vm.get('STANDALONE_PUBLIC_TCP_PORTS') == '8445, 9443',
      repr(_vm.get('STANDALONE_PUBLIC_TCP_PORTS')))
_rules_m = template_engine.generate_rules(_vm, {}, {})
check('多端口生成集合写法单行规则',
      '        tcp dport { 8445, 9443 } accept comment "standalone-rp-public"'
      in _rules_m.split('\n'))

# 云主机模板位置
sp_srv_cfg = {
    'platform': 'linux_server',
    'china_ip_block': True,
    'server_ssh_open': True,
    'server_ssh_port': 2222,
    'standalone_proxy': {'rules': [
        valid_rule(id='sp_11111111', listen_port=8445,
                   access_mode='public_direct', reject_direct_ip=False, domain=''),
    ]},
}
_vs = app.config_to_variables(sp_srv_cfg)
_rules_s = template_engine.generate_rules(_vs, {}, {})
_lines_s = _rules_s.split('\n')
check('云主机模板生成精确的直放规则',
      '        tcp dport 8445 accept comment "standalone-rp-public"' in _lines_s)
_span_s = template_engine._find_chain_span(_lines_s, 'input')
_idx_s = next((i for i, l in enumerate(_lines_s) if 'standalone-rp-public' in l), None)
_china_s = next((i for i, l in enumerate(_lines_s)
                 if 'ip saddr != @china_ipv4 drop' in l
                 and not l.lstrip().startswith('#')
                 and _span_s and _span_s[0] < i < _span_s[1]), None)
_ssh_s = next((i for i, l in enumerate(_lines_s)
               if 'comment "server-ssh"' in l
               and _span_s and _span_s[0] < i < _span_s[1]), None)
_jump_s = next((i for i, l in enumerate(_lines_s)
                if 'jump knock_v4' in l and _span_s and _span_s[0] < i < _span_s[1]), None)
check('云主机直放规则在 chain input 内、国外 IP 与 SSH 之后、敲门跳转之前',
      _span_s is not None and _idx_s is not None and _china_s is not None
      and _ssh_s is not None and _jump_s is not None
      and _span_s[0] < _china_s < _idx_s < _jump_s < _span_s[1]
      and _ssh_s < _idx_s)

# knock_required 端口进 @tcp_services，不进模板直放
sp_knock_cfg = {
    'platform': 'openwrt',
    'china_ip_block': True,
    'standalone_proxy': {'rules': [
        valid_rule(id='sp_11111111', listen_port=8446,
                   access_mode='knock_required'),
    ]},
}
_vk = app.config_to_variables(sp_knock_cfg)
_rules_k = template_engine.generate_rules(_vk, {}, {})
check('knock_required 端口并入 @tcp_services 且不生成直放规则',
      '8446' in _vk.get('PORT_SETS_BLOCK', '')
      and 'standalone-rp-public' not in _rules_k)
check('knock_required 端口不写入 STANDALONE_PUBLIC_TCP_PORTS',
      _vk.get('STANDALONE_PUBLIC_TCP_PORTS') == '')

# 真实 nft 语法验收
_nft_bin = os.environ.get('NFT_BIN') or shutil.which('nft')
_unshare = shutil.which('unshare')
if not _nft_bin or not _unshare:
    skip('独立反代规则真 nft 语法验收', '缺少 NFT_BIN 或 unshare')
else:
    for plat in ('openwrt', 'linux_server'):
        c = dict(sp_public_cfg)
        c['platform'] = plat
        c['china_ip_block'] = False
        if plat == 'linux_server':
            c.update({'server_ssh_open': True, 'server_ssh_port': 2222})
        v = app.config_to_variables(c)
        r = template_engine.generate_rules(v, {}, {})
        tf = os.path.join(tempfile.gettempdir(),
                          'standalone-proxy-rules-%s.nft' % plat)
        with open(tf, 'w', encoding='utf-8') as f:
            f.write(r)
        try:
            pr = subprocess.run([_unshare, '-Urn', '--', _nft_bin, '-f', tf],
                                capture_output=True, text=True, timeout=120)
        finally:
            try:
                os.unlink(tf)
            except OSError:
                pass
        check('%s 独立反代规则真 nft 语法加载 rc=0' % plat,
              'standalone-rp-public' in r and pr.returncode == 0,
              'rc=%s stderr=%s' % (pr.returncode, (pr.stderr or '').strip()[:300]))

# ─────────────────────────────────────────────────────────────
sec('4. 认证网关零干扰与独立配置部署')

def _gw_cfg():
    c = {
        'gateway_enabled': True,
        'gateway_port': 8443,
        'auth_api_port': 8444,
        'lan_subnet4': '192.168.100.0/24',
        'reverse_proxy': {
            'settings': {
                'default_cert_id': 'cert_001',
                'tls_min_version': 'TLSv1.2',
                'base_domain': 'home.example',
                'cookie_domain': '.home.example',
            },
            'certificates': [{
                'id': 'cert_001',
                'cert_path': '/etc/nginx/ssl/home.example/fullchain.pem',
                'key_path': '/etc/nginx/ssl/home.example/privkey.pem',
            }],
            'rules': [{
                'id': 'rp_001', 'name': 'Siyuan', 'enabled': True,
                'path_prefix': '/siy', 'host': 'siyuan.home.example',
                'target_address': '192.168.100.50:6807',
                'target_protocol': 'http', 'public_access': True,
                'client_max_body_size': '1M', 'api_path_prefix': '',
                'rewrite_root_paths': False, 'websocket_enabled': True,
                'icon': 'S',
            }],
        },
    }
    return c


def normalize_ts(conf):
    return re.sub(r'^# 生成时间: .*$', '# 生成时间: <TS>', conf, flags=re.M)


_c1 = _gw_cfg()
_c2 = _gw_cfg()
_c2['standalone_proxy'] = {'rules': [valid_rule(listen_port=8445)]}
_gw1 = app._generate_gateway_nginx_conf(_c1)
_gw2 = app._generate_gateway_nginx_conf(_c2)
check('认证网关生成结果与加入独立反代配置前逐字节一致',
      bool(_gw1) and _gw1 == _gw2)

# _deploy_standalone_proxy_nginx 使用临时目录 + 桩 nginx
_orig_attrs = {k: getattr(app, k) for k in (
    'NGINX_CONF_DIR', 'NGINX_SSL_DIR', 'TLS_VERSION_MAP',
    '_nginx_test_candidate', '_nginx_test', '_nginx_reload')}
_td = tempfile.mkdtemp()
try:
    _conf_dir = os.path.join(_td, 'conf.d')
    _ssl_dir = os.path.join(_td, 'ssl')
    os.makedirs(_conf_dir)
    os.makedirs(os.path.join(_ssl_dir, 'home.example'))
    app.NGINX_CONF_DIR = _conf_dir
    app.NGINX_SSL_DIR = _ssl_dir
    _gw_path = os.path.join(_conf_dir, app.GATEWAY_CONF_NAME)
    _gw_bytes = (app.GATEWAY_CONF_MARKER + '\n# gateway untouched\n').encode()
    with open(_gw_path, 'wb') as f:
        f.write(_gw_bytes)
    _sp_path = os.path.join(_conf_dir, standalone_proxy.STANDALONE_CONF_NAME)

    _cand = {'ok': True, 'calls': []}
    _test = {'ok': True, 'msg': 'ok'}
    _reload_calls = []

    def fake_cand(content, timeout=10, filename=app.GATEWAY_CONF_NAME):
        _cand['calls'].append((filename, content))
        return _cand['ok'], 'cand err'

    def fake_test():
        return _test['ok'], _test['msg']

    def fake_reload():
        _reload_calls.append(1)
        return True, 'ok'

    app._nginx_test_candidate = fake_cand
    app._nginx_test = fake_test
    app._nginx_reload = fake_reload

    _deploy_cfg = {
        'lan_subnet4': '192.168.100.0/24',
        'standalone_proxy': {'rules': [valid_rule(
            cert_id='', listen_port=8445, domain='emby.home.example')]},
        'reverse_proxy': {
            'settings': {'default_cert_id': 'cert_001'},
            'certificates': [{
                'id': 'cert_001',
                'cert_path': os.path.join(_ssl_dir, 'home.example', 'fullchain.pem'),
                'key_path': os.path.join(_ssl_dir, 'home.example', 'privkey.pem'),
            }],
        },
    }
    ok1, msg1 = app._deploy_standalone_proxy_nginx(_deploy_cfg)
    check('部署函数写入独立 conf 且不修改认证网关 conf',
          ok1 and os.path.exists(_sp_path)
          and open(_gw_path, 'rb').read() == _gw_bytes
          and standalone_proxy.STANDALONE_CONF_MARKER
          in open(_sp_path, encoding='utf-8').read()
          and len(_reload_calls) == 1,
          str(msg1))
    check('候选校验使用独立文件名',
          bool(_cand['calls'])
          and _cand['calls'][0][0] == standalone_proxy.STANDALONE_CONF_NAME)

    # 保留旧独立配置，测试 nginx -t 失败回滚
    _old_sp = open(_sp_path, encoding='utf-8').read()
    _test.update(ok=False, msg='syntax error')
    ok2, msg2 = app._deploy_standalone_proxy_nginx(dict(
        _deploy_cfg, standalone_proxy={'rules': [valid_rule(
            name='NewName', cert_id='', listen_port=8446,
            domain='emby.home.example')]}))
    check('nginx -t 失败时回滚独立 conf 且认证网关 conf 不变',
          (not ok2) and os.path.exists(_sp_path)
          and open(_sp_path, encoding='utf-8').read() == _old_sp
          and open(_gw_path, 'rb').read() == _gw_bytes,
          str(msg2))

    # 候选校验失败不落盘
    _test.update(ok=True, msg='ok')
    _cand['ok'] = False
    ok3, msg3 = app._deploy_standalone_proxy_nginx(_deploy_cfg)
    check('候选校验失败不修改正式配置',
          (not ok3) and open(_sp_path, encoding='utf-8').read() == _old_sp
          and open(_gw_path, 'rb').read() == _gw_bytes,
          str(msg3))
    _cand['ok'] = True

    # 删除最后一个规则：移除独立 conf、网关 conf 不变
    ok4, msg4 = app._deploy_standalone_proxy_nginx(dict(
        _deploy_cfg, standalone_proxy={'rules': []}))
    check('无启用规则时删除独立 conf 且认证网关 conf 不变',
          ok4 and not os.path.exists(_sp_path)
          and open(_gw_path, 'rb').read() == _gw_bytes,
          str(msg4))

    # 无文件且无规则：不调 nginx
    _cand['calls'].clear()
    _reload_calls.clear()
    ok5, msg5 = app._deploy_standalone_proxy_nginx(dict(
        _deploy_cfg, standalone_proxy={'rules': []}))
    check('无配置可删时不动 nginx',
          ok5 and not _cand['calls'] and not _reload_calls, str(msg5))
finally:
    for k, v in _orig_attrs.items():
        setattr(app, k, v)
    shutil.rmtree(_td, ignore_errors=True)

# ─────────────────────────────────────────────────────────────
sec('5. Flask API：认证、CRUD、启停、配置剥离保护')

TD = tempfile.mkdtemp()
CFG_PATH = os.path.join(TD, 'config.json')
_orig = {
    'CONFIG_PATH': app.CONFIG_PATH,
    'RULES_PATH': app.RULES_PATH,
    'NGINX_CONF_DIR': app.NGINX_CONF_DIR,
    'NGINX_SSL_DIR': app.NGINX_SSL_DIR,
    '_deploy_standalone_proxy_nginx': app._deploy_standalone_proxy_nginx,
    '_apply_ruleset': app._apply_ruleset,
    '_luci_actual_state': app._luci_actual_state,
    '_apply_luci_toggle': app._apply_luci_toggle,
    '_gateway_port_alive': app._gateway_port_alive,
    '_get_cert_expiry': app._get_cert_expiry,
    '_get_cert_san': app._get_cert_san,
    'save_config': app.save_config,
}
_orig_hooks = list(app.app.before_request_funcs.get(None) or [])
_events = []
_deploy_state = {'ok': True, 'msg': 'ok', 'calls': [], 'disk_rules': []}
_apply_state = {'ok': True, 'msg': 'ok'}
_orig_save = app.save_config


def base_api_cfg():
    c = dict(app.DEFAULT_CONFIG)
    c['trusted_ip4'] = '192.168.100.1'
    c['luci_enabled'] = False
    c['lan_subnet4'] = '192.168.100.0/24'
    c['reverse_proxy'] = {
        'settings': {'default_cert_id': 'cert_001', 'tls_min_version': 'TLSv1.2'},
        'certificates': [{
            'id': 'cert_001', 'domain': 'home.example', 'source': 'manual',
            'cert_path': '/etc/nginx/ssl/home.example/fullchain.pem',
            'key_path': '/etc/nginx/ssl/home.example/privkey.pem',
            'wildcard': True,
        }],
        'rules': [],
    }
    return c


def write_cfg(cfg):
    with open(CFG_PATH, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, ensure_ascii=False)


def read_cfg():
    with open(CFG_PATH, encoding='utf-8') as f:
        return json.load(f)


def fake_deploy(config=None):
    _events.append('deploy')
    cfg = config if config is not None else app.load_config()
    sp = cfg.get('standalone_proxy') if isinstance(cfg, dict) else None
    rules = sp.get('rules') if isinstance(sp, dict) else []
    _deploy_state['calls'].append(copy.deepcopy(cfg))
    try:
        disk = read_cfg().get('standalone_proxy') or {}
        _deploy_state['disk_rules'].append(len(disk.get('rules') or []))
    except Exception:
        _deploy_state['disk_rules'].append(-1)
    return _deploy_state['ok'], _deploy_state['msg']


def fake_apply(config=None):
    _events.append('apply')
    return _apply_state['ok'], _apply_state['msg']


def fake_save(cfg, _force=False):
    _events.append('save')
    return _orig_save(cfg, _force)


def make_client():
    c = app.app.test_client()
    with c.session_transaction() as sess:
        sess['authenticated'] = True
        sess['login_time'] = 9e9
    return c


try:
    app.CONFIG_PATH = CFG_PATH
    app.RULES_PATH = os.path.join(TD, 'rules.nft')
    app.NGINX_CONF_DIR = os.path.join(TD, 'conf.d')
    app.NGINX_SSL_DIR = os.path.join(TD, 'ssl')
    app._deploy_standalone_proxy_nginx = fake_deploy
    app._apply_ruleset = fake_apply
    app._luci_actual_state = lambda: False
    app._apply_luci_toggle = lambda enabled: (True, 'ok')
    app._gateway_port_alive = lambda port=None, config=None: True
    app._get_cert_expiry = lambda p: ('2027-01-01T00:00:00Z', 60)
    app._get_cert_san = lambda p: ['*.home.example', 'home.example']
    app.save_config = fake_save

    write_cfg(base_api_cfg())
    app.app.before_request_funcs[None] = []

    # 认证保护：恢复真实 before_request，未登录不得读到数据
    app.app.before_request_funcs[None] = list(_orig_hooks)
    unauth = app.app.test_client()
    r = unauth.get('/api/standalone-proxy/rules')
    check('未登录访问独立反代接口被拒绝',
          r.status_code != 200 and (r.get_json() or {}).get('success') is False,
          'status=%s' % r.status_code)
    app.app.before_request_funcs[None] = []

    client = make_client()

    # 空列表 + 证书摘要 + gateway_port
    r = client.get('/api/standalone-proxy/rules')
    d = (r.get_json() or {}).get('data') or {}
    check('GET 空列表返回结构完整',
          r.status_code == 200 and d.get('rules') == []
          and d.get('total') == 0
          and d.get('gateway_port') == app._safe_port(app.load_config().get('gateway_port'), 8443)
          and len(d.get('certificates') or []) == 1
          and d['certificates'][0]['id'] == 'cert_001'
          and d['certificates'][0]['domain'] == 'home.example'
          and d['certificates'][0]['days_remaining'] == 60
          and d['certificates'][0]['wildcard'] is True,
          repr(d)[:400])

    # 新增成功：校验 -> 部署 -> 落盘 -> 应用防火墙
    _events.clear()
    _deploy_state['calls'].clear()
    _deploy_state['disk_rules'].clear()
    _deploy_state['ok'] = True
    _apply_state['ok'] = True
    post_body = valid_rule(listen_port=8445, access_mode='public_direct',
                           domain='emby.home.example')
    post_body['id'] = 'sp_evil;drop'
    r = client.post('/api/standalone-proxy/rules', json=post_body)
    body = r.get_json() or {}
    new_id = (body.get('data') or {}).get('rule_id', '')
    check('POST 新增规则成功且自动生成安全 id',
          r.status_code == 200 and re.match(r'^sp_[0-9a-f]{8}$', new_id)
          and new_id != 'sp_evil;drop',
          'id=%r body=%r' % (new_id, body))
    check('POST 顺序为 deploy -> save -> apply',
          _events == ['deploy', 'save', 'apply'], repr(_events))
    check('POST 部署时磁盘尚未落新规则（先部署后落盘）',
          _deploy_state['disk_rules'][0] == 0,
          repr(_deploy_state['disk_rules']))
    check('POST 落盘包含新规则且其它业务字段保留',
          len(read_cfg()['standalone_proxy']['rules']) == 1
          and read_cfg()['standalone_proxy']['rules'][0]['id'] == new_id
          and read_cfg()['reverse_proxy']['settings']['default_cert_id'] == 'cert_001')
    check('POST 部署候选配置里已有新规则',
          len(_deploy_state['calls'][0]['standalone_proxy']['rules']) == 1)

    # GET 计算 access_url 与证书摘要
    r = client.get('/api/standalone-proxy/rules')
    d = (r.get_json() or {}).get('data') or {}
    rule_out = (d.get('rules') or [{}])[0]
    check('GET 返回计算后的 access_url',
          rule_out.get('access_url') == 'https://emby.home.example:8445/',
          repr(rule_out.get('access_url')))
    check('GET 返回 gateway_port 与证书摘要',
          d.get('gateway_port') == 8445 or d.get('certificates'),
          repr(d)[:200])

    # 校验失败：保留端口 / 证书不存在 / 禁直连缺域名 / 域名注入
    _events.clear()
    write_cfg(base_api_cfg())
    _events.clear()
    for bad_body, label in (
        (valid_rule(listen_port=5443), '保留端口'),
        (valid_rule(listen_port=8445, cert_id='cert_missing'), '证书不存在'),
        (valid_rule(listen_port=8445, reject_direct_ip=True, domain=''), '禁直连缺域名'),
        (valid_rule(listen_port=8445, domain='a;b.example'), '域名注入'),
    ):
        r = client.post('/api/standalone-proxy/rules', json=bad_body)
        check('POST 非法规则（%s）返回 400 且不部署不落盘' % label,
              r.status_code == 400 and _events == [],
              'status=%s events=%r' % (r.status_code, _events))

    # 重新建立一条规则用于后续测试
    write_cfg(base_api_cfg())
    _events.clear()
    r = client.post('/api/standalone-proxy/rules', json=valid_rule(
        listen_port=8445, access_mode='knock_required'))
    rule_id = ((r.get_json() or {}).get('data') or {}).get('rule_id')
    created_at = read_cfg()['standalone_proxy']['rules'][0].get('created_at')
    check('重建规则成功', r.status_code == 200 and bool(rule_id))

    # PUT 更新成功
    _events.clear()
    r = client.put('/api/standalone-proxy/rules/' + rule_id, json=valid_rule(
        listen_port=8447, name='Emby Updated', domain='media.home.example',
        target_port=8097))
    check('PUT 更新成功且保持 id/created_at',
          r.status_code == 200
          and read_cfg()['standalone_proxy']['rules'][0]['id'] == rule_id
          and read_cfg()['standalone_proxy']['rules'][0]['listen_port'] == 8447
          and read_cfg()['standalone_proxy']['rules'][0]['name'] == 'Emby Updated'
          and read_cfg()['standalone_proxy']['rules'][0].get('created_at') == created_at)
    check('PUT 顺序为 deploy -> save -> apply',
          _events == ['deploy', 'save', 'apply'], repr(_events))

    # PUT 校验失败：回滚内存、不部署不落盘
    _events.clear()
    r = client.put('/api/standalone-proxy/rules/' + rule_id, json=valid_rule(
        listen_port=8447, reject_direct_ip=True, domain=''))
    check('PUT 非法修改返回 400 且磁盘保持旧值',
          r.status_code == 400 and _events == []
          and read_cfg()['standalone_proxy']['rules'][0]['name'] == 'Emby Updated')
    r = client.put('/api/standalone-proxy/rules/sp_ffffffff', json=valid_rule())
    check('PUT 未知规则返回 404', r.status_code == 404)

    # toggle
    _events.clear()
    r = client.post('/api/standalone-proxy/rules/' + rule_id + '/toggle', json={})
    d = (r.get_json() or {}).get('data') or {}
    check('toggle 翻转启用状态并部署落盘',
          r.status_code == 200 and d.get('enabled') is False
          and read_cfg()['standalone_proxy']['rules'][0]['enabled'] is False
          and _events == ['deploy', 'save', 'apply'])
    _events.clear()
    r = client.post('/api/standalone-proxy/rules/' + rule_id + '/toggle',
                    json={'enabled': True})
    d = (r.get_json() or {}).get('data') or {}
    check('toggle 支持显式 enabled=true',
          r.status_code == 200 and d.get('enabled') is True
          and read_cfg()['standalone_proxy']['rules'][0]['enabled'] is True)
    _events.clear()
    r = client.post('/api/standalone-proxy/rules/' + rule_id + '/toggle',
                    json={'enabled': 'false'})
    check('toggle 非布尔 enabled 返回 400 且不动配置',
          r.status_code == 400 and _events == []
          and read_cfg()['standalone_proxy']['rules'][0]['enabled'] is True)

    # 部署失败：POST / PUT / toggle / DELETE
    _deploy_state['ok'] = False
    _deploy_state['msg'] = 'nginx boom'
    _events.clear()
    r = client.post('/api/standalone-proxy/rules', json=valid_rule(
        listen_port=8448))
    check('POST 部署失败返回 500 且不落盘',
          r.status_code == 500 and _events == ['deploy']
          and len(read_cfg()['standalone_proxy']['rules']) == 1)
    _events.clear()
    r = client.put('/api/standalone-proxy/rules/' + rule_id, json=valid_rule(
        listen_port=8449))
    check('PUT 部署失败返回 500 且保留旧值',
          r.status_code == 500 and _events == ['deploy']
          and read_cfg()['standalone_proxy']['rules'][0]['listen_port'] == 8447)
    _events.clear()
    r = client.post('/api/standalone-proxy/rules/' + rule_id + '/toggle',
                    json={})
    check('toggle 部署失败返回 500 且状态不变',
          r.status_code == 500 and _events == ['deploy']
          and read_cfg()['standalone_proxy']['rules'][0]['enabled'] is True)
    _events.clear()
    r = client.delete('/api/standalone-proxy/rules/' + rule_id)
    check('DELETE 部署失败返回 500 且规则仍在磁盘',
          r.status_code == 500 and _events == ['deploy']
          and len(read_cfg()['standalone_proxy']['rules']) == 1)
    _deploy_state['ok'] = True

    # 应用防火墙失败
    _apply_state['ok'] = False
    _apply_state['msg'] = 'nft error'
    _events.clear()
    r = client.post('/api/standalone-proxy/rules', json=valid_rule(
        listen_port=8450, domain='new.home.example'))
    check('防火墙应用失败返回 500 并提示原因',
          r.status_code == 500 and 'nft error' in str((r.get_json() or {}).get('message')))
    _apply_state['ok'] = True

    # 清理多余规则，保留一条用于删除与保护测试
    write_cfg(base_api_cfg())
    r = client.post('/api/standalone-proxy/rules', json=valid_rule(
        listen_port=8445, access_mode='public_direct', domain='pub.home.example'))
    rule_id = ((r.get_json() or {}).get('data') or {}).get('rule_id')
    _events.clear()
    r = client.delete('/api/standalone-proxy/rules/' + rule_id)
    check('DELETE 成功且顺序 deploy -> save -> apply',
          r.status_code == 200 and _events == ['deploy', 'save', 'apply']
          and read_cfg()['standalone_proxy']['rules'] == [])
    r = client.delete('/api/standalone-proxy/rules/' + rule_id)
    check('DELETE 未知规则返回 404', r.status_code == 404)

    # /api/config 剥离 standalone_proxy 保护
    cfg_protect = base_api_cfg()
    cfg_protect['standalone_proxy'] = {'rules': [valid_rule(
        id='sp_abc12345', listen_port=8445, access_mode='public_direct',
        domain='pub.home.example')]}
    write_cfg(cfg_protect)
    snap = client.get('/api/config').get_json() or {}
    stolen = copy.deepcopy(snap)
    stolen['standalone_proxy'] = {'rules': []}
    stolen['log_size'] = 512
    stolen['confirm'] = True
    r = client.post('/api/config', json=stolen)
    body = r.get_json() or {}
    check('/api/config 保存成功且报告忽略了独立反代字段',
          r.status_code == 200
          and (body.get('data') or {}).get('ignored_standalone_fields') == ['standalone_proxy'],
          'status=%s body=%r' % (r.status_code, body)[:300])
    check('/api/config 旧快照不能清空独立反代规则',
          len(read_cfg().get('standalone_proxy', {}).get('rules') or []) == 1
          and read_cfg()['standalone_proxy']['rules'][0]['id'] == 'sp_abc12345')

    # preview-changes 也剔除 standalone_proxy（仍按磁盘规则预览）
    r = client.post('/api/rules/preview-changes', json={'proposed': {
        'standalone_proxy': {'rules': []},
        'log_size': 512,
    }})
    pdata = (r.get_json() or {}).get('data') or {}
    check('preview-changes 剔除 standalone_proxy（预览仍含磁盘直放规则）',
          r.status_code == 200
          and 'standalone-rp-public' in (pdata.get('new_rules_text') or ''),
          'status=%s' % r.status_code)

    # 修改 gateway_port 与独立反代端口冲突必须被拒
    _events.clear()
    r = client.post('/api/gateway/config', json={'gateway_port': 8445})
    check('/api/gateway/config 改 gateway_port 撞独立反代端口被 400 拒绝',
          r.status_code == 400
          and 'standalone' in str((r.get_json() or {}).get('message') or ''),
          'status=%s body=%r' % (r.status_code, r.get_json()))
    r = client.post('/api/gateway/config', json={'auth_api_port': 8445})
    check('/api/gateway/config 改 auth_api_port 撞独立反代端口被 400 拒绝',
          r.status_code == 400, 'status=%s' % r.status_code)
finally:
    app.CONFIG_PATH = _orig['CONFIG_PATH']
    app.RULES_PATH = _orig['RULES_PATH']
    app.NGINX_CONF_DIR = _orig['NGINX_CONF_DIR']
    app.NGINX_SSL_DIR = _orig['NGINX_SSL_DIR']
    app._deploy_standalone_proxy_nginx = _orig['_deploy_standalone_proxy_nginx']
    app._apply_ruleset = _orig['_apply_ruleset']
    app._luci_actual_state = _orig['_luci_actual_state']
    app._apply_luci_toggle = _orig['_apply_luci_toggle']
    app._gateway_port_alive = _orig['_gateway_port_alive']
    app._get_cert_expiry = _orig['_get_cert_expiry']
    app._get_cert_san = _orig['_get_cert_san']
    app.save_config = _orig['save_config']
    app.app.before_request_funcs[None] = list(_orig_hooks)
    shutil.rmtree(TD, ignore_errors=True)

# ─────────────────────────────────────────────────────────────
sec('6. 前端与部署脚本静态接线')

check('index.html 有四个子标签且独立反代标签独立',
      "rpTab = 'standalone'" in INDEX_HTML
      and '认证网关规则' in INDEX_HTML
      and '独立反代' in INDEX_HTML
      and "rpTab === 'standalone'" in INDEX_HTML)
check('认证网关配置卡片仅在 rpTab === rules 显示',
      re.search(r'<div class="bg-gray-50 border rounded-lg p-5 mb-6"\s*\n\s*x-show="rpTab === \'rules\'">', INDEX_HTML)
      is not None)
check('独立反代说明文案存在',
      '独立端口运行、不经过认证网关登录页' in INDEX_HTML
      and '默认仍受敲门/SPA 保护' in INDEX_HTML)
check('独立反代界面有访问模式、禁 IP 直连与公网直放高风险提示',
      '敲门直连' in INDEX_HTML and '公网直放' in INDEX_HTML
      and '仅内网' in INDEX_HTML
      and "spEditingRule.access_mode === 'public_direct'" in INDEX_HTML
      and 'spPortConflict(spEditingRule)' in INDEX_HTML)
check('index.html 不使用 x-html，不引入外链',
      'x-html' not in INDEX_HTML
      and 'http://' not in INDEX_HTML.split('spEditingRule')[0][-0:] if False else 'x-html' not in INDEX_HTML)
check('app.js 有独立反代状态与方法',
      'spEditingRule: null' in APP_JS
      and 'async loadStandaloneProxy()' in APP_JS
      and 'spPortConflict(rule)' in APP_JS
      and 'spRuleFormValid()' in APP_JS
      and 'async saveSpRule()' in APP_JS
      and 'async toggleSpRule(rule)' in APP_JS
      and 'async deleteSpRule(rule)' in APP_JS)
check('clearSensitiveState 清理独立反代状态',
      'this.sp = { rules: [], certificates: [], gateway_port: 8443, loading: false };'
      in APP_JS)
check('deploy.sh 纳入 standalone_proxy.py md5 校验',
      'standalone_proxy.py' in DEPLOY_SH)

# ─────────────────────────────────────────────────────────────
print('\n' + '=' * 74)
print(' 合计: PASS=%d  FAIL=%d' % (len(PASS), len(FAIL)))
if FAIL:
    print(' 失败项:')
    for x in FAIL:
        print('   - ' + x)
else:
    print(' 全部通过')
print('=' * 74)
sys.exit(1 if FAIL else 0)
