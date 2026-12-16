"""认证网关「禁止 IP / 未知域名直连」回归测试。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_gateway_reject_direct_ip.py
"""
import copy
import hashlib
import importlib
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


app = importlib.import_module('app')

APP_JS = open(os.path.join(ROOT, 'frontend', 'app.js'), encoding='utf-8').read()
INDEX_HTML = open(os.path.join(ROOT, 'frontend', 'index.html'), encoding='utf-8').read()
DEPLOY_SH = open(os.path.join(ROOT, 'tools', 'deploy.sh'), encoding='utf-8').read()

BASELINE_SHA256 = 'f544a1dd69f49a411af7b6ef9bc2ad5b9161be3fbd43a92c2409325bc367ccb2'


def valid_rp_rule(**over):
    r = {
        'id': 'rp_001', 'name': 'Siyuan', 'enabled': True, 'path_prefix': '/siy',
        'host': 'siyuan.home.example',
        'target_address': '192.168.100.218:6807', 'target_protocol': 'http',
        'public_access': True, 'client_max_body_size': '1M',
        'api_path_prefix': '', 'rewrite_root_paths': False,
        'websocket_enabled': True, 'icon': 'S',
    }
    r.update(over)
    return r


def baseline_cfg():
    return {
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
            'rules': [
                valid_rp_rule(),
                valid_rp_rule(
                    id='rp_002', name='Nas', path_prefix='/nas', host='',
                    target_address='192.168.100.10:5000', public_access=False,
                    client_max_body_size='1M', icon='N'),
            ],
        },
    }


def normalize_ts(conf):
    return re.sub(r'^# 生成时间: .*$', '# 生成时间: <TS>', conf, flags=re.M)


# ─────────────────────────────────────────────────────────────
sec('1. 默认关闭：默认值与 nginx 输出逐字节不变')

check('DEFAULT_CONFIG 默认关闭禁止 IP 直连',
      app.DEFAULT_CONFIG.get('gateway_reject_direct_ip') is False)
check('DEFAULT_CONFIG 默认主域名为空串',
      app.DEFAULT_CONFIG.get('gateway_domain') == '')
check('GATEWAY_OWNED_CONFIG_KEYS 包含两个新键',
      'gateway_reject_direct_ip' in app.GATEWAY_OWNED_CONFIG_KEYS
      and 'gateway_domain' in app.GATEWAY_OWNED_CONFIG_KEYS)

base_conf = app._generate_gateway_nginx_conf(baseline_cfg())
check('默认配置生成成功', bool(base_conf))
got_sha = hashlib.sha256(normalize_ts(base_conf).encode()).hexdigest()
check('默认输出与改前基线逐字节一致（仅时间戳归一）',
      got_sha == BASELINE_SHA256,
      f'sha256={got_sha} expected={BASELINE_SHA256}')
check('默认输出没有 default_server / ssl_reject_handshake',
      'default_server' not in base_conf
      and 'ssl_reject_handshake' not in base_conf
      and 'return 444;' not in base_conf)
check('默认输出仍为 2 个 server 块（门户 + host 块）',
      base_conf.count('\nserver {') == 2,
      '实际=' + str(base_conf.count(chr(10) + 'server {')))

cfg_false = baseline_cfg()
cfg_false['gateway_reject_direct_ip'] = False
cfg_false['gateway_domain'] = 'gw.example.com'
conf_false = app._generate_gateway_nginx_conf(cfg_false)
check('显式关闭开关即使填了域名，输出也与基线一致',
      hashlib.sha256(normalize_ts(conf_false).encode()).hexdigest() == BASELINE_SHA256)
check('显式关闭时不输出主域名 server_name',
      'server_name gw.example.com;' not in conf_false)

# ─────────────────────────────────────────────────────────────
sec('2. 开启后的 nginx 结构：兜底拒绝块 + 主门户 + 子域名共存')

cfg_on = baseline_cfg()
cfg_on['gateway_port'] = 9443
cfg_on['gateway_reject_direct_ip'] = True
cfg_on['gateway_domain'] = '  GW.Example.COM.  '
conf_on = app._generate_gateway_nginx_conf(cfg_on)
check('开启后生成成功', bool(conf_on))

reject_expected = (
    '# ==== 禁止 IP 直连与未知域名（TLS 握手级拒绝，不下发证书） ====\n'
    'server {\n'
    '    listen 9443 ssl default_server;\n'
    '    listen [::]:9443 ssl default_server;\n'
    '    server_name _;\n'
    '    server_tokens off;\n'
    '    ssl_reject_handshake on;\n'
    '    return 444;\n'
    '}'
)
check('存在兜底拒绝 server 块（含 IPv4/IPv6 default_server）',
      reject_expected in conf_on)
check('兜底拒绝块位于主门户块之前',
      conf_on.find('ssl_reject_handshake on;') < conf_on.find('location = /auth/portal {')
      and conf_on.find('ssl_reject_handshake on;') >= 0)
check('主门户块显式 server_name 为主域名（规范化小写去尾点）',
      re.search(r'server \{\n    server_name gw\.example\.com;\n    listen 9443 ssl;',
                conf_on) is not None)
check('主机域名仍保留独立 host server 块',
      'server_name siyuan.home.example;' in conf_on)
check('开启后 server 块数量 = 3（拒绝块 + 主门户 + host 块）',
      conf_on.count('\nserver {') == 3,
      '实际=' + str(conf_on.count(chr(10) + 'server {')))
_first_blocks = conf_on.split('\nserver {')
_reject_body = _first_blocks[1] if len(_first_blocks) > 1 else ''
check('兜底拒绝块只做拒绝（不做认证也不暴露门户内容）',
      'ssl_reject_handshake on;' in _reject_body
      and 'auth_request' not in _reject_body
      and 'location = /auth/portal' not in _reject_body)
check('兜底拒绝块关闭 server_tokens（421 响应不泄露 nginx 版本）',
      bool(_reject_body) and 'server_tokens off;' in _reject_body)
host_block = ''
for _b in conf_on.split('\nserver {')[1:]:
    if 'server_name siyuan.home.example;' in _b:
        host_block = _b
        break
check('子域名 host 块仍含 auth_request 与 401 跳登录',
      bool(host_block) and 'auth_request /_auth;' in host_block
      and 'error_page 401 = @to_login;' in host_block)
check('主门户与子域名都保留登录入口',
      conf_on.count('location = /auth/login {') >= 2)
check('listen 行与 preamble 的 IPv4/IPv6 策略一致',
      'listen 9443 ssl;' in conf_on
      and 'listen [::]:9443 ssl;' in conf_on
      and 'listen 9443 ssl default_server;' in conf_on
      and 'listen [::]:9443 ssl default_server;' in conf_on)

# ─────────────────────────────────────────────────────────────
sec('3. 主域名校验：合法 / 非法 / 变形 IP / 保留名 / 注入')

good_cases = [
    ('  GW.Example.COM.  ', 'gw.example.com'),
    ('gw.example.com', 'gw.example.com'),
    ('sub-domain.example.co', 'sub-domain.example.co'),
    ('', ''),
    ('   ', ''),
]
for raw, expect in good_cases:
    try:
        got = app._sanitize_gateway_domain(raw)
        check(f'合法域名 {raw!r} 归一为 {expect!r}', got == expect, f'实际={got!r}')
    except ValueError as e:
        check(f'合法域名 {raw!r} 归一为 {expect!r}', False, f'异常={e}')

check('None 在净化函数中按空串处理',
      app._sanitize_gateway_domain(None) == '')

bad_domains = [
    '192.168.1.1', '127.0.0.1', '10.0.0.1', '127.1', '192.168.1',
    '999.999.999.999', '2001:db8::1', '[::1]', '::1',
    'localhost', 'LOCALHOST.', 'a.localhost', '_.example.com', '_',
    'singlelabel', '*.example.com', 'gw.*.example.com', 'a..b.com',
    'http://gw.example.com', 'gw.example.com:8443', 'gw.example.com/path',
    'gw.example.com;return 200', 'gw.example.com\nX-Evil: 1',
    'g w.example.com', 'a' * 300 + '.com',
]
for bad in bad_domains:
    try:
        app._sanitize_gateway_domain(bad)
        check(f'非法主域名 {bad[:26]!r} 被拒绝', False, '竟然通过了')
    except ValueError:
        check(f'非法主域名 {bad[:26]!r} 被拒绝', True)
    safe = app._safe_gateway_domain(bad)
    check(f'不抛异常版本 {bad[:26]!r} 降级为空串', safe == '', f'实际={safe!r}')

check('不抛异常版本对脏类型也降级为空串',
      app._safe_gateway_domain(123) == '' and app._safe_gateway_domain(['x']) == '')

# ─────────────────────────────────────────────────────────────
sec('4. validate_config 安全校验')

base_cfg = copy.deepcopy(app.DEFAULT_CONFIG)
check('默认配置通过校验', app.validate_config(base_cfg) == [])

for bad_bool in (1, 0, 'true', 'false', None, [], {}):
    c = copy.deepcopy(base_cfg)
    c['gateway_reject_direct_ip'] = bad_bool
    errs = app.validate_config(c)
    check(f'gateway_reject_direct_ip={bad_bool!r} 被拒绝',
          any('gateway_reject_direct_ip' in e for e in errs), f'实际={errs}')

for bad_type in (123, None, ['gw.example.com'], {'a': 1}):
    c = copy.deepcopy(base_cfg)
    c['gateway_domain'] = bad_type
    errs = app.validate_config(c)
    check(f'gateway_domain 非字符串 {bad_type!r} 被拒绝',
          any('gateway_domain' in e for e in errs), f'实际={errs}')

for bad_domain in ('localhost', '192.168.1.1', '127.1', '*.example.com',
                   'gw.example.com;return 200', 'singlelabel'):
    c = copy.deepcopy(base_cfg)
    c['gateway_domain'] = bad_domain
    errs = app.validate_config(c)
    check(f'非法 gateway_domain {bad_domain!r} 被拒绝',
          any('gateway_domain' in e for e in errs), f'实际={errs}')

for empty_domain in ('', '   '):
    c = copy.deepcopy(base_cfg)
    c['gateway_reject_direct_ip'] = True
    c['gateway_domain'] = empty_domain
    errs = app.validate_config(c)
    check(f'开启禁直连但主域名为空 {empty_domain!r} 被拒绝',
          any('gateway_domain' in e for e in errs), f'实际={errs}')

c_missing = copy.deepcopy(base_cfg)
c_missing.pop('gateway_domain', None)
c_missing['gateway_reject_direct_ip'] = True
errs = app.validate_config(c_missing)
check('开启禁直连但缺少 gateway_domain 键被拒绝',
      any('gateway_domain' in e for e in errs), f'实际={errs}')

c_ok = copy.deepcopy(base_cfg)
c_ok['gateway_reject_direct_ip'] = True
c_ok['gateway_domain'] = 'GW.Example.COM.'
check('开启禁直连且主域名合法时通过校验',
      app.validate_config(c_ok) == [], f'实际={app.validate_config(c_ok)}')

c_conflict = copy.deepcopy(base_cfg)
c_conflict['gateway_domain'] = 'SiYuan.Home.Example'
c_conflict['reverse_proxy'] = {'rules': [valid_rp_rule()]}
errs = app.validate_config(c_conflict)
check('主域名与已启用服务 host 同名（大小写不敏感）被拒绝',
      any('冲突' in e and 'conflicting server name' in e for e in errs),
      f'实际={errs}')

c_disabled = copy.deepcopy(base_cfg)
c_disabled['gateway_domain'] = 'siyuan.home.example'
c_disabled['reverse_proxy'] = {'rules': [valid_rp_rule(enabled=False)]}
errs = app.validate_config(c_disabled)
check('与未启用服务的 host 同名不拦截',
      app.validate_config(c_disabled) == [], f'实际={errs}')

c_other = copy.deepcopy(base_cfg)
c_other['gateway_reject_direct_ip'] = True
c_other['gateway_domain'] = 'gw.example.com'
c_other['reverse_proxy'] = {'rules': [valid_rp_rule()]}
check('主域名与其它子服务域名不同时通过校验',
      app.validate_config(c_other) == [], f'实际={app.validate_config(c_other)}')

# ─────────────────────────────────────────────────────────────
sec('5. /api/config 通用路径必须剔除两个新网关字段')


def setup_client(cfg_obj):
    td = tempfile.mkdtemp()
    cfg_path = os.path.join(td, 'config.json')
    with open(cfg_path, 'w', encoding='utf-8') as f:
        json.dump(cfg_obj, f)
    orig_cfg = app.CONFIG_PATH
    orig_hooks = list(app.app.before_request_funcs.get(None) or [])
    app.CONFIG_PATH = cfg_path
    app.app.before_request_funcs[None] = []
    client = app.app.test_client()
    with client.session_transaction() as sess:
        sess['authenticated'] = True
    return td, cfg_path, client, orig_cfg, orig_hooks


td, cfg_path, client, orig_cfg, orig_hooks = setup_client({
    **copy.deepcopy(app.DEFAULT_CONFIG),
    'gateway_enabled': True, 'gateway_port': 8443,
    'gateway_reject_direct_ip': False, 'gateway_domain': '',
})
orig_luci = app._luci_actual_state
orig_gw_actual = app._gateway_actual_state
orig_apply = app._apply_ruleset
try:
    app._luci_actual_state = lambda: False
    app._gateway_actual_state = lambda cfg=None: {
        'enabled': False, 'port': 8443,
        'nginx_conf_exists': False, 'port_listening': False}
    app._apply_ruleset = lambda cfg: (True, 'ok')
    config_rev = ((client.get('/api/config').get_json() or {}).get('config_rev'))
    r = client.post('/api/config', json={
        'trusted_ip4': '192.168.100.224',
        'gateway_reject_direct_ip': True,
        'gateway_domain': 'gw.evil.example',
        'config_rev': config_rev,
    })
    body = r.get_json() or {}
    data = body.get('data') or {}
    check('/api/config 返回 200', r.status_code == 200,
          f'HTTP {r.status_code} {r.get_data(as_text=True)[:200]}')
    ignored = set(data.get('ignored_gateway_fields') or [])
    check('/api/config 回报剔除了两个新网关字段',
          {'gateway_reject_direct_ip', 'gateway_domain'} <= ignored,
          f'实际={sorted(ignored)}')
    disk = json.load(open(cfg_path, encoding='utf-8'))
    check('/api/config 无法改动 gateway_reject_direct_ip',
          disk.get('gateway_reject_direct_ip') is False,
          f'实际={disk.get("gateway_reject_direct_ip")!r}')
    check('/api/config 无法改动 gateway_domain',
          disk.get('gateway_domain') == '',
          f'实际={disk.get("gateway_domain")!r}')
    check('/api/config 仍能保存普通字段',
          disk.get('trusted_ip4') == '192.168.100.224')
finally:
    app.CONFIG_PATH = orig_cfg
    app.app.before_request_funcs[None] = orig_hooks
    app._luci_actual_state = orig_luci
    app._gateway_actual_state = orig_gw_actual
    app._apply_ruleset = orig_apply
    shutil.rmtree(td, ignore_errors=True)

# ─────────────────────────────────────────────────────────────
sec('6. /api/gateway/status 返回新字段与 public_url')

import urllib.request as _ur

_orig_urlopen = _ur.urlopen
_ur.urlopen = lambda *a, **k: (_ for _ in ()).throw(OSError('no auth api in test'))

try:
    def status_case(cfg_over):
        c = copy.deepcopy(app.DEFAULT_CONFIG)
        c.update({
            'gateway_enabled': True,
            'gateway_port': 8443,
            'auth_api_port': 8444,
            'gateway_reject_direct_ip': True,
            'gateway_domain': 'gw.example.com',
            'reverse_proxy': {
                'settings': {'base_domain': 'home.example'},
                'rules': [],
            },
        })
        c.update(cfg_over)
        td_s, _, client_s, orig_cfg_s, orig_hooks_s = setup_client(c)
        orig_actual_s = app._gateway_actual_state
        try:
            app._gateway_actual_state = lambda cfg=None: {
                'nginx_conf_exists': True, 'port': 8443,
                'port_listening': True, 'enabled': True}
            resp = client_s.get('/api/gateway/status')
            return resp.status_code, (resp.get_json() or {}).get('data') or {}
        finally:
            app.CONFIG_PATH = orig_cfg_s
            app.app.before_request_funcs[None] = orig_hooks_s
            app._gateway_actual_state = orig_actual_s
            shutil.rmtree(td_s, ignore_errors=True)

    st_code, st_data = status_case({})
    check('状态接口返回 200', st_code == 200)
    check('status 返回 reject_direct_ip=True',
          st_data.get('reject_direct_ip') is True,
          f'实际={st_data.get("reject_direct_ip")!r}')
    check('status 返回 gateway_domain',
          st_data.get('gateway_domain') == 'gw.example.com',
          f'实际={st_data.get("gateway_domain")!r}')
    check('status 返回 suggested_base_domain',
          st_data.get('suggested_base_domain') == 'home.example',
          f'实际={st_data.get("suggested_base_domain")!r}')
    check('开启禁直连时 public_url 使用主域名',
          st_data.get('public_url') == 'https://gw.example.com:8443/',
          f'实际={st_data.get("public_url")!r}')

    _, st_false = status_case({'gateway_reject_direct_ip': False})
    check('关闭禁直连时 reject_direct_ip=False',
          st_false.get('reject_direct_ip') is False)
    check('关闭时 public_url 仍为占位提示',
          st_false.get('public_url') == 'https://<你的域名或公网IP>:8443/',
          f'实际={st_false.get("public_url")!r}')

    _, st_disabled = status_case({'gateway_enabled': False})
    check('网关关闭时 public_url=None',
          st_disabled.get('public_url') is None)
    check('网关关闭时仍返回主域名配置字段',
          st_disabled.get('gateway_domain') == 'gw.example.com'
          and st_disabled.get('reject_direct_ip') is True)

    _, st_dirty = status_case({'gateway_domain': 'localhost'})
    check('落盘非法主域名在 status 中降级为空串',
          st_dirty.get('gateway_domain') == '',
          f'实际={st_dirty.get("gateway_domain")!r}')
    check('主域名非法时不拼出域名 public_url',
          st_dirty.get('public_url') == 'https://<你的域名或公网IP>:8443/',
          f'实际={st_dirty.get("public_url")!r}')
finally:
    _ur.urlopen = _orig_urlopen

# ─────────────────────────────────────────────────────────────
sec('7. /api/gateway/config 完整读写、规范化、校验与回滚')

api_base = {
    **copy.deepcopy(app.DEFAULT_CONFIG),
    'gateway_enabled': True, 'gateway_port': 8443, 'auth_api_port': 8444,
    'auth_session_timeout': 1800, 'auth_absolute_timeout': 43200,
    'auth_lan_bypass': False,
    'gateway_reject_direct_ip': False, 'gateway_domain': '',
    'reverse_proxy': {
        'settings': {'default_cert_id': '', 'tls_min_version': 'TLSv1.2',
                     'base_domain': 'home.example'},
        'certificates': [],
        'rules': [valid_rp_rule()],
    },
}
td_a, cfg_a, client_a, orig_cfg_a, orig_hooks_a = setup_client(api_base)
orig_deploy = app._deploy_gateway_nginx
orig_apply_rules = app._apply_ruleset
captured = []
try:
    def fake_deploy(cfg=None):
        captured.append(copy.deepcopy(cfg))
        return True, 'ok'

    app._deploy_gateway_nginx = fake_deploy
    app._apply_ruleset = lambda cfg: (True, 'ok')

    ok_payload = {
        'gateway_enabled': True,
        'gateway_port': 9443,
        'auth_session_timeout': 1800,
        'auth_absolute_timeout': 43200,
        'auth_lan_bypass': False,
        'gateway_reject_direct_ip': True,
        'gateway_domain': '  GW.Example.COM.  ',
    }
    r = client_a.post('/api/gateway/config', json=ok_payload)
    body = r.get_json() or {}
    data = body.get('data') or {}
    check('合法配置 POST 返回 200', r.status_code == 200,
          f'HTTP {r.status_code} {r.get_data(as_text=True)[:240]}')
    check('deploy 收到规范化后的主域名',
          bool(captured) and captured[-1].get('gateway_domain') == 'gw.example.com',
          f'实际={captured[-1].get("gateway_domain") if captured else None!r}')
    check('deploy 收到布尔 true',
          bool(captured) and captured[-1].get('gateway_reject_direct_ip') is True)
    disk_a = json.load(open(cfg_a, encoding='utf-8'))
    check('磁盘落盘规范化后的主域名',
          disk_a.get('gateway_domain') == 'gw.example.com',
          f'实际={disk_a.get("gateway_domain")!r}')
    check('磁盘落盘 reject 开关 true',
          disk_a.get('gateway_reject_direct_ip') is True)
    check('数字字段未被新布尔校验误伤',
          disk_a.get('gateway_port') == 9443,
          f'实际={disk_a.get("gateway_port")!r}')
    warning = data.get('warning') or ''
    check('warning 提示通过主域名地址访问网关',
          'https://gw.example.com:9443/' in warning, f'warning={warning!r}')
    check('warning 提醒 DNS / 证书 / 5443 面板不受影响',
          'DNS' in warning and '证书' in warning and '5443' in warning,
          f'warning={warning!r}')

    # 空串/空白规范化
    r = client_a.post('/api/gateway/config', json={
        'gateway_enabled': True, 'gateway_port': 9443,
        'auth_session_timeout': 1800, 'auth_absolute_timeout': 43200,
        'auth_lan_bypass': False,
        'gateway_reject_direct_ip': False,
        'gateway_domain': '   ',
    })
    disk_a = json.load(open(cfg_a, encoding='utf-8'))
    check('空白主域名归一为空串并保存', r.status_code == 200
          and disk_a.get('gateway_domain') == '',
          f'HTTP {r.status_code} disk={disk_a.get("gateway_domain")!r}')

    # 严格 bool：整数 / 字符串不能混进来
    for bad_bool in (1, 0, 'true', None):
        before_calls = len(captured)
        r = client_a.post('/api/gateway/config', json={
            'gateway_reject_direct_ip': bad_bool,
            'gateway_domain': 'gw.example.com',
        })
        check(f'POST gateway_reject_direct_ip={bad_bool!r} 返回 400',
              r.status_code == 400, f'HTTP {r.status_code}')
        check(f'非法 bool {bad_bool!r} 未触发 deploy',
              len(captured) == before_calls)
        disk_chk = json.load(open(cfg_a, encoding='utf-8'))
        check(f'非法 bool {bad_bool!r} 未污染磁盘配置',
              disk_chk.get('gateway_domain') == '')

    # 开启但主域名为空 / 非法 / 冲突
    before_calls = len(captured)
    r = client_a.post('/api/gateway/config', json={
        'gateway_reject_direct_ip': True, 'gateway_domain': ''})
    msg = (r.get_json() or {}).get('message') or ''
    check('开启禁直连但主域名为空返回 400',
          r.status_code == 400 and 'gateway_domain' in msg,
          f'HTTP {r.status_code} message={msg[:160]!r}')
    check('主域名为空时未触发 deploy', len(captured) == before_calls)

    r = client_a.post('/api/gateway/config', json={
        'gateway_reject_direct_ip': False, 'gateway_domain': 'localhost'})
    msg = (r.get_json() or {}).get('message') or ''
    check('非法主域名 localhost 返回 400',
          r.status_code == 400 and 'gateway_domain' in msg,
          f'HTTP {r.status_code} message={msg[:160]!r}')
    check('非法主域名未触发 deploy', len(captured) == before_calls)

    r = client_a.post('/api/gateway/config', json={
        'gateway_reject_direct_ip': True, 'gateway_domain': 'SiYuan.Home.Example'})
    msg = (r.get_json() or {}).get('message') or ''
    check('主域名与已启用服务域名冲突返回 400',
          r.status_code == 400 and '冲突' in msg,
          f'HTTP {r.status_code} message={msg[:200]!r}')
    check('冲突配置未触发 deploy', len(captured) == before_calls)

    # deploy 失败必须不落盘（沿用原有顺序与回滚机制）
    disk_before = json.load(open(cfg_a, encoding='utf-8'))
    app._deploy_gateway_nginx = lambda cfg=None: (False, 'nginx 配置校验失败：syntax error')
    r = client_a.post('/api/gateway/config', json={
        'gateway_reject_direct_ip': True,
        'gateway_domain': 'gw.example.com',
    })
    disk_after = json.load(open(cfg_a, encoding='utf-8'))
    check('deploy 失败返回 500', r.status_code == 500, f'HTTP {r.status_code}')
    check('deploy 失败不落盘新域名/开关',
          disk_after.get('gateway_domain') == disk_before.get('gateway_domain')
          and disk_after.get('gateway_reject_direct_ip') == disk_before.get('gateway_reject_direct_ip'))
finally:
    app.CONFIG_PATH = orig_cfg_a
    app.app.before_request_funcs[None] = orig_hooks_a
    app._deploy_gateway_nginx = orig_deploy
    app._apply_ruleset = orig_apply_rules
    shutil.rmtree(td_a, ignore_errors=True)

# ─────────────────────────────────────────────────────────────
sec('8. 前端 HTML / JS 绑定检查')

check('app.js gw 默认含 gateway_reject_direct_ip: false',
      re.search(r'gateway_reject_direct_ip:\s*false', APP_JS) is not None)
check('app.js gw 默认含 gateway_domain 空串',
      re.search(r"gateway_domain:\s*''", APP_JS) is not None)
check('app.js gw 默认含 suggested_base_domain 空串',
      re.search(r"suggested_base_domain:\s*''", APP_JS) is not None)
check('loadGatewayStatus 读取 reject_direct_ip / 旧键',
      "pick('reject_direct_ip', 'gateway_reject_direct_ip')" in APP_JS)
check('loadGatewayStatus 读取 gateway_domain',
      "pick('gateway_domain')" in APP_JS)
check('loadGatewayStatus 读取 suggested_base_domain',
      "pick('suggested_base_domain')" in APP_JS)
check('loadGatewayStatus 回填三个字段',
      'this.gw.gateway_reject_direct_ip = rejectDirect === true' in APP_JS
      and "this.gw.gateway_domain = String(gwDomain || '')" in APP_JS
      and "this.gw.suggested_base_domain = String(suggestedBase || '')" in APP_JS)
check('gwStatus 摘要体现禁止 IP 直连与主域名',
      '禁止 IP 直连' in APP_JS and "gateway_domain || '未填主域名'" in APP_JS)
check('saveGatewayConfig 前置校验：开启但未填主域名不提交',
      'if (this.gw.gateway_reject_direct_ip && !gwDomain)' in APP_JS
      and '必须填写网关主域名' in APP_JS)
check('saveGatewayConfig payload 带上新字段并 trim 主域名',
      'gateway_reject_direct_ip: !!this.gw.gateway_reject_direct_ip' in APP_JS
      and 'gateway_domain: gwDomain' in APP_JS
      and "const gwDomain = String(this.gw.gateway_domain || '').trim();" in APP_JS)

check('index.html 有禁止 IP / 未知域名直连开关',
      'x-model="gw.gateway_reject_direct_ip"' in INDEX_HTML
      and '禁止 IP / 未知域名直连（仅允许已配置域名访问）' in INDEX_HTML)
check('index.html 有网关主域名输入框',
      'x-model="gw.gateway_domain"' in INDEX_HTML
      and '网关主域名' in INDEX_HTML)
check('index.html placeholder 根据 suggested_base_domain 动态提示',
      'gw.suggested_base_domain' in INDEX_HTML and 'gw.example.com' in INDEX_HTML)
check('index.html 说明 TLS 握手级拒绝 / 证书域名 / 5443 面板不受影响',
      'TLS 握手级拒绝' in INDEX_HTML and '不下发证书' in INDEX_HTML
      and '5443 面板不受影响' in INDEX_HTML)
check('index.html 新控件受 gwLoaded / gwSaving 约束',
      re.search(r'x-model="gw\.gateway_domain"[\s\S]{0,160}:disabled="!gwLoaded \|\| gwSaving"',
                INDEX_HTML) is not None)

# ─────────────────────────────────────────────────────────────
sec('9. deploy.sh SNI 探测逻辑检查')

check('deploy.sh 读取 gateway_reject_direct_ip / gateway_domain',
      "@.gateway_reject_direct_ip" in DEPLOY_SH
      and "@.gateway_domain" in DEPLOY_SH)
check('deploy.sh 只在开关为 true/1 且主域名非空时启用 SNI 探测',
      'if [ -n "$gw_domain_cfg" ] && { [ "$gw_reject_cfg" = "true" ] || [ "$gw_reject_cfg" = "1" ]; }; then'
      in DEPLOY_SH)
check('deploy.sh 用 --resolve 验证合法域名入口',
      "--resolve '${gw_domain_cfg}:${gw_port_cfg}:127.0.0.1'" in DEPLOY_SH
      and "'https://${gw_domain_cfg}:${gw_port_cfg}/'" in DEPLOY_SH)
check('deploy.sh 校验合法域名返回 200',
      'check_eq "网关合法域名入口 HTTPS 返回 200" "200" "$sni_code"' in DEPLOY_SH)
check('deploy.sh 校验 IP 直连返回 000（TLS 握手拒绝）',
      'check_eq "网关 IP 直连被 TLS 握手拒绝（返回 000）" "000" "$ip_code"' in DEPLOY_SH)
check('deploy.sh 未开启时保留原有 IP HTTPS 200 校验',
      'gcode="$(rssh "curl -sk -o /dev/null -w \'%{http_code}\' --max-time 8 https://127.0.0.1:${gw_port_cfg}/" || true)"'
      in DEPLOY_SH
      and 'check_eq "网关 HTTPS 返回 200" "200" "$gcode"' in DEPLOY_SH)

r_bash = subprocess.run(['bash', '-n', os.path.join(ROOT, 'tools', 'deploy.sh')],
                        capture_output=True, text=True, timeout=30)
check('bash -n tools/deploy.sh 通过', r_bash.returncode == 0,
      (r_bash.stderr or '')[:200])

print()
print(f'通过 {len(PASS)} / 失败 {len(FAIL)}')
if FAIL:
    print('失败项:')
    for f in FAIL:
        print('  - ' + f)
    sys.exit(1)
print('全部通过')
