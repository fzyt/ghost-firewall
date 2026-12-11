#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口敲门成功邮件通知的行为级判据（沙箱内跑，绝不碰真机或真实外网 SMTP）。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_knock_notify.py
"""
import importlib.util as ilu
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time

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


SANDBOX = tempfile.mkdtemp(prefix='knock-notify-test-')
SECRET_FILE = os.path.join(SANDBOX, 'smtp-secret')
os.environ['NFTWEB_SMTP_SECRET_FILE'] = SECRET_FILE

sys.path.insert(0, BACKEND)
import knock_notify  # noqa: E402

knock_notify.SMTP_SECRET_PATH = SECRET_FILE


# ══════════════════════════════════════════════════════════════
sec('1. 凭据文件 0600 权限隔离与脱敏视图')
# ══════════════════════════════════════════════════════════════
check('初始无授权码', knock_notify.has_smtp_password() is False)
knock_notify.write_smtp_password('abcd1234efgh5678')
check('写入后 has_smtp_password=True', knock_notify.has_smtp_password() is True)
mode = stat.S_IMODE(os.stat(SECRET_FILE).st_mode)
check('授权码文件权限严格为 0600', mode == 0o600, oct(mode))
check('读回授权码一致', knock_notify.read_smtp_password() == 'abcd1234efgh5678')

view = knock_notify.get_notify_view({})
check('脱敏视图含 password_set=True 且无明文密码',
      view['password_set'] is True
      and 'smtp_password' not in view
      and 'abcd1234efgh5678' not in json.dumps(view))

# 拒绝含换行控制字符的授权码
bad_pwd = False
try:
    knock_notify.write_smtp_password('abc\ndef')
except knock_notify.KnockNotifyError:
    bad_pwd = True
check('拒绝含控制字符的授权码', bad_pwd)

knock_notify.clear_smtp_password()
check('清除后 has_smtp_password=False', knock_notify.has_smtp_password() is False)


# ══════════════════════════════════════════════════════════════
sec('2. 配置校验与头注入拦截')
# ══════════════════════════════════════════════════════════════
for desc, payload, pwd_ok in [
    ('启用但无授权码被拒', {'enabled': True, 'smtp_host': 'smtp.qq.com', 'smtp_port': 465, 'smtp_security': 'ssl', 'smtp_user': 'a@qq.com'}, False),
    ('启用但无发件邮箱被拒', {'enabled': True, 'smtp_host': 'smtp.qq.com', 'smtp_port': 465, 'smtp_security': 'ssl', 'smtp_user': ''}, True),
    ('非法邮箱格式被拒', {'enabled': False, 'smtp_user': 'not-an-email'}, False),
    ('收件邮箱头注入被拒', {'enabled': False, 'to_email': 'a@qq.com\r\nBcc: evil@x.com'}, False),
    ('非法端口被拒', {'enabled': False, 'smtp_port': 70000}, False),
    ('非法加密方式被拒', {'enabled': False, 'smtp_security': 'rot13'}, False),
    ('负冷却时间被拒', {'enabled': False, 'cooldown_seconds': -1}, False),
]:
    raised = False
    try:
        knock_notify.validate_notify_config(payload, password_available=pwd_ok)
    except knock_notify.KnockNotifyError:
        raised = True
    check(desc, raised)

ok_cfg = knock_notify.validate_notify_config({
    'enabled': True,
    'wan_only': True,
    'smtp_host': 'smtp.qq.com',
    'smtp_port': 465,
    'smtp_security': 'ssl',
    'smtp_user': '123456@qq.com',
    'to_email': '',
    'cooldown_seconds': 60,
}, password_available=True)
check('合法 QQ 邮箱配置通过校验',
      ok_cfg['enabled'] is True and ok_cfg['smtp_host'] == 'smtp.qq.com' and ok_cfg['smtp_port'] == 465)

# 邮件头换行注入拦截
hdr_err = False
try:
    knock_notify._safe_header_text('ok\r\nBcc: bad@x.com')
except knock_notify.KnockNotifyError:
    hdr_err = True
check('邮件头 CR/LF 注入被拦截', hdr_err)


# ══════════════════════════════════════════════════════════════
sec('3. 内核日志解析、WAN 过滤与冷却去重')
# ══════════════════════════════════════════════════════════════
ev_wan4 = knock_notify.parse_knock_log_line(
    'Fri Dec 11 09:50:12 2026 kern.info kernel: [1234.56] [WAN-KNOCK4-SUCCEED] IN=eth0 OUT= SRC=183.141.10.20 DST=192.168.100.193 PROTO=UDP'
)
check('解析 WAN IPv4 敲门成功日志',
      ev_wan4 and ev_wan4['scope'] == 'WAN' and ev_wan4['src_ip'] == '183.141.10.20' and ev_wan4['family'] == 'IPv4')

ev_wan6 = knock_notify.parse_knock_log_line(
    'kern.info kernel: [WAN-KNOCK4-SUCCEED] IN=pppoe-wan SRC=240e:3b4:1234::1 DST=240e::2 PROTO=UDP'
)
check('解析 WAN IPv6 敲门成功日志',
      ev_wan6 and ev_wan6['scope'] == 'WAN' and ev_wan6['family'] == 'IPv6')

ev_lan = knock_notify.parse_knock_log_line(
    'kern.info kernel: [LAN-KNOCK4-SUCCEED] IN=br-lan SRC=192.168.100.50 DST=192.168.100.193 PROTO=UDP'
)
check('解析 LAN 敲门成功日志',
      ev_lan and ev_lan['scope'] == 'LAN' and ev_lan['src_ip'] == '192.168.100.50')

check('忽略非敲门成功日志（步骤 1~3 / 错误）',
      knock_notify.parse_knock_log_line('[KNOCK4-OK-S3] SRC=1.2.3.4') is None
      and knock_notify.parse_knock_log_line('[KNOCK-ERR-S4] SRC=1.2.3.4') is None)

# 冷却去重 + wan_only 过滤
sent_calls = []
notifier = knock_notify.KnockNotifier(
    config_loader=lambda: {
        'router_ip4': '192.168.100.193',
        'whitelist_timeout': 18000,
        'knock_notify': {
            'enabled': True,
            'wan_only': True,
            'smtp_host': 'smtp.qq.com',
            'smtp_port': 465,
            'smtp_security': 'ssl',
            'smtp_user': '123456@qq.com',
            'to_email': '',
            'cooldown_seconds': 60,
        },
    },
    sender=lambda settings, subject, body, secret_path=None: sent_calls.append((subject, body)),
    secret_path=SECRET_FILE,
)

wan_line = '[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=183.141.10.20 DST=192.168.100.193'
lan_line = '[LAN-KNOCK4-SUCCEED] IN=br-lan SRC=192.168.100.50 DST=192.168.100.193'
check('wan_only=True 时忽略 LAN 敲门', notifier.handle_log_line(lan_line, now=100.0) is False)
check('首次 WAN 敲门成功入队', notifier.handle_log_line(wan_line, now=100.0) is True)
check('冷却期内同 IP 再次敲门被去重', notifier.handle_log_line(wan_line, now=130.0) is False)
check('超过冷却期后同 IP 再次敲门正常入队', notifier.handle_log_line(wan_line, now=165.0) is True)

# 邮件主题与正文格式
subj, body = knock_notify.format_knock_email(ev_wan4, router_ip='192.168.100.193', whitelist_timeout=18000)
check('邮件主题含 WAN IPv4 且正文含来源 IP 与 5 小时',
      'WAN IPv4' in subj and '183.141.10.20' in body and '5 小时' in body)


# ══════════════════════════════════════════════════════════════
sec('4. 本地假 SMTP 服务器真实发信验证（smtplib 全链路）')
# ══════════════════════════════════════════════════════════════
def _start_fake_smtp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    captured = {'data': b'', 'auth': False}

    def _serve():
        try:
            srv.settimeout(5.0)
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            conn.sendall(b'220 fake-smtp.local ESMTP\r\n')
            buf = b''
            in_data = False
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if in_data:
                    if b'\r\n.\r\n' in buf:
                        captured['data'] = buf.split(b'\r\n.\r\n', 1)[0]
                        conn.sendall(b'250 OK\r\n')
                        in_data = False
                        buf = b''
                    continue
                while b'\r\n' in buf:
                    line, buf = buf.split(b'\r\n', 1)
                    up = line.upper()
                    if up.startswith(b'EHLO') or up.startswith(b'HELO'):
                        conn.sendall(b'250-fake-smtp.local\r\n250 AUTH PLAIN LOGIN\r\n')
                    elif up.startswith(b'AUTH '):
                        captured['auth'] = True
                        conn.sendall(b'235 Authentication successful\r\n')
                    elif up.startswith(b'MAIL FROM:') or up.startswith(b'RCPT TO:'):
                        conn.sendall(b'250 OK\r\n')
                    elif up == b'DATA':
                        in_data = True
                        conn.sendall(b'354 End data with <CR><LF>.<CR><LF>\r\n')
                        break
                    elif up == b'QUIT':
                        conn.sendall(b'221 Bye\r\n')
                        conn.close()
                        return
                    else:
                        conn.sendall(b'250 OK\r\n')
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, captured, t


smtp_port, captured, t_smtp = _start_fake_smtp()
knock_notify.write_smtp_password('test-auth-code-16')
res_test = knock_notify.send_test_email(
    {'router_ip4': '192.168.100.193'},
    override={
        'smtp_host': '127.0.0.1',
        'smtp_port': smtp_port,
        'smtp_security': 'plain',
        'smtp_user': 'sender@qq.com',
        'to_email': 'receiver@qq.com',
    },
)
t_smtp.join(timeout=3)
raw_mail = captured['data'].decode('utf-8', errors='replace')
check('真实 smtplib 走完 AUTH + DATA 发信全链路',
      captured['auth'] is True and res_test['to'] == 'receiver@qq.com' and 'From: sender@qq.com' in raw_mail and 'To: receiver@qq.com' in raw_mail)


# ══════════════════════════════════════════════════════════════
sec('5. Flask API 路由鉴权、保存隔离与测试发信')
# ══════════════════════════════════════════════════════════════
APP_TD = tempfile.mkdtemp(prefix='knock-notify-app-')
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
    'AUTH_API_PORT': '18450',
})

_spec = ilu.spec_from_file_location('_nftapp_kn', os.path.join(BACKEND, 'app.py'))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.knock_notify.SMTP_SECRET_PATH = SECRET_FILE

client = panel.app.test_client()
LAN_ENV = {'REMOTE_ADDR': '192.168.100.2', 'wsgi.url_scheme': 'https'}
LAN_HDR = {'Origin': 'https://192.168.100.1:5443', 'Host': '192.168.100.1:5443'}

for method, path, payload in [
    ('GET', '/api/knock-notify/config', None),
    ('POST', '/api/knock-notify/config', {'enabled': False}),
    ('POST', '/api/knock-notify/test', {}),
]:
    resp = client.open(path, method=method, json=payload, headers=LAN_HDR, environ_base=LAN_ENV)
    check(f'未登录调用 {method} {path} 返回 401', resp.status_code == 401, f'status={resp.status_code}')

with client.session_transaction(base_url='https://192.168.100.1:5443') as sess:
    sess['authenticated'] = True
    sess['username'] = 'admin'
    sess['auth_epoch'] = panel._current_token_epoch()
    sess['last_active'] = time.time()

knock_notify.clear_smtp_password()
r_save_bad = client.post('/api/knock-notify/config', json={
    'enabled': True, 'smtp_host': 'smtp.qq.com', 'smtp_port': 465,
    'smtp_security': 'ssl', 'smtp_user': '123@qq.com',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('未填授权码尝试启用返回 400 + KNOCK_NOTIFY_INVALID',
      r_save_bad.status_code == 400 and r_save_bad.get_json().get('code') == 'KNOCK_NOTIFY_INVALID')

r_save_ok = client.post('/api/knock-notify/config', json={
    'enabled': True, 'wan_only': True, 'smtp_host': 'smtp.qq.com', 'smtp_port': 465,
    'smtp_security': 'ssl', 'smtp_user': '123@qq.com', 'smtp_password': 'my-secret-auth-code',
    'to_email': '456@qq.com', 'cooldown_seconds': 90,
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('保存完整配置返回 200 且 password_set=True',
      r_save_ok.status_code == 200 and r_save_ok.get_json()['data']['password_set'] is True)

cfg_disk = open(APP_CFG, encoding='utf-8').read()
check('config.json 磁盘内容绝不含授权码明文', 'my-secret-auth-code' not in cfg_disk)

r_get = client.get('/api/knock-notify/config', headers=LAN_HDR, environ_base=LAN_ENV)
j_get = r_get.get_json()
check('GET /api/knock-notify/config 返回配置且不含明文授权码',
      r_get.status_code == 200 and j_get['data']['smtp_user'] == '123@qq.com'
      and 'my-secret-auth-code' not in json.dumps(j_get))

smtp_port2, captured2, t_smtp2 = _start_fake_smtp()
r_test = client.post('/api/knock-notify/test', json={
    'smtp_host': '127.0.0.1', 'smtp_port': smtp_port2, 'smtp_security': 'plain',
    'smtp_user': '123@qq.com', 'to_email': '456@qq.com',
}, headers=LAN_HDR, environ_base=LAN_ENV)
t_smtp2.join(timeout=3)
check('POST /api/knock-notify/test 复用已存授权码发信成功',
      r_test.status_code == 200 and r_test.get_json()['success'] is True and captured2['auth'] is True)

shutil.rmtree(SANDBOX, ignore_errors=True)
shutil.rmtree(APP_TD, ignore_errors=True)

print(f'\n合计: ✅ {len(PASS)}   ❌ {len(FAIL)}')
sys.exit(0 if not FAIL else 1)
