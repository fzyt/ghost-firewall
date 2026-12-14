#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口敲门成功 Webhook 通知的行为级判据（沙箱内跑，绝不碰真机与真实外网）。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_knock_webhook.py

覆盖：5 种负载构造、钉钉/飞书签名、URL 安全校验、0600 凭据隔离与脱敏、
单开/双开分发互不阻塞、API 保存与测试端点。
Webhook 请求打到本机临时起的假 HTTP 服务器，不出网。
"""
import base64
import hashlib
import hmac
import http.server
import importlib.util as ilu
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BACKEND = os.path.join(ROOT, 'backend')

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    print(('  [PASS] ' if ok else '  [FAIL] ') + name +
          (('  -- %s' % detail) if detail else ''))


def sec(title):
    print('\n=== %s ===' % title)


SANDBOX = tempfile.mkdtemp(prefix='knock-webhook-test-')
SECRET_FILE = os.path.join(SANDBOX, 'webhook-secret')
os.environ['NFTWEB_WEBHOOK_SECRET_FILE'] = SECRET_FILE

sys.path.insert(0, BACKEND)
import knock_notify  # noqa: E402

knock_notify.WEBHOOK_SECRET_PATH = SECRET_FILE


# 独立实现的签名期望值（不调用被测函数，避免自己证明自己）
def expect_dingtalk_sign(ts_ms, secret):
    string_to_sign = ('%s\n%s' % (ts_ms, secret)).encode('utf-8')
    return base64.b64encode(
        hmac.new(secret.encode('utf-8'), string_to_sign, hashlib.sha256).digest()
    ).decode('utf-8')


def expect_feishu_sign(ts_s, secret):
    string_to_sign = ('%s\n%s' % (ts_s, secret)).encode('utf-8')
    return base64.b64encode(
        hmac.new(string_to_sign, b'', hashlib.sha256).digest()
    ).decode('utf-8')


# ── 本地假 HTTP 服务器（承接 Webhook 请求）────────────────────

class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length).decode('utf-8', errors='replace')
        parsed = urllib.parse.urlsplit(self.path)
        self.server.captured.append({
            'path': parsed.path,
            'query': urllib.parse.parse_qs(parsed.query),
            'body': body,
            'content_type': self.headers.get('Content-Type') or '',
        })
        payload = b'{"errcode":0,"errmsg":"ok"}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


SERVER = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
SERVER.captured = []
PORT = SERVER.server_address[1]
SERVER_THREAD = threading.Thread(target=SERVER.serve_forever, daemon=True)
SERVER_THREAD.start()
HOOK_URL = 'http://127.0.0.1:%d/hook?token=super-secret-token' % PORT


# ══════════════════════════════════════════════════════════════
sec('1. Webhook 地址安全校验')
# ══════════════════════════════════════════════════════════════
for desc, bad in [
    ('空地址被拒', ''),
    ('file:// 协议被拒', 'file:///etc/passwd'),
    ('ftp:// 协议被拒', 'ftp://host/x'),
    ('javascript: 被拒', 'javascript:alert(1)'),
    ('缺主机名被拒', 'https://'),
    ('含换行被拒', 'https://host/hook\nX-Injected: 1'),
    ('含回车被拒', 'https://host/hook\r\nX-Injected: 1'),
    ('含空格被拒', 'https://host/a b'),
    ('含制表符被拒', 'https://host/a\tb'),
]:
    raised = False
    try:
        knock_notify.validate_webhook_url(bad)
    except knock_notify.KnockNotifyError:
        raised = True
    check(desc, raised)

ok_urls = [
    'https://oapi.dingtalk.com/robot/send?access_token=abc',
    'http://127.0.0.1:18080/hook',
    'https://open.feishu.cn/open-apis/bot/v2/hook/xxxx',
]
for u in ok_urls:
    try:
        knock_notify.validate_webhook_url(u)
        good = True
    except knock_notify.KnockNotifyError:
        good = False
    check('合法地址通过校验: %s' % u[:40], good)

try:
    knock_notify.validate_webhook_url('https://host/' + 'a' * 3000)
    too_long = False
except knock_notify.KnockNotifyError:
    too_long = True
check('超长地址被拒', too_long)


# ══════════════════════════════════════════════════════════════
sec('2. 凭据 0600 隔离、脱敏视图与明文不外泄')
# ══════════════════════════════════════════════════════════════
check('初始无 Webhook 凭据', knock_notify.has_webhook_config() is False)

knock_notify.write_webhook_config(
    'https://oapi.dingtalk.com/robot/send?access_token=SUPERSECRET',
    'SIGN-SECRET',
    secret_path=SECRET_FILE,
)
check('写入后 has_webhook_config=True', knock_notify.has_webhook_config() is True)
mode = stat.S_IMODE(os.stat(SECRET_FILE).st_mode)
check('Webhook 凭据文件权限严格为 0600', mode == 0o600, oct(mode))

raw = open(SECRET_FILE, encoding='utf-8').read()
stored = json.loads(raw)
check('凭据文件是 JSON 且分 url/secret 两项',
      stored.get('url', '').startswith('https://oapi.dingtalk.com/')
      and stored.get('secret') == 'SIGN-SECRET')

view = knock_notify.get_notify_view({}, webhook_secret_path=SECRET_FILE)
check('脱敏视图只给 set/masked 标志',
      view['webhook_url_set'] is True
      and view['webhook_secret_set'] is True
      and view['webhook_url_masked'] == 'https://oapi.dingtalk.com/***')
check('脱敏视图绝不含地址或密钥明文',
      'SUPERSECRET' not in json.dumps(view)
      and 'SIGN-SECRET' not in json.dumps(view))
check('脱敏视图带 5 个 webhook_presets',
      len(view.get('webhook_presets') or []) == 5
      and {p['id'] for p in view['webhook_presets']}
      == {'generic', 'dingtalk', 'feishu', 'wecom', 'bark'})

masked = knock_notify.mask_webhook_url(
    'https://api.day.app/DEVICEKEY/标题/正文')
check('Bark 设备 key 不进脱敏结果', 'DEVICEKEY' not in masked)

knock_notify.clear_webhook_config(secret_path=SECRET_FILE)
check('清除后 has_webhook_config=False', knock_notify.has_webhook_config() is False)


# ══════════════════════════════════════════════════════════════
sec('3. 五种平台负载构造')
# ══════════════════════════════════════════════════════════════
EVENT = {
    'scope': 'WAN',
    'src_ip': '203.0.113.77',
    'family': 'IPv4',
    'time': '2026-12-14 10:00:00',
    'method': 'port_knock',
}

payload, query = knock_notify.build_webhook_request('generic', EVENT, host='192.168.100.193')
check('generic 含 event/method/scope/ip/timestamp/host/message',
      payload.get('event') == 'knock_success'
      and payload.get('method') == 'port_knock'
      and payload.get('scope') == 'WAN'
      and payload.get('ip') == '203.0.113.77'
      and payload.get('timestamp') == '2026-12-14 10:00:00'
      and payload.get('host') == '192.168.100.193'
      and '203.0.113.77' in payload.get('message', ''))

payload, query = knock_notify.build_webhook_request(
    'generic', dict(EVENT, method='spa_fwknop'))
check('generic 的 method 可切到 spa_fwknop（批次 3 预留）',
      payload.get('method') == 'spa_fwknop')

payload, query = knock_notify.build_webhook_request('dingtalk', EVENT, secret='S')
check('dingtalk 是 markdown 格式',
      payload.get('msgtype') == 'markdown'
      and 'title' in payload.get('markdown', {})
      and 'text' in payload.get('markdown', {}))

payload, query = knock_notify.build_webhook_request('feishu', EVENT, secret='S')
check('feishu 是 text 格式',
      payload.get('msg_type') == 'text'
      and 'text' in payload.get('content', {}))

payload, query = knock_notify.build_webhook_request('wecom', EVENT)
check('wecom 是 markdown 格式',
      payload.get('msgtype') == 'markdown'
      and 'content' in payload.get('markdown', {}))

payload, query = knock_notify.build_webhook_request('bark', EVENT)
check('bark 是 title/body/group 且 group=GhostFirewall',
      payload.get('title') == '端口敲门成功'
      and 'body' in payload
      and payload.get('group') == 'GhostFirewall')

payload, query = knock_notify.build_webhook_request('dingtalk', EVENT)
check('未配密钥时 dingtalk 不带签名参数', query == {})


# ══════════════════════════════════════════════════════════════
sec('4. 钉钉 / 飞书签名算法')
# ══════════════════════════════════════════════════════════════
fixed_ts = '1700000000000'
check('钉钉签名与规范一致',
      knock_notify._dingtalk_sign(fixed_ts, 'SEC') == expect_dingtalk_sign(fixed_ts, 'SEC'))

fixed_ts_s = '1700000000'
check('飞书签名与规范一致',
      knock_notify._feishu_sign(fixed_ts_s, 'SEC') == expect_feishu_sign(fixed_ts_s, 'SEC'))

check('钉钉与飞书签名算法不同（key/message 角色相反）',
      knock_notify._dingtalk_sign('1700000000', 'SEC')
      != knock_notify._feishu_sign('1700000000', 'SEC'))


# ══════════════════════════════════════════════════════════════
sec('5. 真实 HTTP 发送（本地假服务器，5 种平台各打一发）')
# ══════════════════════════════════════════════════════════════
for wtype in ('generic', 'dingtalk', 'feishu', 'wecom', 'bark'):
    SERVER.captured.clear()
    res = knock_notify.send_webhook(
        HOOK_URL, wtype, EVENT, secret='SIGN-SECRET', host='192.168.100.193'
    )
    ok = len(SERVER.captured) == 1 and res.get('status') == 200
    check('%s 真实 POST 成功' % wtype, ok,
          'captured=%d status=%s' % (len(SERVER.captured), res.get('status')))
    if not ok:
        continue
    cap = SERVER.captured[0]
    body = json.loads(cap['body'])
    check('%s 请求是 JSON POST' % wtype,
          cap['content_type'].startswith('application/json')
          and cap['path'] == '/hook')

    if wtype == 'generic':
        check('generic 服务端收到 knock_success 事件体',
              body.get('event') == 'knock_success'
              and body.get('ip') == '203.0.113.77'
              and body.get('host') == '192.168.100.193')
    elif wtype == 'dingtalk':
        ts = (cap['query'].get('timestamp') or [''])[0]
        sign = (cap['query'].get('sign') or [''])[0]
        check('钉钉签名随查询参数一起送达且可复算',
              ts.isdigit() and sign == expect_dingtalk_sign(ts, 'SIGN-SECRET'),
              'timestamp=%s' % ts)
    elif wtype == 'feishu':
        ts = str(body.get('timestamp') or '')
        check('飞书 timestamp/sign 在 JSON body 里且可复算',
              ts.isdigit()
              and body.get('sign') == expect_feishu_sign(ts, 'SIGN-SECRET'),
              'timestamp=%s' % ts)
    elif wtype == 'wecom':
        check('企业微信用例收到 markdown',
              body.get('msgtype') == 'markdown'
              and '203.0.113.77' in body.get('markdown', {}).get('content', ''))
    elif wtype == 'bark':
        check('Bark 用例收到 title/body/group',
              body.get('group') == 'GhostFirewall'
              and '203.0.113.77' in body.get('body', ''))

SERVER.captured.clear()
try:
    knock_notify.send_webhook('file:///etc/passwd', 'generic', EVENT)
    rejected = False
except knock_notify.KnockNotifyError:
    rejected = True
check('非法地址在发送前就被拦下（没出网）',
      rejected and len(SERVER.captured) == 0)


# ══════════════════════════════════════════════════════════════
sec('6. 单开 / 双开分发：两个通道互不阻塞')
# ══════════════════════════════════════════════════════════════
def make_notifier(mail_on, hook_on, slow=False):
    calls = {'email': [], 'webhook': []}

    def email_sender(settings, subject, body, secret_path=None):
        calls['email'].append(time.monotonic())
        return None

    def hook_sender(url, wtype, event, secret='', host='', timeout=10):
        if slow:
            time.sleep(1.0)
        calls['webhook'].append(time.monotonic())
        return {'status': 200}

    cfg = {
        'router_ip4': '192.168.100.193',
        'knock_notify': {
            'enabled': mail_on,
            'wan_only': True,
            'smtp_host': 'smtp.qq.com',
            'smtp_port': 465,
            'smtp_security': 'ssl',
            'smtp_user': 'a@qq.com',
            'to_email': '',
            'cooldown_seconds': 0,
            'webhook_enabled': hook_on,
            'webhook_type': 'generic',
        },
    }
    n = knock_notify.KnockNotifier(
        config_loader=lambda: cfg,
        sender=email_sender,
        secret_path=os.path.join(SANDBOX, 'smtp-secret'),
        webhook_sender=hook_sender,
        webhook_secret_path=SECRET_FILE,
    )
    return n, calls


def run_workers(n):
    """只起两个 worker 线程。

    不调 start()：它会连带起 watcher 去 logread/journalctl 读真机内核日志，
    沙箱里不能开。
    """
    for target in (n._worker_loop, n._webhook_worker_loop):
        threading.Thread(target=target, daemon=True).start()


# 只开邮件
n, calls = make_notifier(True, False)
run_workers(n)
n.handle_log_line('[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=203.0.113.10', now=100.0)
time.sleep(0.5)
check('只开邮件时只发邮件',
      len(calls['email']) == 1 and len(calls['webhook']) == 0)

# 只开 Webhook
n, calls = make_notifier(False, True)
run_workers(n)
n.handle_log_line('[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=203.0.113.11', now=100.0)
time.sleep(0.5)
check('只开 Webhook 时只发 Webhook',
      len(calls['email']) == 0 and len(calls['webhook']) == 1)

# 双开，且 Webhook 慢：邮件必须先落地，不能被拖住
n, calls = make_notifier(True, True, slow=True)
run_workers(n)
n.handle_log_line('[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=203.0.113.12', now=100.0)
time.sleep(0.4)
check('双开时邮件不等待慢速 Webhook',
      len(calls['email']) == 1 and len(calls['webhook']) == 0,
      'email=%d webhook=%d' % (len(calls['email']), len(calls['webhook'])))
time.sleep(1.0)
check('双开时 Webhook 最终也送达',
      len(calls['email']) == 1 and len(calls['webhook']) == 1)

# 公共触发入口 enqueue_event
n, calls = make_notifier(True, True)
run_workers(n)
ok = n.enqueue_event('WAN', '203.0.113.13', method='spa_fwknop', raw='raw-line')
time.sleep(0.5)
check('enqueue_event 投递到两个通道',
      ok is True and len(calls['email']) == 1 and len(calls['webhook']) == 1)

# 一个通道炸了，另一个照跑
def boom_email(settings, subject, body, secret_path=None):
    raise RuntimeError('smtp down')


def boom_hook(url, wtype, event, secret='', host='', timeout=10):
    raise RuntimeError('hook down')


cfg = {
    'router_ip4': '192.168.100.193',
    'knock_notify': {
        'enabled': True, 'wan_only': True, 'cooldown_seconds': 0,
        'smtp_host': 'smtp.qq.com', 'smtp_port': 465, 'smtp_security': 'ssl',
        'smtp_user': 'a@qq.com', 'to_email': '',
        'webhook_enabled': True, 'webhook_type': 'generic',
    },
}
n = knock_notify.KnockNotifier(
    config_loader=lambda: cfg,
    sender=boom_email,
    webhook_sender=boom_hook,
    webhook_secret_path=SECRET_FILE,
)
run_workers(n)
n.handle_log_line('[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=203.0.113.14', now=100.0)
time.sleep(0.6)
st = n.status()
check('两个通道各自记自己的错误，互不影响',
      'smtp down' in (st.get('last_error') or '')
      and 'hook down' in (st.get('last_webhook_error') or ''),
      'last_error=%s last_webhook_error=%s'
      % (st.get('last_error'), st.get('last_webhook_error')))


# ══════════════════════════════════════════════════════════════
sec('7. Flask API：保存隔离与测试端点')
# ══════════════════════════════════════════════════════════════
APP_TD = tempfile.mkdtemp(prefix='knock-webhook-app-')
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
    'AUTH_API_PORT': '18451',
})

_spec = ilu.spec_from_file_location('_nftapp_wh', os.path.join(BACKEND, 'app.py'))
panel = ilu.module_from_spec(_spec)
_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.knock_notify.WEBHOOK_SECRET_PATH = SECRET_FILE
# SMTP 授权码也指到沙箱，绝不碰真机的 /etc/nftables/smtp-secret
panel.knock_notify.SMTP_SECRET_PATH = os.path.join(APP_TD, 'smtp-secret')

client = panel.app.test_client()
LAN_ENV = {'REMOTE_ADDR': '192.168.100.2', 'wsgi.url_scheme': 'https'}
LAN_HDR = {'Origin': 'https://192.168.100.1:5443', 'Host': '192.168.100.1:5443'}

for method, path, payload in [
    ('GET', '/api/knock-notify/config', None),
    ('POST', '/api/knock-notify/config', {'enabled': False}),
    ('POST', '/api/knock-notify/test-webhook', {}),
]:
    resp = client.open(path, method=method, json=payload, headers=LAN_HDR, environ_base=LAN_ENV)
    check('未登录调用 %s %s 返回 401' % (method, path), resp.status_code == 401,
          'status=%s' % resp.status_code)

with client.session_transaction(base_url='https://192.168.100.1:5443') as sess:
    sess['authenticated'] = True
    sess['username'] = 'admin'
    sess['auth_epoch'] = panel._current_token_epoch()
    sess['last_active'] = time.time()

# Webhook 单独开：不碰 SMTP 授权码也能保存
r_save = client.post('/api/knock-notify/config', json={
    'enabled': False,
    'webhook_enabled': True,
    'webhook_type': 'dingtalk',
    'webhook_url': HOOK_URL,
    'webhook_secret': 'API-SIGN-SECRET',
}, headers=LAN_HDR, environ_base=LAN_ENV)
data = (r_save.get_json() or {}).get('data') or {}
check('单独开 Webhook 保存成功（不需要 SMTP 授权码）', r_save.status_code == 200)
check('保存响应回显 webhook_url_set/secret_set 与脱敏地址',
      data.get('webhook_url_set') is True
      and data.get('webhook_secret_set') is True
      and data.get('webhook_url_masked') == 'http://127.0.0.1:%d/***' % PORT)
check('保存响应绝不含地址或密钥明文',
      'super-secret-token' not in json.dumps(r_save.get_json())
      and 'API-SIGN-SECRET' not in json.dumps(r_save.get_json()))

disk = open(APP_CFG, encoding='utf-8').read()
check('config.json 磁盘内容不含 Webhook 地址与密钥',
      'super-secret-token' not in disk and 'API-SIGN-SECRET' not in disk)
check('config.json 里记下了 webhook_enabled/webhook_type',
      '"webhook_enabled":true' in disk.replace(' ', '')
      and '"webhook_type":"dingtalk"' in disk.replace(' ', ''))

mode = stat.S_IMODE(os.stat(SECRET_FILE).st_mode)
check('API 写入后凭据文件仍是 0600', mode == 0o600, oct(mode))

r_get = client.get('/api/knock-notify/config', headers=LAN_HDR, environ_base=LAN_ENV)
j_get = r_get.get_json() or {}
d_get = j_get.get('data') or {}
check('GET 配置返回脱敏地址而不回显明文',
      r_get.status_code == 200
      and d_get.get('webhook_url_set') is True
      and d_get.get('webhook_url_masked') == 'http://127.0.0.1:%d/***' % PORT
      and 'super-secret-token' not in json.dumps(j_get))
check('GET 配置带回 5 个 webhook_presets',
      len(d_get.get('webhook_presets') or []) == 5)

# 非法地址被拒
r_bad = client.post('/api/knock-notify/config', json={
    'webhook_enabled': True, 'webhook_type': 'generic',
    'webhook_url': 'file:///etc/passwd',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('保存非法 Webhook 地址返回 400 + KNOCK_NOTIFY_INVALID',
      r_bad.status_code == 400
      and (r_bad.get_json() or {}).get('code') == 'KNOCK_NOTIFY_INVALID')

# 已经存过地址时，启用开关不重填地址应当沿用旧值
r_reuse = client.post('/api/knock-notify/config', json={
    'enabled': False, 'webhook_enabled': True, 'webhook_type': 'generic',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('启用 Webhook 不重填地址时沿用已保存的地址',
      r_reuse.status_code == 200
      and (r_reuse.get_json() or {}).get('data', {}).get('webhook_url_set') is True)

# 邮件 + Webhook 双开：两套凭据各走各的，互不牵连
r_both = client.post('/api/knock-notify/config', json={
    'enabled': True, 'wan_only': True,
    'smtp_host': 'smtp.qq.com', 'smtp_port': 465, 'smtp_security': 'ssl',
    'smtp_user': '123@qq.com', 'smtp_password': 'mail-auth-code-16',
    'webhook_enabled': True, 'webhook_type': 'feishu',
    'webhook_url': HOOK_URL, 'webhook_secret': 'FEISHU-SIGN',
}, headers=LAN_HDR, environ_base=LAN_ENV)
d_both = (r_both.get_json() or {}).get('data') or {}
check('邮件与 Webhook 双开保存成功',
      r_both.status_code == 200
      and d_both.get('enabled') is True
      and d_both.get('webhook_enabled') is True
      and d_both.get('webhook_type') == 'feishu')
check('双开时两套凭据各自落 0600 文件',
      stat.S_IMODE(os.stat(panel.knock_notify.SMTP_SECRET_PATH).st_mode) == 0o600
      and stat.S_IMODE(os.stat(SECRET_FILE).st_mode) == 0o600)
disk_both = open(APP_CFG, encoding='utf-8').read()
check('双开时 config.json 仍不含两套明文凭据',
      'mail-auth-code-16' not in disk_both
      and 'super-secret-token' not in disk_both
      and 'FEISHU-SIGN' not in disk_both)

# 测试端点：真发一发到本地假服务器
SERVER.captured.clear()
r_test = client.post('/api/knock-notify/test-webhook', json={
    'webhook_type': 'dingtalk',
    'webhook_url': HOOK_URL,
    'webhook_secret': 'API-SIGN-SECRET',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('POST /api/knock-notify/test-webhook 发送成功',
      r_test.status_code == 200
      and (r_test.get_json() or {}).get('success') is True
      and len(SERVER.captured) == 1)
if SERVER.captured:
    cap = SERVER.captured[0]
    ts = (cap['query'].get('timestamp') or [''])[0]
    sign = (cap['query'].get('sign') or [''])[0]
    check('测试端点用保存的密钥按钉钉规范签名',
          sign == expect_dingtalk_sign(ts, 'API-SIGN-SECRET'))
    check('测试端点响应只给脱敏地址',
          (r_test.get_json() or {}).get('data', {}).get('url_masked')
          == 'http://127.0.0.1:%d/***' % PORT)

# 复用已保存的凭据（不传地址）
SERVER.captured.clear()
r_test2 = client.post('/api/knock-notify/test-webhook', json={
    'webhook_type': 'dingtalk',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('测试端点可复用已保存的地址与密钥',
      r_test2.status_code == 200 and len(SERVER.captured) == 1)

# 没有地址可用时返回 400
client.post('/api/knock-notify/config', json={
    'enabled': False, 'webhook_enabled': False, 'webhook_type': 'generic',
    'clear_webhook': True,
}, headers=LAN_HDR, environ_base=LAN_ENV)
r_test3 = client.post('/api/knock-notify/test-webhook', json={
    'webhook_type': 'generic',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('没有任何地址时测试端点返回 400 + KNOCK_WEBHOOK_TEST_FAILED',
      r_test3.status_code == 400
      and (r_test3.get_json() or {}).get('code') == 'KNOCK_WEBHOOK_TEST_FAILED')

# 凭据已清空后再启用：没有地址可用，必须被拒
r_nourl = client.post('/api/knock-notify/config', json={
    'enabled': False, 'webhook_enabled': True, 'webhook_type': 'generic',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('没有任何地址时启用 Webhook 返回 400 + KNOCK_NOTIFY_INVALID',
      r_nourl.status_code == 400
      and (r_nourl.get_json() or {}).get('code') == 'KNOCK_NOTIFY_INVALID')

SERVER.shutdown()
shutil.rmtree(SANDBOX, ignore_errors=True)
shutil.rmtree(APP_TD, ignore_errors=True)

print('\n合计: 通过 %d   失败 %d' % (len(PASS), len(FAIL)))
if FAIL:
    for f in FAIL:
        print('  [FAIL] ' + f)
sys.exit(0 if not FAIL else 1)
