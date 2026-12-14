#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DDNS 更新的 Webhook 通知（行为级判据，沙箱内跑，绝不碰真机与真实外网）。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_ddns_webhook_notify.py

覆盖：
  · 两个新开关（webhook_on_ddns_update / webhook_ddns_include_ip）的读写
  · 5 种平台负载在「含 IP」与「隐藏 IP」两种模式下的内容
    （隐藏模式下序列化结果里**绝对不能**出现新旧 IP 明文）
  · 钉钉 / 飞书加签在 DDNS 通知下照常生效
  · 开关关闭时压根不发请求
  · 面板侧 _aliyun_ddns_update：新增/更新会通知，IP 没变绝不通知，
    通知自己炸了也不影响 DDNS 返回成功
  · cron 脚本模板：语法编译通过、regen_ddns_script.py 提取得到、通知钩子在位
  · 通用 ddns-scripts 日志的解析与触发（带冷却）
  · API：配置读写两个新字段、test-webhook 的 event_type=ddns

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


SANDBOX = tempfile.mkdtemp(prefix='ddns-webhook-test-')
SECRET_FILE = os.path.join(SANDBOX, 'webhook-secret')
CFG_FILE = os.path.join(SANDBOX, 'firewall-config.json')
os.environ['NFTWEB_WEBHOOK_SECRET_FILE'] = SECRET_FILE

sys.path.insert(0, BACKEND)
import knock_notify  # noqa: E402

knock_notify.WEBHOOK_SECRET_PATH = SECRET_FILE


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
threading.Thread(target=SERVER.serve_forever, daemon=True).start()
HOOK_URL = 'http://127.0.0.1:%d/hook?token=super-secret-token' % PORT

NEW_IP = '203.0.113.10'
OLD_IP = '203.0.113.9'


def notify_cfg(webhook_enabled=True, on_ddns=True, include_ip=True, wtype='generic'):
    """造一份通知配置（完整防火墙配置形态）。"""
    return {
        'router_ip4': '192.168.100.193',
        'knock_notify': {
            'enabled': False,
            'wan_only': True,
            'smtp_host': 'smtp.qq.com',
            'smtp_port': 465,
            'smtp_security': 'ssl',
            'smtp_user': '',
            'to_email': '',
            'cooldown_seconds': 60,
            'webhook_enabled': webhook_enabled,
            'webhook_type': wtype,
            'webhook_on_ddns_update': on_ddns,
            'webhook_ddns_include_ip': include_ip,
        },
    }


# ══════════════════════════════════════════════════════════════
sec('1. 两个新开关的校验、归一化与脱敏视图')
# ══════════════════════════════════════════════════════════════
check('默认配置里 DDNS 通知默认关闭、默认含 IP',
      knock_notify.DEFAULT_NOTIFY_CONFIG['webhook_on_ddns_update'] is False
      and knock_notify.DEFAULT_NOTIFY_CONFIG['webhook_ddns_include_ip'] is True)

clean = knock_notify.validate_notify_config({
    'enabled': False,
    'webhook_enabled': True,
    'webhook_type': 'generic',
    'webhook_on_ddns_update': True,
    'webhook_ddns_include_ip': False,
}, webhook_url_available=True)
check('validate_notify_config 归一化两个布尔项',
      clean.get('webhook_on_ddns_update') is True
      and clean.get('webhook_ddns_include_ip') is False)

clean_def = knock_notify.validate_notify_config({'enabled': False})
check('不传时取默认值（DDNS 通知关、含 IP）',
      clean_def.get('webhook_on_ddns_update') is False
      and clean_def.get('webhook_ddns_include_ip') is True)

view = knock_notify.get_notify_view(notify_cfg(include_ip=False),
                                 webhook_secret_path=SECRET_FILE)
check('脱敏视图带出两个开关',
      view.get('webhook_on_ddns_update') is True
      and view.get('webhook_ddns_include_ip') is False)

merged = knock_notify.merge_notify_config({'knock_notify': {'webhook_on_ddns_update': True}})
check('merge_notify_config 认得新字段（旧配置文件缺字段时回落默认值）',
      merged.get('webhook_on_ddns_update') is True
      and merged.get('webhook_ddns_include_ip') is True)


# ══════════════════════════════════════════════════════════════
sec('2. 五种平台负载：含 IP 模式')
# ══════════════════════════════════════════════════════════════
payload, query = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', 'home', 'A',
    new_ip=NEW_IP, old_ip=OLD_IP, action='update', include_ip=True,
    timestamp='2026-12-15 10:00:00', hostname='192.168.100.193')
check('generic 含 event/action/domain/rr/fqdn/record_type/ip/old_ip 等字段',
      payload.get('event') == 'ddns_update'
      and payload.get('action') == 'update'
      and payload.get('domain') == 'example.com'
      and payload.get('rr') == 'home'
      and payload.get('fqdn') == 'home.example.com'
      and payload.get('record_type') == 'A'
      and payload.get('ip') == NEW_IP
      and payload.get('old_ip') == OLD_IP
      and payload.get('ip_included') is True
      and payload.get('timestamp') == '2026-12-15 10:00:00'
      and payload.get('host') == '192.168.100.193',
      json.dumps(payload, ensure_ascii=False)[:120])

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', 'home', 'A', new_ip=NEW_IP, action='add')
check('action=add 原样保留', payload.get('action') == 'add')

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', 'home', 'A', new_ip=NEW_IP, action='whatever')
check('非法 action 归一成 update', payload.get('action') == 'update')

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', '', 'A', new_ip=NEW_IP)
check('rr 为空时 fqdn 就是域名本身', payload.get('fqdn') == 'example.com')

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', '@', 'A', new_ip=NEW_IP)
check('rr 为 @ 时 fqdn 也是域名本身', payload.get('fqdn') == 'example.com')

for wtype in ('generic', 'dingtalk', 'feishu', 'wecom', 'bark'):
    payload, _ = knock_notify.build_ddns_webhook_payload(
        wtype, 'example.com', 'home', 'A',
        new_ip=NEW_IP, old_ip=OLD_IP, include_ip=True)
    blob = json.dumps(payload, ensure_ascii=False)
    check('%s 含 IP 模式带出新旧 IP' % wtype,
          NEW_IP in blob and OLD_IP in blob)


# ══════════════════════════════════════════════════════════════
sec('3. 五种平台负载：隐藏 IP 模式（严格隐私）')
# ══════════════════════════════════════════════════════════════
for wtype in ('generic', 'dingtalk', 'feishu', 'wecom', 'bark'):
    payload, _ = knock_notify.build_ddns_webhook_payload(
        wtype, 'example.com', 'home', 'A',
        new_ip=NEW_IP, old_ip=OLD_IP, include_ip=False)
    blob = json.dumps(payload, ensure_ascii=False)
    check('%s 隐藏模式里**没有**新旧 IP 明文' % wtype,
          NEW_IP not in blob and OLD_IP not in blob,
          blob[:160])
    check('%s 隐藏模式仍说明域名与记录类型' % wtype,
          'home.example.com' in blob and 'A' in blob)

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', 'home', 'A', new_ip=NEW_IP, include_ip=False)
check('generic 隐藏模式不带 ip/old_ip 字段且 ip_included=False',
      'ip' not in payload and 'old_ip' not in payload
      and payload.get('ip_included') is False)

payload, _ = knock_notify.build_ddns_webhook_payload(
    'generic', 'example.com', 'home', 'A', new_ip=NEW_IP, include_ip=False)
check('隐藏模式的文案写明「已按配置隐藏 IP」',
      '已按配置隐藏 IP' in payload.get('message', ''),
      payload.get('message', ''))


# ══════════════════════════════════════════════════════════════
sec('4. 钉钉 / 飞书加签在 DDNS 通知下照常生效')
# ══════════════════════════════════════════════════════════════
payload, query = knock_notify.build_ddns_webhook_payload(
    'dingtalk', 'example.com', 'home', 'A', new_ip=NEW_IP, secret='DDNS-SIGN')
ts = str(query.get('timestamp') or '')
sign = str(query.get('sign') or '')
check('钉钉 DDNS 负载带可复算的签名',
      ts.isdigit() and sign == expect_dingtalk_sign(ts, 'DDNS-SIGN'),
      'timestamp=%s' % ts)

payload, _ = knock_notify.build_ddns_webhook_payload(
    'feishu', 'example.com', 'home', 'A', new_ip=NEW_IP, secret='DDNS-SIGN')
ts_s = str(payload.get('timestamp') or '')
check('飞书 DDNS 负载带可复算的签名',
      ts_s.isdigit() and payload.get('sign') == expect_feishu_sign(ts_s, 'DDNS-SIGN'),
      'timestamp=%s' % ts_s)

payload, query = knock_notify.build_ddns_webhook_payload(
    'dingtalk', 'example.com', 'home', 'A', new_ip=NEW_IP)
check('没配加签密钥时不带签名参数', query == {})


# ══════════════════════════════════════════════════════════════
sec('5. 开关与真实发送（本地假服务器）')
# ══════════════════════════════════════════════════════════════
knock_notify.write_webhook_config(HOOK_URL, 'SIGN-SECRET', secret_path=SECRET_FILE)
check('Webhook 凭据文件权限严格 0600',
      stat.S_IMODE(os.stat(SECRET_FILE).st_mode) == 0o600)

SERVER.captured.clear()
ok, msg = knock_notify.send_ddns_webhook(
    notify_cfg(on_ddns=False), 'example.com', 'home', 'A', new_ip=NEW_IP,
    secret_path=SECRET_FILE)
check('webhook_on_ddns_update=False 时静默跳过',
      ok is False and msg == 'disabled' and len(SERVER.captured) == 0)

SERVER.captured.clear()
ok, msg = knock_notify.send_ddns_webhook(
    notify_cfg(webhook_enabled=False), 'example.com', 'home', 'A', new_ip=NEW_IP,
    secret_path=SECRET_FILE)
check('webhook_enabled=False 时静默跳过',
      ok is False and msg == 'disabled' and len(SERVER.captured) == 0)

SERVER.captured.clear()
ok, msg = knock_notify.send_ddns_webhook(
    notify_cfg(on_ddns=True), 'example.com', 'home', 'A', new_ip=NEW_IP,
    secret_path=SECRET_FILE)
check('两个开关都开时真的发出去了',
      ok is True and len(SERVER.captured) == 1, 'msg=%s' % msg)

if SERVER.captured:
    body = json.loads(SERVER.captured[0]['body'])
    check('generic 服务端收到 ddns_update 事件体',
          body.get('event') == 'ddns_update' and body.get('ip') == NEW_IP)

SERVER.captured.clear()
ok, msg = knock_notify.send_ddns_webhook(
    notify_cfg(on_ddns=True, include_ip=False), 'example.com', 'home', 'A',
    new_ip=NEW_IP, old_ip=OLD_IP, secret_path=SECRET_FILE)
check('隐藏 IP 模式也真的发出去了', ok is True and len(SERVER.captured) == 1)
if SERVER.captured:
    blob = SERVER.captured[0]['body']
    check('隐藏 IP 模式发出去的正文里没有 IP 明文',
          NEW_IP not in blob and OLD_IP not in blob, blob[:160])

# 没有地址可用
knock_notify.clear_webhook_config(secret_path=SECRET_FILE)
SERVER.captured.clear()
ok, msg = knock_notify.send_ddns_webhook(
    notify_cfg(on_ddns=True), 'example.com', 'home', 'A', new_ip=NEW_IP,
    secret_path=SECRET_FILE)
check('没有地址时静默跳过（不报错也不发请求）',
      ok is False and msg == 'disabled' and len(SERVER.captured) == 0)
knock_notify.write_webhook_config(HOOK_URL, 'SIGN-SECRET', secret_path=SECRET_FILE)


# ══════════════════════════════════════════════════════════════
sec('6. notify_ddns_updated：自动读配置、force、异常兜底')
# ══════════════════════════════════════════════════════════════
with open(CFG_FILE, 'w', encoding='utf-8') as f:
    json.dump(notify_cfg(on_ddns=True), f)
os.environ['NFTWEB_CONFIG_FILE'] = CFG_FILE

SERVER.captured.clear()
ok, msg = knock_notify.notify_ddns_updated(
    'example.com', 'home', 'A', new_ip=NEW_IP, old_ip=OLD_IP)
check('不传 config 时自动读配置文件并发出去',
      ok is True and len(SERVER.captured) == 1, 'msg=%s' % msg)

with open(CFG_FILE, 'w', encoding='utf-8') as f:
    json.dump(notify_cfg(on_ddns=False), f)
SERVER.captured.clear()
ok, msg = knock_notify.notify_ddns_updated('example.com', 'home', 'A', new_ip=NEW_IP)
check('配置里关掉 DDNS 通知时不发请求',
      ok is False and msg == 'disabled' and len(SERVER.captured) == 0)

SERVER.captured.clear()
ok, msg = knock_notify.notify_ddns_updated(
    'example.com', 'home', 'A', new_ip=NEW_IP, force=True)
check('force=True 时无视开关照样发（测试接口用）',
      ok is True and len(SERVER.captured) == 1, 'msg=%s' % msg)

with open(CFG_FILE, 'w', encoding='utf-8') as f:
    json.dump(notify_cfg(on_ddns=True), f)

_orig_send = knock_notify.send_ddns_webhook


def _boom_send(*a, **kw):
    raise RuntimeError('webhook down')


knock_notify.send_ddns_webhook = _boom_send
try:
    ok, msg = knock_notify.notify_ddns_updated('example.com', 'home', 'A', new_ip=NEW_IP)
    caught = True
except Exception as e:
    caught = False
    msg = str(e)
knock_notify.send_ddns_webhook = _orig_send
check('通知内部炸了也不抛异常（不影响 DDNS 主流程）',
      caught and ok is False and 'error' in msg, 'msg=%s' % msg)


# ══════════════════════════════════════════════════════════════
sec('7. 通用 ddns-scripts 日志解析与触发')
# ══════════════════════════════════════════════════════════════
for line, want_ip, want_domain in [
    ('Wed Dec 15 10:00:00 2026 daemon.info ddns: Update successful, hostname: home.example.com, ip: 198.51.100.7',
     '198.51.100.7', 'home.example.com'),
    ('ddns-scripts: Registered IP 198.51.100.8 for home.example.com',
     '198.51.100.8', 'home.example.com'),
    ('ddns: Update successful: shop.example.org -> 198.51.100.9',
     '198.51.100.9', 'shop.example.org'),
]:
    ev = knock_notify.parse_ddns_log_line(line)
    check('解析 DDNS 更新日志: %s' % line[-28:],
          ev is not None and ev.get('ip') == want_ip and ev.get('domain') == want_domain,
          json.dumps(ev, ensure_ascii=False) if ev else 'None')

for line in [
    'kernel: [WAN-KNOCK4-SUCCEED] SRC=203.0.113.5',
    'ddns: Update failed, host unreachable',
    'some random log line',
    '',
]:
    check('非 DDNS 更新日志不误判: %s' % (line[:32] or '(空行)'),
          knock_notify.parse_ddns_log_line(line) is None)

sent = []


def _ddns_spy(cfg, domain, rr, rtype, new_ip='', old_ip='', action='update',
              secret_path=None, force=False):
    sent.append({'domain': domain, 'rr': rr, 'rtype': rtype,
                 'new_ip': new_ip, 'action': action})
    return (True, 'sent')


notifier = knock_notify.KnockNotifier(
    config_loader=lambda: notify_cfg(on_ddns=True),
    webhook_secret_path=SECRET_FILE,
    ddns_sender=_ddns_spy,
)
ok = notifier.handle_log_line(
    'ddns: Update successful, hostname: home.example.com, ip: 198.51.100.7')
check('日志监听触发 DDNS 通知',
      ok is True and len(sent) == 1 and sent[0]['new_ip'] == '198.51.100.7',
      json.dumps(sent, ensure_ascii=False))

notifier.handle_log_line(
    'ddns: Update successful, hostname: home.example.com, ip: 198.51.100.7')
check('冷却窗口内同域名不重复通知', len(sent) == 1, 'sent=%d' % len(sent))

notifier._last_ddns = {}
notifier.handle_log_line(
    'ddns: Update successful, hostname: other.example.com, ip: 198.51.100.11')
check('不同域名各自通知', len(sent) == 2)

sent.clear()
notifier_off = knock_notify.KnockNotifier(
    config_loader=lambda: notify_cfg(on_ddns=False),
    webhook_secret_path=SECRET_FILE,
    ddns_sender=_ddns_spy,
)
ok = notifier_off.handle_log_line(
    'ddns: Update successful, hostname: home.example.com, ip: 198.51.100.7')
check('关掉 DDNS 通知开关时日志不触发通知',
      ok is False and len(sent) == 0)

sent_before = len(sent)
notifier.handle_log_line('[WAN-KNOCK4-SUCCEED] IN=eth0 SRC=203.0.113.5')
check('敲门日志仍然走原路径（不被 DDNS 分支吞掉）', len(sent) == sent_before)


# ══════════════════════════════════════════════════════════════
sec('8. cron 脚本模板：语法、提取、通知钩子')
# ══════════════════════════════════════════════════════════════
_spec = ilu.spec_from_file_location(
    '_regen_ddns', os.path.join(BACKEND, 'regen_ddns_script.py'))
regen = ilu.module_from_spec(_spec)
_spec.loader.exec_module(regen)

script, script_path = regen.extract_template(os.path.join(BACKEND, 'app.py'))
check('regen_ddns_script.py 能提取到脚本模板', bool(script) and bool(script_path))
try:
    compile(script, 'aliyun-ddns-update.py', 'exec')
    compiled = True
except SyntaxError as e:
    compiled = False
    print('    语法错误: %s' % e)
check('提取出来的脚本语法编译通过', compiled)

check('脚本里带 _notify_ddns_webhook 辅助函数',
      'def _notify_ddns_webhook(' in script)
check('脚本里调用了 knock_notify.notify_ddns_updated',
      'knock_notify.notify_dns_updated' in script
      or 'knock_notify.notify_ddns_updated' in script)
call_sites = script.count('\n                _notify_ddns_webhook(')
check('新增与更新各有一个通知调用点', call_sites == 2, 'count=%d' % call_sites)
check('脚本把 backend 目录加进 sys.path',
      '/opt/nftables-web-v2/backend' in script)
check('通知调用包在 try 里（失败不影响 DDNS）',
      'except Exception as e:\n        _log("Webhook 通知失败' in script)


# ══════════════════════════════════════════════════════════════
sec('9. 面板侧 _aliyun_ddns_update：新增 / 更新 / 未变化')
# ══════════════════════════════════════════════════════════════
APP_TD = tempfile.mkdtemp(prefix='ddns-webhook-app-')
APP_CFG = os.path.join(APP_TD, 'config.json')
APP_PWD = os.path.join(APP_TD, 'password')
APP_SEC = os.path.join(APP_TD, 'secret')
for _p in (APP_PWD, APP_SEC):
    with open(_p, 'w', encoding='utf-8') as _f:
        _f.write('x')
with open(APP_CFG, 'w', encoding='utf-8') as _f:
    json.dump({'lan_subnet4': '192.168.100.0/24', 'access_mode': 'lan'}, _f)

os.environ.update({
    'AUTH_CONFIG_PATH': APP_CFG,
    'AUTH_PASSWORD_FILE': APP_PWD,
    'AUTH_SECRET_FILE': APP_SEC,
    'AUTH_RATELIMIT_FILE': os.path.join(APP_TD, 'ratelimit.json'),
    'AUTH_AUDIT_LOG': os.path.join(APP_TD, 'audit.log'),
    'AUTH_API_PORT': '18452',
})

_panel_spec = ilu.spec_from_file_location(
    '_nftapp_ddns', os.path.join(BACKEND, 'app.py'))
panel = ilu.module_from_spec(_panel_spec)
_panel_spec.loader.exec_module(panel)
panel.CONFIG_PATH = APP_CFG
panel.knock_notify.WEBHOOK_SECRET_PATH = SECRET_FILE
panel.knock_notify.SMTP_SECRET_PATH = os.path.join(APP_TD, 'smtp-secret')

api_calls = []
fake_records = []


def _fake_api(action, ak, secret, region, extra=None):
    api_calls.append((action, extra or {}))
    if action == 'DescribeDomainRecords':
        return {'TotalCount': len(fake_records),
                'DomainRecords': {'Record': list(fake_records)}}
    return {}


panel._aliyun_api = _fake_api

notified = []
_orig_notify = knock_notify.notify_ddns_updated


def _notify_spy(domain, rr, rtype, new_ip='', old_ip='', action='update',
                config=None, force=False):
    notified.append({'domain': domain, 'rr': rr, 'rtype': rtype,
                     'new_ip': new_ip, 'old_ip': old_ip, 'action': action})
    return (True, 'sent')


knock_notify.notify_ddns_updated = _notify_spy

ALIYUN_CFG = {'domain': 'example.com', 'access_key_id': 'AK',
              'access_key_secret': 'SK', 'region_id': 'cn-hangzhou'}

# 记录不存在 ⇒ 新增 ⇒ 通知
notified.clear()
fake_records = []
res = panel._aliyun_ddns_update(ALIYUN_CFG, 'home', 'A', NEW_IP)
check('新增记录后触发通知（action=add）',
      res.get('success') is True and len(notified) == 1
      and notified[0]['action'] == 'add'
      and notified[0]['new_ip'] == NEW_IP,
      json.dumps(notified, ensure_ascii=False))

# 值变了 ⇒ 更新 ⇒ 通知（带原 IP）
notified.clear()
fake_records = [{'RR': 'home', 'Type': 'A', 'Value': OLD_IP,
                 'RecordId': '1001', 'Line': 'default'}]
res = panel._aliyun_ddns_update(ALIYUN_CFG, 'home', 'A', NEW_IP)
check('原地更新后触发通知（action=update 且带原 IP）',
      res.get('success') is True and len(notified) == 1
      and notified[0]['action'] == 'update'
      and notified[0]['new_ip'] == NEW_IP
      and notified[0]['old_ip'] == OLD_IP,
      json.dumps(notified, ensure_ascii=False))

# 值没变 ⇒ 绝不通知
notified.clear()
fake_records = [{'RR': 'home', 'Type': 'A', 'Value': NEW_IP,
                 'RecordId': '1001', 'Line': 'default'}]
res = panel._aliyun_ddns_update(ALIYUN_CFG, 'home', 'A', NEW_IP)
check('IP 未变化时**不**触发通知',
      res.get('success') is True and '无需更新' in res.get('message', '')
      and len(notified) == 0,
      json.dumps(notified, ensure_ascii=False))

# 通知自己炸了 ⇒ DDNS 仍然成功
notified.clear()


def _notify_boom(*a, **kw):
    raise RuntimeError('notify down')


knock_notify.notify_ddns_updated = _notify_boom
fake_records = [{'RR': 'home', 'Type': 'A', 'Value': OLD_IP,
                 'RecordId': '1001', 'Line': 'default'}]
res = panel._aliyun_ddns_update(ALIYUN_CFG, 'home', 'A', NEW_IP)
check('通知异常不影响 DDNS 返回成功',
      res.get('success') is True and '已更新' in res.get('message', ''),
      json.dumps(res, ensure_ascii=False))
knock_notify.notify_ddns_updated = _notify_spy


# ══════════════════════════════════════════════════════════════
sec('10. Flask API：配置读写两个新字段 + test-webhook(event_type=ddns)')
# ══════════════════════════════════════════════════════════════
client = panel.app.test_client()
LAN_ENV = {'REMOTE_ADDR': '192.168.100.2', 'wsgi.url_scheme': 'https'}
LAN_HDR = {'Origin': 'https://192.168.100.1:5443', 'Host': '192.168.100.1:5443'}

with client.session_transaction(base_url='https://192.168.100.1:5443') as sess:
    sess['authenticated'] = True
    sess['username'] = 'admin'
    sess['auth_epoch'] = panel._current_token_epoch()
    sess['last_active'] = time.time()

r_save = client.post('/api/knock-notify/config', json={
    'enabled': False,
    'webhook_enabled': True,
    'webhook_type': 'generic',
    'webhook_url': HOOK_URL,
    'webhook_on_ddns_update': True,
    'webhook_ddns_include_ip': False,
}, headers=LAN_HDR, environ_base=LAN_ENV)
data = (r_save.get_json() or {}).get('data') or {}
check('POST /api/knock-notify/config 保存两个新字段',
      r_save.status_code == 200
      and data.get('webhook_on_ddns_update') is True
      and data.get('webhook_ddns_include_ip') is False,
      json.dumps(data, ensure_ascii=False)[:160])

disk = open(APP_CFG, encoding='utf-8').read()
check('config.json 磁盘上记下了两个新字段',
      '"webhook_on_ddns_update":true' in disk.replace(' ', '')
      and '"webhook_ddns_include_ip":false' in disk.replace(' ', ''))

r_get = client.get('/api/knock-notify/config', headers=LAN_HDR, environ_base=LAN_ENV)
d_get = (r_get.get_json() or {}).get('data') or {}
check('GET /api/knock-notify/config 读回两个新字段',
      r_get.status_code == 200
      and d_get.get('webhook_on_ddns_update') is True
      and d_get.get('webhook_ddns_include_ip') is False)

SERVER.captured.clear()
r_ddns = client.post('/api/knock-notify/test-webhook', json={
    'event_type': 'ddns',
    'webhook_type': 'generic',
    'webhook_ddns_include_ip': False,
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('POST /api/knock-notify/test-webhook 支持 event_type=ddns',
      r_ddns.status_code == 200 and len(SERVER.captured) == 1,
      'status=%s' % r_ddns.status_code)
if SERVER.captured:
    blob = SERVER.captured[0]['body']
    body = json.loads(blob)
    check('隐藏 IP 的 DDNS 测试消息里没有 IP 明文',
          NEW_IP not in blob and OLD_IP not in blob, blob[:160])
    check('隐藏 IP 的 DDNS 测试消息标了 ip_included=False',
          body.get('ip_included') is False and body.get('event') == 'ddns_update')

SERVER.captured.clear()
r_ddns2 = client.post('/api/knock-notify/test-webhook', json={
    'event_type': 'ddns',
    'webhook_type': 'generic',
    'webhook_ddns_include_ip': True,
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('含 IP 的 DDNS 测试消息带出 IP',
      r_ddns2.status_code == 200 and len(SERVER.captured) == 1
      and NEW_IP in SERVER.captured[0]['body'])

SERVER.captured.clear()
r_knock = client.post('/api/knock-notify/test-webhook', json={
    'webhook_type': 'generic',
}, headers=LAN_HDR, environ_base=LAN_ENV)
check('不传 event_type 时仍走敲门测试（老行为不变）',
      r_knock.status_code == 200 and len(SERVER.captured) == 1
      and json.loads(SERVER.captured[0]['body']).get('event') == 'knock_success')

SERVER.shutdown()
shutil.rmtree(SANDBOX, ignore_errors=True)
shutil.rmtree(APP_TD, ignore_errors=True)

print('\n合计: 通过 %d   失败 %d' % (len(PASS), len(FAIL)))
if FAIL:
    for f in FAIL:
        print('  [FAIL] ' + f)
sys.exit(0 if not FAIL else 1)
