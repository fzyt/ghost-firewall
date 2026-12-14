#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端口敲门成功邮件通知（纯 Python 标准库，零第三方依赖）。

架构设计
--------
1. **凭据隔离**：SMTP 授权码不写进 `config.json`，单独存在
   `SMTP_SECRET_PATH`（默认 `/etc/nftables/smtp-secret`，权限 `0600`）；
   API 只返回 `password_set: bool`，绝不回显明文。
2. **日志触发**：后台守护线程流式运行 OpenWrt 原生 `logread -f`，捕获内核
   nftables 敲门第 4 步成功日志（`[WAN-KNOCK4-SUCCEED]` / `[LAN-KNOCK4-SUCCEED]`），
   提取 `SRC=<ip>`、协议族（IPv4/IPv6）与接口方向（WAN/LAN）。
3. **防风暴冷却**：同一 `(scope, src_ip)` 在 `cooldown_seconds`（默认 60 秒）内
   只发 1 封；异步有界队列发送，超时/断网绝不阻塞面板或防火墙。
4. **发信方式**：标准库 `smtplib` + `ssl` + `EmailMessage`，默认支持
   QQ 邮箱（`smtp.qq.com:465` SSL + 16 位授权码）、163 邮箱及任意标准 SMTP。
5. **Webhook 通知**（可选，与邮件互不阻塞）：标准库 `urllib.request` 推送
   通用 JSON / 钉钉 / 飞书 / 企业微信 / Bark 五种负载，钉钉与飞书支持加签。
   Webhook 地址与加签密钥同样隔离在 0600 凭据文件里，API 只回显脱敏地址。
"""
import base64
import datetime
from email.message import EmailMessage
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import shutil
import smtplib
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import platform_mode


SMTP_SECRET_PATH = os.environ.get(
    'NFTWEB_SMTP_SECRET_FILE', '/etc/nftables/smtp-secret'
)

WEBHOOK_SECRET_PATH = os.environ.get(
    'NFTWEB_WEBHOOK_SECRET_FILE', '/etc/nftables/webhook-secret'
)

DEFAULT_NOTIFY_CONFIG = {
    'enabled': False,
    'wan_only': True,
    'smtp_host': 'smtp.qq.com',
    'smtp_port': 465,
    'smtp_security': 'ssl',  # ssl | starttls | plain
    'smtp_user': '',
    'to_email': '',
    'cooldown_seconds': 60,
    'webhook_enabled': False,
    'webhook_type': 'generic',  # generic | dingtalk | feishu | wecom | bark
}

SMTP_PRESETS = [
    {
        'id': 'qq',
        'name': 'QQ 邮箱',
        'smtp_host': 'smtp.qq.com',
        'smtp_port': 465,
        'smtp_security': 'ssl',
    },
    {
        'id': '163',
        'name': '网易 163 邮箱',
        'smtp_host': 'smtp.163.com',
        'smtp_port': 465,
        'smtp_security': 'ssl',
    },
    {
        'id': 'aliyun',
        'name': '阿里邮箱',
        'smtp_host': 'smtp.qiye.aliyun.com',
        'smtp_port': 465,
        'smtp_security': 'ssl',
    },
    {
        'id': 'gmail',
        'name': 'Gmail',
        'smtp_host': 'smtp.gmail.com',
        'smtp_port': 465,
        'smtp_security': 'ssl',
    },
]

SMTP_TIMEOUT = 15

WEBHOOK_TYPES = ('generic', 'dingtalk', 'feishu', 'wecom', 'bark')

WEBHOOK_PRESETS = [
    {
        'id': 'generic',
        'name': '通用 Webhook',
        'desc': '向任意地址 POST 标准 JSON（event/method/scope/ip/timestamp/host/message）',
    },
    {
        'id': 'dingtalk',
        'name': '钉钉机器人',
        'desc': 'markdown 消息，可选加签（secret 拼 timestamp/sign 查询参数）',
    },
    {
        'id': 'feishu',
        'name': '飞书机器人',
        'desc': 'text 消息，可选加签（timestamp/sign 放在 JSON body 里）',
    },
    {
        'id': 'wecom',
        'name': '企业微信机器人',
        'desc': 'markdown 消息',
    },
    {
        'id': 'bark',
        'name': 'Bark 推送',
        'desc': 'title/body 推送，分组固定为 GhostFirewall',
    },
]

WEBHOOK_TIMEOUT = 10

_HOST_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9\-\.]*[A-Za-z0-9])?$')
_EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
_KNOCK_LOG_RE = re.compile(
    r'\[(WAN|LAN)-KNOCK4-SUCCEED\].*?\bSRC=([0-9A-Fa-f:.]+)'
)


class KnockNotifyError(Exception):
    """敲门通知配置校验或发送失败。"""


# ── 凭据文件读写（0600，绝不写进 config.json）──────────────────

def _has_control_chars(s):
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def has_smtp_password(secret_path=None):
    path = secret_path or SMTP_SECRET_PATH
    try:
        if not os.path.isfile(path):
            return False
        with open(path, 'r', encoding='utf-8') as f:
            return bool(f.read().strip())
    except OSError:
        return False


def read_smtp_password(secret_path=None):
    path = secret_path or SMTP_SECRET_PATH
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''


def write_smtp_password(password, secret_path=None):
    """原子写入 SMTP 授权码并强制 0600 权限。"""
    path = secret_path or SMTP_SECRET_PATH
    pwd = str(password or '').strip()
    if not pwd:
        raise KnockNotifyError('授权码不能为空')
    if _has_control_chars(pwd):
        raise KnockNotifyError('授权码包含非法控制字符')

    parent = os.path.dirname(path) or '.'
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = '%s.tmp.%d' % (path, os.getpid())
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(pwd)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def clear_smtp_password(secret_path=None):
    path = secret_path or SMTP_SECRET_PATH
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError as e:
        raise KnockNotifyError('清除授权码失败: %s' % e)


# ── Webhook 地址校验与脱敏 ────────────────────────────────────

def validate_webhook_url(url):
    """校验 Webhook 地址：只允许 http/https，且不含空白与控制字符。"""
    s = str(url or '').strip()
    if not s:
        raise KnockNotifyError('Webhook 地址不能为空')
    if len(s) > 2048:
        raise KnockNotifyError('Webhook 地址过长（上限 2048 字符）')
    if _has_control_chars(s) or any(ch.isspace() for ch in s):
        raise KnockNotifyError('Webhook 地址不允许包含空白或控制字符')
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        raise KnockNotifyError('Webhook 地址格式不对')
    if parsed.scheme.lower() not in ('http', 'https'):
        raise KnockNotifyError('Webhook 地址只允许 http:// 或 https://')
    if not parsed.hostname:
        raise KnockNotifyError('Webhook 地址缺少主机名')
    return s


def mask_webhook_url(url):
    """脱敏地址：只保留协议与主机，路径/查询/参数一律用 *** 遮蔽。"""
    s = str(url or '').strip()
    if not s:
        return ''
    try:
        parsed = urllib.parse.urlsplit(s)
        host = parsed.hostname or ''
        if host and parsed.port:
            host = '%s:%d' % (host, parsed.port)
    except ValueError:
        return '***'
    if not host:
        return '***'
    return '%s://%s/***' % (parsed.scheme or 'http', host)


# ── Webhook 凭据文件读写（0600，地址与加签密钥都不进 config.json）────

def read_webhook_config(secret_path=None):
    """读取 Webhook 凭据（地址 + 加签密钥）。文件缺失或损坏时返回空 dict。"""
    path = secret_path or WEBHOOK_SECRET_PATH
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        'url': str(data.get('url') or ''),
        'secret': str(data.get('secret') or ''),
    }


def has_webhook_config(secret_path=None):
    """是否已保存可用的 Webhook 地址。"""
    return bool(read_webhook_config(secret_path=secret_path).get('url'))


def write_webhook_config(url, secret='', secret_path=None):
    """原子写入 Webhook 地址与加签密钥并强制 0600 权限。"""
    path = secret_path or WEBHOOK_SECRET_PATH
    key = str(secret or '').strip()
    if _has_control_chars(key):
        raise KnockNotifyError('Webhook 加签密钥包含非法控制字符')
    data = {
        'url': validate_webhook_url(url),
        'secret': key,
    }

    parent = os.path.dirname(path) or '.'
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = '%s.tmp.%d' % (path, os.getpid())
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def clear_webhook_config(secret_path=None):
    path = secret_path or WEBHOOK_SECRET_PATH
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError as e:
        raise KnockNotifyError('清除 Webhook 凭据失败: %s' % e)


# ── 配置校验与脱敏视图 ────────────────────────────────────────

def validate_notify_config(raw, password_available=False, webhook_url_available=False):
    """校验并归一化敲门通知配置（邮件 + Webhook）。返回归一化 dict，非法抛 KnockNotifyError。

    注意：返回的 dict **不含** Webhook 地址与加签密钥 —— 那两个是凭据，
    只进 0600 文件，不进 config.json。
    """
    if not isinstance(raw, dict):
        raise KnockNotifyError('通知配置必须是 JSON 对象')

    enabled = bool(raw.get('enabled', False))
    wan_only = bool(raw.get('wan_only', True))

    host = str(raw.get('smtp_host', DEFAULT_NOTIFY_CONFIG['smtp_host']) or '').strip()
    if host:
        if _has_control_chars(host) or len(host) > 253:
            raise KnockNotifyError('SMTP 服务器地址不合法')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _HOST_RE.match(host):
                raise KnockNotifyError('SMTP 服务器地址格式不对: %s' % host)

    try:
        port = int(raw.get('smtp_port', DEFAULT_NOTIFY_CONFIG['smtp_port']))
    except (TypeError, ValueError):
        raise KnockNotifyError('SMTP 端口必须是整数')
    if not (1 <= port <= 65535):
        raise KnockNotifyError('SMTP 端口超出范围（1~65535）')

    security = str(raw.get('smtp_security', DEFAULT_NOTIFY_CONFIG['smtp_security']) or 'ssl').strip().lower()
    if security not in ('ssl', 'starttls', 'plain'):
        raise KnockNotifyError('加密方式只允许 ssl / starttls / plain')

    user = str(raw.get('smtp_user', '') or '').strip()
    if user:
        if _has_control_chars(user) or not _EMAIL_RE.match(user):
            raise KnockNotifyError('发件邮箱格式不对: %s' % user)

    to_email = str(raw.get('to_email', '') or '').strip()
    if to_email:
        if _has_control_chars(to_email) or not _EMAIL_RE.match(to_email):
            raise KnockNotifyError('收件邮箱格式不对: %s' % to_email)

    try:
        cooldown = int(raw.get('cooldown_seconds', DEFAULT_NOTIFY_CONFIG['cooldown_seconds']))
    except (TypeError, ValueError):
        raise KnockNotifyError('冷却时间必须是整数秒')
    if not (0 <= cooldown <= 86400):
        raise KnockNotifyError('冷却时间必须在 0~86400 秒之间')

    if enabled:
        if not host:
            raise KnockNotifyError('启用邮件通知时必须填写 SMTP 服务器')
        if not user:
            raise KnockNotifyError('启用邮件通知时必须填写发件邮箱')
        if not password_available:
            raise KnockNotifyError('启用邮件通知时必须先设置 SMTP 授权码')

    webhook_enabled = bool(raw.get('webhook_enabled', False))
    webhook_type = str(
        raw.get('webhook_type', DEFAULT_NOTIFY_CONFIG['webhook_type']) or 'generic'
    ).strip().lower()
    if webhook_type not in WEBHOOK_TYPES:
        raise KnockNotifyError('Webhook 平台只允许 %s' % ' / '.join(WEBHOOK_TYPES))

    raw_url = str(raw.get('webhook_url', '') or '').strip()
    if raw_url:
        raw_url = validate_webhook_url(raw_url)
    raw_secret = str(raw.get('webhook_secret', '') or '').strip()
    if raw_secret and _has_control_chars(raw_secret):
        raise KnockNotifyError('Webhook 加签密钥包含非法控制字符')
    if webhook_enabled and not (raw_url or webhook_url_available):
        raise KnockNotifyError('启用 Webhook 通知时必须填写 Webhook 地址')

    return {
        'enabled': enabled,
        'wan_only': wan_only,
        'smtp_host': host,
        'smtp_port': port,
        'smtp_security': security,
        'smtp_user': user,
        'to_email': to_email,
        'cooldown_seconds': cooldown,
        'webhook_enabled': webhook_enabled,
        'webhook_type': webhook_type,
    }


def merge_notify_config(cfg):
    """从整份防火墙配置里安全提取敲门通知配置（补齐缺省值）。"""
    merged = dict(DEFAULT_NOTIFY_CONFIG)
    raw = (cfg or {}).get('knock_notify')
    if isinstance(raw, dict):
        for k in DEFAULT_NOTIFY_CONFIG:
            if k in raw and raw[k] is not None:
                merged[k] = raw[k]
    return merged


# ── 发信核心（纯标准库 smtplib）────────────────────────────────

def _safe_header_text(text):
    """防止邮件头 CR/LF 注入。"""
    s = str(text or '')
    if '\r' in s or '\n' in s:
        raise KnockNotifyError('邮件头不允许包含换行符')
    return s


def send_email(settings, subject, body, password=None, secret_path=None):
    """通过标准 SMTP 发送纯文本邮件。失败抛 KnockNotifyError。"""
    pwd = (password if password is not None else read_smtp_password(secret_path)).strip()
    host = str(settings.get('smtp_host') or '').strip()
    port = int(settings.get('smtp_port') or 465)
    security = str(settings.get('smtp_security') or 'ssl').strip().lower()
    user = str(settings.get('smtp_user') or '').strip()
    to_email = str(settings.get('to_email') or '').strip() or user

    if not host or not user or not to_email:
        raise KnockNotifyError('SMTP 服务器、发件邮箱或收件邮箱不能为空')
    if not pwd:
        raise KnockNotifyError('未设置 SMTP 授权码')

    msg = EmailMessage()
    msg['Subject'] = _safe_header_text(subject)
    msg['From'] = _safe_header_text(user)
    msg['To'] = _safe_header_text(to_email)
    msg.set_content(str(body or ''), subtype='plain', charset='utf-8')

    try:
        if security == 'ssl':
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=ctx) as server:
                server.login(user, pwd)
                server.send_message(msg)
        elif security == 'starttls':
            ctx = ssl.create_default_context()
            with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT) as server:
                server.ehlo()
                server.starttls(context=ctx)
                server.ehlo()
                server.login(user, pwd)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT) as server:
                server.ehlo()
                server.login(user, pwd)
                server.send_message(msg)
    except smtplib.SMTPAuthenticationError as e:
        raise KnockNotifyError('SMTP 认证失败，请检查发件邮箱与授权码（QQ 邮箱需用 16 位授权码而非 QQ 密码）: %s' % e)
    except (smtplib.SMTPException, OSError) as e:
        raise KnockNotifyError('发送邮件失败: %s' % e)


def format_knock_email(event, router_ip='', whitelist_timeout=18000):
    """构造敲门成功通知的邮件主题与正文。"""
    scope = event.get('scope', 'WAN')
    src_ip = event.get('src_ip', '')
    family = event.get('family', 'IPv4')
    ts = event.get('time') or datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    try:
        wt = int(whitelist_timeout or 0)
    except (TypeError, ValueError):
        wt = 0
    if wt >= 3600 and wt % 3600 == 0:
        wt_str = '%d 小时' % (wt // 3600)
    elif wt >= 60 and wt % 60 == 0:
        wt_str = '%d 分钟' % (wt // 60)
    else:
        wt_str = '%d 秒' % wt

    subject = '[Ghost Firewall] 端口敲门成功通知 (%s %s)' % (scope, family)
    lines = [
        '检测到端口敲门验证成功，来源 IP 已加入白名单。',
        '',
        '时间：%s' % ts,
        '来源 IP：%s（%s · %s）' % (src_ip, scope, family),
        '白名单放行时长：%s' % wt_str,
    ]
    if router_ip:
        lines.append('路由器：%s' % router_ip)
    lines.append('')
    lines.append('如非本人操作，请尽快登录管理面板检查名单与敲门端口配置。')
    return subject, '\n'.join(lines)


# ── Webhook 负载构造与发送（纯标准库 urllib）──────────────────

def _dingtalk_sign(timestamp_ms, secret):
    """钉钉签名：HMAC-SHA256(secret, "timestamp\nsecret") 后 base64。"""
    string_to_sign = '%s\n%s' % (timestamp_ms, secret)
    digest = hmac.new(
        secret.encode('utf-8'), string_to_sign.encode('utf-8'), hashlib.sha256
    ).digest()
    return base64.b64encode(digest).decode('utf-8')


def _feishu_sign(timestamp_s, secret):
    """飞书签名：HMAC 的 key 是空串，message 是 "timestamp\nsecret"。"""
    string_to_sign = '%s\n%s' % (timestamp_s, secret)
    digest = hmac.new(
        string_to_sign.encode('utf-8'), b'', hashlib.sha256
    ).digest()
    return base64.b64encode(digest).decode('utf-8')


def build_webhook_request(webhook_type, event, secret='', host=''):
    """按平台构造 Webhook 请求。

    返回 (payload, query)：
      · payload  走 JSON 请求体
      · query    追加到 URL 的查询参数（钉钉签名用）
    """
    wtype = str(webhook_type or 'generic').strip().lower()
    scope = str(event.get('scope') or 'WAN')
    src_ip = str(event.get('src_ip') or '')
    method = str(event.get('method') or 'port_knock')
    ts = str(event.get('time') or datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    title = '端口敲门成功'
    message = (
        '端口敲门验证成功，来源 IP 已加入白名单。\n'
        '时间：%s\n'
        '来源 IP：%s（%s）\n'
        '触发方式：%s%s\n'
        '如非本人操作，请尽快登录管理面板检查名单与敲门端口配置。'
    ) % (ts, src_ip, scope, method, ('\n设备：%s' % host) if host else '')
    if scope == 'TEST':
        message = '[测试] ' + message

    if wtype == 'dingtalk':
        payload = {
            'msgtype': 'markdown',
            'markdown': {'title': title, 'text': '#### %s\n\n%s' % (title, message)},
        }
        query = {}
        if secret:
            ts_ms = str(int(time.time() * 1000))
            query = {'timestamp': ts_ms, 'sign': _dingtalk_sign(ts_ms, secret)}
        return payload, query

    if wtype == 'feishu':
        payload = {'msg_type': 'text', 'content': {'text': message}}
        if secret:
            ts_s = str(int(time.time()))
            payload['timestamp'] = ts_s
            payload['sign'] = _feishu_sign(ts_s, secret)
        return payload, {}

    if wtype == 'wecom':
        return {'msgtype': 'markdown', 'markdown': {'content': message}}, {}

    if wtype == 'bark':
        return {'title': title, 'body': message, 'group': 'GhostFirewall'}, {}

    return {
        'event': 'knock_success',
        'method': method,
        'scope': scope,
        'ip': src_ip,
        'timestamp': ts,
        'host': host,
        'message': message,
    }, {}


def _http_error_body(e):
    try:
        return e.read(256).decode('utf-8', errors='replace').strip()
    except Exception:
        return ''


def send_webhook(url, webhook_type, event, secret='', host='', timeout=WEBHOOK_TIMEOUT):
    """发送 Webhook 通知（标准库 urllib）。失败抛 KnockNotifyError。"""
    target = validate_webhook_url(url)
    payload, query = build_webhook_request(webhook_type, event, secret=secret, host=host)
    full_url = target
    if query:
        sep = '&' if urllib.parse.urlsplit(target).query else '?'
        full_url = target + sep + urllib.parse.urlencode(query)
    data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(full_url, data=data, method='POST')
    req.add_header('Content-Type', 'application/json; charset=utf-8')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.getcode()
            body = resp.read(2048).decode('utf-8', errors='replace')
    except urllib.error.HTTPError as e:
        raise KnockNotifyError('Webhook 返回 HTTP %s: %s' % (e.code, _http_error_body(e)))
    except (urllib.error.URLError, OSError) as e:
        raise KnockNotifyError('Webhook 发送失败: %s' % e)
    if status < 200 or status >= 300:
        raise KnockNotifyError('Webhook 返回 HTTP %s' % status)
    return {'status': status, 'response': body[:512]}


# ── 内核敲门成功日志解析 ──────────────────────────────────────

def parse_knock_log_line(line):
    """解析一条 syslog/logread 日志行，若为敲门第 4 步成功则返回事件 dict，否则返回 None。"""
    if not line or 'KNOCK4-SUCCEED' not in line:
        return None
    m = _KNOCK_LOG_RE.search(line)
    if not m:
        return None
    scope = m.group(1)  # 'WAN' or 'LAN'
    src_raw = m.group(2)
    try:
        ip_obj = ipaddress.ip_address(src_raw)
    except ValueError:
        return None
    family = 'IPv6' if ip_obj.version == 6 else 'IPv4'
    return {
        'scope': scope,
        'src_ip': str(ip_obj),
        'family': family,
        'time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }


# ── 异步通知器与 logread -f 守护线程 ──────────────────────────

class KnockNotifier:
    """监听敲门成功事件并按冷却窗口异步发送邮件。"""

    def __init__(self, config_loader, sender=None, secret_path=None,
                 webhook_sender=None, webhook_secret_path=None):
        self._config_loader = config_loader
        self._sender = sender or send_email
        self._secret_path = secret_path
        self._webhook_sender = webhook_sender or send_webhook
        self._webhook_secret_path = webhook_secret_path
        self._lock = threading.Lock()
        self._last_notified = {}  # (scope, src_ip) -> monotonic ts
        self._queue = queue.Queue(maxsize=32)
        self._webhook_queue = queue.Queue(maxsize=32)
        self._stop = threading.Event()
        self._worker_thread = None
        self._webhook_thread = None
        self._watcher_thread = None
        self.last_sent = None
        self.last_error = ''
        self.last_webhook_sent = None
        self.last_webhook_error = ''

    def should_notify(self, event, settings, now=None):
        """判断是否应当发送通知（开关 + wan_only + 冷却去重）。"""
        if not (settings.get('enabled', False) or settings.get('webhook_enabled', False)):
            return False
        if settings.get('wan_only', True) and event.get('scope') != 'WAN':
            return False
        cooldown = int(settings.get('cooldown_seconds', 60) or 0)
        key = (event.get('scope', ''), event.get('src_ip', ''))
        ts = time.monotonic() if now is None else now
        with self._lock:
            prev = self._last_notified.get(key)
            if prev is not None and cooldown > 0 and (ts - prev) < cooldown:
                return False
            self._last_notified[key] = ts
            # 控制去重表大小，防内存增长
            if len(self._last_notified) > 512:
                cutoff = ts - max(cooldown, 3600)
                self._last_notified = {
                    k: v for k, v in self._last_notified.items() if v >= cutoff
                }
        return True

    def handle_log_line(self, line, now=None):
        """处理一行日志。若成功入队返回 True，否则返回 False。"""
        event = parse_knock_log_line(line)
        if not event:
            return False
        try:
            cfg = self._config_loader() or {}
        except Exception:
            return False
        settings = merge_notify_config(cfg)
        if not self.should_notify(event, settings, now=now):
            return False
        return self._dispatch(event, settings, cfg)

    def _dispatch(self, event, settings, cfg):
        """投递给已启用的通道。

        邮件与 Webhook 各走各的队列、各有各的工作线程 ⇒ 互不阻塞：
        Webhook 卡住不会拖慢邮件，邮件失败也不影响 Webhook。
        """
        queued = False
        if settings.get('enabled', False):
            try:
                self._queue.put_nowait((event, settings, cfg))
                queued = True
            except queue.Full:
                pass
        if settings.get('webhook_enabled', False):
            try:
                self._webhook_queue.put_nowait((event, settings, cfg))
                queued = True
            except queue.Full:
                pass
        return queued

    def enqueue_event(self, scope, src_ip, method='port_knock', raw=''):
        """公共触发入口：投递一次敲门成功事件。

        日志监听、SPA 直连等入口都走这里，返回 True 表示至少投进了一个通道。
        """
        event = {
            'scope': scope,
            'src_ip': src_ip,
            'family': 'IPv6' if ':' in str(src_ip or '') else 'IPv4',
            'time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'method': method or 'port_knock',
            'raw': raw or '',
        }
        try:
            cfg = self._config_loader() or {}
        except Exception:
            return False
        settings = merge_notify_config(cfg)
        if not self.should_notify(event, settings):
            return False
        return self._dispatch(event, settings, cfg)

    def _send_one(self, event, settings, cfg):
        subject, body = format_knock_email(
            event,
            router_ip=cfg.get('router_ip4', ''),
            whitelist_timeout=cfg.get('whitelist_timeout', 18000),
        )
        try:
            self._sender(settings, subject, body, secret_path=self._secret_path)
            with self._lock:
                self.last_sent = {
                    'time': event.get('time'),
                    'src_ip': event.get('src_ip'),
                    'scope': event.get('scope'),
                    'to': settings.get('to_email') or settings.get('smtp_user'),
                }
                self.last_error = ''
        except Exception as e:
            with self._lock:
                self.last_error = str(e)
            print('[WARN] 敲门成功邮件发送失败: %s' % e, flush=True)

    def _worker_loop(self):
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            event, settings, cfg = item
            self._send_one(event, settings, cfg)

    def _send_webhook_one(self, event, settings, cfg):
        """发送一次 Webhook。异常自己吞掉并记状态，绝不影响邮件通道。"""
        stored = read_webhook_config(secret_path=self._webhook_secret_path)
        try:
            result = self._webhook_sender(
                stored.get('url', ''),
                settings.get('webhook_type', 'generic'),
                event,
                secret=stored.get('secret', ''),
                host=cfg.get('router_ip4', ''),
            )
            with self._lock:
                self.last_webhook_sent = {
                    'time': event.get('time'),
                    'src_ip': event.get('src_ip'),
                    'scope': event.get('scope'),
                    'type': settings.get('webhook_type', 'generic'),
                    'status': (result or {}).get('status'),
                }
                self.last_webhook_error = ''
        except Exception as e:
            with self._lock:
                self.last_webhook_error = str(e)
            print('[WARN] 敲门成功 Webhook 发送失败: %s' % e, flush=True)

    def _webhook_worker_loop(self):
        while not self._stop.is_set():
            try:
                item = self._webhook_queue.get(timeout=1.0)
            except queue.Empty:
                continue
            event, settings, cfg = item
            self._send_webhook_one(event, settings, cfg)

    def _log_source(self):
        """日志来源：'logread'（OpenWrt）或 'journalctl'（云服务器）。

        云服务器没有 logread，内核日志在 journald 里；
        另外「没有 logread 但有 journalctl」时也走 journalctl ——
        那样至少还能收到敲门成功的通知。
        """
        cfg = None
        try:
            cfg = self._config_loader() or {}
        except Exception:
            cfg = None
        if platform_mode.is_linux_server(cfg):
            return 'journalctl'
        if shutil.which('logread') is None and shutil.which('journalctl') is not None:
            return 'journalctl'
        return 'logread'

    def _watcher_loop(self):
        while not self._stop.is_set():
            source = self._log_source()
            if source == 'journalctl':
                log_bin = shutil.which('journalctl')
                cmd = [log_bin, '-k', '-f', '-n', '0', '--no-pager']
            else:
                log_bin = shutil.which('logread')
                cmd = [log_bin, '-f']
            if not log_bin:
                self._stop.wait(30.0)
                continue
            proc = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors='replace',
                    bufsize=1,
                )
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    self.handle_log_line(line)
            except Exception as e:
                print('[WARN] knock_notify %s 监听异常: %s' % (source, e), flush=True)
            finally:
                if proc is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=3)
                    except Exception:
                        pass
            if not self._stop.is_set():
                self._stop.wait(3.0)

    def start(self):
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name='knock-notify-worker', daemon=True
            )
            self._worker_thread.start()
        if self._webhook_thread is None or not self._webhook_thread.is_alive():
            self._webhook_thread = threading.Thread(
                target=self._webhook_worker_loop, name='knock-notify-webhook-worker', daemon=True
            )
            self._webhook_thread.start()
        if self._watcher_thread is None or not self._watcher_thread.is_alive():
            self._watcher_thread = threading.Thread(
                target=self._watcher_loop, name='knock-notify-watcher', daemon=True
            )
            self._watcher_thread.start()

    def stop(self):
        self._stop.set()

    def status(self):
        source = self._log_source()
        with self._lock:
            return {
                'watcher_running': bool(
                    self._watcher_thread and self._watcher_thread.is_alive()
                ),
                # logread_available 保留（旧前端/旧脚本在读）
                'logread_available': shutil.which('logread') is not None,
                # 当前实际用的日志来源：logread 或 journalctl
                'log_source': source,
                'last_sent': self.last_sent,
                'last_error': self.last_error,
                'last_webhook_sent': self.last_webhook_sent,
                'last_webhook_error': self.last_webhook_error,
            }


_GLOBAL_NOTIFIER = None


def start_watcher(config_loader):
    """面板启动时拉起全局敲门通知守护线程（幂等）。"""
    global _GLOBAL_NOTIFIER
    if _GLOBAL_NOTIFIER is None:
        _GLOBAL_NOTIFIER = KnockNotifier(config_loader)
    _GLOBAL_NOTIFIER.start()
    return _GLOBAL_NOTIFIER


def enqueue_event(scope, src_ip, method='port_knock', raw=''):
    """模块级入口：投递一次敲门成功事件。

    SPA 单包授权（backend/spa_fwknop.py）不是靠内核日志触发的，
    它直接调这里走同一套邮件/Webhook 通道。
    没有全局通知器时（面板还没起监听）静默返回 False。
    """
    if _GLOBAL_NOTIFIER is None:
        return False
    return _GLOBAL_NOTIFIER.enqueue_event(scope, src_ip, method=method, raw=raw)


def get_watcher_status():
    if _GLOBAL_NOTIFIER is None:
        return {
            'watcher_running': False,
            'logread_available': shutil.which('logread') is not None,
            'log_source': ('journalctl' if (shutil.which('logread') is None
                            and shutil.which('journalctl')) else 'logread'),
            'last_sent': None,
            'last_error': '',
            'last_webhook_sent': None,
            'last_webhook_error': '',
        }
    return _GLOBAL_NOTIFIER.status()


def get_notify_view(cfg, secret_path=None, webhook_secret_path=None):
    """返回前端展示用的脱敏总览（绝不包含授权码明文与 Webhook 地址明文）。"""
    settings = merge_notify_config(cfg)
    stored = read_webhook_config(secret_path=webhook_secret_path)
    return {
        **settings,
        'password_set': has_smtp_password(secret_path=secret_path),
        'presets': SMTP_PRESETS,
        'webhook_url_set': bool(stored.get('url')),
        'webhook_url_masked': mask_webhook_url(stored.get('url', '')),
        'webhook_secret_set': bool(stored.get('secret')),
        'webhook_presets': WEBHOOK_PRESETS,
        'runtime': get_watcher_status(),
    }


def save_notify_payload(cfg, payload, secret_path=None, webhook_secret_path=None):
    """处理前端保存请求：校验配置、更新 0600 凭据文件，返回更新后的 knock_notify dict。

    返回的 dict 只含可公开的配置项；SMTP 授权码与 Webhook 地址/加签密钥
    都只落 0600 文件，绝不写进 config.json。
    """
    if not isinstance(payload, dict):
        raise KnockNotifyError('请求体必须是 JSON 对象')

    new_pwd = str(payload.get('smtp_password') or '').strip()
    clear_pwd = bool(payload.get('clear_password', False))
    already_has_pwd = has_smtp_password(secret_path=secret_path)
    will_have_pwd = bool(new_pwd) or (already_has_pwd and not clear_pwd)

    stored = read_webhook_config(secret_path=webhook_secret_path)
    new_url = str(payload.get('webhook_url') or '').strip()
    new_secret = str(payload.get('webhook_secret') or '').strip()
    clear_wh = bool(payload.get('clear_webhook', False))
    url_available = bool(new_url) or (bool(stored.get('url')) and not clear_wh)

    clean = validate_notify_config(
        payload, password_available=will_have_pwd, webhook_url_available=url_available
    )

    if clear_pwd and not new_pwd:
        clear_smtp_password(secret_path=secret_path)
    elif new_pwd:
        write_smtp_password(new_pwd, secret_path=secret_path)

    if clear_wh and not new_url:
        clear_webhook_config(secret_path=webhook_secret_path)
    elif new_url or new_secret:
        write_webhook_config(
            new_url or stored.get('url', ''),
            new_secret or stored.get('secret', ''),
            secret_path=webhook_secret_path,
        )

    return clean


def send_test_email(cfg, override=None, secret_path=None):
    """发送一封测试邮件，支持未保存前直接拿表单值测试。"""
    base = merge_notify_config(cfg)
    raw = dict(base)
    override_pwd = None
    if isinstance(override, dict):
        for k in DEFAULT_NOTIFY_CONFIG:
            if k in override and override[k] is not None:
                raw[k] = override[k]
        if str(override.get('smtp_password') or '').strip():
            override_pwd = str(override.get('smtp_password')).strip()

    pwd_ok = bool(override_pwd) or has_smtp_password(secret_path=secret_path)
    raw_for_check = dict(raw)
    raw_for_check['enabled'] = True
    clean = validate_notify_config(raw_for_check, password_available=pwd_ok)

    now_str = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    router_ip = (cfg or {}).get('router_ip4', '')
    subject = '[Ghost Firewall] 邮件通知测试'
    body = (
        '这是一封来自 Ghost Firewall 的测试邮件。\n\n'
        '如果你收到了这封邮件，说明 SMTP 服务器与授权码配置正确，'
        '端口敲门成功时将会自动发送通知。\n\n'
        '发送时间：%s\n'
        '路由器：%s\n'
    ) % (now_str, router_ip or 'OpenWrt')

    send_email(clean, subject, body, password=override_pwd, secret_path=secret_path)
    return {
        'to': clean['to_email'] or clean['smtp_user'],
        'smtp_host': clean['smtp_host'],
        'smtp_port': clean['smtp_port'],
        'time': now_str,
    }


def send_test_webhook(cfg, override=None, secret_path=None):
    """发送测试 Webhook，支持未保存前直接拿表单值测试。"""
    stored = read_webhook_config(secret_path=secret_path)
    raw = override if isinstance(override, dict) else {}

    wtype = str(raw.get('webhook_type') or 'generic').strip().lower()
    if wtype not in WEBHOOK_TYPES:
        raise KnockNotifyError('Webhook 平台只允许 %s' % ' / '.join(WEBHOOK_TYPES))

    url = validate_webhook_url(
        str(raw.get('webhook_url') or stored.get('url') or '').strip()
    )
    secret = str(raw.get('webhook_secret') or stored.get('secret') or '').strip()

    now_str = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    event = {
        'scope': 'TEST',
        'src_ip': '0.0.0.0',
        'family': 'IPv4',
        'time': now_str,
        'method': 'port_knock',
    }
    result = send_webhook(
        url, wtype, event, secret=secret, host=(cfg or {}).get('router_ip4', '')
    )
    return {
        'type': wtype,
        'url_masked': mask_webhook_url(url),
        'status': result.get('status'),
        'time': now_str,
    }
