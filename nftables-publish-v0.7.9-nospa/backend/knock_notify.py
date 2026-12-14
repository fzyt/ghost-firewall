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
"""
import datetime
from email.message import EmailMessage
import ipaddress
import os
import queue
import re
import shutil
import smtplib
import ssl
import subprocess
import threading
import time

import platform_mode


SMTP_SECRET_PATH = os.environ.get(
    'NFTWEB_SMTP_SECRET_FILE', '/etc/nftables/smtp-secret'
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


# ── 配置校验与脱敏视图 ────────────────────────────────────────

def validate_notify_config(raw, password_available=False):
    """校验并归一化敲门邮件通知配置。返回归一化 dict，非法抛 KnockNotifyError。"""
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

    return {
        'enabled': enabled,
        'wan_only': wan_only,
        'smtp_host': host,
        'smtp_port': port,
        'smtp_security': security,
        'smtp_user': user,
        'to_email': to_email,
        'cooldown_seconds': cooldown,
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

    def __init__(self, config_loader, sender=None, secret_path=None):
        self._config_loader = config_loader
        self._sender = sender or send_email
        self._secret_path = secret_path
        self._lock = threading.Lock()
        self._last_notified = {}  # (scope, src_ip) -> monotonic ts
        self._queue = queue.Queue(maxsize=32)
        self._stop = threading.Event()
        self._worker_thread = None
        self._watcher_thread = None
        self.last_sent = None
        self.last_error = ''

    def should_notify(self, event, settings, now=None):
        """判断是否应当发送通知（开关 + wan_only + 冷却去重）。"""
        if not settings.get('enabled', False):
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
        try:
            self._queue.put_nowait((event, settings, cfg))
            return True
        except queue.Full:
            return False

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
            }


_GLOBAL_NOTIFIER = None


def start_watcher(config_loader):
    """面板启动时拉起全局敲门通知守护线程（幂等）。"""
    global _GLOBAL_NOTIFIER
    if _GLOBAL_NOTIFIER is None:
        _GLOBAL_NOTIFIER = KnockNotifier(config_loader)
    _GLOBAL_NOTIFIER.start()
    return _GLOBAL_NOTIFIER


def get_watcher_status():
    if _GLOBAL_NOTIFIER is None:
        return {
            'watcher_running': False,
            'logread_available': shutil.which('logread') is not None,
            'log_source': ('journalctl' if (shutil.which('logread') is None
                            and shutil.which('journalctl')) else 'logread'),
            'last_sent': None,
            'last_error': '',
        }
    return _GLOBAL_NOTIFIER.status()


def get_notify_view(cfg, secret_path=None):
    """返回前端展示用的脱敏总览（绝不包含授权码明文）。"""
    settings = merge_notify_config(cfg)
    return {
        **settings,
        'password_set': has_smtp_password(secret_path=secret_path),
        'presets': SMTP_PRESETS,
        'runtime': get_watcher_status(),
    }


def save_notify_payload(cfg, payload, secret_path=None):
    """处理前端保存请求：校验配置、更新 0600 授权码文件，返回更新后的 knock_notify dict。"""
    if not isinstance(payload, dict):
        raise KnockNotifyError('请求体必须是 JSON 对象')

    new_pwd = str(payload.get('smtp_password') or '').strip()
    clear_pwd = bool(payload.get('clear_password', False))
    already_has_pwd = has_smtp_password(secret_path=secret_path)
    will_have_pwd = bool(new_pwd) or (already_has_pwd and not clear_pwd)

    clean = validate_notify_config(payload, password_available=will_have_pwd)

    if clear_pwd and not new_pwd:
        clear_smtp_password(secret_path=secret_path)
    elif new_pwd:
        write_smtp_password(new_pwd, secret_path=secret_path)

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
