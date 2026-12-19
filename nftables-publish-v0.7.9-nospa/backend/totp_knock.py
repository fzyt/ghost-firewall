#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TOTP 动态端口敲门：纯内核动态集合 + 定时原子刷新。

设计要点
--------
  · 密钥只存 0600 文件（RFC 4648 无填充 Base32），API 绝不回显明文。
  · 客户端与服务端共用同一套纯标准库派生算法：
      HMAC-SHA256(key, pack('>QBB', step, k, attempt)) 取前 4 字节大端。
  · 内核侧用 5 个 inet_service set（totp_knock_all / totp_knock1..4），
    由后台线程在每个 period 边界用单条 nft -f - 事务原子刷新，不重载整表。
  · 关闭时所有渲染变量为空且模板注入原样跳过 —— 默认行为逐字节不变。
"""
import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import struct
import tempfile
import threading
import time
from urllib.parse import quote

import platform_mode

TOTP_SECRET_PATH = '/etc/nftables/totp-knock-secret'

DEFAULT_TOTP_KNOCK_CONFIG = {
    'enabled': False,
    'mode': 'ghost_4port',
    'period': 30,
    'window': 1,
    'port_min': 20000,
    'port_max': 50000,
    'prefix_port1': 5555,
    'prefix_port2': 5556,
    'server': '',
}

ALLOWED_MODES = ('ghost_4port', 'draytek_totp')
ALLOWED_PERIODS = (30, 60, 120)
ALLOWED_WINDOWS = (0, 1, 2)
DRAYTEK_PERIOD = 30
# DrayTek/iOS PortKnock 动态端口固定落在 1000-2999（前 3 位/后 3 位各加 1000/2000）；
# 前置固定端口必须避开该区间，否则会与动态端口冲突。
DRAYTEK_DYNAMIC_MIN = 1000
DRAYTEK_DYNAMIC_MAX = 2999
# 固定避开的保留端口：面板默认端口（可与主配置端口一起上报冲突）。
DRAYTEK_RESERVED_PORTS = frozenset({5443})


class TotpKnockError(Exception):
    pass


def _as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ('1', 'true', 'yes', 'on'):
            return True
        if s in ('0', 'false', 'no', 'off', ''):
            return False
    raise TotpKnockError('enabled 必须是布尔值')


def _strict_int(value, name):
    if isinstance(value, bool):
        raise TotpKnockError('%s 必须是整数' % name)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s and s.isascii() and s.isdigit():
            return int(s)
    raise TotpKnockError('%s 必须是整数' % name)


def validate_server(raw):
    """校验服务器地址；空串合法（客户端导出时需用户补 --host）。"""
    if raw is None:
        return ''
    if not isinstance(raw, str):
        raise TotpKnockError('server 必须是字符串')
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise TotpKnockError('server 不能包含换行或控制字符')
    s = raw.strip()
    if not s:
        return ''
    if any(c.isspace() for c in s):
        raise TotpKnockError('server 不能包含空白字符')
    if any(c in s for c in ';#[]/\\'):
        raise TotpKnockError('server 包含非法字符')
    if len(s) > 253:
        raise TotpKnockError('server 过长（最多 253 字符）')
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    if not re.match(
            r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
            r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$', s):
        raise TotpKnockError('server 格式不合法：%r' % raw)
    return s


def generate_secret():
    """生成 20 字节（160-bit）随机密钥，返回 32 字符无填充标准 Base32。"""
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def validate_secret(raw):
    if not isinstance(raw, str):
        raise TotpKnockError('secret 必须是字符串')
    s = raw.strip().upper()
    if not s:
        raise TotpKnockError('secret 不能为空')
    if not re.fullmatch(r'[A-Z2-7]+', s):
        raise TotpKnockError('secret 不是合法 Base32')
    pad = '=' * (-len(s) % 8)
    try:
        key = base64.b32decode(s + pad, casefold=False)
    except (binascii.Error, ValueError):
        raise TotpKnockError('secret 不是合法 Base32')
    if len(key) < 16:
        raise TotpKnockError('secret 解码后不足 16 字节')
    return s


def _secret_key(secret_b32):
    s = validate_secret(secret_b32)
    return base64.b32decode(s + '=' * (-len(s) % 8), casefold=False)


def save_secret(secret_b32, path=None):
    """0600 原子写入密钥文件（纯 Base32 文本）。"""
    path = path or TOTP_SECRET_PATH
    s = validate_secret(secret_b32)
    parent = os.path.dirname(path) or '.'
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.totp-secret-', dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            fd = None
            f.write(s)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return path


def load_secret(path=None):
    """读密钥文件；不存在返回空串，内容非法抛 TotpKnockError。"""
    path = path or TOTP_SECRET_PATH
    try:
        with open(path, 'r', encoding='utf-8') as f:
            raw = f.read()
    except FileNotFoundError:
        return ''
    except OSError as e:
        raise TotpKnockError('读取密钥文件失败: %s' % e)
    if not raw.strip():
        return ''
    return validate_secret(raw)


def _validate_port_range(port_min, port_max):
    pmin = _strict_int(port_min, 'port_min')
    pmax = _strict_int(port_max, 'port_max')
    if pmin < 1024 or pmax > 65535 or pmin >= pmax:
        raise TotpKnockError('端口范围非法：需 1024 <= port_min < port_max <= 65535')
    if pmax - pmin < 1000:
        raise TotpKnockError('端口范围跨度过小（至少 1000）')
    return pmin, pmax


def _rfc_secret_key(secret_b32):
    """RFC 6238 使用的 Base32 解码器（允许标准 10 字节等短密钥）。"""
    if not isinstance(secret_b32, str):
        raise TotpKnockError('secret 必须是字符串')
    s = secret_b32.strip().upper()
    if not s or not re.fullmatch(r'[A-Z2-7]+', s):
        raise TotpKnockError('secret 不是合法 Base32')
    pad = '=' * (-len(s) % 8)
    try:
        key = base64.b32decode(s + pad, casefold=False)
    except (binascii.Error, ValueError):
        raise TotpKnockError('secret 不是合法 Base32')
    if not key:
        raise TotpKnockError('secret 不能为空')
    return key


def rfc6238_totp_code(secret_b32, step, digits=6):
    """标准 RFC 6238 TOTP（HMAC-SHA1 动态截断，默认 6 位补零十进制码）。"""
    key = _rfc_secret_key(secret_b32)
    if isinstance(step, bool):
        raise TotpKnockError('step 必须是非负整数')
    step = _strict_int(step, 'step')
    if step < 0 or step >= (1 << 64):
        raise TotpKnockError('step 越界')
    if isinstance(digits, bool) or not isinstance(digits, int) or digits not in (6, 8):
        raise TotpKnockError('digits 仅允许 6 或 8')
    digest = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = ((digest[offset] & 0x7F) << 24
             | digest[offset + 1] << 16
             | digest[offset + 2] << 8
             | digest[offset + 3])
    return str(value % (10 ** digits)).zfill(digits)


def _validate_draytek_prefix_ports(prefix_port1, prefix_port2):
    p1 = _strict_int(prefix_port1, 'prefix_port1')
    p2 = _strict_int(prefix_port2, 'prefix_port2')
    for name, p in (('prefix_port1', p1), ('prefix_port2', p2)):
        if p < 1024 or p > 65535:
            raise TotpKnockError('%s 端口非法：需 1024-65535' % name)
        if DRAYTEK_DYNAMIC_MIN <= p <= DRAYTEK_DYNAMIC_MAX:
            raise TotpKnockError(
                '%s 不能落在 1000-2999 动态端口段' % name)
    if p1 == p2:
        raise TotpKnockError('prefix_port1 与 prefix_port2 不能相同')
    return p1, p2


def derive_draytek_ports(secret_b32, step, prefix_port1=5555,
                         prefix_port2=5556):
    """DrayTek / iOS PortKnock 4 步端口：2 个前置固定端口 + 2 个动态端口。"""
    p1, p2 = _validate_draytek_prefix_ports(prefix_port1, prefix_port2)
    code = rfc6238_totp_code(secret_b32, step)
    return (p1, p2, 1000 + int(code[:3]), 2000 + int(code[3:]))


def derive_ports(secret_b32, step, port_min=20000, port_max=50000):
    """按时间步长确定性地派生 4 个互不相同的端口。"""
    key = _secret_key(secret_b32)
    if isinstance(step, bool):
        raise TotpKnockError('step 必须是非负整数')
    step = _strict_int(step, 'step')
    if step < 0 or step >= (1 << 64):
        raise TotpKnockError('step 越界')
    pmin, pmax = _validate_port_range(port_min, port_max)
    span = pmax - pmin + 1
    selected = []
    for k in (1, 2, 3, 4):
        attempt = 0
        while True:
            if attempt > 255:
                raise TotpKnockError('端口派生碰撞次数过多')
            digest = hmac.new(
                key,
                struct.pack('>QBB', int(step), k, attempt),
                hashlib.sha256,
            ).digest()
            port = pmin + (int.from_bytes(digest[:4], 'big') % span)
            if port not in selected:
                selected.append(port)
                break
            attempt += 1
    return tuple(selected)


def window_port_sets(secret_b32, now=None, period=30, window=1,
                     port_min=20000, port_max=50000,
                     mode='ghost_4port', prefix_port1=5555,
                     prefix_port2=5556):
    """返回当前时间窗的端口集合：当前 4 端口 + 容忍窗口各步集合。

    mode='draytek_totp' 时固定使用 RFC 6238 的 30 秒步长，k1/k2 为两个
    前置固定端口，k3/k4 为窗口内动态端口集合；两种模式都附带标准 6 位
    totp_code_6 验证码。
    """
    if mode not in ALLOWED_MODES:
        raise TotpKnockError('mode 仅允许 ghost_4port / draytek_totp')
    if (isinstance(window, bool) or not isinstance(window, int)
            or window not in ALLOWED_WINDOWS):
        raise TotpKnockError('window 仅允许 0 / 1 / 2')
    pmin, pmax = _validate_port_range(port_min, port_max)
    if mode == 'draytek_totp':
        period = DRAYTEK_PERIOD
        prefix_port1, prefix_port2 = _validate_draytek_prefix_ports(
            prefix_port1, prefix_port2)
    else:
        if (isinstance(period, bool) or not isinstance(period, int)
                or period not in ALLOWED_PERIODS):
            raise TotpKnockError('period 仅允许 30 / 60 / 120')
    now = time.time() if now is None else float(now)
    if now < 0:
        raise TotpKnockError('now 非法')
    cur_step = int(now // period)
    remaining = period - (int(now) % period)
    k1, k2, k3, k4, all_ports = set(), set(), set(), set(), set()
    lo = max(0, cur_step - window)
    hi = cur_step + window
    if mode == 'draytek_totp':
        current_ports = derive_draytek_ports(
            secret_b32, cur_step, prefix_port1, prefix_port2)
        k1.add(prefix_port1)
        k2.add(prefix_port2)
        all_ports.update((prefix_port1, prefix_port2))
        for s in range(lo, hi + 1):
            ports = derive_draytek_ports(
                secret_b32, s, prefix_port1, prefix_port2)
            k3.add(ports[2])
            k4.add(ports[3])
            all_ports.update(ports)
    else:
        current_ports = derive_ports(secret_b32, cur_step, pmin, pmax)
        for s in range(lo, hi + 1):
            ports = derive_ports(secret_b32, s, pmin, pmax)
            k1.add(ports[0])
            k2.add(ports[1])
            k3.add(ports[2])
            k4.add(ports[3])
            all_ports.update(ports)
    return {
        'step': cur_step,
        'remaining': remaining,
        'current_ports': current_ports,
        'k1': sorted(k1),
        'k2': sorted(k2),
        'k3': sorted(k3),
        'k4': sorted(k4),
        'all': sorted(all_ports),
        'totp_code_6': rfc6238_totp_code(secret_b32, int(now // DRAYTEK_PERIOD)),
    }


def build_otpauth_uri(secret_b32, label='GhostFirewall',
                      issuer='GhostFirewall', period=30):
    """标准 otpauth:// URI（iOS PortKnock 可直接扫码导入）。"""
    _rfc_secret_key(secret_b32)
    secret = secret_b32.strip().upper()
    if period != DRAYTEK_PERIOD:
        raise TotpKnockError('otpauth 仅支持 30 秒步长')
    return ('otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1'
            '&digits=6&period=30' % (
                quote(str(label or 'GhostFirewall'), safe=''), secret,
                quote(str(issuer or 'GhostFirewall'), safe='')))


def _main_config_reserved_ports(main_config):
    reserved = set(DRAYTEK_RESERVED_PORTS)
    if not isinstance(main_config, dict):
        return reserved
    for key in ('gateway_port', 'auth_api_port'):
        try:
            v = _strict_int(main_config.get(key), key)
        except TotpKnockError:
            continue
        if 1 <= v <= 65535:
            reserved.add(v)
    spa_raw = main_config.get('spa')
    if isinstance(spa_raw, dict) and spa_raw.get('port') is not None:
        try:
            v = _strict_int(spa_raw.get('port'), 'spa.port')
        except TotpKnockError:
            v = 0
        if 1 <= v <= 65535:
            reserved.add(v)
    return reserved


def validate_totp_knock_config(raw, main_config=None, *,
                               secret_path=None, require_secret=True):
    if not isinstance(raw, dict):
        raw = {}
    conf = {}
    conf['enabled'] = _as_bool(raw.get('enabled'), False)
    mode = raw.get('mode', DEFAULT_TOTP_KNOCK_CONFIG['mode'])
    if mode is None:
        mode = DEFAULT_TOTP_KNOCK_CONFIG['mode']
    if not isinstance(mode, str) or mode.strip() not in ALLOWED_MODES:
        raise TotpKnockError('mode 仅允许 ghost_4port / draytek_totp')
    conf['mode'] = mode.strip()
    period = _strict_int(raw.get('period', DEFAULT_TOTP_KNOCK_CONFIG['period']),
                         'period')
    if period not in ALLOWED_PERIODS:
        raise TotpKnockError('period 仅允许 30 / 60 / 120')
    if conf['mode'] == 'draytek_totp':
        # RFC 6238 / iOS PortKnock 固定 30 秒步长。
        period = DRAYTEK_PERIOD
    conf['period'] = period
    window = _strict_int(raw.get('window', DEFAULT_TOTP_KNOCK_CONFIG['window']),
                         'window')
    if window not in ALLOWED_WINDOWS:
        raise TotpKnockError('window 仅允许 0 / 1 / 2')
    conf['window'] = window
    pmin, pmax = _validate_port_range(
        raw.get('port_min', DEFAULT_TOTP_KNOCK_CONFIG['port_min']),
        raw.get('port_max', DEFAULT_TOTP_KNOCK_CONFIG['port_max']))
    conf['port_min'] = pmin
    conf['port_max'] = pmax
    prefix1, prefix2 = _validate_draytek_prefix_ports(
        raw.get('prefix_port1', DEFAULT_TOTP_KNOCK_CONFIG['prefix_port1']),
        raw.get('prefix_port2', DEFAULT_TOTP_KNOCK_CONFIG['prefix_port2']))
    if conf['mode'] == 'draytek_totp':
        reserved = _main_config_reserved_ports(main_config)
        for name, p in (('prefix_port1', prefix1), ('prefix_port2', prefix2)):
            if p in reserved:
                raise TotpKnockError(
                    '%s 不能与 5443/面板/认证/SPA 等保留端口冲突' % name)
    conf['prefix_port1'] = prefix1
    conf['prefix_port2'] = prefix2
    conf['server'] = validate_server(raw.get('server'))
    if conf['enabled'] and require_secret:
        try:
            secret = load_secret(secret_path)
        except TotpKnockError as e:
            raise TotpKnockError(str(e))
        if not secret:
            raise TotpKnockError('启用 TOTP 动态敲门前请先生成密钥')
    return conf


def merge_totp_knock_config(cfg, secret_path=None):
    conf = dict(DEFAULT_TOTP_KNOCK_CONFIG)
    if not isinstance(cfg, dict):
        return conf
    raw = cfg.get('totp_knock')
    if not isinstance(raw, dict):
        return conf
    try:
        return validate_totp_knock_config(raw, cfg,
                                          secret_path=secret_path)
    except TotpKnockError:
        return conf


def table_spec_for_config(config=None):
    return 'inet ' + platform_mode.nft_table_name(config)


def _normalize_table_spec(table_spec):
    s = str(table_spec or '').strip()
    m = re.fullmatch(r'(?:inet\s+)?(fw4|ghost_fw)', s)
    if not m:
        raise TotpKnockError('table 非法：只允许 inet fw4 / inet ghost_fw')
    return 'inet ' + m.group(1)


def _normalize_port_values(values, name):
    if not isinstance(values, (list, tuple, set)):
        raise TotpKnockError('%s 必须是端口列表' % name)
    out = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TotpKnockError('%s 包含非整数端口' % name)
        if v < 1 or v > 65535:
            raise TotpKnockError('%s 端口越界' % name)
        if v not in out:
            out.append(v)
    if not out:
        raise TotpKnockError('%s 不能为空' % name)
    return sorted(out)


def build_nft_refresh_script(table_family_name, port_sets):
    """生成单事务原子刷新脚本：flush set + add element，共 5 个集合。"""
    table = _normalize_table_spec(table_family_name)
    if not isinstance(port_sets, dict):
        raise TotpKnockError('port_sets 必须是对象')
    entries = (
        ('totp_knock_all', 'all'),
        ('totp_knock1', 'k1'),
        ('totp_knock2', 'k2'),
        ('totp_knock3', 'k3'),
        ('totp_knock4', 'k4'),
    )
    lines = []
    for set_name, key in entries:
        ports = _normalize_port_values(port_sets.get(key), key)
        lines.append('flush set %s %s' % (table, set_name))
        lines.append('add element %s %s { %s }' % (
            table, set_name, ', '.join(str(p) for p in ports)))
    return '\n'.join(lines) + '\n'


def get_render_variables(config, now=None):
    out = {
        'TOTP_KNOCK_ENABLED': 'false',
        'TOTP_K1_PORTS': '',
        'TOTP_K2_PORTS': '',
        'TOTP_K3_PORTS': '',
        'TOTP_K4_PORTS': '',
        'TOTP_ALL_PORTS': '',
    }
    conf = merge_totp_knock_config(config)
    if not conf.get('enabled'):
        return out
    try:
        secret = load_secret()
    except TotpKnockError:
        return out
    if not secret:
        return out
    try:
        sets = window_port_sets(secret, now=now, period=conf['period'],
                                window=conf['window'],
                                port_min=conf['port_min'],
                                port_max=conf['port_max'],
                                mode=conf['mode'],
                                prefix_port1=conf['prefix_port1'],
                                prefix_port2=conf['prefix_port2'])
    except TotpKnockError:
        return out
    out['TOTP_KNOCK_ENABLED'] = 'true'
    out['TOTP_K1_PORTS'] = ', '.join(str(p) for p in sets['k1'])
    out['TOTP_K2_PORTS'] = ', '.join(str(p) for p in sets['k2'])
    out['TOTP_K3_PORTS'] = ', '.join(str(p) for p in sets['k3'])
    out['TOTP_K4_PORTS'] = ', '.join(str(p) for p in sets['k4'])
    out['TOTP_ALL_PORTS'] = ', '.join(str(p) for p in sets['all'])
    return out


def get_view(cfg, now=None):
    """面板脱敏视图：不含密钥明文，只给配置、当前 4 端口预览与运行状态。"""
    conf = merge_totp_knock_config(cfg)
    secret = ''
    keys_set = False
    try:
        secret = load_secret()
        keys_set = bool(secret)
    except TotpKnockError:
        keys_set = False
    preview = None
    if keys_set:
        try:
            sets = window_port_sets(
                secret, now=now, period=conf['period'], window=conf['window'],
                port_min=conf['port_min'], port_max=conf['port_max'],
                mode=conf['mode'], prefix_port1=conf['prefix_port1'],
                prefix_port2=conf['prefix_port2'])
            preview = {
                'step': sets['step'],
                'remaining': sets['remaining'],
                'current_ports': list(sets['current_ports']),
                'totp_code_6': sets['totp_code_6'],
            }
        except TotpKnockError:
            preview = None
    return {
        **conf,
        'keys_set': keys_set,
        'preview': preview,
        'runtime': get_status(),
    }


DRAYTEK_CLIENT_TEMPLATE = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# iOS PortKnock (DrayTek TOTP) 4-step TCP SYN knock client (Python 3 stdlib only)
import argparse
import base64
import hashlib
import hmac
import socket
import struct
import time

SECRET = '__SECRET__'
PREFIX_PORT1 = __PREFIX1__
PREFIX_PORT2 = __PREFIX2__
PERIOD = 30
DEFAULT_HOST = '__SERVER__'


def rfc6238_code(step):
    key = base64.b32decode(SECRET + '=' * (-len(SECRET) % 8))
    digest = hmac.new(key, struct.pack('>Q', int(step)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0f
    value = ((digest[offset] & 0x7f) << 24
             | digest[offset + 1] << 16
             | digest[offset + 2] << 8
             | digest[offset + 3])
    return str(value % 1000000).zfill(6)


def derive_ports(step):
    code = rfc6238_code(step)
    return [PREFIX_PORT1, PREFIX_PORT2,
            1000 + int(code[:3]), 2000 + int(code[3:])]


def send_syn(host, port):
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except OSError:
        return
    family, socktype, sproto, _canon, sockaddr = infos[0]
    s = socket.socket(family, socktype, sproto)
    try:
        s.setblocking(False)
        s.connect_ex(sockaddr)
    except OSError:
        pass
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(
        description='iOS PortKnock (DrayTek TOTP) 4-step TCP SYN client')
    ap.add_argument('--host', default=DEFAULT_HOST)
    ap.add_argument('--now', type=float, default=None)
    args = ap.parse_args()
    if not args.host or args.host == '<服务器地址>':
        ap.error('missing --host server address')
    now = time.time() if args.now is None else args.now
    ports = derive_ports(int(now // PERIOD))
    print('ports: ' + ' '.join(str(p) for p in ports))
    if args.now is not None:
        return
    for port in ports:
        send_syn(args.host, port)
        time.sleep(0.05)


if __name__ == '__main__':
    main()
'''


def build_client_script_python(conf, secret_b32, knock_protocol='udp',
                               server_override=None):
    norm = validate_totp_knock_config(conf, require_secret=False)
    secret = validate_secret(secret_b32)
    proto = 'tcp' if str(knock_protocol or '').strip().lower() == 'tcp' else 'udp'
    server_raw = (server_override if server_override is not None
                  else norm.get('server'))
    server = validate_server(server_raw)
    if norm['mode'] == 'draytek_totp':
        return (DRAYTEK_CLIENT_TEMPLATE
                .replace('__SECRET__', secret)
                .replace('__PREFIX1__', str(norm['prefix_port1']))
                .replace('__PREFIX2__', str(norm['prefix_port2']))
                .replace('__SERVER__', server))
    template = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# TOTP dynamic port knock client (Python 3 standard library only)
import argparse
import base64
import hashlib
import hmac
import socket
import struct
import time

SECRET = '__SECRET__'
PERIOD = __PERIOD__
PORT_MIN = __PORT_MIN__
PORT_MAX = __PORT_MAX__
DEFAULT_HOST = '__SERVER__'
DEFAULT_PROTO = '__PROTO__'


def derive_ports(step):
    key = base64.b32decode(SECRET + '=' * (-len(SECRET) % 8))
    span = PORT_MAX - PORT_MIN + 1
    used = []
    for k in (1, 2, 3, 4):
        attempt = 0
        while True:
            d = hmac.new(key, struct.pack('>QBB', int(step), k, attempt),
                         hashlib.sha256).digest()
            p = PORT_MIN + (int.from_bytes(d[:4], 'big') % span)
            attempt += 1
            if p not in used:
                used.append(p)
                break
    return used


def send_knock(host, port, proto):
    st = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
    try:
        infos = socket.getaddrinfo(host, port, 0, st)
    except OSError:
        return
    family, socktype, sproto, _canon, sockaddr = infos[0]
    s = socket.socket(family, socktype, sproto)
    try:
        if proto == 'tcp':
            s.setblocking(False)
            s.connect_ex(sockaddr)
        else:
            s.sendto(b'', sockaddr)
    except OSError:
        pass
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description='TOTP dynamic port knock client')
    ap.add_argument('--host', default=DEFAULT_HOST)
    ap.add_argument('--protocol', choices=('udp', 'tcp'), default=DEFAULT_PROTO)
    ap.add_argument('--now', type=float, default=None)
    args = ap.parse_args()
    if not args.host or args.host == '<服务器地址>':
        ap.error('missing --host server address')
    now = time.time() if args.now is None else args.now
    ports = derive_ports(int(now // PERIOD))
    print('ports: ' + ' '.join(str(p) for p in ports))
    if args.now is not None:
        return
    for port in ports:
        send_knock(args.host, port, args.protocol)
        time.sleep(0.05)


if __name__ == '__main__':
    main()
'''
    return (template
            .replace('__SECRET__', secret)
            .replace('__PERIOD__', str(norm['period']))
            .replace('__PORT_MIN__', str(norm['port_min']))
            .replace('__PORT_MAX__', str(norm['port_max']))
            .replace('__SERVER__', server)
            .replace('__PROTO__', proto))


def build_client_uri(conf, secret_b32, knock_protocol='udp',
                     server_override=None):
    norm = validate_totp_knock_config(conf, require_secret=False)
    secret = validate_secret(secret_b32)
    proto = 'tcp' if str(knock_protocol or '').strip().lower() == 'tcp' else 'udp'
    server_raw = (server_override if server_override is not None
                  else norm.get('server'))
    server = validate_server(server_raw)
    return ('totpknock://v1?secret=%s&period=%d&window=%d&port_min=%d'
            '&port_max=%d&server=%s&proto=%s' % (
                quote(secret, safe=''), norm['period'], norm['window'],
                norm['port_min'], norm['port_max'],
                quote(server, safe=''), proto))


class TotpKnockRotator:
    """后台轮换线程：按 period 边界单事务刷新 5 个内核 set。"""

    def __init__(self, config_loader, nft_batch_writer, secret_path=None):
        self._config_loader = config_loader
        self._nft_batch_writer = nft_batch_writer
        self._secret_path = secret_path
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._last_step = None
        self._last_ports = []
        self._last_refresh_ts = 0.0
        self._last_error = ''

    def is_running(self):
        t = self._thread
        return bool(t is not None and t.is_alive() and not self._stop.is_set())

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop.clear()
            self._wake.clear()
            self._thread = threading.Thread(
                target=self._run, name='totp-knock-rotator', daemon=True)
            thread = self._thread
        thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._wake.set()
        t = self._thread
        if (t is not None and t.is_alive()
                and t is not threading.current_thread()):
            t.join(timeout=2.0)
        return self

    def reload(self):
        self._wake.set()

    def _record_error(self, msg):
        with self._lock:
            self._last_error = str(msg or '')[:300]

    def _read_conf(self):
        try:
            cfg = self._config_loader()
        except Exception as e:
            self._record_error('%s: %s' % (type(e).__name__, e))
            return None, None
        if not isinstance(cfg, dict):
            cfg = {}
        try:
            raw = cfg.get('totp_knock')
            conf = validate_totp_knock_config(
                raw if isinstance(raw, dict) else {},
                cfg, secret_path=self._secret_path)
        except TotpKnockError as e:
            self._record_error(str(e))
            return None, cfg
        if not conf.get('enabled'):
            return None, cfg
        return conf, cfg

    def _refresh_with_conf(self, conf, cfg):
        secret_path = self._secret_path
        try:
            secret = load_secret(secret_path)
        except TotpKnockError as e:
            self._record_error(str(e))
            return False
        if not secret:
            self._record_error('未配置 TOTP 密钥')
            return False
        now = time.time()
        try:
            sets = window_port_sets(
                secret, now=now, period=conf['period'], window=conf['window'],
                port_min=conf['port_min'], port_max=conf['port_max'],
                mode=conf['mode'], prefix_port1=conf['prefix_port1'],
                prefix_port2=conf['prefix_port2'])
            table = table_spec_for_config(cfg)
            script = build_nft_refresh_script(table, sets)
        except TotpKnockError as e:
            self._record_error(str(e))
            return False
        with self._refresh_lock:
            try:
                ok, msg = self._nft_batch_writer(script)
            except Exception as e:
                ok, msg = False, '%s: %s' % (type(e).__name__, e)
            if ok:
                with self._lock:
                    self._last_step = sets['step']
                    self._last_ports = list(sets['current_ports'])
                    self._last_refresh_ts = time.time()
                    self._last_error = ''
                return True
            self._record_error(msg or 'nft 刷新失败')
            return False

    def refresh_now(self):
        conf, cfg = self._read_conf()
        if conf is None:
            return False
        return self._refresh_with_conf(conf, cfg)

    def _run(self):
        while not self._stop.is_set():
            conf, cfg = self._read_conf()
            if conf is not None:
                self._refresh_with_conf(conf, cfg)
                now = time.time()
                period = conf['period']
                next_boundary = (int(now // period) + 1) * period
                wait = max(0.05, next_boundary - now)
            else:
                wait = 5.0
            woken = self._wake.wait(wait)
            if woken:
                self._wake.clear()
        with self._lock:
            self._thread = None

    def status(self):
        with self._lock:
            return {
                'running': self.is_running(),
                'last_step': self._last_step,
                'last_refresh_ts': self._last_refresh_ts,
                'last_error': self._last_error,
                'last_ports': list(self._last_ports),
            }


_GLOBAL_ROTATOR = None
_GLOBAL_ROTATOR_LOCK = threading.Lock()


def start_rotator(config_loader, nft_batch_writer, secret_path=None):
    global _GLOBAL_ROTATOR
    with _GLOBAL_ROTATOR_LOCK:
        rot = _GLOBAL_ROTATOR
        if rot is None or not rot.is_running():
            rot = TotpKnockRotator(config_loader, nft_batch_writer,
                                   secret_path=secret_path)
            _GLOBAL_ROTATOR = rot
            rot.start()
        else:
            rot.reload()
        return rot


def get_rotator():
    with _GLOBAL_ROTATOR_LOCK:
        return _GLOBAL_ROTATOR


def stop_rotator():
    global _GLOBAL_ROTATOR
    with _GLOBAL_ROTATOR_LOCK:
        rot = _GLOBAL_ROTATOR
        _GLOBAL_ROTATOR = None
    if rot is not None:
        rot.stop()


def get_status():
    rot = get_rotator()
    if rot is None:
        return {
            'running': False,
            'last_step': None,
            'last_refresh_ts': 0.0,
            'last_error': '',
            'last_ports': [],
        }
    return rot.status()
