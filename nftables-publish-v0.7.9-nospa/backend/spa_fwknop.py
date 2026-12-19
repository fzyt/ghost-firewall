#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权（fwknop/libfko v2.6 线缆格式）：收一个加密 UDP 包就放行来源 IP。

与「端口敲门」的区别：敲门要按顺序打 4 个端口（SPA 不需要），
本模块走的是**单包授权**——客户端发一个加密包，服务端校验通过就
把来源 IP 加进白名单（带超时），并触发邮件/Webhook 通知。

包体（字节级，与上游 libfko/fwknop v2.6 对齐，零第三方 Python 包）
------------------------------------------------------------------
    packet = wire_enc_b64 + hmac_b64_43

  · 密文：b'Salted__'(8) + salt(8, 随机) + AES-256-CBC(PKCS7) 密文
          → base64 去末尾 '=' 得 full_enc_b64（以 U2FsdGVkX1 开头）
  · HMAC-SHA256 覆盖 **full_enc_b64** 的 ASCII 字节（包含 U2FsdGVkX1
          前缀 —— 与 libfko fko_hmac.c 的 add_salted_str 行为一致）
          → base64 去 '=' → 恰好 43 字符 mac_b64
  · 线上发送时剥掉 full_enc_b64 前 10 字符 'U2FsdGVkX1' 得 wire_enc_b64，
          发出 wire_enc_b64 + mac_b64。
  · 服务端验签：wire_enc_b64 = packet[:-43]，mac_b64 = packet[-43:]；
          若 wire_enc_b64 不以 U2FsdGVkX1 开头则先按 libfko 规则补回
          前缀得到 full_enc_b64，再对 full_enc_b64 验 HMAC-SHA256。
  · 密钥派生：经典 OpenSSL EVP_BytesToKey(MD5, count=1)
          D_i = MD5(D_{i-1} || password || salt)，前 32 字节当 AES-256 key、
          后 16 字节当 IV。加解密交给系统自带 openssl
          （enc -aes-256-cbc [-d] -K/-iv，走 stdin/stdout，不落临时文件）——
          OpenSSL 1.1 / 3.x 行为一致，且不引入任何第三方 Python 包。
  · 明文：冒号分隔 7 段
          <16 位随机数>:<base64 用户名>:<时间戳>:<版本>:<消息类型>:<base64 访问串>:<摘要>
      8 段扩展：第 7 段为 client_timeout（msg_type='5'，实际放行时长仍由
      服务端 allow_ttl 封顶控制）。摘要兼容 SHA-256（43 字符）和
      SHA-512（86 字符），覆盖摘要之前的全部冒号拼接字段。
      消息类型接受 '1'（标准访问请求）和 '5'（带超时访问请求）。
      版本匹配 ^[0-9]+(?:\\.[0-9]+){0,3}$；时间戳必须落在漂移窗口内。

安全要点（2026-12-15 加固）
--------------------------
  · 硬包长上下限 54..2048 字节，越界包在入口静默丢弃。
  · 字节级 ASCII Base64 预筛，非 ASCII/非法字符不进解码器。
  · handle_packet 最外层兜底捕获一切异常并计数，绝不冒泡到监听线程
    触发 1 秒休眠（避免单包远程慢速 DoS）。
  · 重放防护分两级：验签后、openssl 解密前按 mac_b64 查只读缓存；
    解密并校验摘要后再按明文摘要查重；只有 nft 放行成功后才把两者
    同时记入缓存（nft 瞬时失败不会提前封死重试）。
  · 三档来源 IP 策略（source_ip_mode）：
      source_only  默认，按 UDP 真实源 IP 放行，允许包内 0.0.0.0；
      strict_match 拒绝 0.0.0.0/空 IP，要求包内 IP 与真实源 IP 完全一致
                   （防主动中间人截包抢跑），拒绝危险/特殊地址；
      packet_ip    按包内签名 IP 放行（允许代开门），拒绝 0.0.0.0 及
                   未指定/回环/组播/链路本地/保留地址与 % 作用域字符。
    旧配置 use_source_ip=True 映射 source_only、False 映射 packet_ip。
  · 密钥文件同目录临时文件 + fsync + 0600 + os.replace 原子替换；
    按 (mtime_ns, size) 缓存密钥读取，解析失败保留上次有效快照并告警。
  · 密钥与 HMAC 密钥隔离在 0600 文件里，API 只回显「是否已设置」。
  · 重放缓存：TTL ≥ max_skew*2+60，上限 10000 条自动清理；
    持久化到 SPA_REPLAY_PATH（默认 /tmp，tmpfs），存绝对 Unix 时间戳，
    启动加载未过期条目、原子写盘 0600、损坏文件安全忽略，抗服务重启。
"""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import subprocess
import tempfile
import threading
import time

import knock_notify
import platform_mode

# 密钥文件：只存 key_b64 / hmac_key_b64，权限 0600。
SPA_SECRET_PATH = os.environ.get(
    'NFTWEB_SPA_SECRET_FILE', '/etc/nftables/spa-secret'
)
# 重放缓存持久化到 tmpfs（默认 /tmp），抗面板重启且不磨损 OpenWrt flash。
SPA_REPLAY_PATH = os.environ.get(
    'NFTWEB_SPA_REPLAY_FILE', '/tmp/nftables-spa-replay.json'
)

DEFAULT_SPA_CONFIG = {
    'enabled': False,
    'port': 62201,
    'allow_ttl': 18000,
    'max_skew': 120,
    'source_ip_mode': 'source_only',
    # 保留旧字段供既有 API/测试消费，等于 (source_ip_mode != 'packet_ip')。
    'use_source_ip': True,
    'server': '',
    'stanza': 'ghost-firewall',
}

# 官方 fwknop --save-rc-stanza 把 [default] 留作空全局节，具体服务器配置放具名节；
# iOS PortKnock 跳过 [default]，只识别下面的具名节。
DEFAULT_SPA_STANZA = 'ghost-firewall'

_SPA_STANZA_RE = re.compile(r'^[A-Za-z0-9_.-]{1,48}$')


def validate_spa_server(raw):
    """校验 .fwknoprc 里的 SPA_SERVER；空串合法（渲染时用占位符）。"""
    if raw is None:
        return ''
    if not isinstance(raw, str):
        raise SpaError('server 必须是字符串')
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise SpaError('server 不能包含换行或控制字符')
    s = raw.strip()
    if not s:
        return ''
    if any(c.isspace() for c in s):
        raise SpaError('server 不能包含空白字符')
    if any(c in s for c in ';#[]/\\'):
        raise SpaError('server 包含非法字符')
    if len(s) > 253:
        raise SpaError('server 过长（最多 253 字符）')
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    if not re.match(
            r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
            r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$', s):
        raise SpaError('server 格式不合法：%r' % raw)
    return s


def validate_spa_stanza(raw):
    """校验 .fwknoprc 具名节名；空值或 default 规范化为 ghost-firewall。

    [default] 保留给官方文件头的空全局节；具名节写成 default 会导致
    iOS PortKnock 跳过该节，因此一律回落为 DEFAULT_SPA_STANZA。
    """
    if raw is None:
        return DEFAULT_SPA_STANZA
    if not isinstance(raw, str):
        raise SpaError('stanza 必须是字符串')
    s = raw.strip()
    if not s or s.lower() == 'default':
        return DEFAULT_SPA_STANZA
    if not _SPA_STANZA_RE.match(s):
        raise SpaError('stanza 只允许 1-48 位字母、数字、点、下划线和短横线')
    return s
SOURCE_IP_MODES = ('source_only', 'strict_match', 'packet_ip')

SPA_PORT_MIN, SPA_PORT_MAX = 1, 65535
SPA_TTL_MIN, SPA_TTL_MAX = 60, 604800
SPA_SKEW_MIN, SPA_SKEW_MAX = 10, 600

# 入口处硬包长限制（字节）。低于 54 不可能是完整包，高于 2048 一律丢弃，
# 避免 65535 字节巨包在 latin-1 / base64 / 切分阶段放大 CPU 与内存。
MIN_SPA_PACKET_BYTES = 54
MAX_SPA_PACKET_BYTES = 2048
RECV_BUF_BYTES = 4096
_ASCII_B64_BYTES = frozenset(
    b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
    b' \t\r\n\v\f'
)

# 明文字段白名单。
_RAND16_RE = re.compile(r'^[0-9]{16}$')
_VERSION_RE = re.compile(r'^[0-9]+(?:\.[0-9]+){0,3}$')
_USERNAME_RE = re.compile(r'^[A-Za-z0-9._@-]{1,64}$')
_SERVICE_RE = re.compile(
    r'^(?:tcp|udp)/[0-9]{1,5}(?:,(?:tcp|udp)/[0-9]{1,5})*$')
# 合法消息类型：'1' 标准访问请求；'5' 带 client_timeout 的访问请求。
_ALLOWED_MSG_TYPES = ('1', '5')

# SPA 端口保留/冲突集合（面板、网关、认证 API、敲门、SSH、DNS）。
_RESERVED_SPA_PORTS = {5443, 8443, 8444, 22, 53, 1, 2, 3, 4}

# OpenSSL base64 头的头 10 字符（'Salted__' 的前 8 字节被切在第 10 个字符处，
# 所以「剥前缀」与「补前缀」互为逆操作）。
_OPENSSL_B64_PREFIX = 'U2FsdGVkX1'
_SALTED_MAGIC = b'Salted__'

# 密钥长度下限：太短的密钥没有意义，直接拒收（不生成也不写入）。
_KEY_MIN_BYTES = 16
_HMAC_KEY_MIN_BYTES = 32

# 防重放缓存上限。
_REPLAY_MAX_ENTRIES = 10000

# 包内访问串默认值（<ip>,<proto/port>；0.0.0.0 = 不指定具体地址）。
DEFAULT_ACCESS = '0.0.0.0,tcp/8443'
# fwknop 命令行里的 -A 参数只有「协议/端口」，IP 走 -a —— 与包内访问串不是一回事。
DEFAULT_ACCESS_SERVICE = 'tcp/8443'


class SpaError(Exception):
    """SPA 配置非法或包校验失败。"""


# ── 基础编解码 ────────────────────────────────────────────────────────


def _b64e(raw):
    """标准 base64（带 '=' 补位）。"""
    return base64.b64encode(raw).decode('ascii')


def _b64e_nopad(raw):
    """base64 去掉末尾 '='（本协议线上格式）。"""
    return base64.b64encode(raw).decode('ascii').rstrip('=')


def _b64d(text):
    """宽松解码：自动补 '='，非 base64 字符直接报错。"""
    s = ''.join(str(text).split())
    pad = (-len(s)) % 4
    try:
        return base64.b64decode(s + '=' * pad, validate=True)
    except (ValueError, binascii.Error) as e:
        raise SpaError('base64 解码失败: %s' % e)


def evp_bytes_to_key(password, salt, key_len=32, iv_len=16):
    """经典 OpenSSL EVP_BytesToKey(MD5, count=1)。

    D_1 = MD5(password || salt)，D_i = MD5(D_{i-1} || password || salt)，
    拼起来前 key_len 字节是密钥、接着 iv_len 字节是 IV。
    """
    dt = b''
    prev = b''
    while len(dt) < key_len + iv_len:
        prev = hashlib.md5(prev + bytes(password) + bytes(salt)).digest()
        dt += prev
    return dt[:key_len], dt[key_len:key_len + iv_len]


def _run_openssl(args, data):
    """调系统自带 openssl。走 stdin/stdout，不落临时文件。"""
    try:
        proc = subprocess.run(['openssl'] + list(args), input=data,
                              capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        raise SpaError('openssl 执行失败: %s' % e)
    if proc.returncode != 0:
        raise SpaError('openssl 失败: %s' % (proc.stderr or '').strip()[:200])
    return proc.stdout


def _openssl_encrypt(plaintext, key, iv):
    # 不加 -salt：盐由我们自己生成并拼在包头，密钥/IV 显式给（不走口令派生）。
    return _run_openssl(
        ['enc', '-aes-256-cbc', '-K', key.hex(), '-iv', iv.hex()], plaintext)


def _openssl_decrypt(ciphertext, key, iv):
    return _run_openssl(
        ['enc', '-d', '-aes-256-cbc', '-K', key.hex(), '-iv', iv.hex()],
        ciphertext)


def _split_enc_b64(enc_b64):
    """把线上密文段拆成 (salt, ciphertext)。

    线上格式剥掉了 OpenSSL base64 头的前 10 字符；服务端两种都收：
    带前缀的直接用，不带的补回前缀再解。
    """
    s = ''.join(str(enc_b64).split())
    if not s:
        raise SpaError('密文段为空')
    if not s.startswith(_OPENSSL_B64_PREFIX):
        s = _OPENSSL_B64_PREFIX + s
    raw = _b64d(s)
    if not raw.startswith(_SALTED_MAGIC):
        raise SpaError('密文缺少 OpenSSL Salted__ 头')
    if len(raw) < len(_SALTED_MAGIC) + 8 + 16:
        raise SpaError('密文长度不足')
    return raw[8:16], raw[16:]


def _normalize_packet(packet):
    """把线上包归一成去掉空白后的 ASCII Base64 字符串；不合法抛 SpaError。"""
    if isinstance(packet, (bytes, bytearray)):
        raw = bytes(packet)
        try:
            packet = raw.decode('ascii')
        except UnicodeDecodeError:
            raise SpaError('包包含非 ASCII 字节')
    elif not isinstance(packet, str):
        raise SpaError('包类型非法')
    s = ''.join(packet.split())
    if len(s) < MIN_SPA_PACKET_BYTES:
        raise SpaError('包太短')
    if len(s) > MAX_SPA_PACKET_BYTES:
        raise SpaError('包太长')
    allowed = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='
    if any(ch not in allowed for ch in s):
        raise SpaError('包包含非法字符')
    return s


def _wire_parts(packet):
    """拆出线上密文段与末尾 43 字符 HMAC 段。"""
    s = _normalize_packet(packet)
    if len(s) <= 43:
        raise SpaError('包太短')
    return s[:-43], s[-43:]


def _full_enc_b64(wire_enc_b64):
    """按 libfko add_salted_str 规则补回 U2FsdGVkX1 前缀。"""
    if wire_enc_b64.startswith(_OPENSSL_B64_PREFIX):
        return wire_enc_b64
    return _OPENSSL_B64_PREFIX + wire_enc_b64


def verify_spa_hmac(packet, hmac_key_b64):
    """验证线上包 HMAC（覆盖带 U2FsdGVkX1 前缀的完整 Base64 密文）。

    返回 (wire_enc_b64, mac_b64, full_enc_b64)。失败抛 SpaError。
    只做纯 Python HMAC 校验，不启动 openssl。
    """
    wire_enc_b64, mac_b64 = _wire_parts(packet)
    full_enc_b64 = _full_enc_b64(wire_enc_b64)
    hmac_key_bytes = _b64d(hmac_key_b64)
    expect = _b64e_nopad(hmac.new(hmac_key_bytes,
                                  full_enc_b64.encode('ascii'),
                                  hashlib.sha256).digest())
    if not hmac.compare_digest(expect, mac_b64):
        raise SpaError('HMAC 校验失败')
    return wire_enc_b64, mac_b64, full_enc_b64


def build_spa_packet(key_b64, hmac_key_b64, access=DEFAULT_ACCESS,
                     username='ghost', timestamp=None, msg_type='1',
                     version='2', digest_type='sha256', client_timeout=None,
                     rand16=None):
    """造一个 SPA 包（供测试闭环与 CLI 工具使用）。

    返回线上格式：wire_enc_b64（已剥 OpenSSL 前缀）+ hmac_b64_43。
    HMAC 覆盖带 U2FsdGVkX1 前缀的完整 Base64 密文（libfko 规则）。
    """
    key_bytes = _b64d(key_b64)
    hmac_key_bytes = _b64d(hmac_key_b64)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    if rand16 is None:
        # 16 位随机数只是让每个包的明文各不相同；用 CSPRNG 取，别用 random。
        rand16 = ''.join(secrets.choice('0123456789') for _ in range(16))
    msg_type = str(msg_type)
    parts = [
        str(rand16),
        _b64e_nopad(str(username).encode('utf-8')),
        str(ts),
        str(version),
        msg_type,
        _b64e_nopad(str(access).encode('utf-8')),
    ]
    if msg_type == '5' or client_timeout is not None:
        parts.append('600' if client_timeout is None else str(client_timeout))
    head = ':'.join(parts)
    if digest_type == 'sha256':
        digest = _b64e_nopad(hashlib.sha256(head.encode('utf-8')).digest())
    elif digest_type == 'sha512':
        digest = _b64e_nopad(hashlib.sha512(head.encode('utf-8')).digest())
    else:
        raise SpaError('不支持的摘要类型: %r' % digest_type)
    plaintext = (head + ':' + digest).encode('utf-8')

    salt = os.urandom(8)
    aes_key, iv = evp_bytes_to_key(key_bytes, salt)
    raw = _SALTED_MAGIC + salt + _openssl_encrypt(plaintext, aes_key, iv)
    full_enc_b64 = _b64e_nopad(raw)
    mac = _b64e_nopad(hmac.new(hmac_key_bytes, full_enc_b64.encode('ascii'),
                               hashlib.sha256).digest())
    wire_enc_b64 = (full_enc_b64[len(_OPENSSL_B64_PREFIX):]
                    if full_enc_b64.startswith(_OPENSSL_B64_PREFIX)
                    else full_enc_b64)
    return wire_enc_b64 + mac


def decode_spa_packet(packet, key_b64, hmac_key_b64, max_skew=120, now=None):
    """校验并解包一个 SPA 包，返回明文字段 dict。失败抛 SpaError。

    校验顺序是「先验完整性再解密」（Encrypt-then-MAC）：
    MAC 不过就不解密 —— 篡改过的密文连解都不解。
    """
    _wire, mac_b64, full_enc_b64 = verify_spa_hmac(packet, hmac_key_b64)

    key_bytes = _b64d(key_b64)
    salt, ciphertext = _split_enc_b64(full_enc_b64)
    aes_key, iv = evp_bytes_to_key(key_bytes, salt)
    try:
        plaintext = _openssl_decrypt(ciphertext, aes_key, iv)
    except SpaError:
        raise SpaError('解密失败')
    try:
        text = plaintext.decode('utf-8')
    except UnicodeDecodeError:
        raise SpaError('明文不是合法 UTF-8')

    parts = text.split(':')
    if len(parts) not in (7, 8):
        raise SpaError('明文段数不对（期望 7 或 8 段，实际 %d 段）' % len(parts))
    if len(parts) == 7:
        (rand16, user_b64, ts_s, version, msg_type, access_b64,
         digest_b64) = parts
        client_timeout_s = None
    else:
        (rand16, user_b64, ts_s, version, msg_type, access_b64,
         client_timeout_s, digest_b64) = parts
    head = ':'.join(parts[:-1])

    if msg_type not in _ALLOWED_MSG_TYPES:
        raise SpaError('消息类型不是支持的 SPA 请求（%r）' % msg_type)
    if msg_type == '5':
        if client_timeout_s is None:
            raise SpaError('msg_type=5 缺少 client_timeout 段')
        if not (client_timeout_s.isascii() and client_timeout_s.isdigit()):
            raise SpaError('client_timeout 非法')
        client_timeout = int(client_timeout_s)
        if client_timeout < 0 or client_timeout > 65536:
            raise SpaError('client_timeout 超出范围')
    else:
        if client_timeout_s is not None:
            raise SpaError('msg_type=1 不应包含 client_timeout 段')
        client_timeout = None

    if len(digest_b64) == 43:
        expect_digest = _b64e_nopad(
            hashlib.sha256(head.encode('utf-8')).digest())
        digest_type = 'sha256'
    elif len(digest_b64) == 86:
        expect_digest = _b64e_nopad(
            hashlib.sha512(head.encode('utf-8')).digest())
        digest_type = 'sha512'
    else:
        raise SpaError('明文摘要长度不支持（%d 字符）' % len(digest_b64))
    if not hmac.compare_digest(expect_digest, digest_b64):
        raise SpaError('明文摘要校验失败')

    if not _RAND16_RE.fullmatch(rand16):
        raise SpaError('随机数格式非法')
    if not _VERSION_RE.fullmatch(version):
        raise SpaError('版本字段非法: %r' % version)
    if not (ts_s.isascii() and ts_s.isdigit()):
        raise SpaError('时间戳非法')
    try:
        ts = int(ts_s)
    except (TypeError, ValueError):
        raise SpaError('时间戳非法')
    now = int(time.time()) if now is None else int(now)
    if abs(now - ts) > int(max_skew):
        raise SpaError('时间戳超出允许漂移窗口')

    try:
        username = _b64d(user_b64).decode('utf-8')
    except (SpaError, UnicodeDecodeError):
        raise SpaError('用户名解码失败')
    if not _USERNAME_RE.fullmatch(username):
        raise SpaError('用户名字符集或长度非法')
    try:
        access = _b64d(access_b64).decode('utf-8')
    except (SpaError, UnicodeDecodeError):
        raise SpaError('访问串解码失败')

    access_ip, access_service = parse_access(access)
    return {
        'rand': rand16,
        'user': username,
        'timestamp': ts,
        'version': version,
        'msg_type': msg_type,
        'client_timeout': client_timeout,
        'digest_type': digest_type,
        'access': access,
        'access_ip': access_ip,
        'access_service': access_service,
        'digest': digest_b64,
        'hmac': mac_b64,
    }


def parse_access(access):
    """'0.0.0.0,tcp/8443' → (ip, service)。

    IP 段允许 0.0.0.0（未指定具体地址的哨兵值）；其它必须是合法 IP，
    且拒绝 IPv6 scope-id（%）。协议/端口段走严格白名单，拒绝注入字符。
    """
    raw = str(access or '').strip()
    if not raw or len(raw) > 256 or any(ch in raw for ch in '\r\n\x00'):
        raise SpaError('访问串格式非法')
    if ',' not in raw:
        raise SpaError('访问串格式非法（应为 <ip>,<proto/port>）')
    ip_s, service = raw.split(',', 1)
    ip_s = ip_s.strip()
    service = service.strip()
    if not service or len(service) > 128 or not _SERVICE_RE.fullmatch(service):
        raise SpaError('访问串协议/端口非法: %r' % service)
    for item in service.split(','):
        _proto, port_s = item.split('/', 1)
        port = int(port_s)
        if port < 1 or port > 65535:
            raise SpaError('访问串端口超出范围: %r' % port_s)
    if '%' in ip_s:
        raise SpaError('访问串里的 IP 不允许作用域后缀: %r' % ip_s)
    if ip_s and ip_s != '0.0.0.0':
        try:
            ipaddress.ip_address(ip_s)
        except ValueError:
            raise SpaError('访问串里的 IP 非法: %r' % ip_s)
    return ip_s, service


def _validate_source_ip(source_ip):
    ip = str(source_ip or '').strip()
    if not ip or '%' in ip:
        raise SpaError('来源 IP 非法: %r' % source_ip)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise SpaError('来源 IP 非法: %r' % source_ip)
    if (addr.is_unspecified or addr.is_multicast or addr.is_link_local
            or addr.is_reserved
            or getattr(addr, 'ipv4_mapped', None) is not None):
        raise SpaError('来源 IP 不是可放行单播地址: %r' % ip)
    return ip


def _resolve_source_ip_mode(use_source_ip=None, source_ip_mode=None):
    """归一来源 IP 策略：source_ip_mode 优先，否则按旧 use_source_ip 映射。"""
    if source_ip_mode is not None:
        mode = str(source_ip_mode).strip()
        if mode not in SOURCE_IP_MODES:
            raise SpaError('source_ip_mode 非法: %r' % source_ip_mode)
        return mode
    if use_source_ip is None:
        return DEFAULT_SPA_CONFIG['source_ip_mode']
    return 'source_only' if use_source_ip else 'packet_ip'


def resolve_allowed_ip(source_ip, access_ip, use_source_ip=None,
                       source_ip_mode=None):
    """决定放行哪个 IP（三档 source_ip_mode，兼容旧 use_source_ip）。

    source_only  ：**强制**用 UDP 真实源 IP，包里写的 IP 一律不认。
    strict_match ：包内 IP 必须是合法非 0.0.0.0 地址，且与真实源 IP 完全
                   相等（防止中间人截包后换源抢跑），危险/特殊地址拒绝。
    packet_ip    ：用包内签名 IP（允许代开门）；拒绝 0.0.0.0 及未指定/
                   回环/组播/链路本地/保留地址与 % 作用域后缀。
    非法输入抛 SpaError，由调用方静默丢弃。
    """
    mode = _resolve_source_ip_mode(use_source_ip, source_ip_mode)
    if mode == 'source_only':
        return _validate_source_ip(source_ip)
    if mode == 'strict_match':
        cand = str(access_ip or '').strip()
        if not cand or cand == '0.0.0.0':
            raise SpaError('strict_match 拒绝空 IP / 0.0.0.0')
        if '%' in cand:
            raise SpaError('包内 IP 不允许作用域后缀')
        try:
            caddr = ipaddress.ip_address(cand)
        except ValueError:
            raise SpaError('包内 IP 非法: %r' % cand)
        if getattr(caddr, 'ipv4_mapped', None) is not None:
            raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)
        if (caddr.is_unspecified or caddr.is_loopback
                or caddr.is_multicast or caddr.is_link_local
                or caddr.is_reserved):
            raise SpaError('包内 IP 属于禁止放行地址: %r' % cand)
        src = _validate_source_ip(source_ip)
        try:
            saddr = ipaddress.ip_address(src)
        except ValueError:
            raise SpaError('来源 IP 非法: %r' % source_ip)
        if getattr(saddr, 'ipv4_mapped', None) is not None:
            raise SpaError('来源 IP 不允许 IPv4-mapped IPv6: %r' % src)
        if (saddr.is_link_local or saddr.is_reserved
                or saddr.is_unspecified or saddr.is_multicast
                or saddr.is_loopback):
            raise SpaError('来源 IP 属于禁止放行地址: %r' % src)
        if saddr != caddr:
            raise SpaError('strict_match 包内 IP 与真实源 IP 不一致')
        return src
    if mode == 'packet_ip':
        cand = str(access_ip or '').strip()
        if cand and cand != '0.0.0.0':
            if '%' in cand:
                raise SpaError('包内 IP 不允许作用域后缀')
            try:
                addr = ipaddress.ip_address(cand)
            except ValueError:
                raise SpaError('包内 IP 非法: %r' % cand)
            if getattr(addr, 'ipv4_mapped', None) is not None:
                raise SpaError('包内 IP 不允许 IPv4-mapped IPv6: %r' % cand)
            if (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                    or addr.is_link_local or addr.is_reserved):
                raise SpaError('包内 IP 属于禁止放行地址: %r' % cand)
            return cand
        raise SpaError('packet_ip 拒绝空 IP / 0.0.0.0')
    raise SpaError('source_ip_mode 非法: %r' % mode)


# ── 密钥文件（0600，隔离在 config.json 之外）──────────────────────────


def generate_spa_keys():
    """生成一对新密钥：32 字节随机 key + 64 字节随机 HMAC key（base64）。"""
    return {
        'key_b64': _b64e(os.urandom(32)),
        'hmac_key_b64': _b64e(os.urandom(64)),
    }


def _check_key(name, value, min_bytes):
    if not isinstance(value, str) or not value.strip():
        raise SpaError('%s 不能为空' % name)
    try:
        raw = _b64d(value)
    except SpaError:
        raise SpaError('%s 不是合法 base64' % name)
    if len(raw) < min_bytes:
        raise SpaError('%s 太短（至少 %d 字节）' % (name, min_bytes))
    return value.strip()


# 密钥文件内容缓存：绝对路径 -> {'sig': (...), 'keys': {...}}。
# 每包只 stat 一次；签名包含 ctime/ino/mode，chmod 等元数据变化也会失效。
# 解析失败时保留上次有效快照；文件被删除时同步 pop 缓存防旧密钥复活。
_KEY_CACHE = {}
_KEY_CACHE_LOCK = threading.Lock()


def validate_spa_keys(key_b64, hmac_key_b64):
    """校验两把密钥的 base64 与长度，返回归一化后的 (key_b64, hmac_key_b64)。"""
    return (
        _check_key('key_b64', key_b64, _KEY_MIN_BYTES),
        _check_key('hmac_key_b64', hmac_key_b64, _HMAC_KEY_MIN_BYTES),
    )


def clear_spa_key_cache(path=None):
    """清空密钥内存缓存（指定 path 时只清该文件）。"""
    with _KEY_CACHE_LOCK:
        if path is None:
            _KEY_CACHE.clear()
        else:
            _KEY_CACHE.pop(os.path.abspath(path), None)


def save_spa_keys(key_b64, hmac_key_b64, path=None):
    """把密钥原子写进 0600 文件。返回落盘路径。

    使用同目录临时文件 + fchmod(0600) + fsync + os.replace：
    并发读不会看到半截 JSON，写入崩溃也不会破坏旧文件。
    """
    path = path or SPA_SECRET_PATH
    key_b64, hmac_key_b64 = validate_spa_keys(key_b64, hmac_key_b64)
    parent = os.path.dirname(path) or '.'
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.spa-secret-', dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            fd = None
            json.dump({'key_b64': key_b64, 'hmac_key_b64': hmac_key_b64}, f)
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
    clear_spa_key_cache(path)
    return path


def _warn_key_failure(detail):
    print('[WARN] 读取 SPA 密钥文件失败（保留上次有效快照）: %s' % detail,
          flush=True)


def load_spa_keys(path=None):
    """读密钥文件（按 mtime_ns/ctime_ns/size/ino/mode 缓存）。

    文件不存在时清掉该路径内存缓存并返回空 dict；解析失败时记录告警并
    保留上次有效内存快照，不静默把内存里的密钥清空。
    """
    path = path or SPA_SECRET_PATH
    abs_path = os.path.abspath(path)
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino,
               st.st_mode)
    except OSError:
        with _KEY_CACHE_LOCK:
            _KEY_CACHE.pop(abs_path, None)
        return {}
    with _KEY_CACHE_LOCK:
        ent = _KEY_CACHE.get(abs_path)
        if ent is not None and ent.get('sig') == sig:
            return dict(ent['keys'])
    try:
        with open(path, 'r', encoding='utf-8') as f:
            fst = os.fstat(f.fileno())
            sig = (fst.st_mtime_ns, fst.st_ctime_ns, fst.st_size,
                   fst.st_ino, fst.st_mode)
            data = json.load(f)
    except (OSError, ValueError) as e:
        _warn_key_failure(e)
        with _KEY_CACHE_LOCK:
            ent = _KEY_CACHE.get(abs_path)
            if ent is not None:
                return dict(ent['keys'])
        return {}
    if not isinstance(data, dict):
        _warn_key_failure('JSON 顶层不是对象')
        with _KEY_CACHE_LOCK:
            ent = _KEY_CACHE.get(abs_path)
            if ent is not None:
                return dict(ent['keys'])
        return {}
    key_b64 = data.get('key_b64')
    hmac_key_b64 = data.get('hmac_key_b64')
    if (not isinstance(key_b64, str) or not key_b64.strip()
            or not isinstance(hmac_key_b64, str) or not hmac_key_b64.strip()):
        _warn_key_failure('缺少 key_b64 / hmac_key_b64')
        with _KEY_CACHE_LOCK:
            ent = _KEY_CACHE.get(abs_path)
            if ent is not None:
                return dict(ent['keys'])
        return {}
    keys = {
        'key_b64': key_b64.strip(),
        'hmac_key_b64': hmac_key_b64.strip(),
    }
    with _KEY_CACHE_LOCK:
        _KEY_CACHE[abs_path] = {'sig': sig, 'keys': keys}
    return dict(keys)


# ── 配置 ──────────────────────────────────────────────────────────────


def _as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ('1', 'true', 'yes', 'on'):
        return True
    if s in ('0', 'false', 'no', 'off', ''):
        return False
    raise SpaError('布尔值非法: %r' % value)


def _as_int(value, name, lo, hi):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise SpaError('%s 必须是整数: %r' % (name, value))
    if n < lo or n > hi:
        raise SpaError('%s 超出范围 %d..%d: %r' % (name, lo, hi, value))
    return n


def _collect_reserved_ports(main_config=None):
    """收集 SPA 不得占用的端口：面板/网关/认证 API/敲门/SSH/DNS 等。"""
    reserved = set(_RESERVED_SPA_PORTS)
    if not isinstance(main_config, dict):
        return reserved
    for key, default in (('gateway_port', 8443), ('auth_api_port', 8444)):
        try:
            n = int(str(main_config.get(key, default)).strip())
        except (TypeError, ValueError):
            continue
        if 1 <= n <= 65535:
            reserved.add(n)
    for key, default in (('knock1_port', 1), ('knock2_port', 2),
                         ('knock3_port', 3), ('knock4_port', 4)):
        try:
            n = int(str(main_config.get(key, default)).strip())
        except (TypeError, ValueError):
            continue
        if 1 <= n <= 65535:
            reserved.add(n)
    ssh = main_config.get('server_ssh_port')
    if ssh not in (None, ''):
        try:
            n = int(str(ssh).strip())
            if 1 <= n <= 65535:
                reserved.add(n)
        except (TypeError, ValueError):
            pass
    return reserved


def validate_spa_config(raw, main_config=None):
    """校验并归一化 SPA 配置。非法直接抛 SpaError（由 API 转 400）。"""
    if not isinstance(raw, dict):
        raise SpaError('请求体必须是 JSON 对象')
    conf = dict(DEFAULT_SPA_CONFIG)
    conf['enabled'] = _as_bool(raw.get('enabled'), conf['enabled'])
    conf['port'] = _as_int(raw.get('port', conf['port']), 'port',
                           SPA_PORT_MIN, SPA_PORT_MAX)
    reserved = _collect_reserved_ports(main_config)
    if conf['port'] in reserved:
        raise SpaError('port 与保留/冲突端口冲突: %d' % conf['port'])
    conf['allow_ttl'] = _as_int(raw.get('allow_ttl', conf['allow_ttl']),
                                'allow_ttl', SPA_TTL_MIN, SPA_TTL_MAX)
    conf['max_skew'] = _as_int(raw.get('max_skew', conf['max_skew']),
                               'max_skew', SPA_SKEW_MIN, SPA_SKEW_MAX)
    raw_mode = raw.get('source_ip_mode')
    if raw_mode is None:
        if raw.get('use_source_ip') is None:
            mode = conf['source_ip_mode']
        else:
            mode = ('source_only'
                    if _as_bool(raw.get('use_source_ip'), True)
                    else 'packet_ip')
    else:
        mode = str(raw_mode).strip()
        if mode not in SOURCE_IP_MODES:
            raise SpaError('source_ip_mode 必须是 %s 之一: %r'
                           % ('/'.join(SOURCE_IP_MODES), raw_mode))
        if raw.get('use_source_ip') is not None:
            # 同时传入旧字段时仍校验其合法性，但以 source_ip_mode 为准。
            _as_bool(raw.get('use_source_ip'), mode != 'packet_ip')
    conf['source_ip_mode'] = mode
    conf['use_source_ip'] = (mode != 'packet_ip')
    conf['server'] = validate_spa_server(raw.get('server'))
    conf['stanza'] = validate_spa_stanza(raw.get('stanza'))
    return conf


def merge_spa_config(cfg):
    """从主配置里取 SPA 段；非法值一律回落到默认值（fail-closed）。"""
    conf = dict(DEFAULT_SPA_CONFIG)
    if not isinstance(cfg, dict):
        return conf
    raw = cfg.get('spa')
    if not isinstance(raw, dict):
        return conf
    try:
        return validate_spa_config(raw, cfg)
    except SpaError:
        return conf


def spa_port_str(raw):
    """端口转字符串；非法返回空串（渲染层据此不注入规则）。"""
    try:
        n = int(str(raw).strip())
    except (TypeError, ValueError):
        return ''
    if n < SPA_PORT_MIN or n > SPA_PORT_MAX:
        return ''
    return str(n)


def build_client_command(conf, *, server_override=None, stanza_override=None):
    """给用户复制用的 fwknop 客户端命令模板（不含密钥明文）。

    使用上游 fwknop 真实参数：-n 指定 rc stanza，-A 协议/端口，
    -D 目标服务器，-p 目标端口，--rc-file 指定 rc 文件。
    来源 IP 参数随 source_ip_mode 变化：source_only 用 -s（包内 0.0.0.0，
    服务端按真实源 IP 放行）、strict_match 用 -R（自动解析公网 IP 签入包内）、
    packet_ip 用 -a <放行IP>（显式指定包内放行地址）。
    """
    if not isinstance(conf, dict):
        conf = {}
    port = int(conf.get('port', DEFAULT_SPA_CONFIG['port']))
    mode = _resolve_source_ip_mode(conf.get('use_source_ip'),
                                   conf.get('source_ip_mode'))
    if mode == 'strict_match':
        mode_args = '-R'
    elif mode == 'packet_ip':
        mode_args = '-a <放行IP>'
    else:
        mode_args = '-s'
    stanza = validate_spa_stanza(
        stanza_override if stanza_override is not None else conf.get('stanza'))
    server = validate_spa_server(
        server_override if server_override is not None else conf.get('server'))
    return ('fwknop -n %s --rc-file ~/.fwknoprc\n'
            'fwknop -A %s %s -D %s -p %d --rc-file ~/.fwknoprc'
            % (stanza, DEFAULT_ACCESS_SERVICE, mode_args,
               server or '<服务器地址>', port))


def build_fwknoprc(conf, keys=None, *, server_override=None, stanza_override=None):
    """~/.fwknoprc 片段。只有 generate-keys 那次才带密钥明文。

    键名与上游 fwknop v2.6 一致：KEY_BASE64 / HMAC_KEY_BASE64 /
    SPA_SERVER / SPA_SERVER_PORT / USE_HMAC / HMAC_DIGEST_TYPE /
    DIGEST_TYPE / ALLOW_IP / ACCESS。
    """
    if not isinstance(conf, dict):
        conf = {}
    port = int(conf.get('port', DEFAULT_SPA_CONFIG['port']))
    stanza = validate_spa_stanza(
        stanza_override if stanza_override is not None else conf.get('stanza'))
    server_raw = (server_override if server_override is not None
                  else conf.get('server'))
    server = validate_spa_server(server_raw) or '<服务器地址>'
    mode = _resolve_source_ip_mode(conf.get('use_source_ip'),
                                   conf.get('source_ip_mode'))
    if mode == 'strict_match':
        allow_ip = 'resolve'
    elif mode == 'packet_ip':
        allow_ip = '<放行IP>'
    else:
        allow_ip = 'source'
    lines = [
        '[default]',
        '',
        '[%s]' % stanza,
        'SPA_SERVER %s' % server,
        'SPA_SERVER_PORT %d' % port,
        'SPA_SERVER_PROTO udp',
        'ACCESS %s' % DEFAULT_ACCESS_SERVICE,
        'ALLOW_IP %s' % allow_ip,
    ]
    if keys and keys.get('key_b64') and keys.get('hmac_key_b64'):
        lines.append('KEY_BASE64 %s' % keys['key_b64'])
        lines.append('HMAC_KEY_BASE64 %s' % keys['hmac_key_b64'])
    else:
        lines.append('KEY_BASE64 <面板生成的 key_b64>')
        lines.append('HMAC_KEY_BASE64 <面板生成的 hmac_key_b64>')
    lines.extend([
        'USE_HMAC Y',
        'HMAC_DIGEST_TYPE sha256',
        'DIGEST_TYPE sha256',
    ])
    return '\n'.join(lines)


# ── 防重放缓存 ────────────────────────────────────────────────────────


_REPLAY_IO_LOCK = threading.Lock()


class ReplayCache:
    """重放缓存（绝对 Unix 时间戳，可选持久化到 tmpfs JSON）。

    持久化存 time.time() 绝对时间戳而不是 monotonic()：进程重启后单调
    时钟基准不可比，绝对时间戳才能让重启前后的条目继续生效。
    写盘失败静默兜底，绝不影响放行主流程。
    """

    def __init__(self, max_entries=_REPLAY_MAX_ENTRIES, persist_path=None):
        self._lock = threading.Lock()
        self._items = {}
        self._max = int(max_entries)
        self._persist_path = persist_path or None
        if self._persist_path:
            self._load()

    def _load(self):
        try:
            with open(self._persist_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        now = time.time()
        loaded = {}
        for key, exp in data.items():
            if not isinstance(key, str):
                continue
            if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                continue
            exp = float(exp)
            if exp > now:
                loaded[key] = exp
        if not loaded:
            return
        with self._lock:
            for key, exp in loaded.items():
                if exp > self._items.get(key, 0):
                    self._items[key] = exp
            self._prune_locked(now)

    def _prune_locked(self, now):
        if len(self._items) > self._max:
            self._items = {k: v for k, v in self._items.items()
                           if v > now}
            if len(self._items) > self._max:
                for k in sorted(self._items, key=self._items.get)[
                        :len(self._items) - self._max]:
                    self._items.pop(k, None)

    def _persist(self, snapshot):
        path = self._persist_path
        if not path:
            return
        try:
            now = time.time()
            with _REPLAY_IO_LOCK:
                merged = {}
                try:
                    with open(path, 'r', encoding='utf-8') as f:
                        disk = json.load(f)
                    if isinstance(disk, dict):
                        for key, exp in disk.items():
                            if not isinstance(key, str):
                                continue
                            if (isinstance(exp, bool)
                                    or not isinstance(exp, (int, float))):
                                continue
                            exp = float(exp)
                            if exp > now:
                                merged[key] = exp
                except (OSError, ValueError):
                    pass
                for key, exp in snapshot.items():
                    if exp > now:
                        merged[key] = exp
                parent = os.path.dirname(path) or '.'
                if parent and not os.path.isdir(parent):
                    os.makedirs(parent, exist_ok=True)
                fd, tmp_file = tempfile.mkstemp(prefix='.spa-replay-',
                                                dir=parent)
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, 'w', encoding='utf-8') as f:
                        fd = None
                        json.dump(merged, f)
                        f.flush()
                        os.fsync(f.fileno())
                    os.chmod(tmp_file, 0o600)
                    os.replace(tmp_file, path)
                    tmp_file = None
                finally:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    if tmp_file is not None:
                        try:
                            os.unlink(tmp_file)
                        except OSError:
                            pass
        except Exception:
            # 写盘失败（只读文件系统/磁盘满等）不影响放行主流程。
            pass

    def has(self, key):
        """只读查重：key 在有效期内返回 True，不写入任何状态。"""
        now = time.time()
        with self._lock:
            exp = self._items.get(key)
            return exp is not None and exp > now

    def remember(self, key, ttl):
        """登记一个 key（不返回是否见过），超上限时清理过期与最旧条目。"""
        now = time.time()
        with self._lock:
            self._items[key] = now + float(ttl)
            self._prune_locked(now)
            snapshot = dict(self._items)
        self._persist(snapshot)

    def seen(self, key, ttl):
        """兼容旧调用：检查并登记，返回 True 表示此前已见过。"""
        if self.has(key):
            return True
        self.remember(key, ttl)
        return False

    def clear(self):
        with self._lock:
            self._items.clear()


# ── nft 放行 ──────────────────────────────────────────────────────────


def _default_nft_writer(args):
    """默认写内核：nft 命令。返回 (是否成功, 错误说明)。"""
    try:
        proc = subprocess.run(['nft'] + list(args), capture_output=True,
                              text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if proc.returncode != 0:
        return False, (proc.stderr or '').strip()[:200]
    return True, ''


def _default_notify(scope, src_ip, method, raw):
    """默认通知入口：复用敲门成功的邮件/Webhook 通道。"""
    return knock_notify.enqueue_event(scope=scope, src_ip=src_ip,
                                      method=method, raw=raw)


# ── 监听线程 ──────────────────────────────────────────────────────────


class SpaWatcher:
    """UDP 监听守护线程：收包 -> 校验 -> 放行 -> 通知。"""

    _CONFIG_TTL = 5.0

    def __init__(self, config_loader, nft_writer=None, notify=None,
                 secret_path=None, replay_path=None):
        self._config_loader = config_loader
        self._nft_writer = nft_writer or _default_nft_writer
        self._notify = notify or _default_notify
        self._secret_path = secret_path or SPA_SECRET_PATH
        self._replay_path = (replay_path if replay_path is not None
                             else SPA_REPLAY_PATH)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._reload_event = threading.Event()
        self._thread = None
        self._socks = []
        self._bound = None            # (enabled, port) —— 变了就重绑
        self._generation = 0
        self._last_error = ''
        self._allowed_count = 0
        self._dropped_count = 0
        self._replay = ReplayCache(persist_path=self._replay_path)
        self._hmac_replay = ReplayCache(persist_path=self._replay_path)
        self._conf_cache = None
        self._raw_cfg = {}
        self._conf_at = 0.0
        self._keys_cache = None
        self._keys_stat = None

    # ── 生命周期 ────────────────────────────────────────────────────

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop.clear()
            self._reload_event.clear()
            self._generation += 1
            self._thread = threading.Thread(target=self._run,
                                            name='spa-watcher', daemon=True)
            thread = self._thread
        thread.start()
        return self

    def stop(self):
        """停止监听线程。socket 由 watcher 线程在 finally 里自行关闭。"""
        with self._lock:
            self._stop.set()
            self._reload_event.set()
            self._generation += 1
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        # 线程若因 openssl/nft 阻塞未在超时内退出，这里兜底关闭，避免泄漏。
        with self._lock:
            socks, self._socks = self._socks, []
            self._bound = None
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def reload(self):
        """配置或密钥变了：清缓存、推进 generation、唤醒监听线程重绑。"""
        with self._lock:
            self._bound = None
            self._generation += 1
            self._conf_cache = None
            self._conf_at = 0.0
            self._keys_cache = None
            self._keys_stat = None
        self._reload_event.set()

    def _load_keys_cached(self):
        try:
            st = os.stat(self._secret_path)
        except OSError:
            with self._lock:
                self._keys_cache = None
                self._keys_stat = None
            clear_spa_key_cache(self._secret_path)
            return {}
        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino,
               st.st_mode)
        with self._lock:
            if self._keys_cache is not None and self._keys_stat == sig:
                return dict(self._keys_cache)
        keys = load_spa_keys(self._secret_path)
        with self._lock:
            self._keys_cache = dict(keys)
            self._keys_stat = sig
        return dict(keys)

    # ── 配置（按事件/周期刷新，handle_packet 不每包读盘）────────────

    def _effective_config(self, force=False):
        with self._lock:
            now = time.monotonic()
            cached = self._conf_cache
            if (not force and cached is not None
                    and (now - self._conf_at) < self._CONFIG_TTL):
                return dict(cached)
        try:
            raw = self._config_loader() or {}
        except Exception:
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        conf = merge_spa_config(raw)
        with self._lock:
            self._conf_cache = conf
            self._raw_cfg = raw
            self._conf_at = time.monotonic()
        return dict(conf)

    def status(self):
        conf = self._effective_config()
        with self._lock:
            bound = bool(self._socks)
            err = self._last_error
            count = self._allowed_count
            dropped = self._dropped_count
        return {
            'running': bool(self._thread and self._thread.is_alive()),
            'enabled': bool(conf['enabled']),
            'port': int(conf['port']),
            'bound': bound,
            'allowed_count': count,
            'dropped_count': dropped,
            'last_error': err,
        }

    # ── 监听 ────────────────────────────────────────────────────────

    def _rebind(self, conf):
        want = (bool(conf['enabled']), int(conf['port']))
        with self._lock:
            if self._stop.is_set():
                return
            if want == self._bound:
                return
            socks, self._socks = self._socks, []
            self._bound = want
            gen = self._generation
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        if not want[0]:
            return
        try:
            socks = self._make_sockets(want[1])
        except OSError as e:
            with self._lock:
                if gen == self._generation and not self._stop.is_set():
                    self._last_error = '监听端口 %d 绑定失败: %s' % (want[1], e)
                    self._bound = None
            return
        stale = False
        with self._lock:
            if self._stop.is_set() or gen != self._generation:
                stale = True
            else:
                self._socks = socks
                self._last_error = ''
        if stale:
            # 生成新 socket 期间发生了 stop/reload：不发布，立即关闭。
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass

    @staticmethod
    def _make_sockets(port):
        """一个 IPv4 socket + 一个 IPv6 socket（V6ONLY，独占绑定）。"""
        socks = []
        s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s4.bind(('0.0.0.0', port))
        except OSError:
            s4.close()
            raise
        socks.append(s4)
        s6 = None
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s6.bind(('::', port))
            socks.append(s6)
        except OSError:
            # 没有 IPv6 就只跑 IPv4，不算错误。
            if s6 is not None:
                try:
                    s6.close()
                except OSError:
                    pass
        return socks

    def _run(self):
        try:
            while not self._stop.is_set():
                try:
                    if self._reload_event.is_set():
                        with self._lock:
                            self._reload_event.clear()
                            self._conf_cache = None
                            self._conf_at = 0.0
                    conf = self._effective_config()
                    self._rebind(conf)
                    with self._lock:
                        socks = list(self._socks)
                    if not socks:
                        # 禁用或无可用 socket：事件等待，不每秒读盘轮询。
                        self._reload_event.wait(5.0)
                        continue
                    try:
                        ready, _, _ = select.select(socks, [], [], 1.0)
                    except (OSError, ValueError):
                        continue
                    for s in ready:
                        if self._stop.is_set():
                            break
                        try:
                            data, addr = s.recvfrom(RECV_BUF_BYTES)
                        except OSError:
                            continue
                        src = addr[0] if addr else ''
                        if src.startswith('::ffff:'):
                            src = src[7:]
                        self.handle_packet(data, src)
                except Exception as e:
                    with self._lock:
                        self._last_error = '%s: %s' % (type(e).__name__, e)
                    self._stop.wait(1.0)
        finally:
            with self._lock:
                socks, self._socks = self._socks, []
                self._bound = None
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass

    # ── 处理一个包 ──────────────────────────────────────────────────

    def _reject(self, reason):
        with self._lock:
            self._dropped_count += 1
        return {'ok': False, 'reason': reason}

    def handle_packet(self, data, source_ip):
        """校验并处理一个 SPA 包。返回结果 dict（ok=False 即静默丢弃）。

        最外层兜底捕获一切异常：任何坏包都只计数并丢弃，绝不冒泡到
        _run() 触发 1 秒休眠。
        """
        try:
            if not isinstance(data, (bytes, bytearray)):
                return self._reject('包类型非法')
            raw = bytes(data)
            if (len(raw) < MIN_SPA_PACKET_BYTES
                    or len(raw) > MAX_SPA_PACKET_BYTES):
                return self._reject('包长度越界')
            if any(b not in _ASCII_B64_BYTES for b in raw):
                return self._reject('包包含非 ASCII Base64 字符')
            conf = self._effective_config()
            keys = self._load_keys_cached()
            if not keys.get('key_b64') or not keys.get('hmac_key_b64'):
                return self._reject('未配置密钥')
            packet = raw.decode('ascii')
            _wire, mac_b64, _full = verify_spa_hmac(
                packet, keys['hmac_key_b64'])
            # 验签通过后、解密前先查重放：已成功放行的重放包不启动 openssl。
            if self._hmac_replay.has(mac_b64):
                return self._reject('重放包已丢弃')
            info = decode_spa_packet(packet, keys['key_b64'],
                                     keys['hmac_key_b64'],
                                     max_skew=conf['max_skew'])
            ttl = max(int(conf['max_skew']) * 2 + 60, 300)
            if self._replay.has(info['digest']):
                return self._reject('重放包已丢弃')
            ip = resolve_allowed_ip(source_ip, info['access_ip'],
                                    use_source_ip=conf['use_source_ip'],
                                    source_ip_mode=conf.get('source_ip_mode'))
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return self._reject('放行 IP 非法: %r' % ip)
            set_name = 'allowed6' if addr.version == 6 else 'allowed4'
            with self._lock:
                raw_cfg = self._raw_cfg or {}
            table = platform_mode.nft_table_name(raw_cfg)
            args = ['add', 'element', 'inet', table, set_name, '{', ip,
                    'timeout', '%ds' % int(conf['allow_ttl']), '}']
            try:
                ok, detail = self._nft_writer(args)
            except Exception as e:
                ok = False
                detail = '%s: %s' % (type(e).__name__, e)
            if not ok:
                with self._lock:
                    self._last_error = detail or 'nft 放行失败'
                return self._reject(detail or 'nft 放行失败')
            # 放行成功后才登记两级重放缓存：nft 瞬时失败可重试。
            self._hmac_replay.remember(mac_b64, ttl)
            self._replay.remember(info['digest'], ttl)
            with self._lock:
                self._allowed_count += 1
                self._last_error = ''
            raw_msg = ('SPA fwknop user=%s access=%s'
                       % (info['user'], info['access']))
            try:
                self._notify(scope='WAN', src_ip=ip,
                             method='spa_fwknop', raw=raw_msg)
            except Exception:
                # 通知失败不影响放行结果。
                pass
            return {
                'ok': True,
                'ip': ip,
                'user': info['user'],
                'access': info['access'],
                'access_service': info['access_service'],
                'set': set_name,
                'table': table,
                'source_ip': source_ip,
            }
        except SpaError as e:
            # 校验失败一律静默丢弃：不回包、不记日志噪音。
            return self._reject(str(e))
        except Exception as e:
            # 兜底：任何未预期异常都转静默丢弃并计数。
            return self._reject('内部错误: %s' % type(e).__name__)


# ── 全局单例 ──────────────────────────────────────────────────────────

_GLOBAL_WATCHER = None


def start_watcher(config_loader, nft_writer=None):
    """面板启动时拉起 SPA 监听线程（幂等）。"""
    global _GLOBAL_WATCHER
    if _GLOBAL_WATCHER is None:
        _GLOBAL_WATCHER = SpaWatcher(config_loader, nft_writer=nft_writer)
    _GLOBAL_WATCHER.start()
    return _GLOBAL_WATCHER


def get_watcher():
    return _GLOBAL_WATCHER


def get_status():
    if _GLOBAL_WATCHER is None:
        return {'running': False, 'enabled': False, 'bound': False,
                'port': DEFAULT_SPA_CONFIG['port'], 'allowed_count': 0,
                'last_error': ''}
    return _GLOBAL_WATCHER.status()


def get_spa_view(cfg, secret_path=None):
    """面板展示用的脱敏视图：绝不回显已有密钥明文。"""
    conf = merge_spa_config(cfg)
    keys = load_spa_keys(secret_path)
    return {
        **conf,
        'keys_set': bool(keys.get('key_b64') and keys.get('hmac_key_b64')),
        'runtime': get_status(),
        'client_command': build_client_command(conf),
        'fwknoprc': build_fwknoprc(conf),
    }
