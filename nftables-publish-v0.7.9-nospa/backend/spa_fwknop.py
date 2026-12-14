#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权（fwknop 兼容）：收一个加密 UDP 包就放行来源 IP。

与「端口敲门」的区别：敲门要按顺序打 4 个端口（SPA 不需要），
本模块走的是**单包授权**——客户端发一个加密包，服务端校验通过就
把来源 IP 加进白名单（带超时），并触发邮件/Webhook 通知。

包体（字节级，按项目规格实现，零第三方 Python 包）
--------------------------------------------------
    packet = enc_b64 + hmac_b64_43

  · 密文：b'Salted__'(8) + salt(8, 随机) + AES-256-CBC(PKCS7) 密文
          → base64 → 去掉末尾 '=' → 剥掉前 10 字符 'U2FsdGVkX1'
          服务端同时兼容带或不带这个前缀。
  · 密钥派生：经典 OpenSSL EVP_BytesToKey(MD5, count=1)
          D_i = MD5(D_{i-1} || password || salt)，前 32 字节当 AES-256 key、
          后 16 字节当 IV。加解密交给系统自带 openssl
          （enc -aes-256-cbc [-d] -K/-iv，走 stdin/stdout，不落临时文件）——
          OpenSSL 1.1 / 3.x 行为一致，且不引入任何第三方 Python 包。
  · 完整性（Encrypt-then-MAC）：HMAC-SHA256(hmac_key, enc_b64 的 ASCII 字节)
          → base64 去 '=' → 恰好 43 字符，拼在密文后面。
  · 明文：冒号分隔 7 段
          <16 位随机数>:<base64 用户名>:<时间戳>:<版本>:<消息类型>:<base64 访问串>:<摘要>
      摘要 = base64(SHA-256(前 6 段冒号拼接)).rstrip('=')，用 compare_digest 比。
      消息类型必须是 '1'（标准 SPA 请求）。
      时间戳必须落在 [now - max_skew, now + max_skew] 内。

注意：与上游 libfko 的已知差异（接入真实 fwknop 客户端前必须知道）
--------------------------------------------------------------
本模块严格按**项目规格**实现：密文带 OpenSSL Salted__ 头、
HMAC 覆盖的是**密文**的 base64。上游 libfko 的包体是 IV||密文（无 Salted__ 头），
HMAC 覆盖的是**明文**的 base64。
⇒ 与真正的 libfko 客户端不能直接互通；面板给出的 fwknop 命令是规格要求的
   命令模板（键名沿用 fwknop 习惯），要对齐上游包体需另做一次适配。

安全要点
--------
  · 校验失败的包**一律静默丢弃**，绝不回包（对外不暴露端口存在）。
  · 默认强制按 UDP **真实源 IP** 放行（use_source_ip=True）——
    否则拿到密钥的人可以替别人开门。
  · 密钥与 HMAC 密钥隔离在 0600 文件里，API 只回显「是否已设置」。
  · 内存防重放缓存：按摘要去重，TTL ≥ max_skew*2+60，上限 10000 条自动清理。
"""
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import select
import socket
import subprocess
import threading
import time

import knock_notify
import platform_mode

# 密钥文件：只存 key_b64 / hmac_key_b64，权限 0600。
SPA_SECRET_PATH = os.environ.get(
    'NFTWEB_SPA_SECRET_FILE', '/etc/nftables/spa-secret'
)

DEFAULT_SPA_CONFIG = {
    'enabled': False,
    'port': 62201,
    'allow_ttl': 18000,
    'max_skew': 120,
    'use_source_ip': True,
}

SPA_PORT_MIN, SPA_PORT_MAX = 1, 65535
SPA_TTL_MIN, SPA_TTL_MAX = 60, 604800
SPA_SKEW_MIN, SPA_SKEW_MAX = 10, 600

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


def build_spa_packet(key_b64, hmac_key_b64, access=DEFAULT_ACCESS,
                     username='ghost', timestamp=None):
    """造一个 SPA 包（供测试闭环与 CLI 工具使用）。

    返回线上格式：enc_b64（已剥 OpenSSL 前缀）+ hmac_b64_43。
    """
    key_bytes = _b64d(key_b64)
    hmac_key_bytes = _b64d(hmac_key_b64)
    ts = int(time.time()) if timestamp is None else int(timestamp)
    # 16 位随机数只是让每个包的明文各不相同；用 CSPRNG 取，别用 random。
    rand16 = ''.join(secrets.choice('0123456789') for _ in range(16))
    head = ':'.join([
        rand16,
        _b64e_nopad(str(username).encode('utf-8')),
        str(ts),
        '2',                                   # 版本
        '1',                                   # 消息类型：标准 SPA 请求
        _b64e_nopad(str(access).encode('utf-8')),
    ])
    digest = _b64e_nopad(hashlib.sha256(head.encode('utf-8')).digest())
    plaintext = (head + ':' + digest).encode('utf-8')

    salt = os.urandom(8)
    aes_key, iv = evp_bytes_to_key(key_bytes, salt)
    raw = _SALTED_MAGIC + salt + _openssl_encrypt(plaintext, aes_key, iv)
    enc_b64 = _b64e_nopad(raw)[len(_OPENSSL_B64_PREFIX):]
    mac = _b64e_nopad(hmac.new(hmac_key_bytes, enc_b64.encode('ascii'),
                               hashlib.sha256).digest())
    return enc_b64 + mac


def decode_spa_packet(packet, key_b64, hmac_key_b64, max_skew=120, now=None):
    """校验并解包一个 SPA 包，返回明文字段 dict。失败抛 SpaError。

    校验顺序是「先验完整性再解密」（Encrypt-then-MAC）：
    MAC 不过就不解密 —— 篡改过的密文连解都不解。
    """
    packet = ''.join(str(packet).split())
    if len(packet) <= 43:
        raise SpaError('包太短')
    enc_b64, mac_b64 = packet[:-43], packet[-43:]

    key_bytes = _b64d(key_b64)
    hmac_key_bytes = _b64d(hmac_key_b64)
    expect = _b64e_nopad(hmac.new(hmac_key_bytes, enc_b64.encode('ascii'),
                                  hashlib.sha256).digest())
    if not hmac.compare_digest(expect, mac_b64):
        raise SpaError('HMAC 校验失败')

    salt, ciphertext = _split_enc_b64(enc_b64)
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
    if len(parts) != 7:
        raise SpaError('明文段数不对（期望 7 段，实际 %d 段）' % len(parts))
    rand16, user_b64, ts_s, version, msg_type, access_b64, digest_b64 = parts

    head = ':'.join([rand16, user_b64, ts_s, version, msg_type, access_b64])
    expect_digest = _b64e_nopad(hashlib.sha256(head.encode('utf-8')).digest())
    if not hmac.compare_digest(expect_digest, digest_b64):
        raise SpaError('明文摘要校验失败')

    if msg_type != '1':
        raise SpaError('消息类型不是 SPA 请求（%r）' % msg_type)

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
        'access': access,
        'access_ip': access_ip,
        'access_service': access_service,
        'digest': digest_b64,
        'hmac': mac_b64,
    }


def parse_access(access):
    """'0.0.0.0,tcp/8443' → (ip, service)。

    IP 段允许 0.0.0.0（未指定具体地址的哨兵值）；
    其它必须是合法 IP —— 不合法直接拒收，绝不「尽力而为」。
    """
    raw = str(access or '').strip()
    if ',' not in raw:
        raise SpaError('访问串格式非法（应为 <ip>,<proto/port>）')
    ip_s, service = raw.split(',', 1)
    ip_s = ip_s.strip()
    service = service.strip()
    if not service:
        raise SpaError('访问串缺少协议/端口')
    if ip_s and ip_s != '0.0.0.0':
        try:
            ipaddress.ip_address(ip_s)
        except ValueError:
            raise SpaError('访问串里的 IP 非法: %r' % ip_s)
    return ip_s, service


def resolve_allowed_ip(source_ip, access_ip, use_source_ip):
    """决定放行哪个 IP。

    use_source_ip=True（默认）：**强制**用 UDP 真实源 IP，
    包里写的 IP 一律不认 —— 否则拿到密钥的人可以替别人开门。
    use_source_ip=False：包里写了合法且非 0.0.0.0 的 IP 就用它的，
    否则仍回落到真实源 IP。
    """
    if not use_source_ip:
        cand = str(access_ip or '').strip()
        if cand and cand != '0.0.0.0':
            try:
                ipaddress.ip_address(cand)
                return cand
            except ValueError:
                pass
    return source_ip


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


def save_spa_keys(key_b64, hmac_key_b64, path=None):
    """把密钥写进 0600 文件。返回落盘路径。"""
    path = path or SPA_SECRET_PATH
    key_b64 = _check_key('key_b64', key_b64, _KEY_MIN_BYTES)
    hmac_key_b64 = _check_key('hmac_key_b64', hmac_key_b64, _HMAC_KEY_MIN_BYTES)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump({'key_b64': key_b64, 'hmac_key_b64': hmac_key_b64}, f)
        f.flush()
        os.fsync(f.fileno())
    # os.open 的 mode 受 umask 影响，且已存在的文件不会被改权限 ⇒ 显式收紧。
    os.chmod(path, 0o600)
    return path


def load_spa_keys(path=None):
    """读密钥文件。读不到/坏了就返回空 dict（调用方按「没配密钥」处理）。"""
    path = path or SPA_SECRET_PATH
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        'key_b64': str(data.get('key_b64') or ''),
        'hmac_key_b64': str(data.get('hmac_key_b64') or ''),
    }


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


def validate_spa_config(raw):
    """校验并归一化 SPA 配置。非法直接抛 SpaError（由 API 转 400）。"""
    if not isinstance(raw, dict):
        raise SpaError('请求体必须是 JSON 对象')
    conf = dict(DEFAULT_SPA_CONFIG)
    conf['enabled'] = _as_bool(raw.get('enabled'), conf['enabled'])
    conf['port'] = _as_int(raw.get('port', conf['port']), 'port',
                           SPA_PORT_MIN, SPA_PORT_MAX)
    conf['allow_ttl'] = _as_int(raw.get('allow_ttl', conf['allow_ttl']),
                                'allow_ttl', SPA_TTL_MIN, SPA_TTL_MAX)
    conf['max_skew'] = _as_int(raw.get('max_skew', conf['max_skew']),
                               'max_skew', SPA_SKEW_MIN, SPA_SKEW_MAX)
    conf['use_source_ip'] = _as_bool(raw.get('use_source_ip'),
                                      conf['use_source_ip'])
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
        return validate_spa_config(raw)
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


def build_client_command(conf):
    """给用户复制用的 fwknop 客户端命令模板（不含密钥明文）。"""
    return ('fwknop -a <服务器地址> -A %s -m 1 -u ghost -p %d -f ~/.fwknoprc'
            % (DEFAULT_ACCESS_SERVICE,
               int(conf.get('port', DEFAULT_SPA_CONFIG['port']))))


def build_fwknoprc(conf, keys=None):
    """~/.fwknoprc 片段。只有 generate-keys 那次才带密钥明文。"""
    lines = ['[default]']
    if keys and keys.get('key_b64') and keys.get('hmac_key_b64'):
        lines.append('ENCRYPTION_KEY_BASE64   %s' % keys['key_b64'])
        lines.append('HMAC_KEY_BASE64         %s' % keys['hmac_key_b64'])
    else:
        lines.append('ENCRYPTION_KEY_BASE64   <面板生成的 key_b64>')
        lines.append('HMAC_KEY_BASE64         <面板生成的 hmac_key_b64>')
    lines.append('SPA_PORT                %d' % int(conf.get('port', 62201)))
    lines.append('ACCESS                  %s' % DEFAULT_ACCESS_SERVICE)
    return '\n'.join(lines)


# ── 防重放缓存 ────────────────────────────────────────────────────────


class ReplayCache:
    """按摘要去重的内存缓存（TTL 到期自动失效，条目数超上限自动清理）。"""

    def __init__(self, max_entries=_REPLAY_MAX_ENTRIES):
        self._lock = threading.Lock()
        self._items = {}
        self._max = int(max_entries)

    def seen(self, key, ttl):
        """返回 True 表示「这个 key 见过」（= 重放包，应当丢弃）。"""
        now = time.monotonic()
        with self._lock:
            exp = self._items.get(key)
            if exp is not None and exp > now:
                return True
            self._items[key] = now + float(ttl)
            if len(self._items) > self._max:
                self._items = {k: v for k, v in self._items.items() if v > now}
                if len(self._items) > self._max:
                    for k in sorted(self._items, key=self._items.get)[
                            :len(self._items) - self._max]:
                        self._items.pop(k, None)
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
    """UDP 监听守护线程：收包 → 校验 → 放行 → 通知。"""

    def __init__(self, config_loader, nft_writer=None, notify=None,
                 secret_path=None):
        self._config_loader = config_loader
        self._nft_writer = nft_writer or _default_nft_writer
        self._notify = notify or _default_notify
        self._secret_path = secret_path or SPA_SECRET_PATH
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._socks = []
        self._bound = None            # (enabled, port) —— 变了就重绑
        self._last_error = ''
        self._allowed_count = 0
        self._replay = ReplayCache()

    # ── 生命周期 ────────────────────────────────────────────────────

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name='spa-watcher',
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        with self._lock:
            socks, self._socks = self._socks, []
            self._bound = None
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def reload(self):
        """配置变了就重绑监听（平滑：同一个线程里换 socket，不杀线程）。"""
        with self._lock:
            self._bound = None

    # ── 配置 ────────────────────────────────────────────────────────

    def _effective_config(self):
        try:
            cfg = self._config_loader() or {}
        except Exception:
            cfg = {}
        return merge_spa_config(cfg)

    def status(self):
        with self._lock:
            bound = self._bound
            err = self._last_error
            count = self._allowed_count
        conf = self._effective_config()
        return {
            'running': bool(self._thread and self._thread.is_alive()),
            'enabled': bool(conf['enabled']),
            'port': int(conf['port']),
            'bound': bool(bound and bound[0]),
            'allowed_count': count,
            'last_error': err,
        }

    # ── 监听 ────────────────────────────────────────────────────────

    def _rebind(self, conf):
        want = (bool(conf['enabled']), int(conf['port']))
        with self._lock:
            if want == self._bound:
                return
            socks, self._socks = self._socks, []
            self._bound = want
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
                self._last_error = '监听端口 %d 绑定失败: %s' % (want[1], e)
                self._bound = None
            return
        with self._lock:
            self._socks = socks
            self._last_error = ''

    @staticmethod
    def _make_sockets(port):
        """一个 IPv4 socket + 一个 IPv6 socket（V6ONLY，双栈共存不打架）。"""
        socks = []
        s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s4.bind(('0.0.0.0', port))
        except OSError:
            s4.close()
            raise
        socks.append(s4)
        s6 = None
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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
        while not self._stop.is_set():
            try:
                conf = self._effective_config()
                self._rebind(conf)
                with self._lock:
                    socks = list(self._socks)
                if not socks:
                    self._stop.wait(1.0)
                    continue
                try:
                    ready, _, _ = select.select(socks, [], [], 1.0)
                except (OSError, ValueError):
                    continue
                for s in ready:
                    try:
                        data, addr = s.recvfrom(65535)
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

    # ── 处理一个包 ──────────────────────────────────────────────────

    def handle_packet(self, data, source_ip):
        """校验并处理一个 SPA 包。返回结果 dict（ok=False 即静默丢弃）。"""
        conf = self._effective_config()
        keys = load_spa_keys(self._secret_path)
        if not keys.get('key_b64') or not keys.get('hmac_key_b64'):
            return {'ok': False, 'reason': '未配置密钥'}
        try:
            info = decode_spa_packet(
                data.decode('latin-1'), keys['key_b64'], keys['hmac_key_b64'],
                max_skew=conf['max_skew'])
        except SpaError as e:
            # 校验失败一律静默丢弃：不回包、不记日志噪音。
            return {'ok': False, 'reason': str(e)}

        ttl = max(int(conf['max_skew']) * 2 + 60, 300)
        if self._replay.seen(info['digest'], ttl):
            return {'ok': False, 'reason': '重放包已丢弃'}

        ip = resolve_allowed_ip(source_ip, info['access_ip'],
                                 conf['use_source_ip'])
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {'ok': False, 'reason': '放行 IP 非法: %r' % ip}
        set_name = 'allowed6' if addr.version == 6 else 'allowed4'
        try:
            _cfg_all = self._config_loader() or {}
        except Exception:
            _cfg_all = {}
        table = platform_mode.nft_table_name(_cfg_all)
        args = ['add', 'element', 'inet', table, set_name, '{', ip,
                'timeout', '%ds' % int(conf['allow_ttl']), '}']
        ok, detail = self._nft_writer(args)
        if not ok:
            with self._lock:
                self._last_error = detail or 'nft 放行失败'
            return {'ok': False, 'reason': detail or 'nft 放行失败'}

        with self._lock:
            self._allowed_count += 1
            self._last_error = ''
        raw = 'SPA fwknop user=%s access=%s' % (info['user'], info['access'])
        try:
            self._notify(scope='WAN', src_ip=ip, method='spa_fwknop', raw=raw)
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
