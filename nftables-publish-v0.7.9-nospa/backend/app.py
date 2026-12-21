# Version: 0.7.9.1
from flask import Flask, jsonify, request, send_from_directory, send_file, session, g, has_request_context
import os, subprocess, shutil, json, time, re, hmac, hashlib, base64, datetime, uuid, fcntl, io, zipfile, secrets, ssl, ipaddress, socket, threading, contextlib, sys
from template_engine import (load_template, generate_rules, split_list_elem,
                             LIST_ELEM_MAX_TIMEOUT)
import device_info
import dhcp_hosts
import dns_config
import knock_notify
import platform_mode
import spa_fwknop
import wg_vpn
import qr_svg
import wan_detect
import standalone_proxy
import totp_knock

# ======================= 认证配置 =======================
AUTH_PASSWORD_FILE = os.environ.get(
    "AUTH_PASSWORD_FILE", "/etc/nftables/nftables-web-password")
AUTH_SECRET_FILE = os.environ.get(
    "AUTH_SECRET_FILE", "/etc/nftables/nftables-web-secret")
# 面板会话签名密钥 —— **只归面板自己**，网关读不到。
#
# ⚠️ 为什么必须与 AUTH_SECRET_FILE 分开（Shannon 渗透测试 finding）：
#
# 以前面板的 Flask SECRET_KEY 和网关的令牌密钥读的是**同一个文件**
# nftables-web-secret，而那个文件是 0640 root:nftweb —— **降权后的网关
# （公网可达的那个进程）能读它**。
#
# 网关侧确实做了域分离（_token_key = HMAC(secret, "nftables-web/auth-token/v1")），
# 所以日常**不会**拿它去签面板 session，域分离挡住了「逻辑混用」。
# 但域分离挡不住「攻陷后横向」：网关的 _load_secret() 是**直接读文件拿原始
# secret** 再派生的 —— 也就是说**网关进程内存里就握着面板的 session 签名
# 密钥本身**。一旦网关进程被攻破，攻击者读到的就是这个文件 ⇒ 拿到原始
# secret ⇒ 立刻能签出面板认可的 session ⇒ 伪造管理员会话。
#
# 降权做到一半反而给攻击者递了把万能钥匙 —— 这就是这条 finding 的实质。
#
# 拆开之后：
#   nftables-web-session-secret  0600 root:root    ← 只有面板(root)能读
#   nftables-web-secret         0640 root:nftweb  ← 只有网关能读（令牌密钥）
#
# 迁移代价：面板已签发的 session 会全部失效（换密钥了）→ 重新登录一次。
# **网关令牌密钥不变** → 用户不需要重新登录网关。
AUTH_SESSION_SECRET_FILE = os.environ.get(
    "AUTH_SESSION_SECRET_FILE", "/etc/nftables/nftables-web-session-secret")
AUTH_COOKIE_NAME = 'nftables_web_session'
AUTH_SESSION_LIFETIME = 12 * 3600   # 12 小时（最长生命周期）
AUTH_IDLE_TIMEOUT = 3600            # 1 小时无操作自动登出
# 面板会话的绝对生命周期上限（兜底值）。正常取值来自配置
# `auth_absolute_timeout`（与网关同一个配置项、同一个语义），
# 这里是「配置读不到时」的兜底 —— 读不到配置不等于允许无限期会话。
AUTH_SESSION_ABSOLUTE_TIMEOUT_DEFAULT = 12 * 3600
PBKDF2_ITERATIONS = 200000
# 登录失败限流：N 秒内 M 次失败则锁 L 秒
AUTH_RATE_LIMIT_WINDOW = 300  # 5 分钟
AUTH_RATE_LIMIT_MAX_FAILS = 5
AUTH_RATE_LIMIT_LOCKOUT = 900  # 15 分钟

app = Flask(__name__)
CONFIG_PATH = os.environ.get(
    "AUTH_CONFIG_PATH", "/etc/nftables/nftables-web-config.json")
RULES_PATH = os.environ.get(
    "NFTABLES_WEB_RULES_PATH", "/etc/nftables.d/99-custom-rules.nft")

# 共享配置与备份的目标权限位。
#
# 为什么是 0640 而不是 0600：这份配置里有 reverse_proxy.dns_credentials
# （DNS/ACME 服务商 API token）和阿里云 DDNS 的 access_key_secret ——
# **任何本地账号都不能读**（Shannon 渗透测试 finding，设备实测原文件是
# `-rw-r--r-- root:nftweb` = world-readable）。
#
# 为什么不是 0600：认证网关（降权到 nftweb）是**独立进程**，它读同一个
# 配置文件（auth_gateway.load_gateway_config → CONFIG_PATH）。目录
# /etc/nftables 是 setgid + 属组 nftweb，所以属组随目录继承；0640 让
# 网关（组内）读得到，其它本地用户读不到。
#
# 同一个项目里的限流表 writer（app.py 的 _ratelimit_write）和阿里云
# writer 都已经 chmod 0o600 —— 共享配置是唯一漏掉的一个。
_CONFIG_FILE_MODE = 0o640

# 面板 HTTPS 端口（仅 LAN 可达，防火墙侧由 lan_allowed_ports 放行）。
# 定义在文件顶部：validate_config() 要用它做「网关端口不能占用面板端口」的交叉校验。
HTTPS_PORT = int(os.environ.get("NFTABLES_WEB_HTTPS_PORT", "5443"))

# 面板启动时探测到的**实际绑定地址**（2026-11-04）。
#
# 为什么要记下来：面板**只绑 LAN IP**（127.0.0.1 连不上是设计如此），
# 所以「把面板自己经网关反代出来」时，上游地址不能用 127.0.0.1，
# 得用它绑的那个地址。
# 运行时探测的值最准（环境变量 / 探测 LAN 接口）；
# 拿不到时退回配置里的 router_ip4（路由器本机的 LAN 地址）。
PANEL_BIND_ADDR = ''


def _apply_shared_secret_perms(path):
    """给共享机密文件套上 root:nftweb 640 —— 与 init 脚本 prepare_nftweb_files 一致。

    2026-10-16 .224 实测踩到：**只 chmod 600 会让网关彻底登不上。**
    init 脚本把 nftables-web-secret / nftables-web-password 设成
    `chgrp nftweb` + `640`，而 auth_gateway 降权后以 uid 1000 运行。
    面板这边 _init_app_secret 和 _write_password_hash 写完都 chmod 600，
    一改密码/一重算密钥就把组读权限抹掉，网关再也读不到密码文件 ——
    表现为「面板登录正常，但网关登录一律 401 AUTH_FAILED」，
    而且改回去也没用，必须手工 chgrp + chmod 才能恢复。

    640 对「其他」仍然完全关闭，暴露面与 600 等价，只是把组读权限还回去。
    """
    try:
        import grp
        os.chown(path, -1, grp.getgrnam('nftweb').gr_gid)
    except (KeyError, OSError, ImportError):
        # 组不存在或无权改属主：退回 600，至少不把文件放得更开
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass


def _apply_session_secret_perms(path):
    """面板会话密钥必须是 0600 root:root —— **不能**给 nftweb 组读权限。

    这是密钥分离的关键一步：这个文件的内容就是 Flask 的 SECRET_KEY，
    网关进程（uid = nftweb）一旦能读它，就能签出面板认可的管理员 session。
    跟 `_apply_shared_secret_perms`（640 root:nftweb，给网关读密码文件）
    是**相反**的要求 —— 两个文件走两套权限，不要弄混。
    """
    try:
        import grp
        os.chown(path, 0, grp.getgrnam('root').gr_gid)
    except (KeyError, OSError, ImportError):
        pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _init_app_secret():
    """读取或生成 Flask SECRET_KEY。

    持久化到 **AUTH_SESSION_SECRET_FILE**（与网关的令牌密钥文件分开），
    权限 0600 root:root —— 网关读不到。

    为什么不再写 AUTH_SECRET_FILE：那个文件现在是**网关的令牌密钥**，
    面板写它就等于把面板的签名能力递到网关手里（见常量处的说明）。
    网关令牌密钥由 init 脚本播种（它以 root 跑，且必须在降权前准备好）。
    """
    try:
        if os.path.exists(AUTH_SESSION_SECRET_FILE):
            with open(AUTH_SESSION_SECRET_FILE, 'r') as f:
                key = f.read().strip()
                if key:
                    return key
    except Exception:
        pass
    secret = secrets.token_hex(32)
    try:
        os.makedirs(os.path.dirname(AUTH_SESSION_SECRET_FILE), exist_ok=True)
        with open(AUTH_SESSION_SECRET_FILE, 'w') as f:
            f.write(secret)
        _apply_session_secret_perms(AUTH_SESSION_SECRET_FILE)
    except Exception:
        # 写不了就退回内存随机值 —— 面板进程内自洽（session 仍然有效），
        # 但重启后会话失效。打印出来，别让人以为配置正常。
        print(f"[WARNING] 面板会话密钥无法持久化到 {AUTH_SESSION_SECRET_FILE}"
              "（重启后会话失效）", flush=True)
    return secret


app.secret_key = _init_app_secret()
app.config['SESSION_COOKIE_NAME'] = AUTH_COOKIE_NAME
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = True   # HTTPS 服务；Secure 标志防止中间人窃取 cookie
app.config['PERMANENT_SESSION_LIFETIME'] = datetime.timedelta(seconds=AUTH_SESSION_LIFETIME)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# 上传大小限制：证书 < 10KB，反代规则配置几百字节；16MB 富余足够
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB


# ======================= 密码哈希/验证（标准库 pbkdf2） =======================
def _hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256，200000 轮，无外部依赖"""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt, hash_hex = stored.split('$', 3)
        if algo != 'pbkdf2_sha256':
            return False
        digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), int(iters))
        return hmac.compare_digest(digest.hex(), hash_hex)
    except Exception:
        return False


def _password_set() -> bool:
    return os.path.exists(AUTH_PASSWORD_FILE)


def _read_password_hash() -> str:
    try:
        with open(AUTH_PASSWORD_FILE, 'r') as f:
            data = json.load(f)
        return data.get('hash', '')
    except Exception:
        return ''


def _write_password_hash(hash_str: str):
    os.makedirs(os.path.dirname(AUTH_PASSWORD_FILE), exist_ok=True)
    # 口令哈希落盘那一刻就是 640（不是 umask 默认的 0644 再 chmod）
    _ensure_file_mode(AUTH_PASSWORD_FILE, 0o640)
    with open(AUTH_PASSWORD_FILE, 'w') as f:
        json.dump({'hash': hash_str, 'created_at': datetime.datetime.now().isoformat()}, f)
    # 必须是 640 + root:nftweb，不是 600 —— 见 _apply_shared_secret_perms 的说明。
    # 这一行以前写的是 chmod 600，改一次密码就让网关再也读不到密码文件。
    _apply_shared_secret_perms(AUTH_PASSWORD_FILE)


def _current_token_epoch() -> int:
    """当前令牌世代号。配置读不到时回落 0 —— 与「从未改过密码」同义。

    这里刻意不做「读不到就拒绝」：配置读取失败本来就有独立的降级处理
    （_config_corrupted 会把面板切进安全模式），会话检查再叠一层只会
    变成因为一次瞬时读失败把所有人踢下线。真正的失效保证来自
    auth_change_password 里那次成功的 epoch 递增。
    """
    try:
        return int(load_config().get('auth_token_epoch', 0) or 0)
    except (TypeError, ValueError, AttributeError):
        return 0


def _bump_token_epoch() -> int:
    """把世代号 +1 并落盘，让所有旧会话立刻作废。

    先递增再改密码：万一密码写入失败，代价是「大家被登出」（安全、
    可重新登录），反过来则是「密码没改成功但旧会话还活着」—— 方向错了。
    """
    # ⚠️ 整段在写锁内（2026-11-21 核实补）：
    # 世代号是「改密码作废全部会话」的依据，递增必须**不丢**。
    # 原来 load→改→save 三步分开，两个并发的改密码请求会各自读到同一个
    # 旧世代号、各自 +1、各自写 ⇒ 实际只涨了 1（而不是 2），
    # 而按「令牌带的 ep 必须小于当前世代号」的语义，少涨一次就意味着
    # 有一批本该作废的令牌**没作废**。
    def _mutate(cfg):
        bad, err = _config_corrupted()
        if bad:
            raise ConfigCorruptedError(_CORRUPT_REFUSAL.format(err=err, path=CONFIG_PATH))
        try:
            new_ep = int(cfg.get('auth_token_epoch', 0) or 0) + 1
        except (TypeError, ValueError):
            new_ep = 1
        cfg['auth_token_epoch'] = new_ep
        return cfg

    new_cfg = update_config(_mutate)
    return int(new_cfg.get('auth_token_epoch', 0) or 0)


def _is_authenticated() -> bool:
    return session.get('authenticated') is True


def _session_epoch_ok() -> bool:
    """面板会话绑定的世代号是否仍然有效。

    改密码后所有设备的旧面板会话都要作废 —— 只 session.clear() 的话
    只有当前浏览器被清，其它设备照旧能进。
    """
    try:
        stamped = int(session.get('auth_epoch', 0) or 0)
    except (TypeError, ValueError):
        stamped = -1
    return stamped == _current_token_epoch()


def _session_absolute_timeout() -> int:
    """面板会话的**绝对**生命周期上限（秒）。返回 0 表示不启用。

    为什么需要它
    ------------
    原来只有**滑动**过期：idle 1 小时 + cookie 12 小时。滑动意味着
    「只要一直有人在点，这个会话就永远不过期」—— 共享电脑上的面板
    可以连续几天保持登录态，而清单没给会话设任何硬上限（P1-22）。

    为什么复用 `auth_absolute_timeout` 这个配置项
    ----------------------------------------------
    它本来就是「绝对上限」，默认值 43200（12 小时），0 表示不启用，
    而且网关（auth_gateway.py）读的就是同一个配置、同一个语义。
    复用它 = 用户在一个地方配、两端行为一致，不用再加一个 UI 字段。

    ⚠️ 语义与网关**严格一致**：<= 0 是「不启用绝对上限」，**不是**「立即过期」。
    配置读不到时回落到默认上限（读不到 ≠ 允许无限期会话 —— 宁可严一点）。
    """
    try:
        cfg = load_config()
    except Exception:  # noqa: BLE001
        return AUTH_SESSION_ABSOLUTE_TIMEOUT_DEFAULT
    v = cfg.get('auth_absolute_timeout', AUTH_SESSION_ABSOLUTE_TIMEOUT_DEFAULT)
    try:
        n = int(v)
    except (TypeError, ValueError):
        return AUTH_SESSION_ABSOLUTE_TIMEOUT_DEFAULT
    return n if n > 0 else 0


def _session_absolute_expired() -> bool:
    """当前会话是否已超过绝对生命周期上限。

    `auth_started_at` 是**登录那一刻**打的时间戳，不是会话最后一次活动
    —— 活动时间是滑动的，只有起点才是绝对的。
    """
    try:
        started = float(session.get('auth_started_at', 0) or 0)
    except (TypeError, ValueError):
        started = 0.0
    if started <= 0:
        # 老会话（升级前建立的）没有这个戳 ⇒ 不判过期。
        # 判它过期会把所有人一次性踢下线（升级即登出），代价太大。
        return False
    limit = _session_absolute_timeout()
    if limit <= 0:
        return False
    return (time.time() - started) > limit


def _mark_session_start():
    """登录/初始化成功时打上会话起点（绝对生命周期的计时起点）。"""
    session['auth_started_at'] = time.time()


# 登录失败计数（IP -> [timestamp, ...]），用于限流
#
# 落盘，而不是内存 dict。
#
# 为什么：内存计数进程一重启就清零，攻击者只要能让面板重启（crash / 服务
# 被 manage 脚本重启 / 定时任务 reload）就能把计数抹掉，然后按 5 次一组慢慢
# 试 —— 5 分钟窗口 + 15 分钟锁定这个策略被绕开一半。
#
# 认证网关（auth_gateway.py，8443 的真正入口）早就是落盘的了，它的模块文档
# 里明确点名了本文件这个内存 dict 是「不重复的错误」。这里跟齐。
#
# 落盘口径与网关保持一致：按 IP 记、5 次/5 分钟锁 15 分钟、成功即清空、
# 过期条目顺手 GC。文件不可用时降级回内存（不能让限流文件的问题把登录
# 整个搞挂），并如实打日志。
PANEL_RATELIMIT_FILE = os.environ.get(
    "AUTH_PANEL_RATELIMIT_FILE",
    "/etc/nftables/nftables-web-panel-ratelimit.json")

# 面板访问边界的**额外**放行网段（与配置里的取并集）。
# Docker 测试环境用：容器里 lan_subnet4 探测到的是 OpenWrt 默认网段，
# 而真实来源是 docker 网关，不在里面会被 IP_NOT_ALLOWED 挡在门外。
PANEL_ALLOWED_NETS_ENV = os.environ.get(
    "NFTABLES_WEB_PANEL_ALLOWED_NETS", "").strip()
_MAX_FAILED_LOGINS_IPS = 50000  # IP 数硬上限（防恶意创建大量 IP 条目撑爆文件/内存）
_request_counter = 0  # 用于触发定期 GC
_RATELIMIT_DEGRADED = {'warned': False}   # 文件不可用时只警告一次，别刷屏


def _ratelimit_read():
    """读限流表。返回 {ip: {'fails': [...], 'locked_until': t}}。"""
    try:
        with open(PANEL_RATELIMIT_FILE, 'r') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, ValueError, OSError):
        return {}


def _ratelimit_write(data):
    """写限流表：唯一 tmp + 原子替换 + 600 权限。"""
    d = os.path.dirname(PANEL_RATELIMIT_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = PANEL_RATELIMIT_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, PANEL_RATELIMIT_FILE)


def _ratelimit_degrade(e):
    """落盘不可用 → 降级到内存，并只警告一次。

    不能因为限流文件写不了就把登录整个搞挂 —— 那等于把面板变成谁都进不去。
    """
    if not _RATELIMIT_DEGRADED['warned']:
        _RATELIMIT_DEGRADED['warned'] = True
        print(f'[WARNING] 登录限流落盘不可用（{type(e).__name__}: {e}），'
              f'降级为内存计数 —— 面板重启后失败次数会清零', flush=True)


def _ratelimit_state(ip):
    """取某个 IP 的 (fails, locked_until)，顺手做过期清理。返回 None 表示该 IP 无记录。"""
    rec = _ratelimit_read().get(ip)
    if not isinstance(rec, dict):
        return None
    now = time.time()
    fails = [t for t in rec.get('fails', [])
             if isinstance(t, (int, float)) and now - t < AUTH_RATE_LIMIT_LOCKOUT]
    lu = rec.get('locked_until', 0)
    lu = lu if isinstance(lu, (int, float)) else 0
    if not fails and lu <= now:
        return None
    return fails, lu


def _check_rate_limit(ip: str) -> tuple:
    """检查 IP 是否被限流。返回 (allowed: bool, retry_after: int|None)"""
    global _request_counter
    _request_counter += 1
    now = time.time()
    try:
        st = _ratelimit_state(ip)
    except OSError as e:
        _ratelimit_degrade(e)
        st = None
    if st is None:
        return True, None
    fails, locked_until = st
    # 已锁定：直接按 locked_until 算，不依赖 fails 是否还在
    if locked_until > now:
        return False, int(locked_until - now) + 1
    recent = [t for t in fails if now - t < AUTH_RATE_LIMIT_WINDOW]
    if len(recent) >= AUTH_RATE_LIMIT_MAX_FAILS:
        oldest = min(recent)
        return False, int(AUTH_RATE_LIMIT_LOCKOUT - (now - oldest)) + 1
    return True, None


def _record_login_failure(ip: str):
    """记录一次登录失败（落盘 + fcntl 排他锁）。"""
    try:
        _ratelimit_mutate(ip, on_fail=True)
    except OSError as e:
        _ratelimit_degrade(e)


def _clear_login_failures(ip: str):
    """登录成功，清空该 IP 的记录（落盘）。"""
    try:
        _ratelimit_mutate(ip, on_fail=False)
    except OSError as e:
        _ratelimit_degrade(e)


def _ratelimit_mutate(ip: str, on_fail: bool):
    """原子地读改写限流表。返回 (是否已锁, 失败次数)。

    持排他锁：面板是 threaded 的，两个并发登录同时读改写会丢计数，
    而「丢计数」正是这个机制要防的事。
    """
    d = os.path.dirname(PANEL_RATELIMIT_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    lock_path = PANEL_RATELIMIT_FILE + '.lock'
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        data = _ratelimit_read()
        now = time.time()
        rec = data.get(ip) if isinstance(data.get(ip), dict) else {}
        locked_until = rec.get('locked_until', 0)
        if not isinstance(locked_until, (int, float)):
            locked_until = 0

        if locked_until > now:
            return True, len(rec.get('fails', []) or [])

        if on_fail:
            fails = [t for t in (rec.get('fails') or [])
                     if isinstance(t, (int, float)) and now - t < AUTH_RATE_LIMIT_WINDOW]
            if len(fails) >= _MAX_FAILED_LOGINS_IPS:
                # 单个 IP 的时间戳列表也要有上限，别被同一 IP 灌爆
                fails = fails[-_MAX_FAILED_LOGINS_IPS:]
            fails.append(now)
            if len(fails) >= AUTH_RATE_LIMIT_MAX_FAILS:
                data[ip] = {'fails': [], 'locked_until': now + AUTH_RATE_LIMIT_LOCKOUT}
                _ratelimit_gc(data)
                _ratelimit_write(data)
                return True, 0
            rec['fails'] = fails
            rec['locked_until'] = 0
            data[ip] = rec
        elif ip in data:
            data.pop(ip, None)

        # 顺手 GC 过期条目，防止表无限膨胀
        _ratelimit_gc(data)
        _ratelimit_write(data)
        return False, len(data.get(ip, {}).get('fails', []) or [])
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _ratelimit_gc(data):
    """删掉已完全过期的 IP 条目"""
    now = time.time()
    cutoff = now - (AUTH_RATE_LIMIT_LOCKOUT + AUTH_RATE_LIMIT_WINDOW)
    for ip in [ip for ip, rec in data.items()
               if not isinstance(rec, dict)
               or max(list(rec.get('fails') or [0])
                      + [rec.get('locked_until', 0)
                         if isinstance(rec.get('locked_until'), (int, float)) else 0]) < cutoff]:
        data.pop(ip, None)


# 公开路径白名单（无需登录）
_STATIC_EXTENSIONS = ('js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'map')


# ══════════════════════════════════════════════════════════════════
# 面板的来源访问边界
#
# 为什么写在应用层而不是 nftables：这条边界存在的全部意义，是在防火墙
# 规则集丢失时（flush / 文件损坏 / 恢复链选错文件）还能挡住公网。写在
# nft 里的话，它会和规则集一起消失，等于什么都没做。
#
# 为什么不能复用 trusted_ip4：那个字段是**信任名单**（免密码 + 防火墙
# 优先放行），语义与「访问边界」相反；而且它的 _valid_ip() 用
# ipaddress.ip_address() 校验，根本不接受 CIDR。
# ══════════════════════════════════════════════════════════════════

# 网段缓存。
#
# ⚠️ 缓存键**必须包含配置文件的路径**，不能只用 mtime：
#   只用 mtime 的话，「配置从备份恢复、mtime 被保留」这种情况会命中
#   旧缓存 ⇒ 面板继续按**旧的**访问边界放行/拒绝。
#   （实测 2026-11-10：tmpfs 上连续创建的两个文件 st_mtime_ns **完全相同**
#     —— 粗时钟的粒度就是那么粗，不是纳秒级。）
#   加上路径后，「换了配置路径」也不会再命中上一个路径的缓存。
#
# 键：路径 + mtime_ns。两者都变了才重算。
_NETS_CACHE = {'path': None, 'mtime': None, 'nets': None}

# 「拒绝一切来源」的哨兵网段（P1-26 改 fail-closed，2026-11-08 用户拍板）。
#
# 为什么不用空列表表达：调用方是
#     if _allow_nets and not _ip_in_nets(client_ip, _allow_nets):
# 空列表是 falsy ⇒ 会被当成「不限制」⇒ 表达不了 fail-closed。
#
# 为什么用 0.0.0.0/32：它只匹配 0.0.0.0 这一个地址，真实来源不可能是它。
# 而 _ip_in_nets 要求版本相同（IPv4 地址不匹配 IPv6 网段，反之亦然），
# 所以任何真实 IPv4 客户端都落不进去 ⇒ 效果就是「全部拒绝」。
# （IPv6 客户端在更早一行已按 IPV6_NOT_ALLOWED 拒掉，走不到这里。）
_DENY_ALL_NETS = (ipaddress.ip_network('0.0.0.0/32'),)

# 访问边界**降级**状态（P1-26，2026-11-04）。
#
# 这里记的是「面板当前拒绝所有来源访问」这件事 + 为什么 + 怎么修。
# 它必须能被界面看到：原来只有服务端日志一行 [WARN]，
# 界面上完全看不出来 ⇒ 管理员不知道自己的面板此刻谁都能访问。
_ACCESS_DEGRADED = {'reason': ''}


def _set_access_boundary_degraded(reason):
    """记录/清除「访问边界降级」状态。

    同一原因只打印一次：降级状态下**每个请求**都会走到这里，
    不去重的话同一个 WARN 会把日志刷爆（fail-closed 下还会每个请求回 403）。
    """
    reason = reason or ''
    changed = _ACCESS_DEGRADED.get('reason', '') != reason
    _ACCESS_DEGRADED['reason'] = reason
    if changed and reason:
        print(f'[WARN] {reason}', flush=True)
    return reason


def access_boundary_warning():
    """当前访问边界的降级说明（空串 = 正常）。"""
    return _ACCESS_DEGRADED.get('reason', '')


def _parse_net_list(v):
    """把 panel_allowed_nets 归一化成网络对象列表。

    元素可以是 CIDR（192.168.100.0/24）、单个 IP（192.168.100.5，
    按 /32 处理）、或把上面两种用逗号／中文逗号混在一根字符串里。
    """
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        parts = [str(x).strip() for x in v]
    else:
        parts = [p.strip() for p in str(v).replace('，', ',').split(',')]
    nets = []
    for p in parts:
        if not p:
            continue
        try:
            nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            continue      # 非法值由 validate_config 负责报错，这里跳过不影响兜底
    return nets


def _ip_in_nets(ip_str, nets):
    """来源 IP 是否落在允许网段内。解析失败一律判否（宁可多挡）。"""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


def _panel_allowed_networks():
    """面板允许访问的来源网段。

    ⚠️ 2026-11-08（P1-26 改 fail-closed，用户拍板）：
       取不到配置时**拒绝所有来源**，不再是不限制。
       降级时返回 _DENY_ALL_NETS（见上面常量的说明），
       调用方 `if _allow_nets and not _ip_in_nets(...)` 于是会拒掉一切。

    优先级：
      1. 配置里显式写了 panel_allowed_nets → 用它（要放行 VPN 之类就用这个）
      2. 没写，但**真实配置文件存在且没坏** → 用 lan_subnet4（默认跟随，零配置）
      3. 配置文件缺失/损坏/读不出来 → **拒绝所有来源**（fail-closed）

    第 3 条为什么不能拿 DEFAULT_CONFIG 的 lan_subnet4 顶替：
    那个默认值写的是 192.168.4.0/24（别人的网段），
    真拿它去判定会把管理员锁在门外 —— 代码里
    _config_lost_after_setup() 早就在防同一类问题了。
    「文件存在」不等于「文件可用」：配置被写坏时 load_config() 会回落到
    DEFAULT_CONFIG，而那个默认值里的 lan_subnet4 正是陌生网段。
    只判 os.path.exists 会让「文件存在但内容是坏的」照样锁死管理员 ——
    所以必须再问一次 _config_corrupted()。

    ⚠️ fail-closed 的代价（要知道才能接受这个取舍）：
       降级期间面板**完全不可达**（含 8443 网关的 /fw/ 入口 ——
       那条路经本机 nginx 回环，但 _client_ip() 采信 X-Real-IP，
       面板看到的是访客真实 IP，同样落在拒绝名单里）。
       唯一的恢复路径是 **SSH 到本机修好配置再重启面板**。
       好消息：SSH 端口在 lan_allowed_ports 里，防火墙放行 22 ⇒ 带外通道是通的。
       装机时序也是安全的：setup.sh 的 init_config（写配置）排在
       setup_service（起服务）之前（setup.sh:2524 / :2526），
       所以「服务已起但配置还没写」这个窗口不存在。

    ⚠️ 环境变量 NFTABLES_WEB_PANEL_ALLOWED_NETS 是**额外**放行的网段，
    跟配置里的取并集。Docker 测试环境要用它：容器里探测到的 lan_subnet4
    还是 OpenWrt 的 192.168.4.0/24，而实际来源是 docker 网关
    （172.x.0.1），不在里面 → 面板会回 IP_NOT_ALLOWED 把人锁在门外。
    ⚠️ 降级（fail-closed）时这个并集**照样生效** ——
    它是进程启动时就有的、不依赖配置文件的可信信息，
    正好当降级期间的运维逃生口用。

    降级状态必须让人看得见：原来只有服务端日志一行 [WARN]，
    界面上完全看不出来 ⇒ 现在把它挂到 /api/auth/status 的
    access_boundary_warning 上，前端在登录页与主界面都显示醒目告警。
    （fail-closed 后面板打不开，界面告警看不到了 ⇒
    降级文案里必须自带修复步骤，服务端日志是唯一的第一现场。）
    """
    degraded = False
    stamp = None
    _cfg = None
    try:
        stamp = os.stat(CONFIG_PATH).st_mtime_ns
    except OSError:
        degraded = True
        _set_access_boundary_degraded(
            f'配置文件 {CONFIG_PATH} 不存在 —— 面板当前**已拒绝所有来源访问**'
            '（访问边界降级）。请 SSH 到本机重建该配置后重启面板服务。')
        # 配置不存在 → 拒绝一切（fail-closed）
        nets = list(_DENY_ALL_NETS)
    else:
        # ⚠️ 缓存命中判断带了 `mtime is not None` ——
        #    在**当前结构下这是冗余的**（本判断位于 os.stat 成功的 else 分支内，
        #    stamp 必然不是 None）。留着它是**双保险**：万一以后把这段判断
        #    挪到 else 外面，配置缺失时就会拿 stamp(None) 去比缓存里的 None
        #    而命中，返回 None —— None 在调用方是 falsy ⇒ 等于「不限制」
        #    ⇒ fail-closed 被悄悄绕开。
        #    （这个坑是真的：E-12 变异去掉这个判断时测试没红，
        #      因为当前结构下它确实不影响行为 —— 留着是为了防结构变化。）
        #
        # ⚠️ 命中条件里**必须同时比路径**（见 _NETS_CACHE 的注释）：
        #    只比 mtime 的话，配置从备份恢复（mtime 被保留）会命中旧缓存
        #    ⇒ 面板继续按旧的访问边界放行。
        if (_NETS_CACHE['path'] == CONFIG_PATH
                and _NETS_CACHE['mtime'] is not None
                and _NETS_CACHE['mtime'] == stamp):
            return _NETS_CACHE['nets']
        try:
            cfg = load_config()
            _cfg = cfg
            bad, err = _config_corrupted()
            if bad:
                degraded = True
                _set_access_boundary_degraded(
                    f'配置文件已损坏（{err}）—— 面板当前**已拒绝所有来源访问**'
                    '（访问边界降级）。请 SSH 到本机修复 '
                    f'{CONFIG_PATH} 后重启面板服务。')
                nets = list(_DENY_ALL_NETS)
            else:
                nets = _parse_net_list(cfg.get('panel_allowed_nets'))
                if not nets:
                    nets = _parse_net_list(cfg.get('lan_subnet4'))
        except Exception as e:              # noqa: BLE001
            degraded = True
            _set_access_boundary_degraded(
                f'访问边界配置读取失败（{type(e).__name__}: {e}）—— '
                '面板当前**已拒绝所有来源访问**（访问边界降级）。'
                f'请 SSH 到本机检查 {CONFIG_PATH} 后重启面板服务。')
            nets = list(_DENY_ALL_NETS)
    if nets:
        # ⚠️ 降级时**不能**清降级状态：此时 nets 是哨兵（非空），
        #    若照常清空，告警会被这一行抹掉 —— 降级了就没人看得见了。
        if not degraded:
            _set_access_boundary_degraded('')
        extra = _parse_net_list(PANEL_ALLOWED_NETS_ENV)
        if extra:
            for n in extra:
                if n not in nets:
                    nets.append(n)
    # 云服务器模式：并入本机回环 127.0.0.1/32
    #
    # 为什么：云主机上面板默认绑 0.0.0.0（对外可达），而云服务器没有
    # 「内网网段」这回事 —— 探测到的 lan_subnet4 往往是 10.x/172.x 私网段，
    # 管理员从公网根本不在里面。回环是唯一稳定的带外通道
    # （SSH 隧道 / 本机 curl 都能进面板）。
    #
    # 降级（配置读不出来）时 _cfg 为 None ⇒ 只认环境变量里的平台标记。
    if platform_mode.is_linux_server(_cfg):
        _loopback = ipaddress.ip_network('127.0.0.1/32')
        if _loopback not in nets:
            nets.append(_loopback)
    # WireGuard 面板联动：开启且允许面板时，把 WG 网段并入允许来源。
    # 降级态（fail-closed）绝不追加，避免把拒绝所有来源放宽。
    if not degraded and isinstance(_cfg, dict):
        _wg_raw = _cfg.get('wg_vpn')
        if isinstance(_wg_raw, dict) and _wg_raw.get('enabled') is True \
                and _wg_raw.get('allow_panel') is True:
            _wg_sub = wg_vpn.wg_subnet(_wg_raw)
            if _wg_sub:
                try:
                    _wg_net = ipaddress.ip_network(_wg_sub, strict=False)
                except ValueError:
                    _wg_net = None
                if _wg_net is not None and _wg_net.version == 4 \
                        and _wg_net not in nets:
                    nets.append(_wg_net)
    if stamp is None:
        # 配置不存在 ⇒ 不写缓存（见上面 stamp is not None 的说明）
        _NETS_CACHE.update(path=None, mtime=None, nets=None)
    else:
        _NETS_CACHE.update(path=CONFIG_PATH, mtime=stamp, nets=nets)
    return nets


def _lan_bind_address(lan_if, retries=6, wait=2.0):
    """探测 lan_if 上内核**此刻实际持有**的 IPv4 地址，供 HTTPS 绑定使用。

    为什么不读配置里的 lan_ipaddr：绑定要的是内核当前有的地址。配置值可能
    是 DHCP 拿地址之前的旧值，也可能压根没有（LAN 走 DHCP）。探测不到就
    返回 ''，由调用方决定是拒绝启动还是降级 —— 本函数自己不做决定。
    """
    last = ''
    for i in range(max(1, retries)):
        try:
            res = subprocess.run(['ip', '-4', 'addr', 'show', 'dev', lan_if],
                                 capture_output=True, text=True, timeout=5)
        except Exception as e:          # noqa: BLE001
            last = f'{type(e).__name__}: {e}'
        else:
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if line.startswith('inet '):
                        addr = line.split()[1].split('/')[0]
                        try:
                            ipaddress.ip_address(addr)
                            return addr
                        except ValueError:
                            last = f'解析出的地址非法: {addr!r}'
            else:
                last = (res.stderr or res.stdout).strip()[:120]
        if i + 1 < max(1, retries):
            time.sleep(wait)
    print(f'[WARN] {lan_if} 上探测不到 IPv4 地址（{last or "无输出"}），已尝试 {retries} 次', flush=True)
    return ''


def _sync_router_ip4(detected):
    """把配置里的 router_ip4 同步成**探测到的**本机 LAN 地址。

    为什么要它（2026-11-04，.238 换 IP 后 router_ip4 还停在 .146）：
      这个字段不是只写着好看 —— 它是**自签证书的 CN/SAN**
      （见 _ensure_https_cert 的取名逻辑）⇒ 机器换了 IP 而配置没跟着改时，
      浏览器在新地址上照样报「证书与域名不匹配」，
      用户看到的现象是「面板打不开 / 一直有证书警告」，
      而真正的原因（配置里的地址过期了）没人会想到。

      「保存网络配置」那条路径本来就会同步（见 save_network_config），
      但那要人手动点一次；机器换 IP 这种事没人会想到去点。

    同步条件（都满足才动）：
      · 探测到了地址（调用方保证非空）
      · 是合法的 IPv4
      · 与配置里的现值不同
      · **只写配置，不触发防火墙重下发** —— 启动阶段重下发风险太大

    返回一条给日志看的说明；没同步则返回 ''。
    """
    if not detected:
        return ''
    try:
        ipaddress.ip_address(str(detected).strip())
    except ValueError:
        return ''
    try:
        cfg = load_config()
    except Exception:
        return ''
    old = str(cfg.get('router_ip4') or '').strip()
    if old == str(detected).strip():
        return ''
    cfg['router_ip4'] = str(detected).strip()
    try:
        save_config(cfg)
    except Exception as e:          # noqa: BLE001
        return (f'router_ip4 同步失败（不影响启动）: {type(e).__name__}: {e}')
    return (f'路由器 LAN 地址已从 {old or "(空)"} 同步为 {str(detected).strip()}'
            '（机器换过 IP；该值用于自签证书 CN 与网关上游地址）')


@app.before_request
def _require_auth():
    """全局认证拦截器
    - Content-Length 超 MAX_CONTENT_LENGTH 直接 413（在认证前，避免上传大文件撑爆内存）
    - IPv6 客户端直接拒绝（管理界面只支持 IPv4 访问）
    - 静态资源（带扩展名）直接放行
    - / 根路径放行（让登录页 HTML 能加载）
    - /api/auth/* 公开端点放行
    - 已登录请求：检查 idle 超时
    - 未登录返回 401
    """
    path = request.path
    client_ip = _client_ip()

    # Content-Length 上限检查（认证前拦截大请求体）
    max_cl = app.config.get('MAX_CONTENT_LENGTH')
    if max_cl:
        try:
            cl = int(request.headers.get('Content-Length') or 0)
            if cl > max_cl:
                return jsonify({'success': False, 'code': 'PAYLOAD_TOO_LARGE', 'message': f'请求体超过 {max_cl} 字节'}), 413
        except (ValueError, TypeError):
            pass

    # IPv6 客户端直接拒绝（管理界面只支持 IPv4）
    if ':' in client_ip:
        return jsonify({'success': False, 'code': 'IPV6_NOT_ALLOWED', 'message': '管理界面仅支持 IPv4 访问'}), 403

    # 来源访问边界：不在允许网段内的请求，连登录页都不给。
    # 放在 IPv6 判定之后 —— v6 已经在上一行拒了，白名单不必覆盖 v6，
    # 否则会把原本的 IPV6_NOT_ALLOWED 变成 IP_NOT_ALLOWED，丢掉原有的可诊断性。
    _allow_nets = _panel_allowed_networks()
    if _allow_nets and not _ip_in_nets(client_ip, _allow_nets):
        print(f'[WARN] 拒绝非白名单来源访问面板: {client_ip}', flush=True)
        return jsonify({'success': False, 'code': 'IP_NOT_ALLOWED',
                        'message': '来源地址不在面板允许的网段内'}), 403

    # 静态资源放行（前端 JS / CSS / 图片 / 字体）
    last = path.rsplit('/', 1)[-1]
    if '.' in last and last.rsplit('.', 1)[-1].lower() in _STATIC_EXTENSIONS:
        return None

    # 根路径放行（前端 SPA 入口，登录页 HTML 在此加载）
    if path == '/' or path == '':
        return None

    # 公开认证端点放行
    if path.startswith('/api/auth/'):
        return None

    # 敲门信息端点：自己内部做 LAN 校验（不放在这里放行，避免误开放到公网）
    if path == '/api/knock-info':
        return None

    # 已登录：检查 idle 超时
    if _is_authenticated():
        # 世代号对不上 = 改过密码之后旧会话还没失效。清掉并按未登录处理，
        # 与 AUTH_EXPIRED 同一个出口，避免下游再多写一遍分支。
        if not _session_epoch_ok():
            session.clear()
            return jsonify({'success': False, 'code': 'AUTH_EXPIRED',
                            'message': '密码已修改，请重新登录'}), 401
        last_active = session.get('last_active', 0)
        if time.time() - last_active > AUTH_IDLE_TIMEOUT:
            session.clear()
            return jsonify({'success': False, 'code': 'AUTH_EXPIRED', 'message': '会话过期，请重新登录'}), 401
        # 绝对上限：滑动过期管不住「一直有人在点」的会话（P1-22）。
        # 判定依据是**登录那一刻**的时间戳，不是最后一次活动时间。
        if _session_absolute_expired():
            session.clear()
            return jsonify({'success': False, 'code': 'AUTH_EXPIRED',
                            'message': '会话已达最长生命周期，请重新登录'}), 401
        # 更新 last_active（每次请求刷新）
        session['last_active'] = time.time()
        return None

    # 未登录：API 返回 401 JSON；其他也返回 401（前端拦截后跳登录）
    return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401


@app.after_request
def _security_headers(resp):
    """HTTPS 响应加 HSTS + 通用安全 header"""
    # HSTS：只在 HTTPS 响应里加（让浏览器记住以后走 HTTPS）
    if request.is_secure:
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # 通用：禁止 MIME sniffing、限制 referrer
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('Referrer-Policy', 'same-origin')
    # 任意成功写盘请求都回传最新 config_rev，前端据此自动同步，
    # 避免独立模块保存后主配置页拿旧快照撞 409 CONFIG_STALE。
    latest_rev = getattr(g, '_latest_config_rev', None)
    if resp.status_code < 400 and latest_rev:
        resp.headers['X-Config-Rev'] = latest_rev
    # 认证数据一律不缓存（P2-22）
    #
    # 面板的 API 返回的是**管理员数据**：整份防火墙配置（含第三方服务商
    # 凭据）、证书列表、阿里云 AccessKey…… 这些响应如果被浏览器磁盘缓存
    # 或被中间代理缓存，后果是：
    #   · 用户点「退出登录」后按 F5，页面还能从缓存里读出旧数据
    #   · 共享电脑上的下一个使用者按一下方向键就能看到上一个的证书列表
    #
    # 用 no-store（不是 no-cache）：no-cache 允许**存**、只是必须回源校验，
    # 而这里要的是「根本别存」。
    # 只对 /api/ 加：静态资源（app.js / styles.css）必须能缓存，否则
    # 每次改前端都要让所有人硬刷。
    if request.path.startswith('/api/'):
        resp.headers.setdefault('Cache-Control', 'no-store')
    # CSP：内网单页面应用，限制脚本和样式只允许 self + unsafe-inline（兼容 Alpine.js inline event）
    #
    # ⚠️ 'unsafe-eval' 是 Alpine.js 的硬性要求，删了会让整个面板变成静态页面。
    # Alpine 不预编译 x-data / @click / x-show 这些表达式字符串，而是在运行时用
    # new Function() 现场编译。缺 'unsafe-eval' 时浏览器直接抛
    # "Refused to evaluate a string as JavaScript"，Alpine 起不来 →
    # 所有 x-show 不生效 → 模态框遮罩常驻 → 连登录按钮都点不动。
    # 2026-10-06 真实浏览器实测才暴露出来（curl 级验收查不到这一层）。
    #
    # 认证门户（backend/static/）是自己写的原生 JS，不需要 eval，那两页的 CSP
    # 仍保持 'self' 不带 unsafe-eval —— 别把这里的安全收紧误套到门户上。
    resp.headers.setdefault('Content-Security-Policy', (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    ))
    return resp

# 默认配置
DEFAULT_CONFIG = {
    # 网络接口
    "wan_if": "pppoe-wan",
    # auto: 4 级探测自动同步；manual: 保留手工指定的 wan_if
    "wan_if_mode": "auto",
    "lan_if": "br-lan",
    "router_ip4": "192.168.100.1",
    "router_ip6": "",
    # 敲门端口
    "knock1_port": 1,
    "knock2_port": 2,
    "knock3_port": 3,
    "knock4_port": 4,
    # 敲门协议：udp（默认）或 tcp。
    # 缺省/旧配置回落 udp —— 保持 OpenWrt 既有行为逐字节不变。
    "knock_protocol": "udp",
    # 端口敲门总开关：缺省 True（兼容旧配置，渲染结果逐字节不变）。
    "knock_enabled": True,
    # 白名单超时时间（秒），默认 5 小时
    "whitelist_timeout": 18000,
    # 手动加白名单的时效（秒），默认 10 分钟。
    #
    # 为什么与 whitelist_timeout 分开：whitelist_timeout 管的是**敲门** ——
    # 敲门成功后该 IP 免敲门多久（默认 5 小时）。手动加白名单是另一回事：
    # 用户在「访客」页里点一下加白名单，是为了「临时放行一下」，
    # 不该沿用 5 小时那个量级。两套时效互不影响。
    "manual_whitelist_timeout": 600,
    # 端口转发（多条规则）
    #
    # ⚠️ 出厂值必须是**空列表**（P1-23）
    #
    # 原来这里带一条示例规则（41820/41825/21116 → 192.168.4.226）。
    # 它的危害不在「示例」两个字，而在**它会被当成真规则落盘并下发**：
    #   · 配置文件不存在时，load_config() 返回的就是这份 DEFAULT_CONFIG
    #     ⇒ 用户在面板上点一次「保存配置」，这条示例规则就被原样写进磁盘；
    #   · 再点「应用规则」，build_rules 把它翻译成
    #       iifname $WAN_IF tcp dport { 41820, 41825 } dnat to 192.168.4.226
    #     —— 一条把公网端口指向**陌生网段**的 DNAT 规则真的生效了，
    #     而用户从来没配过这条规则，也没有任何提示。
    #
    # 为什么 192.168.4.226 特别危险：它是开发环境的网段，和用户自己的
    # 内网多半不重叠，流量被 DNAT 过去就是「连不上」，表现为
    # 「面板里明明没配转发，公网端口却打不开了」。
    #
    # 已有部署不受影响：存量配置里的 forward_rules 会通过
    # `result.update(config)` 覆盖回来（配置里有就以配置为准），
    # 这里只改**新装 / 配置丢失**时的出厂值。
    "forward_rules": [],
    # 信任IP
    #
    # ⚠️ 默认**留空**（2026-11-21 核实补）：出厂值曾经是 192.168.100.2，
    # 那是「我自己的开发网段里的某台机器」。用户自己的内网完全可能也有
    # 同地址的设备 —— 于是**新装 / 配置丢失**时，那台机器自动成了
    # 「免敲门、全部端口放行」的管理机，而用户对此毫无感知。
    #
    # 为什么留空是对的：trust 模式是「显式授权」，不是「默认授权」。
    # 存量部署不受影响 —— 配置里有值就以配置为准（load_config 的合并顺序）。
    # 留空时模板里那两条「信任 IP 全端口放行」整块不生成（见 nftables.conf）。
    "trusted_ip4": "",
    "trusted_ip6": "",
    # 日志开关
    "foreign_scan_log": False,
    "ipv6_wan_lan_log": False,
    "wan_drop_log": False,
    "lan_drop_log": False,
    "forward_log": False,
    "whitelist_access_log": True,
    # 网络段配置
    "lan_subnet4": "192.168.4.0/24",
    "lan_broadcast4": "192.168.4.255",
    "ula_prefix6": "fd93:86bb:a142::/60",
    "wan_prefix6": "240e:390:4944:b191::/64",
    # 访问模式
    "access_mode": "lan",
    # LAN 自定义放行端口（信任模式下生效，逗号分隔端口号）
    "lan_allowed_ports": "",
    # 国外IP拦截
    "china_ip_block": False,
    # DNS 局域网解析
    "dns_lan_resolver_enabled": False,
    "dns_lan_servers": ["192.168.100.218"],
    "dns_lan_log": False,
    # DNS 防绕过 / 透明劫持策略：off（关）| drop（拦截外部 53）| redirect（透明劫持 DNAT 53）
    "dns_hijack_mode": "off",
    "dns_hijack_target": "",
    # 端口敲门成功邮件通知（授权码单独存 0600 文件，不写进 config.json）
    "knock_notify": dict(knock_notify.DEFAULT_NOTIFY_CONFIG),
    # SPA 单包授权（fwknop 兼容）。密钥单独存 0600 文件，这里只放开关与参数。
    "spa": dict(spa_fwknop.DEFAULT_SPA_CONFIG),
    # TOTP 动态端口敲门。密钥单独存 0600 文件，这里只放开关与参数。
    "totp_knock": dict(totp_knock.DEFAULT_TOTP_KNOCK_CONFIG),
    # WireGuard VPN。密钥/PSK 单独存 0600 文件，这里只放开关与参数。
    "wg_vpn": dict(wg_vpn.DEFAULT_WG_CONFIG, peers=[]),
    # ── v0.8.0 新增：部署模式 + 认证网关 ──────────────────────────
    # 部署模式。openwrt = 路由器本机（fw4 被接管，默认）。
    # linux_gateway = 普通 Linux 主机，前面有主路由做端口映射。
    #   该模式下 nftables 不会 flush 全局 ruleset，只接管自己的 table，
    #   且端口敲门机制失效（NAT 后源 IP 是主路由地址），需靠认证网关兜底。
    "deploy_mode": "openwrt",
    # 认证网关总开关。默认关 —— 灰度期间不影响现有访问，出问题关掉即回滚。
    "gateway_enabled": False,
    # 公网入口端口。可自定义（含家宽常用的非 443 高位端口），不写死。
    "gateway_port": 8443,
    # 进程 B（认证 API）的本地监听端口。只绑 127.0.0.1，绝不对外。
    "auth_api_port": 8444,
    # 滑动窗口秒数：每次成功访问刷新。30 分钟 = 1800。
    "auth_session_timeout": 1800,
    # 绝对上限秒数：无论多活跃，到点强制重登。
    #
    # 2026-10-16 从 0 改成 43200（12 小时）。原来出厂写 0 = 不启用，
    # 滑动续期就能无限续命：一张被截获的令牌只要受害者还在用，攻击者那张
    # 永不过期，而登出只吊销得到「受害者手上那一张」。
    # 注意默认值改这里**不够** —— 存量配置里已经落着一个显式的 0，
    # 迁移在 _migrate_auth_absolute_timeout() 里做。
    "auth_absolute_timeout": 43200,
    # 令牌世代号。每改一次密码就 +1，之前签发的**所有**会话一律作废 ——
    # 面板自己的 session 和网关的 gw_token JWT 都读这个值。
    #
    # 为什么需要：登出只吊销自己那一个 jti；而改密码这个动作本该让所有设备
    # 上的旧会话一起失效。原来的 auth_change_password 只做了 session.clear()
    # （那只清当前浏览器自己的面板会话），网关 JWT 完全没动 ——
    # 改完密码，所有设备上用旧密码拿到的令牌继续有效，滑动续期还意味着
    # 只要一直用就可能永不过期。面板会话（session['authenticated']=True）
    # 有完全一样的问题。
    #
    # 不要暴露成可由用户直接编辑的配置项：它是安全状态，不是设置项。
    "auth_token_epoch": 0,
    # LAN 来源是否免认证。
    #
    # ⚠️ 2026-11-05（用户拍板 P2-5）：默认值从 True 改成 **False**。
    # 原因：**面板与网关的缺省值必须一致**。
    #   面板原来默认 True（开），网关在配置缺这个键时按 False（关）
    #   ⇒ 同一台机器上「面板显示的是开的、网关实际按关的处理」，
    #     界面上看到的和实际生效的不是一回事。
    #   而且默认「开」这个方向本身就是**安全默认的反面**：
    #   「LAN 内免登录」意味着同一个局域网里的任何设备
    #   （访客 Wi-Fi、客人的手机）访问公网入口都不用登录。
    #   ⇒ 改成 False：默认要求登录，要放行由管理员显式打开。
    #
    # ⚠️ 只改**缺省值**；配置里已经写了这个键的机器行为不变
    #   （存量配置里存的是 True 就还是 True —— 那是管理员自己选过的）。
    "auth_lan_bypass": False,
    # 禁止 IP / 未知域名直连：开启后 nginx 用 default_server + ssl_reject_handshake
    # 在 TLS 握手阶段拒绝直连 IP 与未知域名；默认关，存量配置行为不变。
    "gateway_reject_direct_ip": False,
    # 网关主域名（如 gw.example.com）。仅当开关开启时强制要求合法非空。
    "gateway_domain": "",
    # ── v0.8.1 新增：LuCI 80/443 开关 ─────────────────────────────────
    # 80/443 属于 OpenWrt 自带的 LuCI（nginx._lan / nginx._redirect2ssl），
    # 不是本项目的反代（本项目在 8443）。个人宽带用不上 LuCI，默认关掉，
    # 需要时从面板重新打开。部署时 setup.sh 也会自动关一次。
    "luci_enabled": False,
    # ── Linux 云服务器模式（后端平台适配层）─────────────────────
    # 平台标识。openwrt = 路由器本机；linux_server = 普通 Linux 云服务器。
    #
    # 注意：只有显式写成 linux_server 才会切到云服务器模板 ——
    #    绝不靠「有没有 /etc/openwrt_release」判断：开发机就是 Ubuntu，
    #    那样判会让既有 OpenWrt 场景（及其单测）全部误切。
    "platform": "openwrt",
    # 云服务器 SSH 是否直接放行。默认开 —— 关掉之后 SSH 只能靠敲门
    # 白名单或静态白名单进，云主机上没有第二条带外通道。
    "server_ssh_open": True,
    # 云服务器 SSH 端口。默认 22；填 0 或留空 = 不直放。
    "server_ssh_port": 22,
}


def load_config():
    """加载配置，如果不存在则返回默认值

    配置损坏时**仍然返回默认值**（Web UI 不能因此不可用），但会把损坏原因记到
    _LAST_LOAD_ERROR，并在 _config_corrupted() 里暴露出来。

    为什么不能只是「返回默认值」：DEFAULT_CONFIG 里写死了别人的网段
    （trusted_ip4=192.168.100.2、lan_subnet4=192.168.4.0/24、转发到
    192.168.4.226）。一旦损坏后照常下发规则，就会拿这些值去改真实防火墙，
    而且接口回报 success: true —— 用户完全无感知。宁可拒绝下发。
    """
    global _LAST_LOAD_ERROR
    _LAST_LOAD_ERROR = None
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, 'r') as f:
                config = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            _LAST_LOAD_ERROR = str(e)
            # JSON 损坏或读失败：**移走**而不是删除。
            #
            # 原来这里是 shutil.copy + os.remove，两个后果叠加起来很致命：
            #   1. 原文件被删掉，只剩一份同样损坏的 .corrupted 副本；
            #   2. 紧接着任何一次 save_config 都会把 DEFAULT_CONFIG 写回磁盘，
            #      而 DEFAULT_CONFIG 里**没有 reverse_proxy 键**（607-694 行确认过）
            #      ⇒ 反代子树从磁盘上彻底消失，全程只有一条 [WARNING]。
            # 移走（os.replace）既保留现场，又让「配置曾经存在过」这件事
            # 还能被 _config_lost_after_setup() 认出来。
            try:
                broken_path = CONFIG_PATH + f'.broken.{int(time.time())}'
                os.replace(CONFIG_PATH, broken_path)
                print(f"[WARNING] 配置损坏已移走: {broken_path} ({e})", flush=True)
            except Exception:
                pass
            return dict(DEFAULT_CONFIG)
        # 顺序很关键：必须**先迁移用户配置，再合并默认值**。
        # 反过来的话，DEFAULT_CONFIG 自带的 forward_rules 示例会先进来，
        # 于是 _migrate_forward_rules 里 `"forward_rules" not in config` 恒为
        # False，迁移成了永远不执行的死代码 —— 旧配置里的
        # tcp_services/dsm_ip4 被无声丢弃，用户拿到的转而是 DEFAULT 里的
        # 示例规则 41820,41825 → 192.168.4.226（别人的网段）。
        config = _migrate_forward_rules(config)
        # 合并默认值（防止新增字段丢失）
        result = dict(DEFAULT_CONFIG)
        result.update(config)
        # v0.8.0 → v0.8.1：反代规则从「独立站点 + 网关」双轨迁到网关单轨。
        # 必须在合并默认值之后做 —— 否则连默认值里的示例规则都会被迁移掉。
        result = _migrate_rp_rules(result)
        # 补回 setup.sh 旧版本丢掉的掩码。同样必须在合并之后。
        result = _migrate_lan_subnet(result)
        # 绝对上限的旧出厂值 0（=不启用）提升为新默认。放最后：
        # 它判的是「存量配置里恰好等于 0」，必须在合并默认值之后才说得清
        # 「0 是存量的、不是默认值」。
        result = _migrate_auth_absolute_timeout(result)
        return result
    # 配置文件不存在。**绝不能用它来重建防火墙**。
    #
    # 2026-10-11 真机实测踩过：配置被移走后启动恢复拿 DEFAULT_CONFIG 重建了
    # 防火墙，生效的敲门端口变成 1/2/3/4、trusted_ip 变成 192.168.100.2、
    # 转发规则指向 192.168.4.226，而且全程报「已恢复 ruleset」——
    # 也就是说 someone at 192.168.100.2 直接成了可信管理机，免敲门进面板。
    #
    # UI 仍然要能用，所以这里照旧返回默认值；但 _config_corrupted() 会把这个
    # 情况报成异常，所有「真正改防火墙」的入口都必须先问它。
    #
    # 判据不能只看规则文件在不在：实测场景里配置和规则文件是被一起移走的，
    # 规则文件不在 -> 误判成「全新安装」-> 又落回 DEFAULT_CONFIG。
    # 所以改成「任一历史产物存在即认为配过」：
    #   规则文件 / .lastgood / .backup / 配置的 .backup
    # 全都不存在才是真正的全新安装，用默认值无害。
    if _config_lost_after_setup():
        _LAST_LOAD_ERROR = (
            f'配置文件不存在（{CONFIG_PATH}），但存在历史产物，说明配置曾存在后丢失')
        print(f'[ERROR] {_LAST_LOAD_ERROR}；'
              f'拒绝用内置默认值重建规则（默认值含示例端口与陌生网段）', flush=True)
        return dict(DEFAULT_CONFIG)
    return dict(DEFAULT_CONFIG)


def _config_lost_after_setup():
    """配置文件不在，但存在历史产物 → 配过又丢，不是全新安装。

    缺了配置就不能重建防火墙：DEFAULT_CONFIG 里写死了陌生网段
    （trusted_ip4=192.168.100.2、转发到 192.168.4.226、敲门端口 1/2/3/4）。
    宁可退到 basic lockdown，也不要把这些值下发到真实网卡上。
    """
    if os.path.exists(CONFIG_PATH):
        return False
    markers = [
        RULES_PATH,
        RULES_PATH + '.lastgood',
        RULES_PATH + '.backup',
        CONFIG_PATH + '.backup',
    ]
    if any(os.path.exists(p) for p in markers):
        return True
    # 损坏后被移走的原文件（load_config 里的 .broken.*）也是「配过」的证据。
    # 不认它的话：损坏 → 移走 → 下次 load 看到「文件不存在 + 没有历史产物」
    # → 判定为「全新安装」→ 返回 DEFAULT_CONFIG（里面没有 reverse_proxy）
    # → 再一次保存就把它写回磁盘。等于一次瞬时损坏被固化成永久配置。
    try:
        d = os.path.dirname(CONFIG_PATH) or '.'
        base = os.path.basename(CONFIG_PATH)
        for name in os.listdir(d):
            if name.startswith(base + '.broken.') or name.startswith(base + '.corrupted.'):
                return True
    except OSError:
        pass
    return False


def _migrate_auth_absolute_timeout(config):
    """把存量配置里的 auth_absolute_timeout=0 提升为默认值。

    2026-10-16：绝对上限的**出厂默认值**从 0（不启用）改成 43200。
    只改 DEFAULT_CONFIG 是不够的 —— 已经装过的机器配置里早就落着一个显式的
    0，改默认值对它们完全没有影响，风险一点没关。

    为什么可以认为存量 0 都不是管理员主动选的：
      · 这个字段**前端从来没有输入框**（已全库确认，portal/login 的 html+js
        里都没有 auth_absolute_timeout），用户没法在界面上把它设成 0；
      · 旧版 DEFAULT_CONFIG 写的就是 0，setup 落盘时它就被原样存下来了。
    也就是说，存量配置里的 0 几乎必然是「从来没被选过」，而不是一个决定。

    保留其他取值：正数（已经显式配过的人）和缺字段（合并默认值后自然拿到新
    默认值）都不碰。只处理**恰好等于 0** 这一种。

    迁移只改内存里的 dict；要真正落盘得由调用方重新 save_config（和
    _migrate_lan_subnet / _migrate_rp_rules 一样，不在这里偷偷写盘 ——
    读配置的动作不该有副作用）。
    """
    if config.get('auth_absolute_timeout') != 0:
        return config
    config['auth_absolute_timeout'] = DEFAULT_CONFIG['auth_absolute_timeout']
    print(f'[MIGRATE] auth_absolute_timeout 0 → '
          f'{config["auth_absolute_timeout"]}：旧默认值是「不启用」，'
          f'滑动续期下被截获的令牌可以永不过期（Shannon AUTH-VULN-03）。'
          f'需要更长的绝对上限可调到 604800。', flush=True)
    return config


def _migrate_lan_subnet(config):
    """补回 setup.sh 旧版本丢掉的掩码（无掩码 → /24）。

    2026-10-15：setup.sh 的网段探测曾写成
        ... | cut -d/ -f1 | sed 's/\\.[0-9]*$/.0/'
    掩码被整个丢掉，配置里留下 "192.168.100.0"。下游 _safe_cidr 会把它
    归一化成 192.168.100.0/32，于是网关里 public=false 的反代只放行
    1 个地址，整个 LAN 都打不开 —— 而保存/部署全程不报错。

    为什么在 load_config 里修而不是只改 setup.sh：已经装过的机器配置里
    就是这个形状，只改脚本的话它们永远好不了，且用户手上没有输入框
    （前端没有 lan_subnet4 的表单）可以改。

    只在**没有掩码**时改。带掩码的一律不碰 —— 用户可能有意填 /28 之类，
    那是合法配置，不能被"自愈"覆盖成 /24。

    补不出可信掩码时保持原样：宁可让网关按 /32 拒绝（可用性损失、
    可见），也不要猜一个掩码把放行范围放大到别的网段（安全性损失、
    不可见）。
    """
    for key in ('lan_subnet4', 'lan_subnet6'):
        raw = str(config.get(key, '') or '').strip()
        if not raw:
            continue
        try:
            # ip_address 只认裸地址，带 /24 的会直接抛 ValueError ——
            # 「只处理缺掩码的值」这件事就靠这一句，不要再加 '/' 判断，
            # 那是恒等分支（两条路都 continue），加了反而看不出哪条真正生效。
            ipaddress.ip_address(raw)
        except ValueError:
            continue
        # IPv6 常用 /64，IPv4 默认 /24
        default_plen = 64 if ':' in raw else 24
        fixed = f'{raw}/{default_plen}'
        print(f'[WARNING] {key}={raw!r} 缺少掩码，已按 /{default_plen} 处理: {fixed}'
              f'（setup.sh 旧版本缺陷；如实际掩码不同请手工改对）',
              flush=True)
        config[key] = fixed
    return config


# 上一次 load_config() 读到的配置是否损坏。None = 正常。
# 由 load_config 写入，由 _config_corrupted() 读。
_LAST_LOAD_ERROR = None


def _config_corrupted():
    """最近一次 load_config() 是否读到了损坏的配置。

    返回 (bool, str)：True 时第二个元素是损坏原因。
    「应用规则 / 预览规则」这类会真正改防火墙的入口必须先问它 —— 用硬编码的
    DEFAULT_CONFIG 去下发 nft 规则，等于把别人的网段写进真实防火墙。
    """
    return (_LAST_LOAD_ERROR is not None, _LAST_LOAD_ERROR or '')


class ConfigCorruptedError(RuntimeError):
    """配置损坏时拒绝写盘。

    为什么必须阻断「保存」而不只是阻断「下发」：
    实测（2026-10-12）配置损坏后调 /api/gateway/config 会返回 200，
    并且把 DEFAULT_CONFIG 连同改动一起 save_config 回磁盘。落盘之后
    `_config_lost_after_setup()` 判定为「全新安装」，守卫从此永远满足 ——
    一次瞬时损坏被固化成永久配置，而接口报的是成功。

    39 个字段里 19 个会被换成出厂值：敲门前缀 10376/23224/32760/13550
    变成 1/2/3/4、反代服务整个变 null、内网管理端口白名单清空，
    还会凭空多出一条把公网 41820/41825/21116 转发到 192.168.4.226 的规则。
    """


class ConfigWriteError(RuntimeError):
    """配置**写不进去**时拒绝静默（P1-30）。

    什么时候抛：
      · 拿不到配置写锁（目录不可写 / 只读文件系统 / 锁文件建不出来）；
      · 备份或正式写入失败。

    为什么不能「打条警告继续」：
    原来 save_config 在加锁失败时会**回退到无锁模式**照样把配置写进去。
    那等于在「明知道并发保护没生效」的前提下修改共享配置 ——
    两个并发请求互相覆盖，丢的是用户刚填的字段，而两个接口都报成功。
    「没写成」必须让调用方知道，否则就是「看起来成功，其实状态是错的」。
    """


# 配置损坏时拒绝下发规则的统一提示
_CORRUPT_REFUSAL = ('配置文件已损坏（{err}），已拒绝下发规则。'
                    '请到「功能介绍/配置」页恢复配置，或手工修复 '
                    '{path} 后重试。损坏副本已另存为 {path}.corrupted.<时间戳>。')


def _config_corrupted_response():
    """损坏配置时给前端的标准应答（None 表示配置正常）"""
    bad, err = _config_corrupted()
    if not bad:
        return None
    return jsonify({
        'success': False,
        'code': 'CONFIG_CORRUPTED',
        'message': _CORRUPT_REFUSAL.format(err=err, path=CONFIG_PATH),
    }), 500


@app.errorhandler(ConfigCorruptedError)
def _handle_config_corrupted(e):
    """save_config 在配置损坏时抛的异常统一在这里变成 500 响应。

    为什么要单独一个 handler：save_config 有 8 个调用点（保存配置、网络配置、
    名单预设增删改、名单历史清理、反代配置落盘…）。在每个调用点手写 try/except
    迟早会漏一个，而漏掉的那个就是「静默把出厂配置写回磁盘」的那条路。
    统一抛 + 统一格式化，改一处就全覆盖。
    """
    return jsonify({'success': False,
                    'code': 'CONFIG_CORRUPTED',
                    'message': str(e)}), 500


@app.errorhandler(ConfigWriteError)
def _handle_config_write_error(e):
    """配置写不进去时的统一应答（P1-30）。

    与 ConfigCorruptedError 分开：一个是「内容坏了不能写」，
    一个是「写不进去（拿不到锁 / IO 失败）」—— 排查方向完全不同。
    """
    # ⚠️ 不回显 str(e)：异常原文可能带磁盘路径/内部细节。
    # 这里的 message 是我们自己写死的短句。
    return jsonify({'success': False,
                    'code': 'CONFIG_WRITE_FAILED',
                    'message': '配置保存失败：无法获取配置写锁或写入出错，'
                               '本次未做任何修改。请检查磁盘空间与目录权限后重试。'}), 500


# 配置写锁的**每线程**状态（2026-11-21 核实补）
#
# 为什么需要「可重入」
# ------------------
# 「读-改-写」必须**整段**在写锁里：load_config() → 改 → save_config()
# 三步分开的话，两个并发请求会各自读到同一份旧配置、各自改、各自写，
# 后写的覆盖先写的，而**两边都报 success**。
#
# 但 save_config 内部自己会 flock 锁文件。Linux 的 flock 是 OFD 语义：
# 同一个 fd 重复加锁**立即成功**，不同 fd 加同一把锁则**互相阻塞** ——
# 外层已经持锁时再让 save_config 自己开一个 fd，等于自己把自己锁死。
#
# 所以这里记下「本线程已持有的 fd」，内层 save_config 复用**同一个 fd**。
#
# 为什么用 threading.local 而不是普通全局变量：
# 面板是 threaded=True 的多线程 Flask，同一个进程里多个线程会同时存配置。
# 用普通全局变量的话，线程 B 会看到线程 A 的 depth>0 而「复用」A 的 fd ——
# 两个线程共用一个 fd，A 释放时 B 还在用 ⇒ 锁失效。
# 每线程一份状态，各线程各锁各的（flock 本身是跨线程互斥的）。
_CONFIG_LOCK_LOCAL = threading.local()


def _lock_depth():
    """本线程当前持有的配置写锁层数（0 = 未持有）。"""
    return getattr(_CONFIG_LOCK_LOCAL, 'depth', 0)


def _record_config_rev(config):
    """请求上下文内记录最新配置版本号，供 after_request 回传 X-Config-Rev。"""
    if not has_request_context():
        return
    try:
        g._latest_config_rev = _config_rev(config)
    except Exception:
        pass


def update_config(mutator):
    """整段在写锁内完成「读 → 改 → 写」。

    mutator 收到**锁内重读**的当前配置，返回要写回的新配置；
    返回 None 表示「不写」（调用方自己决定应答，比如版本不符就 409）。

    为什么不能自己 load + save（2026-11-21 核实补）：
    那是两个独立临界区 —— A 读、B 读、A 写、B 写 ⇒ 后写覆盖先写，
    而且两边都报成功。丢的是用户刚填的字段。

    为什么锁要可重入：写盘走 save_config，它内部自己会取同一把锁。
    """
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    lock_path = CONFIG_PATH + '.lock'
    try:
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, _CONFIG_FILE_MODE)
    except OSError as e:
        print(f"[ERROR] update_config 无法打开配置锁（{type(e).__name__}），"
              "已中止写入（未做任何修改）", flush=True)
        raise ConfigWriteError('无法获取配置写锁，已中止保存（未做任何修改）')
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except OSError as e:
        os.close(lock_fd)
        print(f"[ERROR] update_config 无法锁定配置锁文件（{type(e).__name__}），"
              "已中止写入（未做任何修改）", flush=True)
        raise ConfigWriteError('无法获取配置写锁，已中止保存（未做任何修改）')
    _CONFIG_LOCK_LOCAL.depth = 1
    _CONFIG_LOCK_LOCAL.fd = lock_fd
    try:
        config = load_config()
        new_config = mutator(config)
        if new_config is None:
            return None
        # 内层 save_config 会发现本线程已持锁 ⇒ 复用同一个 fd，不再 flock。
        save_config(new_config)
        _record_config_rev(new_config)
        return new_config
    finally:
        _CONFIG_LOCK_LOCAL.depth = 0
        _CONFIG_LOCK_LOCAL.fd = None
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


class _ConfigRejected(Exception):
    """「不该写」且应答已经确定 —— 由 update_config 的 mutator 抛出。

    区别于普通异常：这不是「出错了」，是**预期中的拒绝**
    （版本过期 / 有自锁风险），调用方要按 code/status 如实应答，不是 500。

    ⚠️ extra 是应答体里的**顶层附加字段**，不是 data 里的内容：
       少了这一层包装，前端读 e.data.data.risks（app.js 的 CRITICAL_RISK 分支）
       读不到 ⇒ critical 风险的二次确认弹窗直接消失，用户再也看不到
       「确认后仍可保存」这条路。extra 里要放 data 时得写成 {'data': {...}}。
    """

    def __init__(self, code, message, status=400, extra=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.extra = extra or {}


def save_config(config, _force=False):
    """保存配置到 JSON 文件

    配置损坏时直接抛 ConfigCorruptedError，不落盘。守卫必须放在**最前面**：
    函数体第一件事是 `shutil.copy(CONFIG_PATH, CONFIG_PATH + '.backup')`，
    而 load_config() 检出损坏时会把原件移走、只留 .corrupted.*。所以配置损坏
    期间一旦有人保存，.backup 里那份唯一完好的配置会被损坏文件覆盖 ——
    等于把最后的恢复材料也毁掉。

    _force=True 只给恢复路径留（当前没有调用方，restore_config 走 os.replace
    不经过这里）；留着是为了将来需要「明知损坏也要写」时有个显式出口，
    而不是让调用方去改这个函数的实现。

    ⚠️ 备份必须在**锁内**做（P1-30）
    --------------------------------
    原来 .backup 的复制在 flock **之外**：两个进程同时保存时，
    A 复制出 .backup（内容是保存前的旧配置）、B 也复制出 .backup、
    然后 A/B 各自 replace 正式配置 —— .backup 里到底是哪一份，
    取决于谁先复制、谁后 replace，**没人能保证它是「上一版」**。
    而 .backup 是配置损坏时唯一的恢复材料。

    现在 .backup 与正式写入在**同一把锁**里：两个并发保存不会再出现
    「.backup 到底是哪一版取决于谁先复制谁后替换」的竞态。

    备份本身仍用 shutil.copy（不是 tmp+replace）：这行写法被
    tests/test_functional_fixes.py 的顺序断言按字面量钉住了
    （它靠 "shutil.copy(CONFIG_PATH, CONFIG_PATH + '.backup')" 这一串
    判断「损坏守卫在备份之前」）。代价是复制不是原子的 ——
    拷到一半断机会留下半截 .backup；但那一刻正式配置**还是旧的、
    完好的**，所以 .backup 并非唯一的恢复材料，可以接受。

    ⚠️ 加锁失败必须**拒绝写入**，不能回退到无锁模式（P1-30）
    ------------------------------------------------------
    原来的 except 分支：拿不到锁 → 打条警告 → **照样把配置写进去**。
    这等于在「明知道并发保护没生效」的情况下继续改共享配置：
    两个并发请求互相覆盖，丢的是用户刚填的字段，而接口都报成功。

    现在拿不到锁就抛 ConfigWriteError —— 「没写成功」必须让调用方知道。
    """
    if not _force:
        bad, err = _config_corrupted()
        if bad:
            raise ConfigCorruptedError(_CORRUPT_REFUSAL.format(err=err, path=CONFIG_PATH))

    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    # 原子写 + 文件锁：先写临时文件再 rename，避免并发写入导致损坏
    tmp_path = CONFIG_PATH + '.tmp'
    lock_path = CONFIG_PATH + '.lock'
    # ⚠️ os.open 不带 mode 时按 umask 建文件（0644 = world-readable）
    #
    # ⚠️ 本线程已持锁时**复用同一个 fd**（2026-11-21 核实补）：
    # update_config 把「读-改-写」整段锁住，写盘走的就是这里。
    # Linux 的 flock 是 OFD 语义 —— 同一 fd 重复加锁立即成功，
    # 不同 fd 加同一把锁则**互相阻塞** ⇒ 这里若再开一个新 fd，
    # 就是自己把自己锁死（update_config 永远等不到 save_config 返回）。
    lock_owned = True
    if _lock_depth() > 0:
        lock_fd = _CONFIG_LOCK_LOCAL.fd
        lock_owned = False
    else:
        try:
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, _CONFIG_FILE_MODE)
        except OSError as e:
            # 连锁文件都建不出来（目录不可写/只读文件系统）⇒ 无法保证互斥。
            # **拒绝写入**：宁可不保存，也不能在无保护的情况下改共享配置。
            print(f"[ERROR] save_config 无法打开配置锁（{type(e).__name__}），"
                  "已中止写入（未做任何修改）", flush=True)
            raise ConfigWriteError('无法获取配置写锁，已中止保存（未做任何修改）')
    try:
        if lock_owned:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        # ── 备份：**在锁内**做（P1-30）────────────────────────────────
        if os.path.exists(CONFIG_PATH):
            # 备份里是**完整配置**（含 DDNS API token、reverse_proxy 凭据），
            # 落盘那一刻就必须是 0640。
            # shutil.copy 会先按 umask 建出文件（默认 0644 = 全设备可读），
            # 拷完才 copystat 改权限 ⇒ 中间有一段谁都能读。
            # 正确做法：先用目标权限把 .backup 建好再往里拷
            # （open 对已存在文件只截断、不改权限 ⇒ 没有窗口）。
            _ensure_file_mode(CONFIG_PATH + '.backup', _CONFIG_FILE_MODE)
            shutil.copy(CONFIG_PATH, CONFIG_PATH + '.backup')
            # shutil.copy 末尾的 copystat 会把**源文件**的权限带过来；
            # 源文件若被手工改宽了，这里再收紧一次。
            try:
                os.chmod(CONFIG_PATH + '.backup', _CONFIG_FILE_MODE)
            except OSError:
                pass

        # 落盘那一刻就是目标权限（见 _ensure_file_mode 的注释）——
        # 旧写法是写完再 chmod，中间有一段谁都能读。
        _ensure_file_mode(tmp_path, _CONFIG_FILE_MODE)
        with open(tmp_path, 'w') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, _CONFIG_FILE_MODE)
        os.replace(tmp_path, CONFIG_PATH)
        _record_config_rev(config)
    finally:
        # 只释放**自己**打开的那把锁：复用的 fd 由外层 update_config 负责。
        if lock_owned:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def _migrate_forward_rules(config):
    """向后兼容：旧格式 tcp_services/udp_services/dsm_ip4 自动迁移为 forward_rules"""
    if "forward_rules" not in config and ("tcp_services" in config or "dsm_ip4" in config):
        config["forward_rules"] = [{
            "tcp_ports": config.get("tcp_services", ""),
            "udp_ports": config.get("udp_services", ""),
            "target_ip": config.get("dsm_ip4", ""),
            "target_ipv6": "",
        }]
        # 迁移后清理旧字段
        for old_key in ("tcp_services", "udp_services", "dsm_ip4"):
            config.pop(old_key, None)
    # 确保 forward_rules 存在且每个规则有 target_ipv6 字段
    if "forward_rules" not in config:
        config["forward_rules"] = []
    # 配置文件被手工改坏时 forward_rules 可能是字符串或含非 dict 元素。
    # 本函数在任何校验之前就会执行，这里不兜住的话 build_rules 会直接抛
    # AttributeError，导致「预览规则 / 应用规则」两个核心接口全部不可用。
    if not isinstance(config["forward_rules"], list):
        print("[WARNING] forward_rules 类型非法，已重置为空列表", flush=True)
        config["forward_rules"] = []
    else:
        cleaned = []
        for rule in config["forward_rules"]:
            if isinstance(rule, dict):
                rule.setdefault("target_ipv6", "")
                cleaned.append(rule)
            else:
                print(f"[WARNING] forward_rules 含非对象元素，已丢弃: {type(rule).__name__}", flush=True)
        config["forward_rules"] = cleaned
    return config


def _ipv6_prefix(addr_with_plen):
    """把 `240e:abcd:ef01:2345::1/64` 这样的地址转成它真正的 /64 前缀。

    为什么不能用 `':'.join(p for p in ip.split(':') if p)[:4]`：
    那种手工切段在「第 4 组为空」时会整体左移。实测（.224）：
        输入 fd12:3456:789a::1/64
        旧算法  fd12:3456:789a:1::/64   ← 第 4 组是空的，被过滤掉了，后面全部前移
        正确    fd12:3456:789a::/64

    而 ULA 的标准写法恰恰就是 `fdXX:XXXX:XXXX::/48`（第 4 组为空），
    也就是**这个分支平时几乎总是算错**，且算错后不报错，只是生成一组
    落在别人地址空间里的 IPv6 规则。

    交给 ipaddress 处理压缩展开，不做字符串手术。格式非法返回 None。
    """
    try:
        import ipaddress
        return str(ipaddress.ip_interface(addr_with_plen).network)
    except (ValueError, TypeError):
        return None


def _auto_detect_network(config=None):
    """自动检测网络段配置。

    接口名必须来自配置，不能写死 br-lan / pppoe-wan：
    实测踩过（2026-10-15）—— 配置里 wan_if=pppoe-wan，而本机出口其实是 eth1
    （uci 压根没有 network.wan 段），于是下面这条探测永远查不到任何地址：

        ip -6 addr show dev pppoe-wan scope global

    返回的 dict 里没有 WAN_PREFIX6，`config_to_variables` 就静默回落到
    DEFAULT_CONFIG 的 `240e:390:4944:b191::/64` —— 那是别人家宽带的前缀。
    IPv6 地址段生成规则全错，而且从检测到下发一路没有任何报错。

    同理 lan_if 写死 br-lan：linux_gateway 部署模式下 LAN 侧根本不是 br-lan，
    ULA 前缀探测同样恒空。

    config 传 None 时不读盘（调用方手里通常已经有 config），直接用默认接口名。
    """
    result = {}
    cfg = config if isinstance(config, dict) else {}
    lan_if = _safe_iface(cfg.get('lan_if'), 'br-lan')
    wan_if = _safe_iface(cfg.get('wan_if'), 'pppoe-wan')
    try:
        uci = parse_uci_config(NETWORK_CONF_PATH)
        ipaddr = uci.get('lan_ipaddr', '')
        netmask = uci.get('lan_netmask', '')
        if ipaddr and netmask:
            import ipaddress
            net = ipaddress.ip_network(f"{ipaddr}/{netmask}", strict=False)
            result['LAN_SUBNET4'] = str(net)
            result['LAN_BROADCAST4'] = str(net.broadcast_address)
    except FileNotFoundError:
        # /etc/config/network 不存在 = 不是 OpenWrt（linux_gateway 部署模式），
        # 属正常情况，不该刷警告。下面还有 `ip addr` 兜底路径。
        pass
    except Exception as e:
        # uci 存在但解析失败：同样不算致命，交给下面的兜底路径。
        print(f'[WARN] 读取 uci 网络段失败: {type(e).__name__}: {e}', flush=True)
    # uci 里没有 network.lan.ipaddr/netmask 时，回落到内核接口地址。
    #
    # 2026-10-15 实测：.224 的 uci 只有 network.lan=interface，没有 ipaddr/
    # netmask，于是这条路径恒空，LAN_SUBNET4 一直用模板默认的 192.168.4.0/24。
    # 那不是「检测失败后安全回落」—— 它把检测结果和默认值混为一谈了：
    # 真实 LAN 是 192.168.100.0/24，模板却拿 192.168.4.0/24 去匹配。
    #
    # 只取第一个 IPv4：多地址 LAN（VLAN/多网段）必须收敛成单值，
    # 否则下游 ip_network 归一化会得到错误的掩码。
    if 'LAN_SUBNET4' not in result:
        try:
            import ipaddress
            res = subprocess.run(['ip', '-4', 'addr', 'show', 'dev', lan_if],
                                 capture_output=True, text=True, timeout=5)
            for line in res.stdout.splitlines():
                f = line.split()
                if len(f) >= 2 and f[0] == 'inet':
                    net = ipaddress.ip_network(f[1], strict=False)
                    result['LAN_SUBNET4'] = str(net)
                    result['LAN_BROADCAST4'] = str(net.broadcast_address)
                    break
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            print(f'[WARN] LAN 网段探测失败（lan_if={lan_if}）: '
                  f'{type(e).__name__}: {e}', flush=True)

    try:
        res = subprocess.run(['ip', '-6', 'addr', 'show', 'dev', lan_if], capture_output=True, text=True, timeout=5)
        for line in res.stdout.splitlines():
            if 'inet6' in line and 'fd' in line:
                addr = line.strip().split()[1]
                _pfx = _ipv6_prefix(addr)
                if _pfx:
                    result['ULA_PREFIX6'] = _pfx
                    break
        res = subprocess.run(['ip', '-6', 'addr', 'show', 'dev', wan_if, 'scope', 'global'], capture_output=True, text=True, timeout=5)
        for line in res.stdout.splitlines():
            if 'inet6' in line:
                addr = line.strip().split()[1]
                _pfx = _ipv6_prefix(addr)
                if _pfx:
                    result['WAN_PREFIX6'] = _pfx
                    break
    except FileNotFoundError:
        # /etc/config/network 不存在 = 不是 OpenWrt（linux_gateway 部署模式），
        # 属正常情况，不该刷警告。
        pass
    except Exception as e:
        # 探测失败必须留痕：这条路径曾经因为接口名写死而恒空，
        # WAN_PREFIX6 于是静默回落到 DEFAULT_CONFIG 里别人家宽带的前缀，
        # IPv6 地址段生成规则全错且一路无报错。
        print(f'[WARN] 自动检测网络段失败（接口名取自配置 '
              f'lan_if={lan_if} wan_if={wan_if}）: {type(e).__name__}: {e}',
              flush=True)
    return result

# ======================= 配置校验 =======================
# 所有会拼进 nft 规则模板的字段都必须先过白名单校验，否则可以注入任意 nft 指令。
# 典型：whitelist_timeout 传 "1s; delete table inet fw4; #" 会被原样拼进规则，
# 且 delete table 是合法 nft 语法，nft -c 语法预检也拦不住。
_RE_IFACE = re.compile(r'^[A-Za-z0-9_.-]{1,32}$')


def _is_port(v):
    # 用字符串判定而不是 isinstance(v, int)：bool 是 int 的子类，
    # isinstance(True, int) 为真且 True == 1，会让 JSON 里的 true
    # 混过端口范围检查；float 同理（443.5 的 str 也不是 digit）。
    # str().isdigit() 两种情况都会挡住。
    s = str(v).strip()
    if not s.isdigit() or len(s) > 5:
        return False
    n = int(s)
    return 1 <= n <= 65535


def _parse_port_strict(v, allow_zero=False):
    """把配置里的端口值解析成 int。非法返回 None（调用方按「没配」处理）。

    为什么不用 str.isdigit()：它对全角数字（'２２'）和上标（'²'）都为真，
    而 int('²') 直接抛 ValueError —— 端口会**原样**进 nft 规则文本，
    解析失败宁可当成没配，也不能让整份规则加载不上去。
    """
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    if not s or not (s.isascii() and s.isdigit()):
        return None
    n = int(s)
    lo = 0 if allow_zero else 1
    return n if lo <= n <= 65535 else None


def _valid_ip(v, version=None):
    """合法 IPv4/IPv6 返回 True（version=4/6 时强制指定版本）

    ⚠️ 必须显式拒绝 IPv6 的 scope-id（`fe80::1%br-lan` 里 `%br-lan` 那截）
    ------------------------------------------------------------------
    为什么不能用「ipaddress 能解析就算合法」：

      Python 3.9+ 的 `ipaddress` **认** scope-id ——
      `IPv6Address('fe80::1%br-lan')` 解析成功，`str()` 还会**原样保留**
      `%br-lan`。⇒ 宽松判定会把它当合法地址放行。

      但 **nft 不认**。scope-id 写进规则集就是非法语法，
      `nft -f` 整份文件加载失败 ⇒ 规则不生效、开机自动加载也失败。
      （Shannon #60 / P2-15：名单条目写 `nft add element` 时未严格解析）

    为什么是**判非法**而不是「把 scope-id 剥掉」：

      scope-id 是**链路本地地址**的接口标识，不是地址本身。
      名单、白名单、信任 IP 全都是**按地址匹配**的，带 scope-id 毫无意义；
      而把 `fe80::1%br-lan` 悄悄改成 `fe80::1` 等于**替用户改了他填的值**，
      且 `fe80::1` 作转发目标本来就是无意义的（`_bad_forward_target` 会拒）。

    ⇒ 一处收紧，覆盖全部下游：`_safe_ip`（trusted_ip6 / router_ip6）、
      `validate_config` 的 trusted/router/forward 目标、名单添加。
    """
    s = str(v).strip()
    # '%' 只可能出现在 IPv6 的 scope-id 后缀里（IPv4 不接受 '%'）
    if '%' in s:
        return False
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return False
    if version == 4:
        return addr.version == 4
    if version == 6:
        return addr.version == 6
    return True


def _bad_forward_target(ip, ip6, cfg):
    """端口转发目标地址的语义校验。返回错误说明字符串；没问题返回 ''。

    「格式合法」不等于「能用」。下面几类地址语法上都是合法 IP，但转发过去
    要么打不通、要么把流量送进一个不该暴露的服务：

      127.0.0.0/8     路由器自身回环 —— 外部来的包 DNAT 到回环后没有对应
                      的监听，等于黑洞；部分内核下会形成重定向环路
      169.254.0.0/16  链路本地 —— 云主机的元数据地址就在这里
                      （169.254.169.254）。把它设成转发目标，等于把云厂商
                      的凭据接口经由本机 NAT 暴露到公网
      0.0.0.0 / ::   未指定
      广播地址        局域网广播，发过去只会打扰全网
      路由器自身地址  DNAT 回自己 → 重定向环路

    注意 IPv4-mapped 的 ::ffff:127.0.0.1 也要一并挡住。
    """
    import ipaddress
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return '不是合法 IP'

    if addr.is_loopback:
        return '指向路由器自身回环，转发过去打不通'
    if addr.is_link_local:
        return ('指向链路本地地址（含 169.254.169.254 云元数据地址），'
                '把它设成转发目标会把该接口经 NAT 暴露到公网')
    if addr.is_unspecified:
        return '未指定地址'
    if addr.version == 4:
        if addr == ipaddress.ip_address('255.255.255.255'):
            return '广播地址不能作为转发目标'
        lan4 = str((cfg or {}).get('lan_subnet4', '') or '').strip()
        bcast4 = str((cfg or {}).get('lan_broadcast4', '') or '').strip()
        if bcast4:
            try:
                if addr == ipaddress.ip_address(bcast4):
                    return '广播地址不能作为转发目标'
            except ValueError:
                pass
        if lan4:
            try:
                if addr in ipaddress.ip_network(lan4, strict=False):
                    pass  # 同网段地址是正常转发目标
            except ValueError:
                pass
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return _bad_forward_target(str(addr.ipv4_mapped), ip6, cfg)

    # 转发目标指向路由器自己 → DNAT 回自身，形成重定向环路
    for key in ('router_ip4', 'router_ip6'):
        r = str((cfg or {}).get(key, '') or '').strip()
        if r and r == str(addr):
            return '指向路由器自身地址，转发会造成重定向环路'
    return ''


def _split_ports(v):
    """把逗号/中文逗号/空格分隔的端口串归一化为 int 列表；非法则抛 ValueError"""
    raw = v if isinstance(v, list) else str(v or '').replace('，', ',').split(',')
    out = []
    for item in raw:
        s = str(item).strip()
        if not s:
            continue
        if not _is_port(s):
            raise ValueError(f'端口非法: {s!r}（只允许 1-65535 的数字）')
        out.append(int(s))
    return out


def _normalize_target_host(host):
    """把目标主机规范化成可比较的形式；不合法时返回 None。

    为什么必须规范化（P2-8）
    -----------------------
    冲突检测（端口转发 vs 已启用的反代）原来做的是**裸字符串比较**：
    "192.168.001.010" ≠ "192.168.1.10"、"[::1]" ≠ "::1"、
    " 192.168.1.10 " ≠ "192.168.1.10" ⇒ **漏报冲突**。

    而漏报的后果不是「少了一条错误提示」，是：用户以为没冲突，
    实际两条规则都生效 ⇒ 形成一条**免登录的公网入口**
    （端口转发走 nftables DNAT，根本不经过 nginx 的认证层）。

    IP 用 ipaddress 规范化（能认出各种等价写法）；主机名统一小写去空白。
    """
    h = str(host or '').strip().lower()
    if not h:
        return None
    # IPv6 带方括号（URL 形式 [::1]:443）
    if h.startswith('[') and ']' in h:
        h = h[1:h.index(']')]
    # IPv4 的**前导零**：Python 的 ipaddress 拒绝它（怕八进制歧义），
    # 但 nft 和很多解析器接受 —— 「192.168.001.010」和「192.168.1.10」
    # 是同一个地址。不归一化 ⇒ 冲突检测把它当成两个不同目标 ⇒ **漏报**（P2-8）。
    if h.count('.') == 3 and all(p.isdigit() for p in h.split('.')):
        h = '.'.join(str(int(p)) for p in h.split('.'))
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    # 主机名：只允许像主机名的字符，否则视为非法
    if any(c in h for c in ' \t\n\r/\\"\'`$;&|<>()*?#'):
        return None
    return h or None


def _rp_forward_conflicts(cfg):
    """端口转发指向「已启用的反代服务」时返回错误列表，否则空。

    为什么必须抽成独立函数
    --------------------
    这条检查以前只写在 validate_config 里，而 validate_config 只有
    /api/config 会调。反代的 POST/PUT/DELETE 走的是另一条路，压根不经过
    validate_config —— 于是「先建端口转发、再建指向同一后端的反代」这个
    顺序就绕过了检查，形成一条免登录的公网入口：端口转发走 nftables DNAT，
    不经过 nginx 的认证层。

    抽出来之后，validate_config 和反代 CRUD 共用同一份判断。两份逻辑迟早
    分叉 —— 反代的 PUT 那次就是这么漏的。

    参数是**完整的候选配置**（含将要落盘的那条规则），返回的是给用户看的
    错误文案列表。
    """
    rp_targets = set()
    rp = cfg.get('reverse_proxy')
    if isinstance(rp, dict) and isinstance(rp.get('rules'), list):
        for r in rp['rules']:
            if not isinstance(r, dict) or not r.get('enabled'):
                continue
            host, _, port = str(r.get('target_address', '')).rpartition(':')
            if not host or not _is_port(port):
                continue
            # 规范化后再比（P2-8）：裸字符串比较会漏报冲突
            key = _normalize_target_host(host)
            if key:
                rp_targets.add((key, int(port)))

    errs = []
    if rp_targets and isinstance(cfg.get('forward_rules'), list):
        for i, r in enumerate(cfg.get('forward_rules') or [], 1):
            if not isinstance(r, dict):
                continue
            tgt = str(r.get('target_ip', '') or '').strip()
            if not tgt:
                continue
            tgt_key = _normalize_target_host(tgt)
            if tgt_key is None:
                continue
            try:
                exposed = {(tgt_key, p) for key in ('tcp_ports', 'udp_ports')
                           for p in _safe_ports(r.get(key, ''))}
            except Exception:
                continue
            for host, port in sorted(exposed & rp_targets):
                errs.append(
                    f'forward_rules[{i}]（端口 {port} → {tgt}）会绕过认证：'
                    f'{tgt}:{port} 已有已启用的反代规则承载该服务，'
                    f'端口转发走 nftables DNAT、不经过 nginx 的认证层，'
                    f'会形成一条免登录的公网入口。建议删掉这条转发，'
                    f'改用反代访问该服务。'
                )

    # luci_enabled：布尔。必须显式挡掉非布尔值 —— 它直接决定要不要动
    # /etc/config/nginx，收到 "false" 这种字符串时 Python 会当真值处理，
    # 结果是用户明明选了关闭却被打开。
    if 'luci_enabled' in cfg:
        lv = cfg.get('luci_enabled')
        if not isinstance(lv, bool):
            errs.append(f'luci_enabled 必须是布尔 true/false，实际收到 '
                        f'{type(lv).__name__}: {lv!r}')

    return errs


def validate_config(cfg):
    """校验配置中所有会进入 nft 规则的字段，返回错误列表（空列表 = 通过）"""
    errs = []

    # ── access_mode ──────────────────────────────────────────────
    # .224 真机实测（2026-10-16 功能面测试）：POST {"access_mode":"knock"}
    # 返回 **200「配置已保存」**，值落盘；模板那行
    #     ACCESS_MODE = cfg if cfg in ("lan","trusted") else "trusted"
    # 于是把 knock 静默变成 trusted —— 内核里 input_lan 变成
    #     tcp dport {22, 5443} accept; meta nfproto ipv4 drop
    # 8443 等所有其它 LAN 服务当场不通，而接口只附了一条 medium 提示。
    #
    # 更糟的是它**绕开了自锁守卫**：_detect_risks 里那条 critical 检查判的是
    # `new_mode == 'trusted'`，而这里 new_mode 是 'knock'，条件不成立，
    # 「切到信任模式后你把自己关在门外」这条警告一次都不会触发。
    #
    # 'knock' 不是随便挑的旧值：setup.sh 的注释里明写它是「一个从未实现的
    # 模式」，当初就是为了不让模板走 trusted 分支才删掉的。API 这条路上
    # 它一直能重新进来。
    _am = cfg.get('access_mode', 'lan')
    if _am not in ('lan', 'trusted'):
        errs.append(f'access_mode 非法: {_am!r}'
                    f'（只允许 lan / trusted；trusted 表示内网默认全丢弃，'
                    f'仅 trusted_ip4 白名单可达）')

    for key in ('wan_if', 'lan_if'):
        v = str(cfg.get(key, '') or '')
        if v and not _RE_IFACE.match(v):
            errs.append(f'{key} 接口名非法: {v!r}（只允许字母数字及 _ . -，最长 32）')

    if 'wan_if_mode' in cfg and cfg.get('wan_if_mode') not in ('auto', 'manual'):
        errs.append('wan_if_mode 只能是 auto 或 manual，实际收到 '
                    f"{cfg.get('wan_if_mode')!r}")

    for key, ver, optional in (('router_ip4', 4, False), ('trusted_ip4', 4, True),
                               ('router_ip6', 6, True), ('trusted_ip6', 6, True)):
        raw = cfg.get(key)        # trusted_ip4/trusted_ip6 历史上有字符串和数组两种写法（setup.sh 写的是数组），
        # 这里必须都接受，否则老装机升级后每次保存配置都会被判 400
        if isinstance(raw, (list, tuple, set)):
            items = [str(x).strip() for x in raw if str(x).strip()]
            if not items and not optional:
                errs.append(f'{key} 不能为空')
            for it in items:
                if not _valid_ip(it, ver):
                    errs.append(f'{key} IPv{ver} 地址非法: {it!r}')
            continue
        v = str(raw or '').strip()
        if not v:
            if not optional:
                errs.append(f'{key} 不能为空')
            continue
        if not _valid_ip(v, ver):
            errs.append(f'{key} IPv{ver} 地址非法: {v!r}')

    # ⚠️ access_mode=trusted 时必须有 trusted_ip4（2026-11-21 核实补）
    #
    # 为什么要这条：模板里 TRUSTED_IP4 为空 ⇒ `__TRUSTED_ACCEPT_BLOCK__`
    # 整块不生成 ⇒ **没有任何来源能免认证访问**（trusted 模式本来就是
    # 「LAN 默认全丢弃」）。也就是说：用户切到 trusted 模式却没填
    # trusted_ip4 ⇒ 他把自己锁在外面，而面板上没有任何提示。
    #
    # lan 模式（默认）不需要它 —— 那条路是「内网默认可达」，不靠信任 IP。
    # 所以 trusted_ip4 现在允许为空，但 trusted 模式下强制非空。
    if cfg.get('access_mode') == 'trusted':
        _t4 = cfg.get('trusted_ip4')
        _t4_items = ([str(x).strip() for x in _t4 if str(x).strip()]
                      if isinstance(_t4, (list, tuple, set))
                      else [str(_t4 or '').strip()])
        if not [x for x in _t4_items if x]:
            errs.append('access_mode=trusted 时必须指定 trusted_ip4'
                        '（否则没有任何来源能免认证访问：模板里的信任放行整块不生成）')

    # 面板来源访问边界。这里**必须**用 ip_network 而不是 _valid_ip：
    # _valid_ip 走 ipaddress.ip_address()，不接受 CIDR，而访问边界要写的
    # 就是网段（192.168.100.0/24）。另外 /0 与 /1 这类超大网段要挡掉 ——
    # 它等价于「不设边界」，写在这里会让配置看起来有防护、实际没有。
    if 'panel_allowed_nets' in cfg:
        _pv = cfg.get('panel_allowed_nets')
        _pitems = ([str(x).strip() for x in _pv] if isinstance(_pv, (list, tuple, set))
                   else [p.strip() for p in str(_pv or '').replace('，', ',').split(',')])
        _pitems = [x for x in _pitems if x]
        if not _pitems and _pv not in (None, [], '', ()):
            errs.append('panel_allowed_nets 解析后为空（分隔符写错了？）')
        for it in _pitems:
            try:
                _n = ipaddress.ip_network(it, strict=False)
            except ValueError:
                errs.append(f'panel_allowed_nets 非法: {it!r}（应为 CIDR 如 192.168.100.0/24，或单个 IP）')
                continue
            if _n.prefixlen <= 1:
                errs.append(f'panel_allowed_nets 网段过大: {it!r}（/{_n.prefixlen} 等于不设边界，'
                            f'至少要 /2；本机 LAN 通常是 /24）')

    for key in ('knock1_port', 'knock2_port', 'knock3_port', 'knock4_port'):
        if key in cfg and not _is_port(cfg[key]):
            errs.append(f'{key} 端口非法: {cfg[key]!r}（只允许 1-65535）')

    # 敲门协议：白名单只有 udp / tcp，大小写不敏感（落盘值由 config_to_variables
    # 规范成小写）。它会被拼进 nft 规则文本（tcp flags & (fin|syn|rst|ack) == syn …），
    # 非法值会让整套规则加载失败 —— 所以这里直接拒绝。
    if 'knock_protocol' in cfg:
        _kp = str(cfg.get('knock_protocol') or '').strip().lower()
        if _kp not in ('udp', 'tcp'):
            errs.append(f"knock_protocol 非法: {cfg.get('knock_protocol')!r}（只允许 udp / tcp）")

    if 'knock_enabled' in cfg and not isinstance(cfg['knock_enabled'], bool):
        errs.append(f"knock_enabled 必须是布尔值，当前为 {cfg['knock_enabled']!r}")

    # 平台标识：只认两个显式值。写成别的东西会让平台判定行为不可预期。
    if 'platform' in cfg:
        _plat = str(cfg.get('platform') or '').strip()
        if _plat not in ('openwrt', 'linux_server'):
            errs.append(f"platform 非法: {_plat!r}（只允许 openwrt / linux_server）")

    # 云服务器 SSH 直放配置。
    # 端口允许空/0（= 不直放），其余必须是 1-65535 —— 它会**原样**进
    # nft 规则文本，非法值会让整套规则加载失败。
    if 'server_ssh_open' in cfg:
        if not isinstance(cfg['server_ssh_open'], bool):
            errs.append(f"server_ssh_open 必须是布尔值，当前为 {cfg['server_ssh_open']!r}")
    if 'server_ssh_port' in cfg:
        _sp = cfg['server_ssh_port']
        if _sp is None or (isinstance(_sp, str) and not _sp.strip()):
            pass                      # 空 = 不直放
        elif _parse_port_strict(_sp, allow_zero=True) is None:
            errs.append(f"server_ssh_port 非法: {_sp!r}（只允许 1-65535 的整数；"
                        f"填 0 或留空表示不直放）")

    # 网段必须是具体网段，不能是 /0 或 /1。
    #
    # 2026-10-07：Shannon 报 critical + 实测确认 —— 之前 _safe_cidr 只校验
    # 「是不是合法 CIDR」，0.0.0.0/0 与 ::/0 都合法，于是：
    #     POST /api/config {"lan_subnet4":"0.0.0.0/0"} → {"success":true,"risks":[]}
    #     → 8.8.8.8 / 1.1.1.1 等公网 IP 全部 /auth/verify → 200 + lan-bypass
    # 也就是说填错一个网段就让整个公网网关对全互联网免认证，保存时连风险
    # 提示都没有。认证服务侧现在也会忽略 /0（纵深防御），但配置入口不该
    # 放行它 —— 早失败、强提示，别把「全员免认证」交给一次手滑。
    #
    # 2026-10-16：上面这段只挡住了 /0，/1 是漏的。同一函数往上 50 行的
    # panel_allowed_nets 用的就是 `prefixlen <= 1`，注释里也写着「/1 等于
    # 不设边界」—— 同一个意图，两个守卫写成了 <= 1 和 == 0。
    # 实测（本地调 validate_config，基线配置干净）：
    #     lan_subnet4=0.0.0.0/0    -> REJECTED
    #     lan_subnet4=0.0.0.0/1    -> ACCEPTED   ← 缺口
    #     panel_allowed_nets=0.0.0.0/1 -> REJECTED
    # 提交 /1 后所有 public=false 的反代 location（生成 allow <cidr>; deny all;
    # 且不调 auth_request）对半个互联网免认证，且 _detect_risks 不会报警
    # ——提交者本人仍在 /1 范围内，自锁检查照样通过。
    for key in ('lan_subnet4', 'lan_subnet6'):
        raw = str(cfg.get(key, '') or '').strip()
        if not raw:
            continue
        # 必须带掩码。
        #
        # 2026-10-15：实测 '192.168.100.0'（无掩码）能被放行，而
        # _safe_cidr 会把它归一化成 192.168.100.0/32 —— 放行范围从
        # 256 个地址悄悄缩成 1 个。后果是网关里 public=false 的反代
        # 对整个 LAN 不可用（只有 .0 自己能连），而保存时没有任何提示。
        # 它不是理论问题：setup.sh 的网段探测曾用 `cut -d/ -f1` 丢掩码，
        # 装出来的配置就是这个形状（见 setup/setup.sh:detect_lan_ipv4）。
        #
        # 为什么不能「无掩码 = 全网段」：同一个 _safe_cidr 对非法输入是
        # 回落 default（网关侧传的是 192.168.0.0/16），那是放大 256 倍，
        # 比缩小更危险。所以这里明确拒绝，让用户自己写清楚。
        if '/' not in raw:
            # 先判合法性：'garbage' 也缺掩码，但说它「缺少掩码」会误导用户
            # 去查掩码格式，而它真正的问题是压根不是 IP。
            try:
                ipaddress.ip_network(raw, strict=False)
            except ValueError:
                errs.append(f'{key} 网段非法: {raw!r}')
                continue
            errs.append(
                f'{key} 缺少掩码: {raw!r}。必须写成 CIDR，'
                f'IPv4 如 192.168.100.0/24、IPv6 如 fd00::/64 —— '
                f'只写地址会被当成单地址，LAN 内其他机器都连不上')
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            errs.append(f'{key} 网段非法: {raw!r}')
            continue
        if net.prefixlen <= 1:
            errs.append(
                f'{key} 不能是 {raw}：/{net.prefixlen} 匹配半个地址空间，'
                f'保存后公网会有大片来源被当成内网而免认证。请填具体网段，'
                f'如 192.168.100.0/24')

    try:
        _split_ports(cfg.get('lan_allowed_ports', ''))
    except ValueError as e:
        errs.append(f'lan_allowed_ports {e}')

    wt = cfg.get('whitelist_timeout')
    # 用 _nonneg_int 判而不是 isdigit()：'²'.isdigit() 为真但 int('²') 会炸，
    # 那样就是「校验放行、生成时 500」（2026-11-21 核实补）。
    if wt is not None and str(wt).strip() != '' and _nonneg_int(wt, -1) < 0:
        errs.append(f'whitelist_timeout 非法: {wt!r}（只允许非负整数秒）')

    mwt = cfg.get('manual_whitelist_timeout')
    if mwt is not None and str(mwt).strip() != '' and _nonneg_int(mwt, -1) < 0:
        errs.append(f'manual_whitelist_timeout 非法: {mwt!r}（只允许非负整数秒）')

    for s in (cfg.get('dns_lan_servers') or []):
        if not _valid_ip(s):
            errs.append(f'dns_lan_servers 含非法 IP: {s!r}')

    dh_mode = cfg.get('dns_hijack_mode')
    if dh_mode is not None and dh_mode not in ('off', 'drop', 'redirect'):
        errs.append(f'dns_hijack_mode 非法: {dh_mode!r}（只允许 off / drop / redirect）')
    dh_target = str(cfg.get('dns_hijack_target') or '').strip()
    if dh_target and not _valid_ip(dh_target, 4):
        errs.append(f'dns_hijack_target 必须是合法 IPv4 地址: {dh_target!r}')

    rules = cfg.get('forward_rules')
    if rules is not None and not isinstance(rules, list):
        errs.append('forward_rules 必须是数组')
    elif isinstance(rules, list):
        for i, r in enumerate(rules, 1):
            if not isinstance(r, dict):
                errs.append(f'forward_rules[{i}] 必须是对象')
                continue
            tgt = str(r.get('target_ip', '') or '').strip()
            if not _valid_ip(tgt):
                errs.append(f'forward_rules[{i}].target_ip 非法: {tgt!r}')
            else:
                why = _bad_forward_target(tgt, r.get('target_ipv6', ''), cfg)
                if why:
                    errs.append(f'forward_rules[{i}].target_ip 不可用: {tgt!r} — {why}')
            tgt6 = str(r.get('target_ipv6', '') or '').strip()
            if tgt6 and not _valid_ip(tgt6, 6):
                errs.append(f'forward_rules[{i}].target_ipv6 非法: {tgt6!r}')
            elif tgt6:
                why = _bad_forward_target(tgt6, tgt6, cfg)
                if why:
                    errs.append(f'forward_rules[{i}].target_ipv6 不可用: {tgt6!r} — {why}')
            for pk in ('tcp_ports', 'udp_ports'):
                if pk in r:
                    try:
                        _split_ports(r[pk])
                    except ValueError as e:
                        errs.append(f'forward_rules[{i}].{pk} {e}')

    rp = cfg.get('reverse_proxy')
    if rp is not None and not isinstance(rp, dict):
        errs.append('reverse_proxy 必须是对象')
    elif isinstance(rp, dict):
        rrs = rp.get('rules')
        if rrs is not None and not isinstance(rrs, list):
            errs.append('reverse_proxy.rules 必须是数组')
        elif isinstance(rrs, list):
            for i, r in enumerate(rrs, 1):
                if not isinstance(r, dict):
                    errs.append(f'reverse_proxy.rules[{i}] 必须是对象')
                    continue
                lp = str(r.get('listen_port', '') or '').strip()
                if lp and not _is_port(lp):
                    errs.append(f'reverse_proxy.rules[{i}].listen_port 非法: {lp!r}')

    # ------------------------------------------------------------------
    # 交叉检查：端口转发是否暴露了「已由反代承载认证」的服务
    #
    # 端口转发走 nftables DNAT（见 build_rules 里的 `dnat to {target_ip}`），
    # 是纯网络层的哑管道，不经过 nginx、不参与 auth_request。
    # 而 DNAT 不改写端口，所以公网端口 P 会落到 (target_ip, P)。
    # 若这个组合正好是某条已启用反代规则的后端地址，那条认证路径就被旁路了：
    # 敲门成功的 IP 可以直接访问该端口，完全不需要登录。
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # 端口转发与反代服务的交叉校验。实现见 _rp_forward_conflicts ——
    # 反代 CRUD 也要用它，所以不能在这里内联一份。
    # ------------------------------------------------------------------
    errs.extend(_rp_forward_conflicts(cfg))

    # ------------------------------------------------------------------
    # v0.8.0：部署模式 + 认证网关配置校验
    # ------------------------------------------------------------------
    mode = str(cfg.get('deploy_mode', 'openwrt') or 'openwrt').strip()
    if mode not in ('openwrt', 'linux_gateway'):
        errs.append(
            f"deploy_mode 非法: {mode!r}（合法值 openwrt | linux_gateway）"
        )

    # SPA 单包授权配置校验（端口不得与面板/网关/认证 API/敲门/SSH/DNS 等冲突）
    if isinstance(cfg.get('spa'), dict):
        try:
            spa_fwknop.validate_spa_config(cfg['spa'], cfg)
        except spa_fwknop.SpaError as e:
            errs.append(f"spa 配置非法: {e}")

    # TOTP 动态端口敲门配置校验
    if isinstance(cfg.get('totp_knock'), dict):
        try:
            totp_knock.validate_totp_knock_config(cfg['totp_knock'], cfg)
        except totp_knock.TotpKnockError as e:
            errs.append(f"totp_knock 配置非法: {e}")

    # WireGuard VPN 配置校验（端口冲突、接口名注入、地址/名称等）
    if isinstance(cfg.get('wg_vpn'), dict):
        try:
            wg_vpn.validate_wg_config(cfg['wg_vpn'], cfg)
        except wg_vpn.WgError as e:
            errs.append(f"wg_vpn 配置非法: {e}")

    # 独立反代配置校验（字段合法性、端口冲突、证书引用）
    try:
        standalone_proxy.validate_standalone_proxy(cfg, https_port=HTTPS_PORT)
    except standalone_proxy.StandaloneProxyError as e:
        errs.append(f"standalone_proxy 配置非法: {e}")

    # ------------------------------------------------------------------
    # 认证网关主域名与「禁止 IP / 未知域名直连」
    #
    # 这两个键与 gateway_enabled 互相独立：即使网关当前没开，也要拦住
    # 非法值 / 与服务域名冲突的值，避免用户先配好开关、之后启用网关时
    # 才在 nginx 里炸出 conflicting server name。
    # ------------------------------------------------------------------
    reject_raw = cfg.get('gateway_reject_direct_ip')
    if 'gateway_reject_direct_ip' in cfg and not isinstance(reject_raw, bool):
        errs.append(
            f"gateway_reject_direct_ip 必须是布尔 true/false，实际收到 "
            f"{type(reject_raw).__name__}: {reject_raw!r}"
        )
    reject_direct_active = reject_raw is True

    gateway_domain_clean = ''
    gateway_domain_valid = True
    if 'gateway_domain' in cfg:
        gd_raw = cfg.get('gateway_domain')
        if not isinstance(gd_raw, str):
            errs.append(
                f"gateway_domain 必须是字符串，实际收到 "
                f"{type(gd_raw).__name__}: {gd_raw!r}"
            )
            gateway_domain_valid = False
        else:
            try:
                gateway_domain_clean = _sanitize_gateway_domain(gd_raw)
            except ValueError as e:
                errs.append(f"gateway_domain 非法: {e}")
                gateway_domain_valid = False

    if gateway_domain_valid and gateway_domain_clean:
        rp_gd = cfg.get('reverse_proxy')
        gd_rules = rp_gd.get('rules') if isinstance(rp_gd, dict) else None
        if isinstance(gd_rules, list):
            for i, r in enumerate(gd_rules, 1):
                if not isinstance(r, dict) or not r.get('enabled'):
                    continue
                other_host = _safe_rp_host(r.get('host', '') or '')
                if other_host and other_host.lower() == gateway_domain_clean.lower():
                    errs.append(
                        f"gateway_domain {gateway_domain_clean!r} 与已启用服务 "
                        f"reverse_proxy.rules[{i}] 的域名 {other_host!r} 冲突："
                        f"网关主域名不能与子服务域名同名，否则 nginx 会出现 "
                        f"conflicting server name 并覆盖该服务入口"
                    )
                    break

    if reject_direct_active and gateway_domain_valid and not gateway_domain_clean:
        errs.append(
            "gateway_reject_direct_ip=True 时必须填写合法的 gateway_domain"
            "（否则开启后 IP 与未知域名都会被拒绝，网关门户无法访问）"
        )

    if cfg.get('gateway_enabled'):
        gw_port = cfg.get('gateway_port', 8443)
        api_port = cfg.get('auth_api_port', 8444)

        if not _is_port(gw_port):
            errs.append(f"gateway_port 非法: {gw_port!r}（需为 1-65535 的整数）")
        if not _is_port(api_port):
            errs.append(f"auth_api_port 非法: {api_port!r}（需为 1-65535 的整数）")

        if _is_port(gw_port) and _is_port(api_port) and int(gw_port) == int(api_port):
            errs.append(
                f"gateway_port 与 auth_api_port 冲突：都是 {gw_port}。"
                f"网关端口是公网入口，认证 API 只监听 127.0.0.1，两者必须不同。"
            )
        if _is_port(gw_port) and int(gw_port) == int(HTTPS_PORT):
            errs.append(
                f"gateway_port 不能是 {HTTPS_PORT} —— 那是面板自己的 HTTPS 端口。"
                f"启用网关后面板仍需在 LAN 上可达，两者端口不能相同。"
            )
        if _is_port(api_port) and int(api_port) == int(HTTPS_PORT):
            # 认证 API 正常只听 127.0.0.1，看着和面板不冲突 —— 但面板
            # **可以**绑在 0.0.0.0（NFTABLES_WEB_BIND 未设时的默认），
            # 而 0.0.0.0:5443 覆盖 127.0.0.1:5443 ⇒ 网关进程 bind 失败，
            # 表现是「面板能开、网关一直起不来」，而且日志里只有一句
            # EADDRINUSE，很难联想到是端口撞了。
            errs.append(
                f"auth_api_port 不能是 {HTTPS_PORT} —— 那是面板自己的 HTTPS 端口。"
                f"面板绑 0.0.0.0 时会覆盖 127.0.0.1，网关就 bind 不上了。"
            )

        for key, lo, hi in (('auth_session_timeout', 60, 86400),
                            ('auth_absolute_timeout', 0, 604800)):
            v = cfg.get(key, 0)
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                errs.append(f'{key} 必须是数字，当前为 {v!r}')
            elif not (lo <= v <= hi):
                errs.append(f'{key} 越界：{v}（合法范围 {lo}-{hi}）')

        abs_to = cfg.get('auth_absolute_timeout', 0)
        sl_to = cfg.get('auth_session_timeout', 1800)
        if (isinstance(abs_to, (int, float)) and isinstance(sl_to, (int, float))
                and 0 < abs_to < sl_to):
            errs.append(
                f"auth_absolute_timeout({abs_to}) 小于 auth_session_timeout({sl_to})，"
                f"绝对上限永远不会生效。请调大前者或调小后者。"
            )

    # ------------------------------------------------------------------
    # v0.8.0：单端口网关的 path 前缀
    #
    # 认证网关把所有服务收敛到一个端口，靠 URL 路径前缀区分，
    # 所以前缀必须唯一、合法、且不与网关自身的内部端点冲突。
    # ------------------------------------------------------------------
    seen_prefixes: dict = {}
    rp_cfg_v = cfg.get('reverse_proxy')
    if isinstance(rp_cfg_v, dict) and isinstance(rp_cfg_v.get('rules'), list):
        for i, r in enumerate(rp_cfg_v['rules'], 1):
            if not isinstance(r, dict):
                continue
            raw_prefix = r.get('path_prefix', '')
            if raw_prefix in (None, ''):
                continue
            norm = _safe_path_prefix(raw_prefix)
            if norm is None:
                errs.append(
                    f'reverse_proxy.rules[{i}].path_prefix 非法: {raw_prefix!r}'
                    f'（需形如 /nas，只允许字母数字和 - _ /，且不能含 ..）'
                )
                continue
            if not r.get('enabled'):
                continue
            if norm in _RESERVED_GATEWAY_PREFIXES:
                errs.append(
                    f'reverse_proxy.rules[{i}].path_prefix {norm!r} 与网关内部端点冲突，'
                    f'请换一个（保留前缀: {", ".join(sorted(_RESERVED_GATEWAY_PREFIXES))}）'
                )
                continue
            if norm in seen_prefixes:
                errs.append(
                    f'reverse_proxy.rules[{i}].path_prefix {norm!r} 与规则 '
                    f'{seen_prefixes[norm]} 重复。网关靠路径区分服务，前缀必须唯一。'
                )
                continue
            seen_prefixes[norm] = i

    return errs


def _safe_ports(v):
    """config_to_variables 用：非法端口直接丢弃，保证生成的规则里只可能出现合法端口号"""
    try:
        return _split_ports(v)
    except ValueError:
        return []


def _safe_port(v, default):
    """单个端口强制转型，非法回落默认值"""
    return int(v) if _is_port(v) else default


def _safe_iface(v, default):
    """接口名强制白名单，非法回落默认值（防 nft 语法注入）"""
    s = str(v or '').strip()
    return s if _RE_IFACE.match(s) else default


def _safe_ip(v, version=None, default="", strict=False):
    """config_to_variables 用：非法 IP 回落到默认值，保证生成的规则里不出现裸字符串。

    接受字符串和数组两种写法（setup.sh 写的是数组）；数组取第一个合法项。

    strict=True（默认 False）时**绝不**回落到 default，非法就返回空串，让这条
    规则干脆不生成。

    为什么要这个开关：default 里写的是硬编码网段上的地址，例如
    TRUSTED_IP4 回落成 192.168.4.229 而模板给信任 IP 放行全部端口全部协议。
    用户把信任 IP 填错或清空，结果不是「少一条白名单」，而是「凭空多出一条
    全端口授权」—— 属于意外授权，且用户完全无感知。授权类字段必须 fail-closed。
    而 ROUTER_IP4 这类路由字段的 default 是「首次部署的合理值」，不是授权，
    保留回落是对的，所以用 strict 区分而不是一刀切。
    """
    fallback = "" if strict else default
    if isinstance(v, (list, tuple, set)):
        for item in v:
            s = str(item).strip()
            if s and _valid_ip(s, version):
                return s
        # 数组里一个合法项都没有：同样不能静默回落成别人的 IP
        return fallback
    s = str(v or '').strip()
    return s if (s and _valid_ip(s, version)) else fallback


def _safe_cidr(v, default=""):
    """网段白名单校验。非法回落 default。

    必须单独一个函数：_safe_ip 只认单个 IP，喂进来 '192.168.100.0/24'
    会被判非法并静默回落 —— 那正好把「仅内网可达」的放行范围悄悄放大。

    ⚠️ 过宽网段（prefixlen <= 1）同样算**非法**（2026-11-21 核实补）
    --------------------------------------------------------------
    这个函数的唯一调用点是生成 nginx 的 `allow <cidr>` 指令 ——
    那是「仅内网可达」服务（public_access=false、**不调 auth_request**）
    的唯一防线。`allow 0.0.0.0/0;` 等于把那些服务直接开放给整个互联网。

    保存路径的 validate_config 已经拒了 prefixlen <= 1，
    restore 路径也补跑了 validate_config（app.py 的 restore_config），
    所以正常路径进不来。但配置文件**可以被手改**，
    而这一层是**执行点**的最后一道闸 —— 与网关侧
    auth_gateway.py 的 is_lan_source() 同口径（那里也是 prefixlen <= 1 一律跳过）。

    回落方向是**收紧**不是放开：宁可放行范围小于预期（LAN-only 服务连不上），
    也不能放行范围大于预期（服务对全网免认证）。
    """
    s = str(v or '').strip()
    if not s:
        return default
    try:
        net = ipaddress.ip_network(s, strict=False)
    except (ValueError, TypeError):
        return default
    if net.prefixlen <= 1:
        print(f'[WARN] 网段 {s!r} 过宽（/{net.prefixlen}），已回落默认网段 {default!r}',
              flush=True)
        return default
    return str(net)


def _nonneg_int(v, default=0):
    """把配置值读成非负整数。非法一律回落 default。

    为什么不能用 str.isdigit()（2026-11-21 核实补）：
    `isdigit()` 对**上标数字**返回 True —— '²'.isdigit() 是 True，
    但 int('²') 抛 ValueError。于是「校验通过、生成阶段炸 500」：
    validate_config 放行了 '²'，生成规则时 int() 抛异常，
    apply 整个 500，boot 恢复退到 lockdown。
    `isascii() and isdigit()` 才是「十进制数字」的准确判据。
    """
    s = str(v if v is not None else '').strip()
    if not s or not s.isascii() or not s.isdigit():
        return default
    try:
        n = int(s)
    except ValueError:
        return default
    return n if n >= 0 else default


def _req_str(data, key):
    """从请求体里取字符串字段。非字符串一律当空串。

    为什么不能直接 `data.get(key, '').strip()`（2026-11-21 核实补）：
    请求体是**客户端可控**的 JSON。`{"ip": 123}` 会让 123.strip() 抛
    AttributeError ⇒ 全局错误处理器回 500，而不是 400。
    客户端传错类型是常事，不该被当成服务器故障。
    """
    v = data.get(key)
    return v.strip() if isinstance(v, str) else ''


# 网关内部端点占用的路径前缀，服务前缀不得与之冲突
_RESERVED_GATEWAY_PREFIXES = frozenset({"/_auth", "/auth"})

_RE_PATH_PREFIX = re.compile(r"^/[A-Za-z0-9][A-Za-z0-9_\-/]*$")


def _safe_path_prefix(v):
    """把 path 前缀规整成规范形式；非法返回 None。

    规则：必须以 / 开头、以 / 结尾或以字母数字结尾；只允许字母数字与 - _ /；
    拒绝 .. 与连续 //（防路径穿越与 nginx location 前缀歧义）。
    末尾斜杠统一去掉（nginx location 匹配时 /nas 与 /nas/ 等价）。
    """
    s = str(v or '').strip()
    if not s:
        return None
    if '..' in s or '//' in s:
        return None
    if not _RE_PATH_PREFIX.match(s):
        return None
    s = s.rstrip('/')
    if not s or s == '/':
        return None
    return s


# ── nginx 指令字面量工具 ─────────────────────────────────────────
#
# 生成期不信任落盘值（与 client_max_body_size 同样的道理）：配置可能被
# 手工改坏。path_prefix 已经过 _safe_path_prefix 净化，字符集是
# [A-Za-z0-9_-/]，但这里**再校验一次**而不是直接拼进正则 ——
# 万一将来 _RE_PATH_PREFIX 放宽了字符集，一个带括号的 path_prefix
# 就能改写整条正则的语义（变成 nginx 指令注入面）。
_RE_NGINX_LITERAL = re.compile(r'^[A-Za-z0-9_\-/]+$')


def _nginx_regex_literal(s):
    """返回可安全拼进 nginx 正则的字面量；不安全时返回 None。

    这些字符在 PCRE 里全是字面量，所以直接拼即可，**不用 re.escape** ——
    Python 3.6 与 3.7+ 对 '/' 的转义行为不同，会让生成的配置逐字不稳定，
    测试写不死。
    """
    if not s or not _RE_NGINX_LITERAL.match(s):
        return None
    return s


def _nginx_dquote(s):
    """把字符串变成 nginx 双引号字符串的内容（转义内部反斜杠与双引号）。

    生成的 sub_filter 一律用双引号包裹，这样两种模式（窄模式的 '...' 与
    "...\"..."）可以统一输出，测试也能逐字写死。
    """
    return str(s).replace('\\', '\\\\').replace('"', '\\"')


# 上游主机名转 nginx 正则字面量时的允许字符集。
# 与 path 前缀不同：主机名里**允许有点**（192.168.100.218 / ght.internal）。
_RE_NGINX_HOST = re.compile(r'^[A-Za-z0-9_.\-]+$')


def _nginx_host_literal(host):
    """把上游主机名转成可安全拼进 nginx 正则的字面量；不安全时返回 None。

    与 _nginx_regex_literal 分开，是因为主机名的字符集不同，而且
    **点必须转义**：192.168.100.218 里的 '.' 若不转义，在 PCRE 里是
    「任意字符」—— 于是 192x168x100x218 这种根本不存在的主机也能匹配，
    匹配面被悄悄放大。转义成 '\\.' 后才是真正的字面量。

    生成期不信任落盘值：字符集之外一律返回 None —— 宁可不生成这条规则，
    也不能生成一条匹配面比预期宽的规则。
    """
    if not isinstance(host, str) or not host:
        return None
    if not _RE_NGINX_HOST.match(host):
        return None
    return host.replace('.', '\\.')


# ── 上游绝对 API 路径前缀（sub_filter 窄模式用）────────────────────────
#
# 这个值最终会变成 nginx 的 `sub_filter` 模式串，是**字面量**替换：
# 只能改「页面里写死的绝对路径」，改不了运行时动态拼出来的 URL。
#
# 所以必须收窄：只允许一段确定的前缀（/api/、/api/v1/），
# 绝不能是能匹配半个页面的宽泛模式 —— 通用规则实测会把页面里
# 普通的路径字符串（"/var/log/syslog" 这种）也一起改掉，直接改坏应用。
#
# 末尾那个 `/?` 是必须的：用户最常填的就是带斜杠的 `/api/`，
# 不允许的话「按提示抄一个 /api/」反而被拒 —— 这是实测踩到的。
#（正则里没有尾斜杠时 '/api/' 直接不匹配，校验会抛 ValueError。）
_RE_API_PATH_PREFIX = re.compile(
    r"^/[A-Za-z0-9][A-Za-z0-9._~-]*(?:/[A-Za-z0-9][A-Za-z0-9._~-]*)*/?$")


def _sanitize_api_path_prefix(value):
    """规整「上游绝对 API 路径前缀」。空字符串 = 不做改写。

    非法值抛 ValueError，由 _validate_rp_service 转成用户可见的报错。
    空值是合法的（表示这条服务不需要改写），不能静默当成非法 ——
    否则「清空这个字段」这个正常操作会报错。

    ⚠️ 错误信息里的原值用 **repr** 而不是直接插值：
    直接插值时，值里的换行会把这条信息拆成多行。而这条信息会被
    回显进**生成的 nginx 注释**里 —— 换行会把注释劈开，
    后半行变成一条 nginx 指令 ⇒ 这就是注入面。
    repr 保证原值里的换行被转义成 \\n，信息恒为单行。
    """
    s = str(value or '').strip()
    if not s:
        return ''
    if '..' in s or '//' in s:
        raise ValueError(
            f"无效的 API 路径前缀: {value!r}（不能含 .. 或 //）")
    if not _RE_API_PATH_PREFIX.match(s):
        raise ValueError(
            f"无效的 API 路径前缀: {value!r}"
            f"（必须形如 /api/ 或 /api/v1/，只允许字母数字与 . _ ~ -）")
    return s.rstrip('/') + '/'


def _detect_target_allowed(host):
    """探测目标是否允许：必须是**内网 IP 字面量**，且落在 LAN 网段内。

    为什么（P2-9）
    -------------
    detect-* 端点按请求里给的 host:port 去抓取 —— 它本质上是一个
    **通用抓取器**。更糟的是它的返回值能区分
    「连不上 / 超时 / 404 / 500」⇒ 攻击者拿它当**端口扫描器**用，
    还能借路由器的身份去够 LAN 里的别的机器（路由器自己就在 LAN 上）。

    三条限制：
      1. host 必须是 **IP 字面量**，不能是主机名
         —— 主机名会走 DNS ⇒ DNS rebinding 能把域名解析到任意地址，
         包括 127.0.0.1 和内网其它机器。
      2. IP 必须落在配置的 LAN 网段内
         —— 够不到 WAN 侧，更够不到公网。
      3. 正常用法（探测 LAN 里的上游应用）完全不受影响 ——
         反代的上游本来就在 LAN 上。
    """
    raw = str(host or '').strip()
    if not raw:
        return False
    # 主机名 / 域名一律拒绝
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    try:
        cfg = load_config()
    except Exception:
        return False
    nets = []
    for src in (cfg.get('lan_subnet4'), _auto_detect_network(cfg).get('LAN_SUBNET4')):
        try:
            if src:
                net = ipaddress.ip_network(str(src), strict=False)
                if net.prefixlen > 1:
                    nets.append(net)
        except ValueError:
            continue
    if not nets:
        # 连 LAN 网段都读不出来 ⇒ 保守拒绝（探测是可选功能，不是必需功能）
        return False
    return any(addr in net for net in nets)


def _detect_upstream_api_prefixes(host, port, protocol='http', timeout=3.0):
    """探测上游应用**自己声明**的路由表，提取 API 路径前缀。

    为什么读 openapi.json 而不是扫描首页 HTML：
    扫 HTML 只能靠猜「哪些绝对路径是 API 前缀」，猜宽了会把页面里
    普通的路径字符串（"/var/log/syslog"）也当成 API 前缀，
    改写规则一宽就把应用改坏。openapi.json 是上游自己声明的路由表，
    读它没有猜测成分 —— FastAPI / Flask / Django-REST 都有。

    返回 (prefixes, error)。prefixes 形如 ['/api/']。
    探测不到就返回空列表 + 原因，不抛异常：上游可能压根没开这个端点。

    ⚠️ 排序：**命中条数多的排前面**（条数相同按名字排，保证同一份 openapi.json
    每次探测结果一致）。自动装配直接取第一个 —— 同一份路由表里可能混着
    /api/ 与 /admin/，覆盖条数多的那个才是这个应用真正的 API 前缀；
    按名字排的话 "/admin/" 会排在 "/api/" 前面（字母序），选它就选错了。
    """
    if not host or not _is_port(port):
        return [], "目标地址不合法"
    proto = 'https' if str(protocol or '').lower() == 'https' else 'http'
    url = f"{proto}://{host}:{port}/openapi.json"
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2 * 1024 * 1024)
    except Exception as e:
        # ⚠️ 错误信息**不能**回显 URL 和异常原文（P2-9）：
        # 能区分「超时 / 拒绝连接 / 404 / 500」的错误信息，就是这个端点
        # 能当**端口扫描器**用的原因。细节只进服务端日志。
        print(f'[WARN] 探测 {url} 失败: {type(e).__name__}: {e}', flush=True)
        return [], "探测失败：目标无响应，或不是提供 openapi.json 的服务"
    try:
        data = json.loads(body.decode('utf-8', 'replace'))
    except Exception as e:
        print(f'[WARN] 解析 {url} 的 openapi.json 失败: {type(e).__name__}', flush=True)
        return [], "探测失败：目标返回的不是合法的 openapi.json"
    if not isinstance(data, dict):
        return [], "openapi.json 不是合法的 JSON 对象"
    paths = data.get('paths')
    if not isinstance(paths, dict):
        return [], "openapi.json 里没有 paths 字段（可能不是 OpenAPI 文档）"
    segs = {}
    for p in paths.keys():
        if not isinstance(p, str) or not p.startswith('/'):
            continue
        parts = [x for x in p.split('/') if x]
        # 只要两段以上才有「第一段是 API 前缀」的意义
        if len(parts) >= 2:
            segs[parts[0]] = segs.get(parts[0], 0) + 1
    if not segs:
        return [], "openapi.json 里没有多段路径，探测不到 API 前缀"
    ordered = sorted(segs.items(), key=lambda kv: (-kv[1], kv[0]))
    return ['/%s/' % s for s, _ in ordered], None


# 协议相对 URL（属性值以 // 开头，如 href="//cdn.example.com/x.css"）。
# 只认这三个属性 —— 宽模式的 sub_filter 也只改这三个，别的属性不会被碰到。
_RE_PROTO_RELATIVE = re.compile(
    r'(?:href|src|action)\s*=\s*["\']//[^"\'\s>]{0,120}')

# 根绝对路径（属性值以单个 / 开头，如 href="/static/app.css"）。
#
# ⚠️ 这几种字面量必须与生成器里 sf_rules 的宽模式条目**一一对应**
#    （app.py 里 `for _attr in ("href","src","action")` 与 `url('/`、`url("/`）——
#    改了那边不改这里，就会「探测说要开、实际没改」或反过来。
#    写成字面量形态（不认 href = "/x" 这种带空格的写法）也是刻意的：
#    nginx 的 sub_filter 是**字面量**匹配，带空格的写法它根本不会改。
_RE_ROOT_ABSOLUTE = re.compile(r'(?:href|src|action)="/|url\(["\']/')


def _detect_upstream_path_shapes(host, port, protocol='http', timeout=3.0,
                                 path='/'):
    """抓一次上游首页，数出两种路径形态。

    返回 (root_abs_count, proto_rel_count, samples, error)：

    - **root_abs_count**：根绝对路径（href="/x" 等）命中数。
      宽模式 sub_filter 会给它们补上路径前缀 ⇒ 不开这个开关，
      样式表/脚本/链接全跑到别的服务去 → 404。
    - **proto_rel_count**：协议相对 URL（href="//cdn/x.css"）命中数。
      宽模式**必然**把它们一起改坏（nginx sub_filter 只支持字面量，
      没法把 // 排除掉）。
    - **samples**：协议相对 URL 的样本（最多 5 个）。
    - **error**：抓取失败的原因。

    为什么合成一次抓取：两个计数都来自**同一份首页正文**，
    分两次抓既慢，又可能拿到两个不同版本（上游正好在改页面时）。

    ⚠️ 这个检测数的是**正文里的字符串**，分不清「真资源引用」与
    「页面里写着给人看的示例」—— 实测面板自己的首页就把
    `href="//cdn.example.com/x.css` 写在说明文字里（文档示例），
    照样被数进去。所以**不能**拿 proto_rel_count>0 当成「绝对不能开」的判据，
    自动装配的判据见 _rp_autofill_path_rewrite。
    """
    if not host or not _is_port(port):
        return 0, 0, [], "目标地址不合法"
    proto = 'https' if str(protocol or '').lower() == 'https' else 'http'
    url = f"{proto}://{host}:{port}{path}"
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={'Accept': 'text/html'})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2 * 1024 * 1024)
    except Exception as e:
        return 0, 0, [], "探测失败：目标无响应，或不是提供首页的服务"
    try:
        text = body.decode('utf-8', 'replace')
    except Exception as e:
        return 0, 0, [], "探测失败：目标返回的内容无法解码"
    root_hits = _RE_ROOT_ABSOLUTE.findall(text)
    hits = _RE_PROTO_RELATIVE.findall(text)
    samples = []
    for h in hits:
        if h not in samples:
            samples.append(h)
        if len(samples) >= 5:
            break
    return len(root_hits), len(hits), samples, None


def _rp_autofill_path_rewrite(clean):
    """新建反代规则时，自动探测上游的路径形态并填好改写开关。

    就地改写 clean['api_path_prefix'] 与 clean['rewrite_root_paths']，
    返回一句人类可读的说明（给前端提示用）。

    为什么不让用户手填这两个字段：填错的后果是「页面能开、数据接口全 404」
    ——症状极具迷惑性，用户会以为是自己部署坏了。系统探得到
    （上游自己声明的路由表 + 首页正文），就没必要让用户猜。

    判定口径：
      · **API 路径前缀**：读上游的 openapi.json，取**命中条数最多**的第一段
        （同一份路由表里可能混着 /api/ 与 /admin/，覆盖条数多的才是真前缀）。
      · **根绝对路径改写**：首页正文里有 href="/x" 这类形态**才**需要开
        （不开 ⇒ 样式表/脚本跑出 location → 404）；
        **有协议相对 URL 时不开** —— 宽模式的 sub_filter 是字面量匹配，
        必然把 href="//cdn/x.css" 一起改坏，nginx 没法排除 //。
        宁可保持原状，也不要为了修一批资源去弄坏另一批。

    探测不出来时**不动**这两个字段（探测失败 ≠ 结论是「不需要」）。

    ⚠️ 只对 **LAN 网段内** 的目标探测：探测本质是「用面板去抓一个 URL」，
       放开就等于把面板变成通用抓取器（P2-9 的同一条边界）。
    """
    addr = str(clean.get('target_address') or '').strip()
    if not addr:
        return ''
    proto = str(clean.get('target_protocol') or 'http').strip().lower()
    if '://' in addr:
        proto, _, addr = addr.partition('://')
        proto = proto.lower()
    host, _, port = addr.rpartition(':')
    host, port = host.strip(), port.strip()
    if proto not in ('http', 'https') or not host or not _is_port(port):
        return ''
    if not _detect_target_allowed(host):
        return '目标不在局域网网段内，已跳过自动检测（路径改写保持原样）'

    notes = []
    # ── API 路径前缀 ──
    prefixes, err = _detect_upstream_api_prefixes(host, port, proto)
    if prefixes:
        try:
            clean['api_path_prefix'] = _sanitize_api_path_prefix(prefixes[0])
            notes.append('API 路径前缀已自动设为 ' + clean['api_path_prefix'])
        except ValueError:
            notes.append('探测到的 API 路径前缀不合法，未采用')
    else:
        notes.append('未探测到上游 API 路径前缀（'
                     + (err or '上游未暴露 openapi.json') + '）')

    # ── 根绝对路径改写 ──
    root_abs, proto_rel, _samples, err2 = _detect_upstream_path_shapes(host, port, proto)
    if err2:
        notes.append('根绝对路径检测失败：' + err2)
    elif root_abs == 0:
        clean['rewrite_root_paths'] = False
        notes.append('上游页面没有根绝对路径，未开启根绝对路径改写')
    elif proto_rel > 0:
        clean['rewrite_root_paths'] = False
        notes.append('上游存在协议相对 URL，开启改写会改坏它们，未开启根绝对路径改写')
    else:
        clean['rewrite_root_paths'] = True
        notes.append('已自动开启根绝对路径改写（检测到 %d 处根绝对路径）' % root_abs)

    return '；'.join(notes)


def _server_ssh_port(config):
    """配置里的服务器 SSH 端口。空 / 0 / 非法 → 0（表示不直放）。"""
    val = (config or {}).get('server_ssh_port', 22)
    if val is None or (isinstance(val, str) and not val.strip()):
        return 0
    return _parse_port_strict(val) or 0


def _server_ssh_rule_block(config):
    """云服务器 SSH 直放规则块。

    server_ssh_open 为假、或端口为空/0/非法 → 不生成（不直接放行）。
    关掉直放后 SSH 只能靠敲门白名单或静态白名单进。
    """
    if not (config or {}).get('server_ssh_open', True):
        return ''
    port = _server_ssh_port(config)
    if not port:
        return ''
    return '        tcp dport %d accept comment "server-ssh"' % port


def config_to_variables(config):
    """将 web 配置转换为模板变量"""
    config = _migrate_forward_rules(config)
    forward_rules = config.get("forward_rules", [])

    # 合并所有规则的端口（用于 WAN 链白名单放行）
    # 全部经过 _safe_ports / _is_port 过滤：非法端口直接丢弃，
    # 保证生成的 nft 规则里只可能出现合法端口号，堵死规则注入
    all_tcp = set()
    all_udp = set()
    for rule in forward_rules:
        if not isinstance(rule, dict):
            continue
        for p in _safe_ports(rule.get("tcp_ports", "")):
            all_tcp.add(p)
        for p in _safe_ports(rule.get("udp_ports", "")):
            all_udp.add(p)

    # 反代公网端口
    # reverse_proxy 被手工改坏时可能是字符串/列表，这里兜住避免 build_rules 崩掉
    rp_cfg = config.get("reverse_proxy")
    if not isinstance(rp_cfg, dict):
        rp_cfg = {}
    rp_rules = rp_cfg.get("rules")
    if not isinstance(rp_rules, list):
        rp_rules = []
    if config.get("gateway_enabled"):
        # 单端口网关模式：所有 public 服务共用 gateway_port 走认证，
        # 所以 WAN 白名单只需要放行这一个端口 —— 公网暴露面从「N 个反代端口」
        # 收敛成 1 个。只有确实存在「已启用 + public_access + 配了 path 前缀」
        # 的服务时才放行，免得开着一个没人用的公网端口。
        if any(r.get("public_access") for r, _p, _pr, _h, _tp, _rh in _gateway_services(config)):
            all_tcp.add(_safe_port(config.get("gateway_port"), 8443))
    else:
        for rule in rp_rules:
            if not isinstance(rule, dict):
                continue
            if rule.get("enabled") and rule.get("public_access"):
                port = str(rule.get("listen_port", ""))
                if _is_port(port):
                    all_tcp.add(int(port))

    # 独立反代：敲门直连模式的监听端口并入 @tcp_services，
    # 敲门成功后 @allowed4 才能访问这些端口。
    for _sp_port in standalone_proxy.knock_tcp_ports(config):
        all_tcp.add(_sp_port)

    # 云服务器：SSH 端口也要进 tcp_services —— 敲门成功后 @allowed4 才能
    # 连上 SSH（server_ssh_open=False 时这是唯一的 SSH 通路）。
    #
    # 注意：只在云服务器模式做 —— OpenWrt 上把 22 塞进 tcp_services 等于让
    # 敲门成功的来源 IP 能从 WAN 口直连路由器 SSH —— 那是行为变更。
    if platform_mode.is_linux_server(config):
        _ssh_port = _server_ssh_port(config)
        if _ssh_port:
            all_tcp.add(_ssh_port)

    # WireGuard：knock_required 模式下 WG 端口并入 @udp_services，
    # 只有先经过 SPA 或端口敲门放行的来源 IP 才能连上 WG 端口。
    wg_vars = wg_vpn.get_render_variables(config)
    _wg_knock_port = wg_vpn.wg_udp_knock_port(config)
    if _wg_knock_port:
        all_udp.add(_wg_knock_port)

    # 生成端口集合定义（直接带 elements；集合里是 int，join 前统一转 str）
    tcp_elems = ", ".join(str(p) for p in sorted(all_tcp)) if all_tcp else ""
    udp_elems = ", ".join(str(p) for p in sorted(all_udp)) if all_udp else ""
    port_sets_block = "    set tcp_services {\n        type inet_service;\n        flags interval;\n"
    if tcp_elems:
        port_sets_block += f"        elements = {{ {tcp_elems} }}\n"
    port_sets_block += "    }\n    set udp_services {\n        type inet_service;\n        flags interval;\n"
    if udp_elems:
        port_sets_block += f"        elements = {{ {udp_elems} }}\n"
    port_sets_block += "    }"

    # 自动检测网络段（接口名取自本份 config，不写死 br-lan / pppoe-wan）
    detected = _auto_detect_network(config)

    # SPA 单包授权配置（非法值由 merge_spa_config 回落默认值）。
    spa_conf = spa_fwknop.merge_spa_config(config)
    totp_conf = totp_knock.merge_totp_knock_config(config)
    _knock_protocol = ("tcp" if str(config.get("knock_protocol", "udp")).strip().lower() == "tcp"
                       else "udp")
    if totp_conf.get("enabled") and totp_conf.get("mode") == "draytek_totp":
        # iOS PortKnock (DrayTek TOTP) 追加的动态端口固定发 TCP 纯 SYN。
        _knock_protocol = "tcp"

    variables = {
        "WAN_IF": f'"{_safe_iface(config.get("wan_if"), "pppoe-wan")}"',
        "LAN_IF": f'"{_safe_iface(config.get("lan_if"), "br-lan")}"',
        "ROUTER_IP4": _safe_ip(config.get("router_ip4", ""), 4, "192.168.4.1"),
        "ROUTER_IP6": _safe_ip(config.get("router_ip6", ""), 6, ""),
        "LAN_SUBNET4": detected.get("LAN_SUBNET4", "192.168.4.0/24"),
        "LAN_BROADCAST4": detected.get("LAN_BROADCAST4", "192.168.4.255"),
        "ULA_PREFIX6": detected.get("ULA_PREFIX6", "fd93:86bb:a142::/60"),
        "WAN_PREFIX6": detected.get("WAN_PREFIX6", "240e:390:4944:b191::/64"),
        "KNOCK1_PORT": str(_safe_port(config.get("knock1_port", 1), 1)),
        "KNOCK2_PORT": str(_safe_port(config.get("knock2_port", 2), 2)),
        "KNOCK3_PORT": str(_safe_port(config.get("knock3_port", 3), 3)),
        "KNOCK4_PORT": str(_safe_port(config.get("knock4_port", 4), 4)),
        # 敲门协议：只有 tcp 会切换规则，其它一律按 udp 处理。
        "KNOCK_PROTOCOL": _knock_protocol,
        # 端口敲门总开关：仅显式 false 时关闭，旧配置/缺省保持开启。
        "KNOCK_ENABLED": "false" if config.get("knock_enabled") is False else "true",
        # SPA 单包授权：渲染层据此在敲门跳转前插一行限速放行规则。
        # 端口非法时给空串 ⇒ 渲染层不注入（fail-closed，不生成坏规则）。
        "SPA_ENABLED": ("true" if spa_conf.get("enabled") else "false"),
        "SPA_PORT": spa_fwknop.spa_port_str(spa_conf.get("port")),
        # WireGuard VPN：渲染层据此注入放行/转发/NAT 规则。
        "WG_ENABLED": wg_vars["WG_ENABLED"],
        "WG_IFACE": wg_vars["WG_IFACE"],
        "WG_PORT": wg_vars["WG_PORT"],
        "WG_SUBNET": wg_vars["WG_SUBNET"],
        "WG_ACCESS_MODE": wg_vars["WG_ACCESS_MODE"],
        "PORT_SETS_BLOCK": port_sets_block,
        "TRUSTED_IP4": _safe_ip(config.get("trusted_ip4", ""), 4, "192.168.4.229", strict=True),
        "TRUSTED_IP6": _safe_ip(config.get("trusted_ip6", ""), 6, "fd93:86bb:a142:0:e9d:92ff:fe87:fd28", strict=True),
        "ACCESS_MODE": config.get("access_mode") if config.get("access_mode") in ("lan", "trusted") else "trusted",
        "CHINA_IP_BLOCK": "true" if config.get("china_ip_block", True) else "false",
        # 决定 forward 链要不要放行普通 LAN→WAN：本机做 DNS 递归解析时只允许
        # 内网访问路由器自己的 DNS（见 template_engine 的 __LAN_WAN_GENERAL__）。
        "DNS_LAN_RESOLVER_ENABLED": ("true" if config.get("dns_lan_resolver_enabled", False)
                                     else "false"),
        # 决定 ruleset 前导块：openwrt 接管整机 / linux_gateway 只重建自有表。
        # 非法值一律按 openwrt 处理 —— 宁可行为等同现状，也不要意外不清表。
        "DEPLOY_MODE": (config.get("deploy_mode")
                        if config.get("deploy_mode") == "linux_gateway"
                        else "openwrt"),
        # 运行平台（openwrt / linux_server）。决定用哪张模板。
        "PLATFORM": platform_mode.get_platform(config),
        # 独立反代 public_direct 端口（逗号分隔）；空串时渲染层不做任何改动。
        "STANDALONE_PUBLIC_TCP_PORTS": ", ".join(
            str(p) for p in standalone_proxy.public_direct_tcp_ports(config)),
    }
    variables.update(totp_knock.get_render_variables(config))
    if config.get("knock_enabled") is False:
        # 关闭端口敲门时，即使 TOTP 配置残留 enabled=true 也不注入动态集合。
        variables["TOTP_KNOCK_ENABLED"] = "false"

    # 服务器 SSH 直放规则（只有云服务器模板里有这个占位符；
    # OpenWrt 模板没有 ⇒ 那边完全不受影响）
    variables["SERVER_SSH_RULE_BLOCK"] = _server_ssh_rule_block(config)

    # LAN 自定义放行端口规则
    lan_ports = _safe_ports(config.get("lan_allowed_ports", ""))
    if lan_ports:
        variables["LAN_ALLOWED_RULES"] = ("        iifname $LAN_IF tcp dport { "
                                          + ", ".join(str(p) for p in lan_ports) + " } accept")
    else:
        variables["LAN_ALLOWED_RULES"] = ""

    # 为每条规则生成转发块
    forward_block = []
    nat_block = []
    forward_log = config.get("forward_log", False)
    for i, rule in enumerate(forward_rules, 1):
        if not isinstance(rule, dict):
            continue
        # target_ip 直接进 ip daddr / dnat to，也进注释行，非法一律回落丢弃整条规则
        target_ip = _safe_ip(rule.get("target_ip", ""), 4, "")
        tcp_ports = _safe_ports(rule.get("tcp_ports", ""))
        udp_ports = _safe_ports(rule.get("udp_ports", ""))
        if not target_ip or not (tcp_ports or udp_ports):
            continue

        tcp_set_str = "{ " + ", ".join(str(p) for p in tcp_ports) + " }" if tcp_ports else ""
        udp_set_str = "{ " + ", ".join(str(p) for p in udp_ports) + " }" if udp_ports else ""

        # 转发链规则
        fwd_lines = [f"# 端口转发规则 {i}: -> {target_ip}"]
        if tcp_ports:
            tcp_log_part = f'log prefix "[I4-ALVN-T-{i}] " ' if forward_log else ''
            fwd_lines.append(
                f"        iifname $WAN_IF meta nfproto ipv4 oifname $LAN_IF \\\n"
                f"            ip saddr @allowed4 ip daddr {target_ip} tcp dport {tcp_set_str} \\\n"
                f"            {tcp_log_part}accept"
            )
        if udp_ports:
            udp_log_part = f'log prefix "[I4-ALVN-U-{i}] " ' if forward_log else ''
            fwd_lines.append(
                f"        iifname $WAN_IF meta nfproto ipv4 oifname $LAN_IF \\\n"
                f"            ip saddr @allowed4 ip daddr {target_ip} udp dport {udp_set_str} \\\n"
                f"            {udp_log_part}accept"
            )
        forward_block.append("\n".join(fwd_lines))

        # NAT 规则
        nat_lines = [f"# NAT 规则 {i}: -> {target_ip}"]
        if tcp_ports:
            nat_lines.append(f"        iifname $WAN_IF tcp dport {tcp_set_str} dnat to {target_ip}")
        if udp_ports:
            nat_lines.append(f"        iifname $WAN_IF udp dport {udp_set_str} dnat to {target_ip}")
        nat_block.append("\n".join(nat_lines))

    variables["FORWARD_RULES_BLOCK"] = "\n\n".join(forward_block)
    variables["NAT_RULES_BLOCK"] = "\n\n".join(nat_block)

    # IPv6 集合定义（每个规则一个独立集合）
    ipv6_sets = []
    for i, rule in enumerate(forward_rules, 1):
        ipv6_sets.append(f"    set nas_ip6_{i} {{\n        type ipv6_addr;\n        flags dynamic;\n    }}")
    variables["IPV6_SETS_BLOCK"] = "\n".join(ipv6_sets)

    # IPv6 转发规则（每个规则独立，指向对应的 @nas_ip6_{i}）
    ipv6_fwd_block = []
    for i, rule in enumerate(forward_rules, 1):
        if not isinstance(rule, dict):
            continue
        tcp_ports = _safe_ports(rule.get("tcp_ports", ""))
        udp_ports = _safe_ports(rule.get("udp_ports", ""))
        if not (tcp_ports or udp_ports):
            continue
        tcp_set_str = "{ " + ", ".join(str(p) for p in tcp_ports) + " }" if tcp_ports else ""
        udp_set_str = "{ " + ", ".join(str(p) for p in udp_ports) + " }" if udp_ports else ""
        log_part = 'log prefix "[I6-ALVN-T-' + str(i) + '] " ' if forward_log else ''

        lines = [f"# IPv6 转发规则 {i}"]
        if tcp_ports:
            lines.append(
                f"        iifname $WAN_IF meta nfproto ipv6 oifname $LAN_IF \\\n"
                f"            ip6 saddr @allowed6 ip6 daddr @nas_ip6_{i} \\\n"
                f"            tcp dport {tcp_set_str} \\\n"
                f"            {log_part}accept"
            )
        if udp_ports:
            log_part_udp = 'log prefix "[I6-ALVN-U-' + str(i) + '] " ' if forward_log else ''
            lines.append(
                f"        iifname $WAN_IF meta nfproto ipv6 oifname $LAN_IF \\\n"
                f"            ip6 saddr @allowed6 ip6 daddr @nas_ip6_{i} \\\n"
                f"            udp dport {udp_set_str} \\\n"
                f"            {log_part_udp}accept"
            )
        ipv6_fwd_block.append("\n".join(lines))
    variables["IPV6_FWD_RULES_BLOCK"] = "\n\n".join(ipv6_fwd_block)

    # IPv6 拒绝规则（每个规则独立）
    ipv6_den_block = []
    for i, rule in enumerate(forward_rules, 1):
        if not isinstance(rule, dict):
            continue
        tcp_ports = _safe_ports(rule.get("tcp_ports", ""))
        udp_ports = _safe_ports(rule.get("udp_ports", ""))
        if not (tcp_ports or udp_ports):
            continue
        tcp_set_str = "{ " + ", ".join(str(p) for p in tcp_ports) + " }" if tcp_ports else ""
        udp_set_str = "{ " + ", ".join(str(p) for p in udp_ports) + " }" if udp_ports else ""
        log_part = 'log prefix "[I6-DEN-T-' + str(i) + '] " ' if forward_log else ''

        lines = []
        if tcp_ports:
            lines.append(f"        iifname $WAN_IF meta nfproto ipv6 oifname $LAN_IF \\\n            ip6 daddr @nas_ip6_{i} tcp dport {tcp_set_str} \\\n            {log_part}drop")
        if udp_ports:
            log_part_udp = 'log prefix "[I6-DEN-U-' + str(i) + '] " ' if forward_log else ''
            lines.append(f"        iifname $WAN_IF meta nfproto ipv6 oifname $LAN_IF \\\n            ip6 daddr @nas_ip6_{i} udp dport {udp_set_str} \\\n            {log_part_udp}drop")
        if lines:
            lines.insert(0, f"# IPv6 拒绝规则 {i}")
            ipv6_den_block.append("\n".join(lines))
    variables["IPV6_DEN_RULES_BLOCK"] = "\n\n".join(ipv6_den_block)

    # IPv6 LAN→WAN DNS 转发规则（仅在 ROUTER_IP6 有值时生成，否则 nft 会因 set 包含空字符串报错）
    #
    # ⚠️ router_ip6 会**原样**进 nftables 的 `ip6 daddr { … }` 集合 ——
    # 不校验就是**规则注入**（P2-6）：配置里写
    #     ::1, }; delete table inet fw4; #
    # 就能把任意 nft 指令插进规则集。
    #
    # 为什么这里要自己再过一遍 _safe_ip：`build_rules` 可能被直接调用
    # （不经过 validate_config），而 validate_config 那一层的校验
    # 只保证「从面板存进去的」是合法的 —— 配置文件可以被手工改坏。
    router_ip6 = _safe_ip(config.get("router_ip6"), 6, "")
    if router_ip6:
        # ⚠️ 只放行路由器自己（2026-11-23 改）：原来还写死了两个公共 IPv6 DNS
        #    （2400:3200::1 阿里、2400:3200:baba::1 DNSPod），而它们排在下面
        #    IPv4 那条 `ip daddr != $ROUTER_IP4 drop` **之前**被单独 accept ——
        #    递归解析模式宣称「LAN 只能走本机，防止绕过本机解析与日志」，
        #    实际却仍能被绕到公共 DNS ⇒ 开关形同虚设。
        #    与模板里那两条 IPv4 的改动是同一件事的两面。
        variables["IPV6_LAN_WAN_DNS_BLOCK"] = (
            f"        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv6 udp dport 53 ip6 daddr {{ {router_ip6} }} accept\n"
            f"        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv6 tcp dport 53 ip6 daddr {{ {router_ip6} }} accept"
        )
    else:
        variables["IPV6_LAN_WAN_DNS_BLOCK"] = ""

    # DNS 局域网解析规则（允许 LAN 客户端通过路由器查询内网 DNS 服务器）
    if config.get("dns_lan_resolver_enabled", False):
        dns_lan_servers = config.get("dns_lan_servers") or []
        if isinstance(dns_lan_servers, str):
            dns_lan_servers = [s.strip() for s in dns_lan_servers.split(",") if s.strip()]
        log_part = 'log prefix "[DNS-LAN] " ' if config.get("dns_lan_log", False) else ''

        rules = []
        for srv in dns_lan_servers:
            # srv 直接进 ip daddr 和 comment 字符串，非法 IP 必须丢弃
            if not _valid_ip(srv, 4):
                continue
            rules.append(
                f"        iifname $LAN_IF oifname $LAN_IF ip daddr {srv} udp dport 53 \\\n"
                f"            {log_part}accept comment \"DNS-LAN-to-{srv}\""
            )
            rules.append(
                f"        iifname $LAN_IF oifname $LAN_IF ip daddr {srv} tcp dport 53 \\\n"
                f"            {log_part}accept comment \"DNS-LAN-to-{srv}\""
            )
        variables["DNS_LAN_BLOCK"] = "\n\n".join(rules)
    else:
        variables["DNS_LAN_BLOCK"] = ""

    # DNS 防绕过 / 透明劫持规则（off / drop / redirect）
    hijack_mode = config.get("dns_hijack_mode", "off")
    hijack_target = _safe_ip(config.get("dns_hijack_target"), 4, "")
    hijack_fwd_lines = []
    hijack_nat_lines = []
    if hijack_mode == "drop":
        hijack_fwd_lines.append("        # DNS 防绕过（拦截模式）：禁止 LAN 直连外部 53 端口")
        hijack_fwd_lines.append(
            "        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv4 udp dport 53 "
            "ip daddr != $ROUTER_IP4 drop comment \"DNS-HIJACK-DROP-UDP4\""
        )
        hijack_fwd_lines.append(
            "        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv4 tcp dport 53 "
            "ip daddr != $ROUTER_IP4 drop comment \"DNS-HIJACK-DROP-TCP4\""
        )
        if router_ip6:
            hijack_fwd_lines.append(
                f"        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv6 udp dport 53 "
                f"ip6 daddr != {router_ip6} drop comment \"DNS-HIJACK-DROP-UDP6\""
            )
            hijack_fwd_lines.append(
                f"        iifname $LAN_IF oifname $WAN_IF meta nfproto ipv6 tcp dport 53 "
                f"ip6 daddr != {router_ip6} drop comment \"DNS-HIJACK-DROP-TCP6\""
            )
    elif hijack_mode == "redirect":
        router_ip4_val = variables.get("ROUTER_IP4", "")
        if hijack_target and hijack_target != router_ip4_val:
            # 劫持到指定内网 DNS（如 AdGuardHome）：必须排除 ip saddr != target 防死循环
            hijack_nat_lines.append(
                f"        # DNS 透明劫持 → 内网 DNS {hijack_target}（排除源地址自身防回环）"
            )
            hijack_nat_lines.append(
                f"        iifname $LAN_IF ip saddr != {hijack_target} ip daddr != {hijack_target} "
                f"udp dport 53 dnat to {hijack_target}:53 comment \"DNS-HIJACK-DNAT-UDP\""
            )
            hijack_nat_lines.append(
                f"        iifname $LAN_IF ip saddr != {hijack_target} ip daddr != {hijack_target} "
                f"tcp dport 53 dnat to {hijack_target}:53 comment \"DNS-HIJACK-DNAT-TCP\""
            )
            hijack_fwd_lines.append(
                f"        # DNS 透明劫持放行：LAN → 内网目标 DNS {hijack_target}"
            )
            hijack_fwd_lines.append(
                f"        iifname $LAN_IF oifname $LAN_IF ip daddr {hijack_target} udp dport 53 "
                f"accept comment \"DNS-HIJACK-FWD-UDP\""
            )
            hijack_fwd_lines.append(
                f"        iifname $LAN_IF oifname $LAN_IF ip daddr {hijack_target} tcp dport 53 "
                f"accept comment \"DNS-HIJACK-FWD-TCP\""
            )
        else:
            # 劫持到路由器自身 dnsmasq
            hijack_nat_lines.append("        # DNS 透明劫持 → 路由器自身 DNS")
            hijack_nat_lines.append(
                "        iifname $LAN_IF ip daddr != $ROUTER_IP4 udp dport 53 "
                "dnat to $ROUTER_IP4:53 comment \"DNS-HIJACK-DNAT-UDP\""
            )
            hijack_nat_lines.append(
                "        iifname $LAN_IF ip daddr != $ROUTER_IP4 tcp dport 53 "
                "dnat to $ROUTER_IP4:53 comment \"DNS-HIJACK-DNAT-TCP\""
            )
    variables["DNS_HIJACK_FWD_BLOCK"] = "\n".join(hijack_fwd_lines)
    variables["DNS_HIJACK_NAT_BLOCK"] = "\n".join(hijack_nat_lines)

    return variables


def config_to_log_switches(config):
    """从配置中提取日志开关"""
    return {
        "foreign_scan_log": config.get("foreign_scan_log", False),
        "ipv6_wan_lan_log": config.get("ipv6_wan_lan_log", False),
        "wan_drop_log": config.get("wan_drop_log", False),
        "lan_drop_log": config.get("lan_drop_log", False),
        "forward_log": config.get("forward_log", False),
        "whitelist_access_log": config.get("whitelist_access_log", True),
    }


# === API 端点 ===

@app.route('/')
def serve_index():
    return send_from_directory('../frontend', 'index.html')


# 前端静态资源的扩展名白名单（P2-21）。
#
# 为什么需要它：面板的 web 根目录（frontend/）在开发机上可能躺着完整的
# 旧版管理 SPA 副本 —— 仓库里就有一个 frontend/index.html.bak（107KB，
# 8 月的旧版）。这类文件一旦能被静态路由取到，就等于把**一整套管理界面**
# （含全部功能入口、旧版前端逻辑）公开挂出去：攻击者拿到的不只是几个静态
# 资源，而是一份可以直接照抄的「面板长什么样、能干什么」的地图。
#
# deploy.sh 已经在**部署侧**清了这件事（只发布 git 跟踪的文件，并做差集
# 清理），但**代码侧**没有设防：
#   - 从源码直接跑起来（开发机、排障、临时起一个实例）时，.bak 仍在目录里；
#   - 路由原本只挡了 '..' 和前导 '/'，'.bak' '.py' '.json' '.sh' 一律放行；
#   - 面板是 Flask 直连 5443 提供静态文件的（不经过 nginx），所以 nginx
#     侧没有第二道关，这里就是**唯一**的一道关。
#
# 用白名单而不是黑名单：白名单是「只放行前端真正需要的资源类型」，以后
# 目录里再出现 .bak / .env / .py 一类的文件，不需要记得回来补黑名单。
# 顺带挡掉隐藏文件（.env / .gitignore / .htaccess）。
#
# ⚠️ 与 before_request 的放行名单必须一致 —— 两处漂移会出两种故障：
#   - before_request 放行、这里拒绝 → **正常资源变 403，页面直接白屏**；
#   - 这里放行、before_request 拦截 → 未认证连前端资源都拿不到，登录页打不开。
# 所以这里**从 _STATIC_EXTENSIONS 派生**，不另抄一份。
# 额外的 html/txt/otf/eot/webp 只在**已认证**后可达（before_request 不放行
# 它们），不会扩大未认证的暴露面。
_STATIC_ALLOWED_EXT = {'.' + e for e in _STATIC_EXTENSIONS} | {
    '.html', '.txt', '.otf', '.eot', '.webp',
}

# 共享静态文件白名单（2026-11-04）
#
# 这些文件**不在** frontend/ 里，而是与门户共用 backend/static/ 下的一份源码。
# 面板的静态服务在 frontend/ 找不到时会回退到这里取 —— 但**只取白名单里的**。
#
# ⚠️ 为什么必须白名单而不是整个目录：
#   backend/static/ 里还有门户页本身（portal.html / login.html / portal.js），
#   整个目录开放等于让面板顺带把门户页面也提供出去。
SHARED_STATIC_FILES = frozenset({
    'pixelfield.js',
})


def _static_path_allowed(filename):
    """静态路由的放行判定：路径不能穿越，扩展名必须在白名单里。

    路径穿越的各种写法都要挡：..、前导 /、Windows 反斜杠、空路径段。
    send_from_directory 自己也会挡一层，但那是**兜底**，不能当唯一防线 ——
    那层挡的是「能不能跳出目录」，挡不住「目录里的文件该不该给」。
    """
    if not filename or filename.startswith('/'):
        return False
    parts = filename.replace('\\', '/').split('/')
    if any(p in ('..', '') for p in parts):
        return False
    # 隐藏文件（.env / .gitignore）一律不放行
    if any(p.startswith('.') for p in parts):
        return False
    ext = os.path.splitext(parts[-1])[1].lower()
    return ext in _STATIC_ALLOWED_EXT


@app.route('/<path:filename>')
def serve_static(filename):
    # /api/ 前缀是 API 命名空间，不是静态资源。未知 API 路径保持 404 语义
    # （前端据此区分「接口不存在」和「资源被禁」），不混进静态资源的 403。
    # 注意这条分支本身也在挡穿越：'api/../backend/app.py' 走到这里就是 404，
    # 不会落到下面的静态判定。
    if filename.startswith('api/'):
        return jsonify({"error": "not found"}), 404
    if not _static_path_allowed(filename):
        return jsonify({"error": "forbidden"}), 403
    # ── 共享资源回退（2026-11-04）─────────────────────────────
    # 像素场引擎 backend/static/pixelfield.js 是**门户与面板共用**的一份源码。
    #
    # ⚠️ 为什么不在 frontend/ 里放一份拷贝：
    #   引擎 2700+ 行 / 146KB。两份拷贝必然漂移 —— 改了一边忘了另一边，
    #   门户和面板的背景会越走越远，**而且页面上完全看不出来**
    #   （两套画面都"正常"，只是不一样了）。
    #   ⇒ 面板的静态服务回退到 backend/static/ 取同一份源码。
    #
    # ⚠️ 回退**只放行白名单里的文件**：backend/static/ 里还有门户页
    #   （portal.html / login.html / portal.js …），把整个目录暴露给面板
    #   等于让面板顺带提供门户页面 —— 不需要，且没必要。
    if filename in SHARED_STATIC_FILES:
        return send_from_directory('static', filename)
    return send_from_directory('../frontend', filename)


@app.route('/api/config', methods=['GET'])
def get_config():
    """获取当前配置"""
    config = load_config()
    # 这三个只读视图的作用只有一个：让界面能显示「配置说一套、系统实际做另一套」。
    #
    # 全部包在 try 里 —— /api/config 是面板的主数据源，它为了三个锦上添花的
    # 字段整个挂掉是不可接受的。读不到就给 None/空列表，界面少一条提示而已。
    try:
        luci_actual = _luci_actual_state()
    except Exception as e:
        luci_actual = None
        print(f'[WARN] 读 LuCI 实际状态失败: {type(e).__name__}: {e}', flush=True)
    try:
        luci_ports = sorted(_luci_ports_listening())
    except Exception as e:
        luci_ports = []
        print(f'[WARN] 读 LuCI 监听端口失败: {type(e).__name__}: {e}', flush=True)
    try:
        gw_actual = _gateway_actual_state(config)
    except Exception as e:
        gw_actual = None
        print(f'[WARN] 读网关实际状态失败: {type(e).__name__}: {e}', flush=True)
    return jsonify(dict(config,
                       success=True,
                       luci_actual=luci_actual,
                       luci_ports_listening=luci_ports,
                       gateway_actual=gw_actual,
                       # 版本号：前端保存时必须带回来，服务端据此判断
                       # 「这份快照是不是已经过期了」（见 _config_rev）
                       config_rev=_config_rev(config)))


# ── 客户端真实 IP ────────────────────────────────────────────
#
# 为什么需要这个函数（2026-11-04，开防火墙控制入口时踩出来的）：
#   面板被认证网关（nginx）反代时（/fw/ 入口），Flask 看到的
#   request.remote_addr 是 **nginx 的回环地址 127.0.0.1**，
#   不是来访者的真实地址。
#   ⇒ 面板自己的「来源网段白名单」判定会被**整个绕过**：
#     任何能走到网关的人，在面板看来都像「本机」。
#     网关侧那条 `allow <lan_cidr>; deny all` 是第一道防线，
#     但面板自己也应该认得真实来源 —— 两道防线都得在。
#
# 修法：反代时 nginx 会带 X-Real-IP（网关配置里就是这么设的）。
#   只有当对端**本身就是回环**时才采信这个头 ——
#   局域网里任何机器直连面板时 remote_addr 是它自己的 IP（不是回环），
#   伪造 X-Real-IP 不起作用。
#
# ⚠️ 唯一能伪造的是「面板所在机器上的本地进程」——
#    那本来就有本机权限，不构成越权面。
# ⚠️ 只认 X-Real-IP，不认 X-Forwarded-For：后者是**逐跳追加**的，
#    链路上多一层代理时「最左边那个」到底是谁并不确定。
#    认证网关只设 X-Real-IP，一个头就够。
_LOOPBACK_V4 = ('127.0.0.1', '::1', '::ffff:127.0.0.1')


def _client_ip():
    """本次请求的**真实**客户端 IP。

    直连面板 ⇒ request.remote_addr（内核给的，不可伪造）。
    经本机网关反代 ⇒ X-Real-IP 里的真实地址（只在对端是回环时才采信）。
    """
    remote = (request.remote_addr or '').strip()
    if remote in _LOOPBACK_V4 or remote.startswith('127.'):
        fwd = (request.headers.get('X-Real-IP') or '').strip()
        if fwd:
            return fwd
    return remote


def _client_is_lan(client_ip):
    """判断请求方是否来自内网（依据 config 里的 lan_subnet4，其次用自动检测结果）"""
    if not client_ip or ':' in client_ip:
        return False
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    candidates = []
    cfg = load_config()
    for src in (cfg.get('lan_subnet4'), _auto_detect_network(cfg).get('LAN_SUBNET4')):
        try:
            if src:
                net = ipaddress.ip_network(str(src), strict=False)
                # /1 及更大的网段等于「半个互联网」—— 面板侧的配置校验
                # （validate_config 里 lan_subnet4 / panel_allowed_nets）
                # 已经拒绝这种值，但**自动检测**出来的网段不经过那道校验。
                # 这里放行 ⇒ /api/knock-info 的 LAN 判断形同虚设，
                # 敲门端口序列（它就是密钥）从公网可读。
                # 与网关侧的口径一致（auth_gateway.py 里 prefixlen <= 1 同样拒绝）。
                if net.prefixlen <= 1:
                    continue
                candidates.append(net)
        except ValueError:
            continue
    return any(addr in net for net in candidates)


@app.route('/api/knock-info', methods=['GET'])
def get_knock_info():
    """供 LAN 内客户端（knock-lan.sh / Termux 脚本）读取敲门端口。

    为什么需要这个端点：
    - 原脚本用 `GET /api/config` 拉配置，但该端点在全局鉴权后面，未登录必返 401，
      该功能实际上从来没工作过；
    - 而且 /api/config 会泄露整个防火墙配置，绝不能匿名开放。

    安全约束：
    - 只允许来自内网的请求，公网调用一律 403；
    - 只返回 4 个敲门端口，不返回任何其他配置。
      敲门端口序列就是「密钥」，一旦从公网可读，端口敲门就失去意义，
      所以 WAN 场景必须由用户在 LAN 上查看后手工填进客户端脚本。
    """
    client_ip = _client_ip()
    if not _client_is_lan(client_ip):
        return jsonify({
            'success': False,
            'code': 'LAN_ONLY',
            'message': '该端点仅允许内网访问。公网场景请在局域网内查看端口后手工配置客户端。',
        }), 403
    cfg = load_config()
    ports = [int(_safe_port(cfg.get(f'knock{i}_port', i), i)) for i in (1, 2, 3, 4)]
    return jsonify({
        'success': True,
        'data': {
            'knock_ports': ports,
            'knock_ports_str': ",".join(str(p) for p in ports),
            # 客户端要知道用 UDP 还是 TCP 敲门，否则发了包对方也不认。
            'knock_protocol': ('tcp' if str(cfg.get('knock_protocol', 'udp')).strip().lower() == 'tcp'
                               else 'udp'),
            'router_ip4': _safe_ip(cfg.get('router_ip4', ''), 4, ""),
        },
    })


@app.route('/api/config', methods=['POST'])
def post_config():
    """保存配置（不应用）。

    风险拦截（与 /api/rules/preview-changes 共用 _detect_risks）：
    - critical 级风险（如请求者把自己从 trusted_ip4 中移除）必须显式 confirm=true 才保存
    - 其他级别风险不阻止保存，但通过 risks 字段告知前端展示警告
    - 前端正常流程：preview-changes → 弹窗确认 → confirmSaveConfig() 传 confirm:true
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    incoming = {k: v for k, v in data.items() if k != 'confirm'}  # confirm 不入配置

    # ── 版本闸：整份覆盖之前，先确认这份快照不是过期的 ─────────────────
    # 前端回传的是「页面打开那一刻」的整份配置。这期间配置如果被改过
    # （另一台设备、另一个标签页、或者反代页的写操作），
    # 这次保存会把那些改动静默覆盖掉 —— 2026-10-21 .1 事故就是这么发生的。
    # 前端把 GET /api/config 拿到的 config_rev 带回来，对不上就拒收。
    #
    # ⚠️ 2026-11-05（用户拍板 P1-24）：**强制要求**带 config_rev。
    #   原来这里对「没带 config_rev」的调用是放行的（为了兼容
    #   第三方脚本 / curl / 旧版前端），理由是「主防线是下面
    #   无条件剔除 reverse_proxy，版本闸只是纵深防御」。
    #   ⇒ 但那恰恰是危险的方向：**不带版本号的调用正是最可能
    #     用旧快照覆盖新配置的那一类**（脚本往往拿一份手抄的配置）。
    #     纵深防御在这里就是主防线 —— 不带版本号 = 说不清自己基于
    #     哪一份快照 ⇒ 拒收，让调用方先去 GET 一次。
    #
    # 拒收用 **409**（与 CONFIG_STALE 同码）：
    #   语义是「你这份快照对不上 / 缺版本号，重新拉一份再来」。
    #   409 而不是 400 —— 因为这不是「请求格式错了」，
    #   而是「内容过期了」，重试就能解决。
    sent_rev = str(data.get('config_rev') or '').strip()
    incoming.pop('config_rev', None)     # 版本号不是配置字段，绝不能落盘

    requester_ip = _client_ip()
    # ⚠️ 下面这整段搬进 update_config 的 mutator（2026-11-21 核实补）
    #
    # 为什么：原来是「锁外读 old_cfg → 比版本 → 剔除 → 合并 → 校验 → 锁内写」。
    # 两个并发请求拿着**同一个** config_rev 进来时，两边都能通过开头的比对，
    # 然后各自 save_config ⇒ 后写的覆盖先写的，而**两边都报 success**。
    #
    # 版本闸必须与写入在**同一个临界区**里才有意义：
    # 比对用的配置和落盘用的必须是同一份，且期间没人能改。
    old_cfg = None
    # 这几个都要带出 mutator：后面的 LuCI 回滚段与成功应答都要用它们。
    # （剔除动作在锁内做，但「剔了哪些」必须回给前端告知。）
    risks = []
    ignored = []
    readonly_hits = []
    rp_hits = []
    standalone_hits = []
    spa_hits = []
    wg_hits = []
    knock_notify_hits = []

    def _mutate(cfg):
        nonlocal old_cfg, risks, ignored, readonly_hits, rp_hits, standalone_hits
        nonlocal spa_hits, wg_hits, knock_notify_hits
        old_cfg = cfg
        cur_rev = _config_rev(cfg)
        # ── 版本闸：两个分支都在**锁内**（2026-11-21 核实补）────────────
        #
        # 为什么整个版本闸都在锁里：比对用的配置和落盘用的必须是**同一份**，
        # 且期间没人能改。原来是「锁外读 old_cfg → 比版本 → 锁内写」，
        # 两个并发请求拿着同一个 config_rev 进来时两边都能通过比对，
        # 各自 save_config ⇒ 后写的覆盖先写的，而**两边都报 success**。
        #
        # 报错时回的 config_rev 也必须是锁内这份 cur_rev —— 锁外另读一份
        # 的话，回给调用方的版本号可能已经是旧的，它拿着去重试还是会撞闸。
        if not sent_rev:
            raise _ConfigRejected(
                'CONFIG_REV_REQUIRED',
                '本次保存缺少配置版本号（config_rev），已拒绝。'
                '请先 GET /api/config 取一份最新快照，'
                '带上 config_rev 再提交。',
                409, {'data': {'config_rev': cur_rev}})
        if sent_rev != cur_rev:
            raise _ConfigRejected(
                'CONFIG_STALE',
                '配置在你打开页面之后被改过，本次保存会覆盖掉那些改动，'
                '已拒绝。请刷新页面后重新编辑。',
                409, {'data': {'config_rev': cur_rev}})
        # 只读键：GET 为了让前端能显示「实际状态」会多给几个字段，而前端是把
        # 整个 config 对象原样回传的。这些键不是配置，绝不能落盘。
        readonly_hits = sorted(k for k in incoming if k in READONLY_CONFIG_KEYS)
        for k in READONLY_CONFIG_KEYS:
            incoming.pop(k, None)

        # 反代配置块有独立写路径（/api/reverse-proxy/*），一律不收。
        #
        # 2026-10-21 .1 事故根因：前端那份 reverse_proxy 是**页面加载时的旧快照**，
        # 而 new_cfg.update(incoming) 是整份覆盖 ⇒ 磁盘上刚建好的规则和证书
        # 被旧快照静默清空（2 条规则 + 1 张阿里云证书 → 0 + 0）。
        # 详见 RP_OWNED_CONFIG_KEYS 的注释。
        rp_hits = sorted(k for k in incoming if k in RP_OWNED_CONFIG_KEYS)
        for k in RP_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if rp_hits:
            print(f'[WARN] /api/config 忽略了反代专属字段 {rp_hits}'
                  f'（只能由 /api/reverse-proxy/* 修改）', flush=True)

        # 独立反代配置块同理：只认 /api/standalone-proxy/*。
        standalone_hits = sorted(k for k in incoming
                                 if k in STANDALONE_PROXY_OWNED_CONFIG_KEYS)
        for k in STANDALONE_PROXY_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if standalone_hits:
            print(f'[WARN] /api/config 忽略了独立反代字段 {standalone_hits}'
                  f'（只能由 /api/standalone-proxy/* 修改）', flush=True)

        # TOTP 动态端口敲门配置块同理：只认 /api/totp-knock/*。
        totp_hits = sorted(k for k in incoming
                           if k in TOTP_KNOCK_OWNED_CONFIG_KEYS)
        for k in TOTP_KNOCK_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if totp_hits:
            print(f'[WARN] /api/config 忽略了 TOTP 敲门字段 {totp_hits}'
                  f'（只能由 /api/totp-knock/* 修改）', flush=True)

        # SPA / WireGuard / 敲门通知各自有独立写接口，主配置旧快照一律不收。
        spa_hits = sorted(k for k in incoming if k in SPA_OWNED_CONFIG_KEYS)
        for k in SPA_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if spa_hits:
            print(f'[WARN] /api/config 忽略了 SPA 字段 {spa_hits}'
                  f'（只能由 /api/spa/* 修改）', flush=True)

        wg_hits = sorted(k for k in incoming if k in WG_OWNED_CONFIG_KEYS)
        for k in WG_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if wg_hits:
            print(f'[WARN] /api/config 忽略了 WireGuard 字段 {wg_hits}'
                  f'（只能由 /api/wg/* 修改）', flush=True)

        knock_notify_hits = sorted(
            k for k in incoming if k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS)
        for k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if knock_notify_hits:
            print(f'[WARN] /api/config 忽略了敲门通知字段 {knock_notify_hits}'
                  f'（只能由 /api/knock-notify/* 修改）', flush=True)

        # 网关配置块不归这个端点管，原样剔除。
        #
        # 这个接口只落盘、不下发 nginx。留着 gateway_enabled 就会造出
        # 「磁盘说开、8443 实际没人听」的状态（.224 实测），而面板各处都显示
        # 「已启用」，没有任何一处会收敛。宁可前端传了也不生效 —— 生效路径只有
        # /api/gateway/config，那边改完会真的下发并校验结果。
        ignored = sorted(k for k in incoming if k in GATEWAY_OWNED_CONFIG_KEYS)
        for k in GATEWAY_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)
        if ignored:
            print(f'[WARN] /api/config 忽略了网关专属字段 {ignored}（只能由 /api/gateway/config 修改）',
                  flush=True)
        if readonly_hits:
            print(f'[WARN] /api/config 丢弃了只读字段 {readonly_hits}（它们不是配置）',
                  flush=True)

        new_cfg = dict(old_cfg)
        new_cfg.update(incoming)
        if new_cfg.get('knock_enabled') is False:
            _tk = new_cfg.get('totp_knock')
            _tk = dict(_tk) if isinstance(_tk, dict) else dict(totp_knock.DEFAULT_TOTP_KNOCK_CONFIG)
            _tk['enabled'] = False
            new_cfg['totp_knock'] = _tk

        # 字段白名单校验：会进 nft 规则的字段必须合法，
        # 否则可注入任意 nft 指令（如 whitelist_timeout="1s; delete table inet fw4; #"）
        errs = validate_config(new_cfg)
        if errs:
            raise _ConfigRejected('INVALID_CONFIG', '配置校验失败，未保存', 400,
                                  {'errors': errs})

        risks = _detect_risks(cfg, new_cfg, requester_ip)

        # trusted_ip4 归一化成单值再落盘。
        #
        # 必须放在 _detect_risks **之后**：风险检测要看到未归一化的多值，才能报出
        # 「有 N 个被丢弃」。先归一化的话这条告警就永远不触发了。
        #
        # 为什么要在保存时归一化：配置里存着数组、规则里只认第一个，而两者之间
        # 没有任何东西提醒用户。存成单值，配置与执行就永远一致了。
        _eff_trusted, _ignored_trusted = _trusted_ip_single(new_cfg.get('trusted_ip4'))
        new_cfg['trusted_ip4'] = _eff_trusted or ''

        critical_risks = [r for r in risks if r.get('level') == 'critical']

        # critical 风险（如自锁）必须显式确认；绕过前端直接打 API 会被 409 拒绝
        if critical_risks and not data.get('confirm'):
            raise _ConfigRejected('CRITICAL_RISK',
                                  '检测到可能导致自锁的变更，请确认后再保存',
                                  409, {'data': {'risks': risks}})
        return new_cfg

    try:
        new_cfg = update_config(_mutate)
    except _ConfigRejected as e:
        return jsonify({'success': False, 'code': e.code,
                        'message': e.message, **e.extra}), e.status
    except OSError as e:
        # 磁盘满 / 权限不足时 save_config 会抛出，不能让异常冒泡成 500 裸栈
        return jsonify({'success': False, 'message': f'配置保存失败: {e}'}), 500

    if new_cfg.get('knock_enabled') is False:
        try:
            totp_knock.stop_rotator()
        except Exception as e:
            print(f'[WARN] 关闭端口敲门后停止 TOTP 轮换线程失败: {type(e).__name__}: {e}', flush=True)

    # LuCI 80/443 开关：只在**实际状态与期望不一致**时才动 nginx。
    #
    # 判据刻意用「实际 vs 期望」而不是「配置变没变」。后者会漏掉：
    #   · 升级到带 luci_enabled 的版本时，老配置没这字段 → 取 DEFAULT False，
    #     而机器上 LuCI 一直开着；此时「配置没变」，开关永远不会被触发
    #   · 用户手工 uci 改过、或上次切换失败只回滚了配置项
    # 这两种情况下 .224 实测都真的发生过：配置显示 False，80/443 照常在听。
    #
    # 每次保存都 reload 一次 nginx 会打断正在服务的连接，所以仍然要先比一次。
    luci_msg = None
    want_luci = bool(new_cfg.get('luci_enabled', False))
    try:
        luci_actual = _luci_actual_state()
    except Exception as _se:
        luci_actual = None
        print(f'[WARN] 读 LuCI 实际状态失败: {_se}', flush=True)
    if luci_actual is not None and luci_actual != want_luci:
        ok, luci_msg = _apply_luci_toggle(want_luci)
        if not ok:
            # 配置已经落盘了（luci_enabled 的值是对的），但系统没跟上。
            # 如实报失败并回滚这个字段，免得面板显示「已关闭」而 80/443 还在听。
            new_cfg['luci_enabled'] = old_cfg.get('luci_enabled', False)
            try:
                save_config(new_cfg)
            except OSError:
                pass
            return jsonify({
                'success': False,
                'code': 'LUCI_TOGGLE_FAILED',
                'message': f'LuCI 80/443 切换失败，已回滚配置项: {luci_msg}',
                # 回滚也改了磁盘 → 版本号变了，必须告诉前端，
                # 否则用户再点一次保存会撞上 CONFIG_STALE
                'data': {'risks': risks, 'config_rev': _config_rev(new_cfg)},
            }), 500
        # 只有当认证网关**本该**守着这个端口时，关 LuCI 才需要拿它当保命绳。
        #
        # 少了 `gateway_enabled` 这一层判断，默认配置（gateway_enabled=False，
        # 绝大多数装机都是）下这个开关恒失败：网关压根没启用、8443 本来就没人听，
        # 用户勾掉「开放 LuCI」却被回 500 GATEWAY_DOWN 拒绝，
        # luci_enabled 被强行改回 True 落盘 —— 用户想收掉的公网监听口
        # 被重新打开，安全加固意图被反转。
        if (bool(new_cfg.get('gateway_enabled')) and not want_luci
                and not _gateway_port_alive(config=new_cfg)):
            # 关 LuCI 绝不能把网关带下去。这是本项目唯一的公网入口。
            new_cfg['luci_enabled'] = True
            try:
                save_config(new_cfg)
                _apply_luci_toggle(True)
            except OSError:
                pass
            return jsonify({
                'success': False,
                'code': 'GATEWAY_DOWN',
                'message': (f'关闭 LuCI 后网关 {_safe_port(new_cfg.get("gateway_port"), 8443)} '
                            f'端口不可达，已自动把 LuCI 重新打开并回滚配置项'),
                'data': {'risks': risks, 'config_rev': _config_rev(new_cfg)},
            }), 500

    return jsonify({
        'success': True,
        'message': '配置已保存' + (f'（{luci_msg}）' if luci_msg else ''),
        # 非 critical 风险通过这里告知前端
        'data': {'risks': risks, 'luci': luci_msg,
                 'ignored_gateway_fields': ignored,
                 'ignored_readonly_fields': readonly_hits,
                 'ignored_rp_fields': rp_hits,
                 'ignored_standalone_fields': standalone_hits,
                 'ignored_spa_fields': spa_hits,
                 'ignored_wg_fields': wg_hits,
                 'ignored_knock_notify_fields': knock_notify_hits,
                 # 新版本号：前端必须换掉手里那份，否则连点两次保存
                 # 第二次会拿旧版本号撞上 CONFIG_STALE
                 'config_rev': _config_rev(new_cfg)},
    })


@app.route('/api/config/restore', methods=['POST'])
def restore_config():
    """恢复上次备份的防火墙配置"""
    backup_path = CONFIG_PATH + '.backup'
    if not os.path.exists(backup_path):
        return jsonify({"success": False, "message": "没有可恢复的备份文件"}), 400
    tmp_path = CONFIG_PATH + '.restore.tmp'
    lock_path = CONFIG_PATH + '.lock'
    lock_fd = None
    try:
        # 1. 同一把写锁：save_config 也在用。恢复期间并发保存会把
        #    「恢复出来的旧配置」和「并发写入的新配置」互相覆盖，
        #    结果取决于谁最后落盘。
        try:
            # ⚠️ 这个锁文件跟 save_config 是**同一个** CONFIG_PATH + '.lock'。
            # 原来这里 os.open 不带 mode → 按 umask 建（默认 0644 = 全设备可读）。
            # 更糟的是：save_config 随后用 O_CREAT 打开**已存在**的文件时，
            # POSIX 不会改权限 —— 于是「先恢复配置、后保存配置」的话，
            # 锁文件会**永远**停在 0644，谁都改不掉。
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, _CONFIG_FILE_MODE)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except OSError as e:
            print(f'[WARN] restore_config 加锁失败（继续无锁恢复）: {e}', flush=True)

        # 2. 先写临时文件再 replace：直接往 CONFIG_PATH 写的话，中途失败/磁盘满
        #    会留下一个截断的 JSON。
        #    而 load_config 遇到截断 JSON 会当损坏处理 → 备份成
        #    .corrupted.* 后**静默回落到 DEFAULT_CONFIG**，
        #    等于「恢复配置」反而把配置弄丢了。
        # 恢复用的 tmp：落盘那一刻就必须是 0640。
        # 直接 open(tmp,'w') 会按 umask 建文件（默认 0644）⇒ 有窗口。
        # 顺序要紧：先用目标权限把 tmp 建好，再往里写
        # （open 对已存在文件只截断、不改权限 ⇒ 没有窗口）。
        # ⚠️ **世代号必须从当前配置继承，不能从 backup 继承**（2026-11-08 真机 e2e 发现）
        #
        # auth_token_epoch 是**安全状态**而不是配置项：它只由改密码路径递增
        # （_bump_token_epoch），通用 POST /api/config 改不了它 —— 本文件下方的
        # READONLY 名单里就列着它。原来的实现是 shutil.copy(backup) 整份覆盖，
        # 绕过了那道保护，于是「恢复配置」把 epoch 从 1 回退到 0。
        #
        # 两个方向的后果：
        #   ① 当前会话立刻失效 —— 实测 .232：restore 之后所有 API 返回 401，
        #      面板上所有操作按钮变成 disabled，用户被硬踢下线且前端不提示
        #      （restoreConfig() 只是弹一句「配置已恢复」，看不出自己被踢了）。
        #   ② 更严重：epoch 调小 = 撤销「改密码作废全部会话」的保证 ——
        #      改密码之前签发的旧令牌会重新生效。
        #
        # 「恢复配置」恢复的是防火墙配置，不是安全状态，所以这里只恢复其余字段，
        # 世代号保留当前值。
        current_epoch = _current_token_epoch()
        with open(backup_path, 'r') as f:
            restored = json.load(f)      # 校验恢复出来的确实是完整 JSON
        if not isinstance(restored, dict):
            # 备份文件不是配置对象（被人手工改坏）⇒ 拒绝覆盖正式配置。
            # 不加这一句，isinstance 失败会在下一行赋值时抛 TypeError，
            # 虽然也被 except 兜住，但那时 tmp 已经被写过一轮，白折腾。
            raise ValueError('备份文件内容不是配置对象')
        restored['auth_token_epoch'] = current_epoch

        # ⚠️ 备份里**缺**的必填字段，用**当前生效值**补上（2026-11-08）
        #
        # 为什么：老版本存的备份可能压根没有这些字段（那时它们还不存在），
        # 直接判非法 = 用户连回退都做不了 —— 恢复功能等于废了。
        #
        # 「当前生效值」= 默认值 + 原始文件（**文件优先**，
        # 与 load_config() 的合并顺序一致）：
        #   · 文件里写了 ⇒ 用用户**自己写的**那个值；
        #   · 文件里没写 ⇒ 用 DEFAULT_CONFIG 的值 ——
        #     而那**正是当前生效的值**（load_config 就是这么合并的）
        #     ⇒ 补它等于**保持现状**，不是放宽边界。
        #
        # ⚠️ 为什么不能直接拿 load_config() 的返回值：
        #   load_config() 在**配置损坏**时会把那个文件**移走**
        #   （os.replace 成 .broken.<ts>）—— 恢复流程里不该有这种副作用。
        #   这里只读文件、只做合并，不碰磁盘。
        #
        # ⚠️ 为什么只补「缺失」、**不补「非法」**：
        #   备份里 panel_allowed_nets = 0.0.0.0/0 那种**过宽的值**，
        #   仍然会被下面的 validate_config 拒掉 —— 那才是 C3 要堵的洞。
        #   缺失 ≠ 放宽边界；过宽才是。
        _current_cfg = {}
        try:
            with open(CONFIG_PATH, 'r') as f:
                _raw_cfg = json.load(f)
            if isinstance(_raw_cfg, dict):
                _current_cfg = _raw_cfg
        except (json.JSONDecodeError, OSError):
            _current_cfg = {}
        _effective_cfg = dict(DEFAULT_CONFIG)
        _effective_cfg.update(_current_cfg)
        for _key in ('router_ip4', 'trusted_ip4'):
            if not str(restored.get(_key) or '').strip():
                # 无条件补当前生效值 —— **即使是空串也要写回去**。
                #
                # 原来只在 `_cur_val` 非空时才补 ⇒ 键会整个缺失。
                # 而「键缺失」与「键存在但为空」在下游不是一回事：
                # 前者要靠 DEFAULT_CONFIG 兜底，后者直接就是空。
                # 恢复的目标是「回到当前生效状态」，那就让落盘结果
                # 与生效状态**逐字段一致**（2026-11-21 核实补）。
                #
                # trusted_ip4 的出厂值现在刻意是空串（不再默认填某个
                # 具体 IP），所以「空」是常态，不是异常。
                restored[_key] = _effective_cfg.get(_key) or ''

        # ⚠️ 恢复前必须跑一遍 validate_config（2026-11-08 补，对账残留 C3）
        #
        # 为什么：保存配置那条路（save_config）会调 validate_config，
        # 非法值当场被拒；**但恢复这条路不调** ⇒
        # 一个被改坏的备份（backup 被人手工编辑过，或从别处拷来的）
        # 里的非法值会被原样恢复。
        #
        # 后果具体是什么：`panel_allowed_nets` 写成 `0.0.0.0/0` 时，
        # 访问边界等于「不设」——而面板的来源判定里，
        # 超宽网段是明确要挡的（`validate_config` 里 /0 与 /1 都拒）。
        # 恢复完就变成「谁都能连 5443」。
        #
        # 为什么调 validate_config 是安全的：
        #   它是**纯配置校验**（区间内零 subprocess、不查设备状态），
        #   只看配置自身 ⇒ 不会因为设备环境而误判。
        #
        # 为什么放在 epoch 继承之后：校验的必须是**最终要落盘的那一份**。
        errs = validate_config(restored)
        if errs:
            raise ValueError('备份配置未通过校验，已拒绝恢复: '
                             + '; '.join(errs[:8]))
        # tmp 落盘那一刻就是 0640（_ensure_file_mode 先建好、open('w') 只截断
        # 不改权限 ⇒ 没有「写完再 chmod」那个窗口）。
        _ensure_file_mode(tmp_path, _CONFIG_FILE_MODE)
        with open(tmp_path, 'w') as f:
            json.dump(restored, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, _CONFIG_FILE_MODE)   # 重申（tmp 本来就是 0640），不是补救
        os.replace(tmp_path, CONFIG_PATH)
        return jsonify({"success": True, "message": "配置已恢复，请刷新页面"})
    except Exception as e:
        _unlink_quiet(tmp_path)
        return jsonify({"success": False,
                        "message": f"恢复失败，原配置未被改动: {e}"}), 500
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
            except OSError:
                pass


def build_rules(config):
    """生成规则，替换白名单超时时间"""
    variables = config_to_variables(config)
    log_switches = config_to_log_switches(config)
    # 元素级 timeout（手动加的短期白名单）在渲染前套到元素上 ⇒
    # 「点应用规则」重建 set 之后，10 分钟的时效仍然是 10 分钟，
    # 不会退回敲门那套（whitelist_timeout，默认 5 小时）。
    list_elements = _apply_list_timeouts(load_lists(),
                                          config.get('whitelist_ttls') or {})
    rules = generate_rules(variables, log_switches, list_elements)
    # 白名单超时强制非负整数：这里是 rules.replace() 字符串拼接，
    # 任意非数字内容都会被原样写进 nft 规则（可注入 delete table 等指令）
    #
    # ⚠️ 用 _nonneg_int 而不是 isdigit()+int() 两步（2026-11-21 核实补）：
    # '²'.isdigit() 为真但 int('²') 抛 ValueError ⇒ 这里直接炸 500，
    # apply 失败、boot 恢复退到 lockdown。_nonneg_int 一步到位且不抛。
    whitelist_timeout = _nonneg_int(config.get("whitelist_timeout", 18000), 18000)
    timeout_str = f"timeout {whitelist_timeout}s"
    rules = rules.replace("timeout 5h", timeout_str)
    return rules


@app.route('/api/rules/preview', methods=['GET'])
def preview_rules():
    """预览当前配置生成的规则（不写入文件）"""
    config = load_config()
    rules = build_rules(config)
    return jsonify({"success": True, "rules": rules})


def _diff_nft_rules(old_text: str, new_text: str) -> dict:
    """对比两份 nft 规则文本，返回 diff 摘要和重要变更行（限 30 条）"""
    import difflib
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    diff = list(difflib.unified_diff(old_lines, new_lines, lineterm='', n=0))

    added = [line[1:] for line in diff if line.startswith('+') and not line.startswith('+++')]
    removed = [line[1:] for line in diff if line.startswith('-') and not line.startswith('---')]

    return {
        'old_line_count': len(old_lines),
        'new_line_count': len(new_lines),
        'added_count': len(added),
        'removed_count': len(removed),
        'added_sample': added[:15],   # 至多展示 15 条
        'removed_sample': removed[:15],
        'has_changes': len(added) > 0 or len(removed) > 0,
    }


def _ip_list(v):
    """trusted_ip4 的原始写法（单串 / 逗号串 / 列表）拆成字符串列表。"""
    if v is None:
        return []
    if isinstance(v, str):
        return [p.strip() for p in v.replace('，', ',').split(',') if p.strip()]
    if isinstance(v, (list, tuple, set)):
        return [str(p).strip() for p in v if str(p).strip()]
    s = str(v).strip()
    return [s] if s else []


def _trusted_ip_single(v):
    """trusted_ip4 归一化成**单个** IP —— 与 build_rules 实际生效的口径一致。

    为什么必须是单值：本项目从头到尾按「一个信任 IP」设计。
      · build_rules 走 `_safe_ip(..., strict=True)`，注释写明「数组取第一个合法项」
      · 前端是单个 `<input x-model="config.trusted_ip4">`
      · 模板里 `ip saddr $TRUSTED_IP4 accept` 给这一个 IP 全端口全协议放行

    .224 实测（2026-10-15）配置里是
    `['192.168.100.224', '192.168.100.1', '192.168.100.249']` 三个，
    生成的规则只有 `define TRUSTED_IP4 = 192.168.100.224`。
    另外两个管理机在 policy drop 下被挡在外面，而且没有任何提示。

    原来这里用 `_ip_set()` 归一化成**集合**，自锁告警按 3 个算，
    而规则只认 1 个 —— 告警与实际执行的口径本身就不一致。

    返回 (生效的单个 IP 或 None, 被忽略的其余项列表)。

    生效值直接委托 _safe_ip(..., strict=True) —— 那是 build_rules 真正调用的
    解析器。刻意不自己「智能」处理：一旦这里和它分叉，自锁告警就会和实际
    执行的口径对不上，而那正是要修的东西。
    （例：逗号串 'a,b' 在 _safe_ip 眼里是**一个**非法 IP → 整个信任白名单
    不生成，而不是「取 a」。这里如实报「无 + 两个都被丢弃」，
    与实际一致。validate_config 本来也会把这种写法 400 掉。）
    """
    effective = _safe_ip(v, 4, '', strict=True) or None
    ignored = [x for x in _ip_list(v) if x != effective]
    return effective, ignored


def _ip_set(v):
    """把 trusted_ip4（单串/逗号串/列表）归一化成 IPv4 集合。

    必须显式切分：直接 set("192.168.100.2") 会把字符串拆成
    {'1','9','6','2','.','8','0'}，导致自锁告警恒不触发。

    ⚠️ 只在真的需要「集合」语义的场景用。trusted_ip4 实际按单值生效，
    判断自锁风险请用 _trusted_ip_single —— 口径必须和 build_rules 一致。
    """
    return {p for p in _ip_list(v) if _valid_ip(p, 4)}


def _port_set(v):
    """把 lan_allowed_ports（逗号串/列表）归一化成端口整数集合"""
    try:
        return set(_split_ports(v))
    except ValueError:
        return set()


def _detect_risks(old_cfg: dict, new_cfg: dict, requester_ip: str) -> list:
    """检测可能把用户锁在外面的风险"""
    risks = []
    # 1. SSH 端口变化（lan_allowed_ports 取消 22）
    old_lan_ports = _port_set(old_cfg.get('lan_allowed_ports', []))
    new_lan_ports = _port_set(new_cfg.get('lan_allowed_ports', []))
    if 22 in old_lan_ports and 22 not in new_lan_ports:
        risks.append({
            'level': 'high',
            'message': 'LAN 允许端口移除了 22（SSH），可能影响远程管理',
        })
    # 2. trusted_ip4 移除请求者自己的 IP
    #
    # 口径必须是「实际生效的那个」，不是配置里写了几个就算几个。
    # build_rules 用 _safe_ip(..., strict=True) 只取数组第一个合法项，
    # 这里原来用 _ip_set() 按集合算 —— 告警说「你还在白名单里」，
    # 而生成的规则里可能根本没有你，于是 critical 自锁拦不住。
    old_trusted, _old_ignored = _trusted_ip_single(old_cfg.get('trusted_ip4'))
    new_trusted, new_ignored = _trusted_ip_single(new_cfg.get('trusted_ip4'))
    if requester_ip and requester_ip == old_trusted and requester_ip != new_trusted:
        risks.append({
            'level': 'critical',
            'message': f'你的 IP {requester_ip} 不再是 trusted_ip4（保存后立即被锁在外面）',
        })
    # 2b. 配了多个信任 IP —— 只有第一个生效，其余被静默丢弃。
    # 这是 .224 上真实发生过的：配了 3 个，规则只认第 1 个。
    if new_ignored:
        risks.append({
            'level': 'high',
            'message': f'trusted_ip4 只支持一个 IP：当前生效的是 '
                       f'{new_trusted or "（无）"}，以下将被丢弃 '
                       f'{"、".join(new_ignored)}。'
                       f'多写不会多放行，请改成单个 IP。',
        })
    # 3. access_mode 改了
    old_mode = old_cfg.get('access_mode', 'lan')
    new_mode = new_cfg.get('access_mode', 'lan')
    if old_mode != new_mode:
        risks.append({
            'level': 'medium',
            'message': f'访问模式从 {old_mode} 改为 {new_mode}',
        })
    # 4. 切到 trusted 模式但请求者自己不在白名单 —— 信任模式下非白名单流量全丢，
    #    等同于自锁。只在「模式真正切到 trusted」的那一刻报，
    #    否则留在 trusted 模式下改别的字段时每次保存都误报。
    if (new_mode == 'trusted' and old_mode != 'trusted'
            and requester_ip and requester_ip != new_trusted):
        risks.append({
            'level': 'critical',
            'message': f'切到 trusted（信任）模式后内网默认全丢弃，而你的 IP {requester_ip} '
                       f'不是 trusted_ip4（{new_trusted or "未设置"}），保存后会被防火墙拦住',
        })

    # 5. 面板来源访问边界把请求者自己关在外面
    #    只在「本来能进、改完不能进」时报，避免每次保存都误报。
    def _panel_nets(cfg):
        nets = _parse_net_list(cfg.get('panel_allowed_nets'))
        if nets:
            return nets
        # 与 _panel_allowed_networks 同一套前提：只有真实配置**且没损坏**时
        # 才敢用 lan_subnet4。配置坏了 load_config() 会回落 DEFAULT_CONFIG，
        # 那里面的 lan_subnet4 是 192.168.4.0/24 —— 拿它判自锁会在本机
        # 报一条根本不存在的「你把自己关在外面」。
        if os.path.exists(CONFIG_PATH) and not _config_corrupted()[0]:
            return _parse_net_list(cfg.get('lan_subnet4'))
        return []

    if requester_ip:
        old_pn = _panel_nets(old_cfg)
        new_pn = _panel_nets(new_cfg)
        if (new_pn and old_pn and _ip_in_nets(requester_ip, old_pn)
                and not _ip_in_nets(requester_ip, new_pn)):
            risks.append({
                'level': 'critical',
                'message': f'面板访问边界改动后，你的 IP {requester_ip} 不在允许网段 '
                           f'({", ".join(str(n) for n in new_pn)}) 内！'
                           f'保存后将立即连不上面板，只能走 SSH 改配置',
            })
    return risks


@app.route('/api/rules/preview-changes', methods=['POST'])
def preview_rules_changes():
    """预览即将保存的 config 变更（不写文件、不应用 nft）

    请求体: {"proposed": {<要修改的 config 字段>}}
    返回: {
        success: True,
        data: {
            diff: {old/new 行数, added/removed 数和样例, has_changes},
            risks: [{level, message}, ...],
            new_rules_text: str,  // 完整的新规则（让用户能复制检查）
        }
    }
    """
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED'}), 401
    data = request.get_json(silent=True) or {}
    proposed = data.get('proposed', {})
    if not isinstance(proposed, dict):
        return jsonify({'success': False, 'message': 'proposed 必须是对象'}), 400
    proposed = dict(proposed)

    old_cfg = load_config()
    new_cfg = dict(old_cfg)
    # 预览必须反映**实际会被保存的内容**。reverse_proxy 由 /api/reverse-proxy/*
    # 管，/api/config 一律不收它；不剔除的话预览会按前端的旧快照算 diff，
    # 而真正保存时那份数据根本不会落盘 —— 预览与结果对不上，
    # 用户在弹窗里看到的「变更」是假的（2026-10-21 .1 事故的形态之一）。
    # config_rev 同理：它只是版本凭据，不是配置。
    for k in RP_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    for k in STANDALONE_PROXY_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    for k in TOTP_KNOCK_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    for k in SPA_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    for k in WG_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    for k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)
    proposed.pop('config_rev', None)
    new_cfg.update(proposed)

    try:
        new_rules_text = build_rules(new_cfg)
    except Exception as e:
        return jsonify({'success': False, 'message': f'生成规则失败: {e}'}), 400

    # 旧规则文本（从 RULES_PATH 读）
    old_rules_text = ''
    if os.path.exists(RULES_PATH):
        try:
            with open(RULES_PATH, 'r') as f:
                old_rules_text = f.read()
        except Exception:
            pass

    diff = _diff_nft_rules(old_rules_text, new_rules_text)
    requester_ip = _client_ip()
    risks = _detect_risks(old_cfg, new_cfg, requester_ip)

    return jsonify({
        'success': True,
        'data': {
            'diff': diff,
            'risks': risks,
            'new_rules_text': new_rules_text,
        },
    })


@app.route('/api/rules/save', methods=['POST'])
def save_rules():
    """已废弃 —— 转发到 /api/rules/apply 的完整安全路径。

    原实现是 build_rules() + 直接写盘，绕过了 v0.8.x 加的**全部**三样东西：

      · _config_corrupted_response()：配置损坏时 load_config() 返回硬编码的
        DEFAULT_CONFIG（内含他人网段）。原实现拿它直接落盘，等于把陌生网段
        写进真实防火墙，还回报 success: true。/api/rules/apply 正是为了堵
        这一点才有 _config_corrupted_response()。
      · _FW_APPLY_LOCK：与看门狗的 nft -f 交叉执行会得到无法预测的中间规则集。
      · _apply_ruleset() 的语法校验与失败回滚：原实现写完就返回，
        规则集坏掉要等看门狗下次自愈才被发现。

    本文件 2082 行的注释已经写明「避免出现某条路径跳过了校验和回滚」——
    这条路径当时就是那个例外。tools/check-api-coverage.py 报出它全仓 0 引用，
    是个没有任何调用方的旁路。保留端点只为不打断可能存在的外部调用方
    （curl / 脚本），语义直接对齐 apply。
    """
    return apply_rules()


# === 网络配置辅助函数 ===

def sanitize_uci_value(value):
    """过滤 UCI 值中的危险字符，防止注入恶意配置行"""
    if not value:
        return ''
    return value.replace('\n', '').replace('\r', '').replace("'", '').replace('`', '')


def extract_uci_value(line):
    """从 UCI option 行提取值，如 "option device 'br-lan'" -> "br-lan"

    ⚠️ 剥离顺序：先剥引号、再 strip 空白。
    反过来（先 strip 再剥引号）会把引号**里面**的空格留下来 ——
    `option device 'br-lan '` ⇒ 读出 "br-lan "（带尾随空格），
    后面写进配置就成了一个不存在的设备名 ⇒ LAN 没设备 ⇒ 整机失联。
    """
    parts = line.split(None, 2)
    if len(parts) >= 3:
        return parts[2].strip().strip("'\"").strip()
    return ''


def get_lan_ipv6():
    """获取 br-lan 接口的第一个 IPv6 地址"""
    try:
        result = subprocess.run(['ip', '-6', 'addr', 'show', 'dev', 'br-lan'], capture_output=True, text=True, timeout=5)
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith('inet6') and 'fe80' not in line and 'scope global' in line:
                addr = line.split()[1].split('/')[0]
                return addr
        # 如果没有 global 地址，取 link-local
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith('inet6') and 'fe80' in line:
                addr = line.split()[1].split('/')[0]
                return addr
    except:
        pass
    return ''


def parse_uci_config(path):
    """简单的 UCI 配置解析器。

    段头写法、option 与键之间的空格都容错（见 _UCI_SECTION_RE 的说明）——
    以前这里是写死的 `config interface 'lan'$`，用户手抖加个空格
    就读不到 LAN 设备（读成空），而保存时会把空的 device 写回配置
    ⇒ LAN 没设备 ⇒ 整机失联。
    """
    result = {
        'lan_device': '', 'lan_proto': '', 'lan_ipaddr': '', 'lan_netmask': '',
        'wan_device': '', 'wan_proto': '',
        'wan_pppoe_username': '', 'wan_pppoe_password': '',
        'wan_pppoe': False,
        'lan_ip6': '',
    }
    with open(path) as f:
        text = f.read()
    for stype, name, body in _uci_sections(text):
        if stype != 'interface':
            continue
        for line in body:
            kind, key, val = _uci_option_of(line)
            # 只认 option，不认 list：`list ipaddr '192.168.100.1/24'`（CIDR）
            # 和 `option ipaddr '192.168.100.1'`（地址）是两码事。
            if kind != 'option':
                continue
            if name == 'lan':
                if key in ('device', 'ifname'):
                    result['lan_device'] = val
                elif key == 'proto':
                    result['lan_proto'] = val
                elif key == 'ipaddr':
                    result['lan_ipaddr'] = val
                elif key == 'netmask':
                    result['lan_netmask'] = val
            elif name == 'wan':
                if key in ('ifname', 'device'):
                    result['wan_device'] = val
                elif key == 'proto':
                    result['wan_proto'] = val
                    if val == 'pppoe':
                        result['wan_pppoe'] = True
                elif key == 'username':
                    result['wan_pppoe_username'] = val
                elif key == 'password':
                    result['wan_pppoe_password'] = val
            elif name == 'wan6':
                if key in ('ifname', 'device'):
                    result['wan6_device'] = val
                elif key == 'proto':
                    result['wan6_proto'] = val
                elif key == 'ip6addr':
                    result['wan6_ip6addr'] = val
    return result


# ══════════════════════════════════════════════════════════════════════
# /etc/config/network 的原子写（P1-29）
# ══════════════════════════════════════════════════════════════════════
#
# 为什么这个文件要特殊对待
# ------------------------
# 它是**路由器的命脉**：里面写着 LAN 网段、WAN 拨号账号和口令。
# 写坏了的后果不是「某个功能不好用」，而是**整机失联** ——
# 而且面板就跑在这台机器上，救不回来（只能接显示器/串口）。
#
# 原来的写法是 `open(path, 'w')`：**先 truncate 再逐行写**。
# truncate 的那一瞬间文件是 0 字节；此时断电 / 内核 panic / 进程被杀，
# 文件就停在半截。UCI 读到半截会丢掉整个 network 段 ⇒ 没有网段、
# 没有 LAN 地址 ⇒ 设备当场变砖。
#
# 所以这一段统一走「tmp → 校验 → os.replace」。


def _network_config_mode(path):
    """/etc/config/network 的目标权限：沿用原文件，没有就用 0600。

    为什么默认 0600：这份文件里有 PPPoE 拨号口令
    （`option password '...'`），任何本地用户读得到就是白送凭据。
    OpenWrt 上 uci 自己写出来的配置也是 0600。
    """
    try:
        return os.stat(path).st_mode & 0o777
    except OSError:
        return 0o600


def _validate_network_config_content(old_content, new_content):
    """校验即将写入的 /etc/config/network，返回 (ok, err)。

    为什么写之前必须校验
    ------------------
    原子替换只保证「不会写到半截」，不保证「写进去的内容是对的」。
    这份内容是代码拼出来的（改 wan 段、切 PPPoE、补 LAN 字段），
    拼错了照样是砖 —— 而且是**静默**变砖：接口回「保存成功」，
    用户直到发现连不上才反应过来。

    校验三件事：
      1. 新内容不能是空的（空 = 整个网络配置没了）；
      2. 原文件里的 LAN 段必须还在，且它的 ipaddr / proto 还在 ——
         这两个字段一丢，LAN 就没有地址，管理口和面板一起失联；
      3. `config` 段的数量不能异常减少（只允许因为切 PPPoE 而少 wan6）。
    """
    if not new_content.strip():
        return False, '新配置内容为空，已拒绝写入（否则整个网络配置会被清空）'
    # 段定位走 _uci_find_section（段头写法/段内缩进都容错）——
    # 旧实现那条正则靠「段内每行以空白开头」截断，用户把某一行顶格写
    # 就把 LAN 段截断了，后面的字段校验器根本看不见 ⇒ 该拦的没拦。
    old_lan, _os, _oe = _uci_find_section(old_content, 'interface', 'lan')
    new_lan, _ns, _ne = _uci_find_section(new_content, 'interface', 'lan')
    if old_lan is not None and new_lan is None:
        return False, '新配置里找不到 LAN 接口段，已拒绝写入（丢了 LAN 段 = 整机失联）'
    if old_lan is not None and new_lan is not None:
        for key in ('ipaddr', 'proto'):
            had = _uci_has_option(old_lan, key)
            has = _uci_has_option(new_lan, key)
            if had and not has:
                return False, (f'LAN 段的 option {key} 丢失，已拒绝写入'
                               f'（LAN 没有地址 = 路由器失联）')
    old_n = len(_uci_sections(old_content))
    new_n = len(_uci_sections(new_content))
    if new_n < old_n - 1:
        return False, (f'配置段数量异常减少（{old_n} → {new_n}），已拒绝写入'
                       f'（只允许因为切换 PPPoE 而少掉 wan6 段）')
    return True, ''


def _atomic_write_network_config(path, content):
    """原子写 /etc/config/network：tmp → fsync → os.replace。

    三步缺一不可：
      · 内容先写进**同目录**下的 tmp（同一文件系统 ⇒ replace 才是原子的；
        跨文件系统的 rename 会退化成 copy + unlink，中间又变成 truncate 窗口）；
      · fsync 之后再 os.replace —— 读者要么看到旧文件、要么看到新文件，
        **永远不会看到半截**；
      · 失败时原文件原封不动（tmp 只是垃圾，删掉即可），并把异常抛出去 ——
        静默吞掉的话，调用方会以为「保存成功」而实际网络配置没改。
    """
    mode = _network_config_mode(path)
    tmp_path = path + '.tmp'
    # 落盘即正确：tmp 先按目标权限建好，再往里写。
    # 这个文件里有 PPPoE 口令，绝不能先以 0644 露出来再 chmod。
    _ensure_file_mode(tmp_path, mode)
    try:
        with open(tmp_path, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    # 目录项也要落盘：只 fsync 文件的话，掉电后可能出现「文件内容在、
    # 目录项丢了」的情况（老内核上 rename 不持久）。
    try:
        dir_fd = os.open(os.path.dirname(path) or '.', os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return True


# === WAN 口检测 ===
#
# ⚠️ 这块代码的失败模式是「整机失联」，不是「配置不对」。
# 挑错一个 WAN 口 = 把 LAN 桥的成员抢走 = 桥塌 = 设备当场失联。
#
# 2026-10-06 实测踩过一次：x86 单网卡设备上点「PPPoE 拨号」+「保存网络配置」
# +「重启网络」，设备当场 ARP FAILED（Proxmox 未开带外口，无法远程恢复）。
# 当时的兜底是「检测不到就猜 eth0」—— 已改成「检测不到就拒绝保存」。
#
# 2026-11-10 复核又挖出同一族的第二处隐患：旧的 list ports 解析**只认带引号的写法**
#（`line.strip().split("'")[-2] if "'" in line else ''`），
# 而 UCI 允许 `list ports eth1`（不带引号）——
# .232 真机实测（2026-11-10）：`uci show` 把 `list ports eth1` 正常解析成
# `ports='eth0' 'eth1'`，即**不带引号是合法的**。
# 那种写法下 eth1 解析不到 ⇒ 被当成「没被 LAN 占用」⇒ 可能被选成 WAN
# ⇒ WAN 抢走 LAN 桥成员 ⇒ 整机失联。
#
# 现在的判据是三路证据的**并集**（宁可多排除，也绝不能少排除）：
#   1. 配置文本里声明的桥成员（config device 段的 list ports / option ports，
#      带引号、不带引号、双引号都认）；
#   2. lan 接口自己的 option ifname（swconfig 老写法，那里没有桥段）；
#   3. 内核实况：/sys/class/net/<if>/master 存在 ⇒ 该口已被桥/设备接管
#      （.232 实测：eth0 的 master 指向 br-lan，eth1 没有 master ⇒ 独立口）。
# 第 3 条是**比文本解析更硬的证据**：文本可能漏写、写法可能怪，
# 而「这个口挂在哪个桥上」是内核说了算。

# 物理网卡的 sysfs 根目录。做成模块常量是为了让测试能指向假目录
# （测试里 monkeypatch 这个常量，走的是和真机完全相同的代码路径）。
SYSFS_NET_ROOT = '/sys/class/net'
# OpenWrt 网络配置文件的路径。做成模块常量（并允许用环境变量覆盖）是为了
# 让测试能指向临时文件（走的是和真机完全相同的代码路径）。
# 默认值就是 OpenWrt 的真实路径，部署时不需要额外配置任何东西。
NETWORK_CONF_PATH = os.environ.get("NFTABLES_WEB_NETWORK_CONF", "/etc/config/network")

# UCI 段头：`config interface 'lan'` / `config device` / `config globals 'globals'`
#
# ⚠️ 段头的写法在 UCI 里是**自由**的，下面四种都合法：
#     config interface 'lan'      ← 单引号
#     config interface "lan"      ← 双引号
#     config interface lan        ← 不带引号
#     config  interface  'lan'    ← 关键字之间多个空格
# 而 /etc/config/network 是**用户手写**的文件，用户手抖加个空格是常事。
# 以前各处各写各的正则、容错程度还不一样：
#     · 读页面用 parse_uci_config  → 段名一变就读不到 LAN 设备（读成空）
#     · 写回校验用 lan_re           → 段内有一行顶格就截断，看不见后面的字段
#     · 抢救 LAN 用 f'option {key}' → 加个空格就认为「字段不存在」，
#                                    于是往段里**追加一份默认值的重复 option**
# 而「读不到 LAN 段」的代价是**整机失联**（LAN 没设备 ⇒ 管理口没了）。
# ⇒ 一律走下面这几个函数，别再手写段头正则。
_UCI_SECTION_RE = re.compile(r"^[ \t]*config[ \t]+([A-Za-z0-9_.-]+)[ \t]*(.*?)[ \t]*$")
# 桥成员声明：`list ports 'eth0'` / `list ports eth0` / `option ports 'eth0 eth1'`
_UCI_PORTS_RE = re.compile(r"^(?:list|option)\s+ports\s+(.*)$")
# 物理网卡命名：eth0 / ens33 / enp0s3 这类（前缀 + 数字）
_PHY_IFACE_RE = re.compile(r"^(?:eth|ens|enp)\d")


def _is_physical_iface(name):
    """是不是一块独立的物理网卡。

    ⚠️ 不能只 startswith('eth')：VLAN 子接口（eth0.10）也满足那个条件，
    而它**绝不能**当 WAN 口用 —— 那等于把 LAN 的 VLAN 抢走。
    物理网卡名不带 '.'，这是最省事也最准的区分。
    """
    if '.' in name:
        return False
    return bool(_PHY_IFACE_RE.match(name))


def _uci_sections(text):
    """把 UCI 文本切成 [(类型, 名字, [段内行])]。

    段头形如 `config interface 'lan'` / `config device`，
    名字带不带引号 UCI 都接受（这里两种都剥掉）。
    """
    sections = []
    cur = None
    for line in text.splitlines():
        m = _UCI_SECTION_RE.match(line.strip())
        if m:
            cur = (m.group(1), _uci_section_name(m.group(2)), [])
            sections.append(cur)
            continue
        if cur is not None:
            cur[2].append(line)
    return sections


def _uci_section_name(rest):
    """段头里的段名：'lan' / "lan" / lan → lan（UCI 三种写法都合法）。

    取第一个词再剥引号：段头后面万一跟了别的东西也不至于把段名读错。
    """
    r = (rest or '').strip()
    if not r:
        return ''
    return r.split()[0].strip('\'"')


def _uci_is_section(line, stype, name):
    """这行是不是 `config <stype> '<name>'` 段头（引号/空格都容错）。"""
    m = _UCI_SECTION_RE.match(line.strip())
    return bool(m) and m.group(1) == stype and _uci_section_name(m.group(2)) == name


def _uci_find_section(text, stype, name):
    """找 UCI 里的某个段，返回 (段内原文, 段内起始偏移, 段结束偏移)。

    找不到返回 (None, -1, -1)。段内原文**不含段头行**。

    为什么不用一条正则：正则里「段体」的边界很难写对 ——
    旧写法靠「段内每行都必须以空白开头」来截断，于是段内只要有一行
    被顶格写（用户手工编辑时很常见），段体就在那儿**被截断**，
    后面的字段校验器根本看不见 ⇒ 该拦的没拦。
    这里改成按「下一个段头」划边界，段内行缩进怎么写都不影响。
    """
    off = 0
    cur = None
    for ln in text.splitlines(keepends=True):
        m = _UCI_SECTION_RE.match(ln.rstrip('\r\n'))
        if m:
            if cur and cur[0] == stype and cur[1] == name:
                return text[cur[2]:off], cur[2], off
            cur = (m.group(1), _uci_section_name(m.group(2)), off + len(ln))
        off += len(ln)
    if cur and cur[0] == stype and cur[1] == name:
        return text[cur[2]:off], cur[2], off
    return None, -1, -1


def _uci_option_of(line):
    """'(类型, 键, 值)'：'option device 'br-lan'' → ('option','device','br-lan')。

    不是 option/list 行返回 ('', '', '')。
    键和值之间几个空格都行（UCI 认）。
    """
    parts = line.strip().split(None, 2)
    if len(parts) >= 2 and parts[0] in ('option', 'list'):
        val = extract_uci_value(line) if len(parts) >= 3 else ''
        return parts[0], parts[1], val
    return '', '', ''


def _uci_has_option(body_text, key):
    """段里有没有某个 option（键的写法容错：option ipaddr / option  ipaddr 都认）。

    只认 `option`，不认 `list` —— `list ipaddr '192.168.100.1/24'`（CIDR）
    和 `option ipaddr '192.168.100.1'`（地址）是两个不同的东西，
    混起来读出来的值是错的。
    """
    for line in body_text.splitlines():
        kind, k, _v = _uci_option_of(line)
        if kind == 'option' and k == key:
            return True
    return False


def _uci_declared_ports(text):
    """配置文本里声明的全部桥成员口（所有 config device 段的 ports）。

    值的写法必须容错：UCI 允许 'eth0' / "eth0" / eth0 三种
    （.232 真机 2026-11-10 实测 `uci show` 三种都接受），
    旧实现只认第一种 ⇒ 无引号写法整条漏掉（见上面的说明）。
    """
    out = set()
    for stype, _name, body in _uci_sections(text):
        if stype != 'device':
            continue
        for line in body:
            m = _UCI_PORTS_RE.match(line.strip())
            if not m:
                continue
            val = m.group(1).strip()
            # 剥掉可能存在的外层引号（单引号 / 双引号都认）
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            # option ports 可能是空格分隔的多个口（swconfig 老写法）
            for p in val.split():
                if p:
                    out.add(p)
    return out


def _uci_lan_ifname_ports(text):
    """lan 接口 option ifname 里的口。

    swconfig 时代的 LAN 口是直接列在 lan 接口的 `option ifname 'eth0 eth1'`，
    那种配置里根本没有 config device 桥段 ⇒ 只看 list ports 会漏。
    """
    out = set()
    for stype, name, body in _uci_sections(text):
        if stype != 'interface' or name != 'lan':
            continue
        for line in body:
            s = line.strip()
            if not s.startswith('option') or 'ifname' not in s.split():
                continue
            for p in extract_uci_value(s).split():
                if p:
                    out.add(p)
    return out


# ─────────────────────────────────────────────────────────────
# LAN 桥成员口（多 LAN 口）的读写
#
# 为什么这块的失败模式是「整机失联」，不是「配置不对」：
#   · 把 WAN 口划进 LAN 桥 ⇒ WAN 没口了 ⇒ 断网；
#   · 把 LAN 桥的成员清空 ⇒ 桥没 IP ⇒ 管理口失联，路由器变砖。
#
# ⇒ 这里的校验必须比「看起来对」更严，而且要有回滚。
# ─────────────────────────────────────────────────────────────


def _uci_body_option(body, key):
    """某一段里的某个 option 值（找不到返回 ''）。

    body 是该段的行列表（不含段头）。
    """
    for line in body:
        s = line.strip()
        if not s.startswith('option '):
            continue
        parts = s.split(None, 2)
        if len(parts) >= 3 and parts[1] == key:
            return extract_uci_value(s)
    return ''


def _device_sections(text):
    """全部 config device 段：[(option name, 段内行)]。

    段头 `config device` 本身没有名字，真正的名字在 `option name 'br-lan'`。
    """
    out = []
    for stype, _name, body in _uci_sections(text):
        if stype != 'device':
            continue
        out.append((_uci_body_option(body, 'name'), body))
    return out


def _lan_bridge_device(text):
    """LAN 用的桥设备名（br-lan），认不出来返回 ''。

    两种形态都认：
      · config interface 'lan' / option device 'br-lan'  ← DSA 形态
      · 唯一那个 option type 'bridge' 的 config device 段 ← 退化路径
    """
    for stype, name, body in _uci_sections(text):
        if stype == 'interface' and name == 'lan':
            dev = _uci_body_option(body, 'device')
            if dev:
                return dev
    bridges = [nm for nm, body in _device_sections(text)
               if nm and _uci_body_option(body, 'type') == 'bridge']
    return bridges[0] if len(bridges) == 1 else ''


def _bridge_ports_from_body(body):
    """桥段里声明的成员口（有序、去重）。"""
    ports = []
    for line in body:
        m = _UCI_PORTS_RE.match(line.strip())
        if not m:
            continue
        val = m.group(1).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        for p in val.split():
            if p and p not in ports:
                ports.append(p)
    return ports


def _lan_bridge_ports(text, bridge):
    """LAN 桥当前声明的成员口（按配置里的顺序）。"""
    for nm, body in _device_sections(text):
        if nm == bridge:
            return _bridge_ports_from_body(body)
    return []


def _wan_config_device(text):
    """配置里 WAN 接口用的设备名（没有则返回 ''）。

    比「挑一个空闲物理口当 WAN」的启发式准：
    配置里写了什么就是什么（用户自己在 OpenWrt 里指定的口）。
    """
    for stype, name, body in _uci_sections(text):
        if stype == 'interface' and name in ('wan', 'wan6'):
            dev = _uci_body_option(body, 'device')
            if dev:
                return dev
    return ''


def _default_route_dev(route_output=None):
    """默认路由走的那个接口名（取不到返回 ''）。

    为什么需要它：**有些设备的 wan 段根本不写 option device**，
    靠 netifd 自动挑一块空闲物理口 ⇒ 配置里压根没有「WAN 口」这个名字。
    只看配置 ⇒ 这种机器上 WAN 口是认不出来的 ⇒ 用户在面板里把它划进
    LAN 桥 ⇒ WAN 没口了 ⇒ 断网。

    「默认路由从哪块卡出去」是内核给的**硬证据** —— 那块卡就是 WAN。

    ⚠ 默认路由走 LAN 桥（br-lan）的机器（纯管理机/旁路网关）不算 WAN ——
      那种机器上 WAN 口本来就不存在，不该被保护。
    """
    if route_output is None:
        try:
            r = subprocess.run(['ip', 'route', 'show', 'default'],
                               capture_output=True, text=True, timeout=5)
            route_output = r.stdout or ''
        except Exception:
            return ''
    for line in route_output.splitlines():
        parts = line.split()
        if 'dev' in parts:
            i = parts.index('dev')
            if i + 1 < len(parts):
                return parts[i + 1]
    return ''


def _reserved_lan_devices(text, bridge):
    """**不能**划进 LAN 桥的口。

    三类证据的**并集**（宁可多排除，也绝不能少排除）：
      1. 非 LAN 接口引用的口（wan / wan6 / guest…）—— 划走就是断网；
      2. 其它桥段里的成员口 —— 那个桥还要用；
      3. 内核实况：已经挂在别的桥/设备上的口（master 指向的不是 LAN 桥）。
         这是**比文本解析更硬的证据**：文本可能漏写，而「这个口挂在哪个桥上」
         是内核说了算。
    """
    out = set()
    for stype, name, body in _uci_sections(text):
        if stype != 'interface' or name == 'lan':
            continue
        dev = _uci_body_option(body, 'device')
        if dev:
            out.add(dev)
        for p in _uci_body_option(body, 'ifname').split():
            out.add(p)
    lan_ports = set(_lan_bridge_ports(text, bridge))
    out |= (_uci_declared_ports(text) - lan_ports)
    # 内核实况：默认路由走的那块**物理口**就是 WAN。
    # （配置里可能根本没写 wan 口的名字 —— netifd 自动挑的）
    route_dev = _default_route_dev()
    if route_dev and route_dev != bridge and _is_physical_iface(route_dev):
        out.add(route_dev)
    try:
        names = sorted(os.listdir(SYSFS_NET_ROOT))
    except OSError:
        names = []
    for n in names:
        master = os.path.join(SYSFS_NET_ROOT, n, 'master')
        if not os.path.islink(master):
            continue
        if os.path.basename(os.readlink(master)) != bridge:
            out.add(n)
    out.discard('')
    out.discard(bridge)
    return out


def _rewrite_bridge_ports(text, bridge, ports):
    """把 LAN 桥段的成员口改成给定列表，返回新文本；找不到桥段返回 None。

    做法：删掉该段里所有 list/option ports 行，再按 UCI 规范补成
          `list ports 'eth0'` 一行一条（UCI 的 list 就是一行一个值）。
    注：段尾的空行只是空行 —— UCI 的段是由**下一个 config 行**结束的，
    空行不会截断段。所以 ports 放在空行前还是后，对 uci 解析没有区别。
    这里仍然放在空行之前，只是为了和 uci 自己写出来的排版一致（改动最小）。
    """
    lines = text.splitlines()
    start = None
    end = len(lines)
    for idx, line in enumerate(lines):
        m = _UCI_SECTION_RE.match(line.strip())
        if not m:
            continue
        if start is not None:
            end = idx
            break
        if m.group(1) != 'device':
            continue
        j = idx + 1
        body = []
        while j < len(lines) and not _UCI_SECTION_RE.match(lines[j].strip()):
            body.append(lines[j])
            j += 1
        if _uci_body_option(body, 'name') == bridge:
            start = idx
    if start is None:
        return None
    body = lines[start + 1:end]
    kept = [l for l in body if not _UCI_PORTS_RE.match(l.strip())]
    tail = []
    while kept and not kept[-1].strip():
        tail.insert(0, kept.pop())
    new_ports = ["\tlist ports '%s'" % p for p in ports]
    out = lines[:start + 1] + kept + new_ports + tail + lines[end:]
    return '\n'.join(out) + '\n'


def _refresh_iface_pin_map():
    """刷新接口名钉定映射表（把新加入 LAN 的口钉住）。

    为什么要刷：映射表记的是「哪块卡（MAC）该叫哪个名字」。
    新加的成员口如果不在表里，下次重启它照样会漂 ⇒ 绑定又白改了。
    """
    script = '/opt/nftables-web-v2/setup/iface-pin-map.sh'
    if not os.path.exists(script):
        return False
    try:
        r = subprocess.run(['sh', script, '/etc/nftables/iface-pin.json'],
                           capture_output=True, text=True, timeout=30)
        return r.returncode == 0
    except Exception:
        return False


def _detect_wan_device(network_text, sysfs_root=None):
    """挑一个能当 WAN 用的独立物理网卡。

    返回 (wan_device, physical, occupied)：
      wan_device  选中的口名；None = 没有可用的独立 WAN 口
      physical    本机全部物理网卡名（排序）
      occupied    因被占用而被排除的物理网卡名（排序）

    排除依据是三路证据的并集（见本节开头的说明）：
    配置声明的桥成员 ∪ lan 的 option ifname ∪ sysfs 里已被接管的口。
    """
    root = SYSFS_NET_ROOT if sysfs_root is None else sysfs_root
    try:
        names = sorted(os.listdir(root))
    except OSError:
        names = []

    physical = [n for n in names if _is_physical_iface(n)]

    excluded = _uci_declared_ports(network_text)
    excluded |= _uci_lan_ifname_ports(network_text)
    # 内核实况：master 存在 ⇒ 这个口已经被某个桥/设备接管
    for n in names:
        if os.path.islink(os.path.join(root, n, 'master')):
            excluded.add(n)

    occupied = [n for n in physical if n in excluded]
    for n in physical:
        if n not in excluded:
            return n, physical, occupied
    return None, physical, occupied


def _wan_device_missing_message(physical, occupied):
    """组装「没有独立 WAN 口」的报错文案。

    ⚠️ 文案必须按**实际口数**生成：旧文案写死「本机只有一张物理网卡」，
    在多口机上是错的（真实原因是「所有物理口都已划给 LAN 桥」），
    会把用户引到错误的排查方向上去。
    """
    occ_desc = ', '.join(occupied) if occupied else '未知'
    head = f"未检测到独立的 WAN 网卡（已占用于 LAN 桥的设备：{occ_desc}）。"
    if not physical:
        why = ("本机没有找到任何物理网卡"
               "（/sys/class/net 下没有 eth*/ens*/enp* 命名的接口）")
    elif len(physical) == 1:
        why = f"本机只有一张物理网卡（{physical[0]}），无法同时做 LAN 和 PPPoE WAN"
    else:
        why = (f"本机共 {len(physical)} 张物理网卡（{'、'.join(physical)}），"
               f"它们已全部被占用，没有独立的口可用于 WAN")
    return (f"{head}{why} —— "
            f"继续写入会让 WAN 抢走 LAN 的网卡，导致设备失联。"
            f"请先在 OpenWrt 里划出第二张网卡专供 WAN，或改用其它上网方式。")


def update_uci_wan_config(path, data):
    """更新 /etc/config/network 中的 wan 接口配置"""
    with open(path, 'r') as f:
        lines = f.readlines()

    new_lines = []
    has_pppoe = data.get('wan_pppoe', False)
    wan_device = sanitize_uci_value(data.get('wan_device', ''))
    # 检测 WAN 设备：只认「既不在 LAN 桥成员里、也没有被任何桥接管」的物理网卡。
    #
    # ⚠️ 这里原本有个会造成失联的兜底：检测不到就 `wan_device = 'eth0'`。
    # 但 eth0 恰恰是 br-lan 的唯一从属端口（上面的检测正是为了把它排除掉），
    # 兜底等于把 WAN 强行绑到 br-lan 的网卡上 → 桥塌掉 → 整机失联。
    # 2026-10-06 实测踩中：x86 单网卡 OpenWrt 上点「PPPoE 拨号」+「保存网络
    # 配置」+「重启网络」，设备当场 ARP FAILED，Proxmox 未开带外口，无法远程恢复。
    # 检测不到独立 WAN 网卡就必须拒绝，绝不能猜一个设备名写进配置。
    #
    # 2026-11-10：旧的 list ports 解析只认带引号的写法 ⇒ 多 eth 接入 br-lan 时
    # 漏解析 ⇒ 桥成员被当成 WAN 候选 ⇒ 同样是「WAN 抢走 LAN 的网卡」。
    # 判据与证据来源见上面「=== WAN 口检测 ===」一节的说明。
    wan_pick, physical, occupied = _detect_wan_device(''.join(lines))
    if not wan_pick:
        raise ValueError(_wan_device_missing_message(physical, occupied))
    wan_device = wan_pick
    pppoe_username = sanitize_uci_value(data.get('wan_pppoe_username', ''))
    pppoe_password = sanitize_uci_value(data.get('wan_pppoe_password', ''))
    if not pppoe_username:
        raise ValueError("PPPoE 拨号需要填写宽带账号（当前为空），已中止保存以免写出不可用的配置。")
    # 备份必须留着（出事了要靠它回滚），而且**权限要跟原文件一致** ——
    # 里面有 PPPoE 拨号口令。
    #
    # shutil.copy 会按 umask 建出目标文件（默认 0644 = 任何本地用户可读），
    # 拷完才 copystat 把权限带回来 ⇒ 中间那一小段时间口令是敞开的。
    # 正确做法：先用目标权限把 .backup 建好，再往里拷
    # （open 对已存在文件只截断、不改权限 ⇒ 没有窗口）。
    _ensure_file_mode(path + '.backup', _network_config_mode(path))
    shutil.copy(path, path + '.backup')
    try:
        os.chmod(path + '.backup', _network_config_mode(path))
    except OSError:
        pass

    # 保存 wan6 块内容，以便切换回非 PPPoE 时恢复
    saved_wan6_lines = []

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        if _uci_is_section(stripped, 'interface', 'wan'):
            new_lines.append(line)
            if has_pppoe:
                new_lines.append(f"\toption device '{wan_device}'\n")
                new_lines.append(f"\toption proto 'pppoe'\n")
                new_lines.append(f"\toption username '{pppoe_username}'\n")
                new_lines.append(f"\toption password '{pppoe_password}'\n")
                new_lines.append(f"\toption ipv6 'auto'\n")
                new_lines.append(f"\toption mtu '1492'\n")
            else:
                new_lines.append(f"\toption device '{wan_device}'\n")
                new_lines.append(f"\toption proto 'dhcp'\n")
            # 跳过 wan 块内的旧 option 行，但保留注释行
            i += 1
            while i < len(lines):
                next_stripped = lines[i].strip()
                # 段头判定走 _UCI_SECTION_RE：`config` 与段类型之间用几个空格、
                # 用 tab、段名带不带引号都合法，硬编码 startswith('config ')
                # 只认「一个空格」这一种写法。
                if _UCI_SECTION_RE.match(next_stripped):
                    break
                if next_stripped == '':
                    if i + 1 < len(lines) and not _UCI_SECTION_RE.match(lines[i+1].strip()):
                        new_lines.append(lines[i])
                        i += 1
                        continue
                    break
                # 保留注释行
                if next_stripped.startswith('#'):
                    new_lines.append(lines[i])
                i += 1
            continue

        if _uci_is_section(stripped, 'interface', 'wan6'):
            # 收集 wan6 块所有行
            wan6_block = [line]
            i += 1
            while i < len(lines):
                if _UCI_SECTION_RE.match(lines[i].strip()):
                    break
                wan6_block.append(lines[i])
                i += 1
            if has_pppoe:
                # PPPoE 模式：删除 wan6，但保存内容以便恢复
                saved_wan6_lines = wan6_block
                continue
            else:
                new_lines.extend(wan6_block)
                continue

        new_lines.append(line)
        i += 1

    # 切换回非 PPPoE 时，如果 wan6 被删除过且原文件中不再存在，则恢复
    if not has_pppoe and saved_wan6_lines:
        has_wan6 = any(_uci_is_section(l, 'interface', 'wan6') for l in new_lines)
        if not has_wan6:
            new_lines.append('\n')
            new_lines.extend(saved_wan6_lines)

    # 如果文件中没有 wan 块，在末尾追加
    has_wan_block = any(_uci_is_section(l, 'interface', 'wan') for l in new_lines)
    if not has_wan_block:
        new_lines.append('\n')
        if has_pppoe:
            new_lines.append("config interface 'wan'\n")
            new_lines.append(f"\toption device '{wan_device}'\n")
            new_lines.append(f"\toption proto 'pppoe'\n")
            new_lines.append(f"\toption username '{pppoe_username}'\n")
            new_lines.append(f"\toption password '{pppoe_password}'\n")
            new_lines.append(f"\toption ipv6 'auto'\n")
            new_lines.append(f"\toption mtu '1492'\n")
        else:
            new_lines.append("config interface 'wan'\n")
            new_lines.append(f"\toption device '{wan_device}'\n")
            new_lines.append(f"\toption proto 'dhcp'\n")

    # 如果没有 wan6 块，在末尾追加
    has_wan6_block = any(_uci_is_section(l, 'interface', 'wan6') for l in new_lines)
    if not has_wan6_block:
        new_lines.append('\n')
        new_lines.append("config interface 'wan6'\n")
        new_lines.append(f"\toption device '{wan_device}'\n")
        new_lines.append("\toption proto 'dhcpv6'\n")

    # ── 落盘：校验 + 原子替换（P1-29）─────────────────────────────
    #
    # 原来是 `open(path, 'w')` 原地 truncate 重写：写一半断电，
    # /etc/config/network 就是半截 ⇒ UCI 丢掉整个 network 段 ⇒ 整机失联。
    # 现在是「先拼内容 → 校验 → 写 tmp → os.replace」，
    # 任何一步失败原文件都原封不动。
    new_content = ''.join(new_lines)
    ok, err = _validate_network_config_content(''.join(lines), new_content)
    if not ok:
        # 校验不过 = 拒绝写入，而不是「写进去再说」。
        # 这条错误会一路冒到 save_network_config（ValueError → 400），
        # 用户能直接看到「因为什么没保存」。
        print(f'[ERROR] 网络配置校验未通过，已拒绝写入 {path}: {err}', flush=True)
        raise ValueError(err)
    _atomic_write_network_config(path, new_content)


# === 网络配置 API ===

@app.route('/api/network/interfaces', methods=['GET'])
def get_interfaces():
    """获取可用网络接口列表"""
    interfaces = []
    net_path = '/sys/class/net'
    for name in os.listdir(net_path):
        if name == 'lo':
            continue
        state_path = os.path.join(net_path, name, 'operstate')
        state = 'unknown'
        if os.path.exists(state_path):
            with open(state_path) as f:
                state = f.read().strip()
        interfaces.append({'name': name, 'state': state})
    interfaces.sort(key=lambda x: x['name'])
    return jsonify({"success": True, "interfaces": interfaces})


def _detect_wan_interface_for_config(config=None, lan_if=None):
    """按当前配置的 lan_if 与模块路径常量探测 WAN 接口。"""
    cfg = config if isinstance(config, dict) else {}
    if not lan_if:
        lan_if = _safe_iface(cfg.get('lan_if'), 'br-lan')
    return wan_detect.detect_wan_interface(
        lan_if=lan_if,
        network_conf_path=NETWORK_CONF_PATH,
        sys_net_dir=SYSFS_NET_ROOT,
    )


def _correct_legacy_wan_if_on_startup():
    """启动纠偏：旧配置写死 pppoe-wan 但机器实际非 PPPoE 时改成真实物理口。

    只写配置不重下发规则（启动阶段重下发风险太大）。返回 [INFO] 文案或空串。
    """
    if not os.path.exists(CONFIG_PATH):
        return ''
    wc = load_config()
    if (platform_mode.is_linux_server(wc)
            or str(wc.get('wan_if_mode') or 'auto') == 'manual'
            or str(wc.get('wan_if') or '') != 'pppoe-wan'):
        return ''
    det = _detect_wan_interface_for_config(wc)
    if (det.get('source') not in ('uci_wan', 'default_route', 'non_lan_physical')
            or det.get('is_pppoe') or not det.get('wan_if')):
        return ''
    wc['wan_if'] = det['wan_if']
    save_config(wc)
    return (f"WAN 接口自动纠偏: pppoe-wan -> {det['wan_if']}"
            f"（依据: {det.get('source')}: {det.get('reason')}）")


@app.route('/api/network/config', methods=['GET'])
def get_network_config():
    """读取 OpenWrt 网络配置"""
    try:
        config = parse_uci_config(NETWORK_CONF_PATH)
        config['lan_ip6'] = get_lan_ipv6()
    except FileNotFoundError:
        return jsonify({"success": True, "message": "网络配置文件不存在，显示默认值", **dict(
            lan_device='', lan_proto='', lan_ipaddr='', lan_netmask='',
            wan_device='', wan_proto='', wan_pppoe_username='', wan_pppoe_password='',
            wan_pppoe=False, lan_ip6='',
        )})
    except Exception as e:
        return jsonify({"success": False, "message": f"读取网络配置失败: {str(e)}"}), 500
    return jsonify({"success": True, **config})


@app.route('/api/network/wan-detect', methods=['GET'])
def get_wan_detect():
    """只读返回 4 级 WAN 探测结果与当前配置对比（受全局鉴权保护）。"""
    try:
        web_config = load_config()
        detected = _detect_wan_interface_for_config(web_config)
        configured = str(web_config.get('wan_if') or '')
        mode = str(web_config.get('wan_if_mode') or 'auto')
        return jsonify({
            "success": True,
            "wan_if": detected.get("wan_if", ""),
            "source": detected.get("source", ""),
            "reason": detected.get("reason", ""),
            "is_pppoe": bool(detected.get("is_pppoe")),
            "candidates": detected.get("candidates", []),
            "lan_members": detected.get("lan_members", []),
            "configured_wan_if": configured,
            "wan_if_mode": mode,
            "mismatch": bool(detected.get("wan_if")
                             and detected.get("wan_if") != configured),
        })
    except Exception as e:
        return jsonify({"success": False,
                        "message": f"WAN 接口探测失败: {e}"}), 500


@app.route('/api/network/resolve-ipv6', methods=['GET'])
def resolve_network_ipv6():
    """按 IPv4 只读解析设备的 IPv6 候选地址（需要登录）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    ip4 = (request.args.get('ip4') or '').strip()
    try:
        result = device_info.resolve_ipv6_for_ipv4(ip4)
    except ValueError:
        return jsonify({'success': False, 'code': 'INVALID_IP4',
                        'message': '请输入合法的 IPv4 地址'}), 400
    return jsonify({'success': True, 'data': result})


def _ensure_lan_essentials(path, has_pppoe=False):
    """确保 LAN 接口关键字段存在，防止配置丢失导致路由器失联"""
    with open(path, 'r') as f:
        content = f.read()
    lan_block, lan_start, lan_end = _uci_find_section(content, 'interface', 'lan')
    if lan_block is None:
        return
    defaults = {
        'ipaddr': '192.168.100.1',
        'netmask': '255.255.255.0',
        'proto': 'static',
        'device': 'br-lan',
        'ip6assign': '60',
    }
    needs_update = False
    for key, default in defaults.items():
        # 用 _uci_has_option 而不是 f'option {key}' —— 后者要求精确串，
        # 用户写成 `option  ipaddr`（多一个空格）就被判成「字段不存在」
        # ⇒ 这里会往段里**追加一份默认值的重复 option**，
        # 用户的真实 IP 被默认值覆盖 ⇒ 路由器失联。
        if not _uci_has_option(lan_block, key):
            needs_update = True
            break
    # PPPoE 模式下强制 LAN proto 为 static
    if has_pppoe and re.search(r"option\s+proto\s+'dhcp'", lan_block):
        lan_block = re.sub(r"option\s+proto\s+'dhcp'", "option proto 'static'", lan_block)
        needs_update = True
    if needs_update:
        for key, default in defaults.items():
            if not _uci_has_option(lan_block, key):
                lan_block = lan_block.rstrip('\n') + f"\n\toption {key} '{default}'\n"
        # 按**偏移**写回，而不是 content.replace(段文本) ——
        # replace 会把文件里所有相同的段文本一起换掉（不止 LAN 段）。
        new_content = content[:lan_start] + lan_block + content[lan_end:]
        # 这也是 /etc/config/network ⇒ 同样必须「校验 + 原子替换」（P1-29）。
        # 原地 truncate 重写的话，写一半断电就只剩半截 LAN 段，
        # 路由器当场没有 LAN 地址 —— 而这一步恰恰是在**抢救**失联。
        ok, err = _validate_network_config_content(content, new_content)
        if not ok:
            print(f'[ERROR] 补全 LAN 关键字段后校验未通过，已拒绝写入 {path}: {err}',
                  flush=True)
            raise ValueError(err)
        _atomic_write_network_config(path, new_content)


@app.route('/api/network/config', methods=['POST'])
def save_network_config():
    """保存 OpenWrt 网络配置"""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    try:
        # PPPoE 拨号模式下，检查防火墙规则是否已应用
        if data.get('wan_pppoe', False):
            result = subprocess.run(['nft', 'list', 'set', 'inet', 'fw4', 'allowed4'],
                                    capture_output=True, text=True, timeout=5)
            if result.returncode != 0:
                return jsonify({
                    "success": False,
                    "message": "防火墙规则未生效，PPPoE 拨号成功后将无防火墙保护。请先配置好防火墙规则并点击\"应用规则\"，再\"保存网络配置\"。",
                    "code": "RULES_NOT_APPLIED"
                }), 400
        update_uci_wan_config(NETWORK_CONF_PATH, data)
        if data.get('wan_pppoe', False):
            _ensure_lan_essentials(NETWORK_CONF_PATH, has_pppoe=True)
        # 同步 LAN IP 到 Web 配置
        web_config = load_config()
        web_dirty = False
        with open(NETWORK_CONF_PATH, 'r') as f:
            content = f.read()
        lan_block, _ls, _le = _uci_find_section(content, 'interface', 'lan')
        if lan_block:
            new_ip = ''
            for line in lan_block.splitlines():
                kind, key, val = _uci_option_of(line)
                if kind == 'option' and key == 'ipaddr':
                    new_ip = val
                    break
            if new_ip and web_config.get('router_ip4') != new_ip:
                web_config['router_ip4'] = new_ip
                web_dirty = True

        # WAN 接口联动：auto 模式下随 PPPoE 开关切换；manual 模式不动。
        synced_wan = ''
        if str(web_config.get('wan_if_mode') or 'auto') != 'manual':
            lan_if = _safe_iface(web_config.get('lan_if'), 'br-lan')
            if data.get('wan_pppoe', False):
                new_wan = 'pppoe-wan'
            else:
                detected = _detect_wan_interface_for_config(
                    web_config, lan_if=lan_if)
                new_wan = detected.get('wan_if') or ''
                if not new_wan:
                    cand = str(data.get('wan_device') or '').strip()
                    if (cand and _RE_IFACE.match(cand)
                            and not wan_detect.is_excluded_interface(
                                cand, lan_if,
                                detected.get('lan_members') or [])):
                        new_wan = cand
            if new_wan and new_wan != str(web_config.get('wan_if') or ''):
                web_config['wan_if'] = new_wan
                web_dirty = True
                synced_wan = new_wan
        if web_dirty:
            save_config(web_config)
        message = "网络配置已保存（需重启网络生效）"
        if synced_wan:
            message = (f"网络配置已保存，WAN 接口已同步为 {synced_wan}"
                       "（请前往防火墙规则页应用规则生效）")
        return jsonify({
            "success": True,
            "message": message,
            "wan_if": web_config.get("wan_if", ""),
            "wan_if_changed": bool(synced_wan),
        })
    except ValueError as e:
        # 配置本身不合法（例如单网卡机器上要求开 PPPoE）属于客户端问题，
        # 走 400 + 明确 code，别混进 500 让前端只显示一句"保存失败"，
        # 用户根本不知道是自己这台机器没有第二张网卡。
        return jsonify({"success": False, "code": "INVALID_NETWORK", "message": str(e)}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/network/lan-members', methods=['GET'])
def get_lan_members():
    """读 LAN 桥的成员口 + 本机可加入的物理口。

    为什么单独一个接口：LAN 成员口是「桥的成员」，
    和「LAN 接口的 IP / WAN 拨号」是两回事 ——
    混在 /api/network/config 里会让前端把两种东西搅在一起。
    """
    path = NETWORK_CONF_PATH
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        return jsonify({"success": False, "message": f"读取网络配置失败: {e}"}), 500

    bridge = _lan_bridge_device(text)
    if not bridge:
        return jsonify({
            "success": False,
            "code": "NO_LAN_BRIDGE",
            "message": ("本机 LAN 不是桥配置（找不到 br-lan 之类的桥设备），"
                        "无法在面板里增删成员口，请到 OpenWrt 里手工配置。"),
        }), 400

    members = _lan_bridge_ports(text, bridge)
    reserved = _reserved_lan_devices(text, bridge)
    wan_dev = _wan_config_device(text)
    if not wan_dev:
        # wan 段没写 option device（netifd 自动挑）⇒ 看内核的默认路由
        route_dev = _default_route_dev()
        if route_dev and _is_physical_iface(route_dev):
            wan_dev = route_dev
    try:
        names = sorted(os.listdir(SYSFS_NET_ROOT))
    except OSError:
        names = []

    candidates = []
    for n in names:
        if n == 'lo' or n == bridge:
            continue
        if not _is_physical_iface(n):
            continue
        mac = ''
        state = ''
        try:
            with open(os.path.join(SYSFS_NET_ROOT, n, 'address')) as f:
                mac = f.read().strip()
        except OSError:
            pass
        try:
            with open(os.path.join(SYSFS_NET_ROOT, n, 'operstate')) as f:
                state = f.read().strip()
        except OSError:
            pass
        if n in members:
            role = 'lan'
        elif n == wan_dev:
            role = 'wan'
        elif n in reserved:
            role = 'reserved'
        else:
            role = 'free'
        # key 用 MAC：接口名会变、角色会变，MAC 不会 ⇒ 天然唯一
        # （前端 x-for 的 :key 只认 id/key/ip 这类唯一字段，见
        #  tests/test_frontend_xfor_keys.js）
        candidates.append({'name': n, 'key': mac, 'mac': mac,
                            'state': state, 'role': role})

    return jsonify({
        "success": True,
        "bridge": bridge,
        "members": members,
        "candidates": candidates,
    })


@app.route('/api/network/lan-members', methods=['POST'])
def save_lan_members():
    """改 LAN 桥的成员口。

    ⚠ 这里的失败模式是「整机失联」：
      · 把 WAN 口划进 LAN 桥 ⇒ WAN 没口了 ⇒ 断网；
      · 把 LAN 桥的成员清空 ⇒ 桥没 IP ⇒ 管理口失联，路由器变砖。
    ⇒ 校验必须比「看起来对」更严，而且要能回滚：
      1. 成员必须都是本机**真实存在**的物理网卡；
      2. 成员不得包含任何被非 LAN 接口占用的口（WAN 等）；
      3. 成员不得为空（空桥 = 没有 IP = 失联）；
      4. 写完**回读**校验，对不上立刻回滚。
    """
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    raw = data.get('members')
    if not isinstance(raw, list) or not raw:
        return jsonify({
            "success": False,
            "code": "INVALID_MEMBERS",
            "message": "成员口列表不能为空（清空 LAN 桥会让路由器失联）",
        }), 400

    path = NETWORK_CONF_PATH
    try:
        with open(path) as f:
            old = f.read()
    except OSError as e:
        return jsonify({"success": False, "message": f"读取网络配置失败: {e}"}), 500

    bridge = _lan_bridge_device(old)
    if not bridge:
        return jsonify({
            "success": False,
            "code": "NO_LAN_BRIDGE",
            "message": ("本机 LAN 不是桥配置（找不到 br-lan 之类的桥设备），"
                        "无法在面板里增删成员口，请到 OpenWrt 里手工配置。"),
        }), 400

    reserved = _reserved_lan_devices(old, bridge)
    members = []
    for m in raw:
        if not isinstance(m, str):
            return jsonify({"success": False, "code": "INVALID_MEMBERS",
                            "message": "成员口必须是接口名"}), 400
        m = m.strip()
        if not m or m in members:
            continue
        if not _is_physical_iface(m):
            return jsonify({
                "success": False,
                "code": "INVALID_MEMBERS",
                "message": f"{m} 不是物理网卡，不能加进 LAN 桥",
            }), 400
        if not os.path.exists(os.path.join(SYSFS_NET_ROOT, m)):
            return jsonify({
                "success": False,
                "code": "INVALID_MEMBERS",
                "message": f"{m} 在本机不存在",
            }), 400
        if m in reserved:
            return jsonify({
                "success": False,
                "code": "PORT_RESERVED",
                "message": (f"{m} 已被 WAN 或其它接口占用，不能划进 LAN 桥"
                            f"（划走会让路由器断网）"),
            }), 400
        members.append(m)
    if not members:
        return jsonify({"success": False, "code": "INVALID_MEMBERS",
                        "message": "成员口列表不能为空"}), 400

    new = _rewrite_bridge_ports(old, bridge, members)
    if new is None:
        return jsonify({"success": False,
                        "message": f"在网络配置里找不到 {bridge} 的桥段"}), 500
    ok, err = _validate_network_config_content(old, new)
    if not ok:
        return jsonify({"success": False, "code": "INVALID_NETWORK",
                        "message": err}), 400

    # 备份必须留着（出事了要靠它回滚），而且**权限要跟原文件一致** ——
    # 里面有 PPPoE 拨号口令（见 update_uci_wan_config 里的同一段说明）。
    _ensure_file_mode(path + '.backup', _network_config_mode(path))
    shutil.copy(path, path + '.backup')
    try:
        os.chmod(path + '.backup', _network_config_mode(path))
    except OSError:
        pass

    try:
        _atomic_write_network_config(path, new)
    except Exception as e:
        # 原子写失败 ⇒ 原文件原封不动（tmp 只是垃圾），不用回滚
        return jsonify({"success": False,
                        "message": f"写入网络配置失败，原配置未改动: {e}"}), 500

    # 回读校验：写进去的必须真的生效，对不上就回滚。
    try:
        with open(path) as f:
            written = f.read()
    except OSError:
        written = ''
    got = _lan_bridge_ports(written, bridge)
    if sorted(got) != sorted(members):
        try:
            _atomic_write_network_config(path, old)
        except Exception as e:
            print(f'[ERROR] LAN 成员口回滚失败（{e}），'
                  f'备份在 {path}.backup', flush=True)
            return jsonify({"success": False,
                            "message": (f"写入后校验不一致且回滚失败，"
                                        f"请用 {path}.backup 手动恢复")}), 500
        return jsonify({"success": False,
                        "message": "写入后校验不一致，已回滚到原配置"}), 500

    # 刷新接口名钉定映射表：新加入的口必须被钉住，
    # 否则下次重启它照样会漂（接口名漂了，这个绑定又白改）。
    _refresh_iface_pin_map()

    # auto 模式下 LAN 桥成员变化可能改变独立 WAN 口，重算并同步。
    synced_wan = ''
    current_wan = ''
    try:
        if os.path.exists(CONFIG_PATH):
            web_config = load_config()
            current_wan = str(web_config.get('wan_if') or '')
            if str(web_config.get('wan_if_mode') or 'auto') != 'manual':
                detected = _detect_wan_interface_for_config(
                    web_config, lan_if=bridge)
                changed, new_wan, _note = wan_detect.sync_wan_if_in_config(
                    web_config, detected)
                if changed:
                    save_config(web_config)
                    synced_wan = new_wan
                    current_wan = new_wan
    except Exception as e:
        print(f'[WARN] LAN 成员口保存后同步 WAN 接口失败（不影响保存结果）: '
              f'{type(e).__name__}: {e}', flush=True)

    message = "LAN 成员口已保存（需重启网络生效，期间会断网）"
    if synced_wan:
        message = (f"LAN 成员口已保存（需重启网络生效，期间会断网），"
                   f"WAN 接口已同步为 {synced_wan}"
                   "（请前往防火墙规则页应用规则生效）")
    return jsonify({
        "success": True,
        "bridge": bridge,
        "members": members,
        "wan_if": current_wan,
        "wan_if_changed": bool(synced_wan),
        "message": message,
    })


@app.route('/api/network/restart', methods=['POST'])
def restart_network():
    """重启网络服务，然后走统一下发路径把防火墙规则装回去。

    为什么必须改成调 _apply_ruleset 而不再自己写文件跑 nft：
    原实现是 `build_rules` → `open(RULES_PATH,'w')` → `nft -f`，四样全缺 ——
      · 不查 _config_corrupted()：配置损坏时把 DEFAULT_CONFIG（敲门端口 1/2/3/4、
        转发指向 192.168.4.226）直接下发，实测返回 200「防火墙规则已重新应用」
      · 不持 _FW_APPLY_LOCK：可与看门狗的 nft -f 交叉执行
      · open(...,'w') 是 truncate+write 非原子：与 os.replace 交叉会读到半截文件
      · 没有 nft -c 预检、没有 .lastgood 备份

    顺序也从「先写文件再重启网络」改成「先重启网络再下发」：网络重启会重载
    fw4 并冲掉规则集，所以下发必须发生在重启之后。_apply_ruleset 自己会写
    RULES_PATH，init 脚本开机兜底照样能用。
    """
    try:
        config = load_config()
        # 重启网络会重载 fw4 并冲掉当前规则集 —— 先确认能下发，再去重启。
        # 顺序反过来会出现「网络已经断了、规则却装不回来」的窗口：
        # 守卫只在 _apply_ruleset 里，而那时 damage 已经造成。
        bad, err = _config_corrupted()
        if bad:
            return jsonify({"success": False, "code": "CONFIG_CORRUPTED",
                            "message": _CORRUPT_REFUSAL.format(err=err, path=CONFIG_PATH)}), 500
        subprocess.run(['/etc/init.d/network', 'restart'],
                       capture_output=True, text=True, timeout=30)
        # 等待网络接口恢复（阻塞 5s 是可接受的，后续要加载 nft 规则）
        time.sleep(5)
        # 网络重启可能换掉本机 LAN 地址（LAN 走 DHCP 时会换租）
        # ⇒ 本地解析那条记录得跟着改成新的地址，否则域名还指向旧 IP。
        try:
            _dns_msg = _sync_local_domain_resolution(config)
            if not _dns_msg.get('ok'):
                print('[WARN] 网络重启后本地解析同步失败: %s'
                      % _dns_msg.get('message'), flush=True)
        except Exception as e:      # noqa: BLE001
            print('[WARN] 网络重启后本地解析同步异常: %s: %s'
                  % (type(e).__name__, e), flush=True)
        ok, message = _apply_ruleset(config)
        if not ok:
            return jsonify({"success": False, "message":
                            f"网络已重启，但防火墙规则未生效，{message}"}), 500
        return jsonify({"success": True, "message": "网络已重启，防火墙规则已重新应用"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# init 脚本写的开机恢复状态文件（P1-34）。
# 路径写死，不接受请求参数 —— 跟其它系统文件一样。
RECOVERY_STATUS_FILE = os.environ.get(
    "NFTABLES_WEB_RECOVERY_STATUS", "/var/run/nftables-web-recovery.status")


def _read_recovery_status():
    """读 init 脚本写的开机恢复状态。读不到/内容不认识时返回 None。

    文件格式是 key=value（init 脚本写）：
        state=ok|degraded|failed
        reason=为什么
        ts=什么时候
        source=init

    ⚠️ 读不到**不等于**没问题，但也**不等于**有问题 ——
    文件可能还没写过（首次开机前），也可能这台设备根本没装 init 脚本。
    所以返回 None，让前端显示「未知」，**不谎报成功**。
    """
    try:
        with open(RECOVERY_STATUS_FILE, 'r', errors='replace') as f:
            raw = f.read(4096)
    except OSError:
        return None
    out = {}
    for line in raw.splitlines():
        if '=' not in line:
            continue
        k, v = line.split('=', 1)
        k = k.strip()
        if k and k.replace('_', '').isalnum():
            out[k] = v.strip()
    state = out.get('state', '')
    if state not in ('ok', 'degraded', 'failed'):
        return None
    return {
        'state': state,
        'reason': out.get('reason', ''),
        'ts': out.get('ts', ''),
        'source': out.get('source', 'init'),
    }


@app.route('/api/firewall/status', methods=['GET'])
def get_firewall_status():
    """检测 fw4 和 nftables 运行状态"""
    try:
        # 检测 fw4 状态
        result = subprocess.run(['/etc/init.d/firewall', 'status'],
                                capture_output=True, text=True, timeout=5)
        fw4_active = 'inactive' not in result.stdout

        # 检测 nftables 是否已配置（检查 allowed4 set 是否存在）
        result2 = subprocess.run(['nft', 'list', 'set', 'inet', 'fw4', 'allowed4'],
                                 capture_output=True, text=True, timeout=5)
        nftables_loaded = result2.returncode == 0

        # init 脚本检测
        init_exists = os.path.exists('/etc/init.d/nftables-web')

        init_enabled = False
        if init_exists:
            r = subprocess.run(['/etc/init.d/nftables-web', 'enabled'],
                               capture_output=True, text=True, timeout=5)
            init_enabled = r.returncode == 0

        # 检查 init 脚本是否包含 fw4 stop（最新版本）
        init_has_fw4_stop = False
        if init_exists:
            with open('/etc/init.d/nftables-web', 'r') as f:
                init_content = f.read()
            init_has_fw4_stop = 'firewall stop' in init_content and 'firewall disable' in init_content

        # init 脚本的开机恢复状态（P1-34 的「上报」那一半）
        #
        # init 侧在开机恢复规则集失败时会把状态写进
        # /var/run/nftables-web-recovery.status（key=value，0600 root:root）：
        #   state=ok|degraded|failed   reason=为什么   ts=什么时候   source=init
        #
        # 没有它的话，面板只看得见「规则集文件在不在」，看不见
        # 「系统现在跑的**是不是过期策略**」—— 这正是 P1-34 的原话：
        # 「开机加载失败会把设备永久钉死在过期 .lastgood 策略上，面板仍报成功」。
        recovery = _read_recovery_status()

        return jsonify({
            "success": True,
            "fw4_active": fw4_active,       # true=fw4在运行(红点), false=已停止(绿点)
            "nftables_loaded": nftables_loaded,  # true=已配置(绿点), false=未配置(红点)
            "init_exists": init_exists,
            "init_enabled": init_enabled,
            "init_has_fw4_stop": init_has_fw4_stop,
            "init_up_to_date": init_exists and init_enabled and init_has_fw4_stop,
            "recovery": recovery,
            # 非 ok 就是「现在跑的策略不是我们想要的那个」——
            # degraded = 回退到 .lastgood（上一版策略），failed = 连它都不可用。
            "recovery_degraded": bool(recovery and recovery.get('state') != 'ok'),
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/firewall/repair-init', methods=['POST'])
def repair_init_script():
    """重新安装 init 脚本"""
    try:
        import shutil
        src = '/opt/nftables-web-v2/backend/nftables-web.init'
        dst = '/etc/init.d/nftables-web'
        if not os.path.exists(src):
            return jsonify({"success": False, "message": "源脚本不存在"}), 400
        shutil.copy2(src, dst)
        os.chmod(dst, 0o755)
        subprocess.run(['/etc/init.d/nftables-web', 'enable'],
                       capture_output=True, text=True, timeout=5)
        return jsonify({"success": True, "message": "init 脚本已修复并启用开机自启"})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


def _restore_lastgood_rules():
    """回滚：恢复上一版自定义规则文件并重新加载。

    自定义规则集以 `flush ruleset` 开头、完全接管规则表，因此不能用 fw4 回滚
    （fw4 会重新生成 table inet fw4 并与自定义规则冲突）。正确做法是恢复上一版
    自定义规则；连上一版都不可用时退到 _apply_basic_lockdown() 的最小防护。

    返回 (state, message)。**state 必须如实反映实际结果**，因为调用方要把它
    映射成给用户看的文案：曾经把「恢复上一版」和「套用最小兜底」压成一个 bool，
    导致最坏情况（fw4 已停、新规则没装上、兜底也没装上 = 路由器裸奔）
    被描述成「已启用最小兜底防护」，用户据此以为安全了。
      'lastgood' —— 已恢复到上一版自定义规则
      'lockdown' —— 只套用了最小兜底（端口转发/敲门等规则全丢）
      'failed'   —— 什么都没恢复，路由器当前可能无任何防火墙
    """
    backup = RULES_PATH + '.lastgood'
    if os.path.exists(backup):
        try:
            # 用 copy 而不是 os.replace/move：回滚失败时（nft -f 非 0）如果
            # 把 .lastgood 搬走了，这份唯一的回滚材料就没了 —— 再出一次故障
            # 就只能退到 _apply_basic_lockdown，端口转发/敲门规则全丢。
            # 搬走的代价是「回滚成功后 .lastgood 消失」，留着没有额外成本。
            shutil.copy(backup, RULES_PATH)
            res = subprocess.run(['nft', '-f', RULES_PATH],
                                 capture_output=True, text=True, timeout=30)
            if res.returncode == 0 and not _ruleset_is_empty():
                print('[OK] 已回滚到上一版自定义规则', flush=True)
                return 'lastgood', '已回滚到上一版规则'
            # 回滚没生效：把 RULES_PATH 恢复到「上一版的备份」内容，
            # 至少磁盘上的材料还在，下次还能再试一次。
            print(f'[WARN] 回滚后 nft -f 返回 {res.returncode if res else "超时"}，'
                  f'已保留 .lastgood 供下次重试', flush=True)
        except Exception as e:
            print(f'[WARN] 回滚上一版规则失败: {type(e).__name__}: {e}', flush=True)
    if _apply_basic_lockdown():
        print('[WARN] 无可用历史规则，已套用最小兜底防护（端口转发/敲门规则未生效）', flush=True)
        return 'lockdown', ('无历史规则可回滚，已套用最小兜底防护；'
                            '端口转发/敲门等规则当前未生效，请尽快重新应用')
    print('[ERROR] 回滚失败：无历史规则且最小兜底也未生效，路由器当前可能无防火墙', flush=True)
    return 'failed', ('回滚失败：无历史规则且最小兜底也未生效，'
                      '路由器当前可能处于无防火墙状态，请立即通过 SSH 手工执行 '
                      'nft -f /etc/nftables.d/99-custom-rules.nft')


def _apply_ruleset(config):
    """把 config 生成成规则并安全加载。返回 (ok, message)。

    流程：生成 -> 写临时文件 -> `nft -c` 语法预检 -> 原子替换 -> 停 fw4 ->
    `nft -f` -> 失败则回滚到上一版（再失败退到最小兜底防护）。

    反代规则增删改、网关配置、/api/rules/apply、/api/network/restart 共用本函数，
    避免出现「某条路径跳过了校验和回滚」的不一致。

    守卫也放在这里，而不是挂在单个 HTTP 端点上。原来 `_config_corrupted_response()`
    全库只有 /api/rules/apply 一个调用点，于是同一份损坏配置下：
        /api/rules/apply   → 500 拒绝下发 ✅
        /api/network/restart → 200 照常下发（自己写文件自己跑 nft -f）
        /api/gateway/config  → 200 下发并把 DEFAULT_CONFIG 写回磁盘
    沉到公共路径后，无论从哪个门进来都会撞上。
    """
    # 在取锁之前判断：这是一次纯内存检查，没有理由占着锁。
    # 看门狗（_auto_recover_ruleset_if_empty）自己也会查一遍并退到
    # .backup / basic lockdown，所以这里拦它不会影响自愈能力。
    bad, err = _config_corrupted()
    if bad:
        print(f'[ERROR] 配置损坏（{err}），拒绝按默认配置下发 nft 规则', flush=True)
        return False, _CORRUPT_REFUSAL.format(err=err, path=CONFIG_PATH)

    # 与看门狗共用锁：两个 nft -f 交叉执行会得到无法预测的中间规则集，
    # 而且看门狗的 _try_apply_rules_file 与这里的回滚逻辑会互相覆盖文件。
    _FW_APPLY_LOCK.acquire()
    try:
        return _apply_ruleset_locked(config)
    finally:
        _FW_APPLY_LOCK.release()


def _ruleset_perm_guard():
    """检查规则集所在目录与规则集文件本身的权限与属主。返回 (ok, msg)。

    为什么要有这道（纵深防御）
    ------------------------
    nft 是**以 root 读** RULES_PATH 并加载的。如果这个文件、或它所在的目录，
    能被非 root 用户写/替换，那么本地低权用户就能把自己的内容当成规则集
    让 root 执行 —— 这是提权。

    触发前提是「机器上已有低权用户」+「目录或文件可写」，概率不高，
    但**代价是提权**，值得加一道。

    三件事
    ------
    ① 目录不能 group/other 可写（可写 ⇒ 可替换规则集文件）
       —— 权限过宽就**收紧到 0755**（自愈），而不是拒绝：
       目录权限过宽通常是 umask/历史遗留，收紧不会打断任何功能。
    ② 规则集文件的属主必须是 root
       —— 不是 root 拥有的文件，root 不该加载它 ⇒ **拒绝**（fail-closed）。
       只在当前进程是 root 时才查：非 root 环境既加载不了 nft 规则，
       也没资格要求文件属主（否则开发机上的测试会被这条误伤）。
    ③ 备份材料（.backup / .lastgood）不能 group/other 可读
       —— 规则集里有白/黑名单 IP 与信任 IP，敏感度与本体一致。
       老版本建的 .backup 是 0644（world-readable），这里一并收口。
    """
    d = os.path.dirname(RULES_PATH) or '/'
    try:
        st = os.stat(d)
    except OSError as e:
        return False, f'规则集目录不可访问: {e}'
    if st.st_mode & 0o022:
        try:
            os.chmod(d, 0o755)
            print(f'[WARN] 规则集目录 {d} 权限过宽，已收紧到 0755', flush=True)
        except OSError as e:
            return False, f'规则集目录权限过宽且无法收紧: {e}'
    if os.path.exists(RULES_PATH):
        try:
            st = os.stat(RULES_PATH)
        except OSError as e:
            return False, f'规则集文件不可访问: {e}'
        if os.geteuid() == 0 and st.st_uid != 0:
            return False, (f'规则集文件 {RULES_PATH} 的属主是 uid {st.st_uid}，不是 root'
                           f' —— 可能已被篡改，拒绝加载（请人工检查该文件）')
        if st.st_mode & 0o022:
            _ensure_file_mode(RULES_PATH, 0o600)
            print(f'[WARN] 规则集文件 {RULES_PATH} 权限过宽，已收紧到 0600', flush=True)
    for p in (RULES_PATH + '.backup', RULES_PATH + '.lastgood'):
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mode & 0o077:
            _ensure_file_mode(p, 0o600)
            print(f'[WARN] {p} 权限过宽，已收紧到 0600', flush=True)
    return True, ''


def _apply_ruleset_locked(config):
    """_apply_ruleset 的实现体。调用方必须已持有 _FW_APPLY_LOCK。"""
    rules = build_rules(config)
    os.makedirs(os.path.dirname(RULES_PATH), exist_ok=True)
    # 权限/属主守卫：nft 以 root 读这个文件，文件或目录可被低权用户写
    # 就等于给了他们一个「让 root 执行我的内容」的口子（条目 43）。
    _perm_ok, _perm_msg = _ruleset_perm_guard()
    if not _perm_ok:
        return False, _perm_msg

    # 确保 include 所需的文件存在（避免因文件缺失导致校验失败）
    if config.get("china_ip_block", False):
        os.makedirs('/etc/nftables', exist_ok=True)
        if not os.path.exists('/etc/nftables/china-ips.nft'):
            open('/etc/nftables/china-ips.nft', 'w').close()

    # 1. 先写临时文件做语法预检（nft -c 只检查不执行），校验通过才落到正式路径
    tmp_path = RULES_PATH + '.tmp'
    # 规则集里含白/黑名单 IP 与信任 IP，权限不该由 umask 决定。
    # tmp 落盘就是 0600 ⇒ os.replace 之后正式规则集也是 0600
    # （nft 以 root 读，不受影响）。
    _ensure_file_mode(tmp_path, 0o600)
    with open(tmp_path, 'w') as f:
        f.write(rules)
    try:
        check = subprocess.run(['nft', '-c', '-f', tmp_path],
                               capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        _unlink_quiet(tmp_path)
        return False, "nft 语法校验超时，未应用"
    except (FileNotFoundError, OSError) as e:
        _unlink_quiet(tmp_path)
        return False, f"无法执行 nft 命令: {e}"
    if check.returncode != 0:
        _unlink_quiet(tmp_path)
        return False, f"规则语法错误，未应用: {check.stderr or check.stdout}"

    # 2. 备份当前落盘版本（供 nft -f 失败时回滚），再原子替换
    lastgood = RULES_PATH + '.lastgood'
    had_old = os.path.exists(RULES_PATH)
    if had_old:
        try:
            shutil.copy(RULES_PATH, lastgood)
            # .lastgood 是回滚材料，权限同样不该由 umask 决定
            os.chmod(lastgood, 0o600)
        except OSError as e:
            # 备份失败 = 没有回滚材料。接下来的 os.replace 会把旧文件覆盖掉，
            # 万一 nft -f 再失败就什么都恢复不了。所以这里直接中止。
            # （此前是把 had_old 改成 False 继续往下走：失败分支看到
            #  not had_old 就把刚写好的 RULES_PATH 删掉，而 .lastgood 从没
            #  创建过 —— 结果是磁盘上既没有旧规则也没有新规则。）
            print(f'[ERROR] 备份旧规则失败，已中止应用（避免无回滚材料时覆盖现有规则）: {e}',
                  flush=True)
            _unlink_quiet(tmp_path)
            return False, f'备份现有规则失败，已中止应用（未改动现有规则）: {e}'
        # 备份必须真的可读。copy 返回成功不等于内容写全了（磁盘满、权限、
        # 配额都可能），拿一个打不开的备份当回滚材料比没有更危险。
        try:
            with open(lastgood, 'rb') as bf:
                bf.read(1)
        except OSError as e:
            print(f'[ERROR] 备份校验失败，已中止应用: {e}', flush=True)
            _unlink_quiet(tmp_path)
            return False, f'备份现有规则校验失败，已中止应用（未改动现有规则）: {e}'
    os.replace(tmp_path, RULES_PATH)

    # 3. 首次应用前额外备份一次完整 ruleset（仅当 backup 不存在时）
    #
    # ⚠️ 路径用 `RULES_PATH + '.backup'` 而不是写死
    # `/etc/nftables.d/99-custom-rules.nft.backup`（2026-11-08 改）：
    #   ① 上面 `_config_corrupted()` 检查的正是 `RULES_PATH + '.backup'` ——
    #      写死路径时两者**不是同一个文件**（RULES_PATH 可被环境变量改），
    #      检查的那个备份压根不会被创建。
    #   ② 写死的路径没法在测试里隔离（会真写进本机 /etc）。
    # 默认部署下 RULES_PATH = /etc/nftables.d/99-custom-rules.nft
    # ⇒ 拼出来的路径与原来**完全一样**，行为不变。
    _rules_backup = RULES_PATH + '.backup'
    if not os.path.exists(_rules_backup):
        try:
            # 注意：stdout= 与 capture_output=True 互斥，同时传会抛
            # TypeError("stdout and stderr arguments may not be used with
            # capture_output")，导致这份备份从来就没成功写过
            with open(_rules_backup, 'w') as bf:
                # ⚠️ 权限必须**先收口再让 nft 往里写**（2026-11-08 补，对账残留 C4）
                #
                # 为什么：这份备份装的是**完整 ruleset**，
                # 里面有白/黑名单 IP 与信任 IP —— 敏感度与规则集本体一致
                # （本体就是 0600，见上面 `_ensure_file_mode(tmp_path, 0o600)`）。
                # 而 `open(...,'w')` 的权限由 **umask** 派生 ⇒ 默认 0644
                # ⇒ 设备上任何本地用户都能把防火墙规则集读走。
                #
                # 为什么不是「写完再 chmod」：那是**有窗口**的 ——
                # 写完到 chmod 之间，文件内容已经完整且权限还松着。
                # 现在是刚创建（还是空文件）就 chmod，之后 nft 才开始写。
                #
                # 对照：同一段代码里的 `.lastgood`（回滚材料）
                # 早就 `os.chmod(lastgood, 0o600)` 了；配置备份也做了
                # （`_ensure_file_mode(CONFIG_PATH + '.backup', _CONFIG_FILE_MODE)`）。
                # ⇒ 规则集备份是同一类操作里的**漏网**。
                try:
                    os.chmod(_rules_backup, 0o600)
                except OSError as e:
                    # 权限没收口 ⇒ 这个文件不能留（内容完整但对本地用户可读）。
                    # 删掉它，好过留一个"看着像备份、实际漏权限"的文件。
                    _unlink_quiet(_rules_backup)
                    print(f'[WARN] 备份 ruleset 权限收口失败，已丢弃该备份: {e}',
                          flush=True)
                    raise
                r = subprocess.run(['nft', 'list', 'ruleset'], stdout=bf,
                                   stderr=subprocess.PIPE, timeout=5)
            if r.returncode != 0:
                print(f'[WARN] 备份完整 ruleset 返回码非 0: {r.returncode}', flush=True)
        except Exception as e:
            print(f'[WARN] 备份完整 ruleset 失败: {e}', flush=True)

    # 4. 确保 fw4 已停止
    # 兜住异常：/etc/init.d/firewall 不存在（fw4 未安装 / 非 OpenWrt 系统）时
    # 不应让整个规则应用崩掉 —— 自有规则集本来就不依赖 fw4 才能加载
    try:
        subprocess.run(['/etc/init.d/firewall', 'stop'],
                       capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        print(f'[WARN] 停止 fw4 失败（继续按自有规则加载）: {type(e).__name__}: {e}',
              flush=True)

    # 5. 执行 nft -f；失败必须回滚，绝不能把路由器留在「fw4 已停 + 规则没装」的空档
    try:
        result = subprocess.run(['nft', '-f', RULES_PATH],
                                capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        result = None
    if result is None or result.returncode != 0:
        if not had_old:
            _unlink_quiet(RULES_PATH)
        state, state_msg = _restore_lastgood_rules()
        detail = (result.stderr or result.stdout) if result is not None else "nft -f 超时"
        return False, f"nft -f 失败，{state_msg}：{detail}"

    # 6. 应用成功后，静默确保 IPv6 自动更新 cron 已安装
    try:
        _ensure_ipv6_cron()
    except Exception as e:
        print(f'[WARN] 安装 IPv6 cron 失败: {e}', flush=True)
    # 7. TOTP 动态敲门开启时立即刷新内核集合，消除保存 TOTP 后
    #    先应用规则时的短暂 last_error 毛刺。
    try:
        totp_cfg = config.get("totp_knock") if isinstance(config, dict) else None
        if isinstance(totp_cfg, dict) and totp_cfg.get("enabled"):
            rot = totp_knock.get_rotator()
            if rot is not None:
                rot.refresh_now()
    except Exception as e:
        print(f'[WARN] TOTP 内核集合刷新失败: {type(e).__name__}: {e}', flush=True)
    return True, "规则已应用"


@app.route('/api/rules/apply', methods=['POST'])
def apply_rules():
    """保存规则并执行 nft -f（先校验后写盘，失败自动回滚）"""
    config = load_config()
    # 配置损坏时 load_config 返回的是硬编码 DEFAULT_CONFIG（内含他人网段）。
    # 直接拿它下发规则 = 把陌生网段写进真实防火墙，而且回报 success: true。
    refused = _config_corrupted_response()
    if refused is not None:
        return refused
    ok, message = _apply_ruleset(config)
    if not ok:
        # 语法类问题算客户端错误，其余算服务端错误
        code = 400 if ("语法" in message or "超时" in message) else 500
        return jsonify({"success": False, "message": message}), code
    return jsonify({"success": True, "message": message})


# IPv6 自动更新脚本：安装路径与 cron 频率必须全局唯一。
# 原来 _ensure_ipv6_cron 用 */10、install_ipv6_cron 用 0 * * * *，
# 且各自只删「完全等于自己那行」的条目，两边都跑过就会留下重复 cron。
IPV6_SCRIPT_PATH = os.environ.get(
    "NFTABLES_WEB_IPV6_SCRIPT", "/opt/nftables-web/update-ipv6.sh")
IPV6_CRON_ENTRY = f'*/10 * * * * {IPV6_SCRIPT_PATH}'


def _upsert_cron_for(script_path, cron_entry):
    """把某个脚本的 cron 条目写成唯一一条：先按脚本路径删掉所有历史条目再追加。

    返回 (ok, message)。按「脚本路径」而不是「整行」去重，
    这样即使历史上装了不同频率的条目也能收敛成一条。
    """
    try:
        result = subprocess.run(['crontab', '-l'], capture_output=True, text=True, timeout=10)
        # ⚠️ fail-closed：读不到 crontab 就**不要写**。
        #
        # 原来这里是 `lines = result.stdout.splitlines() if result.returncode == 0 else []`
        # —— 查了 returncode，但失败时仍然拿**空列表继续**，于是
        # `crontab -` 用「只有我这一条」的内容覆盖整个 root crontab。
        #
        # 实测（.233，Shannon 渗透测试 finding 复核时坐实）：移走
        # /var/spool/cron/crontabs/root 让 `crontab -l` 返回 1 之后调
        # /api/network/install-ipv6-cron，crontab 从 3 条变成 1 条 ——
        # `/etc/init.d/acme renew` 与 `/opt/nftables-web/renew-certs.sh`
        # 双双被抹，而接口照样返回 200「脚本已安装」。
        #
        # crontab 读不出来是个**运维故障**（spool 被删/损坏、磁盘异常、
        # 二进制被 shadow），不需要攻击者参与，也不会有任何人察觉。
        if result.returncode != 0:
            return False, (f"读取 crontab 失败，已中止（未做任何修改）: "
                           f"{(result.stderr or result.stdout).strip()}")
        lines = result.stdout.splitlines()
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        return False, f"读取 crontab 失败: {e}"
    lines = [ln for ln in lines if script_path not in ln]
    if cron_entry:
        lines.append(cron_entry)
    try:
        proc = subprocess.run(['crontab', '-'], input='\n'.join(lines) + '\n',
                              capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        return False, f"写入 crontab 失败: {e}"
    if proc.returncode != 0:
        return False, f"crontab 更新失败: {(proc.stderr or proc.stdout).strip()}"
    return True, "crontab 已更新"


def _ensure_ipv6_cron():
    """静默确保 IPv6 自动更新脚本和 crontab 已就绪（幂等）"""
    os.makedirs(os.path.dirname(IPV6_SCRIPT_PATH), exist_ok=True)
    with open(IPV6_SCRIPT_PATH, 'w') as f:
        f.write(IPV6_CRON_SCRIPT)
    os.chmod(IPV6_SCRIPT_PATH, 0o755)

    ok, msg = _upsert_cron_for(IPV6_SCRIPT_PATH, IPV6_CRON_ENTRY)
    if not ok:
        print(f'[WARN] IPv6 cron 配置失败: {msg}', flush=True)
    return ok


# === IPv6 辅助函数和 API ===

def _ipv6_hextets(addr):
    """把一个 IPv6 地址拆成 8 个 16 进制组（**不补零**），非法返回 None。

    为什么不用 `addr.split(':')`
    ---------------------------
    IPv6 的文本表示允许把连续的全零段压缩成 `::`，于是：

        '240e:390:4944:b191::1' → split(':') → ['240e','390','4944','b191','','1']
        '2001:db8::1'          → split(':') → ['2001','db8','','','1']

    段数根本对不上（前一种 6 段、后一种 5 段，而真实地址都是 8 段），
    任何按「前 4 段」「后 4 段」切的算法都会在 `::` 的位置上错位。

    这里交给 ipaddress 解析（它知道 `::` 展开成几个零段），
    再按数值输出，格式与原来 `split(':')` 得到的文本一致
    （'240e' 而不是 '240e'、'1' 而不是 '0001'），所以正常地址的输出不变。
    """
    try:
        raw = ipaddress.IPv6Address(str(addr).strip())
    except (ValueError, TypeError):
        return None
    h = raw.packed.hex()
    return ['%x' % int(h[i:i + 4], 16) for i in range(0, 32, 4)]


def _ipv6_prefix4(addr):
    """取 IPv6 地址的**前 4 段**（即它所在的 /64 前缀）。

    为什么不能手工切字符串（P2-12）
    -----------------------------
    原来的写法是：

        segments = addr_full.split(':')
        prefix = ':'.join(segments[:4])

    对 '240e:390:4944:b191::1' 这种（前 4 段非零、后面被 `::` 压缩）
    恰好算对。但地址里 `::` 出现在前面时就全错了：

        '2001:db8::1' → split(':') = ['2001','db8','','','1']
                      → join(segments[:4]) = '2001:db8::'
                      → 拼上后缀 '2001:db8:::abcd:ef01:...'   ← 三个冒号，非法 IPv6

    算错之后**不报错**：nft 会拒绝这个地址，IPv6 端口转发静默失效，
    而面板一路报「已更新 N 条 IPv6 地址」。

    现在交给 ipaddress 解析后再取前 4 段，`::` 在哪都不会错位。
    """
    hextets = _ipv6_hextets(addr)
    if not hextets:
        return ""
    return ':'.join(hextets[:4])


def _get_wan_ipv6_prefix():
    """获取公网 IPv6 前缀（前4段）和完整地址，优先从 WAN 接口获取，回退到 LAN 接口"""
    config = load_config()
    wan_if = config.get("wan_if", "pppoe-wan")
    lan_if = config.get("lan_if", "br-lan")

    def _extract_from_interface(ifname):
        """从指定接口提取 scope global 的 IPv6 地址和前缀"""
        result = subprocess.run(
            ['ip', '-6', 'addr', 'show', ifname],
            capture_output=True, text=True, timeout=10
        )
        for line in result.stdout.splitlines():
            if 'scope global' in line:
                parts = line.split()
                if 'inet6' in parts:
                    idx = parts.index('inet6')
                    addr_full = parts[idx + 1].split('/')[0]
                    if addr_full and addr_full != '::':
                        # 前缀必须按 IPv6 语义算，不能靠 split(':') 切（P2-12）
                        prefix = _ipv6_prefix4(addr_full)
                        if not prefix:
                            print(f'[WARN] IPv6 地址无法解析为前缀，已跳过: {addr_full!r}',
                                  flush=True)
                            continue
                        return addr_full, prefix
        return "", ""

    full_addr, prefix = _extract_from_interface(wan_if)
    source = "wan"
    if not full_addr:
        full_addr, prefix = _extract_from_interface(lan_if)
        source = "lan" if full_addr else "none"
    return {"full_addr": full_addr, "prefix": prefix, "source": source}


def _extract_ipv6_suffix(addr):
    """提取 IPv6 地址的**最后 4 段**作为后缀（配合前缀拼成完整地址）。

    与前缀同一个坑（P2-12）：`addr.split(':')` 在 `::` 出现时会错位 ——
    '2001:db8::1' 的 split 结果是 ['2001','db8','','','1']，取后 4 段得到
    '2001:db8::1'（只有 3 段还带 `::`），拼到前缀后面就成了非法地址。
    现在按 IPv6 语义取最后 4 个 16 进制组。
    """
    text = str(addr or '').strip()
    if not text:
        return ""
    if '/' in text:
        text = text.split('/', 1)[0]
    hextets = _ipv6_hextets(text)
    if hextets:
        return ':'.join(hextets[-4:])
    # 兼容「只写后 4 段」的简写（老版本配置里出现过这种写法）：
    # 没有 `::`、每段都是 1-4 位十六进制 ⇒ 直接按段取最后 4 段。
    # 注意这里**不做补零**：段数不足 4 段时仍然判为无效（与旧行为一致），
    # 免得凭空造出一个「看着像地址」的串。
    parts = text.split(':')
    if 4 <= len(parts) <= 8 and all(re.fullmatch(r'[0-9a-fA-F]{1,4}', p) for p in parts):
        return ':'.join(parts[-4:])
    return ""


@app.route('/api/network/wan-ipv6', methods=['GET'])
def get_wan_ipv6():
    """获取 WAN 接口的公网 IPv6 信息"""
    try:
        info = _get_wan_ipv6_prefix()
        if not info["full_addr"]:
            return jsonify({"success": False, "message": "WAN 接口无公网 IPv6 地址"}), 404
        return jsonify({"success": True, **info})
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════
# DDNS 的 IPv6 中转文件（P2-13 / P2-14）
# ══════════════════════════════════════════════════════════════════════
#
# 中转文件是什么
# --------------
# DDNS 的 ip_script 是 `/bin/cat /tmp/ddns-ipv6-N`：
#   N = 0  → 路由器本机的公网 IPv6
#   N ≥ 1  → 第 N 条转发规则对应的完整 IPv6
# 面板/定时脚本把拼好的地址写进去，ddns-scripts 再 cat 出来发布到 DNS。
#
# 两个坑
# ------
# P2-13「过期文件从不失效」
#   规则被删掉、target_ipv6 被清空之后，/tmp/ddns-ipv6-N 还躺在那儿
#   （/tmp 是 tmpfs，要重启才清）。DDNS 的 ip_script 还在 cat 它 ⇒
#   继续把**已经作废的地址**发布到公网 DNS。目标机器早就搬走了，
#   DNS 记录还指着旧地址，而面板上「规则已删除」看起来一切正常。
#   修法：规则消失时把对应的中转文件**删掉**（不是留空文件 ——
#   留空文件的话 ip_script 读到空串，ddns-scripts 会把它当成「地址为空」
#   继续往 DNS 上推，反而更糟）。
#
# P2-14「可预测的名字 + 不防软链」
#   /tmp 是共享目录（1777 sticky）。别的本地用户可以**提前建好**同名路径：
#       ln -s /etc/shadow /tmp/ddns-ipv6-0
#   面板是 root 进程，`open(path, 'w')` 会**跟着软链写** ⇒ 直接把目标
#   文件截断重写 —— 这是 root 权限的任意文件写/删。
#   修法（见 _write_ddns_relay）：
#       · 名字随机化 + O_EXCL（别人猜不到、也抢先建不了）
#       · O_NOFOLLOW（万一还是被抢先建了软链，也**不跟随**）
#       · os.replace 原子换名（replace 同样不跟随软链，目标路径上
#         预埋的软链只会被整体替换掉）
#
# 为什么**不**把目录换成 root 专用目录
# ----------------------------------
# UCI 里存的 ip_script 是 `/bin/cat /tmp/ddns-ipv6-N`，是**存量部署**的事实。
# 换目录 = 存量机器的 ip_script 指向旧路径，而新文件在新目录 ⇒
# DDNS 读到空值，直到用户手动重存一次 DDNS 配置为止。
# 为了一个「名字可预测」把已经在跑的 DDNS 打断，不划算。
# 名字可预测本身不是漏洞，**跟随软链**才是 —— 上面三条把它堵死了。

DDNS_RELAY_DIR = os.environ.get("NFTABLES_WEB_DDNS_RELAY_DIR", "/tmp")


def _ddns_relay_path(idx):
    """DDNS IPv6 中转文件的路径（与 UCI 里的 ip_script 必须一致）。"""
    return os.path.join(DDNS_RELAY_DIR, f"ddns-ipv6-{idx}")


def _ddns_relay_prefix():
    """中转文件名前缀（从 ip_script 反解 ipv6_source 时用）。"""
    return os.path.join(DDNS_RELAY_DIR, "ddns-ipv6-")


def _write_ddns_relay(idx, content):
    """安全地写 DDNS 中转文件，返回 (ok, err)。

    为什么不能直接 open(path, 'w')
    --------------------------
    /tmp 是共享目录（1777 sticky），别的本地用户可以提前建好同名路径：
      · 软链：面板是 root，`open(path,'w')` 跟着软链把目标**截断重写**
        ⇒ root 权限的任意文件写；
      · 普通文件：内容会被覆盖（无害，但会掩盖「谁写的」）。

    做法（三步，缺一不可）：
      1. tmp 用**随机名**（含 pid + 随机 hex）—— 别的用户猜不到名字，
         也无法预先建好占位；
      2. os.open(..., O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW, 0o600) 建文件：
         O_EXCL 保证不会覆盖任何已存在的东西，O_NOFOLLOW 保证即使
         名字被猜中也不跟随软链，mode 0600 保证内容落盘那一刻
         别的本地用户就读不到（IPv6 地址本身也是信息）；
      3. os.replace(tmp, 目标) 原子换名 —— replace **不跟随软链**，
         目标路径上不管之前是软链还是文件，都会被替换掉。

    返回 (False, err) 而不是抛异常：调用方要把它当成「这次更新失败」
    如实上报 —— 静默跳过就变成「DDNS 悄悄继续发布旧地址」。
    """
    path = _ddns_relay_path(idx)
    tmp_path = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        fd = os.open(tmp_path,
                     os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600)
        try:
            with os.fdopen(fd, 'w') as f:
                fd = None
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        os.replace(tmp_path, path)
        return True, ''
    except OSError as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return False, f'{type(e).__name__}: {e}'


def _remove_ddns_relay(idx):
    """删掉中转文件（规则被删 / 目标被清空时调用）。返回是否真的删掉了。"""
    path = _ddns_relay_path(idx)
    try:
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False
    except OSError as e:
        print(f'[WARN] 删除中转文件 {path} 失败: {e}', flush=True)
        return False


def _cleanup_orphan_ddns_relays(keep_count):
    """删掉编号 ≥ keep_count 的中转文件（对应的规则已经没了）。

    为什么必须删
    ----------
    /tmp 是 tmpfs，规则删掉后残留的中转文件会一直留到重启。
    DDNS 的 ip_script 还在 cat 它 ⇒ 继续把已作废的地址发布出去。

    只处理本面板自己的命名（ddns-ipv6-<数字>），别的文件一律不碰。
    """
    removed = []
    try:
        names = os.listdir(DDNS_RELAY_DIR)
    except OSError as e:
        print(f'[WARN] 扫描中转文件目录失败（{DDNS_RELAY_DIR}: {e}）', flush=True)
        return removed
    for name in names:
        m = re.fullmatch(r'ddns-ipv6-(\d+)', name)
        if not m:
            continue
        if int(m.group(1)) < keep_count:
            continue
        path = os.path.join(DDNS_RELAY_DIR, name)
        try:
            os.unlink(path)
            removed.append(name)
        except OSError as e:
            # sticky 目录下别人建的文件我们删不掉 —— 记日志，不当成功
            print(f'[WARN] 清理过期中转文件 {path} 失败: {e}', flush=True)
    return removed


@app.route('/api/network/update-ipv6', methods=['POST'])
def update_ipv6():
    """更新 nas_ip6 合集：拼接 WAN 前缀 + 各规则 IPv6 后缀"""
    try:
        config = load_config()
        wan_info = _get_wan_ipv6_prefix()
        if not wan_info["prefix"]:
            return jsonify({"success": False, "message": "WAN 接口无公网 IPv6 前缀，无法更新"}), 400

        prefix = wan_info["prefix"]
        forward_rules = config.get("forward_rules", [])
        updated = []
        failed = []
        skipped = []

        # 与 IPV6_CRON_SCRIPT 保持一致：写路由器本机地址，供 DDNS 的
        # ip_script 读。之前只有 cron 脚本写这个文件，手动点「更新 IPv6」
        # 只改了内核 set，/tmp/ddns-ipv6-* 始终是空的 —— 阿里云 DDNS 和
        # 通用 DDNS（ip_script=/bin/cat /tmp/ddns-ipv6-N）读到的还是旧值，
        # IPv6 记录静默停在过期地址上，没有任何报错。
        #
        # 写不进去必须**上报**，不能只打一条 WARN 就当成功 ——
        # 中转文件是 DDNS 唯一的取数来源，写失败 = DDNS 继续发布旧地址，
        # 而接口回「已更新 N 条」，用户完全看不出来。
        relay_errors = []
        ok0, err0 = _write_ddns_relay(0, f"{prefix}::1")
        if not ok0:
            relay_errors.append(f"中转文件 {_ddns_relay_path(0)} 写入失败（{err0}）")
            print(f"[ERROR] 写 {_ddns_relay_path(0)} 失败: {err0}", flush=True)

        for idx, rule in enumerate(forward_rules, 1):
            set_name = f"nas_ip6_{idx}"
            target_ipv6 = rule.get("target_ipv6", "").strip()
            suffix = _extract_ipv6_suffix(target_ipv6) if target_ipv6 else ""

            if not target_ipv6 or not suffix:
                # 没配 IPv6 目标的规则：仍然要清空它的 set（配过的地址可能
                # 已经被删掉了），但不算「失败」。
                skipped.append({
                    "set_name": set_name,
                    "target_ipv6": target_ipv6,
                    "reason": "未配置 target_ipv6，已清空该集合",
                })
                _nft_set_write(['flush', 'set', 'inet', 'fw4', set_name])
                # P2-13：目标被清空了，中转文件也必须删掉。
                # 留着的话 DDNS 会继续把这条**已经作废**的地址发布出去，
                # 而界面上「规则」明明已经没有 IPv6 目标了。
                _remove_ddns_relay(idx)
                continue

            full_ipv6 = f"{prefix}:{suffix}"

            # flush 与 add 放进**同一个 nft 事务**。
            #
            # 原来是先 nft flush set 再 nft add element 两条独立命令：
            # add 失败时（比如地址格式被内核拒了）set 已经空了 —— 原来那条
            # 还能用的 IPv6 地址被清掉、新地址没加上，而接口照样回
            # 「已更新 N 条」。IPv6 访问静默失效，界面上是绿的。
            #
            # nft -f 是整份文件一个事务：任一行失败则整体不生效，
            # 旧地址原地不动。
            batch = (f"flush set inet fw4 {set_name}\n"
                     f"add element inet fw4 {set_name} {{ {full_ipv6} }}\n")
            try:
                with _FW_APPLY_LOCK:
                    result = subprocess.run(['nft', '-f', '-'], input=batch,
                                            capture_output=True, text=True,
                                            timeout=10)
            except subprocess.TimeoutExpired:
                result = None

            if result is not None and result.returncode == 0:
                updated.append({
                    "set_name": set_name,
                    "target_ipv6": target_ipv6,
                    "suffix": suffix,
                    "full_ipv6": full_ipv6,
                    "success": True,
                    "error": None,
                })
                # 与 cron 脚本一样把完整地址落到中转文件，DDNS 才读得到
                #
                # 写失败**必须算失败**（P2-14 的配套）：内核 set 里已经是
                # 新地址，中转文件里还是旧地址 ⇒ DDNS 发布的和实际生效的
                # 不是同一个地址，而且没有任何地方会报这个不一致。
                ok_w, err_w = _write_ddns_relay(idx, full_ipv6)
                if not ok_w:
                    print(f"[ERROR] 写 {_ddns_relay_path(idx)} 失败: {err_w}",
                          flush=True)
                    failed.append({
                        "set_name": set_name,
                        "target_ipv6": target_ipv6,
                        "full_ipv6": full_ipv6,
                        "error": f"中转文件写入失败（{err_w}）—— DDNS 会继续发布旧地址",
                    })
            else:
                err = ('nft 命令超时' if result is None
                       else (result.stderr or result.stdout or '').strip()
                       [:200])
                print(f"[ERROR] {set_name} 更新失败（{full_ipv6}）：{err}", flush=True)
                failed.append({
                    "set_name": set_name,
                    "target_ipv6": target_ipv6,
                    "full_ipv6": full_ipv6,
                    "error": err or '未知错误',
                })

        # P2-13：规则数量变少后，编号更大的中转文件就是**残留** ——
        # 对应的规则已经删了，DDNS 却还在发布它的地址。
        # /tmp 是 tmpfs，这些残留要等到重启才消失。
        orphans = _cleanup_orphan_ddns_relays(len(forward_rules) + 1)
        if orphans:
            print(f'[INFO] 已清理 {len(orphans)} 个过期中转文件: '
                  f'{", ".join(sorted(orphans))}', flush=True)

        # 路由器本机（0 号）中转文件写失败也要算失败 ——
        # 它同样是 DDNS 的取数来源。
        for msg in relay_errors:
            failed.append({
                "set_name": "ddns-ipv6-0",
                "target_ipv6": "",
                "full_ipv6": "",
                "error": msg,
            })

        # 汇总口径必须是「成功的条数」，不是「尝试的条数」。
        # 之前这里 len(updated) 数的是尝试，3 条里第 2 条失败也报「已更新 3 条」，
        # 顶层 success 还无条件是 True —— 前端只弹这个 message，
        # 逐条的 success/error 根本没人读。
        if failed:
            message = (f"成功 {len(updated)} 条，失败 {len(failed)} 条："
                       + "、".join(f['set_name'] for f in failed))
        else:
            message = f"已更新 {len(updated)} 条 IPv6 地址"
            if skipped:
                message += f"（{len(skipped)} 条未配置 IPv6 目标，已清空）"
        if orphans:
            message += f"（已清理 {len(orphans)} 个过期中转文件）"

        return jsonify({
            "success": not failed,
            "prefix": prefix,
            "updated": updated,
            "failed": failed,
            "skipped": skipped,
            "succeeded_count": len(updated),
            "failed_count": len(failed),
            "message": message,
        }), (200 if not failed else 500)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


IPV6_CRON_SCRIPT = '''#!/bin/sh
# IPv6 合集自动更新脚本 - 由 nftables-web 生成
# 从 nftables-web 配置读取 IPv6 后缀，拼接 WAN 前缀后更新各规则对应的 nas_ip6_{i} 合集
#
# ⚠️ 两条硬约束（P1-17 / P2-12）：
#
#   1. flush 与 add 必须是**同一个 nft 事务**（nft -f -）。
#      原来这里是两条独立命令（nft flush set … 然后 nft add element …），
#      而且**都不看返回码**。后果：
#        · flush 与 add 之间有一个窗口，窗口里这个 set 是空的 ——
#          正好落在这个窗口的 IPv6 转发包被丢弃；
#        · add 失败时（地址被内核拒了、set 正在重建）set **长期为空**，
#          而 cron 静默成功 —— IPv6 端口转发就这么没了，没人知道。
#      现在合成一个事务：任一行失败则整体不生效，旧地址原地不动，
#      并且**检查返回码**，失败写 stderr 并以非零退出（cron 会记进系统日志）。
#
#   2. 前缀必须按 IPv6 语义算，不能用 `cut -d: -f1-4` 切字符串。
#      地址里出现 `::` 时切出来的是非法前缀，nft 直接拒收 ——
#      而脚本同样不查返回码，于是「IPv6 更新成功」而实际一条规则都没生效。
#      现在把原始地址交给 python3，由 ipaddress 展开 `::` 后取前 4 段。
#
# 环境变量（都有默认值，设备上直接跑不用带任何参数）：
#   NFTW_CONFIG    配置文件路径
#   NFTW_RELAY_DIR DDNS 中转文件目录（/tmp/ddns-ipv6-N）
CONFIG="${NFTW_CONFIG:-/etc/nftables/nftables-web-config.json}"
RELAY_DIR="${NFTW_RELAY_DIR:-/tmp}"
WAN_IF=$(jsonfilter -e '$.wan_if' "$CONFIG" 2>/dev/null || echo "pppoe-wan")
LAN_IF=$(jsonfilter -e '$.lan_if' "$CONFIG" 2>/dev/null || echo "br-lan")

# 取**原始地址**（含掩码），前缀交给下面的 python 按 IPv6 语义算
ADDR=$(ip -6 addr show dev "$WAN_IF" scope global 2>/dev/null | grep 'inet6' | head -1 | awk '{print $2}')
if [ -z "$ADDR" ]; then
    ADDR=$(ip -6 addr show dev "$LAN_IF" scope global 2>/dev/null | grep 'inet6' | head -1 | awk '{print $2}')
fi

# 没有 IPv6 地址 = 没有可更新的内容，正常退出
if [ -z "$ADDR" ]; then exit 0; fi

# 从配置读取每条规则的 target_ipv6 后缀，拼接并更新对应的 nas_ip6_{i} 合集
# 使用 python3 解析 JSON（OpenWrt jsonfilter 不支持 [*] 通配符）
python3 - "$CONFIG" "$ADDR" "$RELAY_DIR" << 'PYEOF'
import ipaddress, json, os, re, secrets, subprocess, sys

config_path, addr, relay_dir = sys.argv[1], sys.argv[2], sys.argv[3]


def fail(msg):
    sys.stderr.write(msg + "\\n")


def relay_path(idx):
    return os.path.join(relay_dir, "ddns-ipv6-%d" % idx)


def write_relay(idx, content):
    """安全写中转文件（P2-14）。

    为什么不能直接 open(path, "w")：
    relay_dir 默认是 /tmp（共享目录，1777 sticky）。别的本地用户可以
    **提前建好**同名路径 —— 尤其是软链：
        ln -s /etc/shadow /tmp/ddns-ipv6-0
    这个脚本以 root 跑，open(path, "w") 会**跟着软链**把目标文件截断
    重写 —— root 权限的任意文件写。

    做法：
      · tmp 用随机名（pid + 随机 hex）—— 别人猜不到、也抢先建不了；
      · os.open(O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW, 0600) ——
        O_EXCL 不覆盖任何已存在的东西，O_NOFOLLOW 绝不跟随软链，
        0600 让别的本地用户读不到地址（IPv6 地址本身就是信息）；
      · os.replace 原子换名 —— replace 不跟随软链，目标路径上预埋的
        软链只会被整体替换掉。
    """
    path = relay_path(idx)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(6))
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                fd = None
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        os.replace(tmp, path)
    except OSError as e:
        fail("写 %s 失败: %s" % (path, e))
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    return True


def drop_relay(idx):
    """规则没了 ⇒ 中转文件必须删掉（P2-13）。

    留着的话，DDNS 的 ip_script 还会 cat 到它，继续把**已经作废**的
    地址发布到公网 DNS —— 而面板上「规则」明明已经删掉了。
    （留空文件更糟：ddns-scripts 会把空串当成一个地址继续推。）
    """
    try:
        os.unlink(relay_path(idx))
    except FileNotFoundError:
        pass
    except OSError as e:
        fail("删除 %s 失败: %s" % (relay_path(idx), e))


def cleanup_orphans(keep):
    """删掉编号 >= keep 的中转文件（对应的规则已经删了）。

    /tmp 是 tmpfs，规则删掉后残留的文件会一直留到重启 ⇒ DDNS 继续
    发布已作废的地址。只处理本面板自己的命名，别的文件一律不碰。
    """
    try:
        names = os.listdir(relay_dir)
    except OSError as e:
        fail("扫描 %s 失败: %s" % (relay_dir, e))
        return
    for name in names:
        m = re.fullmatch(r"ddns-ipv6-([0-9]+)", name)
        if not m or int(m.group(1)) < keep:
            continue
        p = os.path.join(relay_dir, name)
        try:
            os.unlink(p)
        except OSError as e:
            fail("清理过期中转文件 %s 失败: %s" % (p, e))


try:
    with open(config_path) as f:
        config = json.load(f)
except Exception as e:
    fail("读取配置失败: %s" % e)
    sys.exit(1)


def hextets(text):
    """IPv6 → 8 个 16 进制组（不补零）。`::` 由 ipaddress 正确展开。"""
    try:
        raw = ipaddress.IPv6Address(text)
    except ValueError:
        return None
    h = raw.packed.hex()
    return ["%x" % int(h[i:i + 4], 16) for i in range(0, 32, 4)]


def suffix_groups(text):
    """取地址的**最后 4 段**（后缀）。

    与面板侧 _extract_ipv6_suffix 保持同一口径：
      · 合法 IPv6 地址 → 按 IPv6 语义取后 4 段（`::` 不会错位）；
      · 「只写后 4 段」的简写（老配置）→ 按段直接取；
      · 其它 → 空字符串（判为无效，不去猜）。
    """
    if not text:
        return None
    hx = hextets(text)
    if hx:
        return hx[-4:]
    parts = text.split(":")
    if 4 <= len(parts) <= 8 and all(
            len(p) <= 4 and p and all(c in "0123456789abcdefABCDEF" for c in p)
            for p in parts):
        return parts[-4:]
    return None


# ── 前缀：取前 4 段（P2-12：不能靠切字符串）─────────────────────────
addr_text = addr.split("/", 1)[0]
hx = hextets(addr_text)
if not hx:
    fail("IPv6 地址非法: %r" % addr_text)
    sys.exit(1)
prefix = ":".join(hx[:4])

# ── 写路由器本机 IPv6（DDNS 用）────────────────────────────────────
# 走 write_relay：直接 open(path, "w") 会跟随别人预埋的软链（P2-14）。
write_relay(0, prefix + "::1")

rc = 0
rules = config.get("forward_rules", [])
if not isinstance(rules, list):
    rules = []
for i, rule in enumerate(rules, 1):
    set_name = "nas_ip6_%d" % i
    suffix = (rule.get("target_ipv6") or "").strip()
    if "/" in suffix:
        suffix = suffix.split("/", 1)[0]
    sh = suffix_groups(suffix)
    if not sh:
        # 没配 IPv6 目标的规则：仍然要清空它的 set（配过的地址可能已被删掉），
        # 并且**删掉它的中转文件**（P2-13）—— 留着的话 DDNS 会继续发布
        # 这条已经作废的地址。
        batch = "flush set inet fw4 %s\\n" % set_name
        full = ""
        drop_relay(i)
    else:
        suffix_4 = ":".join(sh[-4:])
        full = "%s:%s" % (prefix, suffix_4)
        # flush 与 add 在**同一个事务**里：任一行失败则整体不生效，
        # 旧地址原地不动（不会再出现「set 被清空且没补回来」的空窗）。
        batch = ("flush set inet fw4 %s\\n"
                 "add element inet fw4 %s { %s }\\n" % (set_name, set_name, full))
    try:
        r = subprocess.run(["nft", "-f", "-"], input=batch,
                           capture_output=True, text=True, timeout=10)
    except Exception as e:
        fail("%s 更新失败: %s" % (set_name, e))
        rc = 1
        continue
    if r.returncode != 0:
        # ⚠️ 必须看返回码：原来两条命令都不查，add 失败也当成功。
        fail("%s 更新失败: %s" % (set_name, (r.stderr or r.stdout or "").strip()))
        rc = 1
        continue
    if full:
        if not write_relay(i, full):
            rc = 1

# 规则数量变少后，编号更大的中转文件就是残留 —— 对应的规则已经删了，
# DDNS 却还在发布它的地址。/tmp 是 tmpfs，要等到重启才会消失（P2-13）。
cleanup_orphans(len(rules) + 1)

# 有任何一条失败就以非零退出 —— cron 会把 stderr 记进系统日志。
# 「静默成功」正是这个缺陷最要命的地方。
sys.exit(rc)
PYEOF
'''


@app.route('/api/scripts/update-ipv6.sh', methods=['GET'])
def get_ipv6_script():
    """返回 IPv6 自动更新脚本内容"""
    return IPV6_CRON_SCRIPT, 200, {'Content-Type': 'text/x-shellscript'}


@app.route('/api/network/install-ipv6-cron', methods=['POST'])
def install_ipv6_cron():
    """安装 IPv6 自动更新脚本到 crontab"""
    try:
        os.makedirs(os.path.dirname(IPV6_SCRIPT_PATH), exist_ok=True)
        with open(IPV6_SCRIPT_PATH, 'w') as f:
            f.write(IPV6_CRON_SCRIPT)
        os.chmod(IPV6_SCRIPT_PATH, 0o755)

        # 与 _ensure_ipv6_cron 共用同一条目并按脚本路径去重，不会装出重复 cron
        ok, msg = _upsert_cron_for(IPV6_SCRIPT_PATH, IPV6_CRON_ENTRY)
        if not ok:
            return jsonify({"success": False, "message": f"crontab 更新失败: {msg}"}), 500

        return jsonify({
            "success": True,
            "message": f"脚本已安装到 {IPV6_SCRIPT_PATH}，crontab 已配置每 10 分钟执行",
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


CHINA_IPS_SCRIPT = '''#!/bin/sh
# 中国IP集合自动更新脚本
# 从 GitHub 下载中国IP列表，转换为 nftables 集合格式
#
# ⚠️ 两条硬约束（P1-18 / P2-10）：
#
#   1. **完整性校验**（P1-18）
#      原来下载到的列表**直接**当成防火墙策略写进规则集，没有任何校验。
#      被截断（CDN 半截响应、代理截断）或者被投毒（上游被劫持 / 供应链污染）时，
#      坏列表会**直接变成防火墙策略** ——
#      而 china_ipv4 的语义是「不在集合内的一律 drop」，
#      列表残缺 = 大量正常中国流量被当成境外流量丢掉，
#      表现是「国内访问全断」，而面板/脚本一路报成功。
#      现在校验两道：
#        · **结构校验**：每条必须是合法 IPv4 / IPv4-CIDR（ipaddress 严格解析），
#          且条目数不得低于下限 —— 截断会直接掉到下限以下；
#        · **SHA-256 固定值**：第一次成功时把摘要固定到 sha 文件，
#          之后每次下载都要对得上；对不上（上游正常更新、或被投毒）就
#          **拒绝写入**，保留上一版可用列表，并把新摘要报出来给人工核对。
#          需要接受上游更新时，人工核对后重新固定即可：
#              echo <新摘要> > <sha 文件>
#          （或显式设 CHINA_IPS_ALLOW_UPDATE=1 让脚本自动重新固定 ——
#            这等于放弃本次校验，只在人工流程已经覆盖的场景用。）
#
#   2. **原子写**（P2-10）
#      原来 `echo > "$NFT_FILE"` 然后一行行 `>>` 追加，是**原地重写**。
#      写到一半被断电/被 kill，文件里就是「flush set」+ 半截元素 ——
#      而这个文件是被规则集 include 进去的：下次 nft -f 规则集时
#      china_ipv4 被 flush 掉、只补回半截 ⇒
#      **所有不在半截列表里的中国 IP 全部被 drop**。
#      现在先写同目录的临时文件，写完再原子换名（os.replace），
#      读者要么看到旧版、要么看到新版，不存在「半截」这个状态。
#
# 环境变量（都有默认值，设备上直接跑不用带任何参数）：
#   CHINA_IPS_NFT_FILE     nft 片段文件
#   CHINA_IPS_SHA_FILE     SHA-256 固定值文件
#   CHINA_IPS_URL          下载地址
#   CHINA_IPS_MIN_ENTRIES  条目数下限
#   CHINA_IPS_ALLOW_UPDATE 置 1 时接受上游变化并自动重新固定摘要
#   CHINA_IPS_NFT_TABLE   目标 nftables 表名（默认 fw4；云服务器是 ghost_fw）
NFT_FILE="${CHINA_IPS_NFT_FILE:-/etc/nftables/china-ips.nft}"
SHA_FILE="${CHINA_IPS_SHA_FILE:-/etc/nftables/china-ips.sha256}"
URL="${CHINA_IPS_URL:-https://cdn.jsdelivr.net/gh/17mon/china_ip_list@master/china_ip_list.txt}"
MIN_ENTRIES="${CHINA_IPS_MIN_ENTRIES:-1000}"
ALLOW_UPDATE="${CHINA_IPS_ALLOW_UPDATE:-0}"
#
# 注意：表名必须跟规则集里那张表一致 —— 生成的片段是 include 进规则集的，
#    表名写死成 fw4 的话，云服务器（表名 ghost_fw）加载规则集时会报
#    「No such file or directory」—— 整份规则集都加载不上去。
NFT_TABLE="${CHINA_IPS_NFT_TABLE:-fw4}"
# 传给下面的 python3（用环境变量而不是多传一个位置参数：那样会改动
# python3 - "$TMP" ... 这行，tests/test_unverified_fixes.py 靠它抽脚本）。
export NFT_TABLE

TMP=$(mktemp) || exit 1
trap 'rm -f "$TMP"' EXIT
trap 'rm -f "$TMP"; exit 1' INT TERM

wget -qO "$TMP" "$URL" 2>/dev/null
if [ ! -s "$TMP" ]; then
    echo "下载失败：$URL" >&2
    exit 1
fi

# 校验 + 生成 + 原子替换都在 python 里做（python3 是面板本身的依赖，
# 设备上一定有；ipaddress 用来严格判断每一条是不是合法 IPv4）。
python3 - "$TMP" "$NFT_FILE" "$SHA_FILE" "$MIN_ENTRIES" "$ALLOW_UPDATE" << 'PYEOF'
import hashlib, ipaddress, os, sys, tempfile, time

src, nft_file, sha_file = sys.argv[1], sys.argv[2], sys.argv[3]
min_entries = int(sys.argv[4])
allow_update = sys.argv[5] == "1"
nft_table = os.environ.get("NFT_TABLE", "fw4")


def die(msg):
    sys.stderr.write(msg + "\\n")
    sys.exit(1)


try:
    with open(src, "rb") as f:
        raw = f.read()
except OSError as e:
    die("读取下载文件失败: %s" % e)

digest = hashlib.sha256(raw).hexdigest()

# ── 1. 结构校验：每条必须是合法 IPv4 / IPv4-CIDR ────────────────────
entries = []
for line in raw.decode("utf-8", "replace").splitlines():
    text = line.strip()
    if not text or text.startswith("#"):
        continue
    if "/" in text:
        addr, _, plen = text.partition("/")
        if not plen.isdigit():
            continue
        plen = int(plen)
    else:
        addr, plen = text, 32
    try:
        net = ipaddress.IPv4Network(addr + "/" + str(plen), strict=True)
    except ValueError:
        continue
    # 超网（/0、/1）必须拒（2026-11-21 核实补）
    #
    # 形状合法 ≠ 语义合理：0.0.0.0/0 是**完全合法**的 IPv4Network，
    # 但一条它就等于把「中国 IP 集合」变成整个地址空间 ——
    # 「中国 IP 拦截」会把全世界都当成中国 IP 放行，规则直接失效。
    # 1.0.0.0/8 这类超大网段同理。
    #
    # 按非法处理（die）而不是静默跳过：超网出现说明这份列表被改过或
    # 上游被投毒，是**该停下来让人看**的信号。die 时原列表保持不变。
    if net.prefixlen <= 1:
        die("列表含超网条目 %s：/%d 匹配半个以上地址空间，已拒绝写入"
            "（原列表保持不变）" % (net, net.prefixlen))
    entries.append(str(net))

if len(entries) < min_entries:
    die("列表条目数 %d 低于下限 %d，判定为被截断，已拒绝写入（原列表保持不变）"
        % (len(entries), min_entries))

# ── 2. SHA-256 固定值校验 ──────────────────────────────────────────
pinned = ""
if os.path.exists(sha_file):
    try:
        with open(sha_file) as f:
            pinned = f.read().split()[0].strip().lower()
    except (OSError, IndexError):
        pinned = ""
if pinned and pinned != digest and not allow_update:
    die("SHA-256 校验失败：已固定 %s，本次下载 %s。\\n"
        "上游列表已变化或可能被投毒，已拒绝写入（原列表保持不变）。\\n"
        "请人工核对后执行：echo %s > %s  重新固定。"
        % (pinned, digest, digest, sha_file))
if pinned and pinned != digest:
    sys.stderr.write("警告：SHA-256 与固定值不同（%s → %s），"
                     "但 CHINA_IPS_ALLOW_UPDATE=1，已接受并重新固定。\\n"
                     % (pinned, digest))

# ── 3. 生成 nft 片段（先写临时文件，再原子替换）────────────────────
lines = ["# 中国IP集合 - 自动生成 %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
         "flush set inet %s china_ipv4" % nft_table]
batch = []
for entry in entries:
    batch.append(entry)
    if len(batch) >= 500:
        lines.append("add element inet %s china_ipv4 { %s }" % (nft_table, ", ".join(batch)))
        batch = []
if batch:
    lines.append("add element inet %s china_ipv4 { %s }" % (nft_table, ", ".join(batch)))
content = "\\n".join(lines) + "\\n"

dirname = os.path.dirname(nft_file) or "."
try:
    os.makedirs(dirname, exist_ok=True)
except OSError as e:
    die("创建目录失败: %s" % e)

fd, tmp = tempfile.mkstemp(prefix=".china-ips.", dir=dirname)
try:
    with os.fdopen(fd, "w") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    # ← 原子替换：不存在「半截文件」这个状态（P2-10）
    os.replace(tmp, nft_file)
except OSError as e:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    die("写入 %s 失败: %s" % (nft_file, e))

# ── 4. 成功之后才固定摘要（TOFU）──────────────────────────────────
try:
    tmp2 = sha_file + ".tmp"
    with open(tmp2, "w") as f:
        f.write("%s  china_ip_list.txt\\n" % digest)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp2, sha_file)
except OSError as e:
    sys.stderr.write("固定 SHA-256 失败（下次仍会重新固定）: %s\\n" % e)

print("完成，共 %d 条中国IP，已写入 %s" % (len(entries), nft_file))
print("SHA-256: %s" % digest)
print("请执行: nft -f %s" % nft_file)
PYEOF
'''


@app.route('/api/firewall/china-ips-script', methods=['GET'])
def get_china_ips_script():
    """返回中国IP自动更新脚本内容"""
    return CHINA_IPS_SCRIPT, 200, {'Content-Type': 'text/x-shellscript'}


@app.route('/api/firewall/update-china-ips', methods=['POST'])
def update_china_ips():
    """手动触发执行中国IP更新脚本"""
    script_path = '/opt/nftables-web-v2/update-china-ips.sh'
    if not os.path.exists(script_path):
        return jsonify({"success": False, "message": "脚本未安装，请先执行安装"}), 400
    try:
        result = subprocess.run(
            ['sh', script_path],
            capture_output=True, text=True, timeout=120
        )
        return jsonify({
            "success": result.returncode == 0,
            "message": result.stdout.strip(),
            "error": result.stderr.strip() if result.returncode != 0 else None,
        })
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "脚本执行超时（120秒）"}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/firewall/install-china-ips', methods=['POST'])
def install_china_ips():
    """安装中国IP自动更新脚本到 crontab 并立即执行一次"""
    try:
        # 检查国外IP拦截是否启用
        config = load_config()
        if not config.get("china_ip_block", True):
            return jsonify({"success": False, "message": "国外IP拦截未启用，无需安装"}), 400

        script_path = '/opt/nftables-web-v2/update-china-ips.sh'
        os.makedirs(os.path.dirname(script_path), exist_ok=True)

        # 表名按当前平台写死进脚本（cron 跑的时候没有环境变量可继承）。
        #
        # 注意：生成的片段是 include 进规则集的，表名必须跟规则集那张表一致 ——
        #    云服务器上是 ghost_fw，写死 fw4 会让整份规则集加载失败。
        _table = platform_mode.nft_table_name(config)
        _content = CHINA_IPS_SCRIPT
        if '\n' in _content:
            _shebang, _rest = _content.split('\n', 1)
            _content = (_shebang + '\n# 由面板按当前平台写入的 nftables 表名'
                       + '\nCHINA_IPS_NFT_TABLE=%s' % _table
                       + '\nexport CHINA_IPS_NFT_TABLE\n' + _rest)
        with open(script_path, 'w') as f:
            f.write(_content)
        os.chmod(script_path, 0o755)

        # 添加 crontab：每周一凌晨3点执行
        cron_entry = '0 3 * * 1 /opt/nftables-web-v2/update-china-ips.sh'
        result = subprocess.run(['crontab', '-l'], capture_output=True, text=True, timeout=10)
        # ⚠️ fail-closed：读不到 crontab 就**不要写**。
        #
        # 原来这里**连 returncode 都不查**，失败时 existing=[] → 用只有
        # 一条 china-ips 条目的内容覆盖整个 root crontab。
        # 实测（.233）：移走 spool 文件让 `crontab -l` 返回 1 之后调本
        # 端点，crontab 从 3 条变成 1 条，`/etc/init.d/acme renew` 和
        # renew-certs.sh 双双被抹，而接口照样返回 200。
        if result.returncode != 0:
            return jsonify({"success": False,
                            "message": f"crontab 读取失败，已中止（未做任何修改）: "
                                       f"{(result.stderr or result.stdout).strip()}"}), 500
        existing = result.stdout.splitlines()
        if cron_entry not in existing:
            existing.append(cron_entry)
            proc = subprocess.run(['crontab', '-'], input='\n'.join(existing) + '\n',
                                  capture_output=True, text=True, timeout=10)
            if proc.returncode != 0:
                return jsonify({"success": False, "message": f"crontab 更新失败: {proc.stderr}"}), 500

        # 自动执行一次
        run_result = subprocess.run(
            ['sh', script_path],
            capture_output=True, text=True, timeout=120
        )

        return jsonify({
            "success": True,
            "script_path": script_path,
            "cron": cron_entry,
            "run_output": run_result.stdout.strip(),
            "run_error": run_result.stderr.strip() if run_result.returncode != 0 else None,
            "run_success": run_result.returncode == 0,
            "message": "脚本已安装，crontab 已配置每周一凌晨3点执行" + ("，首次执行成功" if run_result.returncode == 0 else "，首次执行失败"),
        })
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "脚本执行超时（120秒）"}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# === DDNS 配置 ===

DDNS_PROVIDER_NAMES = {
    "cloudflare.com-v4": "Cloudflare",
    "dnspod.cn": "DNSPod 腾讯云（2.0旧版）",
    "dnspod.cn-v3": "DNSPod 腾讯云 3.0",
    "dnspod-v3.tencentcloudapi.com": "DNSPod 腾讯云 3.0",
    "huaweicloud.com": "华为云",
    "cloud.google.com-v1": "Google Cloud DNS",
    "google.com": "Google Domains",
    "godaddy.com-v1": "GoDaddy",
    "no-ip.com": "No-IP",
    "gandi.net": "Gandi",
    "freedns.42.pl": "FreeDNS",
    "porkbun.com": "Porkbun",
    "digitalocean.com": "DigitalOcean",
}

DDNS_PROVIDER_DIR = os.environ.get(
    "NFTABLES_WEB_DDNS_PROVIDER_DIR", "/usr/share/ddns/default")
DDNS_CONFIG_PATH = os.environ.get(
    "NFTABLES_WEB_DDNS_CONFIG", "/etc/config/ddns")
DDNS_INIT_SCRIPT = os.environ.get(
    "NFTABLES_WEB_DDNS_INIT", "/etc/init.d/ddns")


def _mask_password(pwd):
    """密码掩码：长度>4 显示前2后2，否则显示****"""
    if not pwd:
        return ''
    if len(pwd) > 4:
        return pwd[:2] + '****' + pwd[-2:]
    return '****'


def _parse_ddns_config():
    """解析 uci show ddns 输出，返回 service 列表"""
    try:
        result = subprocess.run(['uci', 'show', 'ddns'], capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []

    services = {}
    for line in result.stdout.strip().splitlines():
        if '=' not in line:
            continue
        key, value = line.split('=', 1)
        value = value.strip("'\"")
        parts = key.split('.', 2)
        if len(parts) < 2 or parts[0] != 'ddns':
            continue
        name = parts[1]
        if len(parts) == 2 and value == 'service':
            services[name] = {
                'name': name, 'enabled': False, 'use_ipv6': False,
                'service_name': '', 'lookup_host': '', 'domain': '',
                'username': '', 'password': '', 'interface': '',
                'ip_source': '', 'ip_network': '', 'param_enc': '', 'param_opt': '',
                'ipv6_source': '', 'ip_script': '',
                'sub_domain': '', 'main_domain': '',
            }
        elif len(parts) == 3 and name in services:
            field = parts[2]
            if field in ('enabled', 'use_ipv6'):
                services[name][field] = value == '1'
            elif field in services[name]:
                services[name][field] = value

    svc_list = list(services.values())
    for svc in svc_list:
        svc['password'] = _mask_password(svc['password'])
        # 从 ip_script 反推 ipv6_source
        #
        # 用 _ddns_relay_prefix() 而不是写死 '/tmp/ddns-ipv6-'：
        # 中转目录是可配的（测试沙箱指向临时目录），写死的话测试里
        # 解析不出 idx，界面上的「IPv6 来源」会整个空掉。
        ip_script = svc.get('ip_script', '')
        _relay_pfx = _ddns_relay_prefix()
        if svc.get('ip_source') == 'script' and _relay_pfx in ip_script:
            idx = ip_script.split(_relay_pfx)[-1]
            svc['ipv6_source'] = 'router' if idx == '0' else f'rule_{idx}'
        # 从 UCI domain 值反向拆分为 sub_domain 和 main_domain
        domain_val = svc.get('domain', '')
        sub_domain = ''
        main_domain = ''
        service_name = svc.get('service_name', '')
        if service_name == 'google.com':
            # FQDN 格式: host.example.com
            parts = domain_val.rsplit('.', 1)
            if len(parts) == 2:
                sub_domain = parts[0]
                main_domain = parts[1]
            else:
                main_domain = domain_val
        else:
            # @ 分隔格式: host@maindomain 或 @maindomain（主域名本身）
            if domain_val.startswith('@'):
                sub_domain = '@'
                main_domain = domain_val[1:].lstrip('.')
            elif '@' in domain_val:
                sub_domain, main_domain = domain_val.split('@', 1)
            else:
                # 无 @ 说明只有主域名或旧格式
                parts = domain_val.rsplit('.', 1)
                if len(parts) == 2:
                    sub_domain = parts[0]
                    main_domain = parts[1]
                else:
                    main_domain = domain_val
        svc['sub_domain'] = sub_domain
        svc['main_domain'] = main_domain
    return svc_list


def _uci_set(key, value):
    """执行 uci set。

    值**完全不要加引号** —— uci 自己按第一个 `=` 分割并处理转义，
    手动加引号反而会把它当成值的一部分。

    2026-10-06 在 .224 上逐条实测（括号内是 `uci get` 的读回结果）：
        set k=250            → 250        ✅
        set k=%F %R          → %F %R      ✅（含空格也没问题）
        set k=三重双引号pw   → 原样保留    ✅（ddns 密码的写法）
        set k=it's           → it's       ✅
        set k=a=b / a\\b / a;b → 原样保留   ✅
    而加引号的写法会出事：
        set k="250"          → "250"      ❌ 引号进了值
        set k='%F %R'        → 双重包裹   ❌
    前者会让 ddns-scripts 的 $((ddns_loglines + 1)) 报 arithmetic syntax error，
    DDNS 永远起不来。

    必须剥掉换行：值里带换行会被 uci 当成新的一条指令，
    造成 UCI 配置注入（domain/param_opt 等用户字段未过滤）。其余字符
    （引号、等号、分号、反斜杠）实测都由 uci 正确处理，不需要我们转义。

    注意：本函数的文档字符串里刻意不写三连引号序列，否则会提前闭合 docstring。
    """
    if value is None:
        safe_val = ''
    else:
        safe_val = str(value).replace('\n', ' ').replace('\r', ' ')
    return subprocess.run(['uci', '-q', 'set', f'{key}={safe_val}'],
                          capture_output=True, text=True, timeout=10)


# === DDNS API ===

@app.route('/api/ddns/ipv6-sources', methods=['GET'])
def get_ddns_ipv6_sources():
    """返回可用的 IPv6 来源列表（根据 forward_rules 动态生成）"""
    sources = [{"id": "router", "name": "路由器本机 IPv6"}]
    try:
        with open(CONFIG_PATH) as f:
            config = json.load(f)
        rules = config.get('forward_rules', [])
        for i, rule in enumerate(rules):
            target = rule.get('target_ip', f'规则{i+1}')
            sources.append({"id": f"rule_{i+1}", "name": f"转发规则 {i+1}"})
    except Exception:
        pass
    return jsonify({"success": True, "sources": sources})


@app.route('/api/ddns/providers', methods=['GET'])
def get_ddns_providers():
    """获取已安装的 DDNS 服务商列表"""
    providers = []
    if os.path.isdir(DDNS_PROVIDER_DIR):
        for fname in os.listdir(DDNS_PROVIDER_DIR):
            if not fname.endswith('.json'):
                continue
            provider_id = fname[:-5]  # 去掉 .json
            display_name = DDNS_PROVIDER_NAMES.get(provider_id, provider_id)
            providers.append({'id': provider_id, 'name': display_name})
    providers.sort(key=lambda x: x['name'])
    return jsonify({"success": True, "providers": providers})


@app.route('/api/ddns/config', methods=['GET'])
def get_ddns_config():
    """获取 DDNS 配置列表"""
    try:
        services = _parse_ddns_config()
        # 读取当前 IPv6 地址文件
        ipv6_addresses = {}
        for i in range(10):
            key = 'router' if i == 0 else f'rule_{i}'
            try:
                with open(_ddns_relay_path(i)) as f:
                    ipv6_addresses[key] = f.read().strip()
            except Exception:
                pass
        return jsonify({"success": True, "services": services, "ipv6_addresses": ipv6_addresses})
    except Exception as e:
        return jsonify({"success": False, "message": f"读取 DDNS 配置失败: {str(e)}"}), 500


def _validate_ddns_services(services):
    """校验 DDNS service 列表。返回 (ok, message)。

    必须在「删除所有现有 service 块」**之前**调用 —— 校验放在重建循环里
    的话，撞到非法值直接 return 400 会留下**半成品**配置（旧 service 已删、
    新 service 只写了一半）。

    校验点只有 ipv6_source：它会被拼进 ip_script，而 ip_script 是被
    ddns-scripts 以 **root** eval 执行的命令字符串。

    合法取值只有两种："router"（本机 IPv6）和 "rule_<数字>"（第 N 条转发
    规则）。详见 save_ddns_config 拼装处的说明。
    """
    import re as _re
    if not isinstance(services, list):
        return False, "services 必须是数组"
    for _i, _svc in enumerate(services):
        if not isinstance(_svc, dict):
            return False, f"第 {_i + 1} 条 DDNS 记录格式错误（不是对象）"
        _src = str(_svc.get('ipv6_source', '') or '')
        if _src and _src != 'router' and not _re.fullmatch(r'rule_\d+', _src):
            return False, (f"第 {_i + 1} 条 DDNS 记录的 ipv6_source 无效: {_src!r}"
                           "（只允许 router 或 rule_<数字>）")
    return True, ""


def _ddns_password_inventory():
    """盘点 UCI 里各 DDNS service 的口令情况。

    返回 (values, sections_without_password)
      values                  —— {uci_name: 原始口令}，**只含确实设了口令的** section
      sections_without_password —— {uci_name}，section 在但没设 password 这一项

    为什么要分清「本来就没设口令」和「查不到」
    ------------------------------------------
    这两种情况在 `uci get` 看来都是「非零退出码」，但含义完全相反：
      · 本来就没设 ⇒ 原值就是空 ⇒ 保存时写空是**对的**；
      · 查不到     ⇒ uci 查询失败（锁、超时、环境异常）⇒ 照旧写空就等于
        **把用户的口令静默清掉**（P1-41 的根因）。
    分不清就一律当成「查不到」—— 宁可报错让用户重试，
    也不能悄悄把口令抹了。

    为什么结构用 `uci show`、值用 `uci get`
    --------------------------------------
    `uci show` 的输出里值是**转义**过的（单引号里的 ' 会写成 \'），
    直接拿来当口令会把转义符一起存进去；而 `uci get` 打印的是原值。
    所以：show 只用来回答「这个 section 有没有 password 这一项」，
    get 用来取「原值到底是什么」。
    """
    values = {}
    without = set()
    try:
        r = subprocess.run(['uci', 'show', 'ddns'],
                           capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f'[WARN] uci show ddns 失败（{type(e).__name__}: {e}），'
              f'口令还原能力未知', flush=True)
        return values, without
    sections = []
    has_pwd = set()
    for line in (r.stdout or '').splitlines():
        if '=' not in line:
            continue
        key = line.split('=', 1)[0]
        parts = key.split('.')
        if len(parts) < 2 or parts[0] != 'ddns':
            continue
        name = parts[1]
        if name not in sections:
            sections.append(name)
        if len(parts) >= 3 and parts[2] == 'password':
            has_pwd.add(name)
    for name in sections:
        if name not in has_pwd:
            without.add(name)
            continue
        try:
            g = subprocess.run(['uci', '-q', 'get', f'ddns.{name}.password'],
                               capture_output=True, text=True, timeout=10)
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            # 读不出来 ⇒ 不放进 values ⇒ 后面会被判成「还原不了」而报错，
            # 而不是被当成「原来就是空口令」。
            continue
        if g.returncode == 0:
            values[name] = g.stdout.strip()
    return values, without


@app.route('/api/ddns/save', methods=['POST'])
def save_ddns_config():
    """保存 DDNS 配置（先清除所有 service，再重建）"""
    data = request.get_json(silent=True)
    if not data or 'services' not in data:
        return jsonify({"success": False, "message": "请求体缺少 services 字段"}), 400

    services = data['services']
    try:
        # ── 预校验：必须在「删除所有现有 service 块」之前做完 ──────────
        ok, msg = _validate_ddns_services(services)
        if not ok:
            return jsonify({"success": False, "message": msg}), 400
        # 1. 先获取现有的 service 名称和口令情况
        existing = _parse_ddns_config()
        import re as _re
        password_cache, no_password_sections = _ddns_password_inventory()
        # 1b. 掩码口令必须**在动 UCI 之前**全部还原（P1-41）
        #
        # 原来是在重建循环里现取现用：
        #     cached = password_cache.get(uci_name, '')
        #     pwd = cached if cached else ''      ← 取不到就写空
        # 而那时旧的 service 块已经被 `uci delete` 掉了 ⇒ 用户的服务商
        # 口令被**静默清空**，接口还回「已保存 N 条 DDNS 记录」。
        # 后果：DDNS 从此不再更新（凭据没了），而面板上一切正常。
        #
        # 现在：还原不成功就直接拒绝保存，并说清楚是哪一条。
        # 顺序也不能换 —— 还原必须在删除之前做完，否则拒绝保存时
        # 旧的 service 块已经被删掉了（配置被搞成半残）。
        resolved_passwords = {}
        unresolved = []
        for i, svc in enumerate(services):
            if not isinstance(svc, dict):
                continue
            svc_name = svc.get('name', f'ddns_{i + 1}')
            uci_name = re.sub(r'[^a-zA-Z0-9_]', '_', svc_name) or f'ddns_{i + 1}'
            pwd = str(svc.get('password', '') or '')
            if '****' not in pwd:
                # 不是掩码 = 用户自己填的（新口令或清空），照用
                continue
            original = password_cache.get(uci_name)
            if original is None:
                original = password_cache.get(svc_name)
            if original is None and uci_name in no_password_sections:
                # 这个 service 本来就没设过口令 ⇒ 空值是对的，
                # 不属于「被清空」，不用报错。
                original = ''
            if original is None:
                unresolved.append(f'{svc_name}（{uci_name}）')
                continue
            resolved_passwords[uci_name] = original
        if unresolved:
            # ⚠️ 失败必须**如实报错**，不能降级成「写空继续」——
            # 那正是 P1-41 本身。此刻 UCI 还没被动过，配置是完好的。
            print(f'[ERROR] 以下 DDNS 记录的口令掩码无法还原，已拒绝保存: '
                  f'{", ".join(unresolved)}', flush=True)
            return jsonify({
                "success": False,
                "code": "DDNS_PASSWORD_UNRESOLVED",
                "message": ("以下 DDNS 记录的口令无法从现有配置中还原，已拒绝保存"
                            "（继续保存会把口令清空）：" + "、".join(unresolved)
                            + "。请在记录里重新填写完整口令后再保存。"),
            }), 400

        # 2. 删除所有现有 service 块
        for svc in existing:
            subprocess.run(['uci', '-q', 'delete', f'ddns.{svc["name"]}'],
                           capture_output=True, text=True, timeout=10)

        # 3. 重建 global 块
        subprocess.run(['uci', 'set', 'ddns.global=ddns'],
                       capture_output=True, text=True, timeout=10)
        _uci_set('ddns.global.ddns_dateformat', '%F %R')
        _uci_set('ddns.global.ddns_loglines', '250')
        _uci_set('ddns.global.upd_privateip', '0')

        # 4. 添加每个 service
        for i, svc in enumerate(services):
            svc_name = svc.get('name', f'ddns_{i + 1}')
            # UCI section 名称只允许字母、数字、下划线，中文等无效
            uci_name = re.sub(r'[^a-zA-Z0-9_]', '_', svc_name) or f'ddns_{i + 1}'
            subprocess.run(['uci', 'set', f'ddns.{uci_name}=service'],
                           capture_output=True, text=True, timeout=10)
            _uci_set(f'ddns.{uci_name}.enabled', '1' if svc.get('enabled') else '0')
            _uci_set(f'ddns.{uci_name}.service_name', svc.get('service_name', ''))
            # 拼接域名
            sub = svc.get('sub_domain', '').strip()
            main = svc.get('main_domain', '').strip()
            service_name = svc.get('service_name', '')
            if service_name == 'google.com':
                domain_val = f"{sub}.{main}" if sub else main
                lookup_host = domain_val
            else:
                if sub == '@':
                    domain_val = f"@{main}"
                elif sub:
                    domain_val = f"{sub}@{main}"
                else:
                    domain_val = main
                lookup_host = f"{sub}.{main}" if sub and sub != '@' else main
            _uci_set(f'ddns.{uci_name}.domain', domain_val)
            _uci_set(f'ddns.{uci_name}.lookup_host', lookup_host)
            # Cloudflare API Token: username 自动设为 Bearer
            svc_username = svc.get('username', '')
            if 'cloudflare' in svc.get('service_name', ''):
                svc_username = 'Bearer'
            _uci_set(f'ddns.{uci_name}.username', svc_username)
            # 口令：掩码值必须在**前面**（动 UCI 之前）就还原成原值，
            # 这里只负责把还原后的值写回去。
            #
            # ⚠️ 这里绝对不能用 continue —— 口令只是 20 个字段之一，
            # continue 会连带跳过后面 interface/ip_source/ip_script/use_ipv6/
            # param_enc/check_interval/dns_server 等全部配置，
            # 造成「接口返回保存成功但该条 DDNS 记录配置残缺、静默不更新」。
            #
            # 也**不能**在这里「取不到就写空」—— 那就是 P1-41 本身：
            # 用户的服务商口令被清空，DDNS 再也不更新，而接口报「已保存」。
            # 还原不出来的情况已经在预校验阶段被挡掉（返回 400），
            # 能走到这里的口令一定是「原值」或「用户新填的值」。
            pwd = svc.get('password', '')
            pwd = str(pwd) if pwd is not None else ''
            if '****' in pwd:
                pwd = resolved_passwords.get(uci_name, '')
            _uci_set(f'ddns.{uci_name}.password', pwd)
            _uci_set(f'ddns.{uci_name}.interface', svc.get('interface', 'wan'))
            ipv6_source = svc.get('ipv6_source', '')
            if svc.get('use_ipv6') and ipv6_source:
                # ⚠️ 白名单：ipv6_source **只能**是 "router" 或 "rule_<数字>"。
                #
                # 原来这里没有任何校验，idx 直接由用户输入拼成：
                #   idx = ipv6_source.replace('rule_', '')
                #   ip_script = f'/bin/cat /tmp/ddns-ipv6-{idx}'
                # 而 ip_script 是被 ddns-scripts 以 **root** eval 执行的。
                #
                # 实测（.233，Shannon 渗透测试复核时坐实）：
                #   ipv6_source="../../etc/hostname" → ip_script =
                #     /bin/cat /tmp/ddns-ipv6-../../etc/hostname   ← 路径穿越
                #   ipv6_source="x;id" → ip_script =
                #     /bin/cat /tmp/ddns-ipv6-x;id                 ← 分号命令注入
                # （换行注入已被 _uci_set 挡住 —— 它把 \n/\r 换成空格；
                #   但 ; / .. 这些原样保留。）
                #
                # 上面的预校验已经挡掉非法值，这里是第二道防线（防御纵深）。
                _src = str(ipv6_source)
                if _src == 'router':
                    idx = '0'
                else:
                    _m = _re.fullmatch(r'rule_(\d+)', _src)
                    if not _m:
                        # 理论上到不了这里（预校验已拦）；真到了也不能把
                        # 非法值拼进 ip_script —— 直接跳过这条的 IPv6 配置。
                        print(f'[WARN] ddns service {uci_name} 的 ipv6_source 非法'
                              f'（{_src!r}），已跳过 IPv6 来源设置', flush=True)
                        idx = None
                    else:
                        idx = _m.group(1)
                if idx is None:
                    _uci_set(f'ddns.{uci_name}.ip_source', svc.get('ip_source', 'network'))
                    _uci_set(f'ddns.{uci_name}.ipv6_source', '')
                else:
                    # 映射 ipv6_source 到 ip_script
                    #
                    # 路径来自 _ddns_relay_path()：ip_script 必须与
                    # _write_ddns_relay() 写出去的位置**完全一致**，
                    # 否则 DDNS 读的是一个永远不更新的旧路径。
                    _uci_set(f'ddns.{uci_name}.ip_source', 'script')
                    _uci_set(f'ddns.{uci_name}.ip_script',
                             f'/bin/cat {_ddns_relay_path(idx)}')
                    _uci_set(f'ddns.{uci_name}.ipv6_source', ipv6_source)
            else:
                _uci_set(f'ddns.{uci_name}.ip_source', svc.get('ip_source', 'network'))
                _uci_set(f'ddns.{uci_name}.ipv6_source', '')
            _uci_set(f'ddns.{uci_name}.ip_network', svc.get('ip_network', 'wan'))
            _uci_set(f'ddns.{uci_name}.use_ipv6', '1' if svc.get('use_ipv6') else '0')
            _uci_set(f'ddns.{uci_name}.param_enc', svc.get('param_enc', ''))
            _uci_set(f'ddns.{uci_name}.param_opt', svc.get('param_opt', ''))
            # ddns-scripts 必需的运行参数
            check_interval = svc.get('check_interval', 10)
            _uci_set(f'ddns.{uci_name}.check_interval', str(check_interval))
            _uci_set(f'ddns.{uci_name}.check_unit', 'minutes')
            _uci_set(f'ddns.{uci_name}.force_interval', '72')
            _uci_set(f'ddns.{uci_name}.force_unit', 'hours')
            _uci_set(f'ddns.{uci_name}.retry_interval', '60')
            _uci_set(f'ddns.{uci_name}.retry_interval_unit', 'seconds')
            _uci_set(f'ddns.{uci_name}.retry_max_count', '0')
            # 使用外部 DNS 查询注册 IP，避免本地 DNS 缓存导致检测不到变化
            _uci_set(f'ddns.{uci_name}.dns_server', '1.1.1.1')

        # 5. commit
        result = subprocess.run(['uci', 'commit', 'ddns'],
                                capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            return jsonify({"success": False, "message": f"uci commit 失败: {result.stderr}"}), 500

        # 6. 确保 DDNS 服务已启用并重启（后台重启，避免阻塞）
        subprocess.run([DDNS_INIT_SCRIPT, 'enable'], capture_output=True, text=True, timeout=10)
        subprocess.Popen([DDNS_INIT_SCRIPT, 'restart'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        return jsonify({"success": True, "message": f"已保存 {len(services)} 条 DDNS 记录"})
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "UCI 命令执行超时"}), 500
    except Exception as e:
        # ⚠️ 不要把 str(e) 回显给请求方：异常原文里可能带文件路径、
        # 外部命令的 stderr，甚至口令片段。详情记到服务端日志，
        # 请求方只拿到一句「保存失败」。
        print(f'[ERROR] 保存 DDNS 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({"success": False,
                        "message": "保存 DDNS 配置失败，详情请查看面板日志"}), 500


@app.route('/api/ddns/restart', methods=['POST'])
def restart_ddns():
    """重启 DDNS 服务"""
    try:
        result = subprocess.run([DDNS_INIT_SCRIPT, 'restart'],
                                capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            return jsonify({"success": False, "message": f"重启失败: {result.stderr or result.stdout}"}), 500
        return jsonify({"success": True, "message": "DDNS 服务已重启"})
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "DDNS 重启超时（15秒）"}), 500
    except FileNotFoundError:
        return jsonify({"success": False, "message": "DDNS 服务未安装"}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/ddns/status', methods=['POST'])
def ddns_status():
    """获取 DDNS 服务状态和日志"""
    try:
        # 服务状态
        status_result = subprocess.run([DDNS_INIT_SCRIPT, 'status'],
                                       capture_output=True, text=True, timeout=10)
        running = status_result.returncode == 0

        # 日志
        log_result = subprocess.run(['logread', '-e', 'ddns'],
                                    capture_output=True, text=True, timeout=10)
        log_lines = log_result.stdout.strip().splitlines()[-50:] if log_result.stdout.strip() else []

        return jsonify({
            "success": True,
            "running": running,
            "status_output": status_result.stdout.strip(),
            "logs": log_lines,
        })
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "查询超时"}), 500
    except FileNotFoundError:
        return jsonify({"success": False, "message": "DDNS 服务未安装"}), 500
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# === 阿里云 DDNS ===

ALIYUN_DDNS_CONFIG_PATH = os.environ.get(
    "NFTABLES_WEB_ALIYUN_CONFIG",
    "/etc/nftables/aliyun-ddns-config.json")


def _aliyun_mask_secret(secret):
    """AccessKey Secret 掩码"""
    if not secret:
        return ''
    if len(secret) > 6:
        return secret[:2] + '****' + secret[-2:]
    return '****'


def _load_aliyun_ddns_config():
    """加载阿里云 DDNS 配置"""
    if os.path.exists(ALIYUN_DDNS_CONFIG_PATH):
        with open(ALIYUN_DDNS_CONFIG_PATH, 'r') as f:
            return json.load(f)
    return None


def _save_aliyun_ddns_config(config):
    """保存阿里云 DDNS 配置"""
    os.makedirs(os.path.dirname(ALIYUN_DDNS_CONFIG_PATH), exist_ok=True)
    # ⚠️ 里面是 AccessKey secret。旧写法是 open(...,'w') 建 0644 的文件、
    # 写完再 chmod 0600 —— 中间有一小段时间全设备的本地用户都能读。
    # 现在落盘那一刻就是 0600（见 _ensure_file_mode 的注释）。
    _ensure_file_mode(ALIYUN_DDNS_CONFIG_PATH, 0o600)
    with open(ALIYUN_DDNS_CONFIG_PATH, 'w') as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    os.chmod(ALIYUN_DDNS_CONFIG_PATH, 0o600)


def _generate_ddns_update_script():
    """生成阿里云 DDNS 自动更新脚本"""
    script_path = "/opt/nftables-web-v2/aliyun-ddns-update.py"
    script_content = '''#!/usr/bin/env python3
"""阿里云 DDNS 自动更新脚本（由 nftables-web 生成）

由 backend/app.py 的 _generate_ddns_update_script() 生成，不要手工编辑。
改完 app.py 之后，需要在面板上点一次「保存配置并生成脚本」才会重新生成。

这一版修掉的问题（每条都对应一条已确认的缺陷）：

  · 改用 UpdateDomainRecord **原地更新**，RecordId 不变。
    原来用「删除 + 新增」，控制台上每次都看到记录被删掉又重建，
    记录 ID 每轮都变 —— 这就是「不断删除重新上传」的直接来源。（D1）
  · 值没变就**一个写接口都不调**。（D1/D5）
  · 同 RR+Type 有**多条**记录时，只更新 default 线路那条。
    多线路配置里的其它线路往往指向别的机器，改它们是数据破坏。（D2）
  · 同 RR+Type 只有**一条**时，就更新那一条 —— 哪怕它在「电信」等
    非 default 线路。配置里没有线路字段，脚本本来也分不清用户要更新
    哪条；这时候若因为「没有 default 那条」而去 Add，会**凭空多出一条
    default 记录**，原来那条还指着旧 IP ⇒ 解析变成两条轮询。
  · 脚本**从不调用 DeleteDomainRecord**：改用 Update 后不再需要删除，
    也就没有「删成功、加失败，域名解析直接断」的风险。（D3）
  · 每条记录独立 try，单条失败不影响其余记录。（D3）
  · 每轮写一行摘要到日志文件，正常路径不再悄无声息。（D4）
  · 取不到公网 IPv4 时**跳过本轮**，不再拿配置里的旧值去覆盖阿里云。（D5）
  · 查询带 PageSize=500，避免目标记录落在首屏之外。（D6）
  · 配置路径读环境变量 NFTABLES_WEB_ALIYUN_CONFIG，与面板一致。（D7）
  · 配置里的 rr/type 大小写两种键都认。（D8）
"""
import json, sys, os, urllib.request, urllib.parse, hmac, hashlib, base64, datetime, uuid, ipaddress

# 配置路径 —— 必须与面板写出去的位置一致。
# 原来这里写死 "/etc/nftables/aliyun-ddns-config.json"，而面板用
# os.environ.get("NFTABLES_WEB_ALIYUN_CONFIG", ...) ⇒ 一旦用环境变量改了
# 路径，脚本读的就是默认路径 ⇒ 读不到配置 ⇒ 静默退出 ⇒ DDNS 完全不工作。
CONFIG_PATH = os.environ.get("NFTABLES_WEB_ALIYUN_CONFIG", "/etc/nftables/aliyun-ddns-config.json")

# DDNS IPv6 中转文件目录 —— 必须与面板写出去的位置一致。
# 原来脚本读 NFTW_RELAY_DIR，面板读 NFTABLES_WEB_DDNS_RELAY_DIR，
# 两个名字不一样，改了面板那个环境变量，脚本这边不跟着变。
RELAY_DIR = os.environ.get("NFTABLES_WEB_DDNS_RELAY_DIR",
                           os.environ.get("NFTW_RELAY_DIR", "/tmp"))

# 阿里云 API 端点。做成可注入是为了让测试能指向本地假服务端；
# 生产环境不设这个环境变量就是官方端点。
ALIYUN_ENDPOINT = os.environ.get("NFTW_ALIYUN_ENDPOINT", "https://alidns.aliyuncs.com/")

# 摘要日志：每轮一行。写不进去也不能影响主流程。
LOG_PATH = os.environ.get("NFTW_DDNS_LOG", "/var/log/nftables-web-ddns.log")

# 公网 IPv4 探测源。只接受**合法 IPv4**：有些源在有 IPv6 的网络上会返回
# IPv6 地址，那是另一个地址族，拿来填 A 记录就是错的。
#
# 源列表做成可注入（逗号分隔）是为了让测试能指向本地假源 ——
# 测试若真出网，结果会随时间变，那样的测试等于没有。
IPV4_SOURCES = [u.strip() for u in os.environ.get(
    "NFTW_IPV4_SOURCES",
    "https://ipv4.icanhazip.com,https://api.ipify.org").split(",") if u.strip()]

# 摘要日志超过这个大小就裁剪，避免把设备存储写满
LOG_MAX_BYTES = 512 * 1024
LOG_KEEP_LINES = 1000


def _log(msg):
    """写一行摘要日志。失败绝不抛 —— 日志写不进去不该让 DDNS 停摆。"""
    line = "%s | %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        d = os.path.dirname(LOG_PATH)
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        try:
            if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > LOG_MAX_BYTES:
                with open(LOG_PATH) as f:
                    keep = f.readlines()[-LOG_KEEP_LINES:]
                with open(LOG_PATH, "w") as f:
                    f.writelines(keep)
        except OSError:
            pass
        with open(LOG_PATH, "a") as f:
            f.write(line + "\\n")
    except Exception:
        pass


def _notify_ddns_webhook(domain, rr, rtype, new_ip, old_ip, action):
    """把 DDNS 更新事件推给面板的 Webhook 通道。

    失败只记日志 —— 通知是附加功能，绝不能让 DDNS 脚本因为它中断。
    """
    try:
        backend_dir = "/opt/nftables-web-v2/backend"
        if backend_dir not in sys.path:
            sys.path.insert(0, backend_dir)
        import knock_notify
        knock_notify.notify_ddns_updated(domain, rr, rtype, new_ip=new_ip,
                                         old_ip=old_ip, action=action)
    except Exception as e:
        _log("Webhook 通知失败（已忽略）：%s: %s" % (type(e).__name__, e))


def _sign(params, secret):
    qs = "&".join(f"{urllib.parse.quote(str(k), safe='')}={urllib.parse.quote(str(v), safe='')}" for k, v in sorted(params.items()))
    sts = "GET&" + urllib.parse.quote("/", safe='') + "&" + urllib.parse.quote(qs, safe='')
    return base64.b64encode(hmac.new((secret + "&").encode(), sts.encode(), hashlib.sha1).digest()).decode()


def _api(action, ak_id, ak_secret, region, extra={}):
    params = {"Action": action, "Format": "json", "Version": "2015-01-09", "AccessKeyId": ak_id,
              "SignatureMethod": "HMAC-SHA1", "Timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "SignatureVersion": "1.0", "SignatureNonce": str(uuid.uuid4()), "RegionId": region}
    params.update(extra)
    params["Signature"] = _sign(params, ak_secret)
    url = ALIYUN_ENDPOINT + "?" + "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items())
    with urllib.request.urlopen(urllib.request.Request(url), timeout=15) as resp:
        return json.loads(resp.read())


def _norm_value(v):
    """归一化记录值：去首尾空白；TXT 去外层引号；IPv6 统一成压缩小写形式；
    CNAME 去末尾的点。

    不归一化的话，同一个值会被判成「值变了」，白白触发一次更新：
      · IPv6 的「同一地址的不同写法」；
      · TXT —— 阿里云把 TXT 的值存成**带外层双引号**的形式
        （`"v=spf1 include:..."`），引号是存储形式、不是值的一部分；
      · CNAME —— FQDN 末尾那个点是同一个域名的另一种写法。

    ⚠ 这段逻辑与面板侧 `_ddns_norm_value()` **必须完全一致** ——
      两边归一化规则不一样 ⇒ 面板判「没变」而 cron 判「变了」（或反过来）
      ⇒ 自动更新要么不触发、要么每轮都触发。
    """
    s = str(v or "").strip()
    if not s:
        return ""
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1].strip()
    try:
        return ipaddress.ip_address(s).compressed.lower()
    except ValueError:
        pass
    if s.endswith("."):
        s = s[:-1]
    return s


def _is_ipv4(s):
    try:
        return isinstance(ipaddress.ip_address(str(s).strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def _fetch_public_ipv4():
    """取本机公网 IPv4；取不到返回 None。

    调用方必须据此**跳过本轮**，不能拿配置里的旧值去覆盖阿里云 ——
    那会把阿里云上正确的地址改回过期地址。
    """
    for url in IPV4_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=8) as r:
                val = r.read().decode("utf-8", "replace").strip()
            if _is_ipv4(val):
                return val
        except Exception:
            continue
    return None


def _match_records(records, rr, rtype):
    """挑出所有同 RR、Type 的记录（**不按线路过滤**）。

    线路怎么处理由调用方决定，见 _pick_target。

    ⚠️ 这里刻意**不**按 Line 过滤：阿里云允许同一 RR+Type 按线路
    （电信/联通/移动…）存在多条**合法**记录，而配置里**没有线路字段**
    （面板只存 rr/type/value）⇒ 脚本本来就分不清用户要更新哪条。
    过滤掉非 default 的那些，等于把用户配在某个线路上的那条记录
    当成「不存在」⇒ 反而去 Add 一条 default ⇒ 凭空多出一条记录，
    原来的那条还指着旧 IP ⇒ 解析变成两条轮询。
    """
    out = []
    for r in records:
        if str(r.get("RR", "")).lower() != str(rr or "").lower():
            continue
        if str(r.get("Type", "")).upper() != str(rtype or "").upper():
            continue
        out.append(r)
    return out


def _pick_target(matched):
    """在多条同 RR+Type 的记录里，挑该更新的那一条。

    · **只有一条** ⇒ 就它。哪怕它在「电信」等非 default 线路 ——
      用户把 DDNS 配在某个线路上是合法的，这时候不能因为「没有
      default 那条」就凭空去 Add 一条新的。
    · **有多条** ⇒ 只动 default 线路那条。多线路配置里的其它线路
      往往指向别的机器（NAS 等），改它们是数据破坏。
    · 有多条但没有 default ⇒ 取第一条（与旧行为一致，不新增记录）。
    """
    if len(matched) == 1:
        return matched[0]
    for r in matched:
        if str(r.get("Line", "default") or "default").lower() == "default":
            return r
    return matched[0]


try:
    # 配置没保存过就安静退出。
    #
    # 原来直接 open() ⇒ 抛 FileNotFoundError ⇒ 用户在面板日志里看到的是
    # 一句「整体失败：FileNotFoundError ...」—— 看不出是「还没配置」
    # 还是「配置坏了」。这两种要分开说。
    if not os.path.exists(CONFIG_PATH):
        _log("退出：配置文件不存在（%s）—— 面板上还没保存过阿里云 DDNS 配置" % CONFIG_PATH)
        sys.exit(0)
    with open(CONFIG_PATH) as f:
        config = json.load(f)
    records = config.get("records", [])
    ak_id = config.get("access_key_id", "")
    ak_secret = config.get("access_key_secret", "")
    region = config.get("region_id", "cn-hangzhou")
    domain = config.get("domain", "")
    if not ak_id or not ak_secret or not domain:
        _log("退出：配置里缺 AccessKey 或域名")
        sys.exit(0)

    source_map = {"router": "0"}
    for i in range(1, 10):
        source_map[f"rule_{i}"] = str(i)

    for rec in records:
        # 大小写两种键都认：存量/手工编辑的配置里可能只有大写键 RR/Type
        rr = str(rec.get("rr") or rec.get("RR") or "").strip()
        rtype = str(rec.get("type") or rec.get("Type") or "").strip()
        if not rr or not rtype:
            _log("跳过一条记录：配置里取不到 rr/type")
            continue
        if not rec.get("enabled"):
            continue
        try:
            # ---- 取值 ----
            # 先读配置里存的值：其它记录类型（CNAME/TXT…）靠它，
            # A 记录下面会被「当前公网 IPv4」覆盖。
            value = str(rec.get("value", "") or "").strip()
            ipv6_source = str(rec.get("ipv6_source", "") or "")
            if ipv6_source:
                # ⚠ 配了 IPv6 来源 ⇒ 权威值**只能**来自中转文件。
                #   原来读不到就 `pass`（沿用配置里存的旧值）⇒ 把过期地址写回阿里云，
                #   而写回后每轮比较都相等 ⇒ 永远停在过期地址，**不会自愈**。
                #   OpenWrt 的 /tmp 是 tmpfs，重启即清空 ⇒ 这个分支很常见。
                #   （A 记录的「取不到就跳过」规则在 AAAA 上一直没实现 —— D5 只做了一半。）
                idx = source_map.get(ipv6_source)
                value = ""
                if idx is not None:
                    try:
                        with open(os.path.join(RELAY_DIR, "ddns-ipv6-%s" % idx)) as f:
                            value = f.read().strip()
                    except Exception:
                        pass
                if not value:
                    _log("跳过 %s.%s：读不到 IPv6 中转文件（%s），本轮不动阿里云"
                         % (rr, rtype, ipv6_source))
                    continue
            if rtype.upper() == "A":
                # A 记录的权威值就是「当前公网 IPv4」
                ip4 = _fetch_public_ipv4()
                if not ip4:
                    _log("跳过 %s.A：取不到公网 IPv4（本轮不动阿里云）" % rr)
                    continue
                value = ip4
            if not value:
                _log("跳过 %s.%s：没有可用值" % (rr, rtype))
                continue

            # ---- 查询 ----
            result = _api("DescribeDomainRecords", ak_id, ak_secret, region,
                          {"DomainName": domain, "RRKeyWord": rr, "Type": rtype, "PageSize": 500})
            dd = result.get("DomainRecords", {}) or {}
            all_records = dd.get("Record", []) or []
            # ⚠ PageSize 上限是 500。目标记录若落在第 501 条之后，
            #   「没查到」会被误当成「记录不存在」⇒ 去 Add ⇒ **凭空多出一条重复记录**
            #   ⇒ 解析变成两条轮询 —— 正是这次修复要消灭的现象。
            #   ⇒ 宁可本轮不动，也不要猜。
            #   ⚠ TotalCount 是响应的**顶层**字段（与 DomainRecords 平级），
            #     不是 DomainRecords 里的 —— 读错层级会让这道判据永远不生效。
            total = int(result.get("TotalCount") or 0)
            if total > len(all_records):
                _log("跳过 %s.%s：阿里云共 %d 条记录但只取到 %d 条（分页截断），本轮不动阿里云"
                     % (rr, rtype, total, len(all_records)))
                continue
            matched = _match_records(all_records, rr, rtype)
            # ⚠ 配置里存了这条记录的 record_id（面板从阿里云读到后回填的），
            #   用它**精确定位** —— 靠 (RR, Type, Line) 猜会改到用户没配的那条。
            rid = str(rec.get("record_id") or rec.get("RecordId") or "").strip()
            if rid:
                by_id = [r for r in matched if str(r.get("RecordId")) == rid]
                if by_id:
                    matched = by_id

            if not matched:
                _api("AddDomainRecord", ak_id, ak_secret, region,
                     {"DomainName": domain, "RR": rr, "Type": rtype, "Value": value})
                _notify_ddns_webhook(domain, rr, rtype, value, "", "add")
                _log("新增 %s.%s = %s" % (rr, rtype, value))
                continue

            target = _pick_target(matched)
            norm_value = _norm_value(value)
            if _norm_value(target.get("Value")) == norm_value:
                # 值没变 ⇒ 一个写接口都不调
                _log("跳过 %s.%s = %s（值未变化，记录ID %s）"
                     % (rr, rtype, value, target.get("RecordId")))
            else:
                # 原地更新，RecordId 不变
                record_id = target.get("RecordId")
                if not record_id:
                    # 缺 RecordId 就没有「原地更新」这回事 —— 明确报出来，
                    # 绝不退回到删+增（那正是当初引入删+增想绕开的问题）。
                    _log("跳过 %s.%s：阿里云返回的记录缺少 RecordId，无法原地更新"
                         % (rr, rtype))
                    continue
                params = {"RecordId": str(record_id), "RR": rr, "Type": rtype, "Value": value}
                # ⚠ TTL / Line 必须**沿用原记录的值**（阿里云官方文档）：
                #     TTL 非必填，「默认为 600 秒」⇒ 不传就把用户设的 TTL 改回 600；
                #     Line 非必填，「默认为 default」⇒ 不传有把「电信」等线路的记录
                #     搬到 default 的风险（那正是这次要消灭的现象）。
                if target.get("TTL"):
                    params["TTL"] = str(target.get("TTL"))
                if target.get("Line"):
                    params["Line"] = str(target.get("Line"))
                _api("UpdateDomainRecord", ak_id, ak_secret, region, params)
                _notify_ddns_webhook(domain, rr, rtype, value, target.get("Value", ""), "update")
                _log("更新 %s.%s = %s（记录ID %s，原值 %s）"
                     % (rr, rtype, value, target.get("RecordId"), target.get("Value")))
            if len(matched) > 1:
                _log("注意 %s.%s 有 %d 条同 RR+Type 记录，只更新了 %s 线路那条，其余未动"
                     % (rr, rtype, len(matched), target.get("Line", "default")))
        except Exception as e:
            # 单条失败不影响其余记录
            _log("失败 %s.%s：%s: %s" % (rr, rtype, type(e).__name__, e))
except Exception as e:
    _log("整体失败：%s: %s" % (type(e).__name__, e))
    with open("/tmp/aliyun-ddns-error.log", "a") as f:
        f.write(f"{datetime.datetime.now().isoformat()}: {e}\\n")
    sys.exit(1)
'''

    # ⚠ 原子写：先写同目录临时文件，再用 os.replace 覆盖。
    #
    # 直接 open(script_path,'w') 覆盖有一个真实的坏结局：
    # 写到一半进程被杀 / 磁盘满 / 写超时 ⇒ 设备上留下**半截脚本**，
    # 而原来的好版本已经被截断、没法回退 ⇒ 下一次 cron 跑它直接报错，
    # DDNS 从此彻底不动，而且现场被毁。
    #
    # os.replace 是同目录内的原子 rename ⇒ 落盘后要么是旧的完整版，
    # 要么是新的完整版，不存在中间态。
    #
    # 目标路径若是软链，先解引用到真实文件再写 ——
    # 替换软链本身会把内容写到别处去（regen_ddns_script.py 同此处理）。
    real_path = os.path.realpath(script_path)
    tmp_path = real_path + ".tmp"
    with open(tmp_path, 'w') as f:
        f.write(script_content)
    os.chmod(tmp_path, 0o755)
    os.replace(tmp_path, real_path)


def _manage_ddns_cron(config):
    """管理 DDNS 自动更新的 cron 条目，返回 (ok, message)"""
    cron_entry = "*/10 * * * * /opt/nftables-web-v2/aliyun-ddns-update.py"
    has_enabled = any(rec.get("enabled") for rec in config.get("records", []))

    # 读取当前 crontab
    #
    # ⚠️ fail-closed：读不到 crontab 就**不要写**（P0-10 的同型残留，
    # 2026-11-08 面板侧 53 条静态判定对账时坐实）。
    #
    # 原来这里是
    #     current_crontab = result.stdout if result.returncode == 0 else ""
    # —— 读失败被当成「crontab 本来就是空的」，于是后面的 `crontab -`
    # 拿「只有 DDNS 那一条」（甚至一条都没有）覆盖整个 root crontab：
    # `/etc/init.d/acme renew` 与 `/opt/nftables-web/renew-certs.sh`
    # 双双被抹，而接口照样返回「配置已保存」。
    #
    # P0-10 当年修了 `_upsert_cron_for()` 与 `install_china_ips()` 两处，
    # **漏了这一处**。三处里只有这里用双引号写 `["crontab", "-l"]`，
    # 另外两处是单引号 `['crontab', '-l']` 且带 returncode 检查 ——
    # 引号风格的差异正好标出了这处没跟上 P0-10。
    #
    # 触发条件是**运维故障**（spool 被删/损坏、磁盘异常、crontab 被 shadow），
    # 不需要攻击者参与，也不会有任何人察觉。
    try:
        result = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        return False, f"读取 crontab 失败，已中止（未做任何修改）: {e}"
    if result.returncode != 0:
        return False, (f"读取 crontab 失败，已中止（未做任何修改）: "
                       f"{(result.stderr or result.stdout).strip()}"
                       f"（若本机确实一条 cron 都没有，请先手工 `crontab -` 建一条，"
                       f"再来保存）")
    current_crontab = result.stdout

    # 删除旧的 DDNS cron 条目
    lines = [line for line in current_crontab.splitlines()
             if "aliyun-ddns-update.py" not in line]

    # 如果有启用的记录，追加新条目
    if has_enabled:
        lines.append(cron_entry)

    # 写回 crontab
    new_crontab = "\n".join(lines) + ("\n" if lines else "")
    try:
        proc = subprocess.run(["crontab", "-"], input=new_crontab, text=True,
                              capture_output=True, timeout=10)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        return False, f"crontab 命令执行失败: {e}"
    # 必须检查返回码：原来忽略失败，导致自动更新静默不生效
    if proc.returncode != 0:
        return False, f"crontab 写入失败: {(proc.stderr or proc.stdout).strip()}"
    return True, "crontab 已更新"


def _aliyun_sign(params, access_key_secret, method="GET"):
    """阿里云 API 签名"""
    import urllib.parse
    qs = "&".join(f"{urllib.parse.quote(str(k), safe='')}={urllib.parse.quote(str(v), safe='')}" for k, v in sorted(params.items()))
    string_to_sign = method + "&" + urllib.parse.quote("/", safe='') + "&" + urllib.parse.quote(qs, safe='')
    h = hmac.new((access_key_secret + "&").encode(), string_to_sign.encode(), hashlib.sha1)
    return base64.b64encode(h.digest()).decode()


def _aliyun_api(action, access_key_id, access_key_secret, region_id, extra_params={}):
    """调用阿里云 DNS API"""
    import urllib.request, urllib.parse
    params = {
        "Action": action,
        "Format": "json",
        "Version": "2015-01-09",
        "AccessKeyId": access_key_id,
        "SignatureMethod": "HMAC-SHA1",
        "Timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "SignatureVersion": "1.0",
        "SignatureNonce": str(uuid.uuid4()),
        "RegionId": region_id,
    }
    params.update(extra_params)
    params["Signature"] = _aliyun_sign(params, access_key_secret)
    url = "https://alidns.aliyuncs.com/?" + "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items())
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read())


def _ddns_norm_value(v):
    """归一化 DNS 记录值：去首尾空白；TXT 去外层引号；IPv6 统一成压缩小写形式；
    CNAME 去末尾的点。

    不归一化的话，同一个值会被判成「值变了」，白白触发一次更新：
      · IPv6 的「同一地址的不同写法」；
      · TXT —— 阿里云把 TXT 的值存成**带外层双引号**的形式
        （`"v=spf1 include:..."`），引号是存储形式、不是值的一部分；
      · CNAME —— FQDN 末尾那个点是同一个域名的另一种写法。

    ⚠ 这段逻辑与 cron 脚本里的 `_norm_value()` **必须完全一致** ——
      两边归一化规则不一样 ⇒ 面板判「没变」而 cron 判「变了」（或反过来）
      ⇒ 自动更新要么不触发、要么每轮都触发。
    """
    s = str(v or "").strip()
    if not s:
        return ""
    # TXT：去掉外层双引号。len >= 2 保证不会把单个引号也剥掉。
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1].strip()
    try:
        import ipaddress
        return ipaddress.ip_address(s).compressed.lower()
    except ValueError:
        pass
    # CNAME：去掉末尾的点
    if s.endswith('.'):
        s = s[:-1]
    return s


def _ddns_match_records(records, rr, rtype):
    """挑出所有同 RR、Type 的记录（**不按线路过滤**）。

    线路怎么处理由调用方决定，见 _ddns_pick_target。

    ⚠️ 这里刻意**不**按 Line 过滤：阿里云允许同一 RR+Type 按线路
    （电信/联通/移动…）存在多条**合法**记录，而配置里**没有线路字段**
    （面板只存 rr/type/value）⇒ 脚本本来就分不清用户要更新哪条。
    过滤掉非 default 的那些，等于把用户配在某个线路上的那条记录
    当成「不存在」⇒ 反而去 Add 一条 default ⇒ 凭空多出一条记录，
    原来的那条还指着旧 IP ⇒ 解析变成两条轮询。
    """
    out = []
    for r in records:
        if str(r.get('RR', '')).lower() != str(rr or '').lower():
            continue
        if str(r.get('Type', '')).upper() != str(rtype or '').upper():
            continue
        out.append(r)
    return out


def _ddns_pick_target(matched):
    """在多条同 RR+Type 的记录里，挑该更新的那一条。

    · **只有一条** ⇒ 就它。哪怕它在「电信」等非 default 线路 ——
      用户把 DDNS 配在某个线路上是合法的，这时候不能因为「没有
      default 那条」就凭空去 Add 一条新的。
    · **有多条** ⇒ 只动 default 线路那条。多线路配置里的其它线路
      往往指向别的机器（NAS 等），改它们是数据破坏。
    · 有多条但没有 default ⇒ 取第一条（与旧行为一致，不新增记录）。
    """
    if len(matched) == 1:
        return matched[0]
    for r in matched:
        if str(r.get('Line', 'default') or 'default').lower() == 'default':
            return r
    return matched[0]


# 面板侧取公网 IPv4 的探测源。与 cron 脚本里的 `IPV4_SOURCES` **保持一致**。
#
# 为什么做成可注入（逗号分隔的环境变量）：
#   ① 运维改了源，两侧必须一起改 —— 否则面板测的和 cron 跑的不是同一条路，
#      「面板上测试通过」完全不能代表 cron 那边也通；
#   ② 测试若真出网，结果会随时间变、网络不通就假失败 —— 那样的测试等于没有。
#      注入本地假源后，测试能真的跑「取 IP → 比对 → 更新」整条链路。
IPV4_SOURCES = [u.strip() for u in os.environ.get(
    "NFTW_IPV4_SOURCES",
    "https://ipv4.icanhazip.com,https://api.ipify.org").split(",") if u.strip()]


def _fetch_public_ipv4():
    """取本机公网 IPv4；取不到返回 None。

    调用方必须据此**跳过本轮**，不能拿配置里的旧值去覆盖阿里云 ——
    那会把阿里云上正确的地址改回过期地址。
    """
    import ipaddress
    import urllib.request
    for url in IPV4_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
            with urllib.request.urlopen(req, timeout=8) as r:
                val = r.read().decode('utf-8', 'replace').strip()
            if isinstance(ipaddress.ip_address(val), ipaddress.IPv4Address):
                return val
        except Exception:
            continue
    return None


def _ddns_notify_webhook(domain, rr, rtype, new_ip, old_ip, action):
    """DDNS 更新成功后发一条 Webhook 通知。

    通知是附加功能：没配开关、没配地址、发送失败都只记日志，
    **绝不影响 DDNS 主流程的返回值**。
    """
    try:
        knock_notify.notify_ddns_updated(
            domain, rr, rtype, new_ip=new_ip, old_ip=old_ip,
            action=action, config=load_config())
    except Exception as e:
        print(f'[WARN] DDNS Webhook 通知失败（不影响 DDNS）: {type(e).__name__}: {e}', flush=True)


def _aliyun_ddns_update(config, rr, rtype, value, record_id=None):
    """通过阿里云 API 更新单条 DNS 记录（原地更新，RecordId 不变）

    原来这里是「删除 + 添加」：控制台上每次都看到记录被删掉又重建，
    记录 ID 每轮都变；而且删除成功、添加失败时记录就没了（域名直接解析不到）。
    现在改成 UpdateDomainRecord 原地改值 —— 值没变就一个写接口都不调。

    record_id: 配置里存的那条记录的精确 ID（面板从阿里云读到后回填）。
    给了就用它**精确定位** —— 靠 (RR, Type, Line) 猜会改到用户没配的那条。
    """
    domain = config['domain']
    ak_id = config['access_key_id']
    ak_secret = config['access_key_secret']
    region = config.get('region_id', 'cn-hangzhou')

    # 查询现有记录。PageSize 拉满，避免目标记录落在首屏之外。
    result = _aliyun_api("DescribeDomainRecords", ak_id, ak_secret, region, {
        "DomainName": domain,
        "RRKeyWord": rr,
        "Type": rtype,
        "PageSize": 500,
    })
    dd = result.get('DomainRecords', {}) or {}
    records = dd.get('Record', []) or []
    # ⚠ PageSize 上限是 500。目标记录若落在第 501 条之后，
    #   「没查到」会被误当成「记录不存在」⇒ 去 Add ⇒ **凭空多出一条重复记录**
    #   ⇒ 解析变成两条轮询 —— 正是这次修复要消灭的现象。
    #   ⇒ 宁可报错让用户看见，也不要猜。
    #   ⚠ TotalCount 是响应的**顶层**字段（与 DomainRecords 平级），
    #     不是 DomainRecords 里的 —— 读错层级会让这道判据永远不生效。
    total = int(result.get('TotalCount') or 0)
    if total > len(records):
        raise ValueError(
            f"阿里云共 {total} 条记录但只取到 {len(records)} 条（分页截断），"
            f"目标记录可能不在本页，已中止本轮以免重复新增：{rr}.{rtype}")
    matched = _ddns_match_records(records, rr, rtype)

    # ⚠ 配置里存了精确的 record_id ⇒ 优先用它定位，
    #   免得在多线路场景下改到用户没配的那条（例如指向 NAS 的电信线路）。
    rid = str(record_id or '').strip()
    if rid:
        by_id = [r for r in matched if str(r.get('RecordId')) == rid]
        if by_id:
            matched = by_id

    if not matched:
        # 记录不存在才新增
        _aliyun_api("AddDomainRecord", ak_id, ak_secret, region, {
            "DomainName": domain,
            "RR": rr,
            "Type": rtype,
            "Value": value,
        })
        _ddns_notify_webhook(domain, rr, rtype, value, '', 'add')
        return {"success": True, "message": f"记录 {rr}.{rtype} 不存在，已新增为 {value}"}

    norm_value = _ddns_norm_value(value)
    target = _ddns_pick_target(matched)
    if _ddns_norm_value(target.get('Value')) == norm_value:
        return {"success": True, "message": "IP 未变化，无需更新"}

    # 原地更新：RecordId 不变，控制台上看到的是同一条记录改了值。
    #
    # ⚠️ 这里不再走「删除 + 新增」的老路 —— 那条路一旦删除成功、
    # 新增失败，用户的域名就解析不到了。RecordId 缺失时**直接报错**，
    # 绝不退回到删+增（那正是当初引入删+增想绕开的问题）。
    record_id = target.get('RecordId')
    if not record_id:
        raise ValueError(f"阿里云返回的记录缺少 RecordId，无法原地更新：{rr}.{rtype}")
    params = {
        "RecordId": str(record_id),
        "RR": rr,
        "Type": rtype,
        "Value": value,
    }
    # ⚠ TTL / Line 必须**沿用原记录的值**（阿里云官方文档）：
    #     TTL 非必填，「默认为 600 秒」⇒ 不传就把用户设的 TTL 改回 600；
    #     Line 非必填，「默认为 default」⇒ 不传有把「电信」等线路的记录
    #     搬到 default 的风险（那正是这次要消灭的现象）。
    if target.get('TTL'):
        params["TTL"] = str(target.get('TTL'))
    if target.get('Line'):
        params["Line"] = str(target.get('Line'))
    _aliyun_api("UpdateDomainRecord", ak_id, ak_secret, region, params)
    _ddns_notify_webhook(domain, rr, rtype, value, target.get('Value', ''), 'update')
    message = f"记录 {rr}.{rtype} 已更新为 {value}（记录 ID 不变）"
    if len(matched) > 1:
        message += (f"；同 RR+Type 有 {len(matched)} 条记录，"
                    f"只更新了 {target.get('Line', 'default')} 线路那条")
    return {"success": True, "message": message}


@app.route('/api/aliyun-ddns/status', methods=['GET'])
def aliyun_ddns_status():
    """检查阿里云 DDNS 配置状态"""
    config = _load_aliyun_ddns_config()
    response = {
        "success": True,
        "cli_installed": True,  # 不再依赖 aliyun-cli
        "cli_configured": config is not None and bool(config.get('access_key_id')),
        "config_exists": config is not None,
    }

    if config:
        safe = dict(config)
        safe['access_key_secret'] = _aliyun_mask_secret(safe.get('access_key_secret', ''))
        response['config'] = safe
        response["records"] = config.get("records", [])

    return jsonify(response)


@app.route('/api/aliyun-ddns/setup', methods=['POST'])
def aliyun_ddns_setup():
    """配置阿里云 AccessKey"""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    access_key_id = data.get('access_key_id', '').strip()
    access_key_secret = data.get('access_key_secret', '').strip()
    region_id = data.get('region_id', 'cn-hangzhou').strip()
    domain = data.get('domain', '').strip()

    if not access_key_id or not access_key_secret:
        return jsonify({"success": False, "message": "access_key_id 和 access_key_secret 不能为空"}), 400

    # 验证 AK 是否有效（尝试查询域名列表）
    try:
        _aliyun_api("DescribeDomains", access_key_id, access_key_secret, region_id)
    except Exception as e:
        return jsonify({"success": False, "message": f"AccessKey 验证失败: {str(e)}"}), 400

    # 保存到配置文件（合并已有配置）
    existing = _load_aliyun_ddns_config() or {}
    existing['access_key_id'] = access_key_id
    existing['access_key_secret'] = access_key_secret
    existing['region_id'] = region_id
    if domain:
        existing['domain'] = domain
    _save_aliyun_ddns_config(existing)

    return jsonify({"success": True, "message": "AccessKey 配置完成"})


@app.route('/api/aliyun-ddns/records', methods=['GET'])
def aliyun_ddns_records():
    """获取阿里云 DNS 记录列表"""
    config = _load_aliyun_ddns_config()
    if not config or not config.get('domain'):
        return jsonify({"success": False, "message": "请先配置域名（保存配置时设置 domain 字段）"}), 400

    domain = config['domain']

    try:
        output = _aliyun_api("DescribeDomainRecords",
                             config['access_key_id'], config['access_key_secret'],
                             config.get('region_id', 'cn-hangzhou'),
                             # ⚠ 必须显式给 PageSize：阿里云**默认只回前 20 条**。
                             #   记录多的时候后面那些根本取不到 ⇒ 面板上看不全，
                             #   而随后的保存会用这份残缺的列表覆盖本地配置。
                             {"DomainName": domain, "PageSize": 500})

        records = []
        for r in output.get('DomainRecords', {}).get('Record', []):
            records.append({
                'record_id': r.get('RecordId', ''),
                'rr': r.get('RR', ''),
                'type': r.get('Type', ''),
                'value': r.get('Value', ''),
            })

        # 合并本地配置（启用状态、IPv6 来源等）
        # 同时支持 record_id 和 rr+type 两种匹配方式
        local_records_map = {}
        for lr in config.get('records', []):
            key = lr.get('record_id', '') or f"{lr.get('rr','')}:{lr.get('type','')}"
            local_records_map[key] = lr

        for r in records:
            key1 = r.get('record_id', '')
            key2 = f"{r.get('rr','')}:{r.get('type','')}"
            local = local_records_map.get(key1) or local_records_map.get(key2) or {}
            r['enabled'] = local.get('enabled', False)
            r['ipv6_source'] = local.get('ipv6_source', '')

        # 本地配置里的记录（前端要靠它保留 enabled / ipv6_source）
        #
        # ⚠ 原来这个接口**不返回** localRecords，而前端写的是
        #   `this.aliyun.localRecords = data.localRecords || []`
        #   ⇒ 每点一次「获取记录」就把本地配置清空 ⇒ 随后的保存把
        #   enabled / ipv6_source 全丢掉 ⇒ 用户配的记录全变成未启用，
        #   自动更新静默不生效。
        # ⇒ 这里把本地配置里的记录**原样**带回去（含阿里云上已经没有的那些）。
        local_records = []
        for lr in config.get('records', []):
            local_records.append({
                'record_id': lr.get('record_id', '') or lr.get('RecordId', ''),
                'rr': lr.get('rr', '') or lr.get('RR', ''),
                'type': lr.get('type', '') or lr.get('Type', ''),
                'value': lr.get('value', '') or lr.get('Value', ''),
                'enabled': bool(lr.get('enabled', False)),
                'ipv6_source': lr.get('ipv6_source', ''),
            })

        # 返回配置（掩码）
        safe_config = dict(config)
        safe_config['access_key_secret'] = _aliyun_mask_secret(safe_config.get('access_key_secret', ''))

        return jsonify({
            "success": True,
            "records": records,
            "localRecords": local_records,
            "config": safe_config,
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


@app.route('/api/aliyun-ddns/save', methods=['POST'])
def aliyun_ddns_save():
    """保存阿里云 DDNS 配置"""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    # 合并已有配置，避免前端只发 records 时覆盖凭证
    existing = _load_aliyun_ddns_config() or {}
    existing.update(data)
    # AAAA 记录 ipv6_source 为空时默认设为 router（路由器本机 IPv6）
    # 因为前端下拉默认选中第一项但实际值为空，@change 不会触发
    for rec in existing.get('records', []):
        if (rec.get('type') or rec.get('Type', '')) == 'AAAA' and not rec.get('ipv6_source'):
            rec['ipv6_source'] = 'router'
    # 统一大小写键，阿里云 API 返回 Type/RR/Value/RecordId，生成脚本使用小写
    for rec in existing.get('records', []):
        for big, small in [('Type','type'), ('RR','rr'), ('Value','value'), ('RecordId','record_id')]:
            if rec.get(big) and not rec.get(small):
                rec[small] = rec[big]
    # 如果 access_key_secret 是掩码值则保留原值
    #
    # ⚠️ 原来这里是 `if old: existing[...] = old.get(...)` ——
    # 取不到原值时**掩码本身就被当成新口令存进去了**（"ab****ef" 变成了
    # AccessKey secret），而接口回的是「配置已保存」。
    # 用户以为存好了，DDNS 从此再也没更新过；阿里云那边报的是
    # 「签名错误」，完全指不到「你存进去的是个掩码」。
    #
    # 现在取不到原值就**拒绝保存**，不落盘。
    if '****' in str(existing.get('access_key_secret', '')):
        old = _load_aliyun_ddns_config() or {}
        old_secret = str(old.get('access_key_secret', '') or '')
        if not old_secret:
            print('[ERROR] AccessKey Secret 是掩码但读不到原值，已拒绝保存'
                  '（否则会把掩码当成口令存进去）', flush=True)
            return jsonify({
                "success": False,
                "code": "ALIYUN_SECRET_UNRESOLVED",
                "message": ("读不到原有的 AccessKey Secret，无法把掩码值还原成真实口令，"
                            "已拒绝保存（否则掩码会被当成口令存进去，阿里云会一直报签名错误）。"
                            "请直接填写完整的 AccessKey Secret 后再保存。"),
            }), 400
        existing['access_key_secret'] = old_secret

    try:
        _save_aliyun_ddns_config(existing)
    except OSError as e:
        # 写不进去就是写不进去 —— 必须报错，不能假装保存成功。
        # 详情记日志，不把 str(e) 回显给请求方（可能带路径/口令片段）。
        print(f'[ERROR] 阿里云 DDNS 配置落盘失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({
            "success": False,
            "message": "阿里云 DDNS 配置保存失败（无法写入配置文件），详情请查看面板日志",
        }), 500

    # 生成自动更新脚本
    #
    # ⚠ 生成失败**不能**让整个保存失败：配置已经落盘了，再说「保存失败」
    #   会让人以为配置没存上、反复重存（还可能覆盖掉别的字段）。
    #
    # ⚠ 但也**不能**假装成功 —— 自动更新没生效这件事必须说出来，
    #   否则用户以为 DDNS 已经在跑，实际 cron 跑的是旧脚本。
    #   ⇒ 记日志 + 接口明确回报「配置已保存，但脚本生成失败」。
    script_ok = True
    script_error = ""
    try:
        _generate_ddns_update_script()
    except Exception as e:
        script_ok = False
        script_error = f"{type(e).__name__}: {e}"
        print(f'[ERROR] 阿里云 DDNS 自动更新脚本生成失败: {script_error}', flush=True)

    # 管理 cron 条目（失败要如实告知，否则自动更新静默不生效）
    cron_ok, cron_msg = _manage_ddns_cron(existing)
    if not cron_ok:
        return jsonify({"success": False,
                        "message": f"配置已保存，但自动更新 cron 配置失败：{cron_msg}"}), 500

    if not script_ok:
        return jsonify({
            "success": False,
            "code": "ALIYUN_SCRIPT_GENERATE_FAILED",
            "message": ("配置已保存，但自动更新脚本生成失败，自动更新暂时不会生效"
                        "（配置本身没问题）。请查看面板日志里的具体原因，"
                        "或在设备上执行 "
                        "/opt/nftables-web-v2/backend/regen_ddns_script.py 重新生成。"),
        }), 500

    return jsonify({"success": True, "message": "配置已保存"})


@app.route('/api/aliyun-ddns/test', methods=['POST'])
def aliyun_ddns_test():
    """测试单条 DNS 记录更新"""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    rr = data.get('rr', '')
    rtype = data.get('type', '')
    ipv6_source = data.get('ipv6_source', '')
    value = data.get('value', '').strip()
    # 配置里那条记录的精确 ID —— 给了就用它定位，
    # 免得多线路场景下改到用户没配的那条（与 cron 脚本同一条规则）。
    record_id = str(data.get('record_id') or data.get('RecordId') or '').strip()

    # 如果选择了 IPv6 来源且未手动输入值，从文件读取实际 IP
    if ipv6_source and not value:
        source_map = {"router": "0"}
        for i in range(1, 10):
            source_map[f"rule_{i}"] = str(i)
        idx = source_map.get(ipv6_source)
        if idx is not None:
            try:
                with open(_ddns_relay_path(idx)) as f:
                    value = f.read().strip()
            except (IOError, OSError):
                # ⚠ 读不到 ⇒ **没有权威值**。
                #   面板侧在这里就拒写（400），与 cron 脚本的行为一致 ——
                #   cron 侧原来会回退到配置里的旧值并写回阿里云，
                #   那是「把过期地址写回去且不会自愈」，2026-11-11 已修掉。
                pass

    # A 记录不传值时，自己去取**当前**公网 IPv4。
    #
    # ⚠️ 原来前端给测试按钮传的是阿里云上**现存的旧值**
    # （app.js 里 `value: rec.Value || rec.value`）⇒ 后端一比必然相等
    # ⇒ 永远返回「IP 未变化，无需更新」。
    # 也就是说：这个按钮结构上**不可能**测出自动更新到底通不通，
    # 点一百次也是绿的。现在改成与设备上的 cron 脚本同一条取值路径。
    if not value and rtype.upper() == "A":
        value = _fetch_public_ipv4() or ""
        if not value:
            return jsonify({
                "success": False,
                "message": "取不到本机公网 IPv4，无法测试 A 记录（设备需要能出网）",
            }), 400

    # CNAME / TXT：没有值可用时，去阿里云查这条记录**现在的值**。
    #
    # ⚠ 2026-11-11 修（这是本轮自己引入的回归）：
    #   前端原来对**所有**类型都传 `value: ''`，而这里只在 A 时取公网 IP、
    #   AAAA 读中转文件 —— CNAME/TXT 两条路都取不到值 ⇒
    #   落到 `if not all([rr, rtype, value])` ⇒ **恒 400**
    #   「rr, type, value 都不能为空」⇒ 测试按钮对 CNAME/TXT 完全不可用。
    #
    # 这一段是**后端兜底**：前端已经改成传阿里云现值，
    # 但 app.js 是带缓存的静态文件（浏览器可能还在用旧版）⇒
    # 后端自己也能取到值 ⇒ 两边都不依赖对方。
    #
    # 取到的是**现值** ⇒ 与阿里云上的值相同 ⇒ 归一化后判为「没变」⇒ 不写，
    # 但 Describe 接口照样调了 ⇒ 凭据/权限/网络都验证到了（这正是测试的目的）。
    if not value and rtype.upper() in ("CNAME", "TXT"):
        try:
            cfg = _load_aliyun_ddns_config() or {}
            if cfg.get('domain'):
                result = _aliyun_api("DescribeDomainRecords",
                                     cfg['access_key_id'],
                                     cfg['access_key_secret'],
                                     cfg.get('region_id', 'cn-hangzhou'),
                                     {"DomainName": cfg['domain'],
                                      "RRKeyWord": rr, "Type": rtype,
                                      "PageSize": 500})
                for r in (result.get('DomainRecords', {}) or {}).get('Record', []) or []:
                    # 有 record_id 就精确匹配；没有就按 (RR, Type) 找第一条
                    if record_id and str(r.get('RecordId', '')) != record_id:
                        continue
                    if str(r.get('RR', '')).lower() != str(rr or '').lower():
                        continue
                    if str(r.get('Type', '')).upper() != rtype.upper():
                        continue
                    value = str(r.get('Value', '') or '').strip()
                    break
        except Exception:
            # 取不到就取不到 —— 下面会按「值为空」如实回 400，不假装成功
            pass

    if not all([rr, rtype, value]):
        return jsonify({"success": False, "message": "rr, type, value 都不能为空" + ("（IPv6 来源文件不存在或为空）" if ipv6_source and not value else "")}), 400

    config = _load_aliyun_ddns_config()
    if not config or not config.get('domain'):
        return jsonify({"success": False, "message": "请先配置域名"}), 400

    try:
        result = _aliyun_ddns_update(config, rr, rtype, value, record_id=record_id)
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════
# 系统日志：logread + 认证审计 → 合并成一条时间线
# ══════════════════════════════════════════════════════════════════════

# 认证服务落盘的审计日志。路径写死，不接受请求参数 —— 见 _read_audit_events。
AUTH_AUDIT_LOG = os.environ.get(
    "AUTH_AUDIT_LOG", "/var/log/nftables-web-auth.log")

# logread 输出： Tue Oct  6 18:52:41 2026 daemon.err dropbear[615]: Bad password ...
#
# 三处刻意的宽松，都是为了「宁可解析得糙，也不要静默丢行」——日志页一旦
# 悄悄少给几行，用户就没法信它了：
#   · 星期几和年份都是可选的。OpenWrt 的 logread 会输出星期，但 busybox
#     syslogd -L 落到文件里的就不一定有，不能把格式差异当成格式错误。
#   · facility 用 [\w.-]+ 贪婪匹配，再回溯找最后一个点。贪婪只在单个
#     token 内生效（字符类不含空白），所以 "my.app-name_v2.info" 能正确
#     拆成 facility=my.app-name_v2 / level=info，而 "daemon.err" 不会
#     被后面的消息内容带偏。
#   · 程序名和 pid 整段可选："kernel.crit " 这种没有 "prog:" 结构的
#     也能收下，而不是整行丢掉。
# journalctl 默认输出：Dec 14 09:14:00 hostname kernel: message
#
# 与 logread 的格式不同（没有 facility.level，也没有年份），所以单独解析。
# 解析不出时间戳的行**照样显示**（时间用当前时间）—— 日志页一旦悄悄
# 少给几行，用户就没法信它了。
_JOURNAL_RE = re.compile(
    r"^(?:(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+)?"
    r"(?:(?P<host>[A-Za-z0-9_.\-]+)\s+)?"
    r"(?P<ident>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)

_SYSLOG_RE = re.compile(
    r"^(?:(?P<wday>\w{3})\s+)?(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})(?:\s+(?P<year>\d{4}))?\s+"
    r"(?P<fac>[\w.-]+)\.(?P<lvl>[\w-]+)(?:\[\d+\])?\s+"
    r"(?:(?P<prog>\S+?)(?:\[(?P<pid>\d+)\])?:\s?)?(?P<msg>.*)$"
)

_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
           "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

# 级别序，数字小的更严重。前端排序/筛选和导出都用它。
LOG_LEVEL_ORDER = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "error": 3,
                   "warn": 4, "warning": 4, "notice": 5, "info": 6, "debug": 7}

AUTH_SOURCE = "nftables-web-auth"

# 认证事件 → 日志级别。
# 刻意不含 verify_denied / token_refreshed：前者每个未认证请求都会触发，
# 后者每半个 TTL 一次。它们留在 JSONL 审计里，不进 syslog，
# 否则远程转发会被刷屏（转发配置见 /api/logd/config）。
AUTH_EVENT_LEVEL = {
    "login_ok": "info",
    "logout": "info",
    "login_fail": "warn",
    "lockout": "err",
}
AUTH_EVENT_TEXT = {
    "login_ok": "登录成功",
    "login_fail": "登录失败",
    "logout": "登出",
    "lockout": "来源被锁定",
}


def _mem_total_kb():
    """物理内存总量（KB）。给日志页算 log_size 占用比例用，读不到就返回 0。"""
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1])
    except (IOError, OSError, ValueError, IndexError):
        pass
    return 0


def _log_size_kb():
    """logd 内存环形缓冲上限（/etc/config/system 的 log_size，单位 KB）。

    logd 在启动时按这个值分配缓冲，运行中改配置不重启服务是不生效的 ——
    这是 /api/logd/config 保存时必须重启 log 的原因。
    返回 0 表示未设置，用 logd 自身默认值（OpenWrt 为 128KB）。
    """
    try:
        r = subprocess.run(["uci", "-q", "get", "system.@system[0].log_size"],
                           capture_output=True, text=True, timeout=10)
        return int(r.stdout.strip())
    except (ValueError, OSError, subprocess.SubprocessError):
        return 0


def _iso_from_syslog(m, now_year):
    """syslog 时间头 → (ISO 字符串, epoch)。解析不出来返回 (None, 0)。"""
    mon = _MONTHS.get(m.group("mon").lower())
    if not mon:
        return None, 0
    year = int(m.group("year")) if m.group("year") else now_year
    try:
        h, mi, sec = (int(x) for x in m.group("hms").split(":"))
        dt = datetime.datetime(year, mon, int(m.group("day")), h, mi, sec)
    except (ValueError, TypeError):
        return None, 0
    return dt.isoformat(timespec="seconds"), int(dt.timestamp())


def _journal_entry(line, now_year):
    """一行 journalctl 输出 → 日志条目（云服务器路径）。"""
    m = _JOURNAL_RE.match(line)
    now = datetime.datetime.now()
    ts, epoch = now.isoformat(timespec="seconds"), int(now.timestamp())
    if m and m.group("mon"):
        mon = _MONTHS.get(m.group("mon").lower())
        if mon:
            try:
                h, mi, sec = (int(x) for x in m.group("hms").split(":"))
                dt = datetime.datetime(now_year, mon, int(m.group("day")), h, mi, sec)
            except (ValueError, TypeError):
                dt = None
            if dt is not None:
                ts, epoch = dt.isoformat(timespec="seconds"), int(dt.timestamp())
    ident = (m.group("ident") if m else "") or "kernel"
    msg = (m.group("msg") if m else "") or line
    return {
        "ts": ts,
        "epoch": epoch,
        "level": "info",
        "source": ident,
        "kind": "journal",
        "facility": "kernel",
        "pid": (m.group("pid") if m else "") or "",
        "message": msg,
    }


def _read_audit_events(limit=2000):
    """读认证服务的 JSONL 审计日志，转成统一日志条目。

    路径**写死**：这里读的是 root 起的文件，路径一旦可由请求控制，
    就等于给了面板一个任意读文件的洞。
    单行坏掉就跳过：auth_gateway 的 audit() 被刻意写成「任何失败都不影响
    认证」，所以它的日志天生可能有半截行，不能因为一行坏就整个失败。
    """
    out = []
    try:
        with open(AUTH_AUDIT_LOG, "r", errors="replace") as f:
            raw_lines = f.readlines()
    except (IOError, OSError):
        return out          # 文件不存在 = 认证服务没写过 = 正常情况

    for line in (raw_lines[-limit:] if limit else raw_lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue

        event = str(rec.get("event") or "")[:64]
        level = AUTH_EVENT_LEVEL.get(event, "info")
        ts_raw = str(rec.get("ts") or "")
        try:
            dt = datetime.datetime.fromisoformat(ts_raw)
            ts, epoch = dt.isoformat(timespec="seconds"), int(dt.timestamp())
        except ValueError:
            ts, epoch = ts_raw, 0

        ip = str(rec.get("ip") or "")[:64]
        user = str(rec.get("user") or "")[:64]
        # 消息列给人读，结构化字段单独留给前端做徽章
        msg = AUTH_EVENT_TEXT.get(event, event)
        if user:
            msg += f"  user={user}"
        if ip:
            msg += f"  ip={ip}"

        out.append({
            "ts": ts,
            "epoch": epoch,
            "level": level,
            "source": AUTH_SOURCE,
            "kind": "auth",
            "facility": "auth",
            "pid": "",
            "message": msg,
            "event": event,
            "ip": ip,
            "user": user,
            "device": str(rec.get("device") or "")[:64],
            "fp": str(rec.get("fp") or "")[:64],
            "ua": str(rec.get("ua") or "")[:200],
            "uri": str(rec.get("uri") or "")[:200],
            "reason": str(rec.get("reason") or "")[:120],
        })
    return out


def _finish_logs_response(raw, entries, sources, unparsed, syslog_count, lines):
    """日志时间线的公共收尾：并入认证审计 → 排序 → 算水位 → 组装响应。

    logread 与 journalctl 两条路径共用这一段（拆出来是为了让 OpenWrt
    那条路径的源码保持原样，见 get_system_logs 里的说明）。
    """
    for e in _read_audit_events():
        entries.append(e)
        sources[AUTH_SOURCE] = sources.get(AUTH_SOURCE, 0) + 1

    entries.sort(key=lambda e: e["epoch"], reverse=True)
    entries = entries[:lines]

    # 水位：真实上限是字节不是行数，实测 ≈86 字节/行，
    # 所以「还能装多少行」只能按当前平均行长估算，不能当成准数。
    size_kb = _log_size_kb()
    total_bytes = len(raw.encode("utf-8", "replace"))
    total_lines = raw.count("\n")
    cap_bytes = size_kb * 1024
    avg_bytes = (total_bytes / total_lines) if total_lines else 0
    est_lines = int(cap_bytes / avg_bytes) if (cap_bytes and avg_bytes) else 0

    sources = dict(sorted(sources.items(), key=lambda x: x[1], reverse=True))

    return jsonify({
        "success": True,
        "total": len(entries),
        "logs": entries,
        "sources": sources,
        "buffer": {
            "log_size_kb": size_kb,
            "used_bytes": total_bytes,
            "total_lines": total_lines,
            "used_pct": round(total_bytes / cap_bytes * 100, 1) if cap_bytes else 0,
            "est_capacity_lines": est_lines,
            "avg_bytes_per_line": round(avg_bytes, 1) if avg_bytes else 0,
            "mem_total_kb": _mem_total_kb(),
        },
        "auth_merged": len(entries) - syslog_count if syslog_count else 0,
        "unparsed": unparsed,
    })


def _journal_logs_response(lines):
    """云服务器的系统日志：journalctl -k + 认证审计。

    journalctl 的输出格式与 logread 不同（没有 facility.level，也没有年份），
    所以单独解析，见 _journal_entry。
    """
    raw, err = platform_mode.read_kernel_logs_journalctl(limit=lines)
    if err:
        return jsonify({"success": False, "message": err}), 500
    now_year = datetime.datetime.now().year
    entries = []
    sources = {}
    for line in raw.split("\n"):
        if not line.strip():
            continue
        entry = _journal_entry(line, now_year)
        entries.append(entry)
        sources[entry["source"]] = sources.get(entry["source"], 0) + 1
    return _finish_logs_response(raw, entries, sources, 0, len(entries), lines)


@app.route("/api/system/logs", methods=["GET"])
def get_system_logs():
    """系统日志 = logread 全量 + 认证审计，合并成一条按时间倒序的时间线。

    2026-10-06 在 .224 上实测后改版，原来那版有三个说不通的地方：
    1. 固定 `logread -l 5000`，但 log_size 默认才 128KB，环形缓冲写满后
       logread 实际只返回 1582 行，UI 却照样显示「共 N 条」，让人误以为是全量。
       现在把水位、已用字节、容量估算一起返回，前端顶部画出来。
    2. 只读 logread，认证服务的 /var/log/nftables-web-auth.log
       （login_ok / login_fail / logout，带设备指纹）面板一条都看不到 ——
       数据一直在采，只是没有出口。
    3. 时间戳直接透传 syslog 文本（"Tue Oct  6 18:52:41 2026"），
       排序和筛选都别扭。现在统一成 ISO。
    """
    try:
        lines = request.args.get("lines", 20000, type=int)
        lines = min(max(lines, 1), 20000)

        # 取全量而不是 logread -l N：水位要按整个缓冲区算，
        # 而 logread -l N 在缓冲写满时返回的就是全部，再 slice 一次是白费。
        # ⚠️ errors="replace" 不是可选项（P1-44）
        #
        # logread 把内核环形缓冲区**原样**吐出来，里面混着任何字节 ——
        # 被截断的 UTF-8 序列、二进制内核日志、第三方程序塞进来的裸字节。
        # text=True 默认用 locale 编码 + **严格解码**：只要缓冲区里有一个
        # 解不开的字节，subprocess.run 就抛 UnicodeDecodeError。
        #
        # 而这个异常被下面那个 `except Exception` 一把接住 → 整个
        # /api/system/logs 返回 500 ⇒ **整个日志页打不开**。
        # 也就是说：一条乱码日志就能让运维看不到任何日志。
        #
        # 正确做法：解码时用 replace 把非法字节换成 U+FFFD。
        # 解析不出来的行本来就已经计入 unparsed 单独返回，不会静默少行。
        # ── 云服务器分支：内核日志在 journald 里 ─────────────────────
        #
        # 这里**提前返回**：下面那段 logread 代码保持原样不动 —— 改动它
        #（哪怕只是挪一层缩进）会让 tests/mutation_check_concurrency_consistency.py
        # 里 P1-44 那条变异的锚点失配 ⇒ 那条变异被「跳过」而不是被捕获，
        # 守门形同虚设（见 tests/test_mutation_anchors.py 的说明）。
        if platform_mode.is_linux_server(load_config()):
            return _journal_logs_response(lines)

        result = subprocess.run(
            ["logread"], capture_output=True, text=True,
            errors="replace", timeout=20
        )
        if result.returncode != 0:
            return jsonify({
                "success": False,
                "message": result.stderr.strip() or "logread 执行失败"
            }), 500

        raw = result.stdout
        now_year = datetime.datetime.now().year
        entries = []
        sources = {}
        unparsed = 0

        for line in raw.split("\n"):
            if not line.strip():
                continue
            m = _SYSLOG_RE.match(line)
            ts, epoch = _iso_from_syslog(m, now_year) if m else (None, 0)
            if not ts:
                # 解析不了的照样计数返回。悄悄少几行，日志页就没法被信任了。
                unparsed += 1
                continue
            prog = (m.group("prog") or "—").strip()
            entries.append({
                "ts": ts,
                "epoch": epoch,
                "level": m.group("lvl").lower(),
                "source": prog,
                "kind": "syslog",
                "facility": m.group("fac"),
                "pid": m.group("pid") or "",
                "message": m.group("msg"),
            })
            sources[prog] = sources.get(prog, 0) + 1

        syslog_count = len(entries)
        return _finish_logs_response(raw, entries, sources, unparsed,
                                     syslog_count, lines)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500



# ── logd 远程日志转发配置 ──────────────────────────────────────────────
import re

@app.route("/api/logd/config", methods=["GET"])
def get_logd_config():
    """读取当前 logd 远程日志转发配置 + 环形缓冲上限"""
    try:
        result = subprocess.run(
            ["uci", "show", "system"], capture_output=True, text=True, timeout=10
        )
        output = result.stdout
        config = {"success": True, "log_ip": "", "log_port": "", "log_proto": "",
                  "log_size": _log_size_kb()}
        for key, field in [
            ("system.@system[0].log_ip", "log_ip"),
            ("system.@system[0].log_port", "log_port"),
            ("system.@system[0].log_proto", "log_proto"),
        ]:
            m = re.search(rf"^{re.escape(key)}='(.*)'", output, re.MULTILINE)
            if m:
                config[field] = m.group(1)
        return jsonify(config)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# log_size 是 logd 的内存环形缓冲，单位 KB。范围按 OpenWrt 实际能给的范围给：
# 下限 16（太小几乎记不住东西），上限 8192（再大对家用路由器就是自杀）。
LOG_SIZE_MIN_KB = 16
LOG_SIZE_MAX_KB = 8192


@app.route("/api/logd/config", methods=["POST"])
def set_logd_config():
    """保存并应用 logd 配置（远程转发 + 环形缓冲大小）

    ⚠ log_size 只在 logd 启动时读取，改了必须重启 /etc/init.d/log 才生效，
    而 **重启会清空内存里的环形缓冲**（.224 实测 1580 行 → 1 行）。
    所以下面只要真的改了任何配置就重启，并如实告诉前端「缓冲已清空」，
    让 UI 能提示用户 —— 否则用户保存完回头看日志全没了却不知道是谁干的。
    """
    try:
        data = request.get_json(force=True)
        log_ip = data.get("log_ip", "").strip()
        log_port = data.get("log_port", "").strip()
        log_proto = data.get("log_proto", "").strip()

        # log_size 可选：前端不传就不动它，避免只改转发时误清缓冲
        raw_size = data.get("log_size", None)
        new_size = None
        if raw_size is not None and str(raw_size).strip() != "":
            try:
                new_size = int(str(raw_size).strip())
            except ValueError:
                return jsonify({"success": False,
                                "message": "log_size 必须是整数（KB）"}), 400
            if not (LOG_SIZE_MIN_KB <= new_size <= LOG_SIZE_MAX_KB):
                return jsonify({"success": False, "message":
                                f"log_size 需在 {LOG_SIZE_MIN_KB}–{LOG_SIZE_MAX_KB} KB 之间"}), 400

        # 如果 log_ip 为空，则删除转发配置
        fwd_changed = False
        if not log_ip:
            for key in [
                "system.@system[0].log_ip",
                "system.@system[0].log_port",
                "system.@system[0].log_proto",
            ]:
                r = subprocess.run(
                    ["uci", "get", key], capture_output=True, text=True, timeout=10
                )
                if r.returncode == 0 and r.stdout.strip():
                    fwd_changed = True
                subprocess.run(
                    ["uci", "delete", key], capture_output=True, text=True, timeout=10
                )
        else:
            # 验证 log_ip：简单 IP 格式
            ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
            if not re.match(ip_pattern, log_ip):
                return jsonify({"success": False, "message": "log_ip 格式无效"}), 400
            parts = log_ip.split(".")
            if any(not (0 <= int(p) <= 255) for p in parts):
                return jsonify({"success": False, "message": "log_ip 格式无效"}), 400

            # 验证 log_port：1-65535
            if log_port:
                if not log_port.isdigit() or not (1 <= int(log_port) <= 65535):
                    return jsonify({"success": False, "message": "log_port 必须是 1-65535 的数字"}), 400

            # 验证 log_proto
            if log_proto and log_proto not in ("tcp", "udp"):
                return jsonify({"success": False, "message": "log_proto 只允许 tcp 或 udp"}), 400

            for key, val in [
                ("system.@system[0].log_ip", log_ip),
                ("system.@system[0].log_port", log_port),
                ("system.@system[0].log_proto", log_proto),
            ]:
                r = subprocess.run(
                    ["uci", "-q", "get", key], capture_output=True, text=True, timeout=10
                )
                if not (r.returncode == 0 and r.stdout.strip() == val):
                    fwd_changed = True
                _uci_set(key, val)

        size_changed = False
        if new_size is not None:
            cur = _log_size_kb()
            if cur != new_size:
                _uci_set("system.@system[0].log_size", new_size)
                size_changed = True

        subprocess.run(["uci", "commit", "system"], timeout=10)

        restarted = False
        if fwd_changed or size_changed:
            subprocess.run(["/etc/init.d/log", "restart"], timeout=15)
            restarted = True

        msgs = []
        if size_changed:
            msgs.append(f"log_size 已改为 {new_size}KB")
        if fwd_changed:
            msgs.append("转发配置已保存" if log_ip else "转发配置已清除")
        if restarted:
            msgs.append("log 服务已重启（内存中的历史日志已清空）")
        if not msgs:
            msgs.append("配置未变化，未重启 log 服务")

        return jsonify({
            "success": True,
            "message": "；".join(msgs),
            "restarted": restarted,
            "buffer_cleared": restarted,
            "log_size": new_size if new_size is not None else _log_size_kb(),
        })
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 500


# === 黑白名单管理 API ===

VALID_SET_NAMES = {"allowed4", "allowed6", "blacklist4", "blacklist6"}

# 名单成员落盘路径。规则集以 `flush ruleset` 开头、每次应用都会整体重建，
# 只存在于内核 set 里的成员会被静默清空 —— 必须落盘并在生成时回填。
LISTS_PATH = os.environ.get(
    "NFTABLES_WEB_LISTS_PATH", "/etc/nftables/nftables-web-lists.json")
LISTS_LOCK_PATH = LISTS_PATH + '.lock'
# 锁降级告警只打一次，见 _lists_file_lock
_LISTS_LOCK_WARNED = False


@contextlib.contextmanager
def _lists_file_lock():
    """名单读-改-写的跨进程/跨线程排他锁（与 save_config 的 .lock 同一套做法）。

    锁失败（文件系统不支持 flock、目录不可写等）时退化为无锁继续 —— 名单只是
    便捷数据，不值得因为拿不到锁就把「加一个 IP」这种小操作整个拒掉。但每次都打
    警告会把日志刷爆，所以只打第一次：之后仍在无锁运行（唯一 tmp 路径保证不会写坏
    文件，丢的那一层只是并发时的更新丢失），状态没变就不必反复说。
    """
    global _LISTS_LOCK_WARNED
    lock_fd = None
    try:
        os.makedirs(os.path.dirname(LISTS_LOCK_PATH), exist_ok=True)
        # ⚠️ os.open 不带 mode 时按 umask 建文件（默认 0644）——
        #    锁文件同样不该对所有本地用户可读。
        lock_fd = os.open(LISTS_LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
        os.chmod(LISTS_LOCK_PATH, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
    except Exception as e:   # noqa: BLE001
        if not _LISTS_LOCK_WARNED:
            _LISTS_LOCK_WARNED = True
            print(f'[WARNING] 名单加锁失败（{type(e).__name__}: {e}），本次起无锁执行', flush=True)
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            lock_fd = None
    try:
        yield
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


class ListsUnavailableError(RuntimeError):
    """名单文件读不到（损坏 / 权限 / IO 错误）。

    为什么读路径要分「宽松」和「严格」两种（P1-43）
    ------------------------------------------------
    读名单有两个完全不同的用途：

      · **展示 / 生成规则**（build_rules、名单页读列表）
        这里宽松一点是对的：一次坏文件不该让整个规则预览不可用，
        读不到就当空，至少页面还能打开。

      · **读-改-写**（_mutate_lists）
        这里宽松就是**数据丢失**：读失败返回空结构 → 接着 save_lists
        把这份「空」当成真实状态写回去 → 磁盘上原有的白/黑名单被整体抹掉，
        而接口报的是成功。用户看到的是「名单被清空了」，
        实际上是文件读不出来。

    所以读-改-写那条路径必须用严格模式：**拿不到就报错**，
    让调用方知道「没写成」，而不是把「没读到」固化成「名单是空的」。
    """


def load_lists(strict=False):
    """读取落盘名单成员。

    返回 {set_name: [ip, ...]}。

    strict=False（默认，展示/生成规则用）：文件不存在/损坏时返回空结构并告警，
    不能让一次坏文件把整个名单读取路径搞崩（否则名单管理页整个不可用）。

    strict=True（读-改-写用）：文件存在但**读不出来/解析不了**时抛
    ListsUnavailableError —— 宁可报错，也不能让调用方把「读不到」
    当成「确实是空的」再写回磁盘。
    """
    empty = {n: [] for n in sorted(VALID_SET_NAMES)}
    if not os.path.exists(LISTS_PATH):
        return empty
    try:
        with open(LISTS_PATH, 'r') as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        if strict:
            raise ListsUnavailableError(f'名单文件读取失败: {e}')
        print(f'[WARN] 名单文件读取失败（本次按空名单处理）: {e}', flush=True)
        return empty
    if not isinstance(data, dict):
        if strict:
            raise ListsUnavailableError(
                f'名单文件格式非法（顶层不是对象）: {type(data).__name__}')
        print(f'[WARN] 名单文件格式非法（本次按空名单处理）: {type(data).__name__}', flush=True)
        return empty
    out = dict(empty)
    for name in empty:
        items = data.get(name)
        if not isinstance(items, list):
            continue
        # ⚠️ 每个元素都要校验是不是合法 IP（P2-15 / P2-29）。
        #
        # 这里原来只 strip 不校验 ⇒ 名单文件里塞一个
        #     1.2.3.4, }; delete table inet fw4; #
        # 就会在「生成规则集」时**原样**进 nftables 的 set 元素列表。
        #
        # 这就是「二次注入」：写入路径校验过一次（那是第一道），
        # 但名单文件是可以被手工改坏的，而读-改-写路径会把它**原样写回去**
        # —— 第二道没人管。
        #
        # 顺带按 set 名字定版本：allowed4/blacklist4 只收 IPv4，
        # allowed6/blacklist6 只收 IPv6。放错版本的元素会让 nft 拒绝加载
        # 整个 set（类型不匹配），比丢一个元素严重得多。
        ver = 6 if name.endswith('6') else 4
        good = []
        for x in items:
            ip = str(x).strip()
            if not ip:
                continue
            if not _valid_ip(ip, ver):
                print(f'[WARN] 名单 {name} 里有非法元素，已丢弃: {ip!r}', flush=True)
                continue
            good.append(ip)
        out[name] = good
    return out


def save_lists(data):
    """原子写回名单文件（与 save_config 同样用临时文件 + replace）

    临时文件名必须每次唯一：白/黑名单的「全部清空」是前端 Promise.all **并发**发
    allowed4 与 allowed6 两个请求，两个 save_lists 若共用一个固定 tmp 路径 ——
      · 先后 open 同一个 tmp，先 replace 的把 tmp 挪走，后一个 os.replace 直接
        FileNotFoundError → 用户看到「清空失败」，实测真机 2/2 稳定复现；
      · 更糟的是两个 fd 交错写进同一个文件，产出「一份完整 JSON + 一段尾巴」的
        残缺文件，load_lists 解析失败后按**空名单**处理 —— 白名单/黑名单被整体
        静默清空，下次「应用规则」再把这个空状态写进内核。
    并发丢失更新（两个请求各自读到旧快照、后写的把先写的覆盖回去）由 _mutate_lists
    里的 flock 解决，两者缺一不可。

    ⚠️ **整份文件回写**的坑（P1-43）
    ------------------------------
    这份文件是「四个集合放在一起」的一个 JSON，所以任何一次写入都是整份覆盖。
    只要调用方只给了其中一个集合，另外三个就会被写成空 —— 一次「加一个黑名单」
    把整份白名单清空，而且是静默的。

    现在：**data 里没出现的集合一律保留磁盘上的原值**，而不是当成空。
    「全部清空」是显式把四个 key 都传成空列表的，不受影响。
    """
    os.makedirs(os.path.dirname(LISTS_PATH), exist_ok=True)
    # 没给到的集合 → 保留磁盘上的原值（整份回写不能变成「顺手清空别人」）
    current = load_lists()
    payload = {}
    for n in sorted(VALID_SET_NAMES):
        items = data.get(n) if (isinstance(data, dict) and n in data) else current.get(n)
        payload[n] = sorted({str(x).strip() for x in (items or []) if str(x).strip()})
    tmp = f'{LISTS_PATH}.tmp.{os.getpid()}.{threading.get_ident()}'
    try:
        # 名单里是白/黑名单 IP。落盘那一刻就是 0600 ——
        # 旧写法由 umask 决定（默认 0644 = 所有本地用户可读）。
        _ensure_file_mode(tmp, 0o600)
        with open(tmp, 'w') as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, LISTS_PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _mutate_lists(set_name, add=(), remove=(), clear=False):
    """改名单并落盘。返回更新后的 {set_name: [...]}。

    调用方必须先确认内核 nft 操作成功再调这里 —— 顺序不能反：
    先落盘再改内核，内核失败就会造成「磁盘说有、内核没有」。

    整个读-改-写必须持排他锁：调用方是并发到达的（一次「全部清空」= 两个请求），
    不加锁时两个请求都读到旧快照，后写的会把先写的覆盖回去。

    ⚠️ 读文件用**严格模式**（P1-43）：读失败抛异常而不是返回空结构。
    否则「读不到」会被当成「名单是空的」再写回磁盘 —— 一次瞬时 IO 错误
    就把整份白/黑名单抹掉，而接口报成功。
    """
    with _lists_file_lock():
        data = load_lists(strict=True)
        cur = list(data.get(set_name, []))
        if clear:
            cur = []
        for ip in remove:
            cur = [x for x in cur if x != ip]
        for ip in add:
            if ip not in cur:
                cur.append(ip)
        data[set_name] = cur
        save_lists(data)
        # 名单元素必须**同时**落进规则集文件（P1-42），否则重启即丢。
        # 失败只记日志不抛：内核里的元素已经是生效的，
        # 这里补的是「重启后还在」这件事，不该把已经成功的操作报成失败。
        try:
            _persist_list_elements_to_ruleset(data)
        except Exception as e:
            print(f'[WARN] 名单元素同步进规则集文件失败（重启后可能丢失）: '
                  f'{type(e).__name__}: {e}', flush=True)
    return data


# 规则集里需要同步名单元素的四个 set
_LIST_SET_NAMES = ('allowed4', 'allowed6', 'blacklist4', 'blacklist6')


def _format_list_elements(elements, want6):
    """把名单元素格式化成一行的 nft elements 内容，逐个过 IP 校验。

    返回 (合法元素列表, 被丢弃的条数)。丢弃的元素**不写进规则集** ——
    这个文件会被 nft -f 直接执行，脏数据等于往防火墙里塞指令。

    ⚠️ 这里**不能**只靠 `ipaddress.ip_address()` 的解析结果（2026-11-08 补，
    对账残留 C2 的第三个口子）：

      Python 3.9+ 的 `ipaddress` **认** IPv6 的 scope-id ——
      `IPv6Address('fe80::1%br-lan')` 解析成功，
      ⇒ 上面那个 `except ValueError` 根本不会触发 ⇒ 脏元素被原样写进
      `elements = { ... }` 行 ⇒ **nft 加载失败**。

      nft 1.1.7 实测（隔离 netns，`nft -c -f`）：
        elements = { fe80::1%eth0 }        ⇒ syntax error, unexpected junk
        ip6 saddr fe80::1%eth0 accept     ⇒ syntax error, unexpected junk
      ⇒ 连**合法**的 scope-id nft 都不认 ⇒ 带 scope-id 的元素会让**整份**
        规则集文件加载失败 ⇒ 开机加载与「应用规则」双双失效。

    为什么这里必须单独判：这个函数读的是 **lists.json**，
    而 lists.json 不只由面板写入（root 手工编辑、老版本留下的文件都会进来）。
    面板自己写进去的路径（list_add）已经被 `_detect_ip_version` 拦住，
    但**这道闸是最后一道** ⇒ 名单文件里的脏值绝不能进规则集。

    为什么判**非法**而不是剥掉 scope-id：名单按地址匹配，
    带 scope-id 没有任何匹配意义；而剥掉等于替用户改填的值。
    """
    out, dropped = [], 0
    for elem in (elements or []):
        text = str(elem).strip()
        if not text:
            continue
        # 元素可能是 'IP' 或 'IP timeout Ns'（元素级 timeout）两种形态，
        # 校验只针对 IP 部分 —— timeout 子句由 split_list_elem 负责把关。
        ip, _clause = split_list_elem(text)
        if not ip:
            dropped += 1
            continue
        if '%' in text:    # IPv6 scope-id 后缀 ⇒ nft 不认，丢弃
            dropped += 1
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            dropped += 1
            continue
        if (addr.version == 6) != want6:
            dropped += 1
            continue
        out.append(text)
    return out, dropped


def _apply_list_timeouts(list_elements, ttls):
    """把 config 里的元素级 timeout 套到白名单元素上。

    返回**新的** dict（不改传入的对象）—— 传入的是 load_lists() 的结果，
    别处还要拿它统计「白名单有多少条」，带上 " timeout 600s" 后缀会让那些
    统计把整串当成一个 IP。

    为什么名单文件里不直接存 timeout：lists.json 的格式**不变** ⇒ 老设备
    升级零风险、不用做数据迁移。元素级 timeout 单独存在 config 的
    whitelist_ttls 里（见 _set_list_timeout），渲染前才把两者合成
    'IP timeout Ns' 这个中间形态交给渲染层（见 template_engine.split_list_elem）。

    ⚠ 只对白名单（allowed4/allowed6）生效：黑名单的 set 是 `flags dynamic`
    （**没有** timeout），带 timeout 的元素 nft 会拒收。
    """
    if not ttls or not isinstance(ttls, dict):
        return list_elements
    out = {}
    for name, items in (list_elements or {}).items():
        if not name.startswith('allowed'):
            out[name] = list(items or [])
            continue
        new_items = []
        for raw in items or []:
            ip = str(raw).strip()
            ttl = ttls.get(ip)
            if (isinstance(ttl, int) and not isinstance(ttl, bool)
                    and 0 < ttl <= LIST_ELEM_MAX_TIMEOUT):
                new_items.append(f'{ip} timeout {ttl}s')
            else:
                new_items.append(ip)
        out[name] = new_items
    return out


def _set_list_timeout(ip, ttl=None):
    """维护名单元素的元素级 timeout（存在 config 的 whitelist_ttls 里）。

    ttl=None ⇒ 删掉该 IP 的时效记录（回到 set 的默认 timeout，即敲门那套）。

    为什么单独存一份：见 _apply_list_timeouts 的说明（名单文件格式不变）。
    """
    config = load_config()
    ttls = config.get('whitelist_ttls')
    if not isinstance(ttls, dict):
        ttls = {}
    if ttl is None:
        ttls.pop(ip, None)
    else:
        ttls[ip] = int(ttl)
    config['whitelist_ttls'] = ttls
    save_config(config)
    return ttls


def _clear_list_timeouts(ips):
    """清掉一批 IP 的元素级 timeout（名单被清空时用）。

    不清会怎样：名单已经空了，config 里却还留着这些 IP 的时效 ——
    用户下次把同一个 IP 加回来（不带 timeout）却带着一条陈旧的时效，
    生效的时长与用户填的不一致。
    """
    ips = list(ips or [])
    if not ips:
        return
    config = load_config()
    ttls = config.get('whitelist_ttls')
    if not isinstance(ttls, dict) or not ttls:
        return
    changed = False
    for ip in ips:
        if ip in ttls:
            del ttls[ip]
            changed = True
    if not changed:
        return
    config['whitelist_ttls'] = ttls
    save_config(config)


def _replace_set_elements(text, set_name, elements):
    """把规则集文本里某个 set 的 elements 行换成给定元素。

    只动 elements 这一行，set 块里的其它内容（type/flags/timeout）原样保留 ——
    不能整份重新生成规则集，那会把「配置改了但还没应用」的变更提前写进磁盘，
    重启后那些变更会自己生效，是另一种「看起来成功其实状态不对」。

    返回 (新文本, 是否找到了这个 set 块)。
    """
    m = re.search(r'(?m)^([ \t]*)set\s+' + re.escape(set_name) + r'\s*\{', text)
    if not m:
        return text, False
    indent = m.group(1)
    body_start = m.end()
    close = re.search(r'(?m)^' + re.escape(indent) + r'\}', text[body_start:])
    if not close:
        return text, False
    body_end = body_start + close.start()
    block = text[body_start:body_end]
    # 去掉已有的 elements 行（可能有也可能没有）
    new_block = re.sub(r'(?m)^[ \t]*elements\s*=.*\n?', '', block)
    elems, dropped = _format_list_elements(elements, want6=set_name.endswith('6'))
    if dropped:
        print(f'[WARN] 名单 {set_name} 有 {dropped} 个非法元素未写入规则集', flush=True)
    if elems:
        line = f'{indent}    elements = {{ ' + ', '.join(elems) + ' }\n'
        new_block = new_block.rstrip('\n') + '\n' + line
    else:
        new_block = new_block.rstrip('\n') + '\n'
    return text[:body_start] + new_block + text[body_end:], True


def _persist_list_elements_to_ruleset(lists):
    """把名单元素同步进**已落盘的规则集文件**（P1-42）。

    为什么必须做
    ------------
    名单元素有两个去处：

      · 内核 nft set  —— 由 nft add/delete element 增量维护；
      · 规则集文件    —— **只有点「应用规则」时才会被重写**。

    而设备重启时加载的是**规则集文件**（init 脚本 nft -f 规则集），
    不是内核内存。所以：加了个黑名单 → 内核里有了 → 但规则集文件里没有
    → 下次重启，这个黑名单**静默消失**。用户以为还封着，实际已经放行。
    这正是「名单元素从未持久化进规则集文件」的病根。

    为什么不是整份重新生成规则集
    ----------------------------
    整份重生成（build_rules）会把「配置改了但还没点应用」的变更提前写进磁盘，
    重启后这些变更会自己生效 —— 用户没点「应用」，规则却变了。
    所以这里**只改四个名单 set 的 elements 行**，其余字节一律不动。
    """
    if not os.path.exists(RULES_PATH):
        # 规则集从来没落过盘（还没应用过规则）→ 没有可同步的对象
        return False
    try:
        with open(RULES_PATH, 'r', errors='replace') as f:
            text = f.read()
    except OSError as e:
        raise RuntimeError(f'规则集文件读取失败: {e}')

    new_text = text
    found = False
    # 元素级 timeout 同样要落进规则集文件：设备重启加载的是**规则集文件**
    # 而不是内核内存 ⇒ 不写进去的话，10 分钟的时效重启后就退回敲门那套了。
    timed = _apply_list_timeouts(lists, load_config().get('whitelist_ttls') or {})
    for name in _LIST_SET_NAMES:
        new_text, ok = _replace_set_elements(new_text, name,
                                             (timed or {}).get(name) or [])
        found = found or ok
    if not found:
        return False
    if new_text == text:
        return True

    # 原子写：tmp + os.replace。规则集是开机要 nft -f 的文件，
    # 写一半被断电 ⇒ 开机直接起不来防火墙。
    tmp = RULES_PATH + '.tmp.lists'
    _ensure_file_mode(tmp, 0o600)
    try:
        with open(tmp, 'w') as f:
            f.write(new_text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, RULES_PATH)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return True

# 历史/预设容量上限
LIST_HISTORY_MAX = 100
# IP 预设条数上限（P2-24）
#
# 为什么要有上限：预置名单是用户自己往上加的，原来没有任何限制。
# 而读接口要为每条预设查一次内核 set ⇒ 条数越多，spawn 的 nft 子进程越多
# ⇒ 一个普通 GET 就能把设备 CPU 拖垮。现在读接口已经改成「每个 set 查一次」
# （与条数无关），但**写入**仍然要设上限：配置是无界的 JSON，
# 几百 MB 的预设列表光是读回来就够面板喝一壶。
PRESET_MAX = 500


def _list_type_from_set(set_name):
    """从 set_name 推出 list_type: 'whitelist' | 'blacklist'"""
    if set_name.startswith("allowed"):
        return "whitelist"
    if set_name.startswith("blacklist"):
        return "blacklist"
    return "unknown"


def _detect_ip_version(ip):
    """返回 4 / 6，非法返回 None（标准库 ipaddress，无外部依赖）

    ⚠️ IPv6 的 scope-id（`fe80::1%br-lan`）在这里也必须判非法 ——
    这个函数是**名单添加**路径自己的校验入口，不走 `_valid_ip`，
    而 Python 3.9+ 的 ipaddress 认 scope-id ⇒ 宽松判定会放行，
    于是带 scope-id 的地址被写进 lists.json（配置被写脏），
    真正写 nft set 时才被内核拒（那时已经晚了）。

    理由与 `_valid_ip` 相同：scope-id 是链路本地地址的接口标识，
    名单按地址匹配，带它没有意义；而 nft 不认 ⇒ 写进规则集是非法语法。
    """
    try:
        import ipaddress
        s = str(ip).strip()
        if '%' in s:      # IPv6 scope-id 后缀 ⇒ 判非法
            return None
        if '/' in s:  # CIDR 不允许加入 set
            return None
        try:
            ipaddress.IPv4Address(s)
            return 4
        except (ipaddress.AddressValueError, ValueError):
            pass
        try:
            ipaddress.IPv6Address(s)
            return 6
        except (ipaddress.AddressValueError, ValueError):
            pass
    except Exception:
        pass
    return None


def _record_list_history(action, ip, list_type, label='', preset_id=''):
    """记录名单操作历史。list_type: 'whitelist' / 'blacklist'，action: 'add'/'delete'/'flush'"""
    # ⚠️ 整段在写锁内（2026-11-21 核实补）：
    # 原来这里是 load_config() → 改 → save_config() 三步分开 ——
    # 两个并发名单操作会各自读到同一份旧配置、各自加一条历史、各自写，
    # 后写的把先写的那条历史**整条覆盖掉**（而两边都报成功）。
    # 名单操作是高频动作，并发窗口比配置保存宽得多；
    # 丢的还不只是历史，同时被覆盖的还有别人刚改的配置字段。
    def _mutate(config):
        history = config.setdefault('list_history', [])
        entry = {
            'id': 'h_' + uuid.uuid4().hex[:12],
            'ts': datetime.datetime.now().isoformat(),
            'action': action,
            'ip': ip,
            'type': list_type,
            'label': label,
            'preset_id': preset_id,
        }
        history.insert(0, entry)  # 最新的在前
        config['list_history'] = history[:LIST_HISTORY_MAX]
        return config

    update_config(_mutate)


def _next_preset_id(presets):
    used = {p.get('id', '') for p in presets}
    for i in range(1, 99999):
        cid = f"p_{i:04d}"
        if cid not in used:
            return cid
    return "p_" + uuid.uuid4().hex[:8]


def _nft_set_members(set_name):
    """一次 nft 查询取回某个 set 的全部成员，返回 set[str]。

    为什么必须是「一次查询取全部」
    ----------------------------
    原来每条 IP 预设都单独跑一次 `nft list set`（`_check_ip_in_set`）。
    预置名单是用户自己往上加的，条数**没有上限** ⇒ 一次
    `GET /api/lists/presets` 就能 spawn 上百个子进程，每个还带 5 秒
    timeout ⇒ 一个普通的 GET 请求就能把面板进程和设备 CPU 拖垮（P2-24）。

    现在按 set 分组：一个请求最多 4 次 nft 查询（allowed4/allowed6/
    blacklist4/blacklist6），与预设条数无关。
    """
    try:
        result = subprocess.run(
            ['nft', 'list', 'set', 'inet', 'fw4', set_name],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            return set()
        # 复用 _parse_nft_set_output 做精确匹配。
        # 原先用 `ip in stdout.split('elements',1)[-1]` 子串判断，
        # 会让 1.2.3.4 误匹配 11.2.3.45 / 1.2.3.400，
        # 且 'elements' 不存在时 [-1] 取整段输出导致必然误判。
        return set(_parse_nft_set_output(result.stdout).keys())
    except Exception:
        return set()


def _preset_set_name(ip, list_type):
    """预设 IP 落在哪个 set 里。IP 非法时返回 None。"""
    ver = _detect_ip_version(ip)
    if ver is None:
        return None
    return ('allowed' if list_type == 'whitelist' else 'blacklist') + (
        '6' if ver == 6 else '4')


def _check_ip_in_set(ip, list_type):
    """实时查询 IP 是否在对应 set 中。返回 bool（找不到 set 时返回 False）"""
    set_name = _preset_set_name(ip, list_type)
    if not set_name:
        return False
    return ip in _nft_set_members(set_name)


def _presets_active_map(presets):
    """一次算完所有预设的 is_active，返回 {下标: bool}。

    与预设条数无关：最多 4 次 nft 查询（每个 set 一次）。
    """
    grouped = {}
    for idx, p in enumerate(presets):
        if not isinstance(p, dict):
            continue
        ip = p.get('ip', '')
        set_name = _preset_set_name(ip, p.get('type', 'whitelist'))
        if set_name:
            grouped.setdefault(set_name, []).append((idx, ip))
    out = {}
    for set_name, items in grouped.items():
        members = _nft_set_members(set_name)
        for idx, ip in items:
            out[idx] = ip in members
    return out


def _parse_nft_set_output(output):
    """从 nft list set 输出中提取 IP 地址及过期时间，返回 {ip: expires_str|None}"""
    result = {}
    for m in re.finditer(r'elements = \{([^}]+)\}', output):
        block = m.group(1)
        for entry in block.split(','):
            entry = entry.strip()
            if not entry:
                continue
            parts = entry.split()
            ip = parts[0]
            if not ip:
                continue
            # 查找 "expires <value>"
            expires = None
            for i, p in enumerate(parts):
                if p == "expires" and i + 1 < len(parts):
                    expires = parts[i + 1]
                    break
            result[ip] = expires
    return result


def _nft_missing(action):
    """nft 二进制不存在时的统一响应（503 + code='NFT_UNAVAILABLE'）。

    为什么单独一个 code
    -------------------
    「nft 不存在」和「规则集读不到」是**两回事**：

      · 前者是**环境固有**的 —— Docker 测试环境刻意不装 nft（规则集是
        policy drop 且只认 br-lan/eth1，容器里接口叫 eth0，两条都不匹配，
        流量会落到链尾的 limit rate 2/minute burst 5 packets drop，
        发 5 个包容器就把自己锁死了），每次读都是这个结果，完全无害；
      · 后者是**真故障** —— nft 在，但 set 读不出来。

    混在一起报，前端只能弹一条红色的通用错误 —— 用户会以为面板坏了，
    而实际上只是这台机器没有防火墙可读。所以给一个可识别的 code，
    让前端把「环境固有」显示成说明，把「真故障」显示成报错。

    action 传中文动词（'读取' / '修改'），拼进句子给用户看。
    """
    return jsonify({
        "success": False,
        "code": "NFT_UNAVAILABLE",
        "message": f"当前环境没有 nft 命令，无法{action}防火墙规则集",
        "hint": "这台机器没有安装 nft 命令，本次操作不会生效。",
    }), 503


class NftSetReadError(RuntimeError):
    """读内核 set 失败。

    为什么读失败必须**报错**而不是返回空集合（P2-25）
    --------------------------------------------------
    原来白/黑名单读接口是这么写的：

        "allowed4": _parse_nft_set_output(result4.stdout) if result4.returncode == 0 else {}

    nft 读失败（set 不存在、规则集被重建中、nft 卡住）时返回的是
    **{} —— 空字典**，外层照样 `success: True`。

    对用户来说这跟「名单真的空了」**完全一样**：他看到白名单一个 IP 都没有，
    于是重新敲一遍、重新授权一遍。而实际上名单好好地在内核里躺着，
    面板只是没读出来。更糟的是很多操作是「读不到就当空」起步的 ——
    一次误判就可能把整份名单覆盖掉。

    「拿不到」和「确实是空的」必须能被调用方区分开，这就是本异常存在的理由。
    """


def _nft_read_set(set_name, timeout=10):
    """读一个内核 set 的成员。**读失败抛 NftSetReadError**，绝不返回空集合。

    返回 {ip: expires_str|None}。
    """
    result = subprocess.run(['nft', 'list', 'set', 'inet', 'fw4', set_name],
                             capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        # 注意：**不把 nft 的原始输出回显给请求方**（可能含路径/内部细节），
        # 只把「哪个 set 读失败」这个事实带出去。
        raise NftSetReadError(f'nft list set {set_name} 失败')
    return _parse_nft_set_output(result.stdout)


def _lists_read_error_response(e, action='读取'):
    """名单读失败的统一应答：明确告诉调用方「拿不到」，而不是谎称「空的」。

    ⚠️ 不回显 str(e)：异常原文可能带 nft 的原始输出/内部路径。
    这里只回显**我们自己构造**的短描述（set 名 + 动作）。
    """
    return jsonify({
        "success": False,
        "code": "NFT_SET_READ_FAILED",
        "message": f"{action}防火墙名单失败：{e}。内核规则集读取不到，"
                   f"无法确认当前名单内容，请检查 nft 服务与规则集状态后重试。",
    }), 500


@app.route('/api/lists/whitelist', methods=['GET'])
def get_whitelist():
    """读取白名单 (allowed4 + allowed6)

    ⚠️ 任何一个 set 读失败就**整个接口报错**（P2-25）。
    原来是把读失败的 set 悄悄换成 {} 再 success: True ——
    用户看到的「白名单是空的」和「面板没读出来」长得一模一样，
    于是反复重新授权，而真正的原因（nft 读不到）从来没被说出来过。
    """
    try:
        allowed4 = _nft_read_set('allowed4')
        allowed6 = _nft_read_set('allowed6')
        return jsonify({
            "success": True,
            "allowed4": allowed4,
            "allowed6": allowed6,
        })
    except FileNotFoundError:
        return _nft_missing('读取')
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "code": "NFT_SET_READ_FAILED",
                        "message": "读取防火墙名单超时，无法确认当前名单内容。"}), 500
    except NftSetReadError as e:
        return _lists_read_error_response(e, '读取白名单')
    except Exception:
        return jsonify({"success": False, "code": "NFT_SET_READ_FAILED",
                        "message": "读取防火墙名单失败，无法确认当前名单内容。"}), 500


@app.route('/api/lists/blacklist', methods=['GET'])
def get_blacklist():
    """读取黑名单 (blacklist4 + blacklist6)

    与 get_whitelist 同一口径：**读失败即报错**，绝不报成功 + 空列表（P2-25）。
    """
    try:
        blacklist4 = _nft_read_set('blacklist4')
        blacklist6 = _nft_read_set('blacklist6')
        return jsonify({
            "success": True,
            "blacklist4": blacklist4,
            "blacklist6": blacklist6,
        })
    except FileNotFoundError:
        return _nft_missing('读取')
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "code": "NFT_SET_READ_FAILED",
                        "message": "读取防火墙名单超时，无法确认当前名单内容。"}), 500
    except NftSetReadError as e:
        return _lists_read_error_response(e, '读取黑名单')
    except Exception:
        return jsonify({"success": False, "code": "NFT_SET_READ_FAILED",
                        "message": "读取防火墙名单失败，无法确认当前名单内容。"}), 500


def _nft_set_write(args, timeout=10):
    """对内核 set 做一次写操作，**持有 _FW_APPLY_LOCK**。

    为什么名单的增量操作必须持锁：`_FW_APPLY_LOCK` 当初引入就是为了防
    「增量 nft 操作与看门狗的 nft -f 交叉执行」，代码注释里写得很明白，
    但只有 `_apply_ruleset()` 和 `_recover_ruleset_if_unhealthy()` 两处真的拿了。
    名单的 add/delete/flush/apply 全在锁外裸跑 subprocess。

    交叉执行的两种坏结果，第二种更要命：

      ① add 落在 `nft -f` 的 `flush ruleset` 之后 → 内核元素被冲掉。
         而 `_mutate_lists()` 是在内核成功之后才落盘的，磁盘上记着这个 IP，
         内核里没有 —— 用户看到「已封禁」，实际已经放行。

      ② add 撞上重建中途、set 还不存在的窗口 → nft 报错，接口回 400，
         但那是几百毫秒的瞬时状态，不是用户能理解的失败原因。

    统一从这里走，避免以后再新增一个「忘了加锁」的名单操作。
    """
    with _FW_APPLY_LOCK:
        return subprocess.run(['nft'] + list(args), capture_output=True,
                              text=True, timeout=timeout)


@app.route('/api/lists/add', methods=['POST'])
def list_add():
    """添加 IP 到指定名单

    可选的 timeout（秒）：**只有白名单**支持元素级 timeout。
    不传 ⇒ 保持原行为（元素用 set 的默认 timeout，即敲门那套）。
    传了 ⇒ 内核元素、config 里的时效记录、规则集回填三处都带这个时效，
    「点应用规则」重建 set 之后仍然有效。
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"success": False, "message": "请求体必须是 JSON 对象"}), 400
    set_name = _req_str(data, 'set_name')
    ip = _req_str(data, 'ip')
    if not set_name or not ip:
        return jsonify({"success": False, "message": "set_name 和 ip 不能为空"}), 400
    if set_name not in VALID_SET_NAMES:
        return jsonify({"success": False, "message": f"无效的 set_name，允许值: {', '.join(sorted(VALID_SET_NAMES))}"}), 400
    # 校验 IP 格式（标准库 ipaddress；防止协议层注入和数据合法性问题）
    if _detect_ip_version(ip) is None:
        return jsonify({"success": False, "message": f"无效的 IP 地址: {ip!r}（应为单个 IPv4/IPv6，不支持 CIDR）"}), 400

    # 元素级 timeout（秒）。0 = 不带（沿用 set 的默认 timeout）。
    timeout_s = 0
    raw_timeout = data.get('timeout')
    if raw_timeout is not None and str(raw_timeout).strip() != '':
        try:
            timeout_s = int(str(raw_timeout).strip())
        except (TypeError, ValueError):
            return jsonify({"success": False,
                            "message": f"timeout 非法: {raw_timeout!r}（只允许非负整数秒）"}), 400
        if timeout_s < 0 or timeout_s > LIST_ELEM_MAX_TIMEOUT:
            return jsonify({"success": False,
                            "message": f"timeout 超出范围: {timeout_s}"
                                       f"（0=用默认，最大 {LIST_ELEM_MAX_TIMEOUT} 秒）"}), 400
        # 黑名单的 set 是 `flags dynamic`（**没有** timeout 标志）⇒ 带 timeout
        # 的元素 nft 会拒收。提前拒掉，别让用户等到内核报错才看见原因。
        if timeout_s and not set_name.startswith('allowed'):
            return jsonify({"success": False,
                            "message": "黑名单不支持时效（黑名单 set 没有 timeout 标志）"}), 400

    # try 的范围**只包住 nft 那一次调用**：FileNotFoundError 只可能来自
    # "nft 二进制不存在"，而下面的 _mutate_lists / _record_list_history 写的是
    # 磁盘配置 —— 它们的 FileNotFoundError 意思是"配置目录没了"，
    # 混进 NFT_UNAVAILABLE 会把真故障说成环境固有。
    try:
        elem = ['{', ip]
        if timeout_s:
            # OpenWrt 自带 nft 不支持 'timeout <N> s' 的空格 + 单位写法，
            # 必须用 'timeout <N>s'（无空格、无单位后缀视为秒）
            elem += ['timeout', f'{timeout_s}s']
        elem.append('}')
        result = _nft_set_write(['add', 'element', 'inet', 'fw4', set_name] + elem)
    except FileNotFoundError:
        return _nft_missing('修改')
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "nft 命令执行超时"}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    if result.returncode != 0:
        return jsonify({"success": False, "message": f"添加失败: {result.stderr.strip() or result.stdout.strip()}"}), 400
    # 内核改成功之后再落盘。规则集以 flush ruleset 开头、每次应用都会重建，
    # 只存在内核里的成员会在重建后静默消失 —— 用户以为还封着，其实已放行。
    try:
        # 时效先记进 config，再落盘名单：_mutate_lists 会把名单元素同步进
        # **规则集文件**（设备重启加载的是那个文件，不是内核内存），
        # 时效晚一步写进去的话，重启后就退回敲门那套了。
        if timeout_s:
            _set_list_timeout(ip, timeout_s)
        _mutate_lists(set_name, add=[ip])
        _record_list_history('add', ip, _list_type_from_set(set_name))
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    return jsonify({"success": True, "message": f"已添加 {ip} 到 {set_name}"})


@app.route('/api/lists/delete', methods=['POST'])
def list_delete():
    """从指定名单删除 IP"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"success": False, "message": "请求体必须是 JSON 对象"}), 400
    set_name = _req_str(data, 'set_name')
    ip = _req_str(data, 'ip')
    if not set_name or not ip:
        return jsonify({"success": False, "message": "set_name 和 ip 不能为空"}), 400
    if set_name not in VALID_SET_NAMES:
        return jsonify({"success": False, "message": f"无效的 set_name，允许值: {', '.join(sorted(VALID_SET_NAMES))}"}), 400
    # 校验 IP 格式（与 list_add 保持一致，防止绕过前端校验）
    if _detect_ip_version(ip) is None:
        return jsonify({"success": False, "message": f"无效的 IP 地址: {ip!r}（应为单个 IPv4/IPv6，不支持 CIDR）"}), 400
    # try 的范围同 list_add：只包住 nft 那一次调用。
    try:
        result = _nft_set_write(['delete', 'element', 'inet', 'fw4', set_name, '{', ip, '}'])
    except FileNotFoundError:
        return _nft_missing('修改')
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "nft 命令执行超时"}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    if result.returncode != 0:
        return jsonify({"success": False, "message": f"删除失败: {result.stderr.strip() or result.stdout.strip()}"}), 400
    try:
        _mutate_lists(set_name, remove=[ip])
        _record_list_history('delete', ip, _list_type_from_set(set_name))
        # 时效字典里这条也要删：名单里已经没这个 IP 了，
        # 留着会让「再加一次同一个 IP」带上一条用户没填过的时效。
        _set_list_timeout(ip, None)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    return jsonify({"success": True, "message": f"已从 {set_name} 删除 {ip}"})


@app.route('/api/lists/flush', methods=['POST'])
def list_flush():
    """清空指定名单"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        return jsonify({"success": False, "message": "请求体必须是 JSON 对象"}), 400
    set_name = _req_str(data, 'set_name')
    if not set_name:
        return jsonify({"success": False, "message": "set_name 不能为空"}), 400
    if set_name not in VALID_SET_NAMES:
        return jsonify({"success": False, "message": f"无效的 set_name，允许值: {', '.join(sorted(VALID_SET_NAMES))}"}), 400
    # try 的范围同 list_add：只包住 nft 那一次调用。
    try:
        result = _nft_set_write(['flush', 'set', 'inet', 'fw4', set_name])
    except FileNotFoundError:
        return _nft_missing('修改')
    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "message": "nft 命令执行超时"}), 400
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    if result.returncode != 0:
        return jsonify({"success": False, "message": f"清空失败: {result.stderr.strip() or result.stdout.strip()}"}), 400
    try:
        # 先记下要清掉哪些 IP 的时效：名单清空之后就读不到了
        cleared = list(load_lists().get(set_name) or [])
        _mutate_lists(set_name, clear=True)
        _record_list_history('flush', '-', _list_type_from_set(set_name))
        # 时效字典里这些 IP 的条目也要清：名单已经空了，
        # 留着会让「再加一次同一个 IP」带上一条用户没填过的时效。
        _clear_list_timeouts(cleared)
    except Exception as e:
        return jsonify({"success": False, "message": str(e)}), 400
    return jsonify({"success": True, "message": f"已清空 {set_name}"})


# ======================= 网关访客 =======================
#
# 数据源是网关自己的 nginx access_log（网关开着时才有这个文件）。
# 为什么不另记一份：数据**已经在采**（见 _build_gateway_nginx_conf 的 log_format），
# 再记一份就是两个真相源，迟早对不上。

GATEWAY_ACCESS_LOG = os.environ.get(
    "GATEWAY_ACCESS_LOG", "/var/log/nginx/nftables-web-gateway.access.log")

# ── 访问日志封顶 ──────────────────────────────────────────────
#
# 为什么不能「挪到持久化路径」：设备实测 /var → /tmp 软链 ⇒ 日志现在落在
# tmpfs（492.9M，当时只用 468K）；而持久化分区 /overlay 只剩 **2.0M（97% 满）**
# ⇒ 日志挪过去会很快撑爆 overlay ⇒ 路由器文件系统转只读 ⇒ 配置写不进去。
# 而且访问日志是持续追加写，落 flash 还磨损 flash。
#
# 所以：**位置不动，给它封顶**。设备上没有 logrotate（OpenWrt 默认不带），
# 就自己写一个 cron 脚本：超过 20MB 就保留尾部 8MB 并原地截断。
LOG_TRUNCATE_MAX_BYTES = 20 * 1024 * 1024
LOG_TRUNCATE_KEEP_BYTES = 8 * 1024 * 1024
LOG_TRUNCATE_SCRIPT_PATH = os.environ.get(
    "NFTABLES_WEB_LOG_TRUNCATE_SCRIPT",
    "/opt/nftables-web/truncate-gateway-log.sh")
LOG_TRUNCATE_CRON_ENTRY = f'*/5 * * * * {LOG_TRUNCATE_SCRIPT_PATH}'
LOG_TRUNCATE_SCRIPT = f'''#!/bin/sh
# 网关访问日志封顶 —— 由 nftables-web 生成（要改内容请改面板源码）
#
# 三个参数都留了环境变量口子（括号里是默认值）：
#   GATEWAY_ACCESS_LOG        要封顶的日志文件
#   NFT_LOG_TRUNCATE_MAX      超过多少字节才动手
#   NFT_LOG_TRUNCATE_KEEP     动手时保留尾部多少字节
# 留口子有两个用处：运维临时换路径不用改面板；
# 测试能用小阈值跑**真实脚本**，不必造 20MB 文件。
LOG=${{GATEWAY_ACCESS_LOG:-{GATEWAY_ACCESS_LOG}}}
MAX=${{NFT_LOG_TRUNCATE_MAX:-{LOG_TRUNCATE_MAX_BYTES}}}
KEEP=${{NFT_LOG_TRUNCATE_KEEP:-{LOG_TRUNCATE_KEEP_BYTES}}}

[ -f "$LOG" ] || exit 0
size=$(wc -c < "$LOG" 2>/dev/null) || exit 0
case "$size" in
  ""|*[!0-9]*) exit 0 ;;
esac

# 保留量必须小于上限，否则「截断」完还是超标，下一轮又白跑一趟。
[ "$KEEP" -lt "$MAX" ] || KEEP=$((MAX / 2))

[ "$size" -gt "$MAX" ] || exit 0

# copytruncate：nginx 一直握着这个文件的 fd（O_APPEND），
# **不能**用 mv 换文件 —— 那样 nginx 继续往已被 unlink 的旧 inode 写，
# 新文件永远是空的。所以只能原地截断：先拷尾部，再截断，再追加回去。
#
# 为什么保留尾部而不是直接清空：面板的访客页读的就是这个文件的最近内容，
# 一清空页面就变成「没人来过」。
#
# `tail -n +2` 丢掉第一行：按字节切出来的第一行一定是**半行**（切点落在行中间），
# 留着它就是在日志里塞一条残行。访客页的解析器能扛住残行，但没必要造。
#
# 「|| exit 0」和下面的空文件检查都不能省：
# 拷贝失败（磁盘满、权限不对、临时文件建不出来）却接着往下走，
# 等于把访问日志**清空**—— 那比不封顶糟得多（访客页直接变成「没人来过」）。
tail -c "$KEEP" "$LOG" 2>/dev/null | tail -n +2 2>/dev/null > "$LOG.tmp" || exit 0
if [ ! -s "$LOG.tmp" ]; then rm -f "$LOG.tmp" 2>/dev/null; exit 0; fi
: > "$LOG"
cat "$LOG.tmp" >> "$LOG"
rm -f "$LOG.tmp"
exit 0
'''


def _ensure_log_truncate_cron():
    """静默确保访问日志封顶脚本与 crontab 已就绪（幂等）。

    与 _ensure_ipv6_cron / _ensure_cert_renew_cron 同一套套路：
    脚本由面板自己写，crontab 按「脚本路径」去重 ⇒ 反复调用不会堆出多条 cron。

    写失败只告警、不阻断 —— 日志没封顶不会让面板起不来，
    真要拦住启动，那用户就完全没法用面板去修这个问题了。
    """
    try:
        os.makedirs(os.path.dirname(LOG_TRUNCATE_SCRIPT_PATH), exist_ok=True)
        with open(LOG_TRUNCATE_SCRIPT_PATH, 'w') as f:
            f.write(LOG_TRUNCATE_SCRIPT)
        os.chmod(LOG_TRUNCATE_SCRIPT_PATH, 0o755)
    except OSError as e:
        print(f'[WARN] 访问日志封顶脚本写入失败: {e}', flush=True)
        return False
    ok, msg = _upsert_cron_for(LOG_TRUNCATE_SCRIPT_PATH, LOG_TRUNCATE_CRON_ENTRY)
    if not ok:
        print(f'[WARN] 访问日志封顶 cron 配置失败: {msg}', flush=True)
    return ok


# 一条访问日志的格式（由本模块生成 nginx 配置时定死）：
#   $time_iso8601 $remote_addr $request_method $status $body_bytes_sent rt=$request_time
#   host="..." uri="..." ua="..." ref="..." auth_user="..." auth_dev="..."
#
# 引号里的值可能为空、也可能含空格 ⇒ 用「引号内不含裸引号」的正则逐段取。
_GW_ACCESS_RE = re.compile(
    r'^(?P<ts>\S+)\s+(?P<ip>\S+)\s+(?P<method>\S+)\s+(?P<status>\d{3})\s+'
    r'(?P<bytes>\S+)\s+rt=(?P<rt>\S+)\s+'
    r'host="(?P<host>[^"]*)"\s+uri="(?P<uri>[^"]*)"\s+'
    r'ua="(?P<ua>[^"]*)"\s+ref="(?P<ref>[^"]*)"\s+'
    r'auth_user="(?P<auth_user>[^"]*)"\s+auth_dev="(?P<auth_dev>[^"]*)"\s*$'
)

# 访客列表的时间窗：默认 1 小时，最多 7 天；单次最多返回 500 个 IP。
VISITOR_WINDOW_DEFAULT_MIN = 60
VISITOR_WINDOW_MAX_MIN = 10080
VISITOR_MAX = 500

# 读访问日志时只取文件**尾部**这么多字节。
#
# 为什么不能整个读：网关的 access_log 落在 tmpfs 上（设备实测 /var → tmpfs，
# 492MB），而 OpenWrt 上**没有 logrotate** ⇒ 这份日志只增不减、不轮转。
# 整个文件读进来，早晚既是内存问题也是 IO 问题。
# 访客页只关心最近 window_seconds 内的记录 ⇒ 取尾部足够。
GATEWAY_LOG_TAIL_BYTES = 512 * 1024


def _read_gateway_visitors(window_seconds):
    """解析网关 nginx 访问日志，按 IP 聚合最近 window_seconds 秒内的访客。

    返回 [{ip, count, first_seen, last_seen, hosts, uris, statuses, ua, auth_dev}, ...]
    """
    cutoff = time.time() - window_seconds
    agg = {}
    try:
        size = os.path.getsize(GATEWAY_ACCESS_LOG)
        with open(GATEWAY_ACCESS_LOG, 'rb') as f:
            if size > GATEWAY_LOG_TAIL_BYTES:
                f.seek(size - GATEWAY_LOG_TAIL_BYTES)
                f.readline()      # 丢掉被截断的那半行（它一定不完整）
            raw = f.read()
    except (IOError, OSError):
        return []          # 文件不存在 = 网关没开过 = 正常情况
    for line in raw.decode('utf-8', 'replace').splitlines():
        m = _GW_ACCESS_RE.match(line.strip())
        if not m:
            continue
        rec = m.groupdict()
        try:
            epoch = datetime.datetime.fromisoformat(rec['ts']).timestamp()
        except ValueError:
            continue
        if epoch < cutoff:
            continue
        ip = rec['ip']
        # IP 必须真的是 IP。nginx 的 access_log 是**多个 worker 追加写**的，
        # 偶发会写出半截/串行的行 —— 真机实测见过 "192.168.100.gzl" 这种
        # 明显是字符交织的结果 ⇒ 正则照样能把它当 IP 收下 ⇒ 访客列表里
        # 会出现一条**根本不存在**的访客。这种行整行不可信，直接跳过。
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        item = agg.get(ip)
        if item is None:
            item = {'ip': ip, 'count': 0, 'first_seen': rec['ts'], 'last_seen': rec['ts'],
                    'hosts': [], 'uris': [], 'statuses': [], 'ua': '', 'auth_dev': ''}
            agg[ip] = item
        item['count'] += 1
        if rec['ts'] < item['first_seen']:
            item['first_seen'] = rec['ts']
        if rec['ts'] > item['last_seen']:
            item['last_seen'] = rec['ts']
        for src, dst in (('host', 'hosts'), ('uri', 'uris'), ('status', 'statuses')):
            val = rec[src]
            if val and val not in item[dst]:
                item[dst].append(val)
        if rec['ua']:
            item['ua'] = rec['ua']
        if rec['auth_dev']:
            item['auth_dev'] = rec['auth_dev']
    return sorted(agg.values(), key=lambda x: x['last_seen'], reverse=True)


@app.route('/api/gateway/visitors', methods=['GET'])
def get_gateway_visitors():
    """最近一段时间访问过网关端口的 IP 列表（按 IP 聚合）。

    数据源是网关自己的 nginx access_log —— 网关没开过时那个文件不存在，
    此时返回空列表（**不是错误**：网关没开，本来就没有访客）。
    """
    try:
        window_min = int(request.args.get('window', VISITOR_WINDOW_DEFAULT_MIN))
    except (TypeError, ValueError):
        window_min = VISITOR_WINDOW_DEFAULT_MIN
    window_min = max(1, min(window_min, VISITOR_WINDOW_MAX_MIN))

    visitors = _read_gateway_visitors(window_min * 60)

    # 每个访客当前的白名单状态：是否已在白名单、还剩多久。
    # 读失败不报错：白名单状态只是附赠信息，拿不到就不给，
    # 不能因为它把整个访客列表拖垮。
    wl = {}
    for name in ('allowed4', 'allowed6'):
        try:
            wl.update(_nft_read_set(name))
        except Exception:
            pass
    for v in visitors:
        # 用 `in` 而不是 `.get() is not None` 判存在：
        # _nft_read_set 对「在名单里但没有时效」的元素返回 None，
        # 那是**永久白名单**，不能当成「不在白名单」。
        v['whitelisted'] = v['ip'] in wl
        v['whitelist_expires'] = wl.get(v['ip'])

    cfg = load_config()
    try:
        mwt = int(cfg.get('manual_whitelist_timeout', 600))
    except (TypeError, ValueError):
        mwt = 600
    return jsonify({
        'success': True,
        'data': {
            'visitors': visitors[:VISITOR_MAX],
            'total': len(visitors),
            'window_minutes': window_min,
            'manual_whitelist_timeout': mwt,
        }
    })


# ======================= 名单历史 / IP 预设 =======================

@app.route('/api/lists/presets', methods=['GET'])
def list_get_presets():
    """列出所有 IP 预设（每个 preset 附带 is_active：当前是否在 set 里）"""
    config = load_config()
    presets = config.get('ip_presets', [])
    if not isinstance(presets, list):
        presets = []
    # 容量上限：配置被手工改坏时可能塞进来一堆，这里只返回前 N 条
    # （创建接口已经拦了，这里是第二道闸 —— 读取路径不该被数据量绑架）
    if len(presets) > PRESET_MAX:
        presets = presets[:PRESET_MAX]
    # 一次算完所有 is_active：每个 set 一次 nft 查询，与预设条数无关（P2-24）
    active = _presets_active_map(presets)
    enriched = []
    for idx, p in enumerate(presets):
        item = dict(p)
        item['is_active'] = bool(active.get(idx, False))
        enriched.append(item)
    return jsonify({'success': True, 'data': {'presets': enriched, 'total': len(enriched)}})


@app.route('/api/lists/presets', methods=['POST'])
def list_create_preset():
    """新建 IP 预设"""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}
    label = _req_str(data, 'label')
    ip = _req_str(data, 'ip')
    list_type = _req_str(data, 'type') or 'whitelist'
    auto_expire = bool(data.get('auto_expire', True))

    if not label or len(label) > 64:
        return jsonify({'success': False, 'message': '标签需 1-64 字符'}), 400
    if not ip or _detect_ip_version(ip) is None:
        return jsonify({'success': False, 'message': 'IP 地址格式错误'}), 400
    if list_type not in ('whitelist', 'blacklist'):
        return jsonify({'success': False, 'message': 'type 只能是 whitelist 或 blacklist'}), 400

    config = load_config()
    presets = config.setdefault('ip_presets', [])
    if not isinstance(presets, list):
        presets = []
        config['ip_presets'] = presets
    # 容量上限（P2-24）：原来预设条数无限制，而读接口要为每条查一次内核
    # ⇒ 一个 GET 就能把设备 CPU 拖垮。读接口已经改成「每个 set 查一次」，
    # 但写入也要设闸：配置是无界 JSON，几百 MB 的列表光读回来就够面板喝一壶。
    if len(presets) >= PRESET_MAX:
        return jsonify({'success': False,
                        'message': f'预设数量已达上限（{PRESET_MAX} 条），'
                                   f'请先删除一些再添加'}), 400
    # 同 IP + type 视为重复
    for p in presets:
        if p.get('ip') == ip and p.get('type') == list_type:
            return jsonify({'success': False, 'message': '同 IP+类型的预设已存在'}), 400

    entry = {
        'id': _next_preset_id(presets),
        'label': label,
        'ip': ip,
        'type': list_type,
        'auto_expire': auto_expire,
        'created_at': datetime.datetime.now().isoformat(),
    }
    presets.append(entry)
    save_config(config)
    return jsonify({'success': True, 'data': {'preset': entry, 'message': '预设已添加'}})


@app.route('/api/lists/presets/<preset_id>', methods=['PUT'])
def list_update_preset(preset_id):
    """编辑 IP 预设"""
    data = request.get_json(silent=True) or {}
    config = load_config()
    presets = config.get('ip_presets', [])
    preset = next((p for p in presets if p.get('id') == preset_id), None)
    if not preset:
        return jsonify({'success': False, 'message': '预设不存在'}), 404

    if 'label' in data:
        label = str(data['label']).strip()
        if not label or len(label) > 64:
            return jsonify({'success': False, 'message': '标签长度需 1-64 字符'}), 400
        preset['label'] = label
    if 'ip' in data:
        ip = str(data['ip']).strip()
        if _detect_ip_version(ip) is None:
            return jsonify({'success': False, 'message': 'IP 地址格式错误'}), 400
        preset['ip'] = ip
    if 'type' in data:
        if data['type'] not in ('whitelist', 'blacklist'):
            return jsonify({'success': False, 'message': 'type 只能是 whitelist 或 blacklist'}), 400
        preset['type'] = data['type']
    if 'auto_expire' in data:
        preset['auto_expire'] = bool(data['auto_expire'])

    save_config(config)
    return jsonify({'success': True, 'data': {'preset': preset, 'message': '预设已更新'}})


@app.route('/api/lists/presets/<preset_id>', methods=['DELETE'])
def list_delete_preset(preset_id):
    """删除 IP 预设（不影响已在 set 里的 IP）"""
    config = load_config()
    presets = config.get('ip_presets', [])
    new_presets = [p for p in presets if p.get('id') != preset_id]
    if len(new_presets) == len(presets):
        return jsonify({'success': False, 'message': '预设不存在'}), 404
    config['ip_presets'] = new_presets
    save_config(config)
    return jsonify({'success': True, 'data': {'message': '预设已删除'}})


@app.route('/api/lists/presets/<preset_id>/apply', methods=['POST'])
def list_apply_preset(preset_id):
    """一键把预设 IP 加入对应 set（不删除现有 set 元素，只追加）"""
    config = load_config()
    presets = config.get('ip_presets', [])
    preset = next((p for p in presets if p.get('id') == preset_id), None)
    if not preset:
        return jsonify({'success': False, 'message': '预设不存在'}), 404

    ip = preset.get('ip', '')
    ip_ver = _detect_ip_version(ip)
    if ip_ver is None:
        return jsonify({'success': False, 'message': '预设 IP 格式错误'}), 400

    set_name = ('allowed' if preset['type'] == 'whitelist' else 'blacklist') + (
        '6' if ip_ver == 6 else '4'
    )

    # 检测 set 是否支持 timeout（flags 含 timeout 才允许带 timeout 子句）
    # OpenWrt fw4: allowed4/allowed6 是 'flags dynamic,timeout' 支持；blacklist4/6 是 'flags dynamic' 不支持
    set_supports_timeout = False
    try:
        list_r = subprocess.run(['nft', 'list', 'set', 'inet', 'fw4', set_name],
                                capture_output=True, text=True, timeout=5)
        if list_r.returncode == 0:
            # 从 'flags dynamic,timeout' 或 'flags timeout' 等中判断
            import re as _re
            m = _re.search(r'flags\s+([^\n]+)', list_r.stdout)
            if m and 'timeout' in m.group(1).split(','):
                set_supports_timeout = True
    except Exception:
        pass

    if preset.get('auto_expire', True) and set_supports_timeout:
        # 白名单默认 5h，黑名单默认 30 天
        # 注意：OpenWrt 自带 nft 不支持 'timeout <N> s' 的空格 + 单位写法，
        #       必须用 'timeout <N>s'（无空格、无单位后缀视为秒）
        timeout_s = 5 * 3600 if preset['type'] == 'whitelist' else 30 * 86400
        cmd = ['nft', 'add', 'element', 'inet', 'fw4', set_name,
               '{', ip, 'timeout', f'{timeout_s}s', '}']
    else:
        # 不支持 timeout（黑名单 set）或用户选择永久：直接永久写入
        cmd = ['nft', 'add', 'element', 'inet', 'fw4', set_name,
               '{', ip, '}']

    try:
        result = _nft_set_write(cmd[1:])
        if result.returncode != 0:
            return jsonify({
                'success': False,
                'message': f'添加失败: {result.stderr.strip() or result.stdout.strip()}'
            }), 400
    except FileNotFoundError:
        return _nft_missing('修改')
    except subprocess.TimeoutExpired:
        return jsonify({'success': False, 'message': 'nft 命令超时'}), 400

    _mutate_lists(set_name, add=[ip])
    _record_list_history('add', ip, preset['type'],
                         label=preset.get('label', ''), preset_id=preset_id)
    return jsonify({
        'success': True,
        'data': {
            'message': f'已添加 {preset.get("label", ip)} ({ip}) 到 {set_name}',
            'set_name': set_name,
        }
    })


@app.route('/api/lists/history', methods=['GET'])
def list_get_history():
    """获取名单操作历史（默认 20 条，最多 100）"""
    config = load_config()
    try:
        limit = int(request.args.get('limit', 20))
    except (TypeError, ValueError):
        limit = 20
    limit = max(1, min(limit, 100))
    history = config.get('list_history', [])[:limit]
    return jsonify({'success': True, 'data': {
        'history': history,
        'total': len(config.get('list_history', [])),
        'limit': limit,
    }})


@app.route('/api/lists/history/clear', methods=['POST'])
def list_clear_history():
    """清空名单历史（不影响 set 里的实际 IP）"""
    config = load_config()
    config['list_history'] = []
    save_config(config)
    return jsonify({'success': True, 'data': {'message': '历史已清空'}})


# ======================= 反向代理模块 =======================
# nftables-web v0.7.6 — HTTPS 反向代理管理

# acme.sh 在不同安装方式下落在不同路径，写死一个等于「在某些设备上
# 永远找不到」：
#   · curl 官方安装              ~/.acme.sh/acme.sh
#   · OpenWrt opkg acme-acmesh   /usr/lib/acme/client/acme.sh   ← 实测 25.12.5
#   · Debian/Ubuntu 包           /usr/bin/acme.sh
# 面板的「申请证书 / 续期」全靠这个路径。原来写死 ~/.acme.sh 的直接
# 后果：设备上装了 acme.sh，点了申请还是返回「acme.sh 未安装」。
#
# ⚠️ 为什么不能只写 "~/.acme.sh/acme.sh"（2026-10-31 在 .230 实测踩坑）：
#
#   **procd 启动的子进程默认 HOME=/**（不是 /root）。
#   init 脚本里 `cd $APP_DIR && python3 app.py` 起的进程继承的就是这个
#   HOME=，于是 os.path.expanduser("~") 展开成 **"/"**，
#   "~/.acme.sh/acme.sh" → "/.acme.sh/acme.sh" → 不存在。
#
#   后果是"插件明明在却报缺少"：
#     · setup.sh 把插件装到了 /root/.acme.sh/dnsapi/（真文件，验过）
#     · 面板第一条检查路径 → /.acme.sh/dnsapi/dns_ali.sh（不存在）
#     · 第二条路径跟着 acme.sh 走，而 acme.sh 退化到
#       /usr/lib/acme/client/acme.sh（裁剪版），它的同级 dnsapi/ 也是空的
#     · ⇒ 报「缺少 acme.sh DNS 插件 dns_ali.sh」，但文件就在 /root 下
#
#   只有**从 shell 手工启动**的进程（部署时 setup.sh 起的那个）
#   才有 HOME=/root，所以"刚装完能用、重启后不能用了" ——
#   .232 就是这个状态（还没重启过，侥幸能用）。
#
# 修法：**路径不依赖环境变量**。面板永远以 root 运行（init 脚本里就是
# `python3 app.py`），root 的家目录就是 /root，所以直接写死。
# 保留 "~" 候选是为了兼容非常规部署（比如面板被手工用别的 HOME 启动）。
ACME_SH_CANDIDATES = (
    "/root/.acme.sh/acme.sh",       # ← setup.sh 装插件时用的就是这个目录
    "~/.acme.sh/acme.sh",           # ← 兜底：非常规 HOME 的部署
    "/usr/lib/acme/client/acme.sh",
    "/usr/share/acme/acme.sh",
    "/usr/bin/acme.sh",
    "/usr/local/bin/acme.sh",
)

# acme.sh 的插件目录（dnsapi/）候选。
# 同样**不依赖 HOME** —— 理由见上面的 ACME_SH_CANDIDATES 注释。
# 顺序有讲究：先 /root（setup.sh 装插件的地方），再跟着主脚本走。
ACME_DNSAPI_DIRS = (
    "/root/.acme.sh/dnsapi",
    "~/.acme.sh/dnsapi",
)
NGINX_SSL_DIR = os.environ.get(
    "NFTABLES_WEB_SSL_DIR", "/etc/nginx/ssl")
NGINX_CONF_DIR = os.environ.get(
    "NFTABLES_WEB_NGINX_CONF_DIR", "/etc/nginx/conf.d")

# nftables-web 自身服务用证书（自签或导入）
NFTABLES_WEB_SSL_DIR = os.path.join(NGINX_SSL_DIR, "nftables-web")
NFTABLES_WEB_CERT = os.path.join(NFTABLES_WEB_SSL_DIR, "fullchain.pem")
NFTABLES_WEB_KEY = os.path.join(NFTABLES_WEB_SSL_DIR, "privkey.pem")

# nginx worker 运行用户。master 仍需 root（要读私钥、要 bind 低端口），
# 但 worker 才是真正处理公网流量的进程 —— 它以 root 运行的话，nginx 侧
# 任何一处漏洞都直接等于整台机器沦陷，和认证网关那半个问题是同一类。
NGINX_WORKER_USER = "nobody"


def _ensure_file_mode(path, mode=0o600, gid=None):
    """把 path 的权限设成 mode，**在内容写进去之前**做。

    为什么需要它：「先写再 chmod」是有窗口的
    -----------------------------------------
    `open(path, 'w')` 按 umask 建文件（默认 0644），等写完再 chmod 0600 ——
    中间那一小段时间里文件对**所有本地用户**可读。窗口很短，但：

      · TLS 私钥泄露 = 身份凭据泄露，不是「信息泄露」
      · 窗口正好覆盖「写完 → 校验通过 → replace」这段，
        在慢盘/大文件上可以是几十毫秒到几秒
      · 靠「窗口短」来保证安全，是把安全建立在调度时序上

    POSIX 的一个特性正好能治这个：`open(path, 'w')` 对**已存在**的文件
    只截断、**不改权限**。所以「先用目标权限把文件建好，再往里写」，
    内容落盘的那一刻权限就是对的 —— 没有「先 0644 再 chmod 0600」的窗口。

    gid 不为空时额外 chgrp 到该组（nginx worker 要读私钥，见
    `_harden_key_for_nginx_worker`）。

    返回 True/False：False 表示权限没设成功（调用方要不要因此中止，
    由调用方决定 —— 证书该存还是要存，但降权失败得让人知道）。
    """
    ok = True
    try:
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, mode)
        os.close(fd)
    except OSError as e:
        ok = False
        print(f'[WARN] 预建文件失败（{path}: {e}），继续', flush=True)
    try:
        os.chmod(path, mode)
    except OSError as e:
        ok = False
        print(f'[WARN] 设置权限失败（{path}: {e}）', flush=True)
    if gid is not None:
        try:
            os.chown(path, 0, gid)
        except (OSError, AttributeError) as e:
            ok = False
            print(f'[WARN] 设置属组失败（{path}: {e}）', flush=True)
    return ok


def _harden_key_for_nginx_worker(path):
    """私钥 chmod 600 之后，补上 nginx worker 的组读权限。

    为什么必须跟着每次证书写入一起做
    ------------------------------
    写入私钥的路径一共五条，其中三条会自己 `chmod(key, 0o600)`：
        · 上传        app.py  cert_file.save 后 chmod
        · 重新上传    app.py  cert_file.save 后 chmod
        · 自签生成    app.py  openssl 之后 chmod
    另外两条是 ACME 路径（_acme_issue / _acme_renew），acme.sh 自己写出
    privkey.pem 600 root，**项目这边根本不 chmod**，所以必须显式调本函数。

    chmod 600 本身是对的 —— 私钥本就不该被别人读到。但 nginx worker 现在以
    NGINX_WORKER_USER 运行，它必须能读私钥才能做 TLS 握手，于是：
        只改一次 nginx 的 user → 下一次换证书，worker 立刻读不到私钥
    而 nginx 的表现是「握手失败」，前端只看到一个 TLS 报错，没有任何提示
    说明是权限 —— 这种故障极难排查。

    所以规则是：**谁把私钥写到磁盘上，谁就负责保证 nginx worker 读得到。**
    640 root:<worker 组> 对「其他用户」依然完全关闭；worker 组在 OpenWrt
    上是 nobody 组、没有任何成员，实际暴露面和 600 等价，只是多了 nginx
    这一条读取路径。

    解析不到用户或 chown 失败都不抛异常 —— 证书该存还是要存，
    降权是加固措施，不该反过来把证书流程搞挂。
    """
    try:
        import grp
        gid = grp.getgrnam(NGINX_WORKER_USER).gr_gid
    except (ImportError, KeyError):
        return False
    try:
        os.chown(path, 0, gid)
        os.chmod(path, 0o640)
        return True
    except OSError:
        return False

# 注：面板 HTTPS 端口 HTTPS_PORT 已提到文件顶部定义（validate_config 需要它做端口交叉校验）

# TLS 版本映射
TLS_VERSION_MAP = {
    "TLSv1.0": "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3",
    "TLSv1.1": "TLSv1.1 TLSv1.2 TLSv1.3",
    "TLSv1.2": "TLSv1.2 TLSv1.3",
    "TLSv1.3": "TLSv1.3",
}

def _is_port_in_use(port):
    """检测端口是否被占用"""
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(('127.0.0.1', port)) == 0

def _sanitize_domain(domain):
    """净化域名，防止路径遍历和注入"""
    domain = domain.strip().lower()
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$', domain):
        raise ValueError(f"无效域名格式: {domain}")
    return domain


def _sanitize_cert_domain(raw):
    """解析证书域名，返回 (base_domain, wildcard)。

    接受 "example.com" 和 "*.example.com" 两种写法。

    为什么不复用 _sanitize_domain：那个函数是**反代目标主机**的校验器
    （_sanitize_target_address 会调它），放行 `*` 等于允许把
    `*.evil.com` 写进 proxy_pass，nginx 解析时是当字面主机名的 ——
    等于放开一个注入面。证书域名是另一套语义，必须单独一套解析。

    返回的 base_domain 是不带 `*.` 的主域名，它同时充当证书的存放
    目录名（`/etc/nginx/ssl/<base_domain>/`）—— 目录名里带 `*` 会在
    shell 通配和运维操作里制造麻烦，统一用主域名更干净。
    """
    d = (raw or "").strip().lower()
    wildcard = False
    if d.startswith("*."):
        wildcard = True
        d = d[2:].strip()
    if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$', d):
        raise ValueError(f"无效域名格式: {raw}")
    return d, wildcard


def _cert_dir_name(domain, wildcard=False):
    """证书的存放目录名（不含 NGINX_SSL_DIR 前缀）。

    为什么泛域名要单独一个目录
    --------------------------
    普通证书（example.com）和泛域名证书（*.example.com）的 base_domain
    **相同** ⇒ 共用 /etc/nginx/ssl/example.com/ ⇒ 装一张就把另一张的
    fullchain/privkey 冲掉 ⇒ nginx 立刻握手失败，而面板显示一切正常。
    （用户手工上传了 example.com，再申请 *.example.com 就会撞上。）

    ⇒ 泛域名用 '<base>.wildcard' 这种**不带星号**的目录名 ——
      目录名带 '*' 在 shell 通配和运维操作里是坑（_sanitize_cert_domain
      的注释里也是这么说的）。

    兼容性：存量证书的目录名就是 base_domain（wildcard=False）⇒ 不变。
    """
    return f"{domain}.wildcard" if wildcard else domain


def _get_cert_san(cert_path):
    """读证书的 subjectAltName，返回列表（没有 SAN 时返回空列表）。

    为什么需要它：证书条目里的 domain 字段是**用户填的标签**，跟证书
    实际覆盖的范围不是一回事 —— 泛域名证书的标签可能是 "example.com"，
    而它真正覆盖的是 example.com + *.example.com。面板不显示 SAN，
    用户就无从判断「这张证书到底盖不盖我要访问的那个子域」。
    """
    if not cert_path or not os.path.exists(cert_path):
        return []
    try:
        result = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return []
        # 输出形如（openssl 1.1 / 3.x 一致）：
        #     X509v3 Subject Alternative Name:
        #         DNS:*.example.com, DNS:example.com
        #
        # 注意表头是 "Subject Alternative Name"（带空格），不是命令行参数
        # 里的 "subjectAltName" —— 按后者去匹配会永远匹配不到。
        m = re.search(r"Subject Alternative Name:[ \t]*(?:\r?\n[ \t]*)?([^\r\n]+)",
                      result.stdout)
        if not m:
            return []
        sans = []
        for part in m.group(1).split(","):
            part = part.strip()
            if part.upper().startswith("DNS:"):
                sans.append(part[4:].strip())
        return sans
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════
# host 分发（按域名分发到不同服务）
# ══════════════════════════════════════════════════════════════════════
#
# 为什么要做 host 分发：
#   路径前缀分发（v0.8.1 唯一形态）把服务挂在 /siy/ 这种前缀下，
#   于是上游页面里写死的**根绝对路径**（/api/xxx、/ws）会逃出本 location，
#   浏览器按 RFC 3986 解析成网关根路径 → 404；WebSocket 更是因为
#   「运行时按 location.host 拼 URL」而永远连不上。
#   host 分发把服务挂在**自己的域名根路径**上（https://siyuan.example.com/），
#   绝对路径天然正确，WS 也天然正确 —— 不用再跟上游的静态文本较劲。
#
# 代价：同一个服务多了一个入口，而认证 cookie 必须能在多个域名之间共用
# （见 auth_gateway._set_cookies 的 Domain 处理），否则每个域名都要重登一次。

_RE_RP_HOST_LABEL = re.compile(r"^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$")


def _sanitize_rp_host(raw):
    """校验 host 分发用的主机名，返回规范化结果（空串 = 不做 host 分发）。

    与 _sanitize_domain 的三处不同，缺一不可：
      · 只收**纯主机名** —— 不带 scheme、不带端口、不带路径。
        这个值会直接进 nginx 的 `server_name` 指令，带任何分隔符都是注入面。
      · 允许**单段**主机名（"router"）。泛域名证书虽然只覆盖多段，
        但内网里用短名字做 host 分发是常见需求，不该在这里一刀切。
      · **不放行通配**。`*` 是证书的概念（SAN 里的 *.example.com），
        不是路由的概念 —— nginx 的 server_name 里的 `*` 是通配匹配，
        语义完全不同，绝不能混。

    非法抛 ValueError（调用方转成 400）。
    """
    h = (raw or "").strip().lower()
    if h.endswith("."):
        h = h[:-1]          # 去掉根域末尾的点：FQDN 写法，规范化掉
    if not h:
        return ""
    if len(h) > 253:
        raise ValueError(f"域名过长（{len(h)} 字符 > 253）")
    # 这几个字符在 server_name 里都非法，且能拼出指令注入
    if any(c in h for c in ("/", ":", " ", "\t", "\n", "\r", "*", "@", "?", "#", ";")):
        raise ValueError(f"无效域名格式: {raw}")
    for lb in h.split("."):
        if not _RE_RP_HOST_LABEL.match(lb):
            raise ValueError(f"无效域名格式: {raw}")
    return h


def _safe_rp_host(raw):
    """_sanitize_rp_host 的不抛异常版本：非法值一律当空（不开 host 分发）。

    用于「读落盘配置」的路径 —— 那里遇到脏数据应该降级，不该中断。
    写入路径（_validate_rp_service）仍然用会抛的版本，让用户当场看到错。
    """
    try:
        return _sanitize_rp_host(raw)
    except ValueError:
        return ""


def _sanitize_gateway_domain(raw):
    """校验认证网关主域名，返回规范化结果（空串表示未填写）。

    先复用 _sanitize_rp_host 做通用主机名净化；在此基础上额外拒绝：
      · IP 字面量（IPv4 / IPv6）以及末段纯数字的变形写法（127.1 / 192.168.1）
      · 保留名 localhost（含 *.localhost）与下划线
      · 不含点号的单段主机名（网关主域名必须是可解析的 FQDN 形式）
    非法抛 ValueError（写入路径转成 400）。
    """
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"网关主域名必须是字符串: {raw!r}")
    h = _sanitize_rp_host(raw)
    if not h:
        return ""
    if "_" in h:
        raise ValueError(f"网关主域名不能包含下划线: {raw}")
    if h == "localhost" or h.endswith(".localhost"):
        raise ValueError(f"网关主域名不能是保留名 localhost: {raw}")
    is_ip = False
    try:
        ipaddress.ip_address(h)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        raise ValueError(f"网关主域名不能是 IP 地址: {raw}")
    if "." not in h:
        raise ValueError(f"网关主域名必须包含点号（如 gw.example.com）: {raw}")
    tld = h.rsplit(".", 1)[1]
    if tld.isdigit():
        raise ValueError(f"网关主域名末段不能为纯数字（疑似变形 IP）: {raw}")
    return h


def _safe_gateway_domain(raw):
    """_sanitize_gateway_domain 的不抛异常版本：非法值一律当空。

    读落盘配置 / 生成 nginx 配置时遇到脏值按「未开启域名限制」降级，
    写入路径仍然用会抛的版本，让用户当场看到错误。
    """
    try:
        return _sanitize_gateway_domain(raw)
    except (ValueError, AttributeError, TypeError):
        return ""


def _rp_default_cert_entry(config):
    """取当前默认证书条目；没有设默认证书返回 None。"""
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        return None
    settings = rp.get("settings")
    settings = settings if isinstance(settings, dict) else {}
    cert_id = str(settings.get("default_cert_id", "") or "")
    if not cert_id:
        return None
    for c in (rp.get("certificates") or []):
        if isinstance(c, dict) and c.get("id") == cert_id:
            return c
    return None


def _rp_base_domain(config):
    """网关的基础域名（如 example.com），空串表示未启用泛域名。

    语义（与其它开关不同，务必看清）：
      · settings 里**没有** base_domain 这个键 → 面板还没问过用户 →
        从默认证书的 SAN 自动推导（有通配 SAN 就取它去掉 "*." 的部分；
        没有通配就取第一个含 "." 的普通 SAN）
      · 键存在但值为空 → 用户**明确清空**了 → 返回空，**不再推导**
      · 键存在且有值 → 用它（用户说了算，哪怕与证书对不上）

    为什么必须与**证书**绑定而不是让用户随便填一个域：
    host 分发出去的入口要用泛域名证书才不会有浏览器告警，
    而 cookie 的共享域也必须是这个基础域的父域。
    两边对不上，host 分发就只剩「能打开但满屏证书错误」。
    """
    rp = config.get("reverse_proxy")
    settings = rp.get("settings") if isinstance(rp, dict) else {}
    settings = settings if isinstance(settings, dict) else {}
    if "base_domain" in settings:
        bd = str(settings.get("base_domain") or "").strip().lower()
        if not bd:
            return ""            # 用户明确清空 —— 尊重决定，不再推导
        try:
            return _sanitize_rp_host(bd)
        except ValueError:
            return ""            # 用户填了非法值 —— 不猜，也不自动改
    # 还没做过决定 → 从默认证书推导
    cert = _rp_default_cert_entry(config)
    if not cert:
        return ""
    sans = _get_cert_san(cert.get("cert_path", "") or "")
    for s in sans:
        if s.startswith("*."):
            return s[2:].lower()
    for s in sans:
        if "." in s and not s.startswith("*"):
            return s.lower()
    return ""


def _rp_cookie_domain(config):
    """cookie 共享域（形如 ".example.com"）；空串表示 cookie 按 host 各自存。

    这是 host 分发**保住网关认证**的关键：浏览器按 host 存 cookie，
    门户在 example.com 登录拿到的令牌，送到 siyuan.example.com 时不会被带上
    —— 表现是「每换一个域名就要重登一次」。
    把 cookie 的 Domain 抬到父域，一次登录就能覆盖所有子域。

    派生规则（与 base_domain 同一套语义）：
      · 键不存在 → 用 "." + base_domain 推导
      · 键存在但值为空 → 用户明确清空 → 不共享（各域名分别登录）

    ⚠️ 「键不存在」这一支**只能读已落盘的 base_domain，不能自己从证书 SAN 推导**
    （P2-17）：认证服务（auth_gateway._cookie_domain）读的是同一份配置、同一套规则，
    而且它**刻意不猜**父域 —— 猜父域要 publicsuffix 列表，猜错就是
    「cookie 莫名其妙不生效」。两边推导逻辑不一样的话，后果是
    「面板说共享、网关不共享」，而且**面板上完全看不出来**（接口返回的是现算的生效值），
    实际表现是「每换一个域名就要重登一次」。
    base_domain 的推导由 `_rp_sync_base_domain` 负责，它**会落盘** ——
    落盘之后两边读到的就是同一个值。
    """
    rp = config.get("reverse_proxy")
    settings = rp.get("settings") if isinstance(rp, dict) else {}
    settings = settings if isinstance(settings, dict) else {}
    if "cookie_domain" in settings:
        cd = str(settings.get("cookie_domain") or "").strip().lower()
        if not cd:
            return ""
        try:
            base = _sanitize_rp_host(cd.lstrip("."))
        except ValueError:
            return ""
        return ("." + base) if base else ""
    bd = ""
    if "base_domain" in settings:
        try:
            bd = _sanitize_rp_host(
                str(settings.get("base_domain") or "").strip().lower())
        except ValueError:
            bd = ""
    return ("." + bd) if bd else ""


def _rp_sync_base_domain(config):
    """从默认证书的 SAN 自动补出 base_domain（只在没设过时补）。

    为什么要有这一步：用户装好泛域名证书、设为默认，然后期望
    「给服务填个域名就能用」—— 但 base_domain 是 host 分发的地基
    （自动生成域名、cookie 共享域都靠它）。如果全靠用户手填，
    十有八九会填错（填成 *.example.com 或者填成完整 URL）。

    只在**没做过决定**时补（settings 里根本没有 base_domain 这个键）：
    用户手动清空是有意的安排（他可能想自己控），面板不该每次换证书
    就替他改回来。判据是「键是否存在」，不是「值是否为空」——
    空串恰恰是「用户明确清空」的信号。

    返回推导出来的值（推导不到返回空串）。
    """
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        return ""
    settings = rp.get("settings")
    settings = settings if isinstance(settings, dict) else {}
    if "base_domain" in settings:
        return _rp_base_domain(config)
    cert = _rp_default_cert_entry(config)
    if not cert:
        return ""
    sans = _get_cert_san(cert.get("cert_path", "") or "")
    derived = ""
    for s in sans:
        if s.startswith("*."):
            derived = s[2:].lower()
            break
    if not derived:
        for s in sans:
            if "." in s and not s.startswith("*"):
                derived = s.lower()
                break
    if derived:
        # ⚠️ SAN 是**证书文件里的字节**，不是用户输入 —— 但证书是可以被
        # 上传替换的（见 rp_upload_cert），所以它的内容归根结底是**不可信**的。
        # 推出来的域名要直接进 nginx 的 `server_name` 和 cookie 的 `Domain` 属性，
        # 落盘前必须过一遍净化（P2-18）：净化不过就**不落盘**，宁可不启用
        # host 分发，也不能把一个来路不明的字符串写进 nginx 配置。
        try:
            derived = _sanitize_rp_host(derived)
        except ValueError as e:
            print(f'[WARN] 默认证书 SAN 推出的基础域名非法（{e}），已忽略：'
                  f'{derived!r} —— 不启用 host 分发', flush=True)
            return ""
        if not derived:
            return ""
        settings["base_domain"] = derived
        # cookie 共享域跟着走：用户没单独设过 cookie_domain 时，
        # 让它跟着 base_domain 一起生效，host 分发才能一次登录通用。
        # 同样只看「键是否存在」—— 用户清空过就别再塞回去。
        if "cookie_domain" not in settings:
            settings["cookie_domain"] = "." + derived
        print(f'[INFO] 已从默认证书 SAN 自动推导基础域名 {derived}'
              f'（可用于 host 分发与 cookie 共享域）', flush=True)
    return derived


def _host_resolvable(host, timeout=3.0):
    """域名能不能解析成 IP。

    **为什么必须在这里挡**：nginx 在 `nginx -t`（配置解析阶段）就会去解析
    proxy_pass 里的 upstream 域名，解析不到直接 `[emerg] host not found in
    upstream`，整份网关配置生成失败。而反代的保存顺序是「先落盘、后部署」，
    部署失败不会回滚配置 —— 于是这条毒规则永久留在配置 JSON 里，
    之后**每一次**反代保存都会重新生成同样失败的配置并返回 500。

    实测（.224）：POST 一条 target=evil.example.com:80 的规则后，
    连续 4 次 PUT 全部 500，就是这条规则在反复污染。

    返回三态，而不是简单的 True/False：
      True  —— 能解析，安全
      False —— 明确解析不到（NXDOMAIN / 无 A 记录），必须拒绝
      None  —— 解析器超时或本机无 DNS 出口，无法判定，放行但由部署兜底
    """
    if not host:
        return None
    # 字面量 IP 不需要解析
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    result = {}

    def _resolve():
        try:
            socket.setdefaulttimeout(timeout)
            result['ok'] = bool(socket.getaddrinfo(host, None))
        except Exception:
            result['ok'] = False

    t = threading.Thread(target=_resolve, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        # 超时 ≠ 解析不到。本机可能压根没有 DNS 出口（比如只有 /etc/hosts
        # 的离线环境），此时拒绝会把合法配置也挡在门外。
        return None
    return result.get('ok', False)


def _sanitize_target_address(addr):
    """校验目标地址格式（IPv4:port 或 domain:port）
    - IPv4：每段 0-255
    - domain：复用 _sanitize_domain 校验规则（a-z 0-9 - .）
    - port：1-65535
    """
    if not isinstance(addr, str) or not addr or ':' not in addr:
        raise ValueError(f"无效目标地址（缺端口）: {addr!r}")
    host, port_str = addr.rsplit(':', 1)
    # 校验端口：1-65535
    try:
        port = int(port_str)
    except ValueError:
        raise ValueError(f"无效目标地址（端口非数字）: {addr!r}")
    if port < 1 or port > 65535:
        raise ValueError(f"无效目标地址（端口越界 1-65535）: {addr!r}")
    # 校验 host：非空
    if not host:
        raise ValueError(f"无效目标地址（host 为空）: {addr!r}")
    # IPv4？
    if re.match(r'^\d+\.\d+\.\d+\.\d+$', host):
        parts = host.split('.')
        if len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts):
            return addr
        raise ValueError(f"无效目标地址（IPv4 段数或越界）: {addr!r}")
    # domain：复用 _sanitize_domain 严格校验
    _sanitize_domain(host)
    return addr


def _sanitize_name(name):
    """净化反代规则名称（用于 UI 显示和 nginx 注释）
    - 去除换行（防 nginx 注释被切断）
    - 去除 '#'（防 nginx 注释结构被破坏）
    - 最长 64 字符
    """
    if not name:
        return ''
    name = str(name).replace('\n', '').replace('\r', '').replace('#', '')
    return name.strip()[:64]


def _sanitize_client_max_body_size(value):
    """净化 client_max_body_size 值
    - 空值合法（表示用默认值 DEFAULT_CLIENT_MAX_BODY = 1M）
    - 必须匹配 \\d+[KMG]?（如 '50M', '1G', '1024'）
    """
    if value is None:
        return ''
    value = str(value).strip()
    if not value:
        return ''
    # 单位大小写都要接受：nginx 文档里的标准写法是小写（client_max_body_size 10m;），
    # 真机 nginx/1.26.3 实测 10m 合法。原来只允许大写 K/M/G，用户照文档填
    # 最常见的 10m 反而被拒。
    if not re.match(r'^\d+[kKmMgG]?$', value):
        raise ValueError(f"无效的 client_max_body_size: '{value}'（必须是数字，可选后缀 K/M/G，例如 10m、50M、1G）")
    return value.upper()


# 反代服务的**默认**请求体上限。
#
# 为什么默认是 1M 而不是 0（不限）：
#   0 = 不限。网关是公网入口，一个"不限"的请求体上限等于把 auth_gateway
#   和上游服务一起暴露在「一个 POST 就能塞满内存」的攻击面下 ——
#   第十八节那次 413 就是这个坑的另一头（上限太小把登录挡了）。
#   1M = nginx 自己的默认值（nginx 编译期 client_max_body_size 默认就是 1m），
#   足以覆盖绝大多数表单/JSON 提交；真要传大文件，用户在面板里改大即可
#   （填 0 = 不限，填 100M / 1G 都行）。
#
# ⚠️ 这个值**不能**被"空 = 不生成该指令"偷换掉 —— nginx 的全局默认虽然
# 也是 1m，但显式写出来才能让面板上的"实际生效值"跟配置对得上。
DEFAULT_CLIENT_MAX_BODY = "1M"


# 反代默认设置
def _validate_rp_service(data, existing=None, all_rules=None):
    """反代服务字段的统一校验与规范化入口。

    返回 (clean, err)：clean 是清洗后的规则字典，err 非 None 时表示校验失败。

    **为什么要统一**：v0.8.0 之前 POST 与 PUT 各自抄了一份校验，PUT 那边
    漏掉了 listen_port 与 target_protocol，两个字段未经任何校验就写进
    配置 —— target_protocol 能直接注入 nginx 指令（实测可注入出第二个
    server 块），listen_port 能拼进文件路径。两份校验迟早会再次分叉，
    所以这里只留一个入口，POST/PUT 共用。

    v0.8.1 起反代服务只存在于认证网关一条路径上（统一 gateway_port +
    path 前缀），证书用网关的统一证书，因此不再需要 domain /
    listen_port / ssl_cert_id。
    """
    existing = existing or {}
    all_rules = all_rules or []

    def pick(key, default=None):
        v = data.get(key)
        return existing.get(key, default) if v is None else v

    clean = {}

    # 名称：仅用于 UI 与 nginx 注释，不参与匹配
    clean["name"] = _sanitize_name(pick("name", "")) or ""

    # 启用开关：同样要挡 bool 混型
    en = pick("enabled", True)
    clean["enabled"] = bool(en) if isinstance(en, (bool, int)) else True

    # 路径前缀：网关分发的唯一依据，必须有
    prefix = _safe_path_prefix(pick("path_prefix", ""))
    if not prefix:
        return None, ("path_prefix 必填，且必须是 /xxx 形式"
                      "（只允许字母数字与 - _ /，不能包含 .. 或 //）")
    if prefix in _RESERVED_GATEWAY_PREFIXES:
        return None, f"path_prefix {prefix!r} 是网关保留前缀，不能使用"
    for r in all_rules:
        if r.get("id") == existing.get("id"):
            continue
        other = _safe_path_prefix(r.get("path_prefix", ""))
        if other == prefix:
            return None, f"path_prefix {prefix!r} 与规则「{r.get('name') or r.get('id')}」重复"
    clean["path_prefix"] = prefix

    # host 分发用的主机名（可空）
    #
    # 空 = 只保留路径前缀入口（v0.8.1 的行为，完全不变）。
    # 有值 = 额外开一个 server_name 入口，服务挂到该域名的**根路径**上。
    #
    # 两条入口可以共存：同一个服务既能用 /siy/ 访问，也能用
    # https://siyuan.example.com/ 访问，且两条都过认证。
    try:
        clean["host"] = _sanitize_rp_host(pick("host", ""))
    except ValueError as e:
        return None, str(e)
    if clean["host"]:
        for r in all_rules:
            if r.get("id") == existing.get("id"):
                continue
            other = str(r.get("host", "") or "").strip().lower()
            if other and other == clean["host"]:
                return None, (f"域名 {clean['host']!r} 与规则"
                              f"「{r.get('name') or r.get('id')}」重复")

    # 目标地址
    target = pick("target_address", "")
    raw_target = str(target or '').strip()
    # ⚠️ 必须和 _gateway_services 用**同一份**主机判定（P2-16）。
    # 生成器那边对不合法的目标主机是**静默丢掉整条服务** ——
    # 两边规则不一致的话，就是「API 报成功、nginx 配置里没有这条规则、
    # 用户的反代压根没生效」，而且面板上完全看不出来。
    #
    # 这道检查必须放在 _sanitize_target_address **之前**，不能放在之后：
    # 放在之后它是一段**永远轮不到的死代码** —— _sanitize_target_address
    # 自己就会把超长/带空格的串拒掉，用户看到的是「无效域名格式」，
    # 而那句话对真实原因毫无帮助（同一个函数还管端口越界、IPv4 段数）。
    # 放在前面，它才是第一道关卡，错误文案也能说清「这不是一个能用的主机」。
    _t_host = raw_target.rsplit(':', 1)[0] if ':' in raw_target else raw_target
    if not _valid_upstream_host(_t_host):
        return None, (f"目标地址 {_t_host!r} 不是有效的内网 IP 或接口名"
                      "（生成网关配置时会被直接丢弃）")
    try:
        clean["target_address"] = _sanitize_target_address(raw_target)
    except ValueError as e:
        return None, str(e)

    # 域名型目标必须先确认解析得通。nginx 在 nginx -t 阶段就会解析 upstream
    # 域名，解析不到整份网关配置就生成失败（详见 _host_resolvable 的说明）。
    if _host_resolvable(_t_host) is False:
        return None, (f"目标地址 {_t_host!r} 解析不到 IP。"
                      "nginx 生成配置时会立刻失败并让整个网关配置不可用，"
                      "请改用可解析的主机名或直接填 IP")

    # 目标协议：白名单，绝不能直接拼进 proxy_pass
    proto = str(pick("target_protocol", "http")).strip().lower()
    if proto not in ("http", "https"):
        return None, "target_protocol 只允许 http 或 https"
    clean["target_protocol"] = proto

    # 公网访问开关：True=公网可达但必须登录；False=仅内网网段
    pa = pick("public_access", False)
    if isinstance(pa, (bool, int)):
        clean["public_access"] = bool(pa)
    else:
        clean["public_access"] = False

    # 上传体积限制
    try:
        clean["client_max_body_size"] = _sanitize_client_max_body_size(
            pick("client_max_body_size", ""))
    except ValueError as e:
        return None, str(e)

    # 上游绝对 API 路径前缀：留空 = 不做改写（大多数服务不需要）
    #
    # 这不是「上传限制」那类锦上添花的选项，而是**能不能用**的问题：
    # 上游页面里写死的绝对路径（典型 /api/xxx）会逃出本 location，
    # 网关按 path 前缀分发，/api/xxx 匹配不到任何 location → 直接 404。
    # 填上这一段，nginx 会在转发时把这类绝对路径改写成带网关前缀的版本。
    try:
        clean["api_path_prefix"] = _sanitize_api_path_prefix(
            pick("api_path_prefix", ""))
    except ValueError as e:
        return None, str(e)

    # 根绝对路径改写（sub_filter 宽模式）：默认关，按需打开
    #
    # 与 api_path_prefix 的区别：那个填的是**一段确定的前缀字面量**
    # （/api/、/api/v1/），只覆盖引号紧跟的位置；这个改的是
    # **HTML 属性值紧跟**的位置（href="/x"、src="/x"、action="/x"），
    # 一条规则就能盖住一个应用的全部页面链接与静态资源。
    #
    # 两者不是替代关系：API 调用（fetch('/api/x')）走 api_path_prefix，
    # 页面链接与资源走这里。两者可同时开。
    #
    # 为什么默认关：sub_filter 改写的是**整个响应正文**，
    # 打开它等于让网关去动应用吐出来的每一个字符串。
    # 用相对路径的应用（reader、siyuan 之外的多数前端框架）
    # 根本不需要它 —— 相对路径在路径前缀下天然正确。
    rrp = pick("rewrite_root_paths", False)
    clean["rewrite_root_paths"] = bool(rrp) if isinstance(rrp, (bool, int)) else False

    # WebSocket
    ws = pick("websocket_enabled", True)
    clean["websocket_enabled"] = bool(ws) if isinstance(ws, (bool, int)) else True

    # 门户图标：只允许短字符串，进门户页渲染
    clean["icon"] = _sanitize_name(str(pick("icon", "") or ""))[:16]

    return clean, None


def _migrate_rp_rules(config):
    """把 v0.8.0 的反代规则迁移到 v0.8.1 的「网关服务」结构。

    v0.8.0 一条规则同时生成「独立站点 conf」和「网关 location」两套暴露面，
    但 path_prefix 既没有写入路径也没有 UI，导致网关那一侧永远是空的 ——
    实际只有无认证的独立站点在跑。v0.8.1 砍掉独立站点，只留网关。

    迁移规则：
      · 有 path_prefix 的原样保留
      · 没有的，从 domain 第一段派生一个（nas.example.com → /nas），
        冲突时补数字后缀；派生不出来（无 domain）就用规则序号兜底
      · domain / listen_port / ssl_cert_id 三个字段丢弃
    """
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        return config
    rules = rp.get("rules")
    if not isinstance(rules, list):
        return config

    used = set()
    out = []
    for idx, r in enumerate(rules, 1):
        if not isinstance(r, dict):
            continue
        prefix = _safe_path_prefix(r.get("path_prefix", ""))
        if not prefix:
            base = ""
            dom = str(r.get("domain", "") or "").strip().lower()
            if dom:
                first = re.split(r'[.\-]', dom)[0]
                base = _safe_path_prefix('/' + first) or ''
            if not base:
                base = f'/svc{idx}'
            prefix = base
            n = 1
            while prefix in used:
                n += 1
                cand = _safe_path_prefix(f'{base}{n}')
                if not cand:
                    break
                prefix = cand
            print(f'[INFO] 反代规则 {r.get("id") or idx} 已迁移到网关结构，'
                  f'自动分配路径前缀 {prefix}（可在反代管理页修改）', flush=True)
        used.add(prefix)
        migrated = {
            "id": r.get("id") or f'rp_{idx:03d}',
            "name": _sanitize_name(r.get("name", "")),
            "enabled": bool(r.get("enabled", True)),
            "path_prefix": prefix,
            # host 分发入口（空 = 不开）。同样**必须显式列在这里** ——
            # 本函数是字段白名单，没列出来的键会被无声丢弃，
            # 后果是「配置存进去了、界面也显示了，生成器读到的却是空的」。
            # 配置文件可能被手工改坏，所以这里不能抛 —— 一条脏 host
            # 不该让**整份**网关配置生成失败（那等于所有服务一起挂）。
            "host": _safe_rp_host(r.get("host", "") or ""),
            "target_address": r.get("target_address", ""),
            "target_protocol": str(r.get("target_protocol", "http") or "http").lower(),
            "public_access": bool(r.get("public_access", False)),
            "client_max_body_size": r.get("client_max_body_size", "") or "",
            "api_path_prefix": r.get("api_path_prefix", "") or "",
            # 根绝对路径改写开关。**必须显式列在这里** ——
            # 本函数是**字段白名单**：没列出来的键会被无声丢弃。
            # 而它被 load_config() 和 _deploy_all_rules() 各调一次，
            # 漏列的后果是：配置存进去了、界面也显示开了，
            # 但生成器读到的是迁移后的规则，开关已被抹掉 ⇒ sub_filter 不生成。
            # 新增规则字段时**必须同步加到这份白名单里**。
            "rewrite_root_paths": bool(r.get("rewrite_root_paths", False)),
            "websocket_enabled": bool(r.get("websocket_enabled", True)),
            "icon": _sanitize_name(str(r.get("icon", "") or ""))[:16],
            "updated_at": r.get("updated_at", ""),
            # created_at 同理：漏了它，每次 load→save 都会把这个时间戳抹掉。
            # 证书条目里就有这个字段（rp_upload_cert 写的），
            # 规则这边漏掉会让「这条规则什么时候建的」永远查不到。
            "created_at": r.get("created_at", ""),
        }
        out.append(migrated)
    rp["rules"] = out
    return config


RP_DEFAULT_SETTINGS = {
    "http_redirect_enabled": True,
    "hsts_enabled": True,
    "tls_min_version": "TLSv1.2",
    "auto_reload_nginx": True,
    # ⚠️ 这里**故意不列** base_domain / cookie_domain。
    #
    # 它们的语义是「键存在 = 已经做过决定」，与其它开关不同：
    #   · 键不存在 → 面板还没问过用户 → 可以从证书 SAN 自动推导
    #   · 键存在但值为空 → 用户**明确清空**了 → 绝不能再自动改回来
    # 如果这里给它们一个默认空串，「键存在」就永远成立，
    # 自动推导永远不触发；反过来写成非空又会覆盖用户的清空操作。
    # 用「键是否存在」来区分这两种状态，是唯一说得清的做法。
}


DNS_PROVIDERS = {
    "ali": {
        "name": "阿里云 DNS",
        "acme_param": "dns_ali",
        "fields": [
            {"key": "Ali_Key", "label": "AccessKey ID", "type": "text"},
            {"key": "Ali_Secret", "label": "AccessKey Secret", "type": "password"}
        ],
        "auto_fill": "aliyun"
    },
    "tencent": {
        "name": "腾讯云 DNSPod",
        "acme_param": "dns_tencent",
        "fields": [
            {"key": "Tencent_SecretId", "label": "SecretId", "type": "text"},
            {"key": "Tencent_SecretKey", "label": "SecretKey", "type": "password"}
        ]
    },
    "cf": {
        "name": "Cloudflare",
        "acme_param": "dns_cf",
        "fields": [
            {"key": "CF_Token", "label": "API Token", "type": "text"}
        ]
    },
    "huaweicloud": {
        "name": "华为云 DNS",
        "acme_param": "dns_huaweicloud",
        "fields": [
            {"key": "HUAWEICLOUD_Username", "label": "Username", "type": "text"},
            {"key": "HUAWEICLOUD_Password", "label": "Password", "type": "password"}
        ]
    },
    "porkbun": {
        "name": "Porkbun",
        "acme_param": "dns_porkbun",
        "fields": [
            {"key": "PORKBUN_API_KEY", "label": "API Key", "type": "text"},
            {"key": "PORKBUN_SECRET_API_KEY", "label": "Secret API Key", "type": "password"}
        ]
    },
    "godaddy": {
        "name": "GoDaddy",
        "acme_param": "dns_gd",
        "fields": [
            {"key": "GD_Key", "label": "API Key", "type": "text"},
            {"key": "GD_Secret", "label": "API Secret", "type": "password"}
        ]
    },
    "namesilo": {
        "name": "NameSilo",
        "acme_param": "dns_namesilo",
        "fields": [
            {"key": "Namesilo_Key", "label": "API Key", "type": "text"}
        ]
    },
    "google": {
        "name": "Google Domains",
        "acme_param": "dns_google",
        "fields": [
            {"key": "GOOGLE_ACCESS_TOKEN", "label": "Access Token", "type": "text"}
        ]
    },
    "duckdns": {
        "name": "DuckDNS",
        "acme_param": "dns_duckdns",
        "fields": [
            {"key": "DUCKDNS_TOKEN", "label": "Token", "type": "text"}
        ]
    },
    "linode": {
        "name": "Linode",
        "acme_param": "dns_linode",
        "fields": [
            {"key": "LINODE_API_KEY", "label": "API Token", "type": "text"}
        ]
    }
}


# ══════════════════════════════════════════════════════════════════════
# 第三方 DNS 凭据的独立存放（P1-20）
# ══════════════════════════════════════════════════════════════════════
#
# 为什么必须拆出来
# ----------------
# 第三方 DNS 服务商（腾讯云 / Cloudflare / 华为云 / Porkbun / GoDaddy …）
# 的 API token 原来**明文存在共享配置**里：
#     /etc/nftables/nftables-web-config.json   0640 root:nftweb
#
# 0640 的含义是「nftweb 组可读」。而认证网关为了降权已经降到 nftweb
# 用户 —— 它读得到整份共享配置，于是**服务商的 API token 也一起被
# 降权后的进程读到了**。
#
# 拿到 Cloudflare token 就能改 DNS 记录（把网关的域名指到攻击者的机器，
# 配上自己的证书就能劫持认证网关）；拿到腾讯云 SecretKey 就能改 DNSPod；
# 拿到 Porkbun API Key 就能改 DNS 记录 —— 总之都是「把合法入口换成
# 攻击者的机器」的能力。
#
# 拆开之后：
#     共享配置           0640 root:nftweb  ← 只有「非机密」留在里面
#     凭据独立文件      0600 root:root     ← 只有面板(root)读得到
#
# 向后兼容
# --------
# 升级前的老配置里凭据就在 `reverse_proxy.dns_credentials`。
# 升级后：
#   · 读到它 ⇒ 立刻搬进独立文件（读时迁移），用户不用重新配一遍；
#   · 搬进独立文件成功后 ⇒ 把共享配置里的明文**抹掉**并落盘
#     （只是「搬走」不删掉等于漏洞换了个地方）；
#   · 搬不进去（写不进独立文件）⇒ **保留原值继续用**，绝不把用户的
#     凭据弄丢（凭据没了 = 所有证书续期失败），并明确记日志。

DNS_CREDENTIALS_PATH = os.environ.get(
    "NFTABLES_WEB_DNS_CREDENTIALS_FILE",
    "/etc/nftables/nftables-web-dns-credentials.json")
# 凭据文件的目标权限：0600 root:root。
# 与 _CONFIG_FILE_MODE（0640）**故意不同** —— 共享配置要给网关读，
# 凭据文件只给面板读。
DNS_CREDENTIALS_MODE = 0o600


class DnsCredentialsStoreError(RuntimeError):
    """第三方 DNS 凭据无法安全落盘（独立 0600 文件写不进去）。

    为什么要有这个异常而不是静默降级
    ------------------------------
    「写不进独立文件」只有两条出路：
      · 把凭据退回共享配置 ⇒ 降权后的网关又读得到 ⇒ 漏洞原样保留；
      · 丢掉凭据 ⇒ 所有证书续期失败。
    两条都不能接受，所以只能**报错**，让用户知道「凭据没存上」，
    而不是回一句「保存成功」。
    """


def _load_dns_credentials_store():
    """读第三方 DNS 凭据文件。读不到 / 坏掉 → 空字典（并记日志）。

    ⚠️ 读不到**不等于**没有凭据：文件可能还没建（第一次用），
    也可能权限/属主不对读不了。所以这里只返回空字典，
    由调用方决定要不要报错 —— 绝不能在这里把「读不到」当成
    「用户没配过」而覆盖掉已有的凭据。
    """
    try:
        with open(DNS_CREDENTIALS_PATH, 'r') as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError) as e:
        print(f'[ERROR] DNS 凭据文件读取失败（{DNS_CREDENTIALS_PATH}: '
              f'{type(e).__name__}: {e}）—— 按「没有凭据」处理，'
              f'请检查该文件的权限与内容', flush=True)
        return {}
    if not isinstance(data, dict):
        print(f'[ERROR] DNS 凭据文件内容不是对象（{DNS_CREDENTIALS_PATH}），'
              f'已忽略', flush=True)
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)}


def _save_dns_credentials_store(store):
    """把第三方 DNS 凭据写进独立文件（0600 root:root，原子替换）。

    落盘即正确 + 不跟随软链 + 原子换名
    --------------------------------
      · tmp 用 os.open(O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW, 0600) 建：
        - O_EXCL：不会覆盖任何已存在的东西（也不会被抢占的名字骗到）；
        - O_NOFOLLOW：万一 tmp 是软链，**不跟随**它写；
        - 0600：内容落盘那一刻别的本地用户就读不到；
      · os.replace 原子换名：读者要么看到旧文件、要么看到新文件。
    """
    directory = os.path.dirname(DNS_CREDENTIALS_PATH) or '.'
    tmp_path = f"{DNS_CREDENTIALS_PATH}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    payload = json.dumps(store, indent=2, ensure_ascii=False)
    try:
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as e:
            # 目录建不出来（权限不足 / 父路径不是目录）也必须走同一条
            # 错误路径 —— 不能让 OSError 直接冒出去（调用方只认
            # DnsCredentialsStoreError）。
            raise DnsCredentialsStoreError(
                f'无法创建 DNS 凭据文件所在目录 {directory}: {e}') from e
        fd = os.open(tmp_path,
                     os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     DNS_CREDENTIALS_MODE)
        try:
            with os.fdopen(fd, 'w') as f:
                fd = None
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        # fchmod：os.open 的 mode 会被 umask 削掉两位，这里补回来，
        # 保证「落盘那一刻」就是 0600（而不是 0400/0000）。
        try:
            os.chmod(tmp_path, DNS_CREDENTIALS_MODE)
        except OSError as e:
            print(f'[WARN] 设置凭据文件权限失败（{tmp_path}: {e}）', flush=True)
        # 属主固定 root:root —— 只有面板（root）读得到。
        try:
            os.chown(tmp_path, 0, 0)
        except (OSError, AttributeError):
            # 非 root 环境（测试沙箱）下没有权限，属主保持现状即可
            pass
        os.replace(tmp_path, DNS_CREDENTIALS_PATH)
    except OSError as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise DnsCredentialsStoreError(
            f'无法写入 DNS 凭据文件 {DNS_CREDENTIALS_PATH}: {e}') from e
    return True


def _merge_dns_credentials(store, extra):
    """合并凭据：extra 里的同名 provider 覆盖 store 里的（用户刚填的值最新）。"""
    merged = {k: v for k, v in (store or {}).items() if isinstance(v, dict)}
    for pid, creds in (extra or {}).items():
        if isinstance(creds, dict) and creds:
            merged[pid] = creds
    return merged


def _dns_credentials_view(rp):
    """凭据视图 = 独立文件里的 + 存量共享配置里还没迁走的。

    存量配置（升级上来的机器）里的凭据还在 `rp["dns_credentials"]`。
    这里把它们**并进视图**，这样：
      · 界面上的「已配置」状态是对的；
      · 证书续期能拿到凭据（不会因为「搬文件失败」就停摆）。
    """
    view = {}
    store = _load_dns_credentials_store()
    for pid, creds in store.items():
        if isinstance(creds, dict) and creds:
            view[pid] = creds
    legacy = rp.get("dns_credentials")
    if isinstance(legacy, dict):
        for pid, creds in legacy.items():
            if isinstance(creds, dict) and creds and not view.get(pid):
                view[pid] = creds
    return view


def _get_dns_credentials(rp, provider_id):
    """获取某 DNS 提供商的凭证，阿里云自动从 DDNS 配置读取"""
    if provider_id == "ali":
        ak_id, ak_secret = _acme_load_aliyun_credentials()
        if ak_id and ak_secret:
            return {"Ali_Key": ak_id, "Ali_Secret": ak_secret}
        return None
    stored = rp.get("dns_credentials", {}).get(provider_id, {})
    return stored if stored else None


def _get_rp_config():
    """获取 reverse_proxy 配置段，确保结构完整"""
    config = load_config()
    # 配置文件被手工改坏时 reverse_proxy 可能不是 dict，
    # setdefault 不会纠正已存在的错误类型，必须显式校验
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        print("[WARNING] reverse_proxy 结构非法，已重置", flush=True)
        rp = {}
        config["reverse_proxy"] = rp
    if not isinstance(rp.get("rules"), list):
        rp["rules"] = []
    if not isinstance(rp.get("certificates"), list):
        rp["certificates"] = []
    rp.setdefault("settings", dict(RP_DEFAULT_SETTINGS))
    # P1-20：凭据视图来自独立文件（0600），存量共享配置里的那份并进来。
    # 真正的「搬走 + 抹掉明文」由 _migrate_dns_credentials_on_startup()
    # 在启动时做一次（读路径不该有副作用）。
    rp["dns_credentials"] = _dns_credentials_view(rp)
    return config, rp


def _sync_local_domain_resolution(config, lan_ip=None):
    """把「证书的基础域名」写成本机 dnsmasq 的本地解析。

    为什么需要（2026-11-17）：
      host 分发入口挂的是**域名**（如 siyuan.example.com）。
      内网客户端用域名访问时，公网 DNS 把它指到公网 IP（或别的机器），
      要么绕不出去（NAT 回环不通），要么落到不对的机器上。
      ⇒ 让本机 dnsmasq 把这个域名（及其所有子域）直接答成本机 LAN IP。

    ⚠️ 目标 IP 取**内核此刻实际持有**的 LAN 地址，不取配置里的旧值 ——
       机器换过 IP（DHCP 换租）时，写进去的旧 IP 就是一条骗人的解析。

    返回 {'ok': bool, 'message': str}。失败**不影响**其它功能 ——
      DNS 解析写不进去，不该让整个保存动作失败。
    """
    domain = _rp_base_domain(config)
    if not lan_ip:
        lan_if = str(config.get('lan_if') or 'br-lan').strip() or 'br-lan'
        lan_ip = _lan_bind_address(lan_if, retries=1, wait=0)
    if domain and not lan_ip:
        return {'ok': False, 'message': '探测不到本机 LAN 地址，未写本地解析'}
    try:
        result = dhcp_hosts.set_local_domain_resolution(domain, lan_ip or '')
    except dhcp_hosts.DhcpWriteError as e:
        print('[WARN] 本地解析同步失败（不影响其它功能）: %s' % e, flush=True)
        return {'ok': False, 'message': str(e)}
    except Exception as e:          # noqa: BLE001
        print('[WARN] 本地解析同步异常（不影响其它功能）: '
              '%s: %s' % (type(e).__name__, e), flush=True)
        return {'ok': False, 'message': '%s: %s' % (type(e).__name__, e)}
    if result.get('changed'):
        print('[INFO] 本地解析已同步: %s → %s（%s）'
              % (result.get('domain') or '(已清空)', result.get('ip'),
                 (result.get('reload') or {}).get('message', '')), flush=True)
    return {'ok': True,
            'message': (result.get('reload') or {}).get('message', '')}


def _save_rp_config(config):
    """保存包含 reverse_proxy 的完整配置"""
    # 落盘前把 host 分发的派生值物化（base_domain / cookie_domain）。
    #
    # 为什么必须在这里做：认证服务（auth_gateway.py）是**另一个进程**，
    # 它只读这份 JSON，不会去解析证书 —— 所以「cookie 共享域」必须**已经
    # 在文件里**，而不是只活在面板的内存里。
    #
    # 漏了这一步的后果很隐蔽：面板的 API 返回 base_domain=example.com
    # （接口层会现算，看着一切正常），但认证服务读到的是空的 →
    # 下发的 cookie 没有 Domain 属性 → 浏览器按 host 各自存 →
    # **跨子域每换一个域名就要重登一次**，而面板上完全看不出来。
    #
    # 只做一次：_rp_sync_base_domain 只在 settings 里**没有**这两个键时补，
    # 用户手动清空之后就不会被改回来。
    _rp_sync_base_domain(config)
    # 证书/基础域名变了 ⇒ 本地解析跟着变（内网客户端按域名访问时才能落到本机）。
    # 失败只记日志，不让整个保存失败 —— 解析写不进去不该挡住其它配置落盘。
    _sync_local_domain_resolution(config)
    # ── P1-20：凭据不写进共享配置 ──────────────────────────────────
    #
    # 共享配置是 0640 root:nftweb，网关（降权到 nftweb）读得到。
    # 凭据必须只落在 0600 root:root 的独立文件里。
    #
    # 顺序：**先写独立文件，写成功了才把它从共享配置里摘掉**。
    # 反过来做（先摘再写）一旦写失败，凭据就没了 ——
    # 所有证书续期失败，而且再也读不回来。
    rp = config.get("reverse_proxy")
    if isinstance(rp, dict) and rp.get("dns_credentials"):
        creds = rp.get("dns_credentials")
        try:
            merged = _merge_dns_credentials(_load_dns_credentials_store(), creds)
            _save_dns_credentials_store(merged)
        except DnsCredentialsStoreError:
            # 写不进去 ⇒ 共享配置里那份**原样保留**（不能丢凭据），
            # 并把异常抛出去：调用方要告诉用户「没存上」，
            # 而不是回一句「保存成功」（降权网关照样读得到明文）。
            print(f'[ERROR] DNS 凭据未能写入独立文件 {DNS_CREDENTIALS_PATH}，'
                  f'凭据仍留在共享配置中（未落盘新配置）', flush=True)
            raise
        rp.pop("dns_credentials", None)
    save_config(config)


def _scrub_dns_credentials_from_file(path):
    """把某个配置副本文件里的第三方 DNS 凭据抹掉（用于 .backup）。

    为什么连 .backup 也要清
    ----------------------
    .backup 是共享配置的**同权限副本**（640 root:nftweb）。主文件清了
    而备份留着 ⇒ 凭据照样能被降权后的网关进程读到 ——
    漏洞等于没修。

    返回 True 表示确实改过。
    """
    try:
        with open(path, 'r') as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return False
    rp = data.get("reverse_proxy")
    if not isinstance(rp, dict) or not rp.get("dns_credentials"):
        return False
    rp.pop("dns_credentials", None)
    tmp_path = path + '.tmp'
    try:
        _ensure_file_mode(tmp_path, _CONFIG_FILE_MODE)
        with open(tmp_path, 'w') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, _CONFIG_FILE_MODE)
        os.replace(tmp_path, path)
        return True
    except OSError as e:
        print(f'[ERROR] 清理 {path} 里的 DNS 凭据失败: {e}', flush=True)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return False


def _migrate_dns_credentials_on_startup():
    """启动时把存量共享配置里的第三方 DNS 凭据迁到独立 0600 文件。

    为什么必须在启动时做
    ------------------
    升级上来的机器，磁盘上的共享配置里**还带着**明文凭据。
    只在「用户保存反代配置」时才迁 ⇒ 用户不碰那个页面，漏洞就一直挂着；
    而网关进程（降权到 nftweb）读得到 640 root:nftweb 的共享配置，
    于是服务商的 API token 一直对降权进程可见。

    失败不阻断启动：凭据还在老地方（**没丢**），只是没迁成，
    并明确记日志说明「凭据仍在共享配置里」。
    """
    try:
        config = load_config()
    except Exception as e:
        print(f'[MIGRATE] DNS 凭据迁移跳过（读配置失败: '
              f'{type(e).__name__}: {e}）', flush=True)
        return False
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        return False
    legacy = rp.get("dns_credentials")
    if not isinstance(legacy, dict) or not legacy:
        return False
    try:
        merged = _merge_dns_credentials(_load_dns_credentials_store(), legacy)
        _save_dns_credentials_store(merged)
    except DnsCredentialsStoreError as e:
        print(f'[MIGRATE] DNS 凭据迁移失败（{e}）—— 凭据仍在共享配置里，'
              f'未迁移（功能不受影响，但降权后的网关进程仍能读到这些 token）',
              flush=True)
        return False
    # 凭据已经在独立文件里了 ⇒ 把共享配置里的明文抹掉并落盘
    rp.pop("dns_credentials", None)
    try:
        save_config(config)
    except Exception as e:
        print(f'[MIGRATE] 清理共享配置里的 DNS 凭据失败（{type(e).__name__}: {e}）'
              f'—— 凭据已迁到独立文件，但共享配置里仍有一份明文', flush=True)
        return False
    # .backup 是共享配置的同权限副本，里面也有一份明文 ⇒ 一起清
    _scrub_dns_credentials_from_file(CONFIG_PATH + '.backup')
    print(f'[MIGRATE] 第三方 DNS 凭据已迁到 {DNS_CREDENTIALS_PATH}'
          f'（0600 root:root），共享配置里的明文已清除', flush=True)
    return True


@app.errorhandler(DnsCredentialsStoreError)
def _handle_dns_credentials_store_error(e):
    """凭据文件写不进去时的统一应答。

    为什么单独一个 handler：_save_rp_config 有十来个调用点，
    在每个调用点手写 try/except 迟早会漏一个 —— 漏掉的那个就是
    「静默把凭据退回共享配置」的那条路。统一抛 + 统一格式化，改一处全覆盖。

    这次操作整体中止（共享配置**没有**被写）：要么凭据安全落盘，
    要么整个操作不做 —— 不能出现「一半改了、一半没改」。
    """
    print(f'[ERROR] DNS 凭据保存失败: {e}', flush=True)
    return jsonify({
        'success': False,
        'code': 'DNS_CREDENTIALS_STORE_FAILED',
        'message': ('第三方 DNS 凭据未能安全保存（无法写入独立凭据文件），'
                    '已中止本次操作。凭据没有丢失，仍保留在原处；'
                    '详情请查看面板日志。'),
    }), 500


def _find_rp_rule(rp, rule_id):
    """按 id 查找反代规则"""
    for r in rp.get("rules", []):
        if r["id"] == rule_id:
            return r
    return None


def _find_rp_cert(rp, cert_id):
    """按 id 查找证书"""
    for c in rp.get("certificates", []):
        if c["id"] == cert_id:
            return c
    return None


def _next_id(prefix, existing_ids):
    """生成下一个可用 ID，格式 prefix_001"""
    nums = []
    for rid in existing_ids:
        m = re.search(r'(\d+)$', rid)
        if m:
            nums.append(int(m.group(1)))
    n = max(nums) + 1 if nums else 1
    return f"{prefix}_{n:03d}"


def _cert_key_pair_ok(cert_path, key_path):
    """校验证书与私钥是否配对，返回 (是否配对, 失败原因)。

    为什么必须校验
    --------------
    上传/重传原来只做了域名正则 + 三字段非空，然后把文件直接落盘。
    传错私钥（很容易：同一域名换证书时把两个文件选反了）的话，nginx 会
    拿着不匹配的 key 做 TLS 握手 —— 表现是浏览器一个证书错误，
    而面板这边 expires_at 正常、UI 照样显示「● 有效」，排障方向会被
    完全带偏到「是不是 nginx 配置错了」。

    做法是比较两边的公钥：`openssl x509 -pubkey` 取证书里的公钥，
    `openssl pkey -pubout` 取私钥推导出的公钥。用 pkey 而不是 rsa，
    是为了 RSA / ECDSA 两种私钥都能过。
    """
    if not (cert_path and key_path and os.path.exists(cert_path)
            and os.path.exists(key_path)):
        return False, "证书或私钥文件不存在"
    try:
        c = subprocess.run(["openssl", "x509", "-in", cert_path, "-noout", "-pubkey"],
                           capture_output=True, text=True, timeout=10)
        k = subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout"],
                           capture_output=True, text=True, timeout=10)
    except Exception as e:
        # 校验不了不等于校验失败 —— openssl 缺失等环境问题不该拦住用户存证书
        return True, f"无法校验（{type(e).__name__}），已跳过"
    if c.returncode != 0:
        return False, "证书文件无法解析（可能不是 PEM 格式的 x509 证书）"
    if k.returncode != 0:
        return False, "私钥文件无法解析（可能不是 PEM 格式的私钥）"
    pub_c = "".join(c.stdout.split())
    pub_k = "".join(k.stdout.split())
    if pub_c != pub_k:
        return False, "证书与私钥不配对（两个文件的公钥不一致）"
    return True, "配对正常"


def _get_cert_expiry(cert_path):
    """用 openssl 读取证书过期时间，返回 (expires_at_str, days_remaining)"""
    if not cert_path or not os.path.exists(cert_path):
        return None, -1
    try:
        result = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-enddate", "-issuer", "-subject"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return None, -1
        output = result.stdout
        m = re.search(r"notAfter=(.+)", output)
        if not m:
            return None, -1
        raw = m.group(1).strip()
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                dt = datetime.datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return None, -1
        expires_at = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        now = datetime.datetime.utcnow()
        days_remaining = (dt - now).days
        return expires_at, days_remaining
    except Exception:
        return None, -1


# 本面板生成/管理的 nginx 文件标记。conf.d/*.conf 会被 include 进 http 上下文，
# 所以标记本身也必须是合法 nginx 注释。
RP_CONF_MARKER = "# Managed by nftables-web-v2"

# nginx 服务控制脚本。集中成一个常量：OpenWrt 是 /etc/init.d/nginx，
# 普通 Linux 发行版是 systemctl，散落硬编码会让非 OpenWrt 部署直接失败
# （FileNotFoundError），也让测试无法替换。
NGINX_INIT_PATH = os.environ.get(
    "NFTABLES_WEB_NGINX_INIT", "/etc/init.d/nginx")

GATEWAY_CONF_NAME = "00-nftables-web-gateway.conf"
GATEWAY_CONF_MARKER = "# Managed by nftables-web-v2 auth gateway"
# 「配置写了但端口没起来」的标准说法。调用方靠这个前缀把失败归类成
# GATEWAY_NOT_LISTENING —— 这段文案只由本模块自己拼，不含任何用户输入，
# 所以用前缀匹配分类是安全的（不同于拿用户内容做子串判断）。
GATEWAY_NOT_LISTENING_MSG = '网关配置已下发但 {port} 端口没有真正监听'
# 网关专用 SSL 会话缓存区。名字必须与机器上其它 server 块（如 OpenWrt LuCI 的
# shared:SSL:32k）不同 —— nginx 共享内存区名全局唯一，同名不同大小会让整份配置
# 加载失败，表现为「网关端口起不来」而不是任何明确报错。
GATEWAY_SSL_ZONE = "SSLGATEWAY"
GATEWAY_SSL_CACHE_SIZE = "10m"

# 认证端点的请求体上限。
#
# 2026-10-16 .224 实测（未认证、6 条 curl 即可复现）：
# /auth/* 这几个 location 原本都没有 client_max_body_size，落到 nginx 全局默认
# 128M。登录请求体实际只有 {"password":"..."} 几百字节，于是 6 个并发 100M 的
# POST /auth/login 就能把 auth_gateway 的 Python 进程顶到 RSS 461MB：
#     Out of memory: Killed process (python3) anon-rss:461600kB
# 进程被内核 OOM kill 之后**没有任何机制把它拉起来**，/auth/* 全部 502，
# 公网入口彻底断掉，只能人工重启网关。
#
# 注意 OOM 吃掉的是 RAM 而不是那块 overlay：OpenWrt 的 /var 是指向 /tmp 的
# 软链，nginx 的请求体临时文件落在 tmpfs 上。定位问题时别盯着 df / 看错盘。
#
# 8K 对认证端点绰绰有余（密码字段本身还有长度限制），且与真实用途差了三个数量级。
GATEWAY_AUTH_MAX_BODY = "8K"

# 网关配置块由 /api/gateway/config **独占**。
#
# 为什么必须划清边界：/api/config（面板上到处都在点的「保存配置」）是无字段白名单的
# 全量 merge，它写 gateway_enabled 时**不会**下发 nginx。.224 实测就是这么坏的：
#   1) 反代管理页点「保存网关配置」，前端表单还是硬编码默认值 false
#      → /api/gateway/config 删掉 00-nftables-web-gateway.conf 并 reload
#      → 8443 无人监听，公网唯一入口没了，接口回 200「已停用」
#   2) 别的页面点「保存配置」，把 gateway_enabled=true 写回磁盘，但不下发
#   结果：磁盘 true、面板「已启用」、conf 文件不存在、8443 死，且无任何机制收敛
#
# 所以这块字段只认自己的端点：/api/config 一律剔除（并回报剔了哪些），
# /api/gateway/config 才允许改 —— 那边改完会真的下发 nginx 并校验结果。
GATEWAY_OWNED_CONFIG_KEYS = frozenset({
    'gateway_enabled',
    'gateway_port',
    'auth_api_port',
    'auth_session_timeout',
    'auth_absolute_timeout',
    # 禁止 IP / 未知域名直连与网关主域名同属网关配置块，只认本端点下发。
    'gateway_reject_direct_ip',
    'gateway_domain',
    'auth_lan_bypass',
})

# reverse_proxy 有独立的写路径（/api/reverse-proxy/*），不归 /api/config 管。
#
# 2026-10-21 .1 实测事故（根因）：
#   前端把整份 config（含 reverse_proxy）原样回传 POST /api/config，
#   而它那份 reverse_proxy 是**页面加载时的旧快照**。
#   post_config 里 `new_cfg.update(incoming)` 是整份覆盖，
#   于是磁盘上刚建好的反代规则和证书被旧快照**静默清空**：
#   .1 上 14:06:22 那次保存，把 13:41–13:42 建的 2 条规则 + 1 张阿里云证书
#   变成了 0 条 0 张（14:12 现场：主文件 0+0，.backup 2+1，.backup 是
#   save_config 落盘前拷的 ⇒ 唯一写者就是那一次 POST）。
#
# 责任在后端**接受了**它，不在前端「顺手带上了」：
# reverse_proxy 有自己的 CRUD 端点、有自己的部署逻辑，
# /api/config 这条路径根本不该碰它。
RP_OWNED_CONFIG_KEYS = frozenset({
    'reverse_proxy',
})

# 独立反代配置块由 /api/standalone-proxy/* 独占。
# /api/config 整份覆盖时必须剔除，否则旧快照会静默清空独立反代规则。
STANDALONE_PROXY_OWNED_CONFIG_KEYS = frozenset({
    'standalone_proxy',
})

# TOTP 动态端口敲门配置块由 /api/totp-knock/* 独占。
# /api/config 整份覆盖时必须剔除，防旧快照静默清空 TOTP 配置。
TOTP_KNOCK_OWNED_CONFIG_KEYS = frozenset({
    'totp_knock',
})

# SPA 单包授权配置块由 /api/spa/* 独占。
SPA_OWNED_CONFIG_KEYS = frozenset({
    'spa',
})

# WireGuard 配置块实际存储键是 wg_vpn，由 /api/wg/* 独占；
# 同时兼容历史/外部可能传入的 wg 别名，均不接收。
WG_OWNED_CONFIG_KEYS = frozenset({
    'wg_vpn',
    'wg',
})

# 敲门成功通知配置块由 /api/knock-notify/* 独占。
KNOCK_NOTIFY_OWNED_CONFIG_KEYS = frozenset({
    'knock_notify',
})

# /api/config 的 GET 为了让前端显示「实际状态」会多给这几个键，而前端把整个
# config 对象原样回传 POST。它们是**只读视图**，落盘就是污染配置。
READONLY_CONFIG_KEYS = frozenset({
    'success',
    'luci_actual',
    'luci_ports_listening',
    'gateway_actual',
    # 版本号不是配置字段，只是「这份快照是什么时候拿的」的凭据
    'config_rev',
    # ⚠️ auth_token_epoch 是**安全状态**，不是普通设置。
    #
    # 它的语义是「改密码后作废全部会话」的世代号：改密码时 +1，
    # 所有签发时带旧世代号的令牌一律作废。它**只能**由改密码路径写。
    #
    # 之前它不在任何名单里，于是通用 POST /api/config 能改它 —— 实测
    # （.233）：`POST /api/config {"auth_token_epoch": 999}` 返回 200
    # 「配置已保存」，落盘真的变成 999，而且三个剔除名单
    # (ignored_gateway_fields / ignored_readonly_fields /
    # ignored_rp_fields) 全是空的。
    #
    # 危害是双向的：
    #   ① 调**大** → 立刻作废所有人的会话（DoS）
    #   ② 调**小 / 调回旧值** → 撤销「改密码作废全部会话」的保证，
    #      被作废的令牌可以复活
    #
    # 它确实会被 GET /api/config 返回（前端要显示「当前世代」），
    # 所以完全符合 READONLY 的语义：可读、不可经通用路径落盘。
    'auth_token_epoch',
})


def _config_rev(config):
    """配置版本号 —— 给 /api/config 的整份覆盖加一道防呆闸。

    2026-10-21 .1 事故的第二个环节：前端提交的是**页面加载那一刻**的整份快照。
    这期间如果配置被改过（另一台设备、另一个标签页、或者反代页的写操作），
    这次保存会把那些改动静默覆盖掉，而且没有任何提示。
    config_rev 让前端把它拿到的版本号带回来，服务端比对不一致就拒收（409），
    逼前端重新加载。

    **只对「/api/config 拥有的字段」算版本号**：reverse_proxy 这类有独立
    写路径的子树不参与计算。否则反代页改一条规则就会让配置页的快照失效，
    保存时莫名 409 —— 而那份数据本来就不会被 /api/config 写。

    ⚠️ 2026-11-05（用户拍板 P1-24）：**没带 config_rev 的调用现在也会被拒**
    （409 CONFIG_REV_REQUIRED）。原来是为了兼容第三方脚本 / curl / 旧版前端
    而放行的，理由是「主防线是反向代理字段的无条件剔除，版本闸只是纵深防御」
    —— 但不带版本号的调用恰恰是最可能用**旧快照**覆盖新配置的那一类
    （脚本往往拿一份手抄的配置）⇒ 这里从纵深防御升为主防线。
    """
    payload = {k: v for k, v in (config or {}).items()
               if k not in RP_OWNED_CONFIG_KEYS}
    try:
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        blob = repr(sorted(payload.keys()))
    return hashlib.sha256(blob.encode('utf-8')).hexdigest()[:16]


# ══════════════════════════════════════════════════════════════════════
# LuCI 80/443 开关
#
# 80/443 不是本项目的：它们是 OpenWrt 自带 LuCI 的两个 server 段
#     nginx._lan            listen 443 ssl   （带 restrict_locally，只放行内网段）
#     nginx._redirect2ssl   listen 80        （302 跳转，**没有任何限制**）
# 本项目的反代在 8443（conf.d/00-nftables-web-gateway.conf，模板里是无条件
# include，与 LuCI 无关）。
#
# 为什么关：个人宽带用不上 LuCI，8443 已经承担管理入口。少两个监听口是净收益。
# 为什么默认关：公网设备上「默认不监听」才是安全默认，需要时再从面板打开。
#
# 实现注意（都是 .224 真机踩出来的）：
#   1. /etc/nginx/uci.conf 是**符号链接** → /var/lib/nginx/uci.conf。
#      重新渲染要删的是链接的**目标**，删链接本身会让 nginx_init 的
#      `if [ -e "${UCI_CONF}" ]` 判假、回落到 /etc/nginx/nginx.conf，
#      结果是 LuCI 没了但日志里看不出原因。删目标就没事。
#   2. 光 `uci set .../enabled=0` 没用 —— 这个 uci-nginx 不认 enabled 选项，
#      实测毫无效果。只能把整个 section 拿掉。
#   3. 改完必须 `nginx-util init_lan` 重新渲染，`/etc/init.d/nginx restart`
#      自己也会调它，但保险起见显式先渲染再 reload。
#   4. 关掉之后这台机器上只剩 SSH 和 5443 面板 —— 两者都不依赖 LuCI。
# ══════════════════════════════════════════════════════════════════════

LUCI_CONF_PATH = os.environ.get(
    "NFTABLES_WEB_LUCI_CONF", "/etc/config/nginx")
LUCI_RENDERED_PATH = os.environ.get(
    "NFTABLES_WEB_LUCI_RENDERED", "/var/lib/nginx/uci.conf")  # /etc/nginx/uci.conf 指向它
LUCI_SNAPSHOT_PATH = os.environ.get(
    "NFTABLES_WEB_LUCI_SNAPSHOT", "/etc/nftables/nginx-luci.snapshot")
NGINX_UTIL_PATH = os.environ.get(
    "NFTABLES_WEB_NGINX_UTIL", "/usr/bin/nginx-util")
LUCI_SECTIONS = ('_lan', '_redirect2ssl')
# ── uhttpd 版 LuCI（OpenWrt 24.10+ / 25.12）────────────────────────
# 2026-10-20 在 .166（OpenWrt 25.12.5）实测：LuCI **不再由 nginx 提供**，
# 而是由 uhttpd 提供 —— /etc/config/nginx 里根本没有 _lan / _redirect2ssl 段，
# 80/443 全被 uhttpd 占着。
#
# ⇒ 上面那套「改 /etc/config/nginx 再 reload nginx」在这台机器上**完全无效**：
#   · 找不到 _lan 段 → 面板判定「LuCI 本来就没开」→ 什么都不做
#   · 面板的 luci_actual 报 False，但 80/443 其实在听 ⇒ **误报**
# 而且 setup.sh 的 close_luci_ports() 报的「✅ LuCI 80/443 已关闭」是假的。
#
# uhttpd 这条路的开关点（实测自 /etc/init.d/uhttpd）：
#     config_get_bool enabled "$cfg" 'enabled' 1
#     [ $enabled -gt 0 ] || return
# ⇒ `uci set uhttpd.<段>.enabled=0` + `uci commit uhttpd` ⇒ **开机也不起**；
# 再 stop 掉当前实例，80/443 立刻释放。
# 再加一句"没有这一项时默认是启用(=1)"，所以读不到时不能当"已关"。
UHTTPD_CONF_PATH = os.environ.get(
    "NFTABLES_WEB_UHTTPD_CONF", "/etc/config/uhttpd")
UHTTPD_INIT_PATH = os.environ.get(
    "NFTABLES_WEB_UHTTPD_INIT", "/etc/init.d/uhttpd")
UCI_BIN_PATH = os.environ.get(
    "NFTABLES_WEB_UCI_BIN", "/sbin/uci")
# 本项目网关监听的端口：关 LuCI 时它必须照常在听，否则就是改坏了
GATEWAY_PORT = 8443


def _uci_conf_text(path=None):
    # 默认值刻意写成 None：写成 `path=LUCI_CONF_PATH` 会在**函数定义时**求值，
    # 之后改模块级常量不再生效 —— 测试改不动路径，线上换路径也换不掉。
    path = path or LUCI_CONF_PATH
    try:
        with open(path, 'r', errors='ignore') as f:
            return f.read()
    except OSError:
        return ''


def _uci_section_names(text):
    """列出 /etc/config/nginx 里所有 section 名字（按出现顺序）"""
    names = []
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith('config '):
            continue
        parts = s.split(None, 2)
        if len(parts) >= 3:
            nm = parts[2].strip()
            if nm.startswith("'") and nm.endswith("'") and len(nm) >= 2:
                nm = nm[1:-1]
            names.append(nm)
    return names


def _uci_strip_sections(text, drop):
    """从 /etc/config/nginx 文本里删掉指定 section 整块。

    刻意不碰 `uci delete` 子命令：uci 的 delete 在多行 option / list 场景下
    容易留下半截配置，而这个文件的 section 结构简单（config 行为块首），
    按行块切更可控。
    """
    out, skipping = [], False
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if s.startswith('config '):
            parts = s.split(None, 2)
            nm = parts[2].strip() if len(parts) >= 3 else ''
            if nm.startswith("'") and nm.endswith("'") and len(nm) >= 2:
                nm = nm[1:-1]
            skipping = nm in drop
        if not skipping:
            out.append(line)
    return ''.join(out)


def _luci_snapshot():
    """留一份原始 /etc/config/nginx，供「重新打开 LuCI」时还原。

    只在快照不存在时写 —— 反复开关不能把被用户改过的配置覆盖成最初的版本。
    """
    if os.path.exists(LUCI_SNAPSHOT_PATH):
        return True
    try:
        os.makedirs(os.path.dirname(LUCI_SNAPSHOT_PATH), exist_ok=True)
        shutil.copy(LUCI_CONF_PATH, LUCI_SNAPSHOT_PATH)
        os.chmod(LUCI_SNAPSHOT_PATH, 0o600)
        return True
    except OSError as e:
        print(f'[WARN] LuCI 配置快照失败（关闭后无法自动还原）: {e}', flush=True)
        return False


def _luci_ports_listening():
    """当前 80/443 是否真在监听。用真实端口状态判断，不看配置文件。"""
    listening = set()
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            for info in socket.getaddrinfo('127.0.0.1', 0, fam,
                                          socket.SOCK_STREAM, socket.SOL_TCP):
                pass
        except OSError:
            pass
    # 用 /proc/net/tcp(+6) 直读：不依赖 ss/netstat，BusyBox 也一样
    for f in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            with open(f) as fh:
                next(fh, None)
                for ln in fh:
                    cols = ln.split()
                    if len(cols) < 4 or cols[3] != '0A':   # 0A = LISTEN
                        continue
                    port = int(cols[1].split(':')[1], 16)
                    if port in (80, 443):
                        listening.add(port)
        except (OSError, ValueError, IndexError):
            continue
    return listening


def _luci_reload_nginx(what):
    """重新渲染 uci.conf 并 reload nginx。返回 (ok, 说明)。"""
    if not os.path.exists(NGINX_UTIL_PATH):
        return False, f'{NGINX_UTIL_PATH} 不存在（非 OpenWrt / 未装 nginx-full）'
    # 删的是渲染产物的**目标**，不是 /etc/nginx/uci.conf 那个符号链接
    try:
        if os.path.exists(LUCI_RENDERED_PATH):
            os.unlink(LUCI_RENDERED_PATH)
    except OSError as e:
        return False, f'清理旧渲染产物失败: {e}'
    try:
        r = subprocess.run([NGINX_UTIL_PATH, 'init_lan'],
                           capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'nginx-util 失败: {type(e).__name__}: {e}'
    if r.returncode != 0:
        return False, f'nginx-util returncode={r.returncode}: {(r.stderr or r.stdout)[:160]}'
    # nginx -t 通过才 reload —— 语法错的话宁可保持原状，也不要把 nginx 弄挂
    try:
        t = subprocess.run(['nginx', '-t', '-c', '/etc/nginx/uci.conf',
                            '-g', 'daemon off;'],
                           capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'nginx -t 失败: {type(e).__name__}: {e}'
    if t.returncode != 0:
        return False, f'渲染结果语法错误，已保持原配置: {(t.stderr or t.stdout)[:200]}'
    try:
        subprocess.run([NGINX_INIT_PATH, 'reload'],
                       capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'reload 失败: {type(e).__name__}: {e}'
    time.sleep(1.5)
    return True, f'nginx 已重新渲染并 reload（{what}）'


def _uhttpd_conf_text():
    try:
        with open(UHTTPD_CONF_PATH, 'r', errors='ignore') as f:
            return f.read()
    except OSError:
        return ''


def _uhttpd_sections():
    """列出 /etc/config/uhttpd 里所有 `config uhttpd` 段的段名。

    uhttpd 的 init 脚本是 `config_foreach start_instance uhttpd` ——
    **每个** uhttpd 段都会起一个实例，所以要关就得**全关**，
    只关 'main' 可能漏掉别的段。
    """
    names = []
    for line in _uhttpd_conf_text().splitlines():
        s = line.strip()
        if not s.startswith('config '):
            continue
        parts = s.split(None, 2)
        if len(parts) < 3 or parts[1] != 'uhttpd':
            continue
        nm = parts[2].strip()
        if len(nm) >= 2 and nm[0] == nm[-1] and nm[0] in ("'", '"'):
            nm = nm[1:-1]
        if nm:
            names.append(nm)
    return names


def _uhttpd_serves_luci():
    """uhttpd 是不是 LuCI 的提供方。

    OpenWrt 24.10 之后 LuCI 由 uhttpd 提供，/etc/config/uhttpd 里有：
        option lua_prefix '/cgi-bin/luci=/usr/lib/lua/luci/sgi/uhttpd.lua'
    nginx 版 LuCI 走的是 /etc/config/nginx 的 _lan 段 —— 两者互斥。
    """
    return '/cgi-bin/luci' in _uhttpd_conf_text()


def _uci_get(path):
    """读一个 uci 值。读不到（选项不存在 / 没有 uci 命令）返回 None。"""
    if not os.path.exists(UCI_BIN_PATH):
        return None
    try:
        r = subprocess.run([UCI_BIN_PATH, 'get', path],
                           capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip().strip("'")


def _uhttpd_enabled():
    """uhttpd 现在是不是启用的。

    init 脚本里是 `config_get_bool enabled "$cfg" 'enabled' 1`
    ⇒ **没有这一项时默认是启用**。所以读不到必须返回 True ——
    返回 False 会让面板误判「LuCI 已关」，而它其实还开着。
    """
    secs = _uhttpd_sections()
    if not secs:
        return False
    vals = [v for v in (_uci_get(f'uhttpd.{s}.enabled') for s in secs)
            if v is not None]
    if not vals:
        return True          # 没有 enabled 选项 ⇒ 按 init 脚本默认（启用）
    return all(v.lower() in ('1', 'on', 'true', 'yes') for v in vals)


def _uhttpd_set_enabled(enabled):
    """把 uhttpd 各段的 enabled 改掉并 commit。返回 (ok, 说明)。"""
    secs = _uhttpd_sections()
    if not secs:
        return False, f'没有 {UHTTPD_CONF_PATH}，或其中没有 uhttpd 段'
    if not os.path.exists(UCI_BIN_PATH):
        return False, f'没有 {UCI_BIN_PATH}（不是 OpenWrt？）'
    for s in secs:
        val = '1' if enabled else '0'
        # ⚠️ uci set 的语法是 **`name=value` 一个参数**，
        # 不是 `uci set name value` 两个参数（那样 uci 会直接打 usage 报错）。
        # 这个错单测抓不到：测试里的假 uci 不校验参数个数 ——
        # 2026-10-20 在 .166 真机上第一次保存配置才暴露出来。
        try:
            r = subprocess.run([UCI_BIN_PATH, 'set', f'uhttpd.{s}.enabled={val}'],
                               capture_output=True, text=True, timeout=10)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
            return False, f'uci set 失败: {type(e).__name__}: {e}'
        if r.returncode != 0:
            return False, (f'uci set uhttpd.{s}.enabled 失败: '
                           f'{(r.stderr or r.stdout)[:160]}')
    try:
        r = subprocess.run([UCI_BIN_PATH, 'commit', 'uhttpd'],
                           capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'uci commit 失败: {type(e).__name__}: {e}'
    if r.returncode != 0:
        return False, f'uci commit uhttpd 失败: {(r.stderr or r.stdout)[:160]}'
    return True, f'uhttpd.enabled = {1 if enabled else 0}（已 commit）'


def _uhttpd_service(action):
    """start / stop uhttpd。返回 (ok, 说明)。

    实测 .166：`/etc/init.d/uhttpd stop` 与 `start` 的退出码都是 0
    （走 procd 的 `procd_add_reload_trigger "uhttpd"`）。
    """
    if not os.path.exists(UHTTPD_INIT_PATH):
        return False, f'{UHTTPD_INIT_PATH} 不存在'
    try:
        r = subprocess.run([UHTTPD_INIT_PATH, action],
                           capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'uhttpd {action} 失败: {type(e).__name__}: {e}'
    if r.returncode != 0:
        return False, (f'{UHTTPD_INIT_PATH} {action} returncode={r.returncode}: '
                       f'{(r.stderr or r.stdout)[:160]}')
    return True, f'uhttpd 已 {action}'


def _uhttpd_luci_open():
    """uhttpd 提供的 LuCI 此刻是不是开着。"""
    if not _uhttpd_serves_luci():
        return False
    if not _uhttpd_enabled():
        return False
    return bool(_luci_ports_listening())


def _luci_actual_state():
    """LuCI 当前**实际**是不是开着 —— 看 /etc/config/nginx 里那两段还在不在。

    这才是「实际状态」；配置文件里的 luci_enabled 只是「期望状态」。
    两者可能对不上，而且必然会对不上：
      · 升级到带 luci_enabled 的版本时，老配置里根本没这个字段，
        走 DEFAULT 取到 False，但机器上 LuCI 一直开着
      · 用户手工 uci 改了、或在 LuCI 界面里改了什么
      · 上一次切换失败，配置项已回滚而系统没跟上
    只比「配置有没有变」会漏掉以上全部情形。

    ⚠️ **两种实现都要看**（2026-10-20 在 .166 实测踩到）：
    OpenWrt 24.10 之后 LuCI 由 **uhttpd** 提供，/etc/config/nginx 里
    根本没有 _lan / _redirect2ssl 段。只看 nginx 段会得到
    「LuCI 没开」——而实际上 uhttpd 正占着 80/443，**误报**。
    后果不只是显示难看：`_luci_reconcile()` 看到「实际 == 期望」就直接
    什么都不做，于是**永远关不掉** uhttpd 版 LuCI。
    """
    names = set(_uci_section_names(_uci_conf_text()))
    if names & set(LUCI_SECTIONS):
        return True
    return _uhttpd_luci_open()


def _luci_reconcile(desired):
    """把 LuCI 实际状态调到期望状态。返回 (是否动过, 说明)。"""
    want = bool(desired)
    try:
        actual = _luci_actual_state()
    except Exception as e:
        return False, f'读 LuCI 状态失败: {e}'
    if actual == want:
        return False, '实际状态已与配置一致'
    return _apply_luci_toggle(want)


def _apply_luci_toggle(enabled):
    """按配置里的 luci_enabled 开关 LuCI 的 80/443。返回 (ok, 说明)。

    **两种实现各管各的，都要处理**（2026-10-20 在 .166 实测踩到）：

      · nginx 版 LuCI（OpenWrt ≤ 23.05）：改 /etc/config/nginx 摘/还原
        _lan / _redirect2ssl 两段，再 reload nginx
      · uhttpd 版 LuCI（OpenWrt 24.10+ / 25.12）：LuCI 由 uhttpd 提供，
        80/443 全被 uhttpd 占着 ⇒ 改 nginx 配置**完全无效**
        （.166 实测：面板 luci_actual 报 False、80/443 却在听）

    以前只处理 nginx 那一套，在 uhttpd 机器上会走「LuCI 本来就没在配置里，
    无需处理」这条分支 —— **关不掉，还报成功**。

    两套机制都存在时（不常见，但装过 luci-ssl 之类插件可能出现）
    也**两个都处理**，少一个就可能留一个口。

    ⚠️ 分流规则（不是"都跑一遍"）：
    **uhttpd 提供 LuCI 时，nginx 那一套整个不适用** ——
    /etc/config/nginx 里没有 _lan 段，nginx 管的本来就不是 LuCI 的 80/443。
    这时候跑 nginx 分支会出两个错：
      · 关闭时它报「本来就没在配置里，无需处理」（无害，但会掩盖 uhttpd 那条路）
      · **打开时它报「没有快照，无法自动还原」⇒ 假失败** ——
        uhttpd 明明能开，nginx 分支却报失败
    所以只有"uhttpd 不提供 LuCI"或"nginx 里确实还有 _lan 段（两套并存）"
    时才走 nginx 分支。
    """
    msgs = []
    ok_all = True
    text = _uci_conf_text()
    present = set(_uci_section_names(text))
    uhttpd_luci = _uhttpd_serves_luci()

    # ── 机制一：nginx 版 LuCI ──
    if present & set(LUCI_SECTIONS) or not uhttpd_luci:
        ok, msg = _nginx_luci_toggle(enabled)
        ok_all = ok_all and ok
        msgs.append(msg)

    # ── 机制二：uhttpd 版 LuCI ──
    if uhttpd_luci:
        ok, msg = _uhttpd_luci_toggle(enabled)
        ok_all = ok_all and ok
        msgs.append(msg)

    if not msgs:
        return True, ('本机没检测到 LuCI（既不是 nginx 版也不是 uhttpd 版），'
                      '无需处理')
    return ok_all, '；'.join(msgs)


def _nginx_luci_toggle(enabled):
    """nginx 版 LuCI 的开关（OpenWrt ≤ 23.05）。

    enabled=False → 从 /etc/config/nginx 摘掉 _lan / _redirect2ssl 两段
    enabled=True  → 从快照整份还原（用户中途改过 LuCI 配置也不会被覆盖，
                    因为快照只在第一次关之前写一次）
    """
    text = _uci_conf_text()
    if not text:
        return False, f'读不到 {LUCI_CONF_PATH}，未改动 LuCI'
    present = set(_uci_section_names(text))

    if not enabled:
        if not (present & set(LUCI_SECTIONS)):
            return True, 'LuCI 80/443 本来就没在配置里，无需处理'
        _luci_snapshot()
        new_text = _uci_strip_sections(text, LUCI_SECTIONS)
        tmp = LUCI_CONF_PATH + '.nftweb.tmp'
        try:
            with open(tmp, 'w') as f:
                f.write(new_text)
            os.replace(tmp, LUCI_CONF_PATH)
        except OSError as e:
            _unlink_quiet(tmp)
            return False, f'写入 {LUCI_CONF_PATH} 失败: {e}'
        ok, msg = _luci_reload_nginx('已摘除 LuCI 的 80/443')
        if not ok:
            return False, msg
        left = _luci_ports_listening()
        if left:
            return False, f'已改配置但 {sorted(left)} 仍在监听，未达到预期（{msg}）'
        return True, 'LuCI 80/443 已关闭'

    # enabled=True
    if present & set(LUCI_SECTIONS):
        return True, 'LuCI 80/443 已经在配置里，无需处理'
    if not os.path.exists(LUCI_SNAPSHOT_PATH):
        return False, (f'没有 {LUCI_SNAPSHOT_PATH} 快照，无法自动还原 LuCI 配置。'
                       f'请手工在 /etc/config/nginx 里补上 server 段后 reload nginx')
    try:
        shutil.copy(LUCI_SNAPSHOT_PATH, LUCI_CONF_PATH)
    except OSError as e:
        return False, f'从快照还原失败: {e}'
    ok, msg = _luci_reload_nginx('已从快照还原 LuCI')
    if not ok:
        return False, msg
    return True, 'LuCI 80/443 已重新打开'


def _uhttpd_luci_toggle(enabled):
    """uhttpd 版 LuCI 的开关（OpenWrt 24.10+ / 25.12）。

    机制（实测自 .166 的 /etc/init.d/uhttpd）：

        config_get_bool enabled "$cfg" 'enabled' 1
        [ $enabled -gt 0 ] || return

    ⇒ `uci set uhttpd.<段>.enabled=0` + `uci commit uhttpd` 之后，
    uhttpd 的 start_service **直接 return**，所以**开机也不会起**；
    再 stop 掉当前实例，80/443 立刻释放。
    重新打开就是 enabled=1 + commit + start。

    为什么不用 ubus 的 `luci.setInitAction`：
    它是 LuCI「系统 → 启动」页面的后端，功能上等价，但**只能走本地 ubus
    socket**（`ubus call luci setInitAction ...`）——
    走 `POST /ubus` 会被 rpcd 的 ACL 挡住（Access denied），
    因为 /usr/share/rpcd/acl.d/ 下**没有任何规则**授权 luci.* 这个对象。
    面板本来就在机器上、就是 root，直接调 uci + init 脚本更直白，
    也不依赖 rpcd 的 ACL 配置。
    """
    if enabled:
        ok, msg = _uhttpd_set_enabled(True)
        if not ok:
            return False, msg
        ok, msg2 = _uhttpd_service('start')
        if not ok:
            return False, msg2
        time.sleep(1.0)
        if not _luci_ports_listening():
            return False, (f'uhttpd 已启动但 80/443 没在监听'
                           f'（uhttpd 可能没装 lua_prefix 指向 luci 的配置）')
        return True, 'uhttpd 提供的 LuCI 80/443 已重新打开'

    # enabled=False
    ok, msg = _uhttpd_set_enabled(False)
    if not ok:
        return False, msg
    ok, msg2 = _uhttpd_service('stop')
    if not ok:
        return False, msg2
    time.sleep(1.0)
    left = _luci_ports_listening()
    if left:
        return False, f'已改配置但 {sorted(left)} 仍在监听，未达到预期（{msg2}）'
    return True, 'uhttpd 提供的 LuCI 80/443 已关闭（且开机不再启动）'


def _gateway_port_alive(port=None, config=None):
    """网关端口是否还在听 —— 关 LuCI 时绝不能把它带下去。

    端口**必须取自配置**（gateway_port），不能写死 GATEWAY_PORT：
    用户把公网入口改成 9443 之后，这里还去连 8443 会得到两个方向的错误答案 ——
    8443 上恰好有别的东西在听就误判「网关健在」，没人听就把一个好好的
    网关当成已经死了，然后触发 GATEWAY_DOWN 回滚，白白把 LuCI 又打开。
    """
    if port is None:
        if config is None:
            config = load_config()
        port = _safe_port(config.get('gateway_port'), 8443)
    try:
        with socket.create_connection(('127.0.0.1', int(port)), timeout=3):
            return True
    except (OSError, ValueError, TypeError):
        return False


def _gateway_conf_path():
    return os.path.join(NGINX_CONF_DIR, GATEWAY_CONF_NAME)


def _gateway_actual_state(config=None, settle=False):
    """网关当前**实际**是什么状态。

    和 luci_enabled 的教训一模一样：配置文件里的 gateway_enabled 只是「期望」。
    实测（.224）配置写着 true、面板也显示「已启用」，而
    /etc/nginx/conf.d/00-nftables-web-gateway.conf 已经不在了 —— 8443 无人监听，
    公网唯一入口是死的，界面却毫无提示。

    判据给三项，因为三者会各自单独出错：
      conf_exists   文件在不在（被谁删了 / 从没部署过）
      port_listening 端口有没有人听（conf 在但 nginx 没 reload 也会是死的）
      enabled       两者都成立才算真的开着

    settle=True 时对端口做退避重试。**只在「刚 reload 完要确认」时用**，
    平时读状态不要加这个延迟 —— 每次打开状态页都干等好几秒是不可接受的。
    """
    if config is None:
        config = load_config()
    exists = os.path.exists(_gateway_conf_path())
    port = _safe_port(config.get('gateway_port'), 8443)
    if settle and exists:
        # 首次 0.2s 内就通 → 不额外等待；不通则 0.5 / 1.0 / 1.5 再各试一次。
        for wait in (0.0, 0.5, 1.0, 1.5):
            if wait:
                time.sleep(wait)
            if _gateway_port_alive(port=port):
                return {
                    'nginx_conf_exists': True, 'port': port,
                    'port_listening': True, 'enabled': True,
                }
        listening = False
    else:
        listening = _gateway_port_alive(port=port)
    return {
        'nginx_conf_exists': exists,
        'port': port,
        'port_listening': listening,
        'enabled': bool(exists and listening),
    }


def _is_managed_conf(conf_path):
    """判断某个 nginx conf 是否由本面板生成（只认文件头标记）"""
    try:
        with open(conf_path, 'r', errors='ignore') as f:
            first = f.readline().strip()
        return first in (RP_CONF_MARKER, GATEWAY_CONF_MARKER)
    except OSError:
        return False


def _valid_upstream_host(host):
    """上游后端主机是否可接受：接口名 / IPv4 / IPv6。

    ⚠️ 这个判定**必须**和 _validate_rp_service 用**同一份**（P2-16）。

    两边各写一套的后果不是「多点重复」：
    生成器（_gateway_services）对不合法的目标主机是 **continue —— 静默丢掉
    整条服务**。于是「校验那边放行、生成器这边丢弃」时，
    API 报告「保存成功」，但 nginx 配置里**根本没有这条规则** ⇒
    用户的反代服务压根没生效，而面板上一切正常、用户查不出原因。
    """
    h = str(host or '').strip()
    if not h:
        return False
    return bool(_RE_IFACE.match(h) or _valid_ip(h, 6) or _valid_ip(h, 4))


def _gateway_services(config):
    """取出参与网关分发的服务列表（已启用 + 有合法 path 前缀）。

    返回 [(rule, prefix, protocol, host, port, rp_host), ...]，
    越界的配置在这里被丢掉，保证生成的 nginx 配置里只可能出现经过净化的值。

    rp_host 是这条服务的 **host 分发域名**（空串 = 不开 host 分发）。
    它与 path_prefix 是**两条独立入口**：同一条服务可以同时有
    /siy/ 和 https://siyuan.example.com/ 两个入口，且都过认证。

    ⚠️ 这里的 host 是「对外域名」（用户访问的），与元组里的 host
    （上游后端地址）完全是两回事，名字撞车只是历史包袱，别搞混。
    """
    rp = config.get("reverse_proxy")
    rules = rp.get("rules") if isinstance(rp, dict) else None
    out = []
    for r in (rules or []):
        if not isinstance(r, dict) or not r.get("enabled"):
            continue
        prefix = _safe_path_prefix(r.get("path_prefix", ""))
        if not prefix or prefix in _RESERVED_GATEWAY_PREFIXES:
            continue
        protocol, addr = "http", str(r.get("target_address", "") or "").strip()
        if not addr:
            continue
        if "://" in addr:
            protocol, _, addr = addr.partition("://")
            protocol = protocol.lower()
        else:
            # ⚠ 协议以规则里的 **target_protocol** 字段为准（2026-11-04 修）。
            #
            # 为什么之前不对：界面上有「协议」这一项、校验也只认它
            # （_validate_rp_service 白名单 http/https），
            # 但这一段生成器**从来没读过它** —— 协议一直是从地址里的
            # scheme 猜的，猜不到就一律 http。
            # ⇒ 后果：上游是 HTTPS 时生成的是 proxy_pass http://…，
            #   而上游只听 HTTPS ⇒ 502。
            #   实测踩到：把「防火墙控制」入口指向面板自己（5443 是 HTTPS）
            #   生成的配置就是 http://192.168.100.232:5443/ ⇒ 打不开，
            #   而界面上看不出任何异常（规则显示「已启用」、没有报错）。
            #
            # 既有规则的 target_protocol 都是 http ⇒ 行为逐条不变。
            # 地址里带 scheme（"://"）时仍以地址为准 ——
            # 那是手工改过配置的高级写法，不在校验能覆盖的范围内。
            proto = str(r.get("target_protocol", "") or "").strip().lower()
            if proto in ("http", "https"):
                protocol = proto
        if protocol not in ("http", "https"):
            continue
        host, _, port = addr.rpartition(":")
        host, port = host.strip(), port.strip()
        if not host or not _is_port(port):
            continue
        if not _valid_upstream_host(host):
            # 静默丢弃是「API 报成功但规则没生效」的来源（P2-16）。
            # 正常路径下走不到这里（_validate_rp_service 用同一份判定挡住了），
            # 真走到（配置被手工改坏）也要留一条日志，不能悄悄少一条服务。
            print(f'[WARN] 反代服务「{r.get("name")}」的目标主机 {host!r} 非法，'
                  f'已从网关配置中剔除', flush=True)
            continue
        # 对外域名：脏值直接丢掉（不开 host 分发），但**绝不**因此丢掉整条服务 ——
        # 一个写坏的可选字段不该让路径前缀入口也跟着消失。
        rp_host = _safe_rp_host(r.get("host", "") or "")
        out.append((r, prefix, protocol, host, int(port), rp_host))
    out.sort(key=lambda x: x[1])
    return out


def _nginx_server_preamble(L, port, cert_path, key_path, tls_protos):
    """单个 server 块的公共前言：监听 / 身份变量默认值 / SSL / 日志。

    host 分发把网关从「一个 server 块」变成「一个默认块 + N 个 host 块」，
    这段前言必须**逐字一致** —— 所以抽成公共函数，而不是复制粘贴。
    复制粘贴的代价很实在：哪天加一条安全头，漏改一处就等于那一类 host
    少了一层防护，而且从生成的配置上完全看不出来。
    """
    L.append(f"    listen {port} ssl;")
    L.append(f"    listen [::]:{port} ssl;")
    L.append("    http2 on;")
    L.append("    server_tokens off;")
    # 认证身份变量的服务器级默认值。
    #
    # 少了这两行：「网关开着 + 一个反代服务都没有」会让整份配置被 nginx 拒绝加载。
    # 原因很隐蔽 —— access_log 的 log_format 引用了 $auth_user / $auth_device，
    # 而真正给它们赋值的 auth_request_set 只写在「每个反代服务」的 location 里。
    # 服务数为 0 时那个循环一次都不执行，两个变量从头到尾没人定义，nginx 启动就
    # [emerg] unknown "auth_user" variable 直接罢工。
    #
    # 这不是什么边角状态：删掉最后一个反代服务后保存配置，落地的就是它。
    # 而且后果不是「网关少了点东西」，是**整个网关连同 portal、登录页一起没了**。
    #
    # 这里显式给出空默认值，变量恒存在；服务 location 里的 auth_request_set
    # 会在认证子请求返回后覆盖成真实值，不影响鉴权与审计。
    L.append("    # 认证身份变量默认值（服务 location 内由 auth_request_set 覆盖）")
    L.append('    set $auth_user "";')
    L.append('    set $auth_device "";')
    L.append("")
    L.append("    # SSL")
    L.append(f"    ssl_certificate {cert_path};")
    L.append(f"    ssl_certificate_key {key_path};")
    L.append(f"    ssl_protocols {tls_protos};")
    L.append("    ssl_prefer_server_ciphers on;")
    L.append("    ssl_session_timeout 1d;")
    # 共享内存区名在 nginx 里是全局的：同名但大小不同会直接 [emerg] 拒绝加载整份配置。
    # OpenWrt 的 LuCI 已经声明了 shared:SSL:32k，这里若再用 shared:SSL:50m 就冲突。
    # 用独立的区名彻底避开与其他 server 块的碰撞。
    #
    # 多个 server 块复用同一个区名是允许的 —— nginx 只在**大小不一致**时报
    # "conflicts with already declared size"。这里每次都用同一个常量，天然一致。
    L.append(f"    ssl_session_cache shared:{GATEWAY_SSL_ZONE}:{GATEWAY_SSL_CACHE_SIZE};")
    L.append("    ssl_session_tickets off;")
    L.append("")
    L.append(f"    access_log {GATEWAY_ACCESS_LOG} nftgw;")
    L.append("    error_log  /var/log/nginx/nftables-web-gateway.error.log warn;")
    L.append("")


def _nginx_auth_locations(L, api_port):
    """认证子请求入口 + 认证端点白名单 + 静态资源 + 兜底 404。

    **每个** server 块都要有这一段 —— 包括 host 分发出来的那些。
    原因：host 入口被 302 到登录页时，登录页必须能在
    https://<host>:<port>/auth/login 上直接打开。少了这段，
    用户点进 siyuan.example.com 被踢去登录，登录页自己又打不开 → 死循环。
    """
    # ── 认证子请求入口 ──────────────────────────────────────────
    # internal = 外部无法直接访问 /_auth，只能由 nginx 内部发起。
    L.append("    # 认证子请求：仅供 auth_request 调用，外部无法直接访问")
    L.append("    location = /_auth {")
    L.append("        internal;")
    L.append(f"        proxy_pass http://127.0.0.1:{api_port}/auth/verify;")
    L.append("        proxy_pass_request_body off;")
    L.append('        proxy_set_header Content-Length "";')
    L.append("        proxy_set_header Cookie $http_cookie;")
    L.append("        proxy_set_header Authorization $http_authorization;")
    L.append("        # 认证服务只听 127.0.0.1，remote_addr 永远是本机，")
    L.append("        # 判断「是否内网来源」必须靠这里透传的真实客户端 IP。")
    L.append("        proxy_set_header X-Real-IP $remote_addr;")
    L.append("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
    L.append("        proxy_set_header X-Original-URI $request_uri;")
    L.append("        proxy_read_timeout 10s;")
    L.append("    }")
    L.append("")

    # ── 认证端点（浏览器直连） ──────────────────────────────────
    #
    # 公网只需要这 5 个端点，必须逐个精确列举，绝不能图省事写成
    # `location /auth/` —— 那是**前缀匹配**，会把认证服务下所有 /auth/* 一并
    # 暴露出去，其中包括：
    #   /auth/verify  仅供上面的 location = /_auth 以 auth_request 方式内部调用
    #                  （它自带 internal; 保护），本不该有任何外部入口
    #   /auth/health  探活端点，外部可达等于泄露服务存在与内部状态
    # 认证服务里任何新加的 /auth/* 端点都会默认被这个前缀匹配带出去 ——
    # 属于典型的「默认开放」，所以改成白名单式精确列举。
    L.append("    # 认证端点：只暴露登录/登出/状态/门户数据/静态资源，其余一律 404")
    for _ep, _comment in (("/auth/login", "登录页 GET + 登录提交 POST"),
                          ("/auth/logout", "登出"),
                          ("/auth/status", "会话状态"),
                          ("/auth/portal", "门户服务列表（需已认证）")):
        L.append(f"    # {_comment}")
        L.append(f"    location = {_ep} {{")
        L.append(f"        proxy_pass http://127.0.0.1:{api_port}{_ep};")
        L.append(f"        client_max_body_size {GATEWAY_AUTH_MAX_BODY};")
        L.append("        proxy_set_header X-Real-IP $remote_addr;")
        L.append("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
        L.append("        proxy_set_header X-Original-URI $request_uri;")
        L.append("        proxy_set_header Host $host;")
        # TLS 在 nginx 这里终结，转给 Flask 的已经是明文 HTTP，
        # 所以 request.is_secure 恒为 False。没有这一行，
        # auth_gateway 的 after_request 判定不出 HTTPS，HSTS 永远不会下发
        #（.224 线上实测踩过：其它安全头都齐了，唯独缺 HSTS）。
        L.append("        proxy_set_header X-Forwarded-Proto $scheme;")
        L.append("    }")
        L.append("")

    L.append("    # 认证页面的 CSS/JS（白名单文件，见 auth_gateway.STATIC_ALLOWED）")
    L.append("    location /auth/static/ {")
    L.append(f"        proxy_pass http://127.0.0.1:{api_port};")
    L.append(f"        client_max_body_size {GATEWAY_AUTH_MAX_BODY};")
    L.append("        proxy_set_header X-Real-IP $remote_addr;")
    L.append("        proxy_set_header Host $host;")
    L.append("        proxy_set_header X-Forwarded-Proto $scheme;")
    L.append("    }")
    L.append("")

    L.append("    # 其余 /auth/* 一律不认：verify / health 等内部端点到此为止")
    L.append("    location /auth/ {")
    L.append("        return 404;")
    L.append("    }")
    L.append("")


def _nginx_to_login(L, port):
    """未认证时跳登录页。

    端口必须显式带上：nginx 变量 $host 只含主机名、不含端口，
    而本项目的网关端口按设计就是自定义高位端口（家宽常用非 443）。
    漏掉端口会把用户甩到 443 去 —— 要么打不开，要么撞上别的服务。
    这里用配置里的 port 而非 $http_host：后者是客户端可控的 Host 头，
    拼进重定向就是 Host Header 注入。$host 经 nginx 校验，相对安全。
    """
    if port == 443:
        L.append("    location @to_login {")
        L.append("        return 302 https://$host/auth/login?next=$request_uri;")
        L.append("    }")
    else:
        L.append("    location @to_login {")
        L.append(f"        return 302 https://$host:{port}/auth/login?next=$request_uri;")
        L.append("    }")
    L.append("")


def _nginx_service_location(L, rule, prefix, protocol, host, tport,
                            lan_cidr, gw_port, mode="path"):
    """生成单个服务的 location 块。

    mode="path" —— 挂在路径前缀下（/siy/）。上游页面里写死的根绝对路径
                    会逃出本 location，需要 sub_filter 改写 + Location 补前缀。
    mode="host" —— 挂在**域名根路径**下（/）。此时上游的根绝对路径天然正确
                    （浏览器把 /api/x 解析成 https://<host>/api/x，仍落在
                    location / 里），WebSocket 那种「运行时按 location.host
                    拼 URL」的连接也天然正确 ——
                    所以 host 模式**不需要**任何 sub_filter / proxy_redirect 补丁。

    两种模式共用同一套认证逻辑：public_access=true 一律 auth_request，
    否则只放行 LAN 网段。host 入口同样受网关认证保护 —— 这是本项目的核心能力，
    绝不因为「换了域名」就绕过。
    """
    name = _sanitize_name(rule.get("name") or prefix)
    try:
        cmbs = (_sanitize_client_max_body_size(rule.get("client_max_body_size", ""))
                or DEFAULT_CLIENT_MAX_BODY)
    except ValueError:
        # 配置被手工改坏时退回默认值，但不能因此让整份配置生成失败
        print(f'[WARN] 服务 {name} 的 client_max_body_size 非法，'
              f'已按默认 {DEFAULT_CLIENT_MAX_BODY} 处理', flush=True)
        cmbs = DEFAULT_CLIENT_MAX_BODY

    host_mode = (mode == "host")
    loc_path = "/" if host_mode else f"{prefix}/"

    L.append(f"    # ---- {name} ----")
    L.append(f"    location {loc_path} {{")
    L.append(f"        proxy_pass {protocol}://{host}:{tport}/;")
    # ⚠️ 用 $host + **服务端端口**，不用 $http_host（P2-19）。
    #
    # $http_host 是**客户端发来的原始 Host 头**（含端口、含任何乱七八糟的内容），
    # 把它转给上游就是标准的 Host Header Injection：
    # 上游常用它拼「密码重置链接」「按 Host 生成跳转」⇒ 攻击者能把自己
    # 的域名塞进这些链接，发给受害者。
    #
    # $host 是 nginx **校验过**的主机名（已按 server_name 匹配、已去端口、
    # 已小写规范化）—— 同一份生成器里另外三处转发 Host 用的都是它。
    #
    # ⚠️⚠️ 但**光有 $host 是不够的**：它不带端口，而上游会拿
    # 「浏览器发来的 Origin 头」和「自己收到的 Host 头」逐字节比对，
    # 用来挡跨站请求伪造。思源的实现（kernel/util/net.go）：
    #
    #     func originHostEquals(origin, host string) bool {
    #         originHost := TrimSuffix(TrimSuffix(u.Host, ":80"), ":443")
    #         host      := TrimSuffix(TrimSuffix(host,      ":80"), ":443")
    #         return originHost == host
    #     }
    #     // 调用点：IsSessionOriginAllowed(origin, r.Host)
    #
    # 它只剥 :80 / :443，**其余端口必须原样相等**。
    # 网关按设计就跑在 8443 这种高位端口上 ⇒ 浏览器发的是
    #     Origin: https://siyuan.example.com:8443
    # 而只转发 $host 的话，上游收到的是
    #     Host: siyuan.example.com
    # ⇒ 不相等 ⇒ 上游直接 401「Auth failed: invalid request origin」。
    #
    # 症状极具迷惑性：**密码页正常显示，输完密码却进不去主界面**，
    # 前端拿到 401 反复重载，看起来像「思源加载还是有问题」。
    #（真机复现：do:6807 思源经 .232:8443 反代，
    #   Origin 带端口 → 401 invalid request origin；
    #   把 Host 改成 $host:$server_port → 200 正常返回配置。）
    #
    # 所以这里拼 $host + **服务端自己的**端口 $server_port：
    #   · 主机名部分仍是 nginx 校验过的 $host ⇒ 不引入 Host Header 注入
    #   · 端口部分来自**服务端配置常量**，不是客户端可控的 ⇒ 同样安全
    # 用 $server_port 而不是写死 gw_port：同一个 server 块若同时 listen
    # 80 和 8443，$server_port 会随实际命中的监听端口变化，更准。
    L.append("        proxy_set_header Host $host:$server_port;")
    L.append("        proxy_set_header X-Real-IP $remote_addr;")
    L.append("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
    L.append("        proxy_set_header X-Forwarded-Proto $scheme;")
    # X-Forwarded-Host 同样要带端口：它的语义是「客户端访问用的对外地址」，
    # 丢了端口的话，上游用它拼绝对 URL（回调地址、分享链接）会指到 443，
    # 而网关根本不在 443 上 ⇒ 又是「看起来能登录、点一下就坏」。
    L.append("        proxy_set_header X-Forwarded-Host $host:$server_port;")
    L.append("        proxy_set_header X-Forwarded-Port $server_port;")
    L.append("        proxy_set_header X-Auth-User $auth_user;")
    L.append("        proxy_set_header X-Auth-Device $auth_device;")

    if rule.get("public_access"):
        # 公网可达 → 无条件要求认证
        L.append("        # public_access=true：所有来源可达，但必须先过认证")
        L.append("        auth_request /_auth;")
        L.append("        error_page 401 = @to_login;")
        L.append("        auth_request_set $auth_user $upstream_http_x_auth_user;")
        L.append("        auth_request_set $auth_device $upstream_http_x_auth_device;")
    else:
        # 仅内网 → 按来源地址拦截，不进认证
        L.append(f"        # public_access=false：仅内网 {lan_cidr} 可达，公网直连被拒")
        L.append(f"        allow {lan_cidr};")
        # 回环白名单：IPv4 和 IPv6 都要写。
        # 原来只写了 `allow ::1;` —— 于是 `curl https://127.0.0.1:8443/dsm/`
        # 从路由器本机发起的 IPv4 回环请求不在 lan_cidr 里，直接吃 deny all
        # 变成 403，而同样语义的 `curl https://[::1]:8443/dsm/` 却能通。
        # 同一个「本机」两种结果，纯属遗漏。
        # 安全上没有风险：127.0.0.1 只有路由器自己发起的连接才是这个源地址，
        # 公网侧根本无法伪造（WAN 入向本来就有反伪造 drop）。
        L.append("        allow 127.0.0.1;")
        L.append("        allow ::1;")
        L.append("        deny all;")
        # 内网身份标记：必须用 set，不能用 auth_request_set ——
        # auth_request_set 只在 auth_request 执行**之后**才给变量赋值，而本分支
        # 故意不生成 auth_request（安全边界靠上面的 allow/deny 来源白名单），
        # 写了也永远不会生效 ⇒ 实测 nginx 日志里 auth_user/auth_dev 恒空，
        # 上游收到的 X-Auth-User 也是空串（.193 实测 974 行日志零命中）。
        # "lan" 是服务端写死的常量、不是客户端自称 ⇒ 可安全作为身份标记。
        # $auth_device 故意不给值：内网侧只有客户端自称的未签名 cookie，
        # 填进身份头会给上游引入一个**可伪造**的身份，与公网分支签名的 dev
        # 口径也不一致 ⇒ 要审计设备必须走 public_access=true 的公网令牌分支。
        L.append("        set $auth_user \"lan\";")

    # 认证服务不可达时的 fail-closed 行为：
    # auth_request 拿不到上游 → nginx 自己返回 5xx，不会放行。
    L.append("        proxy_read_timeout 300s;")
    L.append("        proxy_send_timeout 300s;")
    L.append("        proxy_buffering off;")
    L.append("        proxy_request_buffering off;")
    if rule.get("websocket_enabled", True):
        L.append("        proxy_http_version 1.1;")
        L.append("        proxy_set_header Upgrade $http_upgrade;")
        L.append("        proxy_set_header Connection \"upgrade\";")
    else:
        L.append("        proxy_http_version 1.1;")
    # 上传体积限制：用户配的值在这里**真正生效**。
    # v0.8.0 这里硬编码 0（不限），界面上填的 client_max_body_size
    # 只对已废弃的独立站点生效，网关这一侧被完全忽略 —— 配了没反应。
    # 现在空值 = DEFAULT_CLIENT_MAX_BODY（1M，nginx 自己的默认值），
    # 显式填 0 才是「不限」，填 100M/1G 都能放大。
    L.append(f"        client_max_body_size {cmbs};   "
             f"# 上传体积限制（0=不限，空值默认 {DEFAULT_CLIENT_MAX_BODY}）")

    if host_mode:
        # ── host 模式：不做任何路径改写 ──────────────────────────
        #
        # 服务挂在域名根路径上，上游的根绝对路径**天然落在本 location**：
        # 浏览器请求 https://siyuan.example.com:8443/api/xxx → nginx 的
        # location / 接住 → proxy_pass 去掉前缀后仍是 /api/xxx。
        #
        # 也因此**不需要** sub_filter（改写反而会弄坏上游自己的路径）
        # 和 proxy_redirect 补前缀（上游返回的相对 Location 在根路径下
        # 本来就解析正确；绝对 Location 由 nginx 默认 proxy_redirect
        # 把 host 换成对外地址）。
        #
        # WebSocket 同理：上游在运行时按 location.host 拼出
        # ws://siyuan.example.com:8443/ws，浏览器连的正是网关自己，
        # location / 接住 → 转发上游 /ws。这正是子路径反代做不到的事。
        L.append("        # host 分发模式：服务挂在域名根路径，路径与 WS 均无需改写")
        L.append("    }")
        L.append("")
        return

    # ── 上游绝对路径改写（窄模式）─────────────────────────────
    # 上游页面里写死的绝对路径（典型 /api/xxx）会**逃出本 location**：
    # 网关按 path 前缀分发，/api/xxx 匹配不到任何 location → 直接 404，
    # 表现就是「页面能打开、数据接口全挂」。
    #
    # 这里用 nginx sub_filter 把「上游自己声明的那一段前缀」改写成
    # 「带网关前缀的同一段」，浏览器再请求就落回本 location。
    #
    # ⚠️ 只做**窄模式**：只替换 api_path_prefix 这一段字面量。
    # 通用规则（任何根绝对路径都加前缀）实测会把页面里普通的路径字符串
    # （"/var/log/syslog" 这种）也一起改掉，直接改坏应用。
    # 窄模式的失败模式是「没改写 → 404（跟改之前一样）」，
    # 绝不会比不装更糟 —— 这是选它不选通用规则的根本原因。
    #
    # 这个值最终会进 nginx 的**引号字符串**里，所以这里**必须再净化一次**：
    # 校验只在保存时做，而配置文件可能被手工改过。带引号/分号/换行的值
    # 拼进 sub_filter 就能逃出引号 → nginx 指令注入。
    # （与 client_max_body_size 同样的道理：生成期也要净化，不信任落盘值。）
    try:
        api_prefix = _sanitize_api_path_prefix(rule.get("api_path_prefix", ""))
    except ValueError as e:
        # 非法值：**只放弃「改写」这一项，不放弃整条服务**。
        #
        # 这里刻意不像 client_max_body_size 那样让异常冒泡 ——
        # 那会让整份网关配置生成失败，**所有**服务一起挂，
        # 那比一个 404 严重得多，也违背上面「窄模式降级安全」的承诺。
        # 正确做法：跳过改写（该服务退回今天的行为），并在生成的
        # 配置里留一行说明，让运维能看见「有人填了非法值」。
        #
        # 原始值与错误信息都回显，但**必须强制单行**：
        # nginx 注释到行尾为止，值里一个换行就能把注释劈开，
        # 后半行变成一条 nginx 指令 ⇒ 注入面。
        # repr() 本身已转义换行，这里再 collapse 一次做双保险
        # （错误信息是第三方拼的，不保证单行）。
        _bad = repr(rule.get('api_path_prefix')).replace('\n', '\\n')
        _why = str(e).replace('\n', ' ').replace('\r', ' ')
        L.append("        # ⚠️ api_path_prefix 非法，已跳过路径改写"
                 f"（原始值 {_bad}）")
        L.append(f"        #    原因：{_why}")
        api_prefix = ""
    # ── 正文里的绝对路径改写（sub_filter）────────────────────
    #
    # 两种模式，可同时开：
    #   窄模式（api_path_prefix）：替换「引号紧跟」的一段字面量
    #   宽模式（rewrite_root_paths）：替换「HTML 属性值紧跟」的根绝对路径
    #
    # 两者都只改**正文**。302 跳转的 Location 在**响应头**里，
    # sub_filter 管不到 —— 那部分由下面的 proxy_redirect 负责。
    #
    # ⚠️ 窄模式的失败模式是「没改写 → 404（跟改之前一样）」，
    # 绝不会比不装更糟 —— 这是选它不选通用规则的根本原因。
    sf_rules = []
    if api_prefix:
        L.append(f"        # ── 上游绝对路径改写：{api_prefix}... -> "
                 f"{prefix}{api_prefix}... ──")
        L.append("        # 窄模式：只替换这一段字面量，避免改坏应用里的其它路径")
        sf_rules.append((f"'{api_prefix}", f"'{prefix}{api_prefix}"))
        sf_rules.append((f'"{api_prefix}', f'"{prefix}{api_prefix}'))

    # 生成期不信任落盘值（与 client_max_body_size 同样的道理）：
    # 配置可能被手工改坏，非布尔值一律按「不改写」处理。
    _rrp = rule.get("rewrite_root_paths")
    if isinstance(_rrp, (bool, int)) and _rrp:
        L.append("        # ── 根绝对路径改写（宽模式）─────────────────")
        L.append("        # 应用吐出的 href=\"/x\" / src=\"/x\" / action=\"/x\" 是"
                 "**根绝对路径**，")
        L.append("        # 浏览器按 absolute-path 语义解析时会丢掉本路径前缀"
                 "（RFC 3986 §5.2.2）")
        L.append("        # ⇒ 资源与链接跑出本 location → 404。")
        L.append("        # 只改「属性值紧跟」这一种形态，"
                 "不碰 JS 里普通的字符串字面量。")
        for _attr in ("href", "src", "action"):
            sf_rules.append((f'{_attr}="/', f'{_attr}="{prefix}/'))

        # CSS 里的 url('/x') / url("/x") 同样是**根绝对路径**
        # （@font-face 的字体文件、CSS 背景图都走这条）。
        # ⚠ 2026-11-04 真机实测踩到：面板的 styles.css 里字体写的是
        #   url('/assets/fonts/Outfit-Regular.ttf') ⇒ 浏览器按 absolute-path
        #   解析到 /assets/... ⇒ 跑出本 location ⇒ 404 ⇒ 字体静默不生效
        #   （页面照样能用，只是掉回系统字体，**看不出哪里错了**）。
        # ⚠ 只改「url( + 引号紧跟」这一种形态：
        #   不碰 url(/x)（无引号）与 data: URI（内嵌数据，改了会坏）。
        for _q in ("'", '"'):
            sf_rules.append((f'url({_q}/', f'url({_q}{prefix}/'))

    if sf_rules:
        # sub_filter 必须在明文正文上做：上游若压缩了正文就匹配不到
        L.append('        proxy_set_header Accept-Encoding "";')
        L.append("        sub_filter_once off;")
        # ⚠️ 这里**不能**再写 text/html：nginx 的 sub_filter_types 默认
        # 已经含 text/html，指令是「在默认之外追加」，重复写会报
        #   [warn] duplicate MIME type "text/html"
        # 每次 nginx -t / reload 都刷一行。真机实测确认：省掉 text/html
        # 后 text/html 照样被替换（nginx 文档原文：in addition to "text/html"）。
        #
        # ⚠️ text/javascript **必须**列上（2026-11-04 真机实测踩到）：
        #   Python 3.12+ 的 mimetypes 把 .js 映射成 **text/javascript**
        #   （不是 application/javascript）。只写后者的话，
        #   **JS 正文根本没被改写** ⇒ 窄模式对「API 路径写在 JS 里」的上游
        #   完全失效。实测症状：页面能开、静态资源全 200，
        #   但 app.js 里的 '/api/auth/status' 没被改写 ⇒ 404，
        #   前端表现为「一直卡在加载中 / 登录状态取不到」。
        L.append("        sub_filter_types application/javascript text/javascript text/css;")
        for _old, _new in sf_rules:
            L.append(f'        sub_filter "{_nginx_dquote(_old)}" '
                     f'"{_nginx_dquote(_new)}";')

    # ── 302/301 跳转的 Location 补回路径前缀 ──────────────────
    #
    # 上游返回 `Location: /check-auth?to=%2F` 时，浏览器按 absolute-path
    # 语义解析：base 的 path（/siy/）被整个丢弃 ⇒ 跳到 /check-auth ⇒
    # 网关无此 location ⇒ 404。这是「子路径反代」最常见的翻车点。
    #
    # ⚠️ nginx 的 **default proxy_redirect 救不了这个**：它加的是
    # **proxy_pass 的 URI 部分**，而 proxy_pass 末尾的 "/" 是「替换」语义
    # —— location 前缀根本没进 proxy_pass ⇒ 加上去的还是 "/" ⇒ 前缀照丢。
    # 必须显式写，而且要用 location 前缀。
    #
    # 负向先行断言避免给「已经带前缀」的 Location 重复加前缀。
    #
    # ⚠️ **只改写能证明是「我们自己的」的 Location**：
    #   ① 相对路径 —— 思源实测就是这种：`Location: /check-auth?to=%2F`
    #   ② host 是**上游自己**的绝对 URL
    # 其余一律**原样放过**。特别是「跳到外站」的绝对 URL
    # （OAuth 跳转、跳到邮件/支付/其它站点的验证页）——
    # 真机实测过：用 `[^/]+` 匹配任意 host 的写法会把外站跳转
    # **劫持到网关自己**（external.example.com/page → 网关/ght/page），
    # 用户再也跳不回原站。宁可漏改，也不能劫持。
    _lit = _nginx_regex_literal(prefix)
    if _lit:
        # 负向先行断言里的前缀**不能带开头的斜杠**。
        # 正则里 ^/ 已经把那个斜杠吃掉了，断言落在斜杠**之后**的位置上，
        # 那里剩下的是 "siy/check-auth" 而不是 "/siy/check-auth" ——
        # 写成 (?!/siy/) 的话断言恒成立，已经带前缀的 Location
        # 会被**重复加前缀**（/siy/siy/check-auth → 404）。
        _bare = _lit[1:] if _lit.startswith('/') else _lit
        L.append("        # ── 302 跳转的 Location 补回路径前缀 ──")
        L.append(f"        proxy_redirect ~^/(?!{_bare}/)(.*)$ {prefix}/$1;")
        # 上游自己 host 的绝对 URL：host 换成对外地址 + 补前缀。
        # 端口用**非捕获**组 (?::[0-9]+)? —— 用捕获组的话 $1 取到的是端口
        # 而不是路径，替换结果会变成 ".../siy/:8095"。
        # 端口可选：上游可能带端口也可能不带。
        # 对外地址用 $host（nginx 校验过的）+ 配置里的端口，
        # 不用 $http_host：后者是客户端可控的 Host 头，
        # 拼进重定向就是 Host Header 注入。
        _host_lit = _nginx_host_literal(host)
        if _host_lit:
            L.append(f"        proxy_redirect ~^https?://{_host_lit}(?::[0-9]+)?"
                     f"/(?!{_bare}/)(.*)$ $scheme://$host{gw_port}{prefix}/$1;")
    L.append("    }")
    L.append("")


def _safe_ssl_path(path, default=""):
    """证书 / 私钥路径校验：必须落在 NGINX_SSL_DIR 之下，且不含 nginx 语法字符。

    为什么必须校验（P2-7）
    --------------------
    这个路径会**原样**进 nginx 配置：

        ssl_certificate {cert_path};
        ssl_certificate_key {key_path};

    nginx 配置里 `;` 是语句分隔符、`}` 结束 block ⇒ 配置里写成

        /etc/nftables/x.pem; include /etc/nginx/evil.conf;

    就能把**任意 nginx 指令**插进网关配置 —— 而网关配置是 root 跑的
    nginx 加载的（`include` 能把任意文件塞进配置上下文）。

    证书本来就只该在 NGINX_SSL_DIR 下面（面板自己放进去的），
    所以「必须在这个目录之下」既堵住了注入，又不会误伤正常用法。

    返回 realpath（消掉 `..` 和符号链接），非法时返回 default。
    """
    raw = str(path or "").strip()
    if not raw:
        return default
    # nginx 语法字符一律拒绝
    if any(c in raw for c in ' ;{}\n\r\t\'"`$'):
        return default
    try:
        real = os.path.realpath(raw)
        base = os.path.realpath(NGINX_SSL_DIR)
    except OSError:
        return default
    if not real or not base:
        return default
    if real != base and not real.startswith(base.rstrip('/') + '/'):
        return default
    return real


def _generate_gateway_nginx_conf(config):
    """生成单端口认证网关的 nginx 配置。

    结构：
      /_auth      internal，只给 auth_request 用，外部无法直接访问
      /auth/*     认证端点（登录/登出/状态/门户），浏览器直接访问
      /           门户页（转发到认证服务的 /auth/portal）
      /<prefix>/  每个服务一个 location
        · public_access=true  → 所有来源可达，但必须过 auth_request
        · public_access=false → 只放行 LAN 网段，直接 deny 其他来源

    **两类入口**（同一份配置里可以同时存在）：
      · 路径前缀入口 —— 上面那套，v0.8.1 起的唯一形态
      · host 入口    —— 每条配了 host 的服务额外开一个 server 块，
                        server_name = <host>，服务挂在**该域名的根路径**上。
                        认证策略完全一致（auth_request / LAN 白名单），
                        绝不因为换了域名就绕过网关。

    为什么 public_access=false 不用认证层拦：认证层只管「有没有 token」，
    管不了「从哪来」。一个 WAN 用户登录后照样能摸到这个服务。
    来源限制必须在 nginx 里用 allow/deny 落地，才是真的只对内网开放。

    注意：log_format 必须在 http 上下文里定义。conf.d/*.conf 正是被
    include 进 http 的，所以放在文件顶部是合法的。
    """
    if not config.get("gateway_enabled"):
        return None

    port = _safe_port(config.get("gateway_port"), 8443)
    api_port = _safe_port(config.get("auth_api_port"), 8444)
    # 对外地址里的端口部分：443 是默认端口，URL 里不写。
    # 与下面 @to_login 的写法保持一致。
    _gw_port = "" if port == 443 else f":{port}"
    services = _gateway_services(config)
    settings = {}
    # reverse_proxy 必须是 dict，不能只在下面取 settings 时才判类型。
    #
    # DEFAULT_CONFIG 里压根没有 reverse_proxy 这个键，全新安装（或配置文件
    # 缺失回落到默认配置）时 config.get("reverse_proxy") 就是 None。
    # 紧接着的 rp.get("certificates") 会直接 AttributeError，
    # 整个网关配置生成崩掉 —— 表现为「全新装完打开网关开关就报错」，
    # .224 真机复现过。_get_rp_config() 本来会做这个规范化，
    # 但这个函数是绕开它自己读 config 的，所以得自己兜住。
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        rp = {}
    if isinstance(rp.get("settings"), dict):
        settings = rp["settings"]

    cert_id = str(settings.get("default_cert_id", "") or "")
    certs = {c.get("id"): c for c in (rp.get("certificates") or [])
             if isinstance(c, dict)}
    chosen = certs.get(cert_id)
    if not chosen:
        # 回落到面板自签/自带证书
        cert_path, key_path = NFTABLES_WEB_CERT, NFTABLES_WEB_KEY
    else:
        # ⚠️ 这两个路径会**原样**进 nginx 的 ssl_certificate 指令（P2-7）。
        # 配置文件里的 reverse_proxy.certificates[].cert_path 是可写字段 ⇒
        # 不校验就是 nginx 配置注入（能 include 任意文件）。
        cert_path = _safe_ssl_path(chosen.get("cert_path", ""))
        key_path = _safe_ssl_path(chosen.get("key_path", ""))
        if not cert_path or not key_path:
            print('[WARN] 默认证书路径非法或不在 SSL 目录内，回落到面板自带证书',
                  flush=True)
            cert_path, key_path = NFTABLES_WEB_CERT, NFTABLES_WEB_KEY

    lan_cidr = _safe_cidr(config.get("lan_subnet4"), "192.168.0.0/16")
    tls_min = settings.get("tls_min_version", "TLSv1.2")
    tls_protos = TLS_VERSION_MAP.get(tls_min, "TLSv1.2 TLSv1.3")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    L = []
    L.append(GATEWAY_CONF_MARKER)
    L.append(f"# 认证网关：单端口 {port}，{len(services)} 个服务按 path 前缀分发")
    L.append(f"# 生成时间: {now_str}")
    L.append("# 请勿手动修改 —— 面板会在保存配置时重新生成本文件")
    L.append("")

    gw_domain = _safe_gateway_domain(config.get("gateway_domain", "") or "")
    reject_direct = (config.get("gateway_reject_direct_ip") is True
                     and bool(gw_domain))

    # 访问日志：现状是项目生成的 nginx conf 里一条 access_log 都没有，
    # 设备识别、审计、异常检测全都依赖这一条，是整个方案的地基。
    # 记 $uri 而不是 $request_uri：后者带查询串，容易把敏感参数写进日志。
    L.append("log_format nftgw '$time_iso8601 $remote_addr $request_method '")
    L.append("                '$status $body_bytes_sent rt=$request_time '")
    L.append("                'host=\"$host\" uri=\"$uri\" '")
    L.append("                'ua=\"$http_user_agent\" ref=\"$http_referer\" '")
    L.append("                'auth_user=\"$auth_user\" auth_dev=\"$auth_device\"';")
    L.append("")

    if reject_direct:
        L.append("# ==== 禁止 IP 直连与未知域名（TLS 握手级拒绝，不下发证书） ====")
        L.append("server {")
        L.append(f"    listen {port} ssl default_server;")
        L.append(f"    listen [::]:{port} ssl default_server;")
        L.append("    server_name _;")
        L.append("    server_tokens off;")
        L.append("    ssl_reject_handshake on;")
        L.append("    return 444;")
        L.append("}")
        L.append("")

    L.append("server {")
    if reject_direct:
        L.append(f"    server_name {gw_domain};")
    _nginx_server_preamble(L, port, cert_path, key_path, tls_protos)
    _nginx_auth_locations(L, api_port)


    # ── 门户页 ──────────────────────────────────────────────────
    # 转发到认证服务的根路径（那里返回门户 HTML）。
    # 不要转 /auth/portal —— 那是给页面调用的 JSON 接口。
    L.append("    # 门户页：登录后展示可访问的服务列表")
    L.append("    location = / {")
    L.append(f"        proxy_pass http://127.0.0.1:{api_port};")
    L.append("        proxy_set_header X-Real-IP $remote_addr;")
    L.append("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
    L.append("        proxy_set_header Host $host;")
    L.append("        # 门户是内网入口，不该被搜索引擎收录")
    L.append("        add_header X-Robots-Tag \"noindex, nofollow\" always;")
    L.append("    }")
    L.append("")

    # ── 各服务 location（路径前缀入口）─────────────────────────
    #
    # 这一段是「按路径前缀分发」的入口：https://<网关>/siy/ → 思源。
    # 兼容 v0.8.1 的既有行为，一个字都没改。
    for rule, prefix, protocol, host, tport, rp_host in services:
        _nginx_service_location(L, rule, prefix, protocol, host, tport,
                                lan_cidr, _gw_port, mode="path")

    _nginx_to_login(L, port)
    L.append("    location = /favicon.ico { return 204; }")
    L.append("}")
    L.append("")

    # ── host 分发入口 ──────────────────────────────────────────
    #
    # 每个配了 host 的服务多开一个 server 块：
    #     server_name <host>   →   服务挂在**该域名的根路径**上
    #
    # 为什么独立 server 块，而不是用 map $host 转发：每个服务的认证策略、
    # 体积限制、WebSocket 设置都不同，map 方案要么把这些做成 nginx 变量
    # （大部分做不到），要么就得写 if（nginx 里 if 是坑）。
    # 独立 server 块是 nginx 的原生做法，语义清楚、配置可读、审计友好。
    #
    # **认证不打折**：host 入口同样走 auth_request，未登录照样被 302 到登录页。
    # 这正是本项目的核心能力 —— 换了域名不等于绕过网关。
    for rule, prefix, protocol, host, tport, rp_host in services:
        if not rp_host:
            continue
        name = _sanitize_name(rule.get("name") or rp_host)
        L.append(f"# ==== host 分发：{rp_host} → {name} ====")
        L.append("server {")
        L.append(f"    server_name {rp_host};")
        _nginx_server_preamble(L, port, cert_path, key_path, tls_protos)
        _nginx_auth_locations(L, api_port)
        # host 模式：location 是 /（域名根路径），路径与 WebSocket 都无需改写。
        _nginx_service_location(L, rule, prefix, protocol, host, tport,
                                lan_cidr, _gw_port, mode="host")
        _nginx_to_login(L, port)
        L.append("}")
        L.append("")

    return "\n".join(L)


def _deploy_gateway_nginx(config=None):
    """生成并启用网关 nginx 配置。返回 (ok, message)。

    与 _deploy_all_rules 同样的安全约束：部署前整目录快照，
    `nginx -t` 失败时整体回滚，避免留下「新配置全错 + 旧配置全没」的状态。
    网关关掉时是删除本面板的网关配置文件（不碰别人的）。
    """
    if config is None:
        config = load_config()
    conf_path = os.path.join(NGINX_CONF_DIR, GATEWAY_CONF_NAME)
    enabled = bool(config.get("gateway_enabled"))

    content = _generate_gateway_nginx_conf(config) if enabled else None
    if enabled and not content:
        return False, "网关已启用，但没有可分发的服务（需要已启用且配置了 path 前缀的反代规则）"

    backup_dir = NGINX_CONF_DIR + '.gwdeploybak'
    shutil.rmtree(backup_dir, ignore_errors=True)
    have_backup = False
    if os.path.isdir(NGINX_CONF_DIR):
        try:
            shutil.copytree(NGINX_CONF_DIR, backup_dir)
            have_backup = True
        except OSError as e:
            # 快照失败 = 没有回滚材料 ⇒ **直接中止部署**（2026-11-21 核实补）
            #
            # 原来只打一条 WARN 就继续往下走：配置写上去以后若 nginx 起不来，
            # _undo 因为 have_backup=False 直接返回「无可回滚的历史配置」——
            # 而**坏配置已经躺在磁盘上了**。下次 nginx 启动直接失败，
            # 整台设备的 nginx 起不来（不是「网关没开」，是「设备网页全挂」）。
            #
            # 此刻正式目录一个字节都没动（备份还没写、候选配置还在校验阶段），
            # 所以中止是安全的：网关保持原样，设备照常可用。
            # 宁可不部署 —— 网关不开总比开了但把 nginx 弄挂强。
            print(f'[ERROR] 网关配置快照失败: {e}（已中止部署，磁盘未改动）', flush=True)
            return False, f"网关配置快照失败：{e}（已中止部署，磁盘未改动）"

    def _undo(msg):
        # ⚠️ 顺序不能反。原先是「先 rmtree 快照，再 copytree 回来」——
        # 快照先被删掉，copytree 必然失败，于是每次回滚都报「回滚也失败」；
        # 更糟的是它在失败前已经把整个 NGINX_CONF_DIR 删了，用户自己放在
        # conf.d 下的站点配置会全部丢失。这个顺序错误在本文件里出现过两次
        # （另一处在 _deploy_all_rules 的 _rollback），一律改成
        # 「先恢复，最后才清理快照」。
        if not have_backup:
            shutil.rmtree(backup_dir, ignore_errors=True)
            # 没有历史可回滚，如实说明，不谎称已回滚
            return False, f"{msg}（无可回滚的历史配置）"
        try:
            shutil.rmtree(NGINX_CONF_DIR, ignore_errors=True)
            shutil.copytree(backup_dir, NGINX_CONF_DIR)
        except Exception as e:
            # 恢复失败时**保留快照**，让用户还能手工捞回来
            print(f'[ERROR] 网关配置回滚失败，快照保留在 {backup_dir}: {e}', flush=True)
            return False, (f"{msg}（回滚失败，快照已保留在 {backup_dir}，"
                           f"请手工恢复: {e}）")
        shutil.rmtree(backup_dir, ignore_errors=True)
        _nginx_reload()
        return False, f"{msg}（已回滚 nginx 配置）"

    try:
        os.makedirs(NGINX_CONF_DIR, exist_ok=True)
        if enabled:
            # ⚠️ **先校验候选内容，再替换正式文件**（P1-47）
            #
            # 原来的写法是：
            #     tmp = conf_path + '.tmp'
            #     open(tmp,'w').write(content)
            #     ok, msg = _nginx_test()      # ← 这一步测的是**旧配置**
            #     os.replace(tmp, conf_path)   # ← 新配置此刻才真正生效
            #     ok, msg = _nginx_test()      # ← 这一步才测到新配置
            #
            # 关键在于 nginx 的 include 是 `include conf.d/*.conf;`，
            # 而临时文件叫 `00-nftables-web-gateway.conf.tmp` —— **匹配不上 *.conf**。
            # 所以第一次 `nginx -t` 根本没解析候选内容，它测的是替换前那份配置，
            # 通过是必然的。「先校验后替换」这句注释是假的：
            # 实际顺序是「先替换（坏配置已生效）后校验（失败再回滚）」。
            #
            # 而「失败再回滚」中间有一段窗口：坏配置已经躺在磁盘上。
            # 这段时间里进程被杀 / 断电 / 机器重启，坏配置就留在盘上了 ——
            # 下次 nginx 启动直接失败 ⇒ **整台设备的 nginx 起不来**。
            #
            # 现在先在**临时 include 目录**里用 `nginx -t -c` 真解析一遍候选内容，
            # 正式目录一个字节都没动。解析不过就直接拒绝，磁盘上不留任何痕迹。
            ok, msg = _nginx_test_candidate(content)
            if not ok:
                # 正式配置一个字节都没动 ⇒ 不需要回滚，只需清掉快照。
                shutil.rmtree(backup_dir, ignore_errors=True)
                return False, f"网关配置校验失败：{msg}（正式配置未改动）"
            tmp = conf_path + '.tmp'
            with open(tmp, 'w') as f:
                f.write(content)
            os.replace(tmp, conf_path)
        else:
            # 只删自己那个文件
            if os.path.exists(conf_path):
                try:
                    with open(conf_path) as f:
                        if f.readline().strip() == GATEWAY_CONF_MARKER:
                            os.remove(conf_path)
                except OSError as e:
                    return False, f"删除网关配置失败：{e}"

        ok, msg = _nginx_test()
        if not ok:
            return _undo(f"nginx -t 失败：{msg}")

        # 走 _nginx_reload 而不是裸调 init 脚本：它自带降级（init → nginx -s
        # reload → 直接启动）。裸调在普通 Linux（systemctl 环境，没有
        # /etc/init.d/nginx）会抛 FileNotFoundError，让整个部署崩掉。
        _r_ok, r_msg = _nginx_reload()
        if not _r_ok:
            return False, f"网关配置已写入，但 nginx 重载失败：{r_msg}"

        # 装完必须**看一眼它到底起没起来**。
        #
        # nginx -t 通过 + reload 没报错 ≠ 端口在听。.224 实测过一种它看不见的
        # 失败：conf 写了、reload 也成功，可端口没人听。
        #
        # 探测必须带退避重试：`nginx -s reload` 是异步的，返回只代表信号送达。
        # 首次启用网关、或改 gateway_port 时，这个端口是**新增监听口**，
        # master 还要解析配置 → 建监听 socket → 起 worker。紧挨着 reload 就去
        # connect，会在 socket 还没 bind 的窗口里拿到 ECONNREFUSED，
        # 于是把一次成功的部署误判成失败，回滚 + 报 500 —— 而 conf 已经在盘上。
        # 本项目在 LuCI 那条路径上本来就 sleep(1.5)，这里是同一个道理。
        if enabled:
            actual = _gateway_actual_state(config, settle=True)
            if not actual['enabled']:
                why = []
                if not actual['nginx_conf_exists']:
                    why.append(f'配置 {_gateway_conf_path()} 不存在')
                if not actual['port_listening']:
                    why.append(f'端口 {actual["port"]} 没有监听')
                return _undo(GATEWAY_NOT_LISTENING_MSG.format(port=actual['port'])
                             + f'（{"；".join(why)}）')

        # 快照到确认「真的起来了」之后再清
        shutil.rmtree(backup_dir, ignore_errors=True)
        if enabled:
            n = len(_gateway_services(config))
            return True, f"认证网关已启用：端口 {config.get('gateway_port')}，{n} 个服务"
        return True, "认证网关已停用，配置已移除"
    except Exception as e:
        return _undo(f"部署网关配置异常：{e}")


def _deploy_standalone_proxy_nginx(config=None):
    """生成并启用独立反代 nginx 配置。返回 (ok, message)。

    只写/删 conf.d/10-nftables-web-standalone-rp.conf，绝不修改
    00-nftables-web-gateway.conf。沿用整目录快照 + nginx -t 校验 +
    失败自动回滚 + reload 的安全流程。
    """
    if config is None:
        config = load_config()
    conf_path = os.path.join(NGINX_CONF_DIR,
                             standalone_proxy.STANDALONE_CONF_NAME)

    content = standalone_proxy.generate_standalone_nginx_conf(
        config,
        default_cert_path=NFTABLES_WEB_CERT,
        default_key_path=NFTABLES_WEB_KEY,
        safe_ssl_path_fn=_safe_ssl_path,
        safe_cidr_fn=_safe_cidr,
        tls_version_map=TLS_VERSION_MAP,
    )

    # 没有启用规则且文件本来就不存在：不动 nginx，也不触发 reload。
    if content is None and not os.path.exists(conf_path):
        return True, "独立反代没有启用规则（nginx 未改动）"

    backup_dir = NGINX_CONF_DIR + '.spdeploybak'
    shutil.rmtree(backup_dir, ignore_errors=True)
    have_backup = False
    if os.path.isdir(NGINX_CONF_DIR):
        try:
            shutil.copytree(NGINX_CONF_DIR, backup_dir)
            have_backup = True
        except OSError as e:
            print(f'[ERROR] 独立反代配置快照失败: {e}（已中止部署，磁盘未改动）',
                  flush=True)
            return False, f"独立反代配置快照失败：{e}（已中止部署，磁盘未改动）"

    wrote_conf = False

    def _undo(msg):
        nonlocal wrote_conf
        if not have_backup:
            shutil.rmtree(backup_dir, ignore_errors=True)
            if wrote_conf and os.path.exists(conf_path):
                try:
                    os.remove(conf_path)
                except OSError:
                    pass
            return False, f"{msg}（无可回滚的历史配置）"
        try:
            shutil.rmtree(NGINX_CONF_DIR, ignore_errors=True)
            shutil.copytree(backup_dir, NGINX_CONF_DIR)
        except Exception as e:
            print(f'[ERROR] 独立反代配置回滚失败，快照保留在 {backup_dir}: {e}',
                  flush=True)
            return False, (f"{msg}（回滚失败，快照已保留在 {backup_dir}，"
                           f"请手工恢复: {e}）")
        shutil.rmtree(backup_dir, ignore_errors=True)
        _nginx_reload()
        return False, f"{msg}（已回滚 nginx 配置）"

    try:
        os.makedirs(NGINX_CONF_DIR, exist_ok=True)
        if content is not None:
            ok, msg = _nginx_test_candidate(
                content, filename=standalone_proxy.STANDALONE_CONF_NAME)
            if not ok:
                shutil.rmtree(backup_dir, ignore_errors=True)
                return False, f"独立反代配置校验失败：{msg}（正式配置未改动）"
            tmp = conf_path + '.tmp'
            with open(tmp, 'w') as f:
                f.write(content)
            os.replace(tmp, conf_path)
            wrote_conf = True
        else:
            if os.path.exists(conf_path):
                try:
                    with open(conf_path) as f:
                        first = f.readline().strip()
                    if first == standalone_proxy.STANDALONE_CONF_MARKER:
                        os.remove(conf_path)
                except OSError as e:
                    return False, f"删除独立反代配置失败：{e}"

        ok, msg = _nginx_test()
        if not ok:
            return _undo(f"nginx -t 失败：{msg}")

        r_ok, r_msg = _nginx_reload()
        if not r_ok:
            return False, f"独立反代配置已写入，但 nginx 重载失败：{r_msg}"

        shutil.rmtree(backup_dir, ignore_errors=True)
        if content is None:
            return True, "独立反代已无启用规则，配置已移除"
        sp = config.get('standalone_proxy')
        rules = sp.get('rules') if isinstance(sp, dict) else []
        enabled_count = sum(1 for r in (rules or [])
                            if isinstance(r, dict) and r.get('enabled', True) is True)
        return True, f"独立反代配置已更新：{enabled_count} 条启用规则"
    except Exception as e:
        return _undo(f"部署独立反代配置异常：{e}")


def _nginx_test_main_conf(conf_dir, workdir):
    """构造一份用于「候选配置校验」的临时主配置（P1-47）。

    只 include **候选目录**（不 include 正式 conf.d）：
      · 正式目录里可能有用户自己的站点配置，与本次变更无关，
        不该影响候选配置的校验结果；
      · 只 include 候选目录，才能确定「这次校验过的就是候选内容」。

    临时路径全部指到 workdir：nginx -t 会去检查/创建这些目录，
    指到正式目录会留下垃圾，指到系统目录可能没权限。
    """
    def _p(*parts):
        return os.path.join(workdir, *parts)

    return (
        "worker_processes 1;\n"
        "error_log stderr;\n"
        f"pid {_p('nginx.pid')};\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        "    access_log off;\n"
        f"    client_body_temp_path {_p('client_body')};\n"
        f"    proxy_temp_path {_p('proxy')};\n"
        f"    fastcgi_temp_path {_p('fastcgi')};\n"
        f"    uwsgi_temp_path {_p('uwsgi')};\n"
        f"    scgi_temp_path {_p('scgi')};\n"
        f"    include {conf_dir}/*.conf;\n"
        "}\n"
    )


def _nginx_test_candidate(content, timeout=10, filename=GATEWAY_CONF_NAME):
    """在**不碰正式配置**的前提下校验候选 nginx 配置。返回 (ok, message)。

    为什么必须有这一步（P1-47）
    --------------------------
    正式流程里那第一次 `nginx -t` 是**假校验**：候选内容写在
    `xxx.conf.tmp` 里，而 nginx 的 include 是 `conf.d/*.conf`，
    根本匹配不上 ⇒ nginx 解析的是**替换前**那份配置，通过是必然的。
    于是「先校验后替换」实际是「先替换后校验」，
    坏配置会在磁盘上存在一段时间（进程被杀/断电就留下永久损坏的配置，
    下次 nginx 起不来）。

    这里把候选配置放进一个**临时 include 目录**，用一份临时主配置把
    nginx 的解析范围指向那个目录，跑 `nginx -t -c <临时主配置>`：
      · 候选内容**确实被解析**（不是走过场）；
      · 正式目录一个字节都没动。

    临时目录用完即删。
    """
    import tempfile   # 局部导入：不碰文件顶部那行共享 import
    tmpdir = tempfile.mkdtemp(prefix='nftw-nginx-cand-')
    try:
        cand_dir = os.path.join(tmpdir, 'conf.d')
        os.makedirs(cand_dir, exist_ok=True)
        cand_path = os.path.join(cand_dir, filename)
        with open(cand_path, 'w') as f:
            f.write(content)
        main_path = os.path.join(tmpdir, 'nginx.conf')
        with open(main_path, 'w') as f:
            f.write(_nginx_test_main_conf(cand_dir, tmpdir))
        try:
            result = subprocess.run(["nginx", "-t", "-c", main_path],
                                    capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            # 没有 nginx ⇒ 根本没法解析候选配置。
            # 这里**不能**当成「校验通过」——退回问现有配置的那次检查
            #（_nginx_test 在没有 nginx 时会返回「nginx 未安装」，
            #  于是下发照样失败，与旧行为一致）。
            # 这一步存在的意义是：让「校验用的那一次 nginx -t」
            # 与「正式配置装好后的那一次 nginx -t」走**同一个判定口径**，
            # 免得出现「候选没校验、装完才校验」的窗口。
            return _nginx_test()
        except subprocess.TimeoutExpired:
            return False, "nginx -t 命令超时"
        output = result.stderr or result.stdout or ""
        if result.returncode != 0:
            return False, output.strip()
        # 与 _nginx_test 同一口径：只关心 error 行，warn 可忽略
        for line in output.splitlines():
            if "error" in line.lower():
                return False, line.strip()
        return True, "nginx 配置语法正确"
    except OSError as e:
        return False, f"无法准备候选配置校验环境: {e}"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _nginx_test():
    """测试 nginx 配置，忽略 warn 只检查 error"""
    try:
        result = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=10)
        output = result.stderr or result.stdout or ""
        if result.returncode != 0:
            return False, output.strip()
        # 只关心 error 行，warn 可忽略
        for line in output.splitlines():
            if "error" in line.lower():
                return False, line.strip()
        return True, "nginx 配置语法正确"
    except FileNotFoundError:
        return False, "nginx 未安装"
    except subprocess.TimeoutExpired:
        return False, "nginx -t 命令超时"
    except Exception as e:
        return False, str(e)


def _nginx_reload():
    """重载 nginx，如果没运行则启动"""
    # 云服务器：nginx 由 systemd 管（没有 /etc/init.d/nginx 那条路）。
    if platform_mode.is_linux_server(load_config()):
        return platform_mode.reload_nginx_systemd()
    try:
        result = subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            return True, "nginx 已重载"
    except Exception:
        pass
    # reload 失败，尝试直接启动
    try:
        result = subprocess.run(["nginx"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0:
            return True, "nginx 已启动"
        else:
            return False, f"nginx 启动失败: {result.stderr}"
    except Exception as e:
        return False, f"nginx 启动失败: {str(e)}"


def _acme_load_aliyun_credentials():
    """从阿里云 DDNS 配置中读取 AK/SK，返回 (ak_id, ak_secret)"""
    cfg = _load_aliyun_ddns_config()
    if not cfg:
        return None, None
    return cfg.get("access_key_id", ""), cfg.get("access_key_secret", "")


def _acme_sh_path():
    """探测 acme.sh 的真实路径，返回路径字符串或 None。

    为什么每次调用都探测而不是模块级算一次：setup.sh 是在 app.py
    启动之后才把 acme.sh 装上的，模块级常量在 import 那一刻就已经
    固化了「不存在」这个结论，之后再也不会更新。

    ⚠️ 候选里 "/root/.acme.sh/acme.sh" 必须排在 "~/.acme.sh/acme.sh"
    前面：procd 启动的面板进程 HOME=/（见 ACME_SH_CANDIDATES 的注释），
    expanduser("~") 会展开成 "/" —— 如果 "~" 那一行先命中了
    /usr/lib/acme/client/acme.sh（裁剪版），就会拿到一个不带 dnsapi/
    插件的 acme.sh，插件检查随之全盘落空。
    """
    for cand in ACME_SH_CANDIDATES:
        p = os.path.expanduser(cand)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which("acme.sh")


def _acme_plugin_paths(plugin_name):
    """列出 acme.sh DNS 插件的所有可能落点。

    为什么不能只查 expanduser("~/.acme.sh/dnsapi")：
    面板进程由 procd 启动时 HOME=/（不是 /root），expanduser 展开成 "/"，
    路径直接落空 —— 表现为「插件明明在 /root/.acme.sh/dnsapi/ 下，
    面板却说缺少插件」（2026-10-31 在 .230 实测）。
    """
    dirs = list(ACME_DNSAPI_DIRS)
    acme_sh = _acme_sh_path()
    if acme_sh:
        # 主脚本同级的 dnsapi/ —— acme.sh 的 LE_WORKING_DIR 默认是
        # $HOME/.acme.sh，但装到别处时插件会跟着主脚本走。
        dirs.append(os.path.join(os.path.dirname(acme_sh), "dnsapi"))
    seen, out = set(), []
    for d in dirs:
        p = os.path.join(os.path.expanduser(d), plugin_name)
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _acme_issue(domain, dns_provider="ali", dns_credentials=None, wildcard=False):
    """使用 acme.sh + 指定 DNS 提供商申请证书，返回 (ok, result_dict)

    wildcard=True 时同时申请泛域名（-d example.com -d *.example.com）。
    裸域与通配是**同一个 ACME order 的两个 identifier**，LE 会分别给
    两个 authz，两条 dns-01 挑战值必须同时出现在 _acme-challenge.<域名>
    这一个名字下 —— acme.sh 的 DNS 插件会各自 Add 一条记录来保证并存。
    """
    domain = _sanitize_domain(domain)
    provider = DNS_PROVIDERS.get(dns_provider)
    if not provider:
        return False, {"error": f"不支持的 DNS 提供商: {dns_provider}"}

    # 收集凭证
    if dns_credentials:
        creds = dns_credentials
    else:
        return False, {"error": f"未提供 {provider['name']} 的 DNS 凭证"}

    # 检查必填字段
    for field in provider["fields"]:
        if not creds.get(field["key"]):
            return False, {"error": f"缺少字段: {field['label']}"}

    acme_sh = _acme_sh_path()
    if not acme_sh:
        return False, {"error": "acme.sh 未安装"}

    # DNS-01 需要对应的 dnsapi 插件。OpenWrt 的 opkg acme-acmesh 是
    # **裁剪版**，一个 dnsapi/dns_*.sh 都不带 —— 不提前查的话，acme.sh
    # 只会抛一句看不懂的错，用户完全不知道是缺插件。
    #
    # 插件目录恒为 $LE_WORKING_DIR/dnsapi/，而 acme.sh 的 LE_WORKING_DIR
    # 默认是 $HOME/.acme.sh（跟主脚本装在哪无关），所以几处都看一遍。
    # 路径由 _acme_plugin_paths() 给，**不依赖 HOME 环境变量** ——
    # procd 启动的面板进程 HOME=/ （见 ACME_SH_CANDIDATES 的注释）。
    plugin_name = provider["acme_param"] + ".sh"
    plugin_paths = _acme_plugin_paths(plugin_name)
    if not any(os.path.exists(p) for p in plugin_paths):
        return False, {"error": (
            f"缺少 acme.sh DNS 插件 {plugin_name} —— "
            f"OpenWrt 的 opkg acme-acmesh 是裁剪版不含 DNS 插件，"
            f"需要完整版 acme.sh（setup.sh 会自动补装）"
        ), "log": "已查找的路径:\n  " + "\n  ".join(plugin_paths)}

    cert_dir = os.path.join(NGINX_SSL_DIR, _cert_dir_name(domain, wildcard))
    os.makedirs(cert_dir, exist_ok=True)

    env = os.environ.copy()
    for field in provider["fields"]:
        env[field["key"]] = creds[field["key"]]

    # 申请证书
    try:
        args = [acme_sh, "--issue", "--dns", provider["acme_param"], "-d", domain]
        if wildcard:
            args += ["-d", "*." + domain]
        args += ["--force"]
        result = subprocess.run(
            args,
            capture_output=True, text=True, env=env, timeout=300
        )
        if result.returncode != 0:
            return False, {"error": "证书申请失败", "log": (result.stderr + result.stdout)[-2000:]}
    except subprocess.TimeoutExpired:
        return False, {"error": "证书申请超时（5分钟）"}
    except Exception as e:
        return False, {"error": str(e)}

    # 安装证书
    fullchain = os.path.join(cert_dir, "fullchain.pem")
    keyfile = os.path.join(cert_dir, "privkey.pem")
    certfile = os.path.join(cert_dir, "cert.pem")
    try:
        result = subprocess.run(
            [acme_sh, "--install-cert", "-d", domain,
             "--fullchain-file", fullchain,
             "--key-file", keyfile,
             "--cert-file", certfile,
             "--reloadcmd", "nginx -s reload"],
            capture_output=True, text=True, env=env, timeout=60
        )
        if result.returncode != 0:
            return False, {"error": "证书安装失败", "log": (result.stderr + result.stdout)[-2000:]}
    except Exception as e:
        return False, {"error": str(e)}

    # acme.sh 以 root 写出 privkey.pem（600 root）。nginx worker 现在以
    # NGINX_WORKER_USER 运行，不补组读权限的话它读不到私钥 → TLS 握手失败，
    # 而面板这边 expires_at 正常、UI 显示「有效」，故障表现为浏览器一个
    # 证书错误，排障方向会被完全带偏。
    _harden_key_for_nginx_worker(keyfile)

    expires_at, days = _get_cert_expiry(fullchain)
    return True, {
        "cert_path": fullchain,
        "key_path": keyfile,
        "expires_at": expires_at,
        "days_remaining": days,
    }


def _acme_renew(domain, dns_provider="ali", dns_credentials=None, wildcard=False):
    """使用 acme.sh 续期证书"""
    domain = _sanitize_domain(domain)
    provider = DNS_PROVIDERS.get(dns_provider)
    if not provider:
        return False, {"error": f"不支持的 DNS 提供商: {dns_provider}"}

    creds = dns_credentials or {}
    acme_sh = _acme_sh_path()
    if not acme_sh:
        return False, {"error": "acme.sh 未安装"}

    env = os.environ.copy()
    for field in provider["fields"]:
        if creds.get(field["key"]):
            env[field["key"]] = creds[field["key"]]

    try:
        # 只给主域名：泛域名的 SAN 记在 acme.sh 自己的域名配置里
        # （Le_Alt），--renew 会照着它一起重新挑战，不需要在这里再写一遍。
        result = subprocess.run(
            [acme_sh, "--renew", "-d", domain, "--force"],
            capture_output=True, text=True, env=env, timeout=120
        )
        if result.returncode != 0:
            return False, {"error": "证书续期失败", "log": (result.stderr + result.stdout)[-2000:]}
    except Exception as e:
        return False, {"error": str(e)}

    cert_dir = os.path.join(NGINX_SSL_DIR, _cert_dir_name(domain, wildcard))
    fullchain = os.path.join(cert_dir, "fullchain.pem")
    keyfile = os.path.join(cert_dir, "privkey.pem")
    certfile = os.path.join(cert_dir, "cert.pem")

    # 显式重装一次。acme.sh 的 --renew 会用签发时保存的 Le_RealFullChainPath
    # 把新证书写回原处并跑 reloadcmd，正常情况下这一步是多余的；
    # 但「续期成功、磁盘上还是旧证书」是个很难查的故障（面板显示新到期时间，
    # 浏览器拿到的还是旧证书），显式重装把这条路径钉死。
    try:
        subprocess.run(
            [acme_sh, "--install-cert", "-d", domain,
             "--fullchain-file", fullchain,
             "--key-file", keyfile,
             "--cert-file", certfile,
             "--reloadcmd", "nginx -s reload"],
            capture_output=True, text=True, env=env, timeout=60
        )
    except Exception as e:
        return False, {"error": f"证书重装失败: {e}"}

    # 同 _acme_issue：续期会重写 privkey.pem，权限必须跟着补。
    # 路径固定可推导，不需要问 acme.sh 要 key 在哪。
    #
    # 这一行刻意写成 os.path.join(cert_dir, "privkey.pem") 而不是上面那个
    # keyfile 变量 —— 两者指向同一个文件，但变异测试（N9）靠这一行的
    # 原文定位「续期路径漏加固」这个缺陷，改写会让锚点失效、变异被跳过，
    # 等于悄悄少验一条。
    _harden_key_for_nginx_worker(os.path.join(cert_dir, "privkey.pem"))
    expires_at, days = _get_cert_expiry(fullchain)
    return True, {"new_expires_at": expires_at, "days_remaining": days}


# ======================= 证书自动续期 =======================
#
# 以前 auto_renew 只是一个存进配置、**没有任何人读**的字段：证书到期前
# 必须用户手动点「续期」，忘了就过期，面板还照样显示「有效」。
#
# 现在用 cron 真正把它跑起来。刻意做成独立 shell + `app.py --renew-certs`
# 入口，而不是塞进常驻进程：续期要调 acme.sh，最长能跑好几分钟，
# 放在 HTTP 请求线程里会把面板卡住。

CERT_RENEW_SCRIPT_PATH = os.environ.get(
    "NFTABLES_WEB_CERT_RENEW_SCRIPT", "/opt/nftables-web/renew-certs.sh")
CERT_RENEW_CRON_ENTRY = f'*/30 * * * * {CERT_RENEW_SCRIPT_PATH}'

CERT_RENEW_SCRIPT = '''#!/bin/sh
# 证书自动续期 —— 由 crontab 每 30 分钟调一次（app.py 写入，不要手改）。
#
# 只续「该续的」：source=auto 且 auto_renew=true 且剩余天数 <= renew_days。
# 续期完由 app.py 重装证书并 reload nginx。
LOG=/var/log/nftables-web-cert-renew.log
APP=""
for c in /opt/nftables-web-v2/backend/app.py /opt/nftables-web/app.py; do
  if [ -f "$c" ]; then APP="$c"; break; fi
done
if [ -z "$APP" ]; then
  echo "$(date '+%F %T') 找不到 app.py，跳过本次续期" >> "$LOG"
  exit 1
fi
cd "$(dirname "$APP")" || exit 1
python3 "$APP" --renew-certs >> "$LOG" 2>&1
exit $?
'''


def _renew_due_certs():
    """把所有到期在即的自动证书续掉。

    返回 (renewed, errors)：renewed 是续成功的域名列表，errors 是
    「该续但没续成」的原因列表 —— 这部分必须让用户看得见，
    静默失败等于没做。

    ⚠️ 每张证书**单独** try/except（P1-40）
    -------------------------------
    原来整个循环体没有异常保护。任何一个未捕获的异常都会**中止剩下
    所有证书的续期**：
      · 域名不合法 → _acme_renew 里的 _sanitize_domain 抛 ValueError；
      · 配置里那条证书记录不是 dict → c.get 抛 AttributeError；
      · acme.sh 调用异常、磁盘满、权限不足 …
    后果被放大了好几倍：**一张坏证书 ⇒ 全部证书停止续期** ⇒
    全部陆续过期 ⇒ 网关的 TLS 证书集体失效，
    而日志里只有一行 traceback，没有任何地方说「还有 N 张没续」。
    （这张坏证书自己还会**每 30 分钟**再炸一次，把同样的事重演一遍。）
    """
    config, rp = _get_rp_config()
    renewed = []
    errors = []
    for c in list(rp.get("certificates", [])):
        domain = ''
        try:
            if not isinstance(c, dict):
                # 配置被手工改坏时这一条可能不是对象
                errors.append(f"证书记录格式非法（{type(c).__name__}），已跳过")
                continue
            if c.get("source") != "auto":
                continue
            if not c.get("auto_renew"):
                continue
            domain = c.get("domain", "")
            cert_path = c.get("cert_path", "")
            _exp, days = _get_cert_expiry(cert_path)
            if days < 0:
                errors.append(f"{domain}: 读不到证书有效期（文件缺失或格式不对）")
                continue
            try:
                renew_days = int(c.get("renew_days") or 60)
            except (TypeError, ValueError):
                renew_days = 60
            if days > renew_days:
                continue
            provider = c.get("dns_provider") or "ali"
            creds = _get_dns_credentials(rp, provider)
            if not creds:
                errors.append(f"{domain}: 缺少 {provider} 的 DNS 凭证，无法自动续期")
                continue
            ok, res = _acme_renew(domain, provider, creds)
            if not ok:
                errors.append(f"{domain}: {res.get('error', '续期失败')}")
                continue
            c["expires_at"] = res.get("new_expires_at")
            c["days_remaining"] = res.get("days_remaining")
            renewed.append(domain)
        except Exception as e:
            # 一张证书出问题**绝不能**连累剩下的证书。
            # 记下原因，继续下一张 —— 这正是 P1-40 的修复点。
            label = domain or '(未知域名)'
            print(f'[ERROR] 证书 {label} 续期异常（已跳过这张，'
                  f'其余证书继续续期）: {type(e).__name__}: {e}', flush=True)
            errors.append(f"{label}: 续期异常（{type(e).__name__}）—— "
                          f"已跳过这一张，其余证书继续续期")
    if renewed:
        try:
            _save_rp_config(config)
        except Exception as e:
            # 续期本身成功了，只是「新的到期时间」没记进配置。
            # 也要报出来 —— 否则下次还会再续一遍（重复续期不是坏事，
            # 但用户看到的到期时间会一直是旧的）。
            print(f'[ERROR] 续期结果落盘失败: {type(e).__name__}: {e}', flush=True)
            errors.append(f"续期结果落盘失败（{type(e).__name__}）—— "
                          f"证书已续期，但到期时间没有写进配置")
    return renewed, errors


def _ensure_cert_renew_cron():
    """静默确保证书续期脚本与 crontab 就绪（幂等）。

    与 _ensure_ipv6_cron 同一套套路：脚本由面板自己写，crontab 按
    「脚本路径」去重，避免历史条目残留导致重复执行。
    """
    try:
        os.makedirs(os.path.dirname(CERT_RENEW_SCRIPT_PATH), exist_ok=True)
        with open(CERT_RENEW_SCRIPT_PATH, 'w') as f:
            f.write(CERT_RENEW_SCRIPT)
        os.chmod(CERT_RENEW_SCRIPT_PATH, 0o755)
    except OSError as e:
        print(f'[WARN] 证书续期脚本写入失败: {e}', flush=True)
        return False
    ok, msg = _upsert_cron_for(CERT_RENEW_SCRIPT_PATH, CERT_RENEW_CRON_ENTRY)
    if not ok:
        print(f'[WARN] 证书续期 cron 配置失败: {msg}', flush=True)
    return ok


def _deploy_all_rules(config=None):
    """重新生成认证网关配置并重载 nginx。

    v0.8.1：反代服务只有网关一条暴露面（gateway_port + path 前缀），
    不再为每条规则生成独立的站点 conf。原先这里同时生成两套 —— 一套无认证、
    一套有认证，导致 public_access 在两处含义不同、用户配的字段一半失效。

    保留的安全约束：
      1. 只删「属于本面板」的 conf（带本面板标记），用户自己放在 conf.d
         下的站点配置一律不动。
      2. 部署前整目录快照，nginx -t 失败时整体回滚。
    """
    if config is None:
        config = load_config()
    config = _migrate_rp_rules(config)

    # 部署前整目录快照（仅当已有内容时），供 nginx -t 失败时回滚
    backup_dir = NGINX_CONF_DIR + '.deploybak'
    shutil.rmtree(backup_dir, ignore_errors=True)
    if os.path.isdir(NGINX_CONF_DIR):
        try:
            shutil.copytree(NGINX_CONF_DIR, backup_dir)
        except OSError as e:
            print(f'[WARN] nginx conf 目录快照失败: {e}', flush=True)
            backup_dir = None
    else:
        backup_dir = None

    def _rollback(msg):
        if backup_dir is None or not os.path.isdir(backup_dir):
            # 首次部署：conf.d 原本就不存在，没有可回滚的历史状态。
            return False, f"{msg}（首次部署，无历史配置可回滚；新配置已写入磁盘但 nginx 未重载）"
        try:
            shutil.rmtree(NGINX_CONF_DIR, ignore_errors=True)
            shutil.copytree(backup_dir, NGINX_CONF_DIR)
            _nginx_reload()
        except Exception as e:
            print(f'[WARN] nginx conf 回滚失败: {e}', flush=True)
            shutil.rmtree(backup_dir, ignore_errors=True)
            return False, f"{msg}（回滚 nginx 配置也失败，请手工检查 {NGINX_CONF_DIR}）"
        # 恢复成功之后才清理快照
        shutil.rmtree(backup_dir, ignore_errors=True)
        return False, f"{msg}（已回滚 nginx 配置，nginx 仍运行原配置）"

    try:
        # 清理本面板遗留的旧站点 conf。
        # v0.8.0 之前每条规则都会生成 {domain}-{port}.conf，那批文件带本面板
        # 标记（RP_CONF_MARKER），现在没有任何用途，必须清掉 —— 留着就是
        # 一批无认证的站点配置还在 nginx 里跑着。
        removed = 0
        if os.path.isdir(NGINX_CONF_DIR):
            for fname in os.listdir(NGINX_CONF_DIR):
                if not fname.endswith('.conf') or fname == GATEWAY_CONF_NAME:
                    continue
                full = os.path.join(NGINX_CONF_DIR, fname)
                if _is_managed_conf(full):
                    try:
                        os.remove(full)
                        removed += 1
                    except OSError as e:
                        print(f'[WARN] 删除遗留 nginx 配置失败 {fname}: {e}', flush=True)
        if removed:
            print(f'[INFO] 已清理 {removed} 个 v0.8.0 遗留的独立站点配置', flush=True)

        # 生成网关配置（唯一一份）
        ok, msg = _deploy_gateway_nginx(config)
    except Exception as e:
        return _rollback(f"生成 nginx 配置时异常: {type(e).__name__}: {e}")

    if not ok:
        return _rollback(f"nginx 配置语法错误，未重载: {msg}")

    # 快照到 nginx -t 通过之后再清
    shutil.rmtree(backup_dir, ignore_errors=True)
    return True, msg



# ======================= 认证网关 API =======================
#
# 前端页面（门户/登录/指纹）还没做，但后端必须先可管：
# 否则「网关到底开没开、开着几个服务」只能靠翻配置文件，不符合可运维的要求。

@app.route('/api/gateway/status', methods=['GET'])
def gateway_status():
    config = load_config()
    services = _gateway_services(config)
    gw_port = _safe_port(config.get("gateway_port"), 8443)
    api_port = _safe_port(config.get("auth_api_port"), 8444)

    # 探测认证服务（进程 B）是否真的在跑
    auth_alive = False
    auth_msg = ""
    try:
        import urllib.request
        req = urllib.request.Request(
            f"http://127.0.0.1:{api_port}/auth/health", method="GET")
        with urllib.request.urlopen(req, timeout=3) as r:
            auth_alive = (r.status == 200)
    except Exception as e:
        auth_msg = f"{type(e).__name__}: {e}"[:120]

    # 网关实际状态（conf 在不在 / 端口有没有人听）。读不到就当"不确定但没开"，
    # 宁可让面板报警也不要谎报健康 —— 这个接口的唯一价值就是不骗人。
    try:
        actual = _gateway_actual_state(config)
    except Exception as e:
        actual = {'nginx_conf_exists': False, 'port': gw_port,
                  'port_listening': False, 'enabled': False,
                  'error': f'{type(e).__name__}: {e}'[:120]}

    gw_enabled = bool(config.get("gateway_enabled"))
    gw_domain = _safe_gateway_domain(config.get("gateway_domain", "") or "")
    reject_direct_ip = config.get("gateway_reject_direct_ip") is True
    if gw_enabled and reject_direct_ip and gw_domain:
        public_url = f"https://{gw_domain}:{gw_port}/"
    elif gw_enabled:
        public_url = f"https://<你的域名或公网IP>:{gw_port}/"
    else:
        public_url = None

    return jsonify({
        "success": True,
        "data": {
            "enabled": bool(config.get("gateway_enabled")),
            # enabled 只是**期望**。面板必须能看见实际情况，否则就重演 .224 那一出：
            # 磁盘 true、界面「已启用」、而公网唯一入口 8443 早就没人听了。
            "actual": actual,
            "divergent": bool(config.get("gateway_enabled")) != bool(actual.get("enabled")),
            "gateway_port": gw_port,
            "auth_api_port": api_port,
            "auth_alive": auth_alive,
            "auth_error": auth_msg,
            "public_url": public_url,
            "session_timeout": _int_or(config.get("auth_session_timeout"), 1800),
            # 兜底值必须和 DEFAULT_CONFIG 一致，否则配置缺这个键时
            # 面板会向用户显示「绝对上限 0（不启用）」而实际生效的是 43200。
            "absolute_timeout": _int_or(config.get("auth_absolute_timeout"),
                                        DEFAULT_CONFIG["auth_absolute_timeout"]),
            # 兜底值必须和 DEFAULT_CONFIG 一致（2026-11-05 用户拍板 P2-5：
            # 原来这里是 True、DEFAULT_CONFIG 里也是 True，但网关那边
            # 的缺省是 False ⇒ 三处不一致 ⇒ 界面显示与实际生效对不上）。
            "lan_bypass": bool(config.get("auth_lan_bypass", False)),
            "reject_direct_ip": reject_direct_ip,
            "gateway_domain": gw_domain,
            # 仅供前端输入框占位提示，来自默认证书 SAN / base_domain 推导。
            "suggested_base_domain": _rp_base_domain(config),
            "services": [
                {
                    "name": str(r.get("name") or p.lstrip("/"))[:64],
                    "path": p,
                    "public": bool(r.get("public_access")),
                    # 有 host 分发入口时，url 给**绝对地址**（含域名与端口），
                    # 否则面板上显示的链接点开还是走路径前缀那一套，
                    # 用户会以为「host 分发没生效」。
                    # 端口必须带上：网关按设计就跑在自定义高位端口上，
                    # 漏掉端口点开就是 443 —— 要么打不开，要么撞上别的服务。
                    "url": (f"https://{rh}:{gw_port}/" if rh else f"/{p}/"),
                    "host": rh,
                }
                for r, p, _pr, _h, _tp, rh in services
            ],
            "nginx_conf": os.path.join(NGINX_CONF_DIR, GATEWAY_CONF_NAME)
                           if config.get("gateway_enabled") else None,
        }
    })


def _int_or(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


@app.route('/api/gateway/config', methods=['POST'])
def gateway_set_config():
    """更新网关相关配置项并下发。字段全部走 validate_config，非法一律 400。"""
    config = load_config()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "请求体必须是 JSON 对象"}), 400

    allowed = set(GATEWAY_OWNED_CONFIG_KEYS) | {'deploy_mode'}
    new_cfg = dict(config)
    changed = []
    for k, v in data.items():
        if k not in allowed:
            return jsonify({"success": False,
                            "message": f"不支持的字段 {k!r}（可改: {', '.join(sorted(allowed))}）"}), 400
        # isinstance(True, int) 在 Python 里为真，所以数字字段必须显式把 bool 挡掉 ——
        # 但**只能对数字字段挡**。写成 `isinstance(v, bool) or (...)` 时这个判断在 or 的
        # 左边、不受字段名约束，于是 gateway_enabled / auth_lan_bypass 这两个合法布尔项
        # 也被一律拒绝：前端 saveGatewayConfig 每次都发这两个字段，于是「保存网关配置」
        # 从 v0.8.0 落地起就永远 400，网关开关在面板上根本没法用。
        if k.endswith(("_port", "_timeout")) and (isinstance(v, bool) or not isinstance(v, (int, float))):
            return jsonify({"success": False, "message": f"{k} 类型非法: {v!r}"}), 400
        if not isinstance(v, (bool, int, float, str, type(None), list, dict)):
            return jsonify({"success": False, "message": f"{k} 类型非法: {type(v).__name__}"}), 400
        if k == "gateway_reject_direct_ip" and not isinstance(v, bool):
            return jsonify({
                "success": False,
                "message": f"gateway_reject_direct_ip 类型非法: {v!r}（必须是布尔 true/false）",
            }), 400
        if k == "gateway_domain" and isinstance(v, str):
            v = v.strip().lower()
            if v.endswith("."):
                v = v[:-1]
        new_cfg[k] = v
        changed.append(k)

    errs = validate_config(new_cfg)
    if errs:
        return jsonify({"success": False, "message": "；".join(errs),
                        "errors": errs}), 400

    # 先部署、后落盘 —— 与反代规则 CRUD 同一顺序。
    # 原来是 save_config() 在前：一旦 nginx 部署失败，磁盘上已经是新配置，
    # 而生效的是旧配置，两者从此不一致；用户看到「配置已保存但网关部署失败」，
    # 下次再动别的字段时又会基于这份落盘配置重新生成，静默放大问题。
    # _deploy_gateway_nginx 自己带快照与 _undo，失败不留痕。
    # _deploy_gateway_nginx 自己带快照与 _undo，失败不留痕，并且**已经**做过
    # 「端口真的在听吗」的校验 —— 那个检查放在函数内部，因为
    # _deploy_all_rules（反代规则增删改走的路）也会调到这里。
    deploy_ok, deploy_msg = _deploy_gateway_nginx(new_cfg)
    if not deploy_ok:
        # 端点只负责把失败翻译成稳定的错误码，具体判定在函数内部做。
        not_listening = deploy_msg.startswith(GATEWAY_NOT_LISTENING_MSG.split('{')[0])
        return jsonify({
            "success": False,
            "code": "GATEWAY_NOT_LISTENING" if not_listening else None,
            "message": f"网关部署失败，配置未保存：{deploy_msg}",
        }), 500

    save_config(new_cfg)

    # 改的是防火墙侧要放行的端口，必须同步 nftables，否则「配好了但公网连不上」
    fw_ok, fw_msg = _apply_ruleset(new_cfg)
    if not fw_ok:
        return jsonify({"success": False,
                        "message": f"网关配置已下发，但防火墙放行更新失败：{fw_msg}"}), 500

    # 「网关开着 + LAN 内免登录」这个组合本身不是错误，但它意味着
    # **同一个局域网里的任何设备**（访客 Wi-Fi、客人的手机）访问公网入口
    # 都不用登录，直接用上所有已开放的服务。2026-10-16 fresh install 实测：
    # 当时 DEFAULT_CONFIG 的 auth_lan_bypass 默认为 True，且 setup.sh 不写这个键，
    # 于是全新安装出来的机器天然落在这个组合上，而面板当时一个字都不提。
    # ⚠️ 2026-11-05（P2-5）：缺省值已改成 False ⇒ 全新安装不再天然落进来；
    #   但**存量配置里存着 True 的机器**仍然会命中下面这条提醒 ——
    #   那是管理员自己选过的，不该被静默改掉，只该提醒。
    #
    # 判据取**结果配置**而不是「本次请求改了什么」：在已开的网关上单独打开
    # bypass，比一开始就两个都开着更危险 —— 那是在拿掉一层已经生效的保护，
    # 但它不体现在 gateway_enabled 这个字段的变化里。
    # 应答里的提示语挂在这里：前端 app.js 把 data.warning 直接用 toast
    # 显示（app.js:2410-2413）⇒ 前端零改动就能看到。
    _notices = []
    # ── 认证服务内部端口变了 ⇒ 必须提示重启（条目 55）────────────────
    #
    # 为什么必须提示：认证服务是**另一个进程**，监听端口在 import 时就
    # 读死了（auth_gateway.py: BIND_PORT = int(os.environ.get("AUTH_API_PORT"))），
    # 改配置不会让它重读。而 nginx 的 auth_request 子请求地址是**面板
    # 生成配置时按新端口写进去的** ⇒ 改完端口的瞬间：nginx 指向新端口、
    # 认证服务还在旧端口 ⇒ **所有登录请求 502**。
    #
    # 为什么面板一路绿灯查不出来：部署后的「端口真的在听吗」校验查的是
    # 对外的 gateway_port，不是这个内部端口 ⇒ 查不出来。
    #
    # 为什么只提示不自动重启：重启认证服务要处理「新端口起不来」的回滚，
    # 副作用面比提示大得多 —— 用户点了保存却发现网关瘫了，比没提示更难查。
    _old_api_port = _safe_port(config.get("auth_api_port"), 8444)
    _new_api_port = _safe_port(new_cfg.get("auth_api_port"), 8444)
    if _old_api_port != _new_api_port:
        _notices.append(
            f"认证服务内部端口已从 {_old_api_port} 改为 {_new_api_port}："
            f"认证服务是独立进程、监听端口在启动时固定，"
            f"必须重启认证服务才生效（执行 /etc/init.d/nftables-web-auth restart）。"
            f"在重启之前，nginx 的认证子请求会指向新端口、而认证服务仍在旧端口，"
            f"所有登录都会失败。")
    if new_cfg.get("gateway_enabled") and new_cfg.get("auth_lan_bypass"):
        subnet = new_cfg.get("lan_subnet4") or "局域网网段"
        _notices.append(
            f"网关已启用，且「LAN 内免登录」保持开启："
            f"来自 {subnet} 的设备访问 {new_cfg.get('gateway_port')} 端口无需登录，"
            f"可直接使用所有已开放的服务。如果这台路由器对外来访客网络开放"
            f"（访客 Wi-Fi 等），请在本页面关闭「LAN 内免登录」。")
    _gw_domain_notice = _safe_gateway_domain(new_cfg.get("gateway_domain", "") or "")
    if (new_cfg.get("gateway_enabled") is True
            and new_cfg.get("gateway_reject_direct_ip") is True
            and _gw_domain_notice):
        _gw_port_notice = _safe_port(new_cfg.get("gateway_port"), 8443)
        _notices.append(
            f"已开启「禁止 IP / 未知域名直连」：请通过 https://{_gw_domain_notice}:{_gw_port_notice}/ 访问网关，"
            f"并确认 DNS 解析与证书覆盖该域名（局域网 5443 面板不受影响）。")
    warning = "；".join(_notices) if _notices else None

    return jsonify({"success": True,
                    "data": {"changed": changed, "message": deploy_msg,
                             "warning": warning}})


# ======================= 反代规则 API =======================

@app.route('/api/reverse-proxy/rules', methods=['GET'])
def rp_get_rules():
    """列出反代服务。

    v0.8.1：每条服务对应网关里的一段 location，证书是网关的统一证书，
    所以这里不再返回每条规则各自的证书信息与独立 conf 路径。
    """
    config, rp = _get_rp_config()
    config = _migrate_rp_rules(config)
    gw_port = _safe_port(config.get('gateway_port'), 8443)
    rules_out = []
    for r in rp["rules"]:
        rp_host = _safe_rp_host(r.get("host", "") or "")
        rules_out.append({
            **r,
            # 访问地址：网关统一入口 + 路径前缀，UI 直接展示这个
            "access_url": f"{gw_port}{r.get('path_prefix', '')}/",
            # host 分发入口的对外地址（含端口）。UI 要把它显示出来 ——
            # 只显示路径前缀那个，用户会以为域名入口没生效。
            "host": rp_host,
            "host_url": (f"https://{rp_host}:{gw_port}/" if rp_host else ""),
        })
    return jsonify({"success": True,
                    "data": {"rules": rules_out, "total": len(rules_out)}})



@app.route('/api/reverse-proxy/detect-api-prefix', methods=['POST'])
def rp_detect_api_prefix():
    """探测目标应用**自己声明**的 API 路径前缀（读它的 openapi.json）。

    为什么要有这个端点：让用户手填「上游的 API 前缀」是可行的，但
    没人知道上游到底用什么前缀，填错了就是 404 照旧。
    openapi.json 是上游自己声明的路由表，读它既不用猜，也不会把
    「页面里普通的路径字符串」误当成 API 前缀（那是扫 HTML 的老办法
    会犯的错，实测会把应用改坏）。

    只探测、不落盘 —— 探测结果由调用方自己决定怎么用。

    ⚠️ 2026-11-24 起界面上的两个输入框已撤掉，新建规则时由
    _rp_autofill_path_rewrite 自动探测并填好；本端点保留为**诊断入口**。
    """
    data = request.get_json(silent=True) or {}
    addr = str(data.get('target_address', '') or '').strip()
    proto = str(data.get('target_protocol', 'http') or 'http').strip().lower()
    if '://' in addr:
        proto, _, addr = addr.partition('://')
        proto = proto.lower()
    host, _, port = addr.rpartition(':')
    host, port = host.strip(), port.strip()
    if proto not in ('http', 'https'):
        return jsonify({"success": False,
                        "message": "target_protocol 只允许 http 或 https"}), 400
    if not host or not _is_port(port):
        return jsonify({"success": False,
                        "message": "target_address 必须是 内网IP:端口"}), 400
    # ⚠️ 目标必须落在 LAN 网段内（P2-9）：否则这个端点就是个通用抓取器，
    # 返回值还能区分「超时/拒绝/404」⇒ 拿来扫 LAN 和公网都行。
    if not _detect_target_allowed(host):
        return jsonify({"success": False,
                        "message": "target_address 必须是 LAN 网段内的内网 IP:端口"}), 400
    prefixes, err = _detect_upstream_api_prefixes(host, port, proto)
    return jsonify({"success": True,
                    "data": {"prefixes": prefixes, "error": err}})


@app.route('/api/reverse-proxy/detect-protocol-relative', methods=['POST'])
def rp_detect_protocol_relative():
    """检测上游首页里有没有「协议相对 URL」（属性值以 // 开头）。

    这是「根绝对路径改写」开关的**预检**：宽模式用的 sub_filter 是
    字面量匹配，会把协议相对 URL 一起改坏（nginx 的 sub_filter 不支持
    正则，也没法用负向断言排除 //）。所以开启前先探一下，
    探到了就明确告诉用户这个开关会改坏哪些东西。

    只探测、不落盘 —— 探测结果由前端显示，用户自己决定要不要开。

    ⚠️ 2026-11-24 起界面上的两个输入框已撤掉，改由保存时自动检测
    （见 _rp_autofill_path_rewrite）；本端点保留为**诊断入口**，
    用来查「这台上游开了改写到底会不会改坏资源」。
    """
    data = request.get_json(silent=True) or {}
    addr = str(data.get('target_address', '') or '').strip()
    proto = str(data.get('target_protocol', 'http') or 'http').strip().lower()
    if '://' in addr:
        proto, _, addr = addr.partition('://')
        proto = proto.lower()
    host, _, port = addr.rpartition(':')
    host, port = host.strip(), port.strip()
    if proto not in ('http', 'https'):
        return jsonify({"success": False,
                        "message": "target_protocol 只允许 http 或 https"}), 400
    if not host or not _is_port(port):
        return jsonify({"success": False,
                        "message": "target_address 必须是 内网IP:端口"}), 400
    # ⚠️ 同 detect-api-prefix：目标必须在 LAN 网段内（P2-9）
    if not _detect_target_allowed(host):
        return jsonify({"success": False,
                        "message": "target_address 必须是 LAN 网段内的内网 IP:端口"}), 400
    _root_abs, count, samples, err = _detect_upstream_path_shapes(host, port, proto)
    return jsonify({"success": True,
                    "data": {"count": count, "samples": samples, "error": err}})


# ── 防火墙控制入口（2026-11-04）──────────────────────────────
#
# 把**面板自己**经认证网关暴露出来，在门户里点一下就能进防火墙控制台。
#
# 为什么需要「预设」而不是让用户自己填一条反代规则：
#   面板的 API 路径是**根绝对**的（/api/config、/api/auth/login…），
#   静态资源也是根绝对（/styles.css、/assets/*、/app.js、/pixelbg.js）。
#   ⇒ 走路径前缀入口（/fw/）时，浏览器会把这些请求解析到**网关的根路径**上，
#     而不是 /fw/ 下面 ⇒ 页面能打开、数据接口全 404。
#   修法是网关的路径改写（生成器里本来就有这两个开关）：
#     api_path_prefix=/api    —— 窄模式：把 '/api 前缀字面量改写成 '/fw/api'
#                                （生成的 sub_filter 带 application/javascript，
#                                 所以 app.js 里的 '/api/xxx' 也会被改写）
#     rewrite_root_paths=true —— 宽模式：把 href="/x" / src="/x" 改成 "/fw/x"
#   这两个是界面上的高级字段，填漏一个就出现「页面能开、数据全 404」，
#   而且症状极具迷惑性（用户以为是自己部署坏了）⇒ 这里直接给配好的规则。
FW_CONSOLE_PREFIX = '/fw'
FW_CONSOLE_NAME = '防火墙控制'


def _fw_console_target(config):
    """防火墙控制入口的上游地址（host:port）。

    ⚠ 面板**只绑 LAN IP**（127.0.0.1 连不上是设计如此）——
      所以上游不能用 127.0.0.1，得用它绑的那个地址。
    优先用运行时探测到的绑定地址（最准），拿不到时退回配置里的 router_ip4。
    """
    host = (PANEL_BIND_ADDR or str(config.get('router_ip4') or '').strip())
    if not host:
        return ''
    return f'{host}:{HTTPS_PORT}'


def _rp_add_validated_rule(config, rp, clean):
    """把一条**已校验**的反代规则落盘并生效。

    返回 (rule_id, err_msg, http_status)：
      err_msg 为 None ⇒ 成功；否则是给前端看的错误文案。

    ⚠ 顺序必须与 v0.8.1 以来一致：**先部署、后落盘** ——
      部署失败时规则不落盘，等于没发生（否则这条坏规则会永久留在配置里，
      之后每一次反代保存都会重新生成同样失败的 nginx 配置并返回 500，
      整个功能瘫掉）。
    """
    new_id = _next_id("rp", [r["id"] for r in rp["rules"]])
    now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
    rule = {"id": new_id, **clean,
            "created_at": now_iso, "updated_at": now_iso}
    rp["rules"].append(rule)

    # 交叉校验：这条反代的目标如果已经有端口转发指向它，就形成了一条免登录
    # 的公网入口 —— DNAT 走 nftables，根本不经过 nginx 的认证层。
    # 必须放在 append 之后（config 里才是候选状态）、部署之前（拦住才不生成
    # nginx 配置）。rp 是 config 的子字典引用，所以 pop 能干净地撤销 append。
    conflicts = _rp_forward_conflicts(config)
    if conflicts:
        rp["rules"].pop()
        return None, "；".join(conflicts), 400

    deploy_ok, deploy_msg = _deploy_all_rules(config)
    if not deploy_ok:
        rp["rules"].pop()
        return None, f"网关配置未生效，规则已丢弃: {deploy_msg}", 500

    _save_rp_config(config)

    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return new_id, fw_msg, 500
    return new_id, None, 200


@app.route('/api/reverse-proxy/fw-console', methods=['POST'])
def rp_add_fw_console():
    """一键添加「防火墙控制」入口。

    幂等：已经有 /fw 前缀的规则时不重复添加，直接返回那条规则。

    暴露面：public_access=false（**仅内网**）。
      面板 v0.8.0 起的设计是「面板没有任何公网入口」，
      这条入口不破坏它 —— 网关侧 allow <lan_cidr>; deny all，
      公网用户即使登录了门户，点进来也会被网关挡成 403。
      （面板自己也认得真实来源 IP，见 _client_ip()，两道防线都在。）
    """
    config, rp = _get_rp_config()
    rules = rp["rules"]

    for r in rules:
        if _safe_path_prefix(r.get("path_prefix", "")) == FW_CONSOLE_PREFIX:
            return jsonify({"success": True, "data": {
                "rule_id": r.get("id"),
                "message": "防火墙控制入口已存在（可在列表里直接开关它）",
                "created": False}})

    target = _fw_console_target(config)
    if not target:
        return jsonify({"success": False,
                        "message": "面板不知道自己的地址（router_ip4 为空），"
                                   "请先到「网络接口」里填好路由器 IP 再试"}), 400

    data = {
        "name": FW_CONSOLE_NAME,
        "path_prefix": FW_CONSOLE_PREFIX,
        "host": "",
        "target_address": target,
        "target_protocol": "https",
        "public_access": False,
        "enabled": True,
        "icon": "FW",
        # 路径改写：面板的 API 与静态资源都是根绝对路径（见上面的说明）
        "api_path_prefix": "/api",
        "rewrite_root_paths": True,
    }
    clean, err = _validate_rp_service(data, existing={}, all_rules=rules)
    if err:
        return jsonify({"success": False, "message": err}), 400

    new_id, err_msg, status = _rp_add_validated_rule(config, rp, clean)
    if err_msg:
        return jsonify({"success": False, "message": err_msg}), status
    return jsonify({"success": True, "data": {
        "rule_id": new_id, "message": "防火墙控制入口已添加",
        "created": True, "nginx_reloaded": True}})


@app.route('/api/reverse-proxy/rules', methods=['POST'])
def rp_create_rule():
    """新建一条反代服务。

    v0.8.1：反代服务只存在于认证网关一条路径上（gateway_port + path 前缀），
    证书用网关的统一证书。所以这里不再有 domain / listen_port / ssl_cert_id，
    规则本身也不再对应任何独立的 nginx 站点文件。
    """
    config, rp = _get_rp_config()
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    clean, err = _validate_rp_service(data, existing={}, all_rules=rp["rules"])
    if err:
        return jsonify({"success": False, "message": err}), 400

    # 自动探测上游的路径形态，按需填好改写开关（2026-11-24）。
    #
    # ⚠️ **只在新建时做**，编辑时不覆盖：
    #   · 界面上的两个输入框已经撤掉，用户没机会手填这两个字段
    #     ⇒ 它们只可能来自「上一次自动探测的结论」或「内置预设的硬编码值」，
    #     重新探测只会用「这次探测的结果」覆盖掉已经生效的正确配置；
    #   · 内置的「防火墙控制」入口（/fw）上游就是面板自己，
    #     面板首页正文里写着 `href="//cdn.example.com/x.css` 这句**说明文字**
    #     （实测命中），按协议相对规则会判成「不能开」⇒ 会把 /fw 的改写关掉、
    #     把面板自己的 CSS/JS 放跑 ⇒ 内置入口直接坏掉。
    #   · 前端保存时会把**所有**规则逐条 PUT 一遍，编辑路径上加探测
    #     ⇒ 每次保存都要 N×2 次网络请求，保存会明显变慢。
    autofill_note = _rp_autofill_path_rewrite(clean)

    # 落盘与生效的顺序（先部署后落盘、冲突回滚）统一走 _rp_add_validated_rule，
    # 「防火墙控制」预设那条规则走的是同一段 ⇒ 两处行为不会分叉。
    new_id, err_msg, status = _rp_add_validated_rule(config, rp, clean)
    if err_msg:
        return jsonify({"success": False, "message": err_msg}), status

    return jsonify({"success": True, "data": {
        "rule_id": new_id, "message": "反代服务已创建",
        "nginx_reloaded": True, "autofill_note": autofill_note,
        # 自动探测的结果回传给前端：前端本地那份规则对象还带着保存前的
        # 空值，不回写的话列表里会显示「API 路径前缀：空」，
        # 而服务端其实已经填好了 —— 界面与实际生效值对不上。
        "api_path_prefix": clean.get("api_path_prefix", ""),
        "rewrite_root_paths": bool(clean.get("rewrite_root_paths"))}})

@app.route('/api/reverse-proxy/rules/<rule_id>', methods=['PUT'])
def rp_update_rule(rule_id):
    """更新一条反代服务。校验入口与新建完全一致（_validate_rp_service）。"""
    config, rp = _get_rp_config()
    rule = _find_rp_rule(rp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400

    clean, err = _validate_rp_service(data, existing=rule, all_rules=rp["rules"])
    if err:
        return jsonify({"success": False, "message": err}), 400

    now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
    created_at = rule.get("created_at", now_iso)
    original = dict(rule)          # 交叉校验失败时要原样还回去
    rule.clear()
    rule.update({"id": rule_id, **clean,
                 "created_at": created_at,
                 "updated_at": now_iso})

    # 交叉校验（同新建）：改动后的目标若与端口转发撞上，就是免登录入口。
    # 校验的是「已改完」的候选状态，所以放在 mutate 之后、部署之前。
    conflicts = _rp_forward_conflicts(config)
    if conflicts:
        rule.clear()
        rule.update(original)
        return jsonify({"success": False, "message": "；".join(conflicts)}), 400

    # 同新建：先部署、后落盘，部署失败不保存（理由见 rp_create_rule）
    deploy_ok, deploy_msg = _deploy_all_rules(config)
    if not deploy_ok:
        return jsonify({"success": False,
                        "message": f"网关配置未生效，修改已丢弃: {deploy_msg}"}), 500

    _save_rp_config(config)

    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500

    return jsonify({"success": True, "data": {
        "rule_id": rule_id, "message": "反代服务已更新",
        "nginx_reloaded": True}})

@app.route('/api/reverse-proxy/rules/<rule_id>', methods=['DELETE'])
def rp_delete_rule(rule_id):
    config, rp = _get_rp_config()
    rule = _find_rp_rule(rp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    rp["rules"] = [r for r in rp["rules"] if r["id"] != rule_id]
    # v0.8.1 起反代服务没有独立的站点 conf，删除后由 _deploy_all_rules
    # 重新生成网关配置即可，不需要单独删文件。
    #
    # 同新建/修改：先部署、后落盘。删除是唯一「必须落盘」和「必须部署成功」
    # 方向相反的场景，所以顺序照旧保留先部署 —— 部署失败则不落盘，
    # 规则仍在配置里、nginx 也仍跑着含该规则的配置，两边一致。
    deploy_ok, deploy_msg = _deploy_all_rules(config)

    if deploy_ok:
        _save_rp_config(config)

    # 更新防火墙（走统一的安全流程：语法预检 + 原子写盘 + 失败回滚）
    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500

    # nginx 侧彻底失败时不能回 success:true。此前这条路径只把 deploy_ok 塞进
    # 响应体的 nginx_reloaded 字段，顶层仍报成功 —— 前端只认顶层 success，
    # 于是「部署失败、nginx 还在跑含已删站点的旧配置」被显示成「删除成功」。
    if not deploy_ok:
        return jsonify({
            "success": False,
            "code": "NGINX_DEPLOY_FAILED",
            "message": f"nginx 配置未生效，删除已丢弃: {deploy_msg}",
            "data": {"message": "删除未生效（nginx 配置生成失败，规则仍在配置中）",
                     "nginx_reloaded": False},
        }), 500
    return jsonify({"success": True, "data": {"message": "反代规则已删除", "nginx_reloaded": deploy_ok}})


# ======================= 独立反代 API =======================

def _get_standalone_proxy_config():
    """读取 standalone_proxy 配置段，保证容器结构可用。"""
    config = load_config()
    sp = config.get("standalone_proxy")
    if not isinstance(sp, dict):
        sp = {}
        config["standalone_proxy"] = sp
    if not isinstance(sp.get("rules"), list):
        sp["rules"] = []
    return config, sp


def _find_standalone_rule(sp, rule_id):
    for r in sp.get("rules", []):
        if isinstance(r, dict) and r.get("id") == rule_id:
            return r
    return None


def _standalone_rule_access_url(rule):
    scheme = "https" if rule.get("ssl_enabled", True) else "http"
    domain = str(rule.get("domain", "") or "").strip()
    host = domain or "<服务器地址>"
    return f"{scheme}://{host}:{rule.get('listen_port', '')}/"


def _standalone_cert_summaries(config):
    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        return []
    out = []
    for c in (rp.get("certificates") or []):
        if not isinstance(c, dict):
            continue
        cp = c.get("cert_path", "")
        expires_at, days = _get_cert_expiry(cp)
        sans = _get_cert_san(cp)
        out.append({
            "id": c.get("id", ""),
            "domain": c.get("domain", ""),
            "source": c.get("source", ""),
            "expires_at": expires_at,
            "days_remaining": days,
            "sans": sans,
            "wildcard": any(s.startswith("*.") for s in sans)
                        or bool(c.get("wildcard")),
        })
    return out


@app.route('/api/standalone-proxy/rules', methods=['GET'])
def sp_get_rules():
    config, sp = _get_standalone_proxy_config()
    rules_out = []
    for r in sp.get("rules", []):
        if not isinstance(r, dict):
            continue
        item = dict(r)
        item["access_url"] = _standalone_rule_access_url(item)
        rules_out.append(item)
    return jsonify({"success": True, "data": {
        "rules": rules_out,
        "total": len(rules_out),
        "gateway_port": _safe_port(config.get("gateway_port"), 8443),
        "certificates": _standalone_cert_summaries(config),
    }})


@app.route('/api/standalone-proxy/rules', methods=['POST'])
def sp_create_rule():
    config, sp = _get_standalone_proxy_config()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    existing_ids = [r.get("id") for r in sp["rules"] if isinstance(r, dict)]
    new_id = standalone_proxy.new_rule_id(existing_ids)
    try:
        clean = standalone_proxy.normalize_rule(data, rule_id=new_id)
        now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
        rule = {"id": new_id, **clean,
                "created_at": now_iso, "updated_at": now_iso}
        sp["rules"].append(rule)
        standalone_proxy.validate_standalone_proxy(config,
                                                   https_port=HTTPS_PORT)
    except standalone_proxy.StandaloneProxyError as e:
        if sp["rules"] and sp["rules"][-1].get("id") == new_id:
            sp["rules"].pop()
        return jsonify({"success": False,
                        "message": f"规则校验失败: {e}"}), 400

    deploy_ok, deploy_msg = _deploy_standalone_proxy_nginx(config)
    if not deploy_ok:
        sp["rules"].pop()
        return jsonify({
            "success": False,
            "message": f"独立反代配置未生效，规则已丢弃: {deploy_msg}",
        }), 500

    save_config(config)
    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500
    return jsonify({"success": True, "data": {
        "rule_id": new_id, "message": "独立反代规则已创建",
        "nginx_reloaded": True,
    }})


@app.route('/api/standalone-proxy/rules/<rule_id>', methods=['PUT'])
def sp_update_rule(rule_id):
    config, sp = _get_standalone_proxy_config()
    rule = _find_standalone_rule(sp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    original = dict(rule)
    try:
        clean = standalone_proxy.normalize_rule(data, rule_id=rule_id,
                                                existing=rule)
        now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
        rule.clear()
        rule.update({"id": rule_id, **clean,
                     "created_at": original.get("created_at", now_iso),
                     "updated_at": now_iso})
        standalone_proxy.validate_standalone_proxy(config,
                                                   https_port=HTTPS_PORT)
    except standalone_proxy.StandaloneProxyError as e:
        rule.clear()
        rule.update(original)
        return jsonify({"success": False,
                        "message": f"规则校验失败: {e}"}), 400

    deploy_ok, deploy_msg = _deploy_standalone_proxy_nginx(config)
    if not deploy_ok:
        rule.clear()
        rule.update(original)
        return jsonify({
            "success": False,
            "message": f"独立反代配置未生效，修改已丢弃: {deploy_msg}",
        }), 500

    save_config(config)
    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500
    return jsonify({"success": True, "data": {
        "rule_id": rule_id, "message": "独立反代规则已更新",
        "nginx_reloaded": True,
    }})


@app.route('/api/standalone-proxy/rules/<rule_id>', methods=['DELETE'])
def sp_delete_rule(rule_id):
    config, sp = _get_standalone_proxy_config()
    rule = _find_standalone_rule(sp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    original_rules = list(sp["rules"])
    sp["rules"] = [r for r in sp["rules"]
                   if not (isinstance(r, dict) and r.get("id") == rule_id)]

    deploy_ok, deploy_msg = _deploy_standalone_proxy_nginx(config)
    if not deploy_ok:
        sp["rules"] = original_rules
        return jsonify({
            "success": False,
            "code": "NGINX_DEPLOY_FAILED",
            "message": f"独立反代配置未生效，删除已丢弃: {deploy_msg}",
        }), 500

    save_config(config)
    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500
    return jsonify({"success": True, "data": {
        "message": "独立反代规则已删除", "nginx_reloaded": True,
    }})


@app.route('/api/standalone-proxy/rules/<rule_id>/toggle', methods=['POST'])
def sp_toggle_rule(rule_id):
    config, sp = _get_standalone_proxy_config()
    rule = _find_standalone_rule(sp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "请求体格式非法"}), 400
    if "enabled" in data:
        if not isinstance(data["enabled"], bool):
            return jsonify({"success": False,
                            "message": "enabled 必须是布尔 true/false"}), 400
        new_enabled = data["enabled"]
    else:
        new_enabled = not bool(rule.get("enabled", True))

    original = dict(rule)
    candidate = dict(rule)
    candidate["enabled"] = new_enabled
    try:
        clean = standalone_proxy.normalize_rule(candidate, rule_id=rule_id,
                                                existing=rule)
        now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
        rule.clear()
        rule.update({"id": rule_id, **clean,
                     "created_at": original.get("created_at", now_iso),
                     "updated_at": now_iso})
        standalone_proxy.validate_standalone_proxy(config,
                                                   https_port=HTTPS_PORT)
    except standalone_proxy.StandaloneProxyError as e:
        rule.clear()
        rule.update(original)
        return jsonify({"success": False,
                        "message": f"规则校验失败: {e}"}), 400

    deploy_ok, deploy_msg = _deploy_standalone_proxy_nginx(config)
    if not deploy_ok:
        rule.clear()
        rule.update(original)
        return jsonify({
            "success": False,
            "message": f"独立反代配置未生效，启停已丢弃: {deploy_msg}",
        }), 500

    save_config(config)
    fw_ok, fw_msg = _apply_ruleset(config)
    if not fw_ok:
        return jsonify({"success": False, "message": fw_msg}), 500
    return jsonify({"success": True, "data": {
        "rule_id": rule_id, "enabled": new_enabled,
        "message": "独立反代规则已启用" if new_enabled else "独立反代规则已停用",
        "nginx_reloaded": True,
    }})


@app.route('/api/reverse-proxy/rules/<rule_id>/test', methods=['POST'])
def rp_test_rule(rule_id):
    # 反代连通性测试的**最小耗时**（毫秒）。不可达时也要等满这么久，
    # 消除「连接被拒绝（立刻返回）」与「超时（等 5 秒）」的时间差 ——
    # 否则响应耗时本身就是端口扫描的 oracle。详见函数内的说明。
    _RP_TEST_MIN_WAIT_MS = 1500
    config, rp = _get_rp_config()
    rule = _find_rp_rule(rp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    target = rule.get("target_address", "")
    if not target:
        return jsonify({"success": False, "message": "目标地址为空"}), 400

    # 解析 host:port
    host = target
    port = 80
    if ":" in target:
        parts = target.rsplit(":", 1)
        host, port = parts[0], int(parts[1])
    if rule.get("target_protocol") == "https":
        port = port or 443

    # TCP 连通性测试
    #
    # ⚠️ 这里天然是一个**内网端口扫描 oracle**（Shannon 渗透测试 finding，
    # 实测坐实）：把规则的 target_address 改成任意 host:port 再打这个端点，
    # 就能问「这个端口开还是不开」。agent 实测扫出了
    #   127.0.0.1:8444 ✅  127.0.0.1:22 ✅  192.168.100.233:22 ✅
    #   127.0.0.1:5443 ❌ refused  127.0.0.1:9 ❌ refused
    #
    # 它**不是权限提升**（要管理员会话，而管理员本来就能配任意反代目标），
    # 但管理员口令一旦泄露，攻击者不必再找别的 SSRF 点 —— 直接拿它扫
    # 整个内网。
    #
    # 这个端点没法在「保留功能」的前提下彻底消灭（管理员确实需要测自己
    # 的反代目标通不通），所以做纵深防御，把 oracle 的精度和可追溯性收紧：
    #   ① 错误信息归一化 —— 不回显原始异常（Connection refused /
    #      timed out / DNS 失败原本三者可区分）
    #   ② 不可达时也等满同样的时间 —— 消除「refused 立即返回 vs 超时等
    #      5 秒」这个**时间侧信道**
    #   ③ 记审计 —— 谁在什么时候探测了哪个 host:port
    import socket
    reachable = False
    t0 = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        sock.close()
        reachable = True
    except Exception:
        # 原始异常文本**不回显**（见上）。它会被写进下面的审计行，
        # 但审计是本机 root 才看得着的日志，不是 HTTP 响应。
        pass
    elapsed_ms = int((time.time() - t0) * 1000)

    if reachable:
        response_ms = elapsed_ms
        message = f"目标服务可达 ({response_ms}ms)"
    else:
        # ② 不可达时也等满 _RP_TEST_MIN_WAIT_MS —— 让「拒绝连接」和
        # 「超时」在耗时上没有差别，否则时间本身就是 oracle。
        _wait = _RP_TEST_MIN_WAIT_MS - elapsed_ms
        if _wait > 0:
            time.sleep(_wait / 1000.0)
        response_ms = -1
        message = "连接失败：目标不可达"

    # ③ 审计：让「口令泄露后扫内网」留下痕迹。
    print(f'[AUDIT] rp_test_rule rule={rule_id} target={host}:{port} '
          f'reachable={reachable} from={_client_ip() or "-"}', flush=True)

    return jsonify({"success": True, "data": {
        "target_reachable": reachable,
        "response_time_ms": response_ms,
        "ssl_valid": reachable,
        "message": message
    }})


# ======================= DNS 提供商 API =======================

@app.route('/api/reverse-proxy/dns-providers', methods=['GET'])
def rp_get_dns_providers():
    """获取所有支持的 DNS 提供商列表"""
    config, rp = _get_rp_config()
    stored_creds = rp.get("dns_credentials", {})
    providers_out = []
    for pid, pinfo in DNS_PROVIDERS.items():
        # 检查是否已配置
        creds = _get_dns_credentials(rp, pid)
        configured = bool(creds)
        # 构造 fields（脱敏）
        fields_out = []
        for field in pinfo["fields"]:
            f = {"key": field["key"], "label": field["label"], "type": field["type"]}
            if creds and creds.get(field["key"]):
                if field["type"] == "password":
                    f["value"] = _mask_password(creds[field["key"]])
                else:
                    f["value"] = creds[field["key"]][:4] + "****" if len(creds[field["key"]]) > 4 else "****"
            fields_out.append(f)
        providers_out.append({
            "id": pid,
            "name": pinfo["name"],
            "acme_param": pinfo["acme_param"],
            "fields": fields_out,
            "configured": configured,
        })
    return jsonify({"success": True, "data": {"providers": providers_out}})


# ======================= SSL 证书 API =======================

@app.route('/api/reverse-proxy/certificates', methods=['GET'])
def rp_get_certs():
    config, rp = _get_rp_config()
    certs_out = []
    for c in rp.get("certificates", []):
        expires_at, days = _get_cert_expiry(c.get("cert_path", ""))
        # 读取 issuer
        issuer = ""
        cp = c.get("cert_path", "")
        if cp and os.path.exists(cp):
            try:
                r = subprocess.run(["openssl", "x509", "-in", cp, "-noout", "-issuer"],
                                   capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    issuer = r.stdout.strip().replace("issuer=", "")
            except Exception:
                pass
        sans = _get_cert_san(cp)
        certs_out.append({
            **c,
            "expires_at": expires_at,
            "days_remaining": days,
            "issuer": issuer,
            # 证书实际覆盖的域名（SAN）。domain 字段只是用户填的标签，
            # 泛域名证书靠这个字段才能看出「还盖住了哪些子域」。
            "sans": sans,
            # 是不是泛域名，实时从 SAN 推导 —— 存进配置的 wildcard 字段
            # 只反映「申请时怎么申请的」，证书被重新上传/替换后可能对不上了，
            # 而证书自己的 SAN 永远是事实。
            "wildcard": any(s.startswith("*.") for s in sans) or bool(c.get("wildcard")),
        })
    return jsonify({"success": True, "data": {"certificates": certs_out, "total": len(certs_out)}})


@app.route('/api/reverse-proxy/certificates/upload', methods=['POST'])
def rp_upload_cert():
    config, rp = _get_rp_config()
    raw_domain = request.form.get("domain", "").strip()
    try:
        # 允许写 *.example.com：上传的泛域名证书如果填了带星号的域名，
        # 归一化成主域名做标签和目录名（目录名带 * 在 shell 通配里是坑）。
        domain, _parsed_wildcard = _sanitize_cert_domain(raw_domain)
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    cert_file = request.files.get("cert_file")
    key_file = request.files.get("key_file")
    if not domain or not cert_file or not key_file:
        return jsonify({"success": False, "message": "domain, cert_file, key_file 不能为空"}), 400

    cert_dir = os.path.join(NGINX_SSL_DIR, _cert_dir_name(domain, _parsed_wildcard))
    os.makedirs(cert_dir, exist_ok=True)
    fullchain_path = os.path.join(cert_dir, "fullchain.pem")
    key_path = os.path.join(cert_dir, "privkey.pem")

    # 先落到临时文件校验，通过了再覆盖正式文件。
    # 直接 save 到正式路径的话，传错私钥就已经把原来能用的证书冲掉了 ——
    # 而 nginx 还在用旧证书配新私钥，故障立刻出现且不可逆。
    tmp_c = fullchain_path + ".upload.tmp"
    tmp_k = key_path + ".upload.tmp"
    try:
        # ⚠️ 私钥必须在**落盘那一刻**就是紧的。
        # 旧写法是 key_file.save(tmp_k) → os.replace(tmp_k, key_path)
        # → os.chmod(key_path, 0o600)：save() 按 umask 建 0644 的文件，
        # replace 之后正式私钥也是 0644，chmod 在**之后**才做 ——
        # 中间有一小段时间，全设备的本地用户都能读到这个私钥。
        # 私钥泄露 = 身份凭据泄露，这个窗口不能靠「很短」来糊弄。
        # 现在：先按目标权限把 tmp 建好（save 对已存在文件不改权限），
        # 再写内容 ⇒ 私钥落盘即 0600，replace 之后也是 0600。
        _ensure_file_mode(tmp_k, 0o600)
        cert_file.save(tmp_c)
        key_file.save(tmp_k)
        ok, why = _cert_key_pair_ok(tmp_c, tmp_k)
        if not ok:
            _unlink_quiet(tmp_c)
            _unlink_quiet(tmp_k)
            return jsonify({"success": False,
                            "message": f"证书校验未通过：{why}"}), 400
        # worker 的组读权限在 replace **之前**给好 ⇒ 正式私钥一落地
        # 就是 640 root:<worker 组>，不需要再有「先 0600 再放宽」的过渡态。
        _harden_key_for_nginx_worker(tmp_k)
        os.replace(tmp_c, fullchain_path)
        os.replace(tmp_k, key_path)
    except Exception as e:
        _unlink_quiet(tmp_c)
        _unlink_quiet(tmp_k)
        return jsonify({"success": False, "message": f"写入证书失败: {e}"}), 500

    # 兜底再 harden 一次（幂等）：万一上面 chgrp 失败，这里补上
    os.chmod(key_path, 0o600)
    _harden_key_for_nginx_worker(key_path)

    expires_at, days = _get_cert_expiry(fullchain_path)
    now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")

    # 是不是泛域名，以**证书自己的 SAN** 为准，不看用户填的标签 ——
    # 标签填错的话，面板显示的覆盖范围就是错的。
    is_wildcard = any(s.startswith("*.") for s in _get_cert_san(fullchain_path))

    # 同 domain **且同类型**（普通 / 泛域名）的 manual 证书已存在时，视为
    # "重新上传/续期"：复用旧 id 和 created_at，替换 entry 内容
    # （保留反代规则的引用关系）。
    #
    # ⚠ 判定必须带上 wildcard：泛域名证书与普通证书现在**分目录存放**
    # （见 _cert_dir_name），它们是两张不同的证书，文件互不覆盖。
    # 只按 domain 匹配的话，上传一张泛域名证书会把普通证书的**条目**挤掉，
    # 而普通证书的文件还留在磁盘上没人引用 ⇒ 面板里凭空少一张证书。
    existing_manual = None
    for c in rp.get("certificates", []):
        if (c.get("domain") == domain and c.get("source") == "manual"
                and bool(c.get("wildcard")) == is_wildcard):
            existing_manual = c
            break

    if existing_manual:
        new_id = existing_manual["id"]
        cert_entry = {
            **existing_manual,
            "cert_path": fullchain_path,
            "key_path": key_path,
            "expires_at": expires_at,
            "days_remaining": days,
            "wildcard": is_wildcard,
        }
        rp["certificates"] = [cert_entry if c["id"] == new_id else c
                              for c in rp["certificates"]]
        replaced = True
    else:
        new_id = _next_id("cert", [c["id"] for c in rp.get("certificates", [])])
        cert_entry = {
            "id": new_id,
            "domain": domain,
            "wildcard": is_wildcard,
            "source": "manual",
            "cert_path": fullchain_path,
            "key_path": key_path,
            "expires_at": expires_at,
            "days_remaining": days,
            "auto_renew": False,
            "dns_provider": "",
            "created_at": now_iso,
        }
        rp["certificates"].append(cert_entry)
        replaced = False

    # 上传泛域名证书时顺手把 base_domain 补上 —— 用户下一步就是
    # 「给服务填域名做 host 分发」，域名从哪来应该由证书说了算，
    # 而不是让用户手填一遍（填错一个字符，浏览器就是满屏证书告警）。
    _rp_sync_base_domain(config)

    _save_rp_config(config)

    # 上传完必须真的下发 nginx，否则这张证书不会生效。
    #
    # 2026-10-21 .1 实测：13:42:38 传了阿里云证书（cert_001），
    # 而 8443 一直用自签证书（/etc/nginx/ssl/nftables-web/），
    # 面板却显示证书列表里有它、默认证书也是它 —— 两边对不上，
    # 原因就是这里只 _save_rp_config、不部署。
    #
    # 沿用 reupload 的约定：先落盘再部署，部署失败只改文案、不改成功状态
    # （文件与配置已经更新，nginx reload 失败不推翻这件事）。
    nginx_reloaded = True
    deploy_msg = ''
    try:
        deploy_ok, deploy_msg = _deploy_all_rules(config)
        if not deploy_ok:
            nginx_reloaded = False
    except Exception as e:
        nginx_reloaded = False
        deploy_msg = f'{type(e).__name__}: {e}'

    msg = "证书已重新上传（替换同域名旧证书）" if replaced else "证书上传成功"
    if not nginx_reloaded:
        msg += f"，但 nginx 未生效: {deploy_msg}"
    return jsonify({"success": True, "data": {"cert_id": new_id, "domain": domain, "cert_path": fullchain_path, "key_path": key_path, "expires_at": expires_at, "replaced": replaced, "nginx_reloaded": nginx_reloaded, "message": msg}})


@app.route('/api/reverse-proxy/certificates/<cert_id>/download', methods=['GET'])
def rp_download_cert(cert_id):
    """打包下载证书（fullchain + key）。

    ⚠️ 二次认证（P1-21）
    ------------------
    原来**任何面板会话**都能导出私钥。清单原话：「证书私钥下载端点任何面板
    会话都能导出，无二次认证」。

    私钥是**身份凭据**，导出它等于把身份交出去。而面板会话的存在理由
    未必那么强：浏览器里可能有 XSS、用户可能把电脑借给别人、cookie 可能
    被别的扩展读到。光「已登录」不足以授权导出私钥 —— 这是与「改密码」
    同级别的操作，应该有同级别的确认。

    要求：请求必须带 `X-Confirm-Password` 头，内容是**面板口令**。
    用头而不是 query 参数：口令进 URL 会被写进 nginx access log、
    浏览器历史、Referer —— 那等于换个地方泄露一次。

    猜口令的成本必须和猜登录一样高 ⇒ 复用登录的限流表。

    ⚠️ 这道检查放在**任何文件访问之前**：先确认再查证书存不存在，
    否则未确认的调用者仍能靠 404/200 的差别把证书列表探出来。
    """
    ip = _client_ip() or 'unknown'
    allowed, retry_after = _check_rate_limit(ip)
    if not allowed:
        return jsonify({
            'success': False,
            'code': 'RATE_LIMITED',
            'message': f'操作过于频繁，请 {retry_after} 秒后再试',
        }), 429

    confirm = (request.headers.get('X-Confirm-Password') or '').strip()
    if not confirm:
        return jsonify({
            'success': False,
            'code': 'CONFIRM_REQUIRED',
            'message': '导出私钥需要二次确认：请提供面板口令。',
        }), 403
    if not _password_set():
        return jsonify({
            'success': False,
            'code': 'NEED_SETUP',
            'message': '系统尚未设置密码，无法二次确认',
        }), 403
    if not _verify_password(confirm, _read_password_hash()):
        _record_login_failure(ip)
        return jsonify({
            'success': False,
            'code': 'CONFIRM_FAILED',
            'message': '口令不正确',
        }), 403
    _clear_login_failures(ip)

    config, rp = _get_rp_config()
    cert = _find_rp_cert(rp, cert_id)
    if not cert:
        return jsonify({"success": False, "message": "证书不存在"}), 404

    cert_path = cert.get("cert_path", "")
    key_path = cert.get("key_path", "")
    if not cert_path or not os.path.exists(cert_path):
        return jsonify({"success": False, "message": "证书文件不存在"}), 404
    if not key_path or not os.path.exists(key_path):
        return jsonify({"success": False, "message": "私钥文件不存在"}), 404

    domain = _sanitize_domain(cert.get("domain", cert_id))
    mem = io.BytesIO()
    try:
        with zipfile.ZipFile(mem, 'w', zipfile.ZIP_DEFLATED) as z:
            z.write(cert_path, f"{domain}-fullchain.pem")
            z.write(key_path, f"{domain}-privkey.pem")
    except OSError as e:
        return jsonify({"success": False, "message": f"打包失败: {e}"}), 500

    mem.seek(0)
    resp = send_file(
        mem,
        as_attachment=True,
        download_name=f"{domain}.zip",
        mimetype="application/zip",
    )
    # ⚠️ 必须**显式覆盖**，不能用 setdefault（2026-11-21 核实补）
    #
    # send_file 会无条件置 `Cache-Control: no-cache`（Werkzeug 3.1.9 的
    # rv.cache_control.no_cache = True，在 max_age 分支之前就设了）。
    # 而 _security_headers 里的 no-store 是 setdefault ⇒ 压不过已有的头。
    # 实测（Flask 3.1.3 + Werkzeug 3.1.9）：send_file 的响应头就是 no-cache。
    #
    # no-cache ≠ no-store：no-cache 是「可以存，但复用前必须回源校验」，
    # 浏览器**允许把响应写进磁盘缓存**。这个包里装的是 TLS 私钥 ——
    # 落进磁盘缓存 = 私钥在磁盘上留了一份，共享电脑上谁都能拷走。
    # 敏感响应只能 no-store。
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/api/reverse-proxy/certificates/<cert_id>/reupload', methods=['POST'])
def rp_reupload_cert(cert_id):
    """手动证书的"续期"：覆盖文件 + 刷新 expires_at，保留 cert id 和引用关系"""
    config, rp = _get_rp_config()
    cert = _find_rp_cert(rp, cert_id)
    if not cert:
        return jsonify({"success": False, "message": "证书不存在"}), 404
    if cert.get("source") != "manual":
        return jsonify({"success": False, "message": "仅手动证书支持 reupload，ACME 证书请用 /renew"}), 400

    cert_file = request.files.get("cert_file")
    key_file = request.files.get("key_file")
    if not cert_file or not key_file:
        return jsonify({"success": False, "message": "cert_file, key_file 不能为空"}), 400

    cert_path = cert.get("cert_path", "")
    key_path = cert.get("key_path", "")
    if not cert_path or not key_path:
        return jsonify({"success": False, "message": "证书路径配置异常"}), 500

    try:
        tmp_c = cert_path + ".reupload.tmp"
        tmp_k = key_path + ".reupload.tmp"
        # 同 upload：私钥落盘那一刻就得是紧的（见 rp_upload_cert 的注释）
        _ensure_file_mode(tmp_k, 0o600)
        cert_file.save(tmp_c)
        key_file.save(tmp_k)
        # 同 upload：先校验再覆盖。传错私钥时原来能用的证书必须保住 ——
        # nginx 正在用它，被冲掉就是立即且不可逆的握手失败。
        ok, why = _cert_key_pair_ok(tmp_c, tmp_k)
        if not ok:
            _unlink_quiet(tmp_c)
            _unlink_quiet(tmp_k)
            return jsonify({"success": False,
                            "message": f"证书校验未通过：{why}"}), 400
        _harden_key_for_nginx_worker(tmp_k)
        os.replace(tmp_c, cert_path)
        os.replace(tmp_k, key_path)
        os.chmod(key_path, 0o600)
        _harden_key_for_nginx_worker(key_path)
    except OSError as e:
        return jsonify({"success": False, "message": f"写入文件失败: {e}"}), 500

    expires_at, days = _get_cert_expiry(cert_path)
    cert["expires_at"] = expires_at
    cert["days_remaining"] = days
    _save_rp_config(config)

    # 重新部署所有反代规则（刷新 nginx 配置 + reload）
    try:
        _deploy_all_rules(config)
    except Exception as e:
        # 文件已更新，配置已保存，reload 失败不影响主流程
        return jsonify({
            "success": True,
            "data": {
                "cert_id": cert_id,
                "expires_at": expires_at,
                "days_remaining": days,
                "message": f"证书已重新上传，但 nginx reload 失败: {e}",
            },
        }), 200

    return jsonify({
        "success": True,
        "data": {
            "cert_id": cert_id,
            "domain": cert.get("domain", ""),
            "expires_at": expires_at,
            "days_remaining": days,
            "message": "证书已重新上传并刷新 nginx",
        },
    })


@app.route('/api/reverse-proxy/certificates/request', methods=['POST'])
def rp_request_cert():
    config, rp = _get_rp_config()
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    raw_domain = data.get("domain", "").strip()
    if not raw_domain:
        return jsonify({"success": False, "message": "domain 不能为空"}), 400
    try:
        domain, parsed_wildcard = _sanitize_cert_domain(raw_domain)
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    # 两种写法都能表达泛域名：域名框里直接写 *.example.com，
    # 或者写 example.com 再勾「包含泛域名」。
    wildcard = bool(data.get("wildcard")) or parsed_wildcard
    # ── 同域名的旧证书：不拦，但要处理 ──
    #
    # 为什么原来要拦：怕同一个域名挂两张证书，nginx 不知道用哪张。
    # 但泛域名证书（*.example.com）**完全覆盖**普通证书（example.com）——
    # 两张不是冲突而是**包含**关系。原来的「已有证书 ⇒ 400」把用户卡死了：
    #   手动上传过 example.com 之后，*.example.com 永远申请不下来；
    #   而那张手动上传的又因为是默认证书删不掉 ⇒ 死锁（用户报的现象）。
    #
    # ⇒ 同 domain + 同 wildcard ⇒ 原地替换那张（**保留 id** ——
    #   default_cert_id 指向的是 id，换 id 会让它指向一张不存在的证书，
    #   网关会静默退到面板自签证书）；
    #   同 domain + 不同 wildcard ⇒ 两张都留着（覆盖范围不同，各有用途），
    #   新证书显示在列表下面，用户可以手动「设为默认」。
    same_idx = -1
    for _i, _c in enumerate(rp.get("certificates", [])):
        if _c.get("domain") == domain and bool(_c.get("wildcard")) == wildcard:
            same_idx = _i
            break

    dns_provider = data.get("dns_provider", "ali").strip()
    if dns_provider not in DNS_PROVIDERS:
        return jsonify({"success": False, "message": f"不支持的 DNS 提供商: {dns_provider}"}), 400

    # 收集凭证：优先用请求中的，阿里云可以自动读取
    dns_credentials = data.get("dns_credentials")
    if not dns_credentials:
        dns_credentials = _get_dns_credentials(rp, dns_provider)
    if not dns_credentials:
        provider_name = DNS_PROVIDERS[dns_provider]["name"]
        if dns_provider == "ali":
            return jsonify({"success": False, "message": f"未提供 {provider_name} 凭证，且 DDNS 配置中未找到阿里云 AccessKey"}), 400
        return jsonify({"success": False, "message": f"请提供 {provider_name} 的 DNS 凭证"}), 400

    # 非阿里云：保存凭证到配置
    if dns_provider != "ali" and data.get("dns_credentials"):
        if "dns_credentials" not in rp:
            rp["dns_credentials"] = {}
        rp["dns_credentials"][dns_provider] = data["dns_credentials"]

    ok, result = _acme_issue(domain, dns_provider, dns_credentials, wildcard=wildcard)
    if not ok:
        return jsonify({"success": False, "message": result.get("error", "证书申请失败"), "log": result.get("log", "")}), 400

    now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S+08:00")
    cert_entry = {
        "id": "",
        "domain": domain,
        "wildcard": wildcard,
        "source": "auto",
        "dns_provider": dns_provider,
        "cert_path": result["cert_path"],
        "key_path": result["key_path"],
        "expires_at": result["expires_at"],
        "auto_renew": data.get("auto_renew", True),
        "renew_days": data.get("renew_days", 60),
        "created_at": now_iso,
    }
    replaced = False
    if same_idx >= 0:
        # 原地替换：保留原 id（默认证书指向的是 id，换 id 会让
        # default_cert_id 指向一张不存在的证书 ⇒ 网关退到自签证书）。
        cert_entry["id"] = rp["certificates"][same_idx]["id"]
        rp["certificates"][same_idx] = cert_entry
        replaced = True
    else:
        cert_entry["id"] = _next_id("cert", [c["id"] for c in rp.get("certificates", [])])
        rp["certificates"].append(cert_entry)
    _save_rp_config(config)
    if replaced:
        msg = "证书申请成功（已覆盖原有的同名证书）"
    else:
        msg = ("证书申请成功，已添加到证书列表；"
               "要让它成为网关证书，请点「设为默认」")
    return jsonify({"success": True, "data": {
        "cert_id": cert_entry["id"], "domain": domain, "wildcard": wildcard,
        "replaced": replaced, **result, "message": msg}})


@app.route('/api/reverse-proxy/certificates/<cert_id>/renew', methods=['POST'])
def rp_renew_cert(cert_id):
    config, rp = _get_rp_config()
    cert = _find_rp_cert(rp, cert_id)
    if not cert:
        return jsonify({"success": False, "message": "证书不存在"}), 404
    if cert.get("source") != "auto":
        return jsonify({"success": False, "message": "手动上传的证书不支持在线续期"}), 400

    cert_provider = cert.get("dns_provider", "ali")
    dns_credentials = _get_dns_credentials(rp, cert_provider)
    if not dns_credentials:
        return jsonify({"success": False, "message": "未找到 DNS 凭证，无法续期"}), 400

    ok, result = _acme_renew(cert["domain"], cert_provider, dns_credentials,
                              wildcard=bool(cert.get("wildcard")))
    if not ok:
        return jsonify({"success": False, "message": result.get("error", "续期失败")}), 400

    cert["expires_at"] = result.get("new_expires_at", "")
    _save_rp_config(config)
    return jsonify({"success": True, "data": {"cert_id": cert_id, "domain": cert["domain"], **result, "message": "证书续期成功"}})


@app.route('/api/reverse-proxy/certificates/<cert_id>', methods=['DELETE'])
def rp_delete_cert(cert_id):
    config, rp = _get_rp_config()
    cert = _find_rp_cert(rp, cert_id)
    if not cert:
        return jsonify({"success": False, "message": "证书不存在"}), 404

    # v0.8.1 起规则不再各自持有证书，网关统一用 settings.default_cert_id。
    # 这里必须改成检查默认证书 —— 否则 referenced_by 恒为空，删证书这道
    # 保护形同虚设：把正在用的默认证书删掉，网关会退到面板自签证书，
    # 用户看到的是「浏览器证书警告」，而面板显示一切正常。
    settings = rp.setdefault("settings", dict(RP_DEFAULT_SETTINGS))
    is_gateway_default = settings.get("default_cert_id") == cert_id
    default_cleared = False

    if is_gateway_default:
        # 不能悄悄把正在用的证书删掉（删了网关会退到面板自签证书，
        # 用户看到的是「浏览器证书警告」而面板一切正常，排障方向全偏）。
        #
        # 但也不能一棍子打死 —— 用户只有一张证书时，
        # 「先切换网关默认证书再删除」根本做不到（没有第二张可切），
        # 于是这张证书永远删不掉（用户报的现象：上传了删不掉）。
        #
        # ⇒ 改成：**取消默认 + 放行删除**，并在消息里说清后果
        #   （网关回退到面板自签证书，重新设一张默认即可）。
        settings["default_cert_id"] = ""
        default_cleared = True

    # 兼容旧结构里可能残留的按规则引用
    referenced_by = [r for r in rp.get("rules", []) if r.get("ssl_cert_id") == cert_id]

    if referenced_by:
        # 默认拒绝删除，提示用户传 force=true&replace_cert_id=... 强制迁移
        force = request.args.get("force", "false").lower() == "true"
        replace_with = request.args.get("replace_cert_id", "").strip()
        if not (force and replace_with):
            return jsonify({
                "success": False,
                "message": f"证书被 {len(referenced_by)} 条规则引用，无法直接删除",
                "data": {
                    "referenced_by": [{"rule_id": r["id"], "domain": r["domain"]} for r in referenced_by],
                    "hint": "如需迁移引用并删除，传 ?force=true&replace_cert_id=<新证书id>"
                }
            }), 400

        # 验证替换目标证书存在且域名一致
        new_cert = _find_rp_cert(rp, replace_with)
        if not new_cert:
            return jsonify({"success": False, "message": "替换目标证书不存在"}), 400
        if new_cert.get("domain") != cert.get("domain"):
            return jsonify({"success": False, "message": "替换证书的域名必须与原证书一致"}), 400

        # 迁移引用关系
        for r in rp["rules"]:
            if r.get("ssl_cert_id") == cert_id:
                r["ssl_cert_id"] = replace_with

    # 删除证书文件前，先检查同目录下是否还有别的 cert_entry 在用
    # 防止误删共享文件（例如 ACME 续期后原 auto 证书和新 manual 证书指向同目录）
    domain = _sanitize_domain(cert.get("domain", ""))
    cert_dir = os.path.join(NGINX_SSL_DIR, _cert_dir_name(domain, bool(cert.get("wildcard"))))
    other_uses_same_dir = [
        c for c in rp.get("certificates", [])
        if c["id"] != cert_id
        and c.get("cert_path", "")
        and os.path.dirname(c.get("cert_path", "")) == cert_dir
    ]

    if not other_uses_same_dir and os.path.isdir(cert_dir):
        try:
            shutil.rmtree(cert_dir)
        except OSError as e:
            return jsonify({"success": False, "message": f"删除证书文件失败: {e}"}), 500

    rp["certificates"] = [c for c in rp["certificates"] if c["id"] != cert_id]
    _save_rp_config(config)

    # 删掉的正是网关默认证书 ⇒ 必须把 nginx 配置重新生成并下发。
    # 不下发的话：磁盘上的证书文件已经没了，而 nginx.conf 还指着它 ⇒
    # 下次 nginx reload 直接失败（证书文件不存在），
    # 而运行中的 nginx 还在用内存里那张旧证书 ⇒ 表面一切正常。
    nginx_reloaded = True
    deploy_msg = ''
    if default_cleared:
        try:
            deploy_ok, deploy_msg = _deploy_all_rules(config)
            if not deploy_ok:
                nginx_reloaded = False
        except Exception as e:
            nginx_reloaded = False
            deploy_msg = f'{type(e).__name__}: {e}'

    msg = "证书已删除"
    if default_cleared:
        msg += ("；它原是网关默认证书，已取消默认，"
                "网关将回退到面板自签证书（请重新选择默认证书）")
    if default_cleared and not nginx_reloaded:
        msg += f"，但 nginx 未生效: {deploy_msg}"
    return jsonify({"success": True, "data": {
        "message": msg,
        "default_cleared": default_cleared,
        "nginx_reloaded": nginx_reloaded,
        "migrated_rules": len(referenced_by) if referenced_by else 0}})


# ======================= nginx 管理 API =======================

@app.route('/api/reverse-proxy/nginx/test', methods=['POST'])
def rp_nginx_test():
    ok, msg = _nginx_test()
    return jsonify({"success": True, "data": {"valid": ok, "message": msg}})


@app.route('/api/reverse-proxy/nginx/reload', methods=['POST'])
def rp_nginx_reload():
    ok, msg = _nginx_reload()
    return jsonify({"success": True, "data": {"message": msg}})


@app.route('/api/reverse-proxy/nginx/preview/<rule_id>', methods=['GET'])
def rp_nginx_preview(rule_id):
    """预览这条服务在网关配置里实际生效的那一段。

    v0.8.1 起反代服务只有网关一份配置，预览的就是它的真实产物 ——
    之前这个端点拼的是独立站点 conf，还把路径写成 {domain}.conf
    （漏了 -listen_port 后缀），预览出来的内容与实际部署根本不是一回事。
    """
    config, rp = _get_rp_config()
    config = _migrate_rp_rules(config)
    rule = _find_rp_rule(rp, rule_id)
    if not rule:
        return jsonify({"success": False, "message": "规则不存在"}), 404
    full = _generate_gateway_nginx_conf(config) or ""
    marker = f"# ---- {_sanitize_name(rule.get('name') or rule.get('path_prefix'))} ----"
    # 一条规则可能有**两段**：路径前缀入口 + host 分发入口。
    # 两段都标着同一个「---- 名字 ----」注释，所以要把**全部**出现位置
    # 都收进来 —— 只取第一段的话，host 入口出问题时预览里根本看不到它，
    # 而用户恰恰是在 host 入口上排查。
    segs = []
    idx = 0
    while True:
        i = full.find(marker, idx)
        if i < 0:
            break
        part = full[i:]
        part = part.split('\n    }\n', 1)[0] + '\n    }'
        segs.append(part)
        idx = i + len(marker)
    seg = '\n\n'.join(segs)
    return jsonify({"success": True, "data": {
        "config_content": seg or "# 网关未启用或该服务未启用",
        "config_path": GATEWAY_CONF_NAME,
    }})



# ======================= 全局设置 API =======================

@app.route('/api/reverse-proxy/settings', methods=['GET'])
def rp_get_settings():
    config, rp = _get_rp_config()
    settings = dict(rp.get("settings", RP_DEFAULT_SETTINGS))
    settings["default_cert_id"] = rp.get("settings", {}).get("default_cert_id")
    # base_domain / cookie_domain 的**生效值**（不只是落盘值）：
    # 用户可能还没设过，但默认证书里有泛域名 → 实际是可用的。
    # 前端要拿这个去提示「自动生成的域名长什么样」，所以必须是生效值。
    settings["base_domain"] = _rp_base_domain(config)
    settings["cookie_domain"] = _rp_cookie_domain(config)
    return jsonify({"success": True, "data": settings})


@app.route('/api/reverse-proxy/settings', methods=['POST'])
def rp_save_settings():
    config, rp = _get_rp_config()
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "请求体不能为空"}), 400
    settings = rp.setdefault("settings", dict(RP_DEFAULT_SETTINGS))
    for key in ["http_redirect_enabled", "hsts_enabled", "tls_min_version", "auto_reload_nginx"]:
        if key in data:
            settings[key] = data[key]
    # base_domain / cookie_domain 是**域名**，必须过一遍净化：
    # 这两个值会进 nginx 的 server_name 与 cookie 的 Domain 属性。
    # 写入路径不能像读取路径那样「非法就当空」—— 用户当场就该看到错。
    #
    # ⚠️ 只写**非空**值：空值在语义上是「用户明确清空」，但这个端点
    # 是「全局设置」页，保存别的开关时不该顺手把基础域名冻结掉 ——
    # 一旦冻结，用户后来再装泛域名证书，自动推导就再也不触发了
    # （「键存在 = 已做过决定」）。要清空请用别的入口。
    if "base_domain" in data:
        raw_bd = str(data["base_domain"] or "").strip()
        if raw_bd:
            try:
                settings["base_domain"] = _sanitize_rp_host(raw_bd)
            except ValueError as e:
                return jsonify({"success": False, "message": f"base_domain 非法：{e}"}), 400
    if "cookie_domain" in data:
        raw_cd = str(data["cookie_domain"] or "").strip().lower()
        if raw_cd:
            try:
                base = _sanitize_rp_host(raw_cd.lstrip("."))
            except ValueError as e:
                return jsonify({"success": False, "message": f"cookie_domain 非法：{e}"}), 400
            if base:
                settings["cookie_domain"] = "." + base
    _save_rp_config(config)

    # 重新生成所有规则配置
    if settings.get("auto_reload_nginx", True):
        _deploy_all_rules(config)

    return jsonify({"success": True, "data": {"message": "设置已保存"}})



@app.route('/api/reverse-proxy/certificates/<cert_id>/set-default', methods=['POST'])
def rp_set_default_cert(cert_id):
    config, rp = _get_rp_config()
    certs = {c["id"] for c in rp.get("certificates", [])}
    if cert_id not in certs:
        return jsonify({"success": False, "message": f"证书 {cert_id} 不存在"}), 404
    settings = rp.setdefault("settings", dict(RP_DEFAULT_SETTINGS))
    settings["default_cert_id"] = cert_id
    # 换默认证书 = 换「这套网关用哪个域名体系」→ 顺手把 base_domain 补上。
    _rp_sync_base_domain(config)
    _save_rp_config(config)

    # 换默认证书必须真的下发 nginx —— 只落盘的话用户永远看不到效果。
    #
    # 2026-10-21 .1 实测：13:42:38 传了阿里云证书并设为默认，
    # 8443 一直用自签证书（/etc/nginx/ssl/nftables-web/fullchain.pem），
    # 而面板显示「默认证书 = cert_001」—— 两边对不上，
    # 原因就是这里只 _save_rp_config、不部署。
    #
    # 沿用 reupload 的约定：先落盘再部署，部署失败只改文案、不改成功状态。
    nginx_reloaded = True
    deploy_msg = ''
    try:
        deploy_ok, deploy_msg = _deploy_all_rules(config)
        if not deploy_ok:
            nginx_reloaded = False
    except Exception as e:
        nginx_reloaded = False
        deploy_msg = f'{type(e).__name__}: {e}'

    msg = "默认证书已设置"
    if not nginx_reloaded:
        msg += f"，但 nginx 未生效: {deploy_msg}"
    return jsonify({"success": True, "data": {"message": msg, "default_cert_id": cert_id, "nginx_reloaded": nginx_reloaded}})


# ======================= 认证 API =======================

@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    """返回当前登录状态和系统是否已初始化密码"""
    # /api/auth/* 是 before_request 的豁免路径，世代号检查不会替我们跑，
    # 这里必须自己判 —— 否则改过密码之后前端还会拿到 authenticated=true。
    return jsonify({
        'success': True,
        'data': {
            'authenticated': _is_authenticated() and _session_epoch_ok(),
            'password_set': _password_set(),
            # P1-26：访问边界降级（配置读不出来 ⇒ 面板**不限制来源**）。
            # 原来这个状态只有服务端日志一行 [WARN]，界面上完全看不出来 ——
            # 管理员不知道此刻谁都能访问自己的面板。
            'access_boundary_warning': access_boundary_warning(),
            # 运行平台（openwrt / linux_server）—— 前端据此切换界面元素。
            'platform': platform_mode.get_platform(load_config()),
        }
    })


@app.route('/api/auth/login', methods=['POST'])
def auth_login():
    # 限流检查
    ip = _client_ip() or 'unknown'
    allowed, retry_after = _check_rate_limit(ip)
    if not allowed:
        resp = jsonify({
            'success': False,
            'code': 'RATE_LIMITED',
            'message': f'登录失败次数过多，请 {retry_after} 秒后再试',
        })
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_after)
        return resp

    data = request.get_json(silent=True) or {}
    pw = data.get('password', '')
    if not pw:
        return jsonify({'success': False, 'message': '密码不能为空'}), 400
    if not _password_set():
        return jsonify({'success': False, 'message': '系统尚未设置密码，请先初始化', 'code': 'NEED_SETUP'}), 400
    if not _verify_password(pw, _read_password_hash()):
        _record_login_failure(ip)
        return jsonify({'success': False, 'message': '密码错误'}), 401
    _clear_login_failures(ip)
    session.clear()
    session['authenticated'] = True
    session.permanent = True
    session['last_active'] = time.time()
    # 绝对生命周期的计时起点（P1-22）。必须在这里打：
    # 会话建立的**那一刻**就是起点，之后再滑动也不会延长它。
    _mark_session_start()
    # 盖上当时的世代号：之后改密码会让这个值对不上，本会话自动失效。
    session['auth_epoch'] = _current_token_epoch()
    return jsonify({'success': True, 'data': {'message': '登录成功'}})


@app.route('/api/auth/logout', methods=['POST'])
def auth_logout():
    session.clear()
    return jsonify({'success': True, 'data': {'message': '已退出'}})


@app.route('/api/auth/setup', methods=['POST'])
def auth_setup():
    """首次设置密码（要求当前无密码文件存在）"""
    # setup 也加限流（防止恶意用户抢占 setup 流程）
    ip = _client_ip() or 'unknown'
    allowed, retry_after = _check_rate_limit(ip)
    if not allowed:
        resp = jsonify({
            'success': False,
            'code': 'RATE_LIMITED',
            'message': f'操作过于频繁，请 {retry_after} 秒后再试',
        })
        resp.status_code = 429
        resp.headers['Retry-After'] = str(retry_after)
        return resp

    if _password_set():
        return jsonify({'success': False, 'message': '密码已设置，请用 /login 登录', 'code': 'ALREADY_SET'}), 400
    data = request.get_json(silent=True) or {}
    pw = data.get('password', '')
    if not pw or len(pw) < 4:
        return jsonify({'success': False, 'message': '密码长度至少 4 位'}), 400
    if len(pw) > 128:
        return jsonify({'success': False, 'message': '密码长度不能超过 128 位'}), 400
    try:
        _write_password_hash(_hash_password(pw))
    except OSError as e:
        # 写入时抛错（盘满 / 权限不足 / 临时 IO 错误）也要回滚 session
        session.clear()
        return jsonify({
            'success': False,
            'code': 'PASSWORD_WRITE_FAILED',
            'message': f'密码文件写入失败：{e}。请检查磁盘空间和权限后重试',
        }), 500
    # 二次校验：写入函数正常返回但文件可能因特殊场景未落盘
    if not _password_set():
        session.clear()
        return jsonify({
            'success': False,
            'code': 'PASSWORD_WRITE_FAILED',
            'message': '密码文件写入失败，请检查磁盘空间和权限后重试',
        }), 500
    _clear_login_failures(ip)
    session.clear()
    session['authenticated'] = True
    session.permanent = True
    session['last_active'] = time.time()
    # 绝对生命周期的计时起点（P1-22）。必须在这里打：
    # 会话建立的**那一刻**就是起点，之后再滑动也不会延长它。
    _mark_session_start()
    session['auth_epoch'] = _current_token_epoch()
    return jsonify({'success': True, 'data': {'message': '密码设置成功，已自动登录'}})


@app.route('/api/auth/change-password', methods=['POST'])
def auth_change_password():
    """已登录用户修改密码"""
    # 限流：和登录失败共用同一套限制（防暴力枚举旧密码）
    client_ip = _client_ip() or 'unknown'
    allowed, retry_after = _check_rate_limit(client_ip)
    if not allowed:
        resp = jsonify({'success': False, 'code': 'RATE_LIMITED', 'message': '尝试次数过多，请稍后再试'})
        resp.headers['Retry-After'] = str(retry_after or 60)
        return resp, 429
    if not _is_authenticated():
        return jsonify({'success': False, 'message': '未登录'}), 401
    data = request.get_json(silent=True) or {}
    old_pw = data.get('old_password', '')
    new_pw = data.get('new_password', '')
    if not old_pw or not new_pw:
        return jsonify({'success': False, 'message': 'old_password 和 new_password 不能为空'}), 400
    if len(new_pw) < 4 or len(new_pw) > 128:
        return jsonify({'success': False, 'message': '新密码长度需 4-128 位'}), 400
    if not _verify_password(old_pw, _read_password_hash()):
        # 旧密码错误也记录失败（防暴力枚举）
        _record_login_failure(client_ip)
        return jsonify({'success': False, 'message': '旧密码错误'}), 401
    # 先递增世代号，**再**写密码。顺序不能反：
    #   先 epoch 后密码 → 密码写入失败时，代价只是大家被登出（安全、可重登）
    #   先密码后 epoch → epoch 写入失败时，密码已经变了但旧会话全都还活着，
    #                    用户以为改成功了，实际没有 —— 方向完全错了
    try:
        new_epoch = _bump_token_epoch()
    except Exception as e:
        return jsonify({'success': False,
                        'message': f'无法作废旧会话（{type(e).__name__}），密码未修改'}), 500

    _write_password_hash(_hash_password(new_pw))
    _clear_login_failures(client_ip)  # 修改成功清掉该 IP 的失败记录
    # 当前浏览器自己的面板会话也要清掉。
    #
    # 但**光靠 session.clear() 是不够的** —— 它只清当前这个浏览器，其它设备
    # 上的面板会话和所有网关 gw_token JWT 都照样有效。真正让它们一起失效的
    # 是上面那次 epoch 递增：面板会话比对 session['auth_epoch']，
    # 网关令牌比对 payload 里的 ep 字段，对不上就拒。
    session.clear()
    return jsonify({'success': True, 'data': {
        'message': '密码已修改，所有设备上的旧会话已失效，请重新登录',
        'reauth': True,
        'auth_token_epoch': new_epoch,
    }})


def _pick_reverse_proxy_cert():
    """扫描反代证书目录，挑一个有效期 ≥30 天的证书用作 HTTPS 服务证书。

    返回 (cert_path, key_path) 或 None。
    优先选择剩余天数最多的证书（避免选到快过期的）。
    排除 nftables-web 自签目录（避免循环复用自签证书）。
    """
    if not os.path.isdir(NGINX_SSL_DIR):
        return None
    candidates = []
    try:
        for domain in os.listdir(NGINX_SSL_DIR):
            if domain == os.path.basename(NFTABLES_WEB_SSL_DIR):
                continue  # 排除自签证书目录
            fullchain = os.path.join(NGINX_SSL_DIR, domain, "fullchain.pem")
            privkey = os.path.join(NGINX_SSL_DIR, domain, "privkey.pem")
            if not (os.path.isfile(fullchain) and os.path.isfile(privkey)):
                continue
            try:
                _exp, days = _get_cert_expiry(fullchain)
                if days >= 30:
                    candidates.append((days, fullchain, privkey, domain))
            except Exception:
                continue
    except Exception:
        return None
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)  # 取剩余天数最多的
    _, fullchain, privkey, domain = candidates[0]
    print(f"[INFO] 使用反代证书 {fullchain} (domain={domain}, 剩余 {candidates[0][0]} 天)", flush=True)
    return fullchain, privkey


def _ensure_self_signed_cert():
    """如果自签证书不存在或快过期，则生成新的。

    自签证书 CN/SAN 用 router_ip4（或 hostname fallback），让浏览器接受时警告清晰。
    """
    need_generate = True
    if os.path.exists(NFTABLES_WEB_CERT) and os.path.exists(NFTABLES_WEB_KEY):
        try:
            expires_at, days = _get_cert_expiry(NFTABLES_WEB_CERT)
            if expires_at and days > 30:
                need_generate = False
        except Exception:
            pass

    if need_generate:
        # 选 CN：优先 router_ip4，否则 hostname
        cn = 'nftables-web.local'
        try:
            cfg = load_config()
            ip = (cfg.get('router_ip4') or '').strip()
            if ip:
                cn = ip
        except Exception:
            pass
        os.makedirs(NFTABLES_WEB_SSL_DIR, exist_ok=True)
        try:
            subprocess.run([
                'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                '-keyout', NFTABLES_WEB_KEY,
                '-out', NFTABLES_WEB_CERT,
                '-days', '3650', '-nodes',
                '-subj', f'/CN={cn}',
                '-addext', f'subjectAltName=IP:{cn},DNS:{cn}',
            ], check=True, capture_output=True, text=True, timeout=30)
            os.chmod(NFTABLES_WEB_KEY, 0o600)
            _harden_key_for_nginx_worker(NFTABLES_WEB_KEY)
            os.chmod(NFTABLES_WEB_CERT, 0o644)
            print(f"[INFO] 已生成自签证书 (CN={cn}) 有效期 10 年", flush=True)
            return NFTABLES_WEB_CERT, NFTABLES_WEB_KEY
        except Exception as e:
            print(f"[WARNING] 自签证书生成失败：{e}", flush=True)
            return None
    return NFTABLES_WEB_CERT, NFTABLES_WEB_KEY


def _ensure_https_cert():
    """优先复用反代证书，否则自签。两者都失败返回 None（拒绝启动明文 HTTP）。"""
    rp_cert = _pick_reverse_proxy_cert()
    if rp_cert:
        return rp_cert
    print("[INFO] 反代证书目录无可用证书，回退到自签证书", flush=True)
    return _ensure_self_signed_cert()


def _nft_table():
    """当前平台要操作的 nftables 表名：OpenWrt 是 fw4，云服务器是 ghost_fw。

    判定口径与 platform_mode 一致：只认显式信号（环境变量
    NFTABLES_WEB_PLATFORM / 配置里的 platform 字段），绝不靠发行版去猜。

    配置用只读版读：load_config() 在配置损坏时会把文件移走，
    这条探测路径上绝不能触发那种副作用。
    """
    return platform_mode.nft_table_name(_read_config_readonly())


def _ruleset_is_empty():
    """检查我们维护的 nftables 表是否还活着（nft list table inet <表名>）。

    表名随平台走（见 _nft_table）：OpenWrt 是 fw4，云服务器是 ghost_fw。

    任何 subprocess 异常都视为"表不存在"（保守处理：宁可误报裸奔触发恢复，
    也不要漏报裸奔导致路由器真裸奔）。
    """
    try:
        res = subprocess.run(['nft', 'list', 'table', 'inet', _nft_table()],
                             capture_output=True, text=True, timeout=5)
        return res.returncode != 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        print(f'[WARN] _ruleset_is_empty() 异常，按"表不存在"处理: {e}', flush=True)
        return True


def _try_apply_rules_file(path):
    """尝试用 nft -f 应用规则文件，返回是否真的生效。

    双重验证（A-3 修复点）：
      1. nft -f returncode == 0
      2. _ruleset_is_functional() 返回 True（确认 fw4 表真存在且真的带策略）
    防止 "nft -f empty.nft" / "nft -f 假文件" 返回 0 但实际表不存在的情况。

    第二道检查用的是「严」判据而不是「表在不在」：
    nft 对整份文件是先解析后应用，语法错误会整体拒绝（这条实测过，现网零改动），
    但**语法合法、内容为空的文件会静默成功** —— 而现网本来就有 fw4 表时，
    「表还在吗」根本看不出区别，于是返回 True。

    这个误判不是小事：看门狗的重试循环是
        for p in (RULES_PATH, RULES_PATH + '.lastgood'):
            if os.path.exists(p) and _try_apply_rules_file(p): break
    一次假成功就会 break 掉，**.lastgood 永远轮不到**，接着走 basic lockdown ——
    而 basic lockdown 是降级，会丢掉端口转发。规则文件被清空这种场景
    （手工编辑、磁盘写满、脚本截断）恰好就是最需要 .lastgood 的一次。
    .224 真机演练过：空文件返回 True，现网 12 链 163 条规则一条没变。

    subprocess 异常（A-4 修复点）也返回 False，不抛出：
      - FileNotFoundError：nft 二进制不存在
      - TimeoutExpired：nft 卡死
      - OSError：底层资源错误
    """
    try:
        res = subprocess.run(['nft', '-f', path],
                             capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        print(f'[WARN] nft -f {path} 异常: {type(e).__name__}: {e}', flush=True)
        return False

    if res.returncode != 0:
        print(f'[WARN] nft -f {path} returncode={res.returncode}, '
              f'stderr={(res.stderr or res.stdout)[:200]}', flush=True)
        return False

    # 二次验证：returncode=0 也要确认规则真的落地了
    ok, detail = _ruleset_is_functional()
    if not ok:
        print(f'[WARN] nft -f {path} returncode=0 但规则集仍不可用（{detail}），'
              f'视为失败', flush=True)
        return False

    return True


def _unlink_quiet(path):
    """删除文件，忽略不存在/权限等异常（清理临时文件用）"""
    try:
        os.unlink(path)
    except OSError:
        pass


def _interface_exists(name):
    """网卡名在本机是否真实存在"""
    if not name:
        return False
    try:
        return bool(os.path.isdir(f'/sys/class/net/{name}'))
    except OSError:
        return False


def _detect_default_route_if():
    """从默认路由推断出口接口名（兜底防火墙找不到 lan_if 时用）"""
    try:
        with open('/proc/net/route', 'r') as f:
            lines = f.readlines()[1:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) > 2 and parts[1] == '00000000':   # destination 0.0.0.0
            return parts[0] or None
    return None


def _apply_basic_lockdown(config=None):
    """兜底防火墙：WAN block / LAN allow / LAN 侧必要服务端口放行。
    只在主规则 + 备份都不可用时使用，保证路由器至少有基本保护。

    双重验证：nft -f - returncode=0 且 _ruleset_is_empty() == False。
    subprocess 异常不抛出，返回 False 让外层回退到下一级（虽然这里已经是最后一级）。

    接口名与端口必须读配置，不能写死 br-lan / 22：
    deploy_mode=linux_gateway 跑在普通 Linux 上，内核接口是 eth0，
    规则里写 `iifname "br-lan"` 一条都匹配不上 → policy drop 之下没有任何
    accept → 兜底防火墙一执行就把管理员自己关在门外，而日志还报「已应用」。
    """
    if config is None:
        try:
            config = load_config()
        except Exception as e:
            print(f'[WARN] basic lockdown 读配置失败，用保守默认: {e}', flush=True)
            config = {}

    # ⚠️ lan_if 会被**原样**插进 nftables 的 `iifname "{lan_if}"` / `oifname "..."`
    # —— 不校验就是**规则注入**（P2-11）：配置里写成
    #     lo" ; delete table inet fw4; #
    # 就能把任意 nft 指令插进兜底防火墙。
    #
    # 下面的 `_interface_exists` 检查能挡住绝大多数（接口名得真的存在），
    # 但那是**存在性**检查，不是**格式**检查 —— 而且兜底规则是在
    # 「防火墙已经不可用」的紧急路径上执行的，更不该有一处未校验的插值。
    lan_if = _safe_iface(config.get("lan_if"), "br-lan")

    # 接口名必须真的存在。写错一个名字，规则照样加载成功、policy drop 照样
    # 生效，但没有任何一条 accept 匹配得上 —— 管理员被自己的兜底规则关在门外。
    # 所以这里宁可拒绝执行（返回 False，如实报「未生效」），也不装一份
    # 必然把自己锁死的规则。
    if not _interface_exists(lan_if):
        auto = _detect_default_route_if()
        if auto and _interface_exists(auto):
            print(f'[WARN] 配置的 lan_if={lan_if} 不存在，改用默认路由接口 {auto}', flush=True)
            lan_if = auto
        else:
            print(f'[ERROR] lan_if={lan_if} 在本机不存在且无法自动识别，'
                  f'拒绝执行兜底防火墙（避免 policy drop 下无 accept 把自己锁死）',
                  flush=True)
            return False

    # 只放行用户在配置里明确允许的 LAN 端口 + SSH + 面板自身端口。
    # 不放行的话兜底规则一执行就没法远程自救。
    ports = set()
    raw_ports = str(config.get("lan_allowed_ports", "") or "")
    for part in raw_ports.replace('，', ',').split(','):
        p = part.strip()
        if p.isdigit() and 0 < int(p) < 65536:
            ports.add(int(p))
    try:
        web_port = HTTPS_PORT
    except NameError:
        web_port = 5443
    ports.update({22, int(web_port)})

    port_list = ', '.join(str(p) for p in sorted(ports))
    rules = f'''table inet fw4 {{
    chain input {{
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        # SSH / 面板只允许从 LAN 侧访问，绝不在 WAN 侧放行管理端口
        iifname "{lan_if}" tcp dport {{ {port_list} }} accept
        iifname "{lan_if}" accept
    }}
    chain forward {{
        type filter hook forward priority 0; policy drop;
        iifname "{lan_if}" accept
        oifname "{lan_if}" ct state established,related accept
    }}
    chain output {{
        type filter hook output priority 0; policy accept;
    }}
}}
'''
    # ⚠️ 必须先 flush 再装，不能直接 nft -f。
    #
    # nft -f 里的 `table X { chain Y { ... } }` 块是**追加**语义，不是替换。
    # .224 真机实测（2026-10-15）：在完整规则集已经生效的状态下装这份 lockdown，
    # input 链从 30 条变成 31 条 —— 原有那 30 条一条没少，`jump input_wan`
    # 还在，`iifname "eth1"` 的 WAN 判定全都还在跑。所谓「降级」实际上什么
    # 都没降，整个优先级 4 形同虚设。
    #
    # 项目自己的规则文件开头就是 `flush ruleset`，同一个道理。
    #
    # 只 flush inet fw4 这张表（不是整表集）：nft 表里还有别人放的规则，
    # 兜底防火墙的任务只是接管防火墙判定，不必连 nat 之类一起掀掉。
    try:
        subprocess.run(['nft', 'flush', 'table', 'inet', 'fw4'],
                       capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        # 表不存在时 flush 会失败，但下面的块会自己建表 —— 不是致命错误
        print(f'[WARN] flush table inet fw4 异常（继续，lockdown 会新建表）: {e}',
              flush=True)
    try:
        res = subprocess.run(['nft', '-f', '-'], input=rules,
                             capture_output=True, text=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        print(f'[WARN] basic lockdown nft 异常: {type(e).__name__}: {e}', flush=True)
        return False

    if res.returncode != 0:
        print(f'[WARN] basic lockdown returncode={res.returncode}, '
              f'stderr={(res.stderr or res.stdout)[:200]}', flush=True)
        return False

    # 二次验证：不能只看「表在不在」—— 追加语义下表一直都在，等于永远通过。
    # 必须确认 input 链里已经没有 jump input_wan，否则说明这次是追加不是替换，
    # 降级没生效，却要报「已套用最小兜底防护」。
    if _input_chain_still_references_wan():
        print('[WARN] basic lockdown 装上后 input 链仍在引用 input_wan —— '
              '规则是追加进去的，降级未真正生效', flush=True)
        return False

    if _ruleset_is_empty():
        print('[WARN] basic lockdown returncode=0 但 fw4 表仍不存在，视为失败', flush=True)
        return False

    return True


def _input_chain_still_references_wan():
    """input 链里还有没有跳向 input_wan 的 jump（= 完整规则集仍在生效）。"""
    try:
        res = subprocess.run(['nft', 'list', 'chain', 'inet', 'fw4', 'input'],
                             capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return 'jump input_wan' in (res.stdout or '')


# ══════════════════════════════════════════════════════════════
# 防火墙看门狗（运行期自检）
#
# 启动时的 _auto_recover_ruleset_if_empty 只在服务启动那一刻跑一次。
# 如果规则集在服务运行期间被清空 —— 有人 enable 了 fw4、别的工具 flush、
# 内核异常 —— 不会有人发现，要等到面板服务重启才恢复。期间路由器是裸奔的。
#
# 三条安全约束，缺一个都可能把「自检」变成「定时砸防火墙」：
#   1. 滞回：连续 N 次判定不健康才动手。单次 nft 查询抖动（进程正忙、
#      超时）不得触发重载。
#   2. 冷却：动手之后 M 秒内不再尝试。否则规则永久损坏时会每 5 分钟
#      砸一次防火墙，把正常流量反复打断。
#   3. 互斥：与 /api/rules/apply 共用同一把锁，避免两个 nft -f 交叉。
# ══════════════════════════════════════════════════════════════

FW_WATCHDOG_DEFAULT_INTERVAL = 300       # 5 分钟
FW_WATCHDOG_MIN_INTERVAL = 60
FW_WATCHDOG_FAIL_THRESHOLD = 2           # 连续几次不健康才动手
FW_WATCHDOG_COOLDOWN = 900               # 动手后冷却 15 分钟

# 从 basic lockdown 切回完整规则集时，连续这么多次装不上就停手。
# 规则文件本身残缺时，每 5 分钟反复 nft -f 一次只是白白抖动规则集，
# 还不如如实报出来，让人手工「应用规则」重新生成一次。
_PROMOTE_MAX_FAILS = 3

# 与 _apply_ruleset 共用，防止看门狗和用户点击「应用规则」并发下发。
# 用可重入锁：本函数持锁期间会调 _auto_recover_ruleset_if_empty，
# 它内部又走 _apply_ruleset，会再次 acquire 同一把锁 —— 普通 Lock 直接死锁。
_FW_APPLY_LOCK = threading.RLock()

_WATCHDOG = {
    'stop': False,
    'fails': 0,
    'promote_fails': 0,
    'last_action_ts': 0.0,
    'last_check_ts': 0.0,
    'last_result': '尚未检查',
    'actions': 0,
}


def _fw_watchdog_settings():
    """读看门狗参数。配置读失败一律用默认值，绝不因为配置问题让自检失效。"""
    iv = FW_WATCHDOG_DEFAULT_INTERVAL
    en = True
    try:
        cfg = load_config()
        en = bool(cfg.get('fw_watchdog_enabled', True))
        iv = int(cfg.get('fw_watchdog_interval', FW_WATCHDOG_DEFAULT_INTERVAL))
    except Exception:
        pass
    # 间隔下限要兜住：间隔太短等于定时重载防火墙，比不检查还糟
    iv = max(FW_WATCHDOG_MIN_INTERVAL, iv)
    return en, iv


def _ruleset_is_degraded():
    """当前生效的是 basic lockdown（兜底规则），而不是完整规则集。

    判别标志：input 链里还有没有 `jump input_wan`（完整规则集一定有，
    basic lockdown 装完就没有了）。

    为什么必须有这个判据：`_ruleset_is_functional()` 的四条判据
    （表在 + 有 hook input + 有 policy drop + 是 filter hook）
    basic lockdown **全部满足**。所以降级一旦生效，看门狗就认定
    「防火墙正常」，此后再也不会切回 —— 敲门没了、端口转发没了、
    黑名单没了，而且没有任何自愈路径，只能人工点「应用规则」或重启。

    返回 (bool, str)：第一个是是否处于降级态，第二个是给人看的说明。
    """
    try:
        res = subprocess.run(['nft', 'list', 'table', 'inet', 'fw4'],
                             capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'无法查询规则集: {e}'
    if res.returncode != 0:
        return False, 'table inet fw4 不存在（不是降级态，是空）'
    out = res.stdout or ''
    # 判别标志：input 链里还有没有 `jump input_wan`。
    #
    # 刻意**不**用「input_wan 链存不存在」：basic lockdown 不会删掉那条链
    # （nft 的 table 块是追加语义，孤儿链会原样留着），它替换掉的只是
    # input 链的内容。.224 真机实测：装完 lockdown 后 `nft list table` 里
    # `chain input_wan` 赫然还在，但 input 链里已经没有跳向它的 jump 了。
    # 按链是否存在来判断，完整规则集和降级态会被判成同一个东西。
    if 'jump input_wan' in out:
        return False, '完整规则集'
    return True, 'basic lockdown（input 链已不再引用 input_wan：敲门/转发/黑名单均未生效）'


def _promote_lockdown_to_full():
    """处于 basic lockdown 时，尝试切回完整规则集。

    返回 (是否切回成功, 说明)。连续失败多次后停止重试 —— 规则文件本身
    就是残缺的，每 5 分钟反复 nft -f 一次只是白白抖动规则集，不如如实
    报出来让人手工重新应用一次。
    """
    if _WATCHDOG.get('promote_fails', 0) >= _PROMOTE_MAX_FAILS:
        return False, (f'仍是 basic lockdown，且规则文件连续 '
                       f'{_PROMOTE_MAX_FAILS} 次装不上（文件本身不完整），'
                       f'已停止自动重试，请手工「应用规则」一次')

    with _FW_APPLY_LOCK:
        # 拿锁后再判一次：可能正好有人在点「应用规则」
        degraded, _d = _ruleset_is_degraded()
        if not degraded:
            _WATCHDOG['promote_fails'] = 0
            return False, '已切回完整规则集'

        applied_from = None
        for p in (RULES_PATH, RULES_PATH + '.lastgood'):
            if os.path.exists(p) and _try_apply_rules_file(p):
                applied_from = p
                break

        if not applied_from:
            _WATCHDOG['promote_fails'] = _WATCHDOG.get('promote_fails', 0) + 1
            print(f'[WATCHDOG] 仍在 basic lockdown：规则文件与 .lastgood 都装不上'
                  f'（第 {_WATCHDOG["promote_fails"]} 次）', flush=True)
            return False, '仍在 basic lockdown：规则文件不可用'

        _WATCHDOG['promote_fails'] = 0
        degraded_after, _d2 = _ruleset_is_degraded()
        if degraded_after:
            print(f'[WATCHDOG] {applied_from} 已装上但仍缺 input_wan 链 —— '
                  f'该文件本身就是残缺的，需手工「应用规则」重新生成', flush=True)
            return False, f'已装 {applied_from}，但它本身不含完整规则集'
        print(f'[WATCHDOG] ✅ 已从 basic lockdown 切回完整规则集（{applied_from}）',
              flush=True)
        _WATCHDOG['actions'] = _WATCHDOG.get('actions', 0) + 1
        _WATCHDOG['last_action_ts'] = time.time()
        return True, f'已从 basic lockdown 切回完整规则集（{applied_from}）'


def _recover_ruleset_if_unhealthy():
    """规则集不健康时恢复。返回 (是否动手了, 说明)。

    三种状态要分开处理：
      · 表不在 / 表空        —— 走启动时那套四级恢复
      · 表在但链没挂策略      —— fw4 表被建出来了却是空的，重新加载规则文件即可，
                                没必要丢到 basic lockdown（那是降级，会丢端口转发）
      · 表健康但是降级态      —— basic lockdown 生效中。功能上「够用」，但敲门 /
                                端口转发 / 黑名单全丢，必须能自愈回切，
                                否则降级就是单向门。
    """
    functional, detail = _ruleset_is_functional()
    if functional:
        if not _ruleset_is_degraded()[0]:
            return False, '正常'
        return _promote_lockdown_to_full()

    with _FW_APPLY_LOCK:
        # 拿到锁之后再判一次：可能正好是用户在点「应用规则」，别抢
        functional, detail = _ruleset_is_functional()
        if functional:
            return False, '复查后已正常'

        reloaded = False
        if _ruleset_is_empty():
            print('[WATCHDOG] 规则集为空，触发启动级恢复链', flush=True)
            _auto_recover_ruleset_if_empty()
            reloaded = True
        else:
            print(f'[WATCHDOG] fw4 表存在但不可用（{detail}），重新加载规则文件',
                  flush=True)
            for _p in (RULES_PATH, RULES_PATH + '.lastgood'):
                if os.path.exists(_p) and _try_apply_rules_file(_p):
                    reloaded = True
                    break
            if not reloaded:
                # 原来这里没有这个分支：两个文件都不存在时 for 循环一次都不进，
                # 什么都没做就往下走复查。复查若恰好返回健康，就会报「已恢复」——
                # 实际上一条规则都没下发过。必须如实区分「做了什么」和「复查看着怎样」。
                print('[WATCHDOG] 规则文件与 .lastgood 均不存在，无法重新加载',
                      flush=True)

        functional, detail = _ruleset_is_functional()
        if functional:
            what = '已恢复' if reloaded else '复查后已正常（本次未执行任何重载）'
            return reloaded, f'{what}（{detail}）'
        if _apply_basic_lockdown():
            return True, '主恢复失败，已降级到 basic lockdown'
        return True, f'❗ 恢复失败：{detail} —— 路由器当前可能无防火墙'


def _watchdog_tick():
    """单次自检。看门狗线程和测试都走这里。"""
    _WATCHDOG['last_check_ts'] = time.time()
    en, _ = _fw_watchdog_settings()
    if not en:
        _WATCHDOG['last_result'] = '已停用'
        return None

    functional, detail = _ruleset_is_functional()
    if functional:
        _WATCHDOG['fails'] = 0
        # 功能判据对 basic lockdown 是成立的（表在 + policy drop + filter hook
        # 全都满足），所以这里必须再看一眼是不是降级态，否则
        # _promote_lockdown_to_full 永远没有机会被调用 —— 降级就成了单向门。
        degraded, degr = _ruleset_is_degraded()
        if not degraded:
            _WATCHDOG['promote_fails'] = 0
            _WATCHDOG['last_result'] = f'正常（{detail}）'
            return None
        # 降级态走独立的重试预算，不占用 fails / 阈值 / 冷却那套
        _WATCHDOG['last_result'] = f'降级运行中：{degr}'
        acted, msg = _promote_lockdown_to_full()
        if acted:
            _WATCHDOG['last_result'] = msg
            print(f'[WATCHDOG] 切回完整规则集：{msg}', flush=True)
            return True
        _WATCHDOG['last_result'] = msg
        return None

    _WATCHDOG['fails'] += 1
    if _WATCHDOG['fails'] < FW_WATCHDOG_FAIL_THRESHOLD:
        _WATCHDOG['last_result'] = (
            f'异常 {_WATCHDOG["fails"]}/{FW_WATCHDOG_FAIL_THRESHOLD}：{detail}'
            '（未达阈值，先观察）')
        print(f'[WATCHDOG] {detail}（连续第 {_WATCHDOG["fails"]} 次，'
              f'未达 {FW_WATCHDOG_FAIL_THRESHOLD} 次阈值，不动手）', flush=True)
        return None

    # 冷却：避免规则永久损坏时反复砸防火墙
    since = time.time() - _WATCHDOG['last_action_ts']
    if _WATCHDOG['last_action_ts'] and since < FW_WATCHDOG_COOLDOWN:
        _WATCHDOG['last_result'] = (
            f'异常但处于冷却期（还剩 {int(FW_WATCHDOG_COOLDOWN - since)}s）')
        return None

    _WATCHDOG['last_action_ts'] = time.time()
    _WATCHDOG['fails'] = 0
    acted, msg = _recover_ruleset_if_unhealthy()
    _WATCHDOG['actions'] += 1
    _WATCHDOG['last_result'] = msg
    print(f'[WATCHDOG] 触发恢复：{msg}', flush=True)
    return acted


def _watchdog_loop():
    """看门狗主循环。任何异常都不能让线程死掉 —— 死了就等于没有自检。"""
    while not _WATCHDOG['stop']:
        try:
            _, interval = _fw_watchdog_settings()
        except Exception:
            interval = FW_WATCHDOG_DEFAULT_INTERVAL
        # 分片睡眠，让 stop 能在 1 秒内生效，不必等满一个间隔
        slept = 0.0
        while slept < interval and not _WATCHDOG['stop']:
            time.sleep(1)
            slept += 1
        if _WATCHDOG['stop']:
            break
        try:
            _watchdog_tick()
        except Exception as e:
            _WATCHDOG['last_result'] = f'自检异常：{type(e).__name__}: {e}'
            print(f'[WATCHDOG] 自检异常（继续下一轮）: {e}', flush=True)


def _start_watchdog():
    """启动看门狗线程。已在跑就不重复起。"""
    global _WATCHDOG_THREAD
    if _WATCHDOG.get('thread') and _WATCHDOG['thread'].is_alive():
        return None
    _WATCHDOG['stop'] = False
    t = threading.Thread(target=_watchdog_loop, name='fw-watchdog', daemon=True)
    t.start()
    _WATCHDOG['thread'] = t
    print(f'[WATCHDOG] 防火墙自检已启动'
          f'（间隔 {_fw_watchdog_settings()[1]}s，'
          f'连续 {FW_WATCHDOG_FAIL_THRESHOLD} 次异常才动手，'
          f'冷却 {FW_WATCHDOG_COOLDOWN}s）', flush=True)
    return t


def _stop_watchdog():
    _WATCHDOG['stop'] = True
    t = _WATCHDOG.get('thread')
    if t and t.is_alive():
        t.join(timeout=3)


_WATCHDOG_THREAD = None


def _auto_recover_ruleset_if_empty():
    """启动时自动恢复 nftables ruleset（如果被清空）。

    恢复优先级：
    1. RULES_PATH（上次成功应用的规则；用户配置的最新）
    2. 按当前配置重新生成（仅当 RULES_PATH 缺失时）
    3. RULES_PATH.backup（首次 apply 时保存的"应用前"快照）
    4. basic lockdown（WAN block / LAN allow，兜底保证路由器不裸奔）

    任何一个通过双重验证（nft -f returncode=0 + 目标表真存在）就停止。
    全部失败也只记录日志，不抛异常（ruleset 空只是"没规则"而非"程序错误"，
    不应阻止 Web 服务起来 —— 用户至少还能 SSH 进来手动修）。

    ⚠️ linux_server（云服务器）模式**整条链路都不走**：这四级恢复全是
    OpenWrt 口径，尤其是优先级 4 的 basic lockdown（wan block / lan allow
    装表）—— 放到云主机上会把 SSH 和面板一起关掉 = 把机器锁死。
    云服务器的规则由面板手动「应用规则」下发。
    """
    if platform_mode.is_linux_server(_read_config_readonly()):
        print('[INFO] linux_server 模式跳过启动自动灌规则/lockdown'
              '（防云主机锁死；请由面板手动应用规则）', flush=True)
        return

    if not _ruleset_is_empty():
        return  # 表存在 → ruleset 健康，无需恢复

    print('[WARN] 启动检测：nftables ruleset 为空（inet fw4 表不存在），尝试自动恢复...', flush=True)

    # 优先级 1：当前规则文件
    if os.path.exists(RULES_PATH):
        if _try_apply_rules_file(RULES_PATH):
            print(f'[INFO] ✅ 已从 {RULES_PATH} 恢复 ruleset', flush=True)
            return
        # 文件在，但 nft -f 装不上 —— 它已经损坏了（被截断 / 语法错 / 磁盘满写残）。
        # 这种情况必须和「文件不存在」同等对待：都靠当前配置重建兜底。
        # 先把坏文件留一份证据：重建会把 RULES_PATH 覆盖掉。
        try:
            _quarantine = RULES_PATH + '.corrupted'
            shutil.copy(RULES_PATH, _quarantine)
            print(f'[WARN] 从 {RULES_PATH} 恢复失败（文件存在但装不上 = 已损坏），'
                  f'坏文件留存到 {_quarantine}，尝试按当前配置重建...', flush=True)
        except OSError as qe:
            print(f'[WARN] 从 {RULES_PATH} 恢复失败（已损坏，且留存副本失败: '
                  f'{qe}），尝试按当前配置重建...', flush=True)
    else:
        print('[WARN] 规则文件不存在，尝试按当前配置重建...', flush=True)

    # 优先级 2：按当前配置重新生成
    #
    # 这一步必须排在 .backup 之前。.backup 是「首次 apply 之前」的快照，可能比
    # 当前配置旧好几周。实测踩过（2026-10-06）：规则文件 99-custom-rules.nft 丢失，
    # 启动恢复落到 9-18 的 backup —— 那份 backup 里的 trusted 白名单没有后来才
    # 加进去的管理机 IP，于是 input 链 policy drop 把管理员自己的 SSH 和面板
    # 一起挡在门外，只能从另一台仍在白名单里的机器登进去救。
    # 「保险丝不能装在电表箱里」：恢复用的规则必须来自当前配置，而不是历史快照。
    #
    # 判据是「优先级 1 成功了吗」，**不是**「规则文件存不存在」。
    # 原来这里写的是 `if not os.path.exists(RULES_PATH)`，于是规则文件
    # 存在但已损坏时，守卫判「文件在」→ 整个重建块被跳过 → 直落 .backup。
    # 而 .backup 是 nft list ruleset 的快照（不是规则文件副本），.224 实测
    # 它的 md5 停在 4 天前、行数只有当前的一半，且带着 78a8fb3 修掉之前的
    # 敲门限流老 bug（8 处 1/minute burst 1）。等于把「敲门从来没敲通过」
    # 这个已修的 bug 又装回去。
    #
    # 配置文件不在，就绝不按配置重建 —— 直接落到优先级 3 / 4。
    #
    # 这条比守卫更硬：守卫靠「存在历史产物」来区分全新安装，而实测场景里
    # 配置和规则文件是被一起移走的，守卫此时判不出异常；只有直接检查
    # 文件存不存在才靠得住。DEFAULT_CONFIG 的敲门端口是 1/2/3/4、
    # trusted_ip 是 192.168.100.2 —— 拿它重建等于把陌生网段下发到真实网卡。
    # 宁可退到 .backup 或 basic lockdown。
    if not os.path.exists(CONFIG_PATH):
        print('[ERROR] 配置文件缺失，跳过「按配置重建」，'
              '改用 .backup 或 basic lockdown 兜底', flush=True)
    else:
        try:
            # 配置损坏时 load_config() 拿的是硬编码 DEFAULT_CONFIG（含他人网段）。
            # 开机自动重建时用它，等于每次重启都把陌生网段写进防火墙 —— 必须在
            # 这条路径上也拦住，否则「应用规则」那头的守卫形同虚设。
            _cfg = load_config()
            _bad, _err = _config_corrupted()
            if _bad:
                print(f'[ERROR] 配置损坏（{_err}），拒绝按默认配置重建规则，'
                      f'改用 backup 恢复', flush=True)
            else:
                ok, msg = _apply_ruleset(_cfg)
                if ok:
                    print(f'[INFO] ✅ 规则文件不可用，已按当前配置重新生成并加载: {msg}',
                          flush=True)
                    return
                print(f'[WARN] 按当前配置重建失败（{msg}），尝试 backup...', flush=True)
        except Exception as e:
            print(f'[WARN] 按当前配置重建异常（{e}），尝试 backup...', flush=True)

    # 优先级 3：.backup 文件
    backup_path = RULES_PATH + '.backup'
    if os.path.exists(backup_path):
        if _try_apply_rules_file(backup_path):
            print(f'[INFO] ✅ 已从 {backup_path} 恢复 ruleset', flush=True)
            return
        print(f'[WARN] 从 {backup_path} 恢复失败，尝试 basic lockdown...', flush=True)

    # 优先级 4：basic lockdown（兜底）
    if _apply_basic_lockdown():
        print('[INFO] ✅ 已应用 basic lockdown（WAN block / LAN allow / SSH + Web 放行）', flush=True)
        return

    print('[ERROR] ❌ 自动恢复全部失败，ruleset 仍为空，请手动检查 nft 服务和规则文件', flush=True)


def _ruleset_is_functional():
    """比 _ruleset_is_empty 更严：表在、而且链真的带策略。

    为什么单独一个函数：_ruleset_is_empty 只看 `nft list table inet <表名>` 的
    返回码，也就是「表在不在」。但表被 flush 空之后依然存在、返回码依然是 0 ——
    此时内核里一条规则都没有，_ruleset_is_empty 照样说「健康」。
    回滚链路依赖 _ruleset_is_empty 的宽松语义（宁可误报也不能漏报裸奔），
    所以这里另起一个更严的判断，只给健康检查用。

    返回 (bool, str)：第一个是是否可用，第二个是给人看的说明。
    """
    table = _nft_table()
    try:
        res = subprocess.run(['nft', 'list', 'table', 'inet', table],
                             capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, f'无法查询规则集: {e}'
    if res.returncode != 0:
        return False, f'table inet {table} 不存在'
    out = res.stdout or ''
    if 'hook input' not in out:
        return False, 'input 链未挂载 —— 规则集不完整（可能被整体 flush 过）'
    if 'policy drop' not in out and 'policy reject' not in out:
        return False, 'input 链没有 drop/reject 默认策略 —— 防火墙可能未生效'
    if 'type filter hook input' not in out and 'type filter hook' not in out:
        return False, '未找到 filter 类型的 hook 链'
    return True, '正常'


# ── 面板自身的开关（系统信息页的「功能开关」板块）──────────────
#
# 设备侧服务状态由 device_info 采集 —— 那是「设备上到底在跑什么」；
# 这一块是「**面板自己**打算做什么」，全部从 config 派生，
# **不改变任何行为**，纯展示。
#
# ⚠️ 为什么不让 device_info 去读 config：
#   采集器的契约是「只读 /proc /sys /etc，不碰面板自己的状态」，
#   而且要能在没有 config 的环境里单独跑（测试、迁移工具）。
#   让它读 config 会把两层搅在一起，config 的格式一变采集器跟着坏。

# (config 键, 面板上显示的名字)
PANEL_SWITCH_DEFS = [
    ('gateway_enabled', '认证网关'),
    ('auth_lan_bypass', 'LAN 免认证'),
    ('luci_enabled', 'LuCI 管理界面'),
    ('china_ip_block', '国外 IP 拦截'),
    ('dns_lan_resolver_enabled', 'DNS 局域网解析'),
    ('dns_lan_log', 'DNS 解析日志'),
    ('foreign_scan_log', '国外扫描日志'),
    ('ipv6_wan_lan_log', 'IPv6 跨 WAN/LAN 日志'),
    ('wan_drop_log', 'WAN 丢弃日志'),
    ('lan_drop_log', 'LAN 丢弃日志'),
    ('forward_log', '转发日志'),
    ('whitelist_access_log', '白名单访问日志'),
]


def _read_config_readonly():
    """**只读**地读配置，不带任何副作用。

    ⚠️ **这里绝对不能用 load_config()**：
    它在配置损坏时会 `os.replace(CONFIG_PATH, broken_path)`
    **把配置文件移走**（load_config 的第 1048~1053 行）。

    系统信息页是最"无害"的页面 —— 用户点开看一眼设备信息，
    不该因此导致配置文件被移走、面板状态被重置成出厂值。
    ⇒ 这里自己读文件；读不出来就是 None，让这一块显示「未知」。
    """
    try:
        with open(CONFIG_PATH, 'r') as f:
            data = json.load(f)
    except (OSError, IOError, ValueError):
        # ValueError 覆盖 json.JSONDecodeError
        return None
    return data if isinstance(data, dict) else None


def _panel_switches(config):
    """面板自身的开关与派生计数。

    参数 config 是**已经读好的**配置 dict（由调用方用
    `_read_config_readonly()` 读，避免 load_config 的副作用）。

    返回：
      {
        'access_mode':    'lan' / 'trust' / ...,
        'deploy_mode':    'openwrt' / 'linux_gateway',
        'switches':       [{'key', 'label', 'on'}, ...],
        'counts':         {'forward_rules', 'whitelist', 'blacklist',
                           'reverse_proxies', 'certificates'},
        'ddns_configured': bool,
        'cert_ready':     bool,
      }

    ⚠️ 名单条数是从**独立的名单文件**读的（load_lists），不是从 config ——
    名单本来就是单独的文件（/etc/nftables/nftables-web-lists.json）。
    load_lists(strict=False) 是纯读的，读不到返回空结构，不会动文件。
    """
    if not isinstance(config, dict):
        return None

    # ⚠️ 迁移的顺序必须和 load_config() **完全一致**：
    #    先迁移用户配置，再合并默认值。
    #    为什么要迁移：老配置里的 `tcp_services` / `dsm_ip4` 会被
    #    _migrate_forward_rules 转成一条 forward_rules ——
    #    不迁移的话，转发规则条数会显示成 0，而面板实际是生效的。
    #    （页面显示的必须是「实际生效的值」，不是「磁盘上的原始值」。）
    #
    # ⚠️ 必须传**副本**：_migrate_forward_rules 会就地改 dict
    #    （pop 旧字段），不能污染调用方手里的对象。
    raw = _migrate_forward_rules(dict(config))
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(raw)

    switches = []
    for key, label in PANEL_SWITCH_DEFS:
        raw = cfg.get(key)
        switches.append({
            'key': key,
            'label': label,
            # ⚠️ 只认**真正的布尔值**。不能写 bool(cfg.get(key)) ——
            #    bool('yes') / bool('false') 都是 True，
            #    一个被手工改坏的配置里写了字符串 'false'，
            #    页面就会显示成「开」。
            #    非布尔一律当「关」：关是安全默认，显示成「开」危害更大。
            'on': raw if isinstance(raw, bool) else False,
        })

    # ── 计数 ──
    forward = cfg.get('forward_rules')
    forward = forward if isinstance(forward, list) else []

    # 名单：白名单 = allowed4 + allowed6，黑名单 = blacklist4 + blacklist6
    try:
        lists = load_lists()
    except Exception:
        lists = {}
    whitelist = len(lists.get('allowed4', []) or []) + len(lists.get('allowed6', []) or [])
    blacklist = len(lists.get('blacklist4', []) or []) + len(lists.get('blacklist6', []) or [])

    # 反代与证书都在 reverse_proxy 子树里
    rp = cfg.get('reverse_proxy')
    rp = rp if isinstance(rp, dict) else {}
    rp_rules = rp.get('rules')
    rp_rules = rp_rules if isinstance(rp_rules, list) else []
    # 只数**对象**元素 —— _migrate_rp_rules 同样会丢掉非 dict 的规则，
    # 这里的口径必须和它一致，否则显示的条数比实际生效的多。
    rp_rules = [r for r in rp_rules if isinstance(r, dict)]
    rp_certs = rp.get('certificates')
    rp_certs = rp_certs if isinstance(rp_certs, list) else []
    rp_certs = [c for c in rp_certs if isinstance(c, dict)]

    return {
        'access_mode': cfg.get('access_mode'),
        'deploy_mode': cfg.get('deploy_mode'),
        'switches': switches,
        'counts': {
            'forward_rules': len(forward),
            'whitelist': whitelist,
            'blacklist': blacklist,
            'reverse_proxies': len(rp_rules),
            'certificates': len(rp_certs),
        },
        'ddns_configured': os.path.exists(ALIYUN_DDNS_CONFIG_PATH),
        'cert_ready': os.path.exists(NFTABLES_WEB_CERT) and os.path.exists(NFTABLES_WEB_KEY),
    }


@app.route('/api/system/info', methods=['GET'])
def system_info():
    """设备基本信息（型号、固件、CPU、内存、存储、运行时间、网络接口）。

    **只读**：采集器只读 /proc、/sys、/etc，不写任何东西、
    不执行任何会改状态的命令。

    为什么不走 ubus/rpcd：
    OpenWrt 的 ubus 走本地 socket，`POST /ubus` 会被 rpcd 的 ACL 挡住
    （`/usr/share/rpcd/acl.d/` 下默认没有任何规则授权 `system.*`）。
    面板跑在 nginx 后面、权限也被降过 ⇒ 走 ubus 既不可靠也不安全。
    能用 /proc、/sys、/etc 读到的，一律直接读文件。

    采集器本身不会抛异常（读不到就是 None），
    所以这个接口**不会因为设备环境差异而 500** ——
    页面上显示「未知」比整页报错有用。
    """
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    # 公网 IP 要发外部请求（最多 2 个源 × 5 秒超时）⇒ 默认**不采**，
    # 由前端显式要（?public_ip=1）⇒ 页面首屏不会被它拖住。
    want_public_ip = str(request.args.get('public_ip', '')).lower() in (
        '1', 'true', 'yes')
    try:
        data = device_info.collect_all(with_public_ip=want_public_ip)
    except Exception as e:
        # 采集器理论上不抛（它内部逐项吞异常），
        # 但真抛了也不能让页面整个挂掉 —— 返回一份空壳 + 错误说明。
        print(f'[ERROR] 设备信息采集失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'COLLECT_FAILED',
            'message': '采集设备信息失败，详情请查看面板日志',
        }), 500
    # 面板自身的开关：单独 try，且**只读**地读配置。
    #
    # ⚠️ 这里不能用 load_config()：它在配置损坏时会把配置文件
    # `os.replace` 移走（见 load_config 的 1048~1053 行）。
    # 系统信息页是最"无害"的页面，用户点开看一眼设备信息，
    # 不该因此把配置文件移走、面板状态重置成出厂值。
    #
    # 这一块读不到也不影响设备信息 —— 单独 try，失败就置 None，
    # 前端显示「未知」。
    try:
        data['panel'] = _panel_switches(_read_config_readonly())
    except Exception as e:
        print(f'[WARN] 面板开关采集失败: {type(e).__name__}: {e}', flush=True)
        data['panel'] = None
    return jsonify({'success': True, 'data': data})


# ══════════════════════════════════════════════════════════════
# DHCP 静态绑定（用户口头说的「ARP 绑定」）
#
# ⚠️ 这是本项目**第一个会改系统配置**的接口 ⇒ 安全要求最高：
#   · 写前文件级备份（uci 的 revert 对已提交内容无效，.232 实测过）
#   · 写后语法校验，坏了自动回滚
#   · 权限保持 0600 root
#   · 改完重载 dnsmasq 才生效
# 详见 backend/dhcp_hosts.py 的模块注释。
# ══════════════════════════════════════════════════════════════


@app.route('/api/system/dhcp-hosts', methods=['GET'])
def system_dhcp_hosts():
    """列出 DHCP 静态绑定（只读）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    try:
        hosts = device_info.collect_dhcp_hosts()
    except Exception as e:
        print(f'[ERROR] 读取 DHCP 绑定失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DHCP_HOSTS_READ_FAILED',
            'message': '读取 DHCP 绑定失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': {'hosts': hosts}})


@app.route('/api/system/dhcp-hosts', methods=['POST'])
def system_dhcp_hosts_add():
    """新增一条 DHCP 静态绑定。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    # ⚠️ 必须是**对象**。`request.get_json()` 在 body 是数组/字符串时
    #    会返回 list/str ⇒ 后面 `body.get(...)` 抛 AttributeError
    #    ⇒ 变成 500（服务端错误），而这明明是客户端发错了 ⇒ 应该是 400。
    if not isinstance(body, dict):
        return jsonify({
            'success': False,
            'code': 'BAD_REQUEST',
            'message': '请求体必须是 JSON 对象（含 name / mac / ip 字段）',
        }), 400
    name = body.get('name', '')
    mac = body.get('mac', '')
    ip = body.get('ip', '')
    leasetime = body.get('leasetime', '12h')
    try:
        result = dhcp_hosts.add_dhcp_host(name, mac, ip, leasetime)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 新增 DHCP 绑定失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DHCP_HOST_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 新增 DHCP 绑定异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DHCP_HOST_WRITE_FAILED',
            'message': '新增 DHCP 绑定失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


@app.route('/api/system/dhcp-hosts/<path:section>', methods=['DELETE'])
def system_dhcp_hosts_delete(section):
    """删除一条 DHCP 静态绑定。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    try:
        result = dhcp_hosts.delete_dhcp_host(section)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 删除 DHCP 绑定失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DHCP_HOST_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 删除 DHCP 绑定异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DHCP_HOST_WRITE_FAILED',
            'message': '删除 DHCP 绑定失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


# ── DNS 综合配置接口（上游 DNS / 本地解析 / DHCP Option 6 / 解析测试）──────
# 实现拆在 backend/dns_config.py，复用 dhcp_hosts.py 的写锁+备份+回滚骨架。


@app.route('/api/dns/config', methods=['GET'])
def api_dns_config():
    """读取路由器 DNS 配置总览（上游、WAN 自动、本地解析、DHCP Option 6、预设）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    try:
        data = dns_config.get_dns_config()
    except Exception as e:
        print(f'[ERROR] 读取 DNS 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_READ_FAILED',
            'message': '读取 DNS 配置失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': data})


@app.route('/api/dns/upstream', methods=['POST'])
def api_dns_upstream():
    """保存上游 DNS 配置（wan 或 custom 模式）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({
            'success': False,
            'code': 'BAD_REQUEST',
            'message': '请求体必须是 JSON 对象（含 mode / servers 字段）',
        }), 400
    mode = body.get('mode', 'wan')
    servers = body.get('servers', [])
    try:
        result = dns_config.set_upstream_dns(mode, servers)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 保存上游 DNS 失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 保存上游 DNS 异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': '保存上游 DNS 失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


@app.route('/api/dns/local-domains', methods=['POST'])
def api_dns_local_domains_add():
    """新增或更新一条本面板托管的自定义本地解析。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({
            'success': False,
            'code': 'BAD_REQUEST',
            'message': '请求体必须是 JSON 对象（含 domain / ip 字段）',
        }), 400
    domain = body.get('domain', '')
    ip = body.get('ip', '')
    try:
        result = dns_config.add_custom_local_domain(domain, ip)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 新增本地解析失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 新增本地解析异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': '新增本地解析失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


@app.route('/api/dns/local-domains/<path:domain>', methods=['DELETE'])
def api_dns_local_domains_delete(domain):
    """删除一条本面板托管的自定义本地解析。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    try:
        result = dns_config.delete_custom_local_domain(domain)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 删除本地解析失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 删除本地解析异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': '删除本地解析失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


@app.route('/api/dns/dhcp-dns', methods=['POST'])
def api_dns_dhcp_dns():
    """设置 LAN DHCP 下发给客户端的 DNS（Option 6）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({
            'success': False,
            'code': 'BAD_REQUEST',
            'message': '请求体必须是 JSON 对象（含 servers 字段）',
        }), 400
    servers = body.get('servers', [])
    try:
        result = dns_config.set_dhcp_dns(servers)
    except dhcp_hosts.DhcpWriteError as e:
        print(f'[ERROR] 保存 DHCP DNS 失败: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': str(e),
            'rolled_back': e.rolled_back,
        }), 400
    except Exception as e:
        print(f'[ERROR] 保存 DHCP DNS 异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'DNS_WRITE_FAILED',
            'message': '保存 DHCP DNS 失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': result})


@app.route('/api/dns/test', methods=['POST'])
def api_dns_test():
    """测试 DNS 解析连通性与响应耗时。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        body = {}
    domain = body.get('domain') or 'www.baidu.com'
    server = body.get('server') or ''
    result = dns_config.test_dns_resolution(domain=domain, server=server)
    return jsonify({'success': True, 'data': result})


# ── 端口敲门成功邮件通知接口（实现在 backend/knock_notify.py）──────────


@app.route('/api/knock-notify/config', methods=['GET'])
def api_knock_notify_get():
    """读取敲门成功邮件通知配置（脱敏，绝不返回授权码明文）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    try:
        cfg = load_config()
        data = knock_notify.get_notify_view(cfg)
    except Exception as e:
        print(f'[ERROR] 读取敲门邮件通知配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'KNOCK_NOTIFY_READ_FAILED',
            'message': '读取邮件通知配置失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': data})


@app.route('/api/knock-notify/config', methods=['POST'])
def api_knock_notify_save():
    """保存敲门成功邮件通知配置（授权码写独立 0600 文件，其余写 config.json）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({
            'success': False,
            'code': 'BAD_REQUEST',
            'message': '请求体必须是 JSON 对象',
        }), 400
    try:
        cfg = load_config()
        clean = knock_notify.save_notify_payload(cfg, body)
        cfg['knock_notify'] = clean
        save_config(cfg)
        view = knock_notify.get_notify_view(cfg)
    except knock_notify.KnockNotifyError as e:
        return jsonify({
            'success': False,
            'code': 'KNOCK_NOTIFY_INVALID',
            'message': str(e),
        }), 400
    except Exception as e:
        print(f'[ERROR] 保存敲门邮件通知配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'KNOCK_NOTIFY_SAVE_FAILED',
            'message': '保存邮件通知配置失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': view})


@app.route('/api/knock-notify/test', methods=['POST'])
def api_knock_notify_test():
    """发送一封测试邮件，验证 SMTP 服务器与授权码是否可用。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    override = body if isinstance(body, dict) else None
    try:
        cfg = load_config()
        res = knock_notify.send_test_email(cfg, override=override)
    except knock_notify.KnockNotifyError as e:
        return jsonify({
            'success': False,
            'code': 'KNOCK_NOTIFY_TEST_FAILED',
            'message': str(e),
        }), 400
    except Exception as e:
        print(f'[ERROR] 发送测试邮件异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'KNOCK_NOTIFY_TEST_FAILED',
            'message': '发送测试邮件失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': res})


@app.route('/api/knock-notify/test-webhook', methods=['POST'])
def api_knock_notify_test_webhook():
    """发送测试 Webhook，验证地址、平台负载与加签是否可用（不回显地址明文）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    body = request.get_json(silent=True)
    override = body if isinstance(body, dict) else None
    try:
        cfg = load_config()
        res = knock_notify.send_test_webhook(cfg, override=override)
    except knock_notify.KnockNotifyError as e:
        return jsonify({
            'success': False,
            'code': 'KNOCK_WEBHOOK_TEST_FAILED',
            'message': str(e),
        }), 400
    except Exception as e:
        print(f'[ERROR] 发送测试 Webhook 异常: {type(e).__name__}: {e}', flush=True)
        return jsonify({
            'success': False,
            'code': 'KNOCK_WEBHOOK_TEST_FAILED',
            'message': '发送测试 Webhook 失败，详情请查看面板日志',
        }), 500
    return jsonify({'success': True, 'data': res})


# ── SPA 单包授权（fwknop 兼容）接口（实现在 backend/spa_fwknop.py）────────


def _spa_nft_writer(args):
    """SPA 放行用的 nft 写入口。

    复用名单写内核的 _nft_set_write —— 它持 _FW_APPLY_LOCK，
    避免与「重建规则集」交叉执行（为什么必须持锁见那个函数的注释）。
    """
    proc = _nft_set_write(args)
    return proc.returncode == 0, (proc.stderr or '').strip()


def _suggested_spa_server(cfg):
    """推荐 SPA/TOTP 客户端填写的服务器地址（域名优先，其次 WG Endpoint 主机）。"""
    if not isinstance(cfg, dict):
        return ''
    gw = str(cfg.get('gateway_domain') or '').strip()
    if gw:
        try:
            return spa_fwknop.validate_spa_server(gw)
        except spa_fwknop.SpaError:
            pass
    ep = _wg_suggested_endpoint(cfg)
    if not ep:
        return ''
    host = ep
    if ep.startswith('['):
        end = ep.find(']')
        if end > 0:
            host = ep[1:end]
    elif ep.count(':') == 1:
        host = ep.rsplit(':', 1)[0]
    try:
        return spa_fwknop.validate_spa_server(host)
    except spa_fwknop.SpaError:
        return ''


@app.route('/api/spa/config', methods=['GET'])
def api_spa_get():
    """读取 SPA 配置（脱敏）。绝不回显已有密钥明文。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        cfg = load_config()
        data = spa_fwknop.get_spa_view(cfg)
        data['suggested_server'] = _suggested_spa_server(cfg)
    except Exception as e:
        print(f'[ERROR] 读取 SPA 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'SPA_READ_FAILED',
                        'message': '读取 SPA 配置失败，详情请查看面板日志'}), 500
    return jsonify({'success': True, 'data': data})


@app.route('/api/spa/config', methods=['POST'])
def api_spa_save():
    """保存 SPA 配置。

    密钥可选：给了就写进 0600 文件（必须成对），不给就保持原样。
    保存后通知监听线程重载 —— 改端口/开关时平滑重绑。
    """
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    try:
        try:
            current_cfg = load_config()
        except Exception:
            current_cfg = {}
        clean = spa_fwknop.validate_spa_config(body, current_cfg)
        key_b64 = body.get('key_b64')
        hmac_key_b64 = body.get('hmac_key_b64')
        if bool(key_b64) != bool(hmac_key_b64):
            raise spa_fwknop.SpaError('key_b64 与 hmac_key_b64 必须成对提供')
        new_keys = None
        if key_b64 and hmac_key_b64:
            # 先校验格式，确认合法后再进入保存阶段。
            new_keys = spa_fwknop.validate_spa_keys(key_b64, hmac_key_b64)
    except spa_fwknop.SpaError as e:
        return jsonify({'success': False, 'code': 'SPA_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 保存 SPA 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'SPA_SAVE_FAILED',
                        'message': '保存 SPA 配置失败，详情请查看面板日志'}), 500

    # 备份旧密钥：如果随后配置落盘失败，回滚密钥，避免密钥与配置不一致。
    secret_path = spa_fwknop.SPA_SECRET_PATH
    old_keys = None
    if new_keys:
        try:
            _old = spa_fwknop.load_spa_keys(secret_path)
            if _old.get('key_b64') and _old.get('hmac_key_b64'):
                old_keys = _old
        except Exception:
            old_keys = None
        try:
            spa_fwknop.save_spa_keys(new_keys[0], new_keys[1], secret_path)
        except spa_fwknop.SpaError as e:
            return jsonify({'success': False, 'code': 'SPA_INVALID',
                            'message': str(e)}), 400
        except Exception as e:
            print(f'[ERROR] 写 SPA 密钥失败: {type(e).__name__}: {e}', flush=True)
            return jsonify({'success': False, 'code': 'SPA_SAVE_FAILED',
                            'message': '保存 SPA 配置失败，详情请查看面板日志'}), 500

    def _mutate(cfg):
        cfg['spa'] = clean
        return cfg

    try:
        update_config(_mutate)
    except Exception as e:
        print(f'[ERROR] 写 SPA 配置落盘失败: {type(e).__name__}: {e}', flush=True)
        if new_keys:
            try:
                if old_keys:
                    spa_fwknop.save_spa_keys(old_keys['key_b64'],
                                             old_keys['hmac_key_b64'],
                                             secret_path)
                else:
                    try:
                        os.unlink(secret_path)
                    except FileNotFoundError:
                        pass
                    spa_fwknop.clear_spa_key_cache(secret_path)
            except Exception as rollback_err:
                print(f'[ERROR] 回滚 SPA 密钥失败: '
                      f'{type(rollback_err).__name__}: {rollback_err}', flush=True)
        return jsonify({'success': False, 'code': 'SPA_SAVE_FAILED',
                        'message': '保存 SPA 配置失败，详情请查看面板日志'}), 500

    try:
        if clean.get('enabled'):
            watcher = spa_fwknop.start_watcher(load_config,
                                               nft_writer=_spa_nft_writer)
            watcher.reload()
        else:
            watcher = spa_fwknop.get_watcher()
            if watcher is not None:
                watcher.stop()
    except Exception as e:
        print(f'[WARN] 同步 SPA 监听线程失败: {type(e).__name__}: {e}', flush=True)
    try:
        cfg = load_config()
        data = spa_fwknop.get_spa_view(cfg)
    except Exception:
        data = spa_fwknop.get_spa_view({})
    return jsonify({'success': True, 'data': data})


@app.route('/api/spa/generate-keys', methods=['POST'])
def api_spa_generate_keys():
    """生成新密钥并落盘（0600）。明文只在本次响应里出现一次。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        keys = spa_fwknop.generate_spa_keys()
        spa_fwknop.save_spa_keys(keys['key_b64'], keys['hmac_key_b64'])
    except spa_fwknop.SpaError as e:
        return jsonify({'success': False, 'code': 'SPA_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 生成 SPA 密钥失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'SPA_KEYGEN_FAILED',
                        'message': '生成密钥失败，详情请查看面板日志'}), 500
    watcher = spa_fwknop.get_watcher()
    if watcher is not None:
        watcher.reload()
    conf = spa_fwknop.merge_spa_config(load_config())
    fwknoprc = spa_fwknop.build_fwknoprc(conf, keys)
    resp = jsonify({'success': True, 'data': {
        'key_b64': keys['key_b64'],
        'hmac_key_b64': keys['hmac_key_b64'],
        'fwknoprc': fwknoprc,
        'client_command': spa_fwknop.build_client_command(conf),
        'qr_data_uri': qr_svg.make_qr_data_uri(fwknoprc),
        'message': '密钥已生成并保存到 0600 文件。请立即复制保存 —— 刷新页面后不再显示明文。',
    }})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/api/spa/export-fwknoprc', methods=['POST'])
def api_spa_export_fwknoprc():
    """导出可直接落盘的官方 .fwknoprc（含密钥明文，必须登录 + no-store）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    fmt = body.get('format')
    if fmt is None:
        fmt = 'json'
    if not isinstance(fmt, str) or fmt not in ('json', 'file'):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': 'format 只支持 json 或 file'}), 400
    try:
        cfg = load_config()
        conf = spa_fwknop.merge_spa_config(cfg)
        if 'server' in body:
            conf['server'] = spa_fwknop.validate_spa_server(body.get('server'))
        if 'stanza' in body:
            conf['stanza'] = spa_fwknop.validate_spa_stanza(body.get('stanza'))
        keys = spa_fwknop.load_spa_keys(spa_fwknop.SPA_SECRET_PATH)
        if not keys.get('key_b64') or not keys.get('hmac_key_b64'):
            return jsonify({'success': False, 'code': 'SPA_KEYS_NOT_SET',
                            'message': '尚未生成 SPA 密钥，请先点「生成新密钥」'}), 400
        fwknoprc = spa_fwknop.build_fwknoprc(conf, keys)
        client_command = spa_fwknop.build_client_command(conf)
    except spa_fwknop.SpaError as e:
        return jsonify({'success': False, 'code': 'SPA_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 导出 SPA .fwknoprc 失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'SPA_EXPORT_FAILED',
                        'message': '导出 .fwknoprc 失败，详情请查看面板日志'}), 500
    if fmt == 'file':
        resp = app.response_class(fwknoprc, status=200,
                                  mimetype='text/plain')
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        resp.headers['Content-Disposition'] = 'attachment; filename="fwknoprc"'
        resp.headers['Cache-Control'] = 'no-store'
        return resp
    resp = jsonify({'success': True, 'data': {
        'fwknoprc': fwknoprc,
        'filename': 'fwknoprc',
        'stanza': conf.get('stanza', spa_fwknop.DEFAULT_SPA_STANZA),
        'server': conf.get('server', ''),
        'client_command': client_command,
        'qr_data_uri': qr_svg.make_qr_data_uri(fwknoprc),
        'chmod_hint': 'chmod 600 ~/.fwknoprc',
    }})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


# ── TOTP 动态端口敲门接口（实现在 backend/totp_knock.py）──────────────


def _totp_nft_batch_writer(script):
    """单事务刷新 TOTP 5 个内核 set，持 _FW_APPLY_LOCK 防与整表重建交叉。"""
    try:
        with _FW_APPLY_LOCK:
            proc = subprocess.run(['nft', '-f', '-'], input=script,
                                  capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if proc.returncode != 0:
        return False, (proc.stderr or '').strip()[:200]
    return True, ''


def _totp_view_data(cfg):
    data = totp_knock.get_view(cfg)
    data['suggested_server'] = _suggested_spa_server(cfg)
    return data


@app.route('/api/totp-knock/config', methods=['GET'])
def api_totp_knock_get_config():
    """读取 TOTP 动态敲门配置（脱敏）与当前窗口 4 端口预览。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        cfg = load_config()
        data = _totp_view_data(cfg)
    except Exception as e:
        print(f'[ERROR] 读取 TOTP 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_READ_FAILED',
                        'message': '读取 TOTP 配置失败，详情请查看面板日志'}), 500
    return jsonify({'success': True, 'data': data})


@app.route('/api/totp-knock/config', methods=['POST'])
def api_totp_knock_save_config():
    """保存 TOTP 配置，并按开关同步启动/停止后台轮换线程。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    try:
        cfg = load_config()
        clean = totp_knock.validate_totp_knock_config(body, cfg)
    except totp_knock.TotpKnockError as e:
        return jsonify({'success': False, 'code': 'TOTP_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 校验 TOTP 配置失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_SAVE_FAILED',
                        'message': '保存 TOTP 配置失败，详情请查看面板日志'}), 500

    def _mutate(cur):
        cur['totp_knock'] = clean
        if clean.get('enabled'):
            cur['knock_enabled'] = True
        return cur

    try:
        update_config(_mutate)
    except Exception as e:
        print(f'[ERROR] 写 TOTP 配置落盘失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_SAVE_FAILED',
                        'message': '保存 TOTP 配置失败，详情请查看面板日志'}), 500
    try:
        if clean.get('enabled'):
            rot = totp_knock.start_rotator(load_config, _totp_nft_batch_writer)
            rot.reload()
        else:
            totp_knock.stop_rotator()
    except Exception as e:
        print(f'[WARN] 同步 TOTP 轮换线程失败: {type(e).__name__}: {e}', flush=True)
    try:
        cfg = load_config()
        data = _totp_view_data(cfg)
    except Exception:
        data = _totp_view_data({})
    return jsonify({'success': True, 'data': data})


@app.route('/api/totp-knock/generate-secret', methods=['POST'])
def api_totp_knock_generate_secret():
    """生成新 0600 Base32 密钥并返回一次性脚本与二维码。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        secret = totp_knock.generate_secret()
        totp_knock.save_secret(secret)
    except totp_knock.TotpKnockError as e:
        return jsonify({'success': False, 'code': 'TOTP_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 生成 TOTP 密钥失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_KEYGEN_FAILED',
                        'message': '生成 TOTP 密钥失败，详情请查看面板日志'}), 500
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    try:
        conf = totp_knock.merge_totp_knock_config(cfg)
        proto = str((cfg or {}).get('knock_protocol', 'udp') or 'udp').strip().lower()
        if conf.get('mode') == 'draytek_totp':
            proto = 'tcp'
        script = totp_knock.build_client_script_python(
            conf, secret, knock_protocol=proto)
        uri = totp_knock.build_client_uri(conf, secret, knock_protocol=proto)
        otpauth_uri = totp_knock.build_otpauth_uri(secret)
        totp_code_6 = totp_knock.rfc6238_totp_code(
            secret, int(time.time() // 30))
    except Exception as e:
        print(f'[ERROR] 生成 TOTP 客户端导出失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_KEYGEN_FAILED',
                        'message': '生成 TOTP 客户端导出失败，详情请查看面板日志'}), 500
    rot = totp_knock.get_rotator()
    if rot is not None:
        try:
            rot.refresh_now()
        except Exception as e:
            print(f'[WARN] TOTP 刷新内核集合失败: {type(e).__name__}: {e}', flush=True)
    try:
        view = _totp_view_data(cfg)
    except Exception as e:
        print(f'[WARN] 读取新密钥 TOTP 预览失败: {type(e).__name__}: {e}', flush=True)
        view = {}
    if not isinstance(view, dict):
        view = {}
    preview = view.get('preview')
    if isinstance(preview, dict) and preview.get('totp_code_6'):
        totp_code_6 = preview['totp_code_6']
    resp = jsonify({'success': True, 'data': {
        'secret': secret,
        'client_script': script,
        'client_uri': uri,
        'filename': 'totp_knock_client.py',
        'qr_data_uri': qr_svg.make_qr_data_uri(uri),
        'otpauth_uri': otpauth_uri,
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
        'preview': preview,
        'runtime': view.get('runtime'),
        'mode': conf.get('mode', 'ghost_4port'),
        'message': '密钥已生成并保存到 0600 文件。请立即导出或复制客户端脚本 —— 刷新页面后不再显示明文。',
    }})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/api/totp-knock/export-client', methods=['POST'])
def api_totp_knock_export_client():
    """随时导出带密钥的纯 Python 客户端脚本与离线二维码（no-store）。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    fmt = body.get('format')
    if fmt is None:
        fmt = 'json'
    if not isinstance(fmt, str) or fmt not in ('json', 'file'):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': 'format 只支持 json 或 file'}), 400
    try:
        cfg = load_config()
    except Exception:
        cfg = {}
    try:
        conf = totp_knock.merge_totp_knock_config(cfg)
        if 'server' in body:
            conf['server'] = totp_knock.validate_server(body.get('server'))
        secret = totp_knock.load_secret()
    except totp_knock.TotpKnockError as e:
        return jsonify({'success': False, 'code': 'TOTP_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 读取 TOTP 密钥失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_EXPORT_FAILED',
                        'message': '导出 TOTP 客户端失败，详情请查看面板日志'}), 500
    if not secret:
        return jsonify({'success': False, 'code': 'TOTP_KEYS_NOT_SET',
                        'message': '尚未生成 TOTP 密钥，请先点「生成新密钥」'}), 400
    proto = str((cfg or {}).get('knock_protocol', 'udp') or 'udp').strip().lower()
    if conf.get('mode') == 'draytek_totp':
        proto = 'tcp'
    try:
        script = totp_knock.build_client_script_python(
            conf, secret, knock_protocol=proto)
        uri = totp_knock.build_client_uri(conf, secret, knock_protocol=proto)
        otpauth_uri = totp_knock.build_otpauth_uri(secret)
        totp_code_6 = totp_knock.rfc6238_totp_code(
            secret, int(time.time() // 30))
    except totp_knock.TotpKnockError as e:
        return jsonify({'success': False, 'code': 'TOTP_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 导出 TOTP 客户端失败: {type(e).__name__}: {e}', flush=True)
        return jsonify({'success': False, 'code': 'TOTP_EXPORT_FAILED',
                        'message': '导出 TOTP 客户端失败，详情请查看面板日志'}), 500
    if fmt == 'file':
        resp = app.response_class(script, status=200,
                                  mimetype='text/plain')
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        resp.headers['Content-Disposition'] = 'attachment; filename="totp_knock_client.py"'
        resp.headers['Cache-Control'] = 'no-store'
        return resp
    resp = jsonify({'success': True, 'data': {
        'client_script': script,
        'filename': 'totp_knock_client.py',
        'server': conf.get('server', ''),
        'knock_protocol': 'tcp' if proto == 'tcp' else 'udp',
        'mode': conf.get('mode', 'ghost_4port'),
        'secret': secret,
        'client_uri': uri,
        'qr_data_uri': qr_svg.make_qr_data_uri(uri),
        'otpauth_uri': otpauth_uri,
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
    }})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


# ── WireGuard VPN 接口（实现在 backend/wg_vpn.py）──────────────────────


def _wg_lan_cidr(cfg):
    """WireGuard 客户端 lan 分流用的局域网段。

    优先用自动探测到的真实 LAN_SUBNET4（与 config_to_variables 真相源一致）；
    探测不到时，若配置还是默认 192.168.4.0/24 而 router_ip4 在其它私网段，
    从 router_ip4 推导 /24，避免把模板默认值当成真实局域网。
    """
    def _v4_net(val):
        try:
            net = ipaddress.ip_network(str(val or '').strip(), strict=False)
        except (ValueError, TypeError):
            return None
        if net.version != 4 or net.prefixlen <= 1 \
                or net.is_loopback or net.is_link_local:
            return None
        return net

    cfg = cfg if isinstance(cfg, dict) else {}
    detected = _auto_detect_network(cfg)
    net = _v4_net((detected or {}).get('LAN_SUBNET4'))
    if net is not None:
        return str(net)

    cfg_lan = str(cfg.get('lan_subnet4') or '').strip()
    default_lan = str(DEFAULT_CONFIG.get('lan_subnet4') or '')
    cfg_net = _v4_net(cfg_lan)
    if cfg_lan and cfg_lan == default_lan:
        try:
            rip = ipaddress.ip_address(str(cfg.get('router_ip4') or '').strip())
        except (ValueError, TypeError):
            rip = None
        if rip is not None and rip.version == 4 \
                and not rip.is_loopback and not rip.is_link_local \
                and not rip.is_unspecified and rip.is_private:
            if cfg_net is None or rip not in cfg_net:
                return str(ipaddress.ip_network('%s/24' % rip, strict=False))
    if cfg_net is not None:
        return str(cfg_net)
    return '192.168.1.0/24'


def _wg_suggested_endpoint(cfg, port=51820):
    """推荐公网 Endpoint：优先阿里云 DDNS 域名，其次通用 DDNS 域名。"""
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 51820
    if port < 1 or port > 65535:
        port = 51820

    def _with_port(host):
        host = str(host or '').strip()
        if not host:
            return ''
        try:
            wg_vpn._validate_endpoint(host)
        except wg_vpn.WgError:
            return ''
        return '%s:%d' % (host, port)

    # 1) 阿里云 DDNS 配置里的域名 + 第一条记录 RR
    try:
        ali = _load_aliyun_ddns_config() or {}
        domain = str(ali.get('domain') or '').strip()
        if domain:
            rr = ''
            for rec in ali.get('records') or []:
                if not isinstance(rec, dict):
                    continue
                r = str(rec.get('rr') or rec.get('RR') or '').strip()
                if r and r != '@':
                    rr = r
                    break
            host = ('%s.%s' % (rr, domain)) if rr else domain
            val = _with_port(host)
            if val:
                return val
    except Exception:
        pass

    # 2) 通用 ddns-scripts 服务（启用项优先）
    try:
        services = _parse_ddns_config() or []
        services = sorted(
            [s for s in services if isinstance(s, dict)],
            key=lambda s: not bool(s.get('enabled')))
        for svc in services:
            main = str(svc.get('main_domain') or '').strip()
            sub = str(svc.get('sub_domain') or '').strip()
            host = ''
            if main:
                host = main if (not sub or sub == '@') else ('%s.%s' % (sub, main))
            if not host:
                host = str(svc.get('domain') or '').strip()
            val = _with_port(host)
            if val:
                return val
    except Exception:
        pass
    return ''


@app.route('/api/wg/config', methods=['GET'])
def api_wg_config_get():
    """读取 WireGuard 配置（脱敏）+ 环境/运行状态 + 推荐的 Endpoint。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        cfg = load_config()
        data = wg_vpn.get_wg_view(cfg)
        data['suggested_endpoint'] = _wg_suggested_endpoint(
            cfg, data.get('port', 51820))
    except Exception as e:
        print(f'[ERROR] 读取 WireGuard 配置失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_READ_FAILED',
                        'message': '读取 WireGuard 配置失败，详情请查看面板日志'}), 500
    return jsonify({'success': True, 'data': data})


@app.route('/api/wg/config', methods=['POST'])
def api_wg_config_save():
    """保存 WireGuard 服务端配置；启用时按需生成密钥并尝试应用接口。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    try:
        cfg = load_config()
        clean = wg_vpn.validate_wg_config(body, cfg)
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 保存 WireGuard 配置失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_SAVE_FAILED',
                        'message': '保存 WireGuard 配置失败，详情请查看面板日志'}), 500

    def _mutate(cur):
        old_wg = cur.get('wg_vpn') if isinstance(cur.get('wg_vpn'), dict) else {}
        old_peers = old_wg.get('peers') if isinstance(old_wg.get('peers'), list) else []
        new_wg = dict(clean)
        new_wg['peers'] = old_peers
        cur['wg_vpn'] = new_wg
        return cur

    try:
        update_config(_mutate)
    except Exception as e:
        print(f'[ERROR] 写 WireGuard 配置落盘失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_SAVE_FAILED',
                        'message': '保存 WireGuard 配置失败，详情请查看面板日志'}), 500

    applied = False
    warning = ''
    try:
        cfg_now = load_config()
        wg_now = wg_vpn.merge_wg_config(cfg_now)
        env = wg_vpn.detect_wg_env(cfg_now)
        secrets = wg_vpn.load_wg_secrets()
        if clean.get('enabled'):
            if not secrets.get('server_private_key'):
                try:
                    kp = wg_vpn.generate_keypair()
                    secrets['server_private_key'] = kp['private_key']
                    secrets['server_public_key'] = kp['public_key']
                    wg_vpn.save_wg_secrets(secrets)
                except wg_vpn.WgError as e:
                    warning = '配置已保存，但生成服务端密钥失败：%s' % e
            if not warning:
                if env.get('ready'):
                    try:
                        wg_vpn.apply_interface(wg_now, secrets)
                        applied = True
                    except wg_vpn.WgError as e:
                        warning = '配置已保存，但应用 WireGuard 接口失败：%s' % e
                else:
                    warning = ('配置已保存，但当前环境缺少 WireGuard 工具，'
                               '接口未启动。安装提示：%s'
                               % env.get('install_hint', ''))
        else:
            if env.get('ready'):
                try:
                    wg_vpn.apply_interface(wg_now, secrets)
                    applied = True
                except wg_vpn.WgError as e:
                    warning = '配置已保存，但停止 WireGuard 接口失败：%s' % e
    except Exception as e:
        print(f'[ERROR] 同步 WireGuard 接口失败: {type(e).__name__}: {e}',
              flush=True)
        warning = '配置已保存，但同步 WireGuard 运行状态失败，详情请查看面板日志'

    try:
        cfg_now = load_config()
        data = wg_vpn.get_wg_view(cfg_now)
        data['suggested_endpoint'] = _wg_suggested_endpoint(
            cfg_now, data.get('port', 51820))
    except Exception:
        data = wg_vpn.get_wg_view({'wg_vpn': clean})
        data['suggested_endpoint'] = ''
    data['applied'] = applied
    data['warning'] = warning
    return jsonify({'success': True, 'data': data})


@app.route('/api/wg/status', methods=['GET'])
def api_wg_status():
    """轻量返回 WireGuard 运行状态与在线设备列表。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        cfg = load_config()
        wg_cfg = wg_vpn.merge_wg_config(cfg)
        runtime = wg_vpn.get_runtime_status(wg_cfg)
        runtime['enabled'] = bool(wg_cfg.get('enabled'))
        runtime['interface'] = wg_cfg.get('interface')
        runtime['peer_count'] = len(wg_cfg.get('peers') or [])
    except Exception as e:
        print(f'[ERROR] 读取 WireGuard 状态失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_STATUS_FAILED',
                        'message': '读取 WireGuard 状态失败，详情请查看面板日志'}), 500
    return jsonify({'success': True, 'data': runtime})


@app.route('/api/wg/peers', methods=['POST'])
def api_wg_peer_create():
    """新增客户端设备：生成密钥/PSK、分配 IP、保存并返回配置与二维码。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'success': False, 'code': 'BAD_REQUEST',
                        'message': '请求体必须是 JSON 对象'}), 400
    try:
        payload = wg_vpn.validate_peer_payload(body)
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_INVALID',
                        'message': str(e)}), 400
    try:
        cfg = load_config()
        wg_cfg = wg_vpn.merge_wg_config(cfg)
        try:
            clean_wg = wg_vpn.validate_wg_config(wg_cfg, cfg)
        except wg_vpn.WgError:
            clean_wg = wg_cfg
        existing = clean_wg.get('peers') or []
        address = wg_vpn.allocate_peer_ip(clean_wg.get('address'), existing)
        kp = wg_vpn.generate_keypair()
        psk = wg_vpn.generate_psk()
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_PEER_CREATE_FAILED',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 创建 WireGuard 设备失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_PEER_CREATE_FAILED',
                        'message': '创建 WireGuard 设备失败，详情请查看面板日志'}), 500

    peer_id = uuid.uuid4().hex[:12]
    peer = {
        'id': peer_id,
        'name': payload['name'],
        'address': address,
        'public_key': kp['public_key'],
        'allowed_mode': payload['allowed_mode'],
        'enabled': True,
        'created_at': int(time.time()),
    }
    try:
        secrets = wg_vpn.load_wg_secrets()
        secrets.setdefault('peers', {})[peer_id] = {
            'private_key': kp['private_key'],
            'preshared_key': psk,
        }
        wg_vpn.save_wg_secrets(secrets)
    except Exception as e:
        print(f'[ERROR] 保存 WireGuard 设备密钥失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_PEER_CREATE_FAILED',
                        'message': '保存 WireGuard 设备密钥失败，详情请查看面板日志'}), 500

    def _mutate(cur):
        old_wg = cur.get('wg_vpn') if isinstance(cur.get('wg_vpn'), dict) else {}
        base = wg_vpn.merge_wg_config(cur)
        peers = [dict(p) for p in base.get('peers') or []]
        peers.append(peer)
        new_wg = dict(old_wg)
        new_wg.update({k: v for k, v in base.items() if k != 'peers'})
        new_wg['peers'] = peers
        cur['wg_vpn'] = new_wg
        return cur

    try:
        update_config(_mutate)
    except Exception as e:
        print(f'[ERROR] 写入 WireGuard 设备配置失败: {type(e).__name__}: {e}',
              flush=True)
        try:
            secrets.get('peers', {}).pop(peer_id, None)
            wg_vpn.save_wg_secrets(secrets)
        except Exception:
            pass
        return jsonify({'success': False, 'code': 'WG_PEER_CREATE_FAILED',
                        'message': '保存 WireGuard 设备失败，详情请查看面板日志'}), 500

    applied = False
    warning = ''
    try:
        cfg_now = load_config()
        wg_now = wg_vpn.merge_wg_config(cfg_now)
        if wg_now.get('enabled'):
            env = wg_vpn.detect_wg_env(cfg_now)
            if env.get('ready'):
                try:
                    wg_vpn.apply_interface(wg_now, secrets)
                    applied = True
                except wg_vpn.WgError as e:
                    warning = '设备已保存，但热更新 WireGuard 接口失败：%s' % e
            else:
                warning = ('设备已保存，但当前环境缺少 WireGuard 工具，'
                           '接口未更新。安装提示：%s' % env.get('install_hint', ''))
        qr_svg_text = ''
        qr_data_uri = ''
        client_conf = ''
        shadowrocket_uri = ''
        shadowrocket_qr_data_uri = ''
        shadowrocket_rules = ''
        shadowrocket_fields = {}
        try:
            lan_cidr = _wg_lan_cidr(cfg_now)
            client_conf = wg_vpn.build_client_conf(
                wg_now, peer, secrets, lan_cidr=lan_cidr)
            qr_svg_text = qr_svg.make_qr_svg(client_conf)
            qr_data_uri = qr_svg.make_qr_data_uri(client_conf)
            shadowrocket_uri = wg_vpn.build_shadowrocket_uri(
                wg_now, peer, secrets)
            shadowrocket_qr_data_uri = qr_svg.make_qr_data_uri(
                shadowrocket_uri)
            shadowrocket_rules = wg_vpn.build_shadowrocket_rules(
                wg_now, peer, lan_cidr=lan_cidr)
            shadowrocket_fields = wg_vpn.build_shadowrocket_fields(
                wg_now, peer, secrets)
        except wg_vpn.WgError as e:
            if not warning:
                warning = '设备已保存，但客户端配置尚未生成：%s' % e
    except Exception as e:
        print(f'[ERROR] 同步 WireGuard 设备状态失败: {type(e).__name__}: {e}',
              flush=True)
        if not warning:
            warning = '设备已保存，但同步接口状态失败，详情请查看面板日志'
        qr_svg_text = ''
        qr_data_uri = ''
        client_conf = ''
        shadowrocket_uri = ''
        shadowrocket_qr_data_uri = ''
        shadowrocket_rules = ''
        shadowrocket_fields = {}
    return jsonify({'success': True, 'data': {
        'peer': wg_vpn.sanitized_peer(peer),
        'client_conf': client_conf,
        'qr_svg': qr_svg_text,
        'qr_data_uri': qr_data_uri,
        'shadowrocket_uri': shadowrocket_uri,
        'shadowrocket_qr_data_uri': shadowrocket_qr_data_uri,
        'shadowrocket_rules': shadowrocket_rules,
        'shadowrocket_fields': shadowrocket_fields,
        'applied': applied,
        'warning': warning,
    }})


@app.route('/api/wg/peers/<peer_id>', methods=['PUT'])
def api_wg_peer_update(peer_id):
    """更新设备 name / allowed_mode / enabled，必要时热更新接口。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    body = request.get_json(silent=True)
    try:
        updates = wg_vpn.validate_peer_update(body)
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_INVALID',
                        'message': str(e)}), 400
    holder = {}

    def _mutate(cur):
        old_wg = cur.get('wg_vpn') if isinstance(cur.get('wg_vpn'), dict) else {}
        base = wg_vpn.merge_wg_config(cur)
        peers = [dict(p) for p in base.get('peers') or []]
        found = False
        for i, p in enumerate(peers):
            if p.get('id') == peer_id:
                merged = dict(p)
                merged.update(updates)
                peers[i] = wg_vpn.validate_peer(merged)
                holder['peer'] = peers[i]
                found = True
                break
        if not found:
            return None
        new_wg = dict(old_wg)
        new_wg.update({k: v for k, v in base.items() if k != 'peers'})
        new_wg['peers'] = peers
        cur['wg_vpn'] = new_wg
        return cur

    try:
        result = update_config(_mutate)
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 更新 WireGuard 设备失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_PEER_UPDATE_FAILED',
                        'message': '更新 WireGuard 设备失败，详情请查看面板日志'}), 500
    if result is None:
        return jsonify({'success': False, 'code': 'WG_PEER_NOT_FOUND',
                        'message': '设备不存在'}), 404

    applied = False
    warning = ''
    try:
        cfg_now = load_config()
        wg_now = wg_vpn.merge_wg_config(cfg_now)
        if wg_now.get('enabled'):
            env = wg_vpn.detect_wg_env(cfg_now)
            if env.get('ready'):
                try:
                    secrets = wg_vpn.load_wg_secrets()
                    wg_vpn.apply_interface(wg_now, secrets)
                    applied = True
                except wg_vpn.WgError as e:
                    warning = '设备已更新，但热更新 WireGuard 接口失败：%s' % e
            else:
                warning = ('设备已更新，但当前环境缺少 WireGuard 工具，'
                           '接口未更新。安装提示：%s' % env.get('install_hint', ''))
    except Exception as e:
        print(f'[ERROR] 热更新 WireGuard 接口失败: {type(e).__name__}: {e}',
              flush=True)
        warning = '设备已更新，但同步接口状态失败，详情请查看面板日志'
    return jsonify({'success': True, 'data': {
        'peer': wg_vpn.sanitized_peer(holder.get('peer') or {}),
        'applied': applied,
        'warning': warning,
    }})


@app.route('/api/wg/peers/<peer_id>', methods=['DELETE'])
def api_wg_peer_delete(peer_id):
    """删除设备并清除其私钥/PSK，必要时热更新接口。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401

    def _mutate(cur):
        old_wg = cur.get('wg_vpn') if isinstance(cur.get('wg_vpn'), dict) else {}
        base = wg_vpn.merge_wg_config(cur)
        peers = [dict(p) for p in base.get('peers') or []]
        kept = [p for p in peers if p.get('id') != peer_id]
        if len(kept) == len(peers):
            return None
        new_wg = dict(old_wg)
        new_wg.update({k: v for k, v in base.items() if k != 'peers'})
        new_wg['peers'] = kept
        cur['wg_vpn'] = new_wg
        return cur

    try:
        result = update_config(_mutate)
    except Exception as e:
        print(f'[ERROR] 删除 WireGuard 设备失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_PEER_DELETE_FAILED',
                        'message': '删除 WireGuard 设备失败，详情请查看面板日志'}), 500
    if result is None:
        return jsonify({'success': False, 'code': 'WG_PEER_NOT_FOUND',
                        'message': '设备不存在'}), 404

    warning = ''
    secret_cleared = False
    try:
        secrets = wg_vpn.load_wg_secrets()
        if peer_id in secrets.get('peers', {}):
            secrets['peers'].pop(peer_id, None)
            wg_vpn.save_wg_secrets(secrets)
            secret_cleared = True
    except Exception as e:
        print(f'[ERROR] 清除 WireGuard 设备密钥失败: {type(e).__name__}: {e}',
              flush=True)
        warning = '设备已删除，但清理密钥文件失败，详情请查看面板日志'

    applied = False
    try:
        cfg_now = load_config()
        wg_now = wg_vpn.merge_wg_config(cfg_now)
        if wg_now.get('enabled'):
            env = wg_vpn.detect_wg_env(cfg_now)
            if env.get('ready'):
                try:
                    secrets = wg_vpn.load_wg_secrets()
                    wg_vpn.apply_interface(wg_now, secrets)
                    applied = True
                except wg_vpn.WgError as e:
                    if not warning:
                        warning = '设备已删除，但热更新 WireGuard 接口失败：%s' % e
            else:
                if not warning:
                    warning = ('设备已删除，但当前环境缺少 WireGuard 工具，'
                               '接口未更新。安装提示：%s' % env.get('install_hint', ''))
    except Exception as e:
        print(f'[ERROR] 热更新 WireGuard 接口失败: {type(e).__name__}: {e}',
              flush=True)
        if not warning:
            warning = '设备已删除，但同步接口状态失败，详情请查看面板日志'
    return jsonify({'success': True, 'data': {
        'removed': peer_id,
        'secret_cleared': secret_cleared,
        'applied': applied,
        'warning': warning,
    }})


@app.route('/api/wg/peers/<peer_id>/config', methods=['GET'])
def api_wg_peer_config(peer_id):
    """获取指定设备的 WireGuard 客户端配置与二维码。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401
    try:
        cfg = load_config()
        wg_cfg = wg_vpn.merge_wg_config(cfg)
        peer = None
        for p in wg_cfg.get('peers') or []:
            if isinstance(p, dict) and p.get('id') == peer_id:
                peer = p
                break
        if peer is None:
            return jsonify({'success': False, 'code': 'WG_PEER_NOT_FOUND',
                            'message': '设备不存在'}), 404
        secrets = wg_vpn.load_wg_secrets()
        lan_cidr = _wg_lan_cidr(cfg)
        client_conf = wg_vpn.build_client_conf(
            wg_cfg, peer, secrets, lan_cidr=lan_cidr)
        svg = qr_svg.make_qr_svg(client_conf)
        uri = qr_svg.make_qr_data_uri(client_conf)
        shadowrocket_uri = wg_vpn.build_shadowrocket_uri(
            wg_cfg, peer, secrets)
        shadowrocket_qr_data_uri = qr_svg.make_qr_data_uri(
            shadowrocket_uri)
        shadowrocket_rules = wg_vpn.build_shadowrocket_rules(
            wg_cfg, peer, lan_cidr=lan_cidr)
        shadowrocket_fields = wg_vpn.build_shadowrocket_fields(
            wg_cfg, peer, secrets)
    except wg_vpn.WgError as e:
        return jsonify({'success': False, 'code': 'WG_INVALID',
                        'message': str(e)}), 400
    except Exception as e:
        print(f'[ERROR] 读取 WireGuard 设备配置失败: {type(e).__name__}: {e}',
              flush=True)
        return jsonify({'success': False, 'code': 'WG_PEER_READ_FAILED',
                        'message': '读取 WireGuard 设备配置失败，详情请查看面板日志'}), 500
    return jsonify({'success': True, 'data': {
        'peer': wg_vpn.sanitized_peer(peer),
        'client_conf': client_conf,
        'qr_svg': svg,
        'qr_data_uri': uri,
        'shadowrocket_uri': shadowrocket_uri,
        'shadowrocket_qr_data_uri': shadowrocket_qr_data_uri,
        'shadowrocket_rules': shadowrocket_rules,
        'shadowrocket_fields': shadowrocket_fields,
    }})


@app.route('/api/rules/health', methods=['GET'])
def rules_health():
    """返回当前 nftables ruleset 健康状态（前端可查询/展示）

    ⚠️ 装饰器必须挂在本函数上，不能挂在 _ruleset_is_functional 上。
    原来挂在辅助函数上，Flask 于是把 (True, '正常') 当作响应返回 ——
    元组第一项是 bool，make_response 直接抛 "did not return a valid
    response"，这个接口从 2026-09-14 起一直是 500。
    之所以没人发现：前端从来没调用过它。
    """
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED', 'message': '未登录'}), 401
    functional, detail = _ruleset_is_functional()
    degraded, degrade_detail = _ruleset_is_degraded()
    return jsonify({
        'success': True,
        'data': {
            # ruleset_loaded 保持原语义（表在不在），不破坏前端既有判断
            'ruleset_loaded': not _ruleset_is_empty(),
            # 新增：真正「防火墙生效」的判断
            'ruleset_functional': functional,
            'detail': detail,
            # 降级态：basic lockdown 生效中。ruleset_functional 仍然是 true
            # （表在、policy drop、filter hook 都满足），但敲门 / 端口转发 /
            # 黑名单全都没生效 —— 前端必须能把它和「完全正常」区分开，
            # 否则用户看到的永远是「正常」。
            'ruleset_degraded': degraded,
            'degraded_detail': degrade_detail,
            'watchdog': {
                'enabled': _fw_watchdog_settings()[0],
                'interval': _fw_watchdog_settings()[1],
                'fail_threshold': FW_WATCHDOG_FAIL_THRESHOLD,
                'cooldown': FW_WATCHDOG_COOLDOWN,
                'promote_max_fails': _PROMOTE_MAX_FAILS,
                'promote_fails': _WATCHDOG.get('promote_fails', 0),
                'running': bool(_WATCHDOG.get('thread')
                                and _WATCHDOG['thread'].is_alive()),
                'consecutive_fails': _WATCHDOG['fails'],
                'actions': _WATCHDOG['actions'],
                'last_result': _WATCHDOG['last_result'],
            },
            'rules_file': RULES_PATH,
            'rules_file_exists': os.path.exists(RULES_PATH),
            'backup_file_exists': os.path.exists(RULES_PATH + '.backup'),
        }
    })


def _build_ssl_context(cert_files):
    """构造 werkzeug SSL context"""
    if not cert_files:
        return None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_files[0], cert_files[1])
        return ctx
    except Exception as e:
        print(f"[WARNING] SSL context 构造失败：{e}", flush=True)
        return None


def _start_servers():
    """启动单端口 HTTPS 面板服务（默认 5443，仅 LAN 可达）。

    启动前置条件：
    1. 先自动恢复 nftables ruleset（如果被清空，避免带病起服务）
    2. 必须有可用证书（反代证书优先，否则自签）；都失败 → 拒绝启动

    恢复规则优先级：当前规则文件 > .backup > basic lockdown（WAN block / LAN allow）

    注：v0.8.0 起移除了原先的 HTTP 5000 跳转器 —— 它在 10-01 那轮
    把 lan_allowed_ports 从 5000 改成 5443 之后已被防火墙 policy drop
    拦住，实际从未可达，属于死代码。对外只保留 HTTPS 5443 一个入口。
    """
    # ========== 启动时自动恢复 nftables ruleset ==========
    _auto_recover_ruleset_if_empty()

    # ========== 启动时第三方 DNS 凭据迁移（P1-20）==================
    # 存量共享配置（0640 root:nftweb）里带着明文的服务商 API token，
    # 而降权后的网关进程（nftweb）读得到那份文件 ⇒ 凭据对降权进程可见。
    # 升级后的第一次启动就把它们搬进 0600 root:root 的独立文件，
    # 并把共享配置（含 .backup）里的明文抹掉。
    #
    # 失败不阻断启动：凭据还在老地方（**没丢**），只是没迁成，
    # 迁移函数自己会明确记日志说明「凭据仍在共享配置里」。
    try:
        _migrate_dns_credentials_on_startup()
    except Exception as e:
        print(f'[MIGRATE] DNS 凭据迁移异常（不影响面板启动，'
              f'凭据未丢失）: {type(e).__name__}: {e}', flush=True)

    # ========== 启动时刷新 IPv6 自动更新脚本（P2-13 / P2-14）========
    # cron 脚本是**另一个**写中转文件的地方（它才是主要写入方），
    # 而脚本内容是升级前生成的旧版本 ⇒ 升级后不刷新的话，
    # 旧脚本会继续「跟着软链写」（root 任意文件写）并且继续留下
    # 永远不失效的中转文件。
    #
    # _ensure_ipv6_cron 是幂等的（只在内容变了才重写），
    # 失败也不阻断启动（cron 装不上不影响面板本身）。
    try:
        _ensure_ipv6_cron()
    except Exception as e:
        print(f'[WARN] 刷新 IPv6 自动更新脚本失败（不影响面板启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    # ========== 启动时刷新访问日志封顶脚本 ==========
    # 设备实测 /var → tmpfs，而持久化分区 /overlay 只剩 2MB（97% 满）
    # ⇒ 访问日志挪不走，只能封顶（超 20MB 保留尾部 8MB）。
    #
    # 为什么在这里装而不是「部署网关时」：封顶脚本按**文件路径**工作，
    # 与 nginx 配置无关 ⇒ 装一次就长期有效，面板重启时顺手续约一下即可。
    # 失败不阻断启动：日志没封顶不影响面板本身。
    try:
        _ensure_log_truncate_cron()
    except Exception as e:
        print(f'[WARN] 刷新访问日志封顶脚本失败（不影响面板启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    # ========== 启动时绝对上限的默认值迁移 ==========
    # _migrate_auth_absolute_timeout 只改内存 —— 读配置不该有副作用。
    # 但网关是直接读磁盘的，不落盘它就一直看着那个 0。启动时补一次保存。
    #
    # 判据是**磁盘上的原始值恰好等于 0**，不是「迁移后的值非 0」：后者在
    # 本来就配好正数的机器上也成立，会让每次启动都无谓地重写配置并打一次
    # 备份。只在真需要迁的那一刻动盘。
    # 失败不阻断启动：网关侧 _absolute_ttl 已经兜底，执行不受影响。
    try:
        with open(CONFIG_PATH, 'r') as f:
            _raw = json.load(f)
        if isinstance(_raw, dict) and _raw.get('auth_absolute_timeout') == 0:
            save_config(load_config())
            print('[MIGRATE] auth_absolute_timeout 新默认值已落盘', flush=True)
    except FileNotFoundError:
        pass      # 全新安装：还没有配置，等首次保存时自然带上新默认值
    except Exception as e:
        print(f'[MIGRATE] auth_absolute_timeout 落盘失败（网关侧已兜底，'
              f'不影响强制重登）: {type(e).__name__}: {e}', flush=True)

    # ========== 启动时确保证书自动续期 cron 就绪 ==========
    # 没有这一步，auto_renew 字段就真的只是存着没人读 —— 证书到期了
    # 还得用户手动点「续期」。幂等，失败不阻断启动（续期是锦上添花，
    # 不能因为写不了 crontab 就让面板起不来）。
    try:
        if _ensure_cert_renew_cron():
            print(f'[CRON] 证书自动续期已启用: {CERT_RENEW_CRON_ENTRY}', flush=True)
    except Exception as e:
        print(f'[WARN] 证书自动续期 cron 配置异常（不影响面板启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    # ========== 运行期防火墙自检 ==========
    # 启动恢复只覆盖「启动那一刻」。运行期规则集被清空（fw4 被别人 enable、
    # 别的工具 flush、内核异常）没人会发现，期间路由器裸奔。
    try:
        _start_watchdog()
    except Exception as e:
        print(f'[WATCHDOG] 启动失败（不影响 Web 服务）: {type(e).__name__}: {e}',
              flush=True)

    # ========== 启动时对齐 LuCI 80/443 ==========
    # 配置里的 luci_enabled 是**期望**，/etc/config/nginx 里那两段在不在才是
    # **实际**。升级上来时老配置没这字段（期望=False）而机器上 LuCI 一直开着，
    # 不在这里对齐就永远是「配置说关了、端口还开着」。
    # 失败不阻断启动：LuCI 开着只是多两个监听口，不是裸奔。
    try:
        _moved, _msg = _luci_reconcile(load_config().get('luci_enabled', False))
        if _moved:
            print(f'[LuCI] 启动对齐：{_msg}', flush=True)
    except Exception as e:
        print(f'[WARN] 启动时对齐 LuCI 80/443 失败（不影响启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    import sys as _sys
    from werkzeug.serving import make_server

    # ========== 先探测本机 LAN 地址（两处要用）==========
    #
    # ① 绑定 HTTPS 服务（面板只绑 LAN IP，0.0.0.0 是公网开放的降级）
    # ② 同步配置里的 router_ip4
    #
    # ⚠️ 顺序很重要：router_ip4 是**自签证书的 CN/SAN**。
    #    机器换过 IP（.146 → .238）而配置没跟着改时，
    #    证书里还是旧 IP ⇒ 浏览器在新地址上照样报「证书与域名不匹配」。
    #    ⇒ 同步必须发生在 _ensure_https_cert() **之前**。
    #
    # 单端口模式：面板本体 HTTPS。
    #
    # 绑定到 LAN 地址而不是 0.0.0.0。原来的做法把「面板只在 LAN 可达」
    # 这件事完全外包给了防火墙 —— 而防火墙和被保护方在同一台机器上，
    # 规则集一旦丢失（flush / 文件损坏 / 恢复链选错），面板连同它的 root
    # 权限一起变成公网服务。绑地址是唯一一道不依赖防火墙的防线。
    #
    # 探测不到 LAN 地址时**拒绝启动**，不回落 0.0.0.0：管理界面「打不开」
    # 可以走 SSH 修（22 同样在 LAN 上），「降级成公网开放」则不可恢复。
    # 逃生口是显式的：NFTABLES_WEB_BIND=0.0.0.0，且会打日志。
    _bind = os.environ.get('NFTABLES_WEB_BIND', '').strip()
    _bind_source = '环境变量 NFTABLES_WEB_BIND'
    _cfg = load_config()
    if not _bind:
        _lan_if = str(_cfg.get('lan_if') or 'br-lan').strip() or 'br-lan'
        _bind = _lan_bind_address(_lan_if)
        _bind_source = f'探测 {_lan_if} 得到'
    if not _bind:
        print(f'[FATAL] 探测不到 LAN 接口地址，拒绝启动 —— 宁可打不开，也不能降级成公网开放。', flush=True)
        print('         处理方式：', flush=True)
        print(f'           1. SSH 登录本机（LAN 上任意未被防火墙关闭的 SSH 端口），确认 LAN 接口已拿到地址', flush=True)
        print(f'           2. 或确认 config.json 里 lan_if 写对了（当前：{_cfg.get("lan_if")!r}）', flush=True)
        print(f'           3. 实在要临时开放：export NFTABLES_WEB_BIND=0.0.0.0（会打日志，属显式降级）', flush=True)
        _sys.exit(1)

    # 记下实际绑定地址：「防火墙控制入口」的上游地址要用它
    # （面板只绑 LAN IP，127.0.0.1 连不上）。
    global PANEL_BIND_ADDR
    PANEL_BIND_ADDR = _bind

    # 本地解析同步（2026-11-17）：机器换过 IP（DHCP 换租）时，
    # 之前写进 dnsmasq 的那条解析指向的是旧 IP ⇒ 域名解析到一台不存在的机器。
    # 这里用**刚探测到的** LAN 地址重写一遍。
    #
    # ⚠️ 为什么排在 router_ip4 自愈**之前**（不是有依赖，是位置约束）：
    #   下面「router_ip4 自愈」必须**紧挨** _ensure_https_cert() ——
    #   证书 CN 用的是 router_ip4，顺序反了证书就停在旧 IP 上，
    #   而这条相邻关系被 tests/mutation_check_c_batch.py 的 C-02 守着。
    #   往这两块中间插东西 ⇒ 那条变异失去锚点 ⇒ 守门失效（2026-11-17 实测踩过）。
    try:
        _dns_msg = _sync_local_domain_resolution(_cfg, lan_ip=_bind)
        if not _dns_msg.get('ok'):
            print(f'[WARN] 本地解析同步失败（不影响启动）: '
                  f'{_dns_msg.get("message")}', flush=True)
    except Exception as e:
        print(f'[WARN] 本地解析同步异常（不影响启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    # router_ip4 自愈（2026-11-04）：机器换过 IP 就把配置里的旧地址纠正过来。
    # 只写配置，不触发防火墙重下发（启动阶段重下发风险太大）。
    try:
        _sync_msg = _sync_router_ip4(_bind)
        if _sync_msg:
            print(f'[INFO] {_sync_msg}', flush=True)
    except Exception as e:
        print(f'[WARN] 同步 router_ip4 失败（不影响启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    cert_files = _ensure_https_cert()
    ssl_ctx = _build_ssl_context(cert_files)

    if not ssl_ctx:
        print("[FATAL] HTTPS 证书不可用，拒绝启动（避免密码明文传输）。", flush=True)
        print("        请检查：", flush=True)
        print("        1. /etc/nginx/ssl/<domain>/ 下是否有有效反代证书（≥30 天有效期）", flush=True)
        print("        2. 或确认 openssl 可用，以便生成自签证书", flush=True)
        _sys.exit(1)

    debug = os.environ.get('FLASK_DEBUG', '0') == '1'

    https_server = make_server(_bind, HTTPS_PORT, app, ssl_context=ssl_ctx, threaded=True)

    print(f" * HTTPS 主服务  : https://{_bind}:{HTTPS_PORT}  (证书: {cert_files[0]})", flush=True)
    print(f" * 绑定来源      : {_bind_source}", flush=True)
    print(f" * 访问范围      : 仅 LAN（公网入口由独立网关端口承担，见 gateway_port 配置）", flush=True)
    print(f" * Cookie Secure : True（仅 HTTPS 传输，防 cookie 窃取）", flush=True)

    try:
        knock_notify.start_watcher(load_config)
    except Exception as e:
        print(f'[WARN] 启动敲门邮件监听线程失败（不影响面板）: {type(e).__name__}: {e}', flush=True)

    # SPA 单包授权监听：仅在 spa.enabled=true 时启动；面板上打开开关时
    # api_spa_save 会按需调用 start_watcher，禁用时不会空转轮询。
    try:
        if spa_fwknop.merge_spa_config(load_config()).get('enabled'):
            spa_fwknop.start_watcher(load_config, nft_writer=_spa_nft_writer)
    except Exception as e:
        print(f'[WARN] 启动 SPA 监听线程失败（不影响面板）: {type(e).__name__}: {e}', flush=True)

    # TOTP 动态端口敲门轮换线程：仅在 totp_knock.enabled=true 时启动。
    try:
        if totp_knock.merge_totp_knock_config(load_config()).get('enabled'):
            totp_knock.start_rotator(load_config, _totp_nft_batch_writer)
    except Exception as e:
        print(f'[WARN] 启动 TOTP 动态敲门轮换线程失败（不影响面板）: {type(e).__name__}: {e}', flush=True)

    # 开机/重启后幂等恢复已启用的 WireGuard 接口；失败只告警，不影响面板启动。
    try:
        _wg_restore = wg_vpn.restore_interface_if_enabled(load_config())
        if _wg_restore.get('restored'):
            print(f" * WireGuard     : 已自动拉起 {_wg_restore.get('interface', 'wg0')}", flush=True)
        elif _wg_restore.get('reason') == 'error':
            print(f"[WARN] 恢复 WireGuard 接口失败（不影响启动）: {_wg_restore.get('error')}", flush=True)
    except Exception as e:
        print(f'[WARN] 恢复 WireGuard 接口异常（不影响启动）: {type(e).__name__}: {e}', flush=True)

    # 历史遗留纠偏：旧版本把 wan_if 默认写成 pppoe-wan，但机器实际不是 PPPoE。
    try:
        _wan_msg = _correct_legacy_wan_if_on_startup()
        if _wan_msg:
            print(f'[INFO] {_wan_msg}', flush=True)
    except Exception as e:
        print(f'[WARN] WAN 接口启动纠偏失败（不影响启动）: '
              f'{type(e).__name__}: {e}', flush=True)

    try:
        https_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        https_server.shutdown()


def _renew_certs_cli():
    """`app.py --renew-certs` 入口：给 crontab 调，跑完就退，不起服务。

    退出码：有续期失败时返回 1，方便 cron 日志里一眼看出出了问题。
    """
    renewed, errors = _renew_due_certs()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if renewed:
        print(f"[{ts}] 已续期: {', '.join(renewed)}", flush=True)
    else:
        print(f"[{ts}] 无到期证书，无需续期", flush=True)
    for e in errors:
        print(f"[{ts}] [WARN] {e}", flush=True)
    return 1 if errors else 0


if __name__ == "__main__":
    if "--renew-certs" in sys.argv:
        sys.exit(_renew_certs_cli())
    _start_servers()
