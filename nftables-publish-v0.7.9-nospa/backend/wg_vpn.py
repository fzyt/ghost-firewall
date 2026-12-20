"""
WireGuard VPN 后端编排模块（凭据隔离、配置校验、原生工具封装、状态解析）。

密钥单独存 0600 JSON 文件（默认 /etc/nftables/wg-secrets.json），
普通配置视图绝不回显私钥；所有外部命令均可注入 runner 便于单测。
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import quote, urlencode

import platform_mode

WG_SECRET_PATH = os.environ.get(
    'NFTWEB_WG_SECRET_FILE', '/etc/nftables/wg-secrets.json')

WG_IFACE_RE = re.compile(r'^wg[0-9]{1,2}$')
_HOST_LABEL_RE = re.compile(
    r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
_HANDSHAKE_ONLINE_SECONDS = 180
IP_FORWARD_PATH = '/proc/sys/net/ipv4/ip_forward'

DEFAULT_WG_CONFIG = {
    'enabled': False,
    'interface': 'wg0',
    'port': 51820,
    'address': '10.66.0.1/24',
    'endpoint': '',
    'mtu': 1420,
    'dns': '',
    'access_mode': 'direct',     # 'direct' | 'knock_required'
    'allow_panel': True,
    'peers': [],                 # [{id, name, address, public_key, allowed_mode, enabled, created_at}]
}


class WgError(Exception):
    """WireGuard 配置或运行时错误。"""


def _as_int_strict(value, lo, hi, name):
    if isinstance(value, bool):
        raise WgError('%s 必须是 %d-%d 的整数' % (name, lo, hi))
    if isinstance(value, int):
        n = value
    elif isinstance(value, str) and value.strip().isascii() \
            and value.strip().isdigit():
        n = int(value.strip())
    else:
        raise WgError('%s 必须是 %d-%d 的整数' % (name, lo, hi))
    if n < lo or n > hi:
        raise WgError('%s 越界：%d（合法范围 %d-%d）' % (name, n, lo, hi))
    return n


def _validate_iface(value):
    if not isinstance(value, str) or not WG_IFACE_RE.fullmatch(value):
        raise WgError(
            'interface 非法：%r（只允许 wg0 ~ wg99，形如 ^wg[0-9]{1,2}$）'
            % (value,))
    return value


def _validate_address(value):
    if not isinstance(value, str) or '/' not in value.strip():
        raise WgError('address 必须是 IPv4 私网接口 CIDR（如 10.66.0.1/24）')
    s = value.strip()
    if any(ch.isspace() for ch in s) or ';' in s:
        raise WgError('address 含非法字符')
    try:
        iface = ipaddress.ip_interface(s)
    except ValueError:
        raise WgError('address 非法：%r' % (value,))
    if iface.version != 4:
        raise WgError('address 只支持 IPv4 私网网段')
    net = iface.network
    if not (16 <= net.prefixlen <= 29):
        raise WgError('address 前缀长度必须是 /16 ~ /29，当前 /%d'
                      % net.prefixlen)
    if not net.network_address.is_private:
        raise WgError('address 必须是私网网段（10/8、172.16/12、192.168/16）')
    if iface.ip == net.network_address:
        raise WgError('address 主机位不能是网络地址')
    if iface.ip == net.broadcast_address:
        raise WgError('address 主机位不能是广播地址')
    return '%s/%d' % (iface.ip, net.prefixlen)


def _is_valid_hostname(host):
    if not host or len(host) > 253:
        return False
    if host.endswith('.'):
        host = host[:-1]
    if not host:
        return False
    labels = host.split('.')
    if any(not label or len(label) > 63 for label in labels):
        return False
    return all(_HOST_LABEL_RE.fullmatch(label) for label in labels)


def _parse_endpoint_raw(value):
    """解析 endpoint，返回 (host, port 或 None)；非法时抛 WgError。"""
    if not isinstance(value, str):
        raise WgError('endpoint 必须是字符串')
    ep = value.strip()
    if not ep:
        return '', None
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in ';'
           for c in ep):
        raise WgError('endpoint 不能包含空白、控制字符或分号')
    if ep.startswith('['):
        m = re.fullmatch(r'\[([^\]]+)\](?::(\d+))?', ep)
        if not m:
            raise WgError('endpoint 非法：%r' % (value,))
        try:
            ipaddress.IPv6Address(m.group(1))
        except ValueError:
            raise WgError('endpoint 里的 IPv6 地址非法：%r' % (value,))
        port = None
        if m.group(2) is not None:
            port = _as_int_strict(m.group(2), 1, 65535, 'endpoint 端口')
        return m.group(1), port
    try:
        ipaddress.ip_address(ep)
        return ep, None
    except ValueError:
        pass
    if ':' in ep:
        if ep.count(':') != 1:
            raise WgError('endpoint 非法：%r' % (value,))
        host, port_s = ep.split(':', 1)
        port = _as_int_strict(port_s, 1, 65535, 'endpoint 端口')
        try:
            ipaddress.IPv4Address(host)
            return host, port
        except ValueError:
            if not _is_valid_hostname(host):
                raise WgError('endpoint 主机名非法：%r' % (value,))
            return host, port
    if _is_valid_hostname(ep):
        return ep, None
    raise WgError('endpoint 必须是合法主机名、IPv4 或 IPv6 地址')


def _validate_endpoint(value):
    ep = value if value is not None else ''
    if not isinstance(ep, str):
        raise WgError('endpoint 必须是字符串')
    s = ep.strip()
    _parse_endpoint_raw(s)
    return s


def _validate_dns(value):
    if value is None or value == '':
        return ''
    if isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value if str(v).strip()]
    elif isinstance(value, str):
        items = [p.strip() for p in value.split(',') if p.strip()]
    else:
        raise WgError('dns 必须是逗号分隔的 IPv4/IPv6 地址字符串')
    if not items:
        return ''
    out = []
    for item in items:
        try:
            ipaddress.ip_address(item)
        except ValueError:
            raise WgError('dns 地址非法：%r' % (item,))
        out.append(str(ipaddress.ip_address(item)))
    return ', '.join(out)


def _validate_peer_name(value):
    if not isinstance(value, str):
        raise WgError('设备名称必须是字符串')
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise WgError('设备名称不能包含控制字符或换行')
    name = value.strip()
    if len(name) < 1 or len(name) > 48:
        raise WgError('设备名称长度必须为 1 ~ 48 个字符')
    return name


def _validate_allowed_mode(value):
    if value is None:
        return 'lan'
    if value not in ('lan', 'all'):
        raise WgError("allowed_mode 非法：%r（只允许 'lan' 或 'all'）"
                      % (value,))
    return value


def _validate_peer_address(value):
    if value is None or value == '':
        raise WgError('peer address 不能为空')
    s = str(value).strip()
    if '/' not in s:
        s = s + '/32'
    try:
        iface = ipaddress.ip_interface(s)
    except ValueError:
        raise WgError('peer address 非法：%r' % (value,))
    if iface.version != 4:
        raise WgError('peer address 只支持 IPv4')
    if iface.network.prefixlen != 32:
        raise WgError('peer address 前缀必须是 /32')
    return '%s/32' % iface.ip


def validate_peer(peer):
    """校验一条已保存的 peer 元数据（不含任何私钥字段）。"""
    if not isinstance(peer, dict):
        raise WgError('peer 必须是对象')
    name = _validate_peer_name(peer.get('name'))
    allowed_mode = _validate_allowed_mode(peer.get('allowed_mode'))
    address = _validate_peer_address(peer.get('address'))
    public_key = peer.get('public_key', '')
    if not isinstance(public_key, str) or any(
            ch.isspace() or ord(ch) < 32 for ch in public_key):
        raise WgError('peer public_key 非法')
    enabled = peer.get('enabled', True)
    if not isinstance(enabled, bool):
        raise WgError('peer enabled 必须是布尔值')
    peer_id = peer.get('id', '')
    if peer_id is not None and not isinstance(peer_id, str):
        raise WgError('peer id 必须是字符串')
    created_at = peer.get('created_at', 0)
    return {
        'id': peer_id or '',
        'name': name,
        'address': address,
        'public_key': public_key,
        'allowed_mode': allowed_mode,
        'enabled': enabled,
        'created_at': created_at if isinstance(created_at, (int, float))
        else 0,
    }


def validate_peer_payload(raw):
    """校验 POST /api/wg/peers 的输入，返回 {name, allowed_mode}。"""
    if not isinstance(raw, dict):
        raise WgError('请求体必须是 JSON 对象')
    return {
        'name': _validate_peer_name(raw.get('name')),
        'allowed_mode': _validate_allowed_mode(raw.get('allowed_mode')),
    }


def validate_peer_update(raw):
    """校验 PUT /api/wg/peers/<id> 的部分更新字段。"""
    if not isinstance(raw, dict):
        raise WgError('请求体必须是 JSON 对象')
    out = {}
    if 'name' in raw:
        out['name'] = _validate_peer_name(raw.get('name'))
    if 'allowed_mode' in raw:
        if raw.get('allowed_mode') not in ('lan', 'all'):
            raise WgError("allowed_mode 非法：%r（只允许 'lan' 或 'all'）"
                          % (raw.get('allowed_mode'),))
        out['allowed_mode'] = raw.get('allowed_mode')
    if 'enabled' in raw:
        if not isinstance(raw.get('enabled'), bool):
            raise WgError('enabled 必须是布尔值')
        out['enabled'] = raw.get('enabled')
    return out


def _reserved_ports(main_config):
    reserved = {5443, 22, 53, 8443, 8444, 1, 2, 3, 4, 62201}
    cfg = main_config if isinstance(main_config, dict) else {}
    for key, default in (('gateway_port', 8443), ('auth_api_port', 8444)):
        val = cfg.get(key, default)
        try:
            reserved.add(int(val))
        except (TypeError, ValueError):
            reserved.add(default)
    for key, default in (('knock1_port', 1), ('knock2_port', 2),
                         ('knock3_port', 3), ('knock4_port', 4)):
        val = cfg.get(key, default)
        try:
            reserved.add(int(val))
        except (TypeError, ValueError):
            reserved.add(default)
    spa = cfg.get('spa')
    if isinstance(spa, dict) and 'port' in spa:
        try:
            reserved.add(int(spa.get('port')))
        except (TypeError, ValueError):
            pass
    ssh_port = cfg.get('server_ssh_port', 22)
    try:
        if int(ssh_port) > 0:
            reserved.add(int(ssh_port))
    except (TypeError, ValueError):
        pass
    return reserved


def validate_wg_config(raw, main_config=None):
    """严格校验 WireGuard 配置，返回归一化后的配置字典。"""
    if not isinstance(raw, dict):
        raise WgError('配置必须是 JSON 对象')
    if 'enabled' in raw and not isinstance(raw.get('enabled'), bool):
        raise WgError('enabled 必须是布尔值')
    if 'allow_panel' in raw and not isinstance(raw.get('allow_panel'), bool):
        raise WgError('allow_panel 必须是布尔值')

    interface = _validate_iface(raw.get('interface', 'wg0'))
    port = _as_int_strict(raw.get('port', 51820), 1, 65535, 'port')
    reserved = _reserved_ports(main_config)
    if port in reserved:
        raise WgError(
            'port 冲突：%d 已被面板/网关/敲门/SPA/SSH/DNS 等占用' % port)
    address = _validate_address(raw.get('address', '10.66.0.1/24'))
    endpoint = _validate_endpoint(raw.get('endpoint', ''))
    mtu = _as_int_strict(raw.get('mtu', 1420), 1280, 1500, 'mtu')
    dns = _validate_dns(raw.get('dns', ''))
    access_mode = raw.get('access_mode', 'direct')
    if access_mode not in ('direct', 'knock_required'):
        raise WgError("access_mode 非法：%r（只允许 'direct' 或 "
                      "'knock_required'）" % (access_mode,))
    peers_raw = raw.get('peers', [])
    if not isinstance(peers_raw, list):
        raise WgError('peers 必须是数组')
    peers = [validate_peer(p) for p in peers_raw]

    return {
        'enabled': bool(raw.get('enabled', False)),
        'interface': interface,
        'port': port,
        'address': address,
        'endpoint': endpoint,
        'mtu': mtu,
        'dns': dns,
        'access_mode': access_mode,
        'allow_panel': bool(raw.get('allow_panel', True)),
        'peers': peers,
    }


def merge_wg_config(config):
    """从全局配置里取 wg_vpn 段并宽容合并默认值（供视图/渲染使用）。"""
    raw = None
    if isinstance(config, dict):
        raw = config.get('wg_vpn')
    if not isinstance(raw, dict):
        raw = {}
    out = {
        'enabled': raw.get('enabled') if isinstance(raw.get('enabled'), bool)
        else False,
        'interface': 'wg0',
        'port': 51820,
        'address': '10.66.0.1/24',
        'endpoint': raw.get('endpoint') if isinstance(raw.get('endpoint'), str)
        else '',
        'mtu': 1420,
        'dns': raw.get('dns') if isinstance(raw.get('dns'), str) else '',
        'access_mode': (raw.get('access_mode')
                        if raw.get('access_mode') in ('direct', 'knock_required')
                        else 'direct'),
        'allow_panel': (raw.get('allow_panel')
                        if isinstance(raw.get('allow_panel'), bool) else True),
        'peers': [dict(p) for p in raw.get('peers', [])
                  if isinstance(p, dict)]
        if isinstance(raw.get('peers'), list) else [],
    }
    try:
        out['interface'] = _validate_iface(raw.get('interface', 'wg0'))
    except WgError:
        pass
    try:
        out['port'] = _as_int_strict(raw.get('port', 51820), 1, 65535, 'port')
    except WgError:
        pass
    try:
        out['address'] = _validate_address(raw.get('address', '10.66.0.1/24'))
    except WgError:
        pass
    try:
        out['mtu'] = _as_int_strict(raw.get('mtu', 1420), 1280, 1500, 'mtu')
    except WgError:
        pass
    try:
        out['dns'] = _validate_dns(raw.get('dns', ''))
    except WgError:
        pass
    return out


def wg_subnet(wg_cfg):
    """返回服务端网段 CIDR（如 10.66.0.0/24），非法返回 None。"""
    if not isinstance(wg_cfg, dict):
        return None
    try:
        addr = _validate_address(wg_cfg.get('address', ''))
        return str(ipaddress.ip_interface(addr).network)
    except (WgError, ValueError):
        return None


def get_render_variables(config):
    """供模板引擎使用的 WG_* 变量（非法配置 fail-closed 成关闭）。"""
    raw = None
    if isinstance(config, dict):
        raw = config.get('wg_vpn')
    clean = None
    if isinstance(raw, dict):
        try:
            clean = validate_wg_config(raw, config)
        except WgError:
            clean = None
    if clean is None:
        return {
            'WG_ENABLED': 'false',
            'WG_IFACE': '',
            'WG_PORT': '',
            'WG_SUBNET': '',
            'WG_ACCESS_MODE': 'direct',
        }
    subnet = wg_subnet(clean) or ''
    enabled = bool(clean.get('enabled')) and bool(subnet)
    return {
        'WG_ENABLED': 'true' if enabled else 'false',
        'WG_IFACE': clean.get('interface', ''),
        'WG_PORT': str(clean.get('port', '')),
        'WG_SUBNET': subnet,
        'WG_ACCESS_MODE': clean.get('access_mode', 'direct'),
    }


def wg_udp_knock_port(config):
    """knock_required 且有合法配置时返回需要并入 @udp_services 的 WG 端口。"""
    vars_ = get_render_variables(config)
    if vars_.get('WG_ENABLED') != 'true' \
            or vars_.get('WG_ACCESS_MODE') != 'knock_required':
        return None
    try:
        port = int(vars_.get('WG_PORT', ''))
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


# ── 密钥文件（0600 原子写）─────────────────────────────────────────────

def _empty_secrets():
    return {
        'server_private_key': '',
        'server_public_key': '',
        'peers': {},
    }


def load_wg_secrets(path=None):
    path = path or WG_SECRET_PATH
    if not os.path.exists(path):
        return _empty_secrets()
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise WgError('读取 WireGuard 密钥文件失败：%s' % e)
    if not isinstance(data, dict):
        raise WgError('WireGuard 密钥文件格式损坏')
    out = _empty_secrets()
    for key in ('server_private_key', 'server_public_key'):
        val = data.get(key)
        if isinstance(val, str):
            out[key] = val
    peers = data.get('peers')
    if isinstance(peers, dict):
        for pid, entry in peers.items():
            if not isinstance(entry, dict) or not isinstance(pid, str):
                continue
            item = {}
            for field in ('private_key', 'preshared_key'):
                val = entry.get(field)
                if isinstance(val, str):
                    item[field] = val
            out['peers'][pid] = item
    return out


def save_wg_secrets(secrets, path=None):
    """同目录 mkstemp + fchmod 0600 + fsync + os.replace 原子落盘。"""
    path = path or WG_SECRET_PATH
    if not isinstance(secrets, dict):
        raise WgError('密钥数据必须是对象')
    directory = os.path.dirname(path) or '.'
    os.makedirs(directory, exist_ok=True)
    payload = _empty_secrets()
    for key in ('server_private_key', 'server_public_key'):
        val = secrets.get(key)
        if isinstance(val, str):
            payload[key] = val
    peers = secrets.get('peers')
    if isinstance(peers, dict):
        for pid, entry in peers.items():
            if not isinstance(pid, str) or not isinstance(entry, dict):
                continue
            payload['peers'][pid] = {
                'private_key': str(entry.get('private_key', '')),
                'preshared_key': str(entry.get('preshared_key', '')),
            }
    fd, tmp_path = tempfile.mkstemp(prefix='.wg-secrets-', dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


# ── 原生工具封装 ───────────────────────────────────────────────────────

def _invoke(runner, cmd, input_text=None):
    """执行外部命令，返回 (rc, stdout, stderr)。runner 可注入便于单测。"""
    if runner is not None:
        return runner(cmd, input_text)
    try:
        proc = subprocess.run(
            cmd, input=input_text, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        raise WgError('执行命令失败（%s）：%s' % (' '.join(cmd), e))
    return proc.returncode, proc.stdout or '', proc.stderr or ''


def detect_wg_env(config=None, which=shutil.which):
    plat = platform_mode.get_platform(config)
    wg_bin = which('wg') or ''
    ip_bin = which('ip') or ''
    wg_installed = bool(wg_bin)
    ip_installed = bool(ip_bin)
    ready = wg_installed and ip_installed
    hint = ''
    if not ready:
        if plat == 'linux_server':
            hint = ('缺少 WireGuard 工具，请执行：apt install -y wireguard-tools'
                    + ('' if ip_installed else '（并安装 iproute2）'))
        else:
            hint = ('缺少 WireGuard 工具，请执行：apk add kmod-wireguard '
                    'wireguard-tools（OpenWrt 25.x）或 opkg install '
                    'kmod-wireguard wireguard-tools（OpenWrt 24.10）')
    return {
        'platform': plat,
        'wg_installed': wg_installed,
        'ip_installed': ip_installed,
        'wg_bin': wg_bin,
        'ip_bin': ip_bin,
        'ready': ready,
        'install_hint': hint,
    }


def generate_keypair(runner=None):
    rc, out, err = _invoke(runner, ['wg', 'genkey'])
    if rc != 0 or not (out or '').strip():
        raise WgError('wg genkey 失败：%s' % ((err or '').strip() or '无输出'))
    private_key = out.strip()
    rc, out, err = _invoke(runner, ['wg', 'pubkey'], input_text=private_key + '\n')
    if rc != 0 or not (out or '').strip():
        raise WgError('wg pubkey 失败：%s' % ((err or '').strip() or '无输出'))
    public_key = out.strip()
    if any(ch.isspace() for ch in public_key):
        raise WgError('wg pubkey 返回了非法公钥')
    return {'private_key': private_key, 'public_key': public_key}


def generate_psk(runner=None):
    rc, out, err = _invoke(runner, ['wg', 'genpsk'])
    if rc != 0 or not (out or '').strip():
        raise WgError('wg genpsk 失败：%s' % ((err or '').strip() or '无输出'))
    psk = out.strip()
    if any(ch.isspace() for ch in psk):
        raise WgError('wg genpsk 返回了非法预共享密钥')
    return psk


def allocate_peer_ip(wg_address, existing_peers):
    try:
        server = ipaddress.ip_interface(_validate_address(wg_address))
    except (WgError, ValueError) as e:
        raise WgError('服务端地址非法：%s' % e)
    net = server.network
    used = {server.ip}
    for peer in existing_peers or []:
        raw = peer.get('address') if isinstance(peer, dict) else peer
        if not raw:
            continue
        try:
            used.add(ipaddress.ip_interface(str(raw).strip()).ip)
        except ValueError:
            continue
    for host in net.hosts():
        if host not in used:
            return '%s/32' % host
    raise WgError('WireGuard 网段 %s 的可用地址已分配完' % net)


def build_server_wg_conf(wg_cfg, secrets):
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    sec = secrets if isinstance(secrets, dict) else {}
    private_key = str(sec.get('server_private_key') or '').strip()
    if not private_key:
        raise WgError('尚未生成服务端密钥')
    port = _as_int_strict(cfg.get('port', 51820), 1, 65535, 'port')
    lines = [
        '[Interface]',
        'PrivateKey = %s' % private_key,
        'ListenPort = %d' % port,
    ]
    peer_secrets = sec.get('peers') if isinstance(sec.get('peers'), dict) else {}
    for peer in cfg.get('peers') or []:
        if not isinstance(peer, dict) or not peer.get('enabled', True):
            continue
        pub = str(peer.get('public_key') or '').strip()
        if not pub:
            continue
        pid = peer.get('id', '')
        psec = peer_secrets.get(pid) or {}
        lines.append('')
        lines.append('[Peer]')
        lines.append('PublicKey = %s' % pub)
        psk = str(psec.get('preshared_key') or '').strip()
        if psk:
            lines.append('PresharedKey = %s' % psk)
        lines.append('AllowedIPs = %s' % _validate_peer_address(
            peer.get('address')))
    return '\n'.join(lines) + '\n'


def _format_endpoint_for_client(endpoint, port):
    host, ep_port = _parse_endpoint_raw(endpoint)
    if not host:
        raise WgError('尚未配置 Endpoint，无法生成客户端配置')
    final_port = ep_port if ep_port is not None else port
    if ':' in host:
        return '[%s]:%d' % (host, final_port)
    return '%s:%d' % (host, final_port)


def build_client_conf(wg_cfg, peer, secrets, lan_cidr='192.168.1.0/24'):
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    sec = secrets if isinstance(secrets, dict) else {}
    if not isinstance(peer, dict):
        raise WgError('peer 数据非法')
    pid = str(peer.get('id') or '')
    psec = (sec.get('peers') or {}).get(pid)
    if not isinstance(psec, dict) or not psec.get('private_key'):
        raise WgError('设备 %s 缺少私钥' % (peer.get('name') or pid))
    server_pub = str(sec.get('server_public_key') or '').strip()
    if not server_pub:
        raise WgError('缺少服务端公钥')
    if not wg_subnet(cfg):
        raise WgError('服务端 address 非法，无法计算 AllowedIPs')
    subnet = wg_subnet(cfg)
    port = _as_int_strict(cfg.get('port', 51820), 1, 65535, 'port')
    mtu = _as_int_strict(cfg.get('mtu', 1420), 1280, 1500, 'mtu')
    address = _validate_peer_address(peer.get('address'))
    mode = peer.get('allowed_mode', 'lan')
    if mode not in ('lan', 'all'):
        raise WgError("allowed_mode 非法：%r" % (mode,))
    if mode == 'all':
        allowed = '0.0.0.0/0, ::/0'
    else:
        try:
            lan_net = ipaddress.ip_network(str(lan_cidr).strip(), strict=False)
        except ValueError:
            raise WgError('lan_cidr 非法：%r' % (lan_cidr,))
        allowed = '%s, %s' % (subnet, lan_net)
    endpoint = _format_endpoint_for_client(cfg.get('endpoint'), port)

    lines = [
        '[Interface]',
        'PrivateKey = %s' % psec['private_key'],
        'Address = %s' % address,
        'MTU = %d' % mtu,
    ]
    dns = str(cfg.get('dns') or '').strip()
    if dns:
        lines.append('DNS = %s' % dns)
    lines.extend([
        '',
        '[Peer]',
        'PublicKey = %s' % server_pub,
    ])
    if psec.get('preshared_key'):
        lines.append('PresharedKey = %s' % psec['preshared_key'])
    lines.extend([
        'Endpoint = %s' % endpoint,
        'AllowedIPs = %s' % allowed,
        'PersistentKeepalive = 25',
    ])
    return '\n'.join(lines) + '\n'


def _shadowrocket_peer_data(wg_cfg, peer, secrets):
    """归一 Shadowrocket 导出所需字段，并做与客户端配置一致的校验。"""
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    sec = secrets if isinstance(secrets, dict) else {}
    if not isinstance(peer, dict):
        raise WgError('peer 数据非法')
    pid = str(peer.get('id') or '')
    psec = (sec.get('peers') or {}).get(pid)
    if not isinstance(psec, dict) or not str(psec.get('private_key') or '').strip():
        raise WgError('设备 %s 缺少私钥' % (peer.get('name') or pid))
    private_key = str(psec.get('private_key') or '').strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in private_key):
        raise WgError('设备私钥非法')
    server_pub = str(sec.get('server_public_key') or '').strip()
    if not server_pub:
        raise WgError('缺少服务端公钥')
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in server_pub):
        raise WgError('服务端公钥非法')
    psk = str(psec.get('preshared_key') or '').strip()
    if psk and any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in psk):
        raise WgError('预共享密钥非法')
    host, ep_port = _parse_endpoint_raw(cfg.get('endpoint'))
    if not host:
        raise WgError('尚未配置 Endpoint，无法生成客户端配置')
    port = _as_int_strict(cfg.get('port', 51820), 1, 65535, 'port')
    final_port = ep_port if ep_port is not None else port
    mtu = _as_int_strict(cfg.get('mtu', 1420), 1280, 1500, 'mtu')
    address = _validate_peer_address(peer.get('address'))
    ip = address.split('/', 1)[0]
    dns = _validate_dns(cfg.get('dns'))
    name = _validate_peer_name(peer.get('name'))
    mode = _validate_allowed_mode(peer.get('allowed_mode'))
    return {
        'name': name,
        'server': host,
        'port': final_port,
        'private_key': private_key,
        'public_key': server_pub,
        'preshared_key': psk,
        'ip': ip,
        'mtu': mtu,
        'dns': dns,
        'keepalive': 25,
        'mode': mode,
    }


def build_shadowrocket_fields(wg_cfg, peer, secrets):
    """返回 Shadowrocket 导出的明文参数对照字段。"""
    data = _shadowrocket_peer_data(wg_cfg, peer, secrets)
    return {
        'name': data['name'],
        'server': data['server'],
        'port': data['port'],
        'private_key': data['private_key'],
        'public_key': data['public_key'],
        'preshared_key': data['preshared_key'],
        'ip': data['ip'],
        'mtu': data['mtu'],
        'dns': data['dns'],
        'keepalive': data['keepalive'],
    }


def build_shadowrocket_uri(wg_cfg, peer, secrets):
    """生成 wg:// 导入链接（参数经 urlencode 编码，末尾带节点名）。"""
    data = _shadowrocket_peer_data(wg_cfg, peer, secrets)
    if ':' in data['server']:
        authority = '[%s]:%d' % (data['server'], data['port'])
    else:
        authority = '%s:%d' % (data['server'], data['port'])
    params = [
        ('publicKey', data['public_key']),
        ('privateKey', data['private_key']),
    ]
    if data['preshared_key']:
        params.append(('presharedKey', data['preshared_key']))
    params.extend([
        ('ip', data['ip']),
        ('mtu', data['mtu']),
        ('keepalive', data['keepalive']),
    ])
    if data['dns']:
        params.append(('dns', data['dns']))
    params.append(('udp', 1))
    return 'wg://%s?%s#%s' % (
        authority, urlencode(params), quote(data['name']))


def build_shadowrocket_rules(wg_cfg, peer, lan_cidr='192.168.1.0/24'):
    """生成 Shadowrocket 分流规则参考文本。"""
    if not isinstance(peer, dict):
        raise WgError('peer 数据非法')
    name = _validate_peer_name(peer.get('name'))
    mode = _validate_allowed_mode(peer.get('allowed_mode'))
    if mode == 'all':
        return ('当前设备为全局代理模式（AllowedIPs = 0.0.0.0/0, ::/0），'
                'Shadowrocket 将接管全部流量。\n'
                '如需自定义分流，可在配置末尾使用：\n'
                'FINAL,%s' % name)
    subnet = wg_subnet(wg_cfg)
    if not subnet:
        raise WgError('服务端 address 非法，无法计算分流网段')
    try:
        lan_net = ipaddress.ip_network(str(lan_cidr).strip(), strict=False)
    except ValueError:
        raise WgError('lan_cidr 非法：%r' % (lan_cidr,))
    return '\n'.join([
        'IP-CIDR,%s,%s,no-resolve' % (subnet, name),
        'IP-CIDR,%s,%s,no-resolve' % (lan_net, name),
    ])


def _run_checked(runner, cmd, input_text=None):
    rc, out, err = _invoke(runner, cmd, input_text)
    if rc != 0:
        raise WgError('命令执行失败（%s）：%s'
                      % (' '.join(cmd), (err or '').strip() or 'rc=%s' % rc))
    return out


def _has_enabled_peer(wg_cfg):
    peers = wg_cfg.get('peers') if isinstance(wg_cfg, dict) else None
    if not isinstance(peers, list):
        return False
    return any(isinstance(peer, dict) and peer.get('enabled', True)
               and str(peer.get('public_key') or '').strip()
               for peer in peers)


def _enable_ip_forward():
    """Linux 云主机启用 IPv4 转发；写失败只告警，不中断接口应用。"""
    try:
        with open(IP_FORWARD_PATH, 'w', encoding='ascii') as f:
            f.write('1\n')
    except OSError as e:
        print('[WARN] 启用 IPv4 转发失败（不影响 WireGuard 接口）: %s' % e,
              flush=True)


def apply_interface(wg_cfg, secrets, runner=None):
    """启用时拉起/热更新 WireGuard 接口；禁用时安全删除接口。"""
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    iface = _validate_iface(cfg.get('interface', 'wg0'))
    if not cfg.get('enabled'):
        rc, _out, _err = _invoke(runner, ['ip', 'link', 'show', 'dev', iface])
        removed = False
        if rc == 0:
            _run_checked(runner, ['ip', 'link', 'del', 'dev', iface])
            removed = True
        return {'applied': True, 'enabled': False, 'interface': iface,
                'removed': removed}
    if not wg_subnet(cfg):
        raise WgError('服务端 address 非法')
    address = _validate_address(cfg.get('address'))
    mtu = _as_int_strict(cfg.get('mtu', 1420), 1280, 1500, 'mtu')
    conf_text = build_server_wg_conf(cfg, secrets)

    rc, _out, _err = _invoke(runner, ['ip', 'link', 'show', 'dev', iface])
    created = False
    if rc != 0:
        _run_checked(runner, ['ip', 'link', 'add', 'dev', iface,
                              'type', 'wireguard'])
        created = True
    fd, tmp_path = tempfile.mkstemp(prefix='wg-setconf-', suffix='.conf')
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(conf_text)
            f.flush()
            os.fsync(f.fileno())
        _run_checked(runner, ['wg', 'setconf', iface, tmp_path])
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    _run_checked(runner, ['ip', 'addr', 'replace', address, 'dev', iface])
    _run_checked(runner, ['ip', 'link', 'set', 'dev', iface,
                          'mtu', str(mtu), 'up'])
    if platform_mode.is_linux_server() and _has_enabled_peer(cfg):
        _enable_ip_forward()
    return {'applied': True, 'enabled': True, 'interface': iface,
            'created': created}


def restore_interface_if_enabled(config, secret_path=None):
    """开机后幂等拉起已启用的 WireGuard 接口；任何异常都不外抛。"""
    try:
        wg_cfg = merge_wg_config(config)
        if not wg_cfg.get('enabled'):
            return {'restored': False, 'reason': 'disabled'}
        if not detect_wg_env(config).get('ready'):
            return {'restored': False, 'reason': 'environment_not_ready'}
        secrets = load_wg_secrets(secret_path)
        if not str(secrets.get('server_private_key') or '').strip():
            return {'restored': False, 'reason': 'missing_server_key'}
        res = apply_interface(wg_cfg, secrets)
        return {'restored': True,
                'interface': res.get('interface', wg_cfg.get('interface')),
                'applied': res}
    except Exception as e:
        return {'restored': False, 'reason': 'error', 'error': str(e)}


def _safe_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def parse_wg_dump(dump_text, wg_cfg, now=None):
    """解析 wg show <iface> dump，按公钥匹配备注名与分配 IP。"""
    if now is None:
        now = int(time.time())
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    runtime = {}
    lines = [ln for ln in (dump_text or '').splitlines() if ln.strip()]
    for line in lines[1:]:
        parts = line.split('\t')
        if len(parts) < 8:
            parts = line.split()
        if len(parts) < 8:
            continue
        pub = parts[0].strip()
        endpoint = parts[2].strip()
        handshake = _safe_int(parts[4])
        rx = _safe_int(parts[5])
        tx = _safe_int(parts[6])
        age = (now - handshake) if handshake > 0 else None
        online = bool(handshake > 0 and age is not None
                      and 0 <= age <= _HANDSHAKE_ONLINE_SECONDS)
        runtime[pub] = {
            'online': online,
            'last_handshake': handshake,
            'last_handshake_ago': (max(0, age) if age is not None else None),
            'rx_bytes': rx,
            'tx_bytes': tx,
            'endpoint': '' if endpoint in ('', '(none)') else endpoint,
        }

    out_peers = []
    for peer in cfg.get('peers') or []:
        if not isinstance(peer, dict):
            continue
        pub = str(peer.get('public_key') or '').strip()
        rt = runtime.get(pub) or {
            'online': False,
            'last_handshake': 0,
            'last_handshake_ago': None,
            'rx_bytes': 0,
            'tx_bytes': 0,
            'endpoint': '',
        }
        item = {
            'id': peer.get('id', ''),
            'name': peer.get('name', ''),
            'address': peer.get('address', ''),
            'allowed_mode': peer.get('allowed_mode', 'lan'),
            'enabled': bool(peer.get('enabled', True)),
            'public_key': pub,
        }
        item.update(rt)
        out_peers.append(item)
    online_count = sum(1 for p in out_peers if p.get('online'))
    return {
        'peers': out_peers,
        'online_count': online_count,
        'peer_count': len(out_peers),
    }


def get_runtime_status(wg_cfg, runner=None, now=None):
    cfg = wg_cfg if isinstance(wg_cfg, dict) else {}
    iface = cfg.get('interface', 'wg0')
    peer_total = len(cfg.get('peers') or [])
    if not cfg.get('enabled'):
        return {
            'running': False,
            'enabled': False,
            'interface': iface,
            'peers': [],
            'online_count': 0,
            'peer_count': peer_total,
            'error': '',
        }
    try:
        rc, out, err = _invoke(runner, ['wg', 'show', iface, 'dump'])
    except WgError as e:
        return {
            'running': False,
            'enabled': True,
            'interface': iface,
            'peers': [],
            'online_count': 0,
            'peer_count': peer_total,
            'error': str(e),
        }
    if rc != 0:
        return {
            'running': False,
            'enabled': True,
            'interface': iface,
            'peers': [],
            'online_count': 0,
            'peer_count': peer_total,
            'error': (err or '').strip() or 'wg show 返回非零',
        }
    parsed = parse_wg_dump(out, cfg, now=now)
    parsed.update({
        'running': True,
        'enabled': True,
        'interface': iface,
        'error': '',
    })
    return parsed


def sanitized_peer(peer):
    if not isinstance(peer, dict):
        return {}
    return {
        'id': peer.get('id', ''),
        'name': peer.get('name', ''),
        'address': peer.get('address', ''),
        'public_key': peer.get('public_key', ''),
        'allowed_mode': peer.get('allowed_mode', 'lan'),
        'enabled': bool(peer.get('enabled', True)),
        'created_at': peer.get('created_at', 0),
    }


def get_wg_view(config, secrets=None):
    """返回脱敏配置视图：绝不含服务端或设备私钥/PSK 明文。"""
    cfg = merge_wg_config(config)
    sec = secrets if secrets is not None else load_wg_secrets()
    env = detect_wg_env(config)
    runtime = get_runtime_status(cfg)
    view = {
        'enabled': cfg.get('enabled', False),
        'interface': cfg.get('interface', 'wg0'),
        'port': cfg.get('port', 51820),
        'address': cfg.get('address', '10.66.0.1/24'),
        'endpoint': cfg.get('endpoint', ''),
        'mtu': cfg.get('mtu', 1420),
        'dns': cfg.get('dns', ''),
        'access_mode': cfg.get('access_mode', 'direct'),
        'allow_panel': cfg.get('allow_panel', True),
        'peers': [sanitized_peer(p) for p in cfg.get('peers') or []],
        'keys_set': bool(sec.get('server_private_key')),
        'server_public_key': sec.get('server_public_key', ''),
        'env': env,
        'runtime': runtime,
    }
    return view
