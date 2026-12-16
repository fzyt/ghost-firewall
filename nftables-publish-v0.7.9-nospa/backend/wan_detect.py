# Version: 0.7.9.1
"""WAN 接口 4 级确定性判定。

why: 旧逻辑把 wan_if 写死成 pppoe-wan，非 PPPoE 机器上这个接口根本不存在，
规则渲染出来全是空 oifname；反过来在 PPoE 机器上猜物理口又会抢走 LAN 桥成员
导致整机失联。这里按证据强度分 4 级判定，单网卡找不到独立 WAN 口时明确返回
空串（绝不返回 bridge 自身，也不硬塞 pppoe-wan）。
"""
import os
import re
import shlex

_VIRTUAL_PREFIXES = (
    'wg', 'docker', 'veth', 'virbr', 'tun', 'tap',
    'sit', 'gre', 'ip6tnl', 'ip6gre', 'erspan', 'ifb', 'teql', 'br-',
    'tailscale', 'zt', 'utun', 'dummy', 'miireg',
)
_IFACE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,32}$')
_SECTION_RE = re.compile(r'^config\s+(\S+)(?:\s+(.*))?$')


def _strip_quotes(value):
    v = (value or '').strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        return v[1:-1]
    return v


def _split_tokens(rest):
    try:
        return shlex.split(rest)
    except ValueError:
        return rest.split()


def _parse_uci(path):
    """读取 network 配置，返回 (wan_opts, device_ports)。

    找不到/读不了时返回空结构（探测不能因为配置文件缺失而崩）。
    """
    wan_opts = {}
    device_ports = {}
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return wan_opts, device_ports

    sections = []
    cur = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        m = _SECTION_RE.match(line)
        if m:
            rest = (m.group(2) or '').strip()
            name = _strip_quotes(rest.split()[0]) if rest else ''
            cur = {'type': m.group(1), 'name': name,
                   'options': {}, 'ports': []}
            sections.append(cur)
            continue
        if cur is None:
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        kind, key, rest = parts
        if kind == 'option':
            cur['options'][key] = _strip_quotes(rest)
            if key == 'ports':
                for tok in _split_tokens(rest):
                    for p in tok.split():
                        if p and p not in cur['ports']:
                            cur['ports'].append(p)
        elif kind == 'list' and key == 'ports':
            for tok in _split_tokens(rest):
                for p in tok.split():
                    if p and p not in cur['ports']:
                        cur['ports'].append(p)

    for sec in sections:
        if sec['type'] == 'interface' and sec['name'] == 'wan':
            wan_opts = dict(sec['options'])
        elif sec['type'] == 'device':
            dname = sec['options'].get('name', '')
            if dname:
                device_ports[dname] = list(sec['ports'])
    return wan_opts, device_ports


def is_excluded_interface(name, lan_if='br-lan', lan_members=()):
    """接口是否必须排除出 WAN 候选（lo / LAN 桥 / 桥成员 / 虚拟口）。"""
    n = (name or '').strip()
    if not n:
        return True
    if n == 'lo' or n == lan_if:
        return True
    if n in (lan_members or ()):
        return True
    return any(n.startswith(p) for p in _VIRTUAL_PREFIXES)


def _read_brif_members(sys_net_dir, lan_if):
    out = []
    brif = os.path.join(sys_net_dir, lan_if, 'brif')
    try:
        for n in sorted(os.listdir(brif)):
            if n and n not in out:
                out.append(n)
    except OSError:
        pass
    return out


def _read_attr(sys_net_dir, name, attr):
    try:
        with open(os.path.join(sys_net_dir, name, attr),
                  encoding='utf-8', errors='replace') as f:
            return f.read().strip()
    except OSError:
        return ''


def _iface_rank(sys_net_dir, name):
    if _read_attr(sys_net_dir, name, 'carrier') == '1':
        return 0
    if _read_attr(sys_net_dir, name, 'operstate') == 'up':
        return 1
    return 2


def _is_preferred_wan_name(name):
    n = (name or '').strip()
    return n == 'wan' or (n.startswith('wan') and len(n) > 3 and n[3:].isdigit())


def _is_dsa_master(sys_net_dir, name):
    """识别 DSA/交换机父口，避免 eth0 被第 4 级按字典序误选成 WAN。"""
    full = os.path.join(sys_net_dir, name)
    try:
        entries = os.listdir(full)
    except OSError:
        entries = []
    for entry in entries:
        if entry.startswith('upper_'):
            return True
    try:
        peers = os.listdir(sys_net_dir)
    except OSError:
        peers = []
    lower_name = 'lower_' + name
    for peer in peers:
        if peer == name:
            continue
        if os.path.lexists(os.path.join(sys_net_dir, peer, lower_name)):
            return True
    if name == 'eth0':
        for peer in peers:
            if peer != name and (peer == 'wan'
                                 or re.fullmatch(r'(?:lan|wan)[0-9]+', peer)):
                return True
    return False


def _physical_candidates(sys_net_dir, lan_if, lan_members):
    try:
        names = os.listdir(sys_net_dir)
    except OSError:
        names = []
    cands = []
    for n in names:
        if is_excluded_interface(n, lan_if, lan_members):
            continue
        full = os.path.join(sys_net_dir, n)
        if not os.path.isdir(full):
            continue
        # 桥设备自身不可能是独立 WAN 物理口（br- 前缀通常已排除，这里兜底）。
        if os.path.isdir(os.path.join(full, 'brif')):
            continue
        if _is_dsa_master(sys_net_dir, n):
            continue
        cands.append(n)
    cands.sort(key=lambda n: (_iface_rank(sys_net_dir, n), n))
    preferred = [n for n in cands if _is_preferred_wan_name(n)]
    if preferred:
        cands = preferred + [n for n in cands if not _is_preferred_wan_name(n)]
    return cands


def _default_route_ifaces(proc_route_path):
    out = []
    try:
        with open(proc_route_path, encoding='utf-8', errors='replace') as f:
            lines = f.readlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[0] == 'Iface':
            continue
        if parts[1] == '00000000':
            out.append(parts[0])
    return out


def detect_wan_interface(lan_if='br-lan',
                         network_conf_path='/etc/config/network',
                         sys_net_dir='/sys/class/net',
                         proc_route_path='/proc/net/route'):
    """按 4 级确定性判定返回 WAN 接口详情。"""
    lan_if = (lan_if or 'br-lan').strip() or 'br-lan'
    wan_opts, device_ports = _parse_uci(network_conf_path)
    uci_members = device_ports.get(lan_if, [])
    brif_members = _read_brif_members(sys_net_dir, lan_if)
    lan_members = sorted(set(uci_members) | set(brif_members))
    candidates = _physical_candidates(sys_net_dir, lan_if, lan_members)

    def result(wan_if, source, reason, is_pppoe=False):
        return {
            'wan_if': wan_if,
            'source': source,
            'reason': reason,
            'is_pppoe': bool(is_pppoe),
            'candidates': list(candidates),
            'lan_members': list(lan_members),
        }

    proto = (wan_opts.get('proto') or '').strip()

    # 优先级 1：PPPoE 显式开启（UCI 声明优先于接口存在性）
    if proto == 'pppoe':
        return result('pppoe-wan', 'pppoe_uci',
                      '网络配置 network.wan.proto=pppoe', True)
    if os.path.exists(os.path.join(sys_net_dir, 'pppoe-wan')):
        return result('pppoe-wan', 'pppoe_iface',
                      '检测到 pppoe-wan 接口', True)

    # 优先级 2：UCI 显式非 PPPoE WAN
    if proto and proto != 'pppoe':
        dev = (wan_opts.get('device') or wan_opts.get('ifname') or '').strip()
        if (dev and _IFACE_RE.match(dev)
                and not is_excluded_interface(dev, lan_if, lan_members)):
            return result(dev, 'uci_wan',
                          f'网络配置 network.wan.proto={proto}，device={dev}')

    # 优先级 3：内核默认路由出口（排除 LAN/桥成员/虚拟口）
    for route_dev in _default_route_ifaces(proc_route_path):
        if (route_dev and _IFACE_RE.match(route_dev)
                and not is_excluded_interface(route_dev, lan_if, lan_members)
                and not _is_dsa_master(sys_net_dir, route_dev)):
            return result(route_dev, 'default_route',
                          f'内核默认路由出口为 {route_dev}')

    # 优先级 4：非 LAN 物理口排除法
    if candidates:
        pick = candidates[0]
        return result(pick, 'non_lan_physical',
                      f'排除 LAN 桥后选中的物理接口: {pick}')

    # 单网卡防锁死红线：没有独立 WAN 口就返回空，绝不返回 LAN 桥或虚造 pppoe-wan
    return result('', 'none', '未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内）')


def sync_wan_if_in_config(config, detected=None, force_auto=False):
    """按探测结果同步 config['wan_if']，返回 (changed, new_wan_if, note)。"""
    if not isinstance(config, dict):
        return False, '', ''
    mode = str(config.get('wan_if_mode') or 'auto').strip()
    old_wan = str(config.get('wan_if') or '')
    if mode == 'manual' and not force_auto:
        return False, old_wan, 'wan_if_mode=manual，保留当前 WAN 接口'
    if detected is None:
        detected = detect_wan_interface(
            lan_if=str(config.get('lan_if') or 'br-lan'))
    new_wan = str((detected or {}).get('wan_if') or '')
    if new_wan and new_wan != old_wan:
        config['wan_if'] = new_wan
        return True, new_wan, f'WAN 接口已自动同步为 {new_wan}'
    return False, old_wan, 'WAN 接口无需同步'
