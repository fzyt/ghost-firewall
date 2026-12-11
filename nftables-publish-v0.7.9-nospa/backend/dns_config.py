#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""路由器 DNS 综合配置管理（写 `/etc/config/dhcp` + 轻量 DNS 解析探测）。

职责边界
--------
本模块把「路由器自身的 DNS 配置」与 `backend/app.py` 解耦，避免继续往
16000 行的主文件里堆逻辑，同时完整复用 `dhcp_hosts.py` 的安全写盘骨架：

  flock 互斥写锁 → 写前文件级备份 → UCI 写入 → commit → 语法校验
  → （失败时清 delta + 备份还原）→ 成功时重载 dnsmasq。

涵盖 4 项能力：
1. **上游 DNS**（`dhcp.@dnsmasq[0]` 的 `noresolv` + `list server`）
   - `wan` 模式：`noresolv='0'`，清除普通上游，恢复跟随 WAN/运营商自动下发的 DNS；
   - `custom` 模式：`noresolv='1'`，写入自定义上游 `list server`；
   - **绝不误删用户手写的域名条件转发**（以 `/` 开头的 `list server`，如 `/corp.lan/10.0.0.1`）。
2. **本地域名解析**（`dhcp.@dnsmasq[0]` 的 `list address`）
   - 展示面板自动维护的证书基础域名解析（`nftweb_local_domain`，只读）；
   - 增删本面板托管的自定义本地解析（`list nftweb_custom_domains` 标记）；
   - **绝不误删/覆盖用户手工在 UCI 里写的 `list address`**。
3. **DHCP 下发 DNS（Option 6）**（`dhcp.lan` 的 `list dhcp_option`）
   - 读写 `6,<ip1>[,<ip2>...]`；留空则移除 Option 6，恢复默认下发路由器自身；
   - **保留 `dhcp.lan` 下其他非 Option 6 的 `dhcp_option`**（如 `3,<gateway>`）。
4. **轻量 DNS 解析测试**（纯 Python 标准库 UDP DNS 查询，无外部命令调用，零注入风险）。
"""
import ipaddress
import os
import re
import socket
import struct
import time

import dhcp_hosts


# ── 标记与常量 ────────────────────────────────────────────────
# 标记「由本面板托管的自定义本地解析域名」（dnsmasq 忽略未知 option，实测安全）
CUSTOM_DOMAINS_OPTION = 'nftweb_custom_domains'

# OpenWrt WAN 自动获取的 resolv 文件候选路径（按优先级）
WAN_RESOLV_CANDIDATES = (
    '/tmp/resolv.conf.d/resolv.conf.auto',
    '/tmp/resolv.conf.auto',
    '/etc/resolv.conf',
)

# 常用上游 DNS 预设（供前端一键填入）
UPSTREAM_PRESETS = [
    {'id': 'ali', 'name': '阿里 DNS', 'servers': ['223.5.5.5', '223.6.6.6']},
    {'id': 'dnspod', 'name': '腾讯 DNSPod', 'servers': ['119.29.29.29', '119.28.28.28']},
    {'id': '114', 'name': '114 DNS', 'servers': ['114.114.114.114', '114.114.115.115']},
    {'id': 'cf', 'name': 'Cloudflare', 'servers': ['1.1.1.1', '1.0.0.1']},
    {'id': 'google', 'name': 'Google DNS', 'servers': ['8.8.8.8', '8.8.4.4']},
]

MAX_UPSTREAM_SERVERS = 8
MAX_DHCP_DNS_SERVERS = 4
DNS_TEST_TIMEOUT = 3.0

_DOMAIN_LABEL_RE = re.compile(r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?$')


# ── 校验工具 ──────────────────────────────────────────────────

def _validate_ip_any(ip_str):
    """校验 IPv4 或 IPv6 地址。返回 (ok, 规范化地址或错误说明)。"""
    s = (ip_str or '').strip()
    if not s:
        return False, 'IP 地址不能为空'
    if any(c in s for c in ('/', ' ', '\t', '\r', '\n', ';', "'", '"')):
        return False, 'IP 地址包含非法字符'
    try:
        obj = ipaddress.ip_address(s)
        return True, str(obj)
    except ValueError:
        return False, 'IP 地址格式不对: %s' % s


def _validate_ipv4(ip_str):
    """校验纯 IPv4 地址。返回 (ok, 规范化地址或错误说明)。"""
    s = (ip_str or '').strip()
    if not s:
        return False, 'IPv4 地址不能为空'
    try:
        obj = ipaddress.ip_address(s)
    except ValueError:
        return False, 'IPv4 地址格式不对: %s' % s
    if obj.version != 4:
        return False, '只支持 IPv4 地址: %s' % s
    return True, str(obj)


def validate_upstream_server(entry):
    """校验上游 DNS 服务器项：允许 `IPv4`、`IPv6`、`IPv4#port`、`IPv6#port`。

    返回 (ok, 规范化字符串或错误说明)。
    """
    raw = (entry or '').strip()
    if not raw:
        return False, 'DNS 服务器地址不能为空'
    # 严禁以 / 开头（那是 dnsmasq 的域名条件转发语法）或包含空白/控制字符
    if raw.startswith('/') or any(c in raw for c in (' ', '\t', '\r', '\n', ';', "'", '"', '/')):
        return False, 'DNS 服务器地址包含非法字符: %s' % raw

    host_part = raw
    port_part = None
    if '#' in raw:
        parts = raw.split('#')
        if len(parts) != 2:
            return False, '端口格式不对（应为 IP#端口）: %s' % raw
        host_part, port_str = parts[0].strip(), parts[1].strip()
        if not port_str.isdigit():
            return False, '端口号必须是数字: %s' % raw
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            return False, '端口号超出范围（1~65535）: %s' % raw
        port_part = port_num

    ok, norm_ip = _validate_ip_any(host_part)
    if not ok:
        return False, norm_ip

    if port_part is not None:
        return True, '%s#%d' % (norm_ip, port_part)
    return True, norm_ip


def validate_domain(domain):
    """校验域名（用于本地解析与解析测试）。返回 (ok, 规范化域名或错误说明)。"""
    d = (domain or '').strip().lower().rstrip('.')
    if not d:
        return False, '域名不能为空'
    if len(d) > 253:
        return False, '域名太长（最多 253 个字符）'
    if any(c in d for c in ('/', ' ', '\t', '\r', '\n', ';', "'", '"')):
        return False, '域名包含非法字符'
    labels = d.split('.')
    if len(labels) < 2:
        return False, '请输入完整域名（至少包含一级点分隔，如 nas.lan）'
    for lbl in labels:
        if not lbl or len(lbl) > 63 or not _DOMAIN_LABEL_RE.match(lbl):
            return False, '无效域名格式: %s' % d
    return True, d


def _parse_address_entry(entry):
    """解析 `/domain/ip` 格式的 dnsmasq address 条目，返回 (domain, ip)。"""
    e = (entry or '').strip()
    if not e.startswith('/'):
        return '', ''
    parts = e.split('/')
    if len(parts) < 3:
        return '', ''
    return parts[1].strip().lower(), parts[2].strip()


def _is_conditional_server(entry):
    """判断 list server 条目是否为域名条件转发（如 `/corp.lan/10.0.0.1`）。"""
    return (entry or '').strip().startswith('/')


# ── 只读采集 ──────────────────────────────────────────────────

def read_wan_resolv_servers(candidates=None):
    """读取 OpenWrt 当前 WAN 自动获取的 nameserver 列表（只读）。"""
    paths = candidates if candidates is not None else WAN_RESOLV_CANDIDATES
    for path in paths:
        if not path or not os.path.isfile(path):
            continue
        servers = []
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    s = line.strip()
                    if not s or s.startswith('#'):
                        continue
                    parts = s.split()
                    if len(parts) >= 2 and parts[0].lower() == 'nameserver':
                        ip = parts[1].strip()
                        if ip not in servers:
                            servers.append(ip)
        except OSError:
            continue
        if servers:
            return {'source': path, 'servers': servers}
    return {'source': '', 'servers': []}


def _uci_get_option(section, key):
    """读单个 UCI option 值（不存在返回空串）。"""
    rc, out = dhcp_hosts._run_uci(['get', 'dhcp.%s.%s' % (section, key)])
    if rc != 0:
        return ''
    return out.strip()


def _parse_dhcp_option6(options):
    """从 `list dhcp_option` 里解析 Option 6（DNS 下发）的 IP 列表。"""
    servers = []
    other_count = 0
    for opt in options:
        s = (opt or '').strip()
        if not s:
            continue
        parts = [p.strip() for p in s.split(',')]
        if parts and parts[0] == '6':
            for p in parts[1:]:
                if p and p not in servers:
                    servers.append(p)
        else:
            other_count += 1
    return servers, other_count


def get_dns_config():
    """读取路由器当前完整 DNS 配置总览（只读，不修改任何文件）。"""
    wan_info = read_wan_resolv_servers()
    result = {
        'uci_available': dhcp_hosts._uci_available(),
        'upstream': {
            'mode': 'wan',
            'servers': [],
            'conditional_servers': [],
            'wan_servers': wan_info['servers'],
            'wan_source': wan_info['source'],
        },
        'local_domains': {
            'auto': None,
            'custom': [],
        },
        'dhcp_dns': {
            'servers': [],
            'other_options_count': 0,
            'lan_section_exists': False,
        },
        'presets': UPSTREAM_PRESETS,
    }

    if not result['uci_available']:
        return result

    try:
        section = dhcp_hosts._dnsmasq_section()
    except dhcp_hosts.DhcpWriteError:
        return result

    # 1. 上游 DNS
    noresolv = _uci_get_option(section, 'noresolv')
    raw_servers = dhcp_hosts._uci_list(section, 'server')
    plain_servers = []
    cond_servers = []
    for s in raw_servers:
        if _is_conditional_server(s):
            cond_servers.append(s)
        else:
            plain_servers.append(s)

    mode = 'custom' if (noresolv == '1' and len(plain_servers) > 0) else 'wan'
    result['upstream']['mode'] = mode
    result['upstream']['servers'] = plain_servers
    result['upstream']['conditional_servers'] = cond_servers

    # 2. 本地解析
    auto_marker = ''
    for v in dhcp_hosts._uci_list(section, dhcp_hosts.LOCAL_DOMAIN_OPTION):
        auto_marker = v.strip().lower()
        break
    managed_custom = set(
        v.strip().lower()
        for v in dhcp_hosts._uci_list(section, CUSTOM_DOMAINS_OPTION)
        if v.strip()
    )
    addresses = dhcp_hosts._uci_list(section, 'address')
    for entry in addresses:
        dom, ip = _parse_address_entry(entry)
        if not dom:
            continue
        if auto_marker and dom == auto_marker:
            result['local_domains']['auto'] = {
                'domain': dom,
                'ip': ip,
                'entry': entry,
            }
        else:
            result['local_domains']['custom'].append({
                'domain': dom,
                'ip': ip,
                'entry': entry,
                'managed': dom in managed_custom,
            })

    # 3. DHCP Option 6（dhcp.lan）
    lan_type = dhcp_hosts._section_type('lan')
    if lan_type == 'dhcp':
        result['dhcp_dns']['lan_section_exists'] = True
        opts = dhcp_hosts._uci_list('lan', 'dhcp_option')
        opt6_servers, other_cnt = _parse_dhcp_option6(opts)
        result['dhcp_dns']['servers'] = opt6_servers
        result['dhcp_dns']['other_options_count'] = other_cnt

    return result


# ── 写操作（统一走 dhcp_hosts 的写锁 + 备份 + 校验 + 回滚）────────

def _commit_and_verify(backup):
    """提交 dhcp 变更并校验语法，失败时清理 delta 并回滚备份。"""
    try:
        rc, out = dhcp_hosts._run_uci(['commit', 'dhcp'])
        if rc != 0:
            raise dhcp_hosts.DhcpWriteError('uci commit 失败: %s' % out.strip())
        ok, detail = dhcp_hosts._check_syntax()
        if not ok:
            raise dhcp_hosts.DhcpWriteError('改完的配置解析不了: %s' % detail)
    except dhcp_hosts.DhcpWriteError as e:
        pending_ok, pend_detail = dhcp_hosts._discard_pending()
        rolled = dhcp_hosts._restore(backup)
        if not rolled:
            raise dhcp_hosts.DhcpWriteError(
                '%s；**且回滚失败**，请手工从 %s 恢复' % (e, backup),
                rolled_back=False,
            )
        if not pending_ok:
            raise dhcp_hosts.DhcpWriteError(
                '%s（文件已回滚，但 uci 的未提交变更未能清除：%s）' % (e, pend_detail),
                rolled_back=False,
            )
        raise dhcp_hosts.DhcpWriteError('%s（已回滚）' % e, rolled_back=True)


def set_upstream_dns(mode, servers=None):
    """配置路由器上游 DNS（写 `dhcp.@dnsmasq[0]` 的 `noresolv` + `list server`）。

    参数：
      mode    : 'wan'（跟随 WAN/运营商）或 'custom'（使用自定义上游）
      servers : 上游 DNS 列表（custom 模式必填，wan 模式忽略）

    保护：
      - 保留用户已有的域名条件转发（以 `/` 开头的 `list server`）；
      - custom 模式至少要求 1 个合法上游（防 `noresolv=1` 且无上游导致整机断解析）；
      - 备份 → 写 → commit → 语法校验 → 失败回滚 → 重载 dnsmasq。
    """
    if not dhcp_hosts._uci_available():
        raise dhcp_hosts.DhcpWriteError('设备上没有 uci 命令，无法修改 DNS 配置')

    mode = str(mode or '').strip().lower()
    if mode not in ('wan', 'custom'):
        raise dhcp_hosts.DhcpWriteError('上游模式只允许 wan 或 custom')

    clean_servers = []
    if mode == 'custom':
        raw_list = servers if isinstance(servers, list) else []
        if isinstance(servers, str):
            raw_list = [x.strip() for x in servers.split(',') if x.strip()]
        for item in raw_list:
            ok, val = validate_upstream_server(item)
            if not ok:
                raise dhcp_hosts.DhcpWriteError(val)
            if val not in clean_servers:
                clean_servers.append(val)
        if not clean_servers:
            raise dhcp_hosts.DhcpWriteError('自定义上游模式至少需要填写 1 个有效的 DNS 服务器')
        if len(clean_servers) > MAX_UPSTREAM_SERVERS:
            raise dhcp_hosts.DhcpWriteError(
                '上游 DNS 数量不能超过 %d 个' % MAX_UPSTREAM_SERVERS
            )

    with dhcp_hosts._write_lock():
        section = dhcp_hosts._dnsmasq_section()
        current_servers = dhcp_hosts._uci_list(section, 'server')
        # 只删普通的非条件转发 server，保留用户的 /domain/ip 条件转发
        plain_current = [s for s in current_servers if not _is_conditional_server(s)]

        backup = dhcp_hosts._make_backup('dns-upstream')
        try:
            for s in plain_current:
                dhcp_hosts._run_uci(['del_list', 'dhcp.%s.server=%s' % (section, s)])

            if mode == 'custom':
                rc, out = dhcp_hosts._run_uci(['set', 'dhcp.%s.noresolv=1' % section])
                if rc != 0:
                    raise dhcp_hosts.DhcpWriteError('设置 noresolv 失败: %s' % out.strip())
                for s in clean_servers:
                    rc, out = dhcp_hosts._run_uci(
                        ['add_list', 'dhcp.%s.server=%s' % (section, s)]
                    )
                    if rc != 0:
                        raise dhcp_hosts.DhcpWriteError('写入上游 DNS 失败: %s' % out.strip())
            else:
                rc, out = dhcp_hosts._run_uci(['set', 'dhcp.%s.noresolv=0' % section])
                if rc != 0:
                    raise dhcp_hosts.DhcpWriteError('恢复 noresolv 失败: %s' % out.strip())
        except dhcp_hosts.DhcpWriteError as e:
            pending_ok, pend_detail = dhcp_hosts._discard_pending()
            rolled = dhcp_hosts._restore(backup)
            if not rolled:
                raise dhcp_hosts.DhcpWriteError(
                    '%s；**且回滚失败**，请手工从 %s 恢复' % (e, backup),
                    rolled_back=False,
                )
            if not pending_ok:
                raise dhcp_hosts.DhcpWriteError(
                    '%s（文件已回滚，但 uci 未提交变更未能清除：%s）' % (e, pend_detail),
                    rolled_back=False,
                )
            raise dhcp_hosts.DhcpWriteError('%s（已回滚）' % e, rolled_back=True)

        _commit_and_verify(backup)
        reload_result = dhcp_hosts.reload_dnsmasq()

    return {
        'mode': mode,
        'servers': clean_servers,
        'reload': reload_result,
    }


def add_custom_local_domain(domain, ip):
    """新增或更新一条本面板托管的自定义本地解析（`/domain/ip`）。

    保护：
      - 禁止覆盖证书自动维护的基础域名（`nftweb_local_domain`）；
      - 禁止覆盖非本面板托管的手工 UCI 条目；
      - 全程写锁 + 备份 + 校验 + 回滚 + 重载。
    """
    if not dhcp_hosts._uci_available():
        raise dhcp_hosts.DhcpWriteError('设备上没有 uci 命令，无法修改本地解析')

    ok, norm_domain = validate_domain(domain)
    if not ok:
        raise dhcp_hosts.DhcpWriteError(norm_domain)
    ok, norm_ip = _validate_ip_any(ip)
    if not ok:
        raise dhcp_hosts.DhcpWriteError(norm_ip)

    with dhcp_hosts._write_lock():
        section = dhcp_hosts._dnsmasq_section()

        auto_marker = ''
        for v in dhcp_hosts._uci_list(section, dhcp_hosts.LOCAL_DOMAIN_OPTION):
            auto_marker = v.strip().lower()
            break
        if auto_marker and norm_domain == auto_marker:
            raise dhcp_hosts.DhcpWriteError(
                '域名「%s」由反代证书自动维护，请勿在此重复添加' % norm_domain
            )

        managed = set(
            v.strip().lower()
            for v in dhcp_hosts._uci_list(section, CUSTOM_DOMAINS_OPTION)
            if v.strip()
        )
        current_addrs = dhcp_hosts._uci_list(section, 'address')
        existing_for_domain = [
            e for e in current_addrs if dhcp_hosts._address_domain(e) == norm_domain
        ]
        if existing_for_domain and norm_domain not in managed:
            raise dhcp_hosts.DhcpWriteError(
                '域名「%s」已在 /etc/config/dhcp 中手工配置，为防误覆盖已拒绝修改'
                % norm_domain
            )

        want_entry = '/%s/%s' % (norm_domain, norm_ip)
        backup = dhcp_hosts._make_backup('dns-local-add')
        try:
            for e in existing_for_domain:
                dhcp_hosts._run_uci(['del_list', 'dhcp.%s.address=%s' % (section, e)])
            rc, out = dhcp_hosts._run_uci(
                ['add_list', 'dhcp.%s.address=%s' % (section, want_entry)]
            )
            if rc != 0:
                raise dhcp_hosts.DhcpWriteError('写入本地解析失败: %s' % out.strip())
            if norm_domain not in managed:
                rc, out = dhcp_hosts._run_uci(
                    ['add_list', 'dhcp.%s.%s=%s' % (section, CUSTOM_DOMAINS_OPTION, norm_domain)]
                )
                if rc != 0:
                    raise dhcp_hosts.DhcpWriteError('写入托管标记失败: %s' % out.strip())
        except dhcp_hosts.DhcpWriteError as e:
            pending_ok, pend_detail = dhcp_hosts._discard_pending()
            rolled = dhcp_hosts._restore(backup)
            if not rolled:
                raise dhcp_hosts.DhcpWriteError(
                    '%s；**且回滚失败**，请手工从 %s 恢复' % (e, backup),
                    rolled_back=False,
                )
            if not pending_ok:
                raise dhcp_hosts.DhcpWriteError(
                    '%s（文件已回滚，但 uci 未提交变更未能清除：%s）' % (e, pend_detail),
                    rolled_back=False,
                )
            raise dhcp_hosts.DhcpWriteError('%s（已回滚）' % e, rolled_back=True)

        _commit_and_verify(backup)
        reload_result = dhcp_hosts.reload_dnsmasq()

    return {
        'domain': norm_domain,
        'ip': norm_ip,
        'entry': want_entry,
        'reload': reload_result,
    }


def delete_custom_local_domain(domain):
    """删除一条本面板托管的自定义本地解析。

    保护：
      - 只能删 `nftweb_custom_domains` 里登记的托管条目；
      - 禁止删证书自动维护条目和用户手工条目。
    """
    if not dhcp_hosts._uci_available():
        raise dhcp_hosts.DhcpWriteError('设备上没有 uci 命令，无法修改本地解析')

    ok, norm_domain = validate_domain(domain)
    if not ok:
        raise dhcp_hosts.DhcpWriteError(norm_domain)

    with dhcp_hosts._write_lock():
        section = dhcp_hosts._dnsmasq_section()

        auto_marker = ''
        for v in dhcp_hosts._uci_list(section, dhcp_hosts.LOCAL_DOMAIN_OPTION):
            auto_marker = v.strip().lower()
            break
        if auto_marker and norm_domain == auto_marker:
            raise dhcp_hosts.DhcpWriteError(
                '域名「%s」由反代证书自动维护，不能在此删除' % norm_domain
            )

        managed_list = [
            v.strip().lower()
            for v in dhcp_hosts._uci_list(section, CUSTOM_DOMAINS_OPTION)
            if v.strip()
        ]
        if norm_domain not in managed_list:
            raise dhcp_hosts.DhcpWriteError(
                '域名「%s」不是本面板托管的自定义解析，拒绝删除' % norm_domain
            )

        current_addrs = dhcp_hosts._uci_list(section, 'address')
        to_remove = [
            e for e in current_addrs if dhcp_hosts._address_domain(e) == norm_domain
        ]

        backup = dhcp_hosts._make_backup('dns-local-del')
        try:
            for e in to_remove:
                dhcp_hosts._run_uci(['del_list', 'dhcp.%s.address=%s' % (section, e)])
            dhcp_hosts._run_uci(
                ['del_list', 'dhcp.%s.%s=%s' % (section, CUSTOM_DOMAINS_OPTION, norm_domain)]
            )
        except dhcp_hosts.DhcpWriteError as e:
            pending_ok, pend_detail = dhcp_hosts._discard_pending()
            rolled = dhcp_hosts._restore(backup)
            if not rolled:
                raise dhcp_hosts.DhcpWriteError(
                    '%s；**且回滚失败**，请手工从 %s 恢复' % (e, backup),
                    rolled_back=False,
                )
            if not pending_ok:
                raise dhcp_hosts.DhcpWriteError(
                    '%s（文件已回滚，但 uci 未提交变更未能清除：%s）' % (e, pend_detail),
                    rolled_back=False,
                )
            raise dhcp_hosts.DhcpWriteError('%s（已回滚）' % e, rolled_back=True)

        _commit_and_verify(backup)
        reload_result = dhcp_hosts.reload_dnsmasq()

    return {
        'domain': norm_domain,
        'reload': reload_result,
    }


def set_dhcp_dns(servers):
    """设置 LAN DHCP 下发给客户端的 DNS 服务器（Option 6）。

    servers 为空列表 ⇒ 移除 Option 6，恢复默认下发路由器自身。
    保护：保留 `dhcp.lan` 下所有其他非 Option 6 的 `dhcp_option`。
    """
    if not dhcp_hosts._uci_available():
        raise dhcp_hosts.DhcpWriteError('设备上没有 uci 命令，无法修改 DHCP DNS')

    raw_list = servers if isinstance(servers, list) else []
    if isinstance(servers, str):
        raw_list = [x.strip() for x in servers.split(',') if x.strip()]

    clean_servers = []
    for item in raw_list:
        ok, norm_ip = _validate_ipv4(item)
        if not ok:
            raise dhcp_hosts.DhcpWriteError(norm_ip)
        if norm_ip not in clean_servers:
            clean_servers.append(norm_ip)

    if len(clean_servers) > MAX_DHCP_DNS_SERVERS:
        raise dhcp_hosts.DhcpWriteError(
            'DHCP 下发 DNS 最多允许 %d 个 IPv4 地址' % MAX_DHCP_DNS_SERVERS
        )

    with dhcp_hosts._write_lock():
        lan_type = dhcp_hosts._section_type('lan')
        if lan_type != 'dhcp':
            raise dhcp_hosts.DhcpWriteError(
                '配置中找不到 dhcp.lan 段（当前类型：%s），无法设置 Option 6' % (lan_type or '无')
            )

        current_opts = dhcp_hosts._uci_list('lan', 'dhcp_option')
        opt6_existing = [
            o for o in current_opts
            if o.strip() and o.strip().split(',', 1)[0].strip() == '6'
        ]

        backup = dhcp_hosts._make_backup('dns-dhcp-opt6')
        try:
            for o in opt6_existing:
                dhcp_hosts._run_uci(['del_list', 'dhcp.lan.dhcp_option=%s' % o])
            if clean_servers:
                val = '6,' + ','.join(clean_servers)
                rc, out = dhcp_hosts._run_uci(
                    ['add_list', 'dhcp.lan.dhcp_option=%s' % val]
                )
                if rc != 0:
                    raise dhcp_hosts.DhcpWriteError('写入 DHCP Option 6 失败: %s' % out.strip())
        except dhcp_hosts.DhcpWriteError as e:
            pending_ok, pend_detail = dhcp_hosts._discard_pending()
            rolled = dhcp_hosts._restore(backup)
            if not rolled:
                raise dhcp_hosts.DhcpWriteError(
                    '%s；**且回滚失败**，请手工从 %s 恢复' % (e, backup),
                    rolled_back=False,
                )
            if not pending_ok:
                raise dhcp_hosts.DhcpWriteError(
                    '%s（文件已回滚，但 uci 未提交变更未能清除：%s）' % (e, pend_detail),
                    rolled_back=False,
                )
            raise dhcp_hosts.DhcpWriteError('%s（已回滚）' % e, rolled_back=True)

        _commit_and_verify(backup)
        reload_result = dhcp_hosts.reload_dnsmasq()

    return {
        'servers': clean_servers,
        'reload': reload_result,
    }


# ── 轻量 UDP DNS 解析探测（纯标准库，零子进程）────────────────

def _build_dns_query(domain, txid=0x1234, qtype=1):
    """构造最小标准 UDP DNS 查询报文（RD=1, QTYPE=A(1) 或 AAAA(28)）。"""
    header = struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0)
    qname = b''.join(
        bytes([len(lbl)]) + lbl.encode('ascii')
        for lbl in domain.split('.')
    ) + b'\x00'
    question = qname + struct.pack('!HH', qtype, 1)  # QCLASS=IN(1)
    return header + question


def _skip_dns_name(buf, offset):
    """跳过 DNS 报文里的域名（支持压缩指针），返回新偏移量。"""
    length = len(buf)
    jumped = 0
    while offset < length:
        b = buf[offset]
        if b == 0:
            return offset + 1
        if (b & 0xC0) == 0xC0:
            if offset + 2 > length:
                return length
            return offset + 2
        offset += 1 + b
        jumped += 1
        if jumped > 128:
            return length
    return length


def _parse_dns_answers(buf, expected_txid):
    """从 DNS 响应报文中提取 A / AAAA 记录与 RCODE。"""
    if len(buf) < 12:
        return None, []
    txid, flags, qdcount, ancount, _, _ = struct.unpack('!HHHHHH', buf[:12])
    if txid != expected_txid:
        return None, []
    rcode = flags & 0x0F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(buf, offset)
        offset += 4
        if offset > len(buf):
            return rcode, []

    answers = []
    for _ in range(ancount):
        offset = _skip_dns_name(buf, offset)
        if offset + 10 > len(buf):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack('!HHIH', buf[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(buf):
            break
        rdata = buf[offset:offset + rdlength]
        offset += rdlength
        if rclass == 1 and rtype == 1 and rdlength == 4:
            answers.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rclass == 1 and rtype == 28 and rdlength == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return rcode, answers


_RCODE_NAMES = {
    0: 'NOERROR',
    1: 'FORMERR',
    2: 'SERVFAIL',
    3: 'NXDOMAIN',
    4: 'NOTIMP',
    5: 'REFUSED',
}


def test_dns_resolution(domain='www.baidu.com', server=''):
    """对指定（或本机 127.0.0.1:53）DNS 服务器发起一次真实的 A 记录查询。

    返回 {'ok', 'domain', 'server', 'answers', 'rcode', 'latency_ms', 'error'}。
    """
    ok, norm_domain = validate_domain(domain)
    if not ok:
        return {
            'ok': False,
            'domain': str(domain or ''),
            'server': str(server or ''),
            'answers': [],
            'rcode': '',
            'latency_ms': 0,
            'error': norm_domain,
        }

    target_host = '127.0.0.1'
    target_port = 53
    server_str = str(server or '').strip()
    if server_str:
        ok, norm_srv = validate_upstream_server(server_str)
        if not ok:
            return {
                'ok': False,
                'domain': norm_domain,
                'server': server_str,
                'answers': [],
                'rcode': '',
                'latency_ms': 0,
                'error': norm_srv,
            }
        if '#' in norm_srv:
            target_host, p = norm_srv.split('#', 1)
            target_port = int(p)
        else:
            target_host = norm_srv

    family = socket.AF_INET6 if ':' in target_host else socket.AF_INET
    txid = int(time.monotonic() * 1000) & 0xFFFF
    pkt = _build_dns_query(norm_domain, txid=txid, qtype=1)
    server_label = '%s:%d' % (target_host, target_port)

    t0 = time.monotonic()
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(DNS_TEST_TIMEOUT)
        sock.sendto(pkt, (target_host, target_port))
        resp, _ = sock.recvfrom(4096)
        latency_ms = int((time.monotonic() - t0) * 1000)
    except socket.timeout:
        return {
            'ok': False,
            'domain': norm_domain,
            'server': server_label,
            'answers': [],
            'rcode': '',
            'latency_ms': int((time.monotonic() - t0) * 1000),
            'error': '查询超时（%g 秒内未收到响应）' % DNS_TEST_TIMEOUT,
        }
    except OSError as e:
        return {
            'ok': False,
            'domain': norm_domain,
            'server': server_label,
            'answers': [],
            'rcode': '',
            'latency_ms': int((time.monotonic() - t0) * 1000),
            'error': '网络错误: %s' % e,
        }
    finally:
        sock.close()

    rcode, answers = _parse_dns_answers(resp, txid)
    if rcode is None:
        return {
            'ok': False,
            'domain': norm_domain,
            'server': server_label,
            'answers': [],
            'rcode': '',
            'latency_ms': latency_ms,
            'error': '收到无效的 DNS 响应报文',
        }

    rcode_name = _RCODE_NAMES.get(rcode, 'RCODE_%d' % rcode)
    if rcode != 0:
        return {
            'ok': False,
            'domain': norm_domain,
            'server': server_label,
            'answers': answers,
            'rcode': rcode_name,
            'latency_ms': latency_ms,
            'error': 'DNS 返回 %s' % rcode_name,
        }

    return {
        'ok': True,
        'domain': norm_domain,
        'server': server_label,
        'answers': answers,
        'rcode': rcode_name,
        'latency_ms': latency_ms,
        'error': '',
    }
