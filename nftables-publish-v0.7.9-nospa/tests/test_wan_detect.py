#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WAN 接口 4 级确定性判定 + PPPoE/LAN 成员自动联动回归测试。

运行:  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 tests/test_wan_detect.py
"""
import importlib.util as ilu
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, 'backend')
SETUP = os.path.join(ROOT, 'setup', 'setup.sh')
sys.path.insert(0, os.path.abspath(BACKEND))

import wan_detect  # noqa: E402

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    print(('  [PASS] ' if ok else '  [FAIL] ') + name + (f'  -- {detail}' if detail else ''))


def sec(title):
    print(f'\n=== {title} ===')


def write(path, text):
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)


ROUTE_HEADER = ('Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask'
                '\tMTU\tWindow\tIRTT\n')


def route_line(iface, dest='00000000'):
    return (f'{iface}\t{dest}\t00000000\t0003\t0\t0\t0\t00000000'
            '\t0\t0\t0\n')


NETWORK_DHCP = """config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'eth0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.100.1'
\toption netmask '255.255.255.0'

config interface 'wan'
\toption device 'eth1'
\toption proto 'dhcp'
"""

NETWORK_PPPOE = NETWORK_DHCP.replace(
    "\toption device 'eth1'\n\toption proto 'dhcp'",
    "\toption device 'eth1'\n\toption proto 'pppoe'\n"
    "\toption username 'broadband'\n\toption password 'secret'")

NETWORK_LAN_ONLY = """config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'eth0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.100.1'
\toption netmask '255.255.255.0'
"""

NETWORK_STATIC_IFNAME = """config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.100.1'
\toption netmask '255.255.255.0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'eth0'

config interface 'wan'
\toption ifname 'eth2'
\toption proto 'static'
"""


def add_iface(sysfs, name, carrier=None, operstate=None, brif=None,
              master_target=None):
    d = os.path.join(sysfs, name)
    os.makedirs(d, exist_ok=True)
    if carrier is not None:
        write(os.path.join(d, 'carrier'), str(carrier) + '\n')
    if operstate is not None:
        write(os.path.join(d, 'operstate'), str(operstate) + '\n')
    if brif:
        for m in brif:
            os.makedirs(os.path.join(d, 'brif', m), exist_ok=True)
    if master_target:
        os.symlink(master_target, os.path.join(d, 'master'))
    return d


def make_env(tmp, network_text, ifaces, route_text=None):
    netconf = os.path.join(tmp, 'network')
    write(netconf, network_text)
    sysfs = os.path.join(tmp, 'sys', 'class', 'net')
    os.makedirs(sysfs, exist_ok=True)
    for spec in ifaces:
        if isinstance(spec, str):
            add_iface(sysfs, spec)
        else:
            add_iface(sysfs, **spec)
    route = os.path.join(tmp, 'route')
    write(route, route_text if route_text is not None else ROUTE_HEADER)
    return netconf, sysfs, route


def detect(tmp, network_text, ifaces, route_text=None, lan_if='br-lan'):
    netconf, sysfs, route = make_env(tmp, network_text, ifaces, route_text)
    return wan_detect.detect_wan_interface(
        lan_if=lan_if, network_conf_path=netconf,
        sys_net_dir=sysfs, proc_route_path=route)


STD_IFACES = [
    dict(name='lo', carrier=1, operstate='unknown'),
    dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
    dict(name='eth0', carrier=1, operstate='up'),
    dict(name='eth1', carrier=1, operstate='up'),
    dict(name='eth2', carrier=1, operstate='up'),
]

# =====================================================================
sec('1. 优先级 1：PPPoE 显式开启')
with tempfile.TemporaryDirectory() as td:
    det = detect(td, NETWORK_PPPOE, STD_IFACES, ROUTE_HEADER + route_line('br-lan'))
    check('UCI wan.proto=pppoe -> pppoe-wan / pppoe_uci / is_pppoe',
          det['wan_if'] == 'pppoe-wan' and det['source'] == 'pppoe_uci'
          and det['is_pppoe'] is True, str(det))
    check('PPPoE 判定仍返回 lan_members 与 candidates',
          det['lan_members'] == ['eth0'] and 'eth0' not in det['candidates'],
          str(det))

with tempfile.TemporaryDirectory() as td:
    ifaces = list(STD_IFACES) + [dict(name='pppoe-wan', carrier=1, operstate='up')]
    det = detect(td, NETWORK_DHCP, ifaces, ROUTE_HEADER + route_line('br-lan'))
    check('UCI 为 dhcp 但 sysfs 存在 pppoe-wan -> pppoe_iface',
          det['wan_if'] == 'pppoe-wan' and det['source'] == 'pppoe_iface'
          and det['is_pppoe'] is True, str(det))

# =====================================================================
sec('2. 优先级 2：UCI 显式非 PPPoE WAN')
with tempfile.TemporaryDirectory() as td:
    det = detect(td, NETWORK_DHCP, STD_IFACES, ROUTE_HEADER + route_line('br-lan'))
    check('UCI wan proto=dhcp device=eth1 -> eth1 / uci_wan',
          det['wan_if'] == 'eth1' and det['source'] == 'uci_wan'
          and det['is_pppoe'] is False, str(det))

with tempfile.TemporaryDirectory() as td:
    det = detect(td, NETWORK_STATIC_IFNAME, STD_IFACES,
                 ROUTE_HEADER + route_line('br-lan'))
    check('老版 UCI wan ifname=eth2 也能取到',
          det['wan_if'] == 'eth2' and det['source'] == 'uci_wan', str(det))

with tempfile.TemporaryDirectory() as td:
    net = NETWORK_DHCP.replace("option device 'eth1'", "option device 'br-lan'")
    det = detect(td, net, STD_IFACES, ROUTE_HEADER + route_line('br-lan'))
    check('UCI wan device 指向 br-lan 必须拒绝，不得返回 LAN 桥',
          det['wan_if'] not in ('br-lan', 'pppoe-wan')
          and det['source'] != 'uci_wan', str(det))

with tempfile.TemporaryDirectory() as td:
    net = NETWORK_DHCP.replace("option device 'eth1'", "option device 'eth0'")
    det = detect(td, net, STD_IFACES, ROUTE_HEADER + route_line('br-lan'))
    check('UCI wan device 指向 LAN 桥成员 eth0 必须拒绝',
          det['wan_if'] != 'eth0' and det['source'] != 'uci_wan', str(det))

# =====================================================================
sec('3. 优先级 3：内核默认路由出口')
with tempfile.TemporaryDirectory() as td:
    route = (ROUTE_HEADER + route_line('br-lan')
             + route_line('wg0') + route_line('eth1'))
    det = detect(td, NETWORK_LAN_ONLY, STD_IFACES, route)
    check('默认路由跳过 br-lan/wg0 取 eth1 -> default_route',
          det['wan_if'] == 'eth1' and det['source'] == 'default_route'
          and det['is_pppoe'] is False, str(det))

with tempfile.TemporaryDirectory() as td:
    route = ROUTE_HEADER + route_line('eth0')
    det = detect(td, NETWORK_LAN_ONLY, STD_IFACES, route)
    check('默认路由是 LAN 成员 eth0 时必须跳过',
          det['source'] != 'default_route' and det['wan_if'] != 'eth0', str(det))

# =====================================================================
sec('4. 优先级 4：非 LAN 物理口排除与排序')
with tempfile.TemporaryDirectory() as td:
    ifaces = [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth1', carrier=0, operstate='down'),
        dict(name='eth2', carrier=1, operstate='up'),
        dict(name='eth3', carrier=1, operstate='up'),
    ] + [dict(name=n) for n in (
        'wg0', 'docker0', 'veth123', 'virbr0', 'tun0', 'tap0', 'sit0',
        'gre0', 'ip6tnl0', 'ifb0', 'teql0', 'br-other')]
    route = ROUTE_HEADER + route_line('br-lan')
    det = detect(td, NETWORK_LAN_ONLY, ifaces, route)
    check('排除 lo/LAN 桥/桥成员/虚拟口，carrier=1 且字典序取 eth2',
          det['wan_if'] == 'eth2' and det['source'] == 'non_lan_physical',
          str(det))
    check('candidates 不包含任何被排除的接口',
          det['candidates'] == ['eth2', 'eth3', 'eth1'],
          str(det['candidates']))
    bad = {'lo', 'br-lan', 'eth0', 'wg0', 'docker0', 'veth123', 'virbr0',
           'tun0', 'tap0', 'sit0', 'gre0', 'ip6tnl0', 'ifb0', 'teql0', 'br-other'}
    check('虚拟口与 LAN 成员不出现在候选里',
          not (set(det['candidates']) & bad), str(det['candidates']))

with tempfile.TemporaryDirectory() as td:
    ifaces = [
        dict(name='lo'), dict(name='br-lan', brif=['eth0']),
        dict(name='eth0'), dict(name='eth1', carrier=1, operstate='down'),
        dict(name='eth2', carrier=0, operstate='up'),
    ]
    det = detect(td, NETWORK_LAN_ONLY, ifaces, ROUTE_HEADER + route_line('br-lan'))
    check('carrier=1 优先于 operstate=up', det['wan_if'] == 'eth1', str(det))

with tempfile.TemporaryDirectory() as td:
    ifaces = [
        dict(name='lo'), dict(name='br-lan', brif=['eth0']),
        dict(name='eth0'), dict(name='eth1', carrier=0, operstate='up'),
        dict(name='eth2', carrier=0, operstate='down'),
        dict(name='eth3', carrier=0, operstate='up'),
    ]
    det = detect(td, NETWORK_LAN_ONLY, ifaces, ROUTE_HEADER + route_line('br-lan'))
    check('无 carrier=1 时 operstate=up 优先并按字典序选 eth1',
          det['wan_if'] == 'eth1', str(det))

with tempfile.TemporaryDirectory() as td:
    ifaces = [
        dict(name='lo'), dict(name='br-lan', brif=['eth0']),
        dict(name='eth0'), dict(name='eth3', carrier=0, operstate='down'),
        dict(name='eth1', carrier=0, operstate='down'),
        dict(name='eth2', carrier=0, operstate='down'),
    ]
    det = detect(td, NETWORK_LAN_ONLY, ifaces, ROUTE_HEADER + route_line('br-lan'))
    check('全都不 up 时按字典序选 eth1', det['wan_if'] == 'eth1', str(det))

# =====================================================================
sec('5. lan_members 并集与单网卡防锁死')
with tempfile.TemporaryDirectory() as td:
    net = NETWORK_LAN_ONLY.replace(
        "list ports 'eth0'", "list ports 'eth0'\n\tlist ports 'eth2'")
    ifaces = [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth2', carrier=1, operstate='up'),
        dict(name='wg0', carrier=1, operstate='up'),
        dict(name='docker0', carrier=1, operstate='up'),
        dict(name='veth9', carrier=1, operstate='up'),
    ]
    route = ROUTE_HEADER + route_line('br-lan')
    det = detect(td, net, ifaces, route)
    check('lan_members = brif 与 UCI ports 并集',
          det['lan_members'] == ['eth0', 'eth2'], str(det['lan_members']))
    check('UCI 声明的桥成员 eth2 也会被排除出候选',
          det['candidates'] == [], str(det['candidates']))
    check('单网卡找不到独立 WAN 口返回空串 / none',
          det['wan_if'] == '' and det['source'] == 'none'
          and det['is_pppoe'] is False, str(det))
    check('reason 文案符合约定',
          det['reason'] == '未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内）',
          det['reason'])
    check('绝不返回 br-lan 或硬塞 pppoe-wan',
          det['wan_if'] not in ('br-lan', 'pppoe-wan'), str(det['wan_if']))

# =====================================================================
sec('6. sync_wan_if_in_config')
cfg = {'wan_if': 'pppoe-wan', 'wan_if_mode': 'auto', 'lan_if': 'br-lan'}
changed, new, note = wan_detect.sync_wan_if_in_config(
    cfg, {'wan_if': 'eth1', 'source': 'uci_wan'})
check('auto 模式同步更新 config.wan_if',
      changed is True and new == 'eth1' and cfg['wan_if'] == 'eth1'
      and 'eth1' in note, f'{changed} {new} {note}')

cfg = {'wan_if': 'pppoe-wan', 'wan_if_mode': 'manual', 'lan_if': 'br-lan'}
changed, new, note = wan_detect.sync_wan_if_in_config(
    cfg, {'wan_if': 'eth1', 'source': 'uci_wan'})
check('manual 模式不被自动覆盖',
      changed is False and cfg['wan_if'] == 'pppoe-wan', str(cfg))
changed, new, note = wan_detect.sync_wan_if_in_config(
    cfg, {'wan_if': 'eth1', 'source': 'uci_wan'}, force_auto=True)
check('manual 模式 force_auto=True 才允许改写',
      changed is True and cfg['wan_if'] == 'eth1', str(cfg))

cfg = {'wan_if': 'eth1', 'wan_if_mode': 'auto'}
changed, new, _ = wan_detect.sync_wan_if_in_config(cfg, {'wan_if': ''})
check('探测为空时不改写 wan_if', changed is False and cfg['wan_if'] == 'eth1')
changed, new, _ = wan_detect.sync_wan_if_in_config(cfg, {'wan_if': 'eth1'})
check('探测与当前一致时 changed=False', changed is False)

# =====================================================================
sec('7. app.py 配置校验与 config_to_variables 纯函数')
spec = ilu.spec_from_file_location('_nftapp_wandetect', os.path.join(BACKEND, 'app.py'))
mod = ilu.module_from_spec(spec)
spec.loader.exec_module(mod)

check('DEFAULT_CONFIG 包含 wan_if_mode=auto',
      mod.DEFAULT_CONFIG.get('wan_if_mode') == 'auto',
      repr(mod.DEFAULT_CONFIG.get('wan_if_mode')))
check('validate_config 接受 auto 与 manual',
      not any('wan_if_mode' in e for e in mod.validate_config(
          dict(mod.DEFAULT_CONFIG, wan_if_mode='auto')))
      and not any('wan_if_mode' in e for e in mod.validate_config(
          dict(mod.DEFAULT_CONFIG, wan_if_mode='manual'))))
bad_errs = mod.validate_config(dict(mod.DEFAULT_CONFIG, wan_if_mode='bogus'))
check('validate_config 拒绝非法 wan_if_mode',
      any('wan_if_mode' in e for e in bad_errs), str(bad_errs[:3]))
no_mode = dict(mod.DEFAULT_CONFIG)
no_mode.pop('wan_if_mode', None)
check('缺省 wan_if_mode 不阻塞既有配置校验',
      not any('wan_if_mode' in e for e in mod.validate_config(no_mode)))

_orig_detect = mod.wan_detect.detect_wan_interface
def _boom(*a, **kw):
    raise AssertionError('config_to_variables 不应调用 WAN 探测')
mod.wan_detect.detect_wan_interface = _boom
try:
    with tempfile.TemporaryDirectory() as td:
        netconf, sysfs, _ = make_env(td, NETWORK_DHCP, STD_IFACES,
                                     ROUTE_HEADER + route_line('br-lan'))
        orig_net, orig_sys = mod.NETWORK_CONF_PATH, mod.SYSFS_NET_ROOT
        mod.NETWORK_CONF_PATH, mod.SYSFS_NET_ROOT = netconf, sysfs
        try:
            out = mod.config_to_variables(
                dict(mod.DEFAULT_CONFIG, wan_if='eth1', lan_if='br-lan'))
            check('config_to_variables 是纯函数且使用配置里的 wan_if',
                  out.get('WAN_IF') == '"eth1"', str(out.get('WAN_IF')))
        except Exception as e:
            check('config_to_variables 是纯函数且使用配置里的 wan_if',
                  False, f'{type(e).__name__}: {e}')
        finally:
            mod.NETWORK_CONF_PATH, mod.SYSFS_NET_ROOT = orig_net, orig_sys
finally:
    mod.wan_detect.detect_wan_interface = _orig_detect

# =====================================================================
sec('8. app.py 端点：GET /api/network/wan-detect 与鉴权')
ORIG_ATTRS = {k: getattr(mod, k) for k in (
    'CONFIG_PATH', 'NETWORK_CONF_PATH', 'SYSFS_NET_ROOT', '_refresh_iface_pin_map')}
_orig_before = list(mod.app.before_request_funcs.get(None) or [])
_orig_sub_run = mod.subprocess.run
_app_tmp = tempfile.mkdtemp(prefix='wandetect-app-')
try:
    webcfg = os.path.join(_app_tmp, 'config.json')
    netconf = os.path.join(_app_tmp, 'network')
    sysfs = os.path.join(_app_tmp, 'sys', 'class', 'net')
    route = os.path.join(_app_tmp, 'route')
    write(netconf, NETWORK_DHCP)
    write(route, ROUTE_HEADER + route_line('br-lan'))
    os.makedirs(sysfs, exist_ok=True)
    for spec_i in [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth1', carrier=1, operstate='up'),
        dict(name='eth2', carrier=1, operstate='up'),
    ]:
        add_iface(sysfs, **spec_i)
    bdir = os.path.join(sysfs, 'br-lan')
    for n, tgt in (('eth0', bdir),):
        os.symlink(tgt, os.path.join(sysfs, n, 'master'))

    mod.CONFIG_PATH = webcfg
    mod.NETWORK_CONF_PATH = netconf
    mod.SYSFS_NET_ROOT = sysfs
    mod._refresh_iface_pin_map = lambda: True
    mod.app.before_request_funcs[None] = []
    mod.app.config['TESTING'] = True
    cli = mod.app.test_client()

    def write_cfg(**over):
        d = json.loads(json.dumps(mod.DEFAULT_CONFIG))
        d.update({
            'wan_if': 'pppoe-wan', 'wan_if_mode': 'auto',
            'lan_if': 'br-lan', 'lan_subnet4': '192.168.4.0/24',
        })
        d.update(over)
        write(webcfg, json.dumps(d))

    write_cfg()
    r = cli.get('/api/network/wan-detect')
    body = r.get_json() or {}
    check('GET /api/network/wan-detect 返回 200 flat 详情',
          r.status_code == 200 and body.get('success') is True
          and body.get('wan_if') == 'eth1' and body.get('source') == 'uci_wan',
          f'{r.status_code} {str(body)[:220]}')
    check('GET 返回配置对比字段与 mismatch',
          body.get('configured_wan_if') == 'pppoe-wan'
          and body.get('wan_if_mode') == 'auto'
          and body.get('mismatch') is True
          and body.get('lan_members') == ['eth0'], str(body))

    write_cfg(wan_if='eth1')
    body2 = cli.get('/api/network/wan-detect').get_json() or {}
    check('配置与探测一致时 mismatch=False',
          body2.get('configured_wan_if') == 'eth1'
          and body2.get('mismatch') is False, str(body2))

    write_cfg(wan_if='pppoe-wan', wan_if_mode='manual')
    body3 = cli.get('/api/network/wan-detect').get_json() or {}
    check('manual 模式在检测结果中如实返回',
          body3.get('wan_if_mode') == 'manual'
          and body3.get('configured_wan_if') == 'pppoe-wan', str(body3))

    # 恢复全局鉴权：未登录访问新端点必须 401
    mod.app.before_request_funcs[None] = list(_orig_before)
    r_auth = cli.get('/api/network/wan-detect',
                     environ_base={'REMOTE_ADDR': '192.168.4.5'})
    body_auth = r_auth.get_json() or {}
    check('GET /api/network/wan-detect 受登录鉴权保护',
          r_auth.status_code == 401 and body_auth.get('code') == 'AUTH_REQUIRED',
          f'{r_auth.status_code} {str(body_auth)[:160]}')
    mod.app.before_request_funcs[None] = []

    def fake_run(cmd, *a, **kw):
        if isinstance(cmd, list) and cmd[:3] == ['nft', 'list', 'set']:
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        return _orig_sub_run(cmd, *a, **kw)
    mod.subprocess.run = fake_run

    # ── POST /api/network/config：开启 PPPoE 自动联动 ──
    write(netconf, NETWORK_DHCP)
    write_cfg(wan_if='eth1', wan_if_mode='auto')
    r = cli.post('/api/network/config', json={
        'wan_pppoe': True, 'wan_pppoe_username': 'u',
        'wan_pppoe_password': 'p', 'wan_device': 'eth1'})
    body = r.get_json() or {}
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('POST 开启 PPPoE 返回 200 且同步 wan_if=pppoe-wan',
          r.status_code == 200 and body.get('wan_if_changed') is True
          and body.get('wan_if') == 'pppoe-wan'
          and disk.get('wan_if') == 'pppoe-wan',
          f'{r.status_code} {str(body)[:200]} disk={disk.get("wan_if")}')
    check('开启 PPPoE 的响应 message 含同步提示与去向指引',
          'WAN 接口已同步为 pppoe-wan' in (body.get('message') or '')
          and '请前往防火墙规则页应用规则生效' in (body.get('message') or ''),
          str(body.get('message')))
    net_after = open(netconf, encoding='utf-8').read()
    check('开启 PPPoE 后 /etc/config/network 的 wan.proto=pppoe',
          "option proto 'pppoe'" in net_after, net_after[:120])

    # ── POST /api/network/config：关闭 PPPoE 自动切回物理口 ──
    write(netconf, NETWORK_PPPOE)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='auto')
    r = cli.post('/api/network/config', json={
        'wan_pppoe': False, 'wan_pppoe_username': 'u',
        'wan_pppoe_password': 'p', 'wan_device': 'eth1'})
    body = r.get_json() or {}
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('POST 关闭 PPPoE 自动回切到物理口 eth1',
          r.status_code == 200 and body.get('wan_if_changed') is True
          and body.get('wan_if') == 'eth1' and disk.get('wan_if') == 'eth1',
          f'{r.status_code} {str(body)[:200]} disk={disk.get("wan_if")}')
    check('关闭 PPPoE 的响应 message 含同步提示',
          'WAN 接口已同步为 eth1' in (body.get('message') or ''),
          str(body.get('message')))

    # ── manual 模式不被自动覆盖 ──
    write(netconf, NETWORK_PPPOE)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='manual')
    r = cli.post('/api/network/config', json={
        'wan_pppoe': False, 'wan_pppoe_username': 'u',
        'wan_pppoe_password': 'p', 'wan_device': 'eth1'})
    body = r.get_json() or {}
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('manual 模式下关闭 PPPoE 不覆盖 config.wan_if',
          r.status_code == 200 and body.get('wan_if_changed') is False
          and body.get('wan_if') == 'pppoe-wan'
          and disk.get('wan_if') == 'pppoe-wan',
          f'{r.status_code} {str(body)[:200]} disk={disk.get("wan_if")}')
    check('manual 模式响应 message 不带自动同步提示',
          'WAN 接口已同步' not in (body.get('message') or ''),
          str(body.get('message')))

    # ── 探测不到时回退采用请求里传入的非 LAN wan_device ──
    _orig_det_help = mod._detect_wan_interface_for_config
    mod._detect_wan_interface_for_config = lambda config=None, lan_if=None: {
        'wan_if': '', 'source': 'none', 'reason': 'x',
        'is_pppoe': False, 'candidates': [], 'lan_members': ['eth0']}
    try:
        write(netconf, NETWORK_DHCP)
        write_cfg(wan_if='pppoe-wan', wan_if_mode='auto')
        r = cli.post('/api/network/config', json={
            'wan_pppoe': False, 'wan_pppoe_username': 'u',
            'wan_pppoe_password': 'p', 'wan_device': 'eth2'})
        body = r.get_json() or {}
        disk = json.load(open(webcfg, encoding='utf-8'))
        check('探测不到时回退采用请求里的 wan_device',
              r.status_code == 200 and body.get('wan_if') == 'eth2'
              and disk.get('wan_if') == 'eth2',
              f'{r.status_code} {str(body)[:200]} disk={disk.get("wan_if")}')
    finally:
        mod._detect_wan_interface_for_config = _orig_det_help

    # =================================================================
    sec('9. app.py 端点：POST /api/network/lan-members 联动')
    write(netconf, NETWORK_DHCP)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='auto')
    r = cli.post('/api/network/lan-members', json={'members': ['eth0', 'eth2']})
    body = r.get_json() or {}
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('修改 LAN 成员口后 auto 模式自动同步 WAN 接口',
          r.status_code == 200 and body.get('wan_if_changed') is True
          and body.get('wan_if') == 'eth1' and disk.get('wan_if') == 'eth1',
          f'{r.status_code} {str(body)[:220]} disk={disk.get("wan_if")}')
    check('LAN 成员口响应仍提示需重启网络并带同步说明',
          '重启网络' in (body.get('message') or '')
          and 'WAN 接口已同步为 eth1' in (body.get('message') or ''),
          str(body.get('message')))

    write(netconf, NETWORK_DHCP)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='manual')
    r = cli.post('/api/network/lan-members', json={'members': ['eth0']})
    body = r.get_json() or {}
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('manual 模式下保存 LAN 成员口不改 wan_if',
          r.status_code == 200 and body.get('wan_if_changed') is False
          and disk.get('wan_if') == 'pppoe-wan',
          f'{r.status_code} {str(body)[:200]} disk={disk.get("wan_if")}')

    # 配置文件不存在时不尝试写盘也不污染结果
    missing_cfg = os.path.join(_app_tmp, 'no-such-config.json')
    mod.CONFIG_PATH = missing_cfg
    write(netconf, NETWORK_DHCP)
    r = cli.post('/api/network/lan-members', json={'members': ['eth0']})
    body = r.get_json() or {}
    check('配置文件不存在时 lan-members 仍成功且不创建配置',
          r.status_code == 200 and not os.path.exists(missing_cfg)
          and body.get('wan_if_changed') is False,
          f'{r.status_code} {str(body)[:160]}')
    mod.CONFIG_PATH = webcfg

    # =================================================================
    sec('10. app.py 启动纠偏历史 pppoe-wan')
    write(netconf, NETWORK_DHCP)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='auto', platform='openwrt')
    msg = mod._correct_legacy_wan_if_on_startup()
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('启动纠偏把历史 pppoe-wan 改为真实物理口 eth1',
          'pppoe-wan -> eth1' in msg and disk.get('wan_if') == 'eth1',
          f'{msg!r} disk={disk.get("wan_if")}')

    write_cfg(wan_if='pppoe-wan', wan_if_mode='manual')
    msg = mod._correct_legacy_wan_if_on_startup()
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('启动纠偏不碰 manual 模式',
          msg == '' and disk.get('wan_if') == 'pppoe-wan',
          f'{msg!r} disk={disk.get("wan_if")}')

    write_cfg(wan_if='pppoe-wan', wan_if_mode='auto', platform='linux_server')
    msg = mod._correct_legacy_wan_if_on_startup()
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('启动纠偏跳过 linux_server 平台',
          msg == '' and disk.get('wan_if') == 'pppoe-wan',
          f'{msg!r} disk={disk.get("wan_if")}')

    write(netconf, NETWORK_PPPOE)
    write_cfg(wan_if='pppoe-wan', wan_if_mode='auto', platform='openwrt')
    msg = mod._correct_legacy_wan_if_on_startup()
    disk = json.load(open(webcfg, encoding='utf-8'))
    check('真实 PPPoE 机器启动纠偏保持 pppoe-wan 不动',
          msg == '' and disk.get('wan_if') == 'pppoe-wan',
          f'{msg!r} disk={disk.get("wan_if")}')

    write(netconf, NETWORK_DHCP)
    write_cfg(wan_if='eth1', wan_if_mode='auto', platform='openwrt')
    msg = mod._correct_legacy_wan_if_on_startup()
    disk = json.load(open(webcfg, encoding='utf-8'))
    check(' wan_if 不是历史 pppoe-wan 时不触发纠偏',
          msg == '' and disk.get('wan_if') == 'eth1', f'{msg!r}')

    app_src = open(os.path.join(BACKEND, 'app.py'), encoding='utf-8').read()
    start_body = app_src.split('def _start_servers(', 1)[1]
    check('_start_servers 中调用启动纠偏函数',
          '_correct_legacy_wan_if_on_startup()' in start_body)
finally:
    mod.subprocess.run = _orig_sub_run
    for k, v in ORIG_ATTRS.items():
        setattr(mod, k, v)
    mod.app.before_request_funcs[None] = _orig_before
    shutil.rmtree(_app_tmp, ignore_errors=True)

# =====================================================================
sec('11. setup/setup.sh detect_wan_iface 真 shell 沙箱')
_setup_tmp = tempfile.mkdtemp(prefix='wandetect-setup-')
try:
    setup_src = open(SETUP, encoding='utf-8').read()
    lines = setup_src.splitlines()
    while lines and lines[-1].strip() == '':
        lines.pop()
    assert lines[-1].strip() == 'main "$@"', f'末行不是 main: {lines[-1]!r}'
    lines.pop()
    setup_lib = os.path.join(_setup_tmp, 'setup-lib.sh')
    write(setup_lib, '\n'.join(lines) + '\n')

    check('setup.sh init_config 与 setup_nftables 都调用了 detect_wan_iface',
          setup_src.count('WAN_IFACE="$(detect_wan_iface "$LAN_IFACE")"') >= 2)
    check('setup.sh 不再硬塞 WAN_IFACE="pppoe-wan"',
          'WAN_IFACE="pppoe-wan"' not in setup_src)
    check('setup.sh init_config 写入 wan_if_mode=auto',
          '"wan_if_mode": "auto"' in setup_src)

    def sh_detect(td, network_text, ifaces, route_text=None, lan_if='br-lan'):
        netconf, sysfs, route = make_env(td, network_text, ifaces, route_text)
        script = os.path.join(td, 'probe.sh')
        write(script,
              f'. {shlex.quote(setup_lib)}\n'
              'set +e\n'
              f'detect_wan_iface {shlex.quote(lan_if)}\n')
        env = dict(os.environ)
        env.update({
            'SYS_NET_DIR': sysfs,
            'PROC_ROUTE_FILE': route,
            'NETWORK_CONF_FILE': netconf,
            'PYTHONDONTWRITEBYTECODE': '1',
        })
        r = subprocess.run(['sh', script], capture_output=True, text=True,
                           timeout=30, env=env)
        return r.returncode, r.stdout.strip(), r.stderr.strip()

    with tempfile.TemporaryDirectory() as td:
        rc, out, err = sh_detect(td, NETWORK_PPPOE, STD_IFACES,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 优先级 1：UCI proto=pppoe -> pppoe-wan',
              rc == 0 and out == 'pppoe-wan', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        ifaces = list(STD_IFACES) + [dict(name='pppoe-wan', carrier=1, operstate='up')]
        rc, out, err = sh_detect(td, NETWORK_DHCP, ifaces,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 优先级 1：sysfs 存在 pppoe-wan -> pppoe-wan',
              rc == 0 and out == 'pppoe-wan', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        rc, out, err = sh_detect(td, NETWORK_DHCP, STD_IFACES,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 优先级 2：UCI dhcp device=eth1 -> eth1',
              rc == 0 and out == 'eth1', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        rc, out, err = sh_detect(td, NETWORK_STATIC_IFNAME, STD_IFACES,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 优先级 2：老版 UCI ifname=eth2 -> eth2',
              rc == 0 and out == 'eth2', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        route = (ROUTE_HEADER + route_line('br-lan')
                 + route_line('wg0') + route_line('eth2'))
        rc, out, err = sh_detect(td, NETWORK_LAN_ONLY, STD_IFACES, route)
        check('shell 优先级 3：默认路由跳过 LAN/虚拟口取 eth2',
              rc == 0 and out == 'eth2', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        ifaces = [
            dict(name='lo', carrier=1, operstate='unknown'),
            dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
            dict(name='eth0', carrier=1, operstate='up'),
            dict(name='eth1', carrier=0, operstate='down'),
            dict(name='eth2', carrier=1, operstate='up'),
        ] + [dict(name=n) for n in ('wg0', 'docker0', 'veth123', 'br-other')]
        rc, out, err = sh_detect(td, NETWORK_LAN_ONLY, ifaces,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 优先级 4：排除 LAN 桥成员与虚拟口，carrier=1 优先取 eth2',
              rc == 0 and out == 'eth2', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        ifaces = [
            dict(name='lo', carrier=1, operstate='unknown'),
            dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
            dict(name='eth0', carrier=1, operstate='up'),
            dict(name='wg0', carrier=1, operstate='up'),
            dict(name='docker0', carrier=1, operstate='up'),
            dict(name='veth9', carrier=1, operstate='up'),
        ]
        rc, out, err = sh_detect(td, NETWORK_LAN_ONLY, ifaces,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 单网卡防锁死：返回空串而非 br-lan/pppoe-wan',
              rc == 0 and out == '', f'rc={rc} out={out!r} err={err[:120]}')

    with tempfile.TemporaryDirectory() as td:
        net = NETWORK_LAN_ONLY.replace(
            "list ports 'eth0'", "list ports 'eth0'\n\tlist ports 'eth2'")
        ifaces = [
            dict(name='lo', carrier=1, operstate='unknown'),
            dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
            dict(name='eth0', carrier=1, operstate='up'),
            dict(name='eth1', carrier=1, operstate='up'),
            dict(name='eth2', carrier=1, operstate='up'),
        ]
        rc, out, err = sh_detect(td, net, ifaces,
                                 ROUTE_HEADER + route_line('br-lan'))
        check('shell 排除 UCI 声明的桥成员 eth2，选 eth1',
              rc == 0 and out == 'eth1', f'rc={rc} out={out!r} err={err[:120]}')
finally:
    shutil.rmtree(_setup_tmp, ignore_errors=True)

print()
print('=' * 60)
print(f'通过 {len(PASS)} / 失败 {len(FAIL)}')
if FAIL:
    for f in FAIL:
        print('  [FAIL] ' + f)
print('=' * 60)
sys.exit(1 if FAIL else 0)
