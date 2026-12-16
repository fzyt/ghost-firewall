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
              master_target=None, upper=None, lower=None):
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
    for u in (upper or []):
        os.symlink('../' + u, os.path.join(d, 'upper_' + u))
    for l in (lower or []):
        os.symlink('../' + l, os.path.join(d, 'lower_' + l))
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


def build_env(tmp, network_text, ifaces, route_text=None, extra_setup=None):
    netconf, sysfs, route = make_env(tmp, network_text, ifaces, route_text)
    if extra_setup is not None:
        extra_setup(sysfs)
    return netconf, sysfs, route


def detect(tmp, network_text, ifaces, route_text=None, lan_if='br-lan',
           extra_setup=None):
    netconf, sysfs, route = build_env(tmp, network_text, ifaces, route_text,
                                      extra_setup)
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

    def sh_detect(td, network_text, ifaces, route_text=None, lan_if='br-lan',
                  extra_setup=None):
        netconf, sysfs, route = build_env(td, network_text, ifaces, route_text,
                                          extra_setup)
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

# =====================================================================
sec('12. 12 种非常规 OpenWrt 接口场景 S1-S12（Python + Shell 双向）')

# 重新落一份 setup.sh 函数库（section 11 的临时目录已清理）
os.makedirs(_setup_tmp, exist_ok=True)
_setup_src2 = open(SETUP, encoding='utf-8').read()
_lines2 = _setup_src2.splitlines()
while _lines2 and _lines2[-1].strip() == '':
    _lines2.pop()
assert _lines2[-1].strip() == 'main "$@"', f'末行不是 main: {_lines2[-1]!r}'
_lines2.pop()
write(setup_lib, chr(10).join(_lines2) + chr(10))


def _run_case(case):
    label = case['name']
    lan_if = case.get('lan_if', 'br-lan')
    det = None
    try:
        with tempfile.TemporaryDirectory() as td:
            det = detect(td, case['network'], case['ifaces'], case['route'],
                         lan_if=lan_if, extra_setup=case.get('extra_setup'))
    except Exception as e:
        det = {'wan_if': '', 'source': 'EXC', 'is_pppoe': None,
               'candidates': [], 'lan_members': [],
               'error': type(e).__name__ + ': ' + str(e)}
    check('[%s] Python wan_if=%r' % (label, case['want']),
          det.get('wan_if') == case['want'] and det.get('source') != 'EXC',
          str(det)[:240])
    check('[%s] Python source=%s' % (label, case['source']),
          det.get('source') == case['source'], str(det)[:240])
    if 'is_pppoe' in case:
        check('[%s] Python is_pppoe=%s' % (label, case['is_pppoe']),
              det.get('is_pppoe') == case['is_pppoe'], str(det)[:240])
    for desc, ok in (case.get('py_checks') or (lambda d: []))(det):
        check('[%s] Python %s' % (label, desc), ok, str(det)[:240])
    with tempfile.TemporaryDirectory() as td:
        rc, out, err = sh_detect(td, case['network'], case['ifaces'],
                                 case['route'], lan_if=lan_if,
                                 extra_setup=case.get('extra_setup'))
    check('[%s] Shell -> %r' % (label, case['want']),
          rc == 0 and out == case['want'],
          'rc=%s out=%r err=%s' % (rc, out, err[:120]))
    return det


ROUTE_BR = ROUTE_HEADER + route_line('br-lan')
NET_DSA = """config device
    option name 'br-lan'
    option type 'bridge'
    list ports 'lan1'
    list ports 'lan2'
    list ports 'lan3'

config interface 'lan'
    option device 'br-lan'
    option proto 'static'
"""
NET_VLAN = """config device
    option name 'br-lan'
    option type 'bridge'
    list ports 'eth0.1'

config interface 'lan'
    option device 'br-lan'
    option proto 'static'

config interface 'wan'
    option device 'eth0.2'
    option proto 'dhcp'
"""
NET_PPPOE_VLAN = NET_VLAN.replace("option proto 'dhcp'",
                                  "option proto 'pppoe'")
NET_PPPOE_VLAN_41 = NET_VLAN.replace("eth0.2", "wan.41").replace(
    "option proto 'dhcp'", "option proto 'pppoe'")
NET_DSA_PRIO = NETWORK_LAN_ONLY.replace("list ports 'eth0'",
                                        "list ports 'lan1'")
NET_NO_ETH0 = NETWORK_LAN_ONLY.replace("list ports 'eth0'",
                                       "list ports 'phy0-ap0'")

cases = []

# S1a: DSA 硬路由（eth0 CPU master + lan1..lan3 在 br-lan + 独立 wan）
cases.append({
    'name': 'S1a DSA 硬路由优先 wan 且排除 eth0 master',
    'network': NET_DSA,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up',
             brif=['lan1', 'lan2', 'lan3']),
        dict(name='eth0', carrier=1, operstate='up', upper=['lan1', 'wan']),
        dict(name='lan1', carrier=1, operstate='up', lower=['eth0']),
        dict(name='lan2', carrier=1, operstate='up', lower=['eth0']),
        dict(name='lan3', carrier=1, operstate='up', lower=['eth0']),
        dict(name='wan', carrier=1, operstate='up', lower=['eth0']),
    ],
    'route': ROUTE_BR,
    'want': 'wan', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('candidates 仅 wan 且无 eth0',
         d.get('candidates') == ['wan'] and 'eth0' not in d.get('candidates', [])),
        ('lan_members 为 lan1..lan3',
         d.get('lan_members') == ['lan1', 'lan2', 'lan3']),
    ],
})

# S1b: wan 名称优先于 carrier=1 的其他候选
cases.append({
    'name': 'S1b 明确 wan 口优先于 carrier=1 的其他口',
    'network': NET_DSA_PRIO,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['lan1']),
        dict(name='eth0', carrier=1, operstate='up', upper=['wan']),
        dict(name='lan1', carrier=1, operstate='up', lower=['eth0']),
        dict(name='wan', carrier=0, operstate='down', lower=['eth0']),
        dict(name='eth2', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'wan', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('candidates 首项为 wan 且排除 eth0',
         bool(d.get('candidates')) and d['candidates'][0] == 'wan'
         and 'eth0' not in d['candidates']),
    ],
})

# S2a: 老式 VLAN 子接口 WAN（device）
cases.append({
    'name': 'S2a VLAN 子接口 WAN（device=eth0.2）',
    'network': NET_VLAN,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0.1']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth0.1', carrier=1, operstate='up'),
        dict(name='eth0.2', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'eth0.2', 'source': 'uci_wan', 'is_pppoe': False,
    'py_checks': lambda d: [
        ('lan_members 仅 eth0.1', d.get('lan_members') == ['eth0.1']),
    ],
})

# S2b: 老式 VLAN 子接口 WAN（option ifname）
cases.append({
    'name': 'S2b VLAN 子接口 WAN（ifname=eth0.2）',
    'network': NET_VLAN.replace("option device 'eth0.2'",
                                "option ifname 'eth0.2'"),
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0.1']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth0.1', carrier=1, operstate='up'),
        dict(name='eth0.2', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'eth0.2', 'source': 'uci_wan', 'is_pppoe': False,
})

# S3: PPPoE 跑在 VLAN 上且 pppoe-wan 尚未创建
cases.append({
    'name': 'S3a PPPoE VLAN 未拨通（device=eth0.2）',
    'network': NET_PPPOE_VLAN,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0.1']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth0.1', carrier=1, operstate='up'),
        dict(name='eth0.2', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'pppoe-wan', 'source': 'pppoe_uci', 'is_pppoe': True,
})
cases.append({
    'name': 'S3b PPPoE VLAN 未拨通（device=wan.41）',
    'network': NET_PPPOE_VLAN_41,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0.1']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth0.1', carrier=1, operstate='up'),
        dict(name='wan.41', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'pppoe-wan', 'source': 'pppoe_uci', 'is_pppoe': True,
})

# S4: 手工/热插拔 PPPoE
cases.append({
    'name': 'S4 手工 PPPoE 接口存在（无 UCI wan）',
    'network': NETWORK_LAN_ONLY,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='pppoe-wan', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': 'pppoe-wan', 'source': 'pppoe_iface', 'is_pppoe': True,
})

# S5: USB/4G/WWAN 网卡
for _ifname in ('usb0', 'wwan0', 'eth2'):
    cases.append({
        'name': 'S5 USB/蜂窝 WAN（%s）' % _ifname,
        'network': NETWORK_LAN_ONLY,
        'ifaces': [
            dict(name='lo', carrier=1, operstate='unknown'),
            dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
            dict(name='eth0', carrier=1, operstate='up'),
            dict(name=_ifname, carrier=1, operstate='up'),
        ],
        'route': ROUTE_BR,
        'want': _ifname, 'source': 'non_lan_physical',
        'py_checks': lambda d, _n=_ifname: [
            ('候选包含 %s' % _n,
             _n in d.get('candidates', [])),
        ],
    })

# S6: 无线中继 WWAN（phy0-ap0 在桥内，phy0-sta0 识别为 WAN）
_wifi_ifaces = [
    dict(name='lo', carrier=1, operstate='unknown'),
    dict(name='br-lan', carrier=1, operstate='up', brif=['phy0-ap0']),
    dict(name='phy0-ap0', carrier=1, operstate='up'),
    dict(name='phy0-sta0', carrier=1, operstate='up'),
]
cases.append({
    'name': 'S6a 无线中继 WWAN 物理排除法（phy0-sta0）',
    'network': NET_NO_ETH0,
    'ifaces': _wifi_ifaces,
    'route': ROUTE_BR,
    'want': 'phy0-sta0', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('phy0-ap0 在 lan_members 且不在候选',
         'phy0-ap0' in d.get('lan_members', [])
         and 'phy0-ap0' not in d.get('candidates', [])),
    ],
})
cases.append({
    'name': 'S6b 无线中继 WWAN 默认路由（phy0-sta0）',
    'network': NET_NO_ETH0,
    'ifaces': _wifi_ifaces,
    'route': ROUTE_HEADER + route_line('phy0-sta0'),
    'want': 'phy0-sta0', 'source': 'default_route',
})

# S7: x86 多口与 carrier 排序/读取异常
_x86_ports = ['enp3s0', 'enp4s0', 'enp5s0', 'enp6s0']
_x86_net = NETWORK_LAN_ONLY
for _p in _x86_ports[1:]:
    _x86_net = _x86_net.replace("list ports 'eth0'",
                                "list ports 'eth0'\n    list ports '%s'" % _p)
_x86_net = _x86_net.replace("list ports 'eth0'",
                            "list ports '%s'" % _x86_ports[0])
cases.append({
    'name': 'S7a x86 多口 carrier=1 优先选中 enp2s0',
    'network': _x86_net,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=_x86_ports),
        dict(name='enp1s0', carrier=0, operstate='down'),
        dict(name='enp2s0', carrier=1, operstate='up'),
    ] + [dict(name=n, carrier=1, operstate='up') for n in _x86_ports],
    'route': ROUTE_BR,
    'want': 'enp2s0', 'source': 'non_lan_physical',
})


def _break_carrier(sysfs):
    os.makedirs(os.path.join(sysfs, 'enp9s0', 'carrier'), exist_ok=True)


cases.append({
    'name': 'S7b carrier 读取 OSError 不崩且选中 enp2s0',
    'network': NETWORK_LAN_ONLY.replace("list ports 'eth0'",
                                        "list ports 'enp3s0'"),
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['enp3s0']),
        dict(name='enp3s0', carrier=1, operstate='up'),
        dict(name='enp2s0', carrier=1, operstate='up'),
        dict(name='enp9s0'),
    ],
    'route': ROUTE_BR,
    'extra_setup': _break_carrier,
    'want': 'enp2s0', 'source': 'non_lan_physical',
})

# S8: 大量虚拟干扰口
_virtuals = [
    'wg0', 'wg1', 'docker0', 'br-abcd1234', 'veth9a8b',
    'tailscale0', 'zt0', 'ztxxxx', 'tun0', 'tap0', 'utun0',
    'sit0', 'ip6tnl0', 'ip6gre0', 'gre0', 'erspan0',
    'ifb4eth1', 'dummy0', 'miireg',
]
cases.append({
    'name': 'S8 虚拟干扰口全部过滤（选中 usb0）',
    'network': NETWORK_LAN_ONLY,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='usb0', carrier=1, operstate='up'),
    ] + [dict(name=n, carrier=1, operstate='up') for n in _virtuals],
    'route': ROUTE_BR,
    'want': 'usb0', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('candidates 仅 usb0 且无任何虚拟口',
         d.get('candidates') == ['usb0']
         and not (set(d.get('candidates', [])) & (set(_virtuals) | {'lo', 'br-lan', 'eth0'}))),
    ],
})

# S9: 单网卡防锁死
cases.append({
    'name': 'S9 单网卡旁路由/单口 VM 返回 none',
    'network': NETWORK_LAN_ONLY,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
    ],
    'route': ROUTE_BR,
    'want': '', 'source': 'none', 'is_pppoe': False,
    'py_checks': lambda d: [
        ('reason 文案符合约定',
         d.get('reason') == '未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内）'),
        ('绝不返回 br-lan/pppoe-wan',
         d.get('wan_if') not in ('br-lan', 'pppoe-wan')),
    ],
})

# S10: UCI 脏配置防锁死
for _dirty_dev in ('br-lan', 'eth0'):
    cases.append({
        'name': 'S10 UCI wan.device=%s 脏配置降级' % _dirty_dev,
        'network': NETWORK_DHCP.replace("option device 'eth1'",
                                        "option device '%s'" % _dirty_dev),
        'ifaces': STD_IFACES,
        'route': ROUTE_BR,
        'want': 'eth1', 'source': 'non_lan_physical',
        'py_checks': lambda d: [
            ('未采用脏 device 且 source 非 uci_wan',
             d.get('source') != 'uci_wan'
             and d.get('wan_if') not in ('br-lan', 'eth0')),
        ],
    })

# S11: 自定义 LAN 桥名 br-home
_br_home_net = (NETWORK_LAN_ONLY
                .replace("option name 'br-lan'", "option name 'br-home'")
                .replace("option device 'br-lan'", "option device 'br-home'")
                .replace("list ports 'eth0'",
                         "list ports 'eth0'\n    list ports 'eth1'"))
cases.append({
    'name': 'S11 自定义 LAN 桥 br-home 排除桥及成员口',
    'network': _br_home_net,
    'ifaces': [
        dict(name='lo', carrier=1, operstate='unknown'),
        dict(name='br-home', carrier=1, operstate='up', brif=['eth0']),
        dict(name='eth0', carrier=1, operstate='up'),
        dict(name='eth1', carrier=1, operstate='up'),
        dict(name='eth2', carrier=1, operstate='up'),
    ],
    'route': ROUTE_HEADER + route_line('br-home'),
    'lan_if': 'br-home',
    'want': 'eth2', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('lan_members 并集为 eth0/eth1', d.get('lan_members') == ['eth0', 'eth1']),
        ('candidates 仅 eth2', d.get('candidates') == ['eth2']),
    ],
})

# S12: 光口 sfp0 + 仅 wan6 逻辑段
_s12_net = NETWORK_LAN_ONLY + (
    "\nconfig interface 'wan6'\n"
    "    option device 'eth9'\n"
    "    option proto 'dhcpv6'\n")
_s12_ifaces = [
    dict(name='lo', carrier=1, operstate='unknown'),
    dict(name='br-lan', carrier=1, operstate='up', brif=['eth0']),
    dict(name='eth0', carrier=1, operstate='up'),
    dict(name='sfp0', carrier=1, operstate='up'),
]
cases.append({
    'name': 'S12a 光口 sfp0 且忽略 wan6 逻辑段（物理排除法）',
    'network': _s12_net,
    'ifaces': _s12_ifaces,
    'route': ROUTE_BR,
    'want': 'sfp0', 'source': 'non_lan_physical',
    'py_checks': lambda d: [
        ('wan6 逻辑节未当成 WAN 接口',
         d.get('source') != 'uci_wan' and d.get('wan_if') == 'sfp0'),
    ],
})
cases.append({
    'name': 'S12b 光口 sfp0 且忽略 wan6 逻辑段（默认路由）',
    'network': _s12_net,
    'ifaces': _s12_ifaces,
    'route': ROUTE_HEADER + route_line('sfp0'),
    'want': 'sfp0', 'source': 'default_route',
})

for _case in cases:
    _run_case(_case)

shutil.rmtree(_setup_tmp, ignore_errors=True)

print()
print('=' * 60)
print(f'通过 {len(PASS)} / 失败 {len(FAIL)}')
if FAIL:
    for f in FAIL:
        print('  [FAIL] ' + f)
print('=' * 60)
sys.exit(1 if FAIL else 0)
