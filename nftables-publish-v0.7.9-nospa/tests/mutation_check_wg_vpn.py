"""WireGuard VPN 阶段 1/2 的变异验证。

运行:  PYTHONDONTWRITEBYTECODE=1 NFT_BIN=... python3 tests/mutation_check_wg_vpn.py

测什么有效
----------
WireGuard 相关的契约大部分是「单看某一处都对，整体却是错的」，例如：

  · 接口名正则被绕过 -> nft 规则文本可被注入
  · 保留端口冲突检查被跳过 -> 抢掉 5443/SSH/敲门端口
  · 配置视图回显服务端私钥 -> 密钥从脱敏接口泄露
  · 密钥文件权限退回 0644 -> 本机其他用户可读私钥
  · allocate_peer_ip 把服务端 IP 分给设备 -> 路由/隧道冲突
  · 180 秒握手阈值放宽 -> 离线设备被显示成在线
  · 客户端配置 lan/all 分流对调 -> 全局流量回家失败或分流失败
  · WG 关闭时仍注入 nft 规则 -> 违背「关闭即逐字节不变」
  · OpenWrt/云主机的 direct 与 knock_required 注入错位 -> 安全联动失效
  · 5443 面板网段联动判断反转 / 路由缺少鉴权 -> 访问边界被放宽
  · knock_required 端口不并入 @udp_services -> 敲门永远打不开 WG 端口
  · 删除设备残留密钥 -> 凭据留在 0600 文件里
  · QR 输出带脚本/外链、格式位错位、原始码字被改 -> 离线二维码不可用或可注入

每条变异独立重写源文件，并强制 PYTHONDONTWRITEBYTECODE=1：否则连续写入时
Python 只按 mtime+size 判过期，两条大小相近的变异会复用上一条的 .pyc，
把「漏网」伪装成「捕获」。

保险丝与还原
------------
只备份/还原本脚本会改的四个后端文件，不碰任何别的文件；被取消/kill 时
atexit + 信号处理会还原，避免把变异留在工作区里。
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WG_PY = os.path.join(ROOT, 'backend', 'wg_vpn.py')
TPL_ENGINE = os.path.join(ROOT, 'backend', 'template_engine.py')
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
QR_PY = os.path.join(ROOT, 'backend', 'qr_svg.py')
TEST_PY = os.path.join(ROOT, 'tests', 'test_wg_vpn.py')

ORIG = {
    WG_PY: open(WG_PY, encoding='utf-8').read(),
    TPL_ENGINE: open(TPL_ENGINE, encoding='utf-8').read(),
    APP_PY: open(APP_PY, encoding='utf-8').read(),
    QR_PY: open(QR_PY, encoding='utf-8').read(),
}


def _judge_capture(rc, out):
    """判定这次变异算不算「被捕获」。

    不能只看 rc != 0 —— 那分不清「断言失败」和「测试脚本自己崩了」。
    只有输出里真的出现断言失败标记行才算捕获；只有崩溃没有失败标记 => 算漏网。
    """
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if ('[FAIL]' in s and '[PASS]' not in s) or \
                ('\u274c' in s and '\u2705' not in s):
            return True
    print('      [注意] 测试脚本崩溃（输出里没有断言失败行）=> 不算捕获')
    return False


def run_tests():
    """跑 WireGuard 测试文件。rc 非 0 且带失败标记行就算变异被抓。"""
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    r = subprocess.run([sys.executable, TEST_PY],
                       capture_output=True, text=True, cwd=ROOT,
                       timeout=300, env=env)
    return r.returncode, r.stdout + r.stderr


def restore():
    """整体还原（保险丝用）。只碰本脚本改的那四个文件。"""
    for path, content in ORIG.items():
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        except OSError:
            pass


def restore_inplace(path, mutated_src, edits):
    """把本次变异还原，不覆盖别人的并行改动。"""
    try:
        with open(path, encoding='utf-8') as f:
            cur = f.read()
    except OSError:
        return '整体还原失败（读不到文件）'

    if cur == mutated_src:
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(ORIG[path])
            return '整体还原'
        except OSError as e:
            return '整体还原失败: %s' % e

    for old, new in edits:
        if not new:
            continue
        if cur.count(new) != 1:
            return '就地还原失败：锚点出现 %d 次，不是唯一' % cur.count(new)
        cur = cur.replace(new, old, 1)
    try:
        with open(path, 'w', encoding='utf-8') as f:
            f.write(cur)
        return '就地还原（保留了并行改动）'
    except OSError as e:
        return '就地还原失败: %s' % e


def _install_fuse():
    def _handler(signum, frame):
        restore()
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _handler)
        except Exception:
            pass
    atexit.register(restore)


# (描述, 文件, [(旧串, 新串), ...])
MUTATIONS = [
    ('W1  接口名正则被绕过（nft/命令注入面）',
     WG_PY,
     [("""def _validate_iface(value):
    if not isinstance(value, str) or not WG_IFACE_RE.fullmatch(value):
        raise WgError(
            'interface 非法：%r（只允许 wg0 ~ wg99，形如 ^wg[0-9]{1,2}$）'
            % (value,))
    return value""",
       """def _validate_iface(value):
    if not isinstance(value, str):
        raise WgError(
            'interface 非法：%r（只允许 wg0 ~ wg99，形如 ^wg[0-9]{1,2}$）'
            % (value,))
    return value""")]),

    ('W2  保留端口冲突检查被跳过（可抢 5443/SSH/敲门端口）',
     WG_PY,
     [("""    reserved = _reserved_ports(main_config)
    if port in reserved:
        raise WgError(
            'port 冲突：%d 已被面板/网关/敲门/SPA/SSH/DNS 等占用' % port)""",
       """    reserved = _reserved_ports(main_config)
    if False and port in reserved:
        raise WgError(
            'port 冲突：%d 已被面板/网关/敲门/SPA/SSH/DNS 等占用' % port)""")]),

    ('W3  配置视图回显服务端私钥（脱敏失败）',
     WG_PY,
     [("""        'keys_set': bool(sec.get('server_private_key')),
        'server_public_key': sec.get('server_public_key', ''),""",
       """        'keys_set': bool(sec.get('server_private_key')),
        'server_private_key': sec.get('server_private_key', ''),
        'server_public_key': sec.get('server_public_key', ''),""")]),

    ('W4  密钥文件权限退回 0644（本机其他用户可读私钥）',
     WG_PY,
     [("""        os.replace(tmp_path, path)
        os.chmod(path, 0o600)""",
       """        os.replace(tmp_path, path)
        os.chmod(path, 0o644)""")]),

    ('W5  allocate_peer_ip 把服务端 IP 也分给设备（地址冲突）',
     WG_PY,
     [("""    net = server.network
    used = {server.ip}""",
       """    net = server.network
    used = set()""")]),

    ('W6  在线握手阈值从 180 秒放宽到 360 秒（离线显示为在线）',
     WG_PY,
     [('_HANDSHAKE_ONLINE_SECONDS = 180',
       '_HANDSHAKE_ONLINE_SECONDS = 360')]),

    ('W7  客户端配置 lan/all 分流判断反转',
     WG_PY,
     [("""    if mode == 'all':
        allowed = '0.0.0.0/0, ::/0'""",
       """    if mode == '__never__':
        allowed = '0.0.0.0/0, ::/0'""")]),

    ('W8  服务端配置不再过滤已禁用 peer',
     WG_PY,
     [("""        if not isinstance(peer, dict) or not peer.get('enabled', True):
            continue""",
       """        if not isinstance(peer, dict):
            continue""")]),

    ('W9  OpenWrt direct 模式不注入 WAN 直放行',
     TPL_ENGINE,
     [("""        if span_wan is not None and mode == 'direct':""",
       """        if span_wan is not None and mode == '__never__':""")]),

    ('W10 OpenWrt knock_required 模式也注入 WAN 直放行',
     TPL_ENGINE,
     [("""        if span_wan is not None and mode == 'direct':""",
       """        if span_wan is not None and mode in ('direct', 'knock_required'):""")]),

    ('W11 OpenWrt NAT masquerade 被改成 accept（WG 客户端回不了外网）',
     TPL_ENGINE,
     [("""                        '        ip saddr %s oifname $WAN_IF masquerade comment "wg-vpn-nat"'
                        % wg_net,""",
       """                        '        ip saddr %s oifname $WAN_IF accept comment "wg-vpn-nat"'
                        % wg_net,""")]),

    ('W12 云主机 direct 模式不注入 WG 端口直放行',
     TPL_ENGINE,
     [("""                if mode == 'direct':
                    new_lines.append(
                        '        udp dport %d accept comment "wg-vpn"' % port)""",
       """                if mode == '__never__':
                    new_lines.append(
                        '        udp dport %d accept comment "wg-vpn"' % port)""")]),

    ('W13 WG 关闭时不再原样返回（关闭仍会注入 nft 规则）',
     TPL_ENGINE,
     [("""    if str(variables.get('WG_ENABLED') or '').strip().lower() != 'true':
        return template""",
       """    if str(variables.get('WG_ENABLED') or '').strip().lower() != 'true':
        pass""")]),

    ('W14 面板允许网段的 allow_panel 判断反转（访问边界放宽/失效）',
     APP_PY,
     [("""        if isinstance(_wg_raw, dict) and _wg_raw.get('enabled') is True \\
                and _wg_raw.get('allow_panel') is True:""",
       """        if isinstance(_wg_raw, dict) and _wg_raw.get('enabled') is True \\
                and _wg_raw.get('allow_panel') is False:""")]),

    ('W15 /api/wg/config 同时绕过 before_request 与路由内两层鉴权',
     APP_PY,
     [("""    # 公开认证端点放行
    if path.startswith('/api/auth/'):
        return None""",
       """    # 公开认证端点放行
    if path.startswith('/api/auth/') or path.startswith('/api/wg/'):
        return None"""),
      ('''@app.route('/api/wg/config', methods=['GET'])
def api_wg_config_get():
    """读取 WireGuard 配置（脱敏）+ 环境/运行状态 + 推荐的 Endpoint。"""
    if not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401''',
       '''@app.route('/api/wg/config', methods=['GET'])
def api_wg_config_get():
    """读取 WireGuard 配置（脱敏）+ 环境/运行状态 + 推荐的 Endpoint。"""
    if False and not _is_authenticated():
        return jsonify({'success': False, 'code': 'AUTH_REQUIRED',
                        'message': '未登录'}), 401''')]),

    ('W16 knock_required 端口不再并入 @udp_services（敲门打不开 WG 端口）',
     APP_PY,
     [("""    _wg_knock_port = wg_vpn.wg_udp_knock_port(config)
    if _wg_knock_port:
        all_udp.add(_wg_knock_port)""",
       """    _wg_knock_port = wg_vpn.wg_udp_knock_port(config)
    if False and _wg_knock_port:
        all_udp.add(_wg_knock_port)""")]),

    ('W17 无 wg 工具时也尝试应用接口（丢掉安装提示）',
     APP_PY,
     [("""            if not warning:
                if env.get('ready'):
                    try:
                        wg_vpn.apply_interface(wg_now, secrets)
                        applied = True""",
       """            if not warning:
                if True:
                    try:
                        wg_vpn.apply_interface(wg_now, secrets)
                        applied = True""")]),

    ('W21 POST /api/wg/config 传给 apply_interface 的配置不含已有 peers（保存后清空内核设备）',
     APP_PY,
     [("""            if not warning:
                if env.get('ready'):
                    try:
                        wg_vpn.apply_interface(wg_now, secrets)
                        applied = True""",
       """            if not warning:
                if env.get('ready'):
                    try:
                        wg_vpn.apply_interface(clean, secrets)
                        applied = True""")]),

    ('W22 _wg_lan_cidr 退回旧逻辑（忽略真实探测 LAN 网段，客户端分流落到 192.168.4.0/24）',
     APP_PY,
     [("""    cfg = cfg if isinstance(cfg, dict) else {}
    detected = _auto_detect_network(cfg)
    net = _v4_net((detected or {}).get('LAN_SUBNET4'))""",
       """    cfg = cfg if isinstance(cfg, dict) else {}
    return cfg.get('lan_subnet4') or '192.168.1.0/24'
    detected = _auto_detect_network(cfg)
    net = _v4_net((detected or {}).get('LAN_SUBNET4'))""")]),

    ('W19 OpenWrt forward 的 wg-vpn-fwd 注入退回 hook + 1（排到黑名单之前）',
     TPL_ENGINE,
     [("        # 3) forward 链放行 wg 接口进出（必须排在黑名单与 invalid drop 之后）\n        span_fwd = _find_chain_span(lines, 'forward')\n        if span_fwd is not None:\n            anchor = _find_line_containing(\n                lines, span_fwd, 'ct state invalid drop')\n            if anchor is None:\n                anchor = _find_line_containing(\n                    lines, span_fwd,\n                    'ct state { established, related } accept')\n            if anchor is None:\n                anchor = _find_line_containing(\n                    lines, span_fwd, '[BLACKLIST6-FWD]')\n            if anchor is not None:",
       "        # 3) forward 链放行 wg 接口进出（必须排在黑名单与 invalid drop 之后）\n        span_fwd = _find_chain_span(lines, 'forward')\n        if span_fwd is not None:\n            anchor = _find_line_containing(\n                lines, span_fwd, 'type filter hook forward')\n            if anchor is not None:")]),

    ('W20 OpenWrt forward 的 wg-vpn-fwd 注入优先排到 established accept 之后（落到 invalid drop 之前）',
     TPL_ENGINE,
     [("            anchor = _find_line_containing(\n                lines, span_fwd, 'ct state invalid drop')\n            if anchor is None:\n                anchor = _find_line_containing(\n                    lines, span_fwd,\n                    'ct state { established, related } accept')",
       "            anchor = _find_line_containing(\n                lines, span_fwd,\n                'ct state { established, related } accept')\n            if anchor is None:\n                anchor = _find_line_containing(\n                    lines, span_fwd, 'ct state invalid drop')")]),

    ('W18 删除设备时不清理密钥文件（私钥/PSK 残留）',
     APP_PY,
     [("""        if peer_id in secrets.get('peers', {}):
            secrets['peers'].pop(peer_id, None)
            wg_vpn.save_wg_secrets(secrets)
            secret_cleared = True""",
       """        if peer_id in secrets.get('peers', {}):
            pass
            wg_vpn.save_wg_secrets(secrets)
            secret_cleared = True""")]),

    ('Q1  QR SVG 混入内联脚本（破坏 CSP 安全 / 无脚本契约）',
     QR_PY,
     [("""        '<path d="%s" fill="#000000"/></svg>'""",
       """        '<path d="%s" fill="#000000"/><script>alert(1)</script></svg>'""")]),

    ('Q2  QR 第二份格式位副本被破坏（独立解码器格式校验失败）',
     QR_PY,
     [("""        m.apply_mask(mask)
        m.draw_format_bits(mask)
        score = m.penalty_score()""",
       """        m.apply_mask(mask)
        m.draw_format_bits(mask)
        m.modules[8][len(m.modules) - 1] = not m.modules[8][len(m.modules) - 1]
        score = m.penalty_score()""")]),

    ('Q3  QR 纠错码字节被篡改（RS 校验失败 / 编码完整性失效）',
     QR_PY,
     [('    codewords = _encode_codewords(text, version)',
       '    codewords = _encode_codewords(text, version)\n    codewords[-1] ^= 0xFF')]),

    ('Q4  QR data URI 不再是 base64（前端 img 无法直接渲染）',
     QR_PY,
     [("""    return 'data:image/svg+xml;base64,' + base64.b64encode(
        svg.encode('utf-8')).decode('ascii')""",
       """    return 'data:image/svg+xml;charset=utf-8,' + base64.b64encode(
        svg.encode('utf-8')).decode('ascii')""")]),
]


def main():
    _install_fuse()
    print('=' * 66)
    print('WireGuard VPN 变异验证')
    print('=' * 66)

    print('\n=== 基线：未变异时测试必须全绿 ===')
    rc, out = run_tests()
    if rc != 0:
        print(out)
        print('\n[FAIL] 基线就不绿 —— 先修好再谈变异')
        return 2
    print('  [PASS] 基线通过')

    caught, missed, noanchor = 0, 0, []
    for name, path, edits in MUTATIONS:
        src = ORIG[path]
        ok = True
        for old, new in edits:
            if src.count(old) != 1:
                print('  [WARN] 锚点未命中 [%s]: 旧串出现 %d 次'
                      % (name, src.count(old)))
                ok = False
                break
            src = src.replace(old, new, 1)
        if not ok:
            noanchor.append(name)
            continue

        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(src)
        except OSError as e:
            print('  [WARN] %s  —— 写不进去: %s' % (name, e))
            noanchor.append(name)
            continue

        rc, out = run_tests()
        if _judge_capture(rc, out):
            first = next((l.strip() for l in out.splitlines()
                          if '[FAIL]' in l and '[PASS]' not in l), '')
            print('  [PASS] %s  —— 被捕获' % name)
            if first:
                print('      ↓ %s' % first[:140])
            caught += 1
        else:
            print('  [FAIL] %s  —— **漏网**（测试照样全绿）' % name)
            missed += 1

        how = restore_inplace(path, src, edits)
        if how.startswith('整体还原失败') or how.startswith('就地还原失败'):
            print('      [WARN] %s' % how)

    restore()

    total = len(MUTATIONS)
    print('\n变异 %d 处  捕获 %d  锚点未命中 %d'
          % (total, caught, len(noanchor)))
    if noanchor:
        print('  锚点未命中:', noanchor)
    print('全部变异均被捕获' if caught == total and not noanchor else '有变异漏过')

    if missed or noanchor:
        print('[FAIL] 有漏网或锚点未命中的变异 —— 这些缺陷从此没人守')
        return 1
    print('[PASS] 全部捕获')
    return 0


if __name__ == '__main__':
    sys.exit(main())
