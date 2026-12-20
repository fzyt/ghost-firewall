"""
模板引擎：读取 nftables.conf 模板，替换变量和日志开关，生成最终规则。
"""
import re
import os

import wg_vpn

TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), 'templates', 'nftables.conf')
# 云服务器模板（单网卡 Linux 云主机）。平台判定见 backend/platform_mode.py。
TEMPLATE_PATH_SERVER = os.path.join(os.path.dirname(__file__), 'templates', 'nftables-server.conf')

# 名单元素级 timeout 的上限（秒）。7 天。
# 为什么要有上限：这个秒数会被**原样拼进 nft 规则文本**，而规则集文件是
# `nft -f` 执行的 ⇒ 超大值会让 nft 拒绝加载**整份**规则集（连带所有规则
# 一起失效），不只是这一个元素失效。宁可丢弃这个元素，也不能拖垮整份规则。
LIST_ELEM_MAX_TIMEOUT = 604800

# 敲门协议切换（UDP → TCP）的规则表达式。
#
# 只认这 5 种敲门端口写法：{ $KNOCK1_PORT, …, $KNOCK4_PORT } 和
# $KNOCK1_PORT ~ $KNOCK4_PORT。模板里其它 udp dport 规则
# （DHCP 68/546/547、DNS 53、BOTNET-UDP、port1900、@udp_services）
# 一律不匹配 ⇒ 不会被误伤。
#
# 为什么必须匹配纯 SYN（tcp flags & (fin|syn|rst|ack) == syn）：
#   · 只让「握手开始的第一个 SYN」推进敲门状态机。泛匹配（tcp dport X）
#     会把后续的 ACK/数据/RST 也算成一次敲门 —— 敲门端口上若还跑着
#     别的服务，正常业务流量会被当成「敲错顺序」直接把来源拉黑；
#   · 链尾仍然是 drop（不回 SYN-ACK 也不回 RST）⇒ 对外保持隐身。
#
# ⚠️ 纯 SYN 匹配**挡不住客户端自己的 SYN 重传**（重传包仍是 SYN，照样
#   计入 @knock_rate4 的限流桶）。TCP 模式请用「每个端口只发一个包就
#   换端口」的客户端（hping3 --syn / nc -z -w 1），别用会重传的 connect()。
_KNOCK_UDP_RE = re.compile(
    r'udp dport\s+(\{\s*\$KNOCK1_PORT\s*,\s*\$KNOCK2_PORT\s*,\s*'
    r'\$KNOCK3_PORT\s*,\s*\$KNOCK4_PORT\s*\}|\$KNOCK[1-4]_PORT)(?![A-Za-z0-9_])')
_KNOCK_TCP_PREFIX = 'tcp flags & (fin|syn|rst|ack) == syn tcp dport '

# SPA 单包授权（fwknop 兼容）的放行规则与逐源限速集合。
#
# 为什么在**渲染阶段**注入而不是改模板文件：模板里的锚点行是变异脚本的
# 改写目标（tests/mutation_check_*.py 靠字符串锚点定位），动模板会打断
# 那些锚点；而「关掉 SPA 时渲染结果逐字节不变」也要求模板本身不被改。
#
# 2026-12-15 安全加固要点：
#   · 绝不匹配任意 jump knock\w* 再 count=1。OpenWrt 模板里输入链出现得
#     更早的是 chain input_lan 的 jump knock_lan，旧正则会误插到 LAN 链，
#     结果 WAN 侧永远走不到 SPA（公网不可达），LAN 反而放通。
#   · 只在目标 WAN 链里精确按 jump knock_wan_v4/v6（云主机：jump knock_v4/v6）
#     定位；目标链分别是 OpenWrt 的 input_wan 和云主机的 input。
#   · 限速必须挂在逐源 dynamic set 元素上（spa_rate4/spa_rate6）。规则级
#     limit 是全局单桶，任意公网 IP 超过阈值就能耗光令牌桶，让所有合法
#     SPA 包被丢弃（与敲门链 knock_rate4 的修复同理，见模板 48-68 行注释）。
#   · 关掉 SPA 时**原样返回** —— 渲染结果必须与改动前逐字节一致。
_SPA_RATE_SETS_BLOCK = """    set spa_rate4 {
        type ipv4_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 60s;
    }
    set spa_rate6 {
        type ipv6_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 60s;
    }"""
_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '
                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '
                    'limit rate 30/second burst 60 packets '
                    'accept comment "spa-fwknop-v4"')
_SPA_RULE_V6_FMT = ('        meta nfproto ipv6 udp dport %d '
                    'add @spa_rate6 { ip6 saddr limit rate 5/minute burst 5 packets } '
                    'limit rate 30/second burst 60 packets '
                    'accept comment "spa-fwknop-v6"')
# 停机隐身：watcher 停止或崩溃后，nft accept 仍会把包送进本机协议栈，
# UDP 62201 无监听 socket 时内核会回 ICMP Port Unreachable。该链只丢弃
# 发往 WAN（OpenWrt）或非回环（云主机）的端口不可达，避免外部据此探测。
_SPA_STEALTH_CHAIN_FMT = """    chain output_spa_stealth {
        type filter hook output priority filter; policy accept;
        %s icmp type destination-unreachable icmp code port-unreachable drop comment "spa-stealth-v4"
        %s icmpv6 type destination-unreachable icmpv6 code port-unreachable drop comment "spa-stealth-v6"
    }"""


def _spa_chain_spec(template):
    """按模板表名返回 (table_line, chain_name, jump4, jump6)；认不出返回 None。

    只认两份受控模板里的确切表名和链名，绝不靠模糊匹配 jump knock。
    """
    if re.search(r'^table inet ghost_fw \{$', template, re.M):
        return ('table inet ghost_fw {', 'input', 'knock_v4', 'knock_v6')
    if re.search(r'^table inet fw4 \{$', template, re.M):
        return ('table inet fw4 {', 'input_wan',
                'knock_wan_v4', 'knock_wan_v6')
    return None


def _find_chain_span(lines, chain_name):
    """返回链头/链尾在 lines 里的行号（含边界）；找不到返回 None。"""
    start = None
    hdr = re.compile(r'^\s*chain\s+' + re.escape(chain_name) + r'\s*\{\s*$')
    for i, line in enumerate(lines):
        if hdr.match(line):
            start = i
            break
    if start is None:
        return None
    depth = 0
    for j in range(start, len(lines)):
        raw = lines[j]
        if raw.lstrip().startswith('#'):
            continue
        depth += raw.count('{') - raw.count('}')
        if depth <= 0 and j > start:
            return (start, j)
    return None


def _find_table_close_line(lines, table_idx):
    """返回 table 定义对应的闭合花括号行号；找不到返回 None。"""
    depth = 0
    for i in range(table_idx, len(lines)):
        raw = lines[i]
        if raw.lstrip().startswith('#'):
            continue
        depth += raw.count('{') - raw.count('}')
        if depth <= 0 and i > table_idx:
            return i
    return None


def _find_spa_jump_line(lines, span, jump_name):
    """在指定链区间里找未注释的精确 jump 行。"""
    jump_re = re.compile(r'jump\s+' + re.escape(jump_name) + r'\s*$')
    for i in range(span[0] + 1, span[1]):
        line = lines[i]
        if line.lstrip().startswith('#'):
            continue
        if jump_re.search(line) and '$KNOCK1_PORT' in line:
            return i
    return None


def _inject_spa_rule(template, spa_enabled, spa_port):
    """SPA 开启时注入逐源限速集合与按协议分流的放行规则。

    关掉或端口非法时**原样返回** —— 渲染结果必须与改动前逐字节一致。
    目标链/跳转行找不到时也原样返回（fail-closed，绝不误插到别的链）。
    """
    if str(spa_enabled or '').strip().lower() != 'true':
        return template
    try:
        port = int(str(spa_port).strip())
    except (TypeError, ValueError):
        return template
    if port < 1 or port > 65535:
        return template
    spec = _spa_chain_spec(template)
    if spec is None:
        print('[WARN] 模板里认不出受控表名，SPA 放行规则未注入', flush=True)
        return template
    table_line, chain_name, jump4, jump6 = spec
    lines = template.split('\n')
    try:
        table_idx = lines.index(table_line)
    except ValueError:
        print('[WARN] 模板里找不到表定义行，SPA 放行规则未注入', flush=True)
        return template
    span = _find_chain_span(lines, chain_name)
    if span is None:
        print('[WARN] 模板里找不到 %s 链，SPA 放行规则未注入' % chain_name,
              flush=True)
        return template
    j4 = _find_spa_jump_line(lines, span, jump4)
    j6 = _find_spa_jump_line(lines, span, jump6)
    if j4 is None or j6 is None:
        print('[WARN] %s 链里找不到敲门跳转行，SPA 放行规则未注入' % chain_name,
              flush=True)
        return template
    table_close = _find_table_close_line(lines, table_idx)
    if table_close is None:
        print('[WARN] 模板里找不到表结束花括号，SPA 规则未注入', flush=True)
        return template
    if table_line == 'table inet fw4 {':
        oif = 'oifname $WAN_IF'
    else:
        oif = 'oifname != "lo"'
    lines[table_close:table_close] = (
        _SPA_STEALTH_CHAIN_FMT % (oif, oif)).split('\n')
    # 先插后面的行，避免前面的插入让行号偏移。
    lines[j6:j6] = [_SPA_RULE_V6_FMT % port]
    lines[j4:j4] = [_SPA_RULE_V4_FMT % port]
    lines[table_idx + 1:table_idx + 1] = _SPA_RATE_SETS_BLOCK.split('\n')
    return '\n'.join(lines)


def _find_jump_in_span(lines, span, jump_name):
    """在指定链区间里找未注释的精确 jump 行。"""
    jump_re = re.compile(r'jump\s+' + re.escape(jump_name) + r'\s*$')
    for i in range(span[0] + 1, span[1]):
        line = lines[i]
        if line.lstrip().startswith('#'):
            continue
        if jump_re.search(line):
            return i
    return None


def _find_line_containing(lines, span, needle):
    for i in range(span[0] + 1, span[1]):
        line = lines[i]
        if line.lstrip().startswith('#'):
            continue
        if needle in line:
            return i
    return None


def _inject_wg_rules(template, variables):
    """WireGuard 开启时按平台注入放行/转发/NAT 规则。

    WG 关闭或参数非法时**原样返回** —— 渲染结果必须与改动前逐字节一致。
    不动两份模板原文，只在渲染结果上做精准插入。
    """
    if str(variables.get('WG_ENABLED') or '').strip().lower() != 'true':
        return template
    iface = str(variables.get('WG_IFACE') or '').strip()
    port_s = str(variables.get('WG_PORT') or '').strip()
    subnet = str(variables.get('WG_SUBNET') or '').strip()
    mode = str(variables.get('WG_ACCESS_MODE') or 'direct').strip().lower()
    if not re.fullmatch(r'wg[0-9]{1,2}', iface):
        print('[WARN] WG_IFACE 非法，WireGuard 规则未注入', flush=True)
        return template
    try:
        port = int(port_s)
    except (TypeError, ValueError):
        port = 0
    if port < 1 or port > 65535:
        print('[WARN] WG_PORT 非法，WireGuard 规则未注入', flush=True)
        return template
    if mode not in ('direct', 'knock_required'):
        print('[WARN] WG_ACCESS_MODE 非法，WireGuard 规则未注入', flush=True)
        return template
    import ipaddress
    try:
        wg_net = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        wg_net = None
    if wg_net is None or wg_net.version != 4 \
            or wg_net.is_loopback or wg_net.is_link_local \
            or not wg_net.is_private:
        print('[WARN] WG_SUBNET 非法，WireGuard 规则未注入', flush=True)
        return template

    lines = template.split('\n')
    insertions = []  # (行号, [新行...])，应用时从后往前插

    if re.search(r'^table inet fw4 \{$', template, re.M):
        # 1) input_wan 直放行（仅 direct 模式）
        span_wan = _find_chain_span(lines, 'input_wan')
        if span_wan is not None and mode == 'direct':
            j4 = _find_jump_in_span(lines, span_wan, 'knock_wan_v4')
            if j4 is not None:
                insertions.append((j4, [
                    '        meta nfproto ipv4 udp dport %d accept comment "wg-vpn-v4"' % port,
                    '        meta nfproto ipv6 udp dport %d accept comment "wg-vpn-v6"' % port,
                ]))
        # 2) input 链放行 wg 接口
        span_in = _find_chain_span(lines, 'input')
        if span_in is not None:
            lan_jump = _find_line_containing(lines, span_in,
                                             'jump input_lan')
            if lan_jump is not None:
                insertions.append((lan_jump, [
                    '        iifname "%s" accept comment "wg-vpn-input"' % iface,
                ]))
        # 3) forward 链放行 wg 接口进出（必须排在黑名单与 invalid drop 之后）
        span_fwd = _find_chain_span(lines, 'forward')
        if span_fwd is not None:
            anchor = _find_line_containing(
                lines, span_fwd, 'ct state invalid drop')
            if anchor is None:
                anchor = _find_line_containing(
                    lines, span_fwd,
                    'ct state { established, related } accept')
            if anchor is None:
                anchor = _find_line_containing(
                    lines, span_fwd, '[BLACKLIST6-FWD]')
            if anchor is not None:
                insertions.append((anchor + 1, [
                    '        iifname "%s" accept comment "wg-vpn-fwd-in"' % iface,
                    '        oifname "%s" ct state established,related accept comment "wg-vpn-fwd-out"' % iface,
                ]))
        # 4) table ip nat postrouting 对 WG 网段做 masquerade
        try:
            nat_idx = lines.index('table ip nat {')
        except ValueError:
            nat_idx = None
        if nat_idx is not None:
            span_post = _find_chain_span(lines[nat_idx:], 'postrouting')
            if span_post is not None:
                span_post = (span_post[0] + nat_idx, span_post[1] + nat_idx)
                hook = _find_line_containing(
                    lines, span_post, 'type nat hook postrouting')
                if hook is not None:
                    insertions.append((hook + 1, [
                        '        ip saddr %s oifname $WAN_IF masquerade comment "wg-vpn-nat"'
                        % wg_net,
                    ]))
    elif re.search(r'^table inet ghost_fw \{$', template, re.M):
        span_in = _find_chain_span(lines, 'input')
        if span_in is not None:
            j4 = _find_jump_in_span(lines, span_in, 'knock_v4')
            if j4 is not None:
                new_lines = []
                if mode == 'direct':
                    new_lines.append(
                        '        udp dport %d accept comment "wg-vpn"' % port)
                new_lines.append(
                    '        iifname "%s" accept comment "wg-vpn-input"' % iface)
                insertions.append((j4, new_lines))
    else:
        print('[WARN] 模板里认不出受控表名，WireGuard 规则未注入', flush=True)
        return template

    if not insertions:
        print('[WARN] 未找到 WireGuard 规则注入锚点，规则未注入', flush=True)
        return template
    # 同一行号按原顺序写入；整体按行号倒序插入避免偏移。
    for idx in sorted({i for i, _ in insertions}, reverse=True):
        block = []
        for pos, new_lines in insertions:
            if pos == idx:
                block.extend(new_lines)
        lines[idx:idx] = block
    return '\n'.join(lines)


def _inject_wg_stealth_chain(template, variables):
    """WG direct 模式也注入 port-unreachable 隐身输出链。

    WG 未开启、非 direct 或 SPA 已注入时原样返回（SPA+WG 只保留一条链）。
    """
    wg_enabled = str(variables.get('WG_ENABLED') or '').strip().lower()
    if wg_enabled != 'true':
        return template
    wg_mode = str(variables.get('WG_ACCESS_MODE') or '').strip().lower()
    if wg_mode != 'direct':
        return template
    if 'chain output_spa_stealth' in template:
        return template
    spec = _spa_chain_spec(template)
    if spec is None:
        print('[WARN] 模板里认不出受控表名，WireGuard 隐身规则未注入', flush=True)
        return template
    table_line = spec[0]
    lines = template.split('\n')
    try:
        table_idx = lines.index(table_line)
    except ValueError:
        print('[WARN] 模板里找不到表定义行，WireGuard 隐身规则未注入', flush=True)
        return template
    table_close = _find_table_close_line(lines, table_idx)
    if table_close is None:
        print('[WARN] 模板里找不到表结束花括号，WireGuard 隐身规则未注入', flush=True)
        return template
    if table_line == 'table inet fw4 {':
        out_if = 'oifname $WAN_IF'
    else:
        out_if = 'oifname != "lo"'
    chain_text = _SPA_STEALTH_CHAIN_FMT % (out_if, out_if)
    lines[table_close:table_close] = chain_text.split('\n')
    return '\n'.join(lines)


def split_list_elem(raw):
    """把名单元素的中间形态拆成 (ip, timeout_clause)。

    两种形态：
      '1.2.3.4'              → 普通元素，用 set 声明里的默认 timeout
      '1.2.3.4 timeout 600s' → 元素级 timeout（手动加的短期白名单）

    为什么要有这个中间形态：名单文件（lists.json）里存的**始终是纯 IP**，
    元素级 timeout 单独存在 config 的 whitelist_ttls 里（见 app.py）。
    渲染前才把两者合成这个形态 ⇒ 渲染层只认一种写法，名单文件格式不变。

    ⚠ timeout_clause 会被**原样拼进 nft 规则文本** ⇒ 解析不出来就整个
    元素丢弃，绝不「尽力而为」放行。
    """
    s = str(raw).strip()
    if not s:
        return None, ''
    parts = s.split()
    if len(parts) == 1:
        return parts[0], ''
    if len(parts) == 3 and parts[1] == 'timeout':
        secs = parts[2]
        # nft 的元素级 timeout 写法是 'timeout 600s'；裸数字也收。
        # 只认 's' 这一个单位 —— 'm'/'h' 是 set 声明里的写法，元素级用不上，
        # 放进来只会让「秒数」这个语义变得含糊。
        if secs.endswith('s'):
            secs = secs[:-1]
        # isdigit() 对全角数字也 True（'１'.isdigit() == True），而 int() 会
        # 把它悄悄转成 1 ⇒ 必须额外要求 ASCII。
        if not (secs.isascii() and secs.isdigit()):
            return None, ''
        n = int(secs)
        if n <= 0 or n > LIST_ELEM_MAX_TIMEOUT:
            return None, ''
        return parts[0], f' timeout {n}s'
    return None, ''


def load_template(platform=None):
    """读取原始模板。platform='linux_server' 时用云服务器模板。

    注意：平台判定只认显式信号（platform_mode.get_platform）：环境变量或
    配置里的 platform 字段。绝不靠「有没有 /etc/openwrt_release」猜 ——
    开发机就是 Ubuntu，那样判会让所有 OpenWrt 场景误切到云服务器模板。
    """
    path = TEMPLATE_PATH_SERVER if platform == 'linux_server' else TEMPLATE_PATH
    with open(path, 'r') as f:
        return f.read()


def _china_filter_block(platform):
    """国外 IP 拦截规则块（不带日志的那一版）。

    OpenWrt 绑在 WAN 口上；云服务器是单网卡、没有「WAN 口」这回事，
    而且接口名随云厂商变（ens3 / eth0 / enp0s3 …）⇒ 不绑接口，
    只按源地址判断。
    """
    pfx = '' if platform == 'linux_server' else 'iifname $WAN_IF '
    return ('        #%sip saddr != @china_ipv4 log prefix "[FOREIGN-SCAN] " drop\n'
            '        %sip saddr != @china_ipv4 drop' % (pfx, pfx))


def _china_log_block(platform):
    """国外 IP 拦截规则块（带日志的那一版）。"""
    pfx = '' if platform == 'linux_server' else 'iifname $WAN_IF '
    return ('        %sip saddr != @china_ipv4 log prefix "[FOREIGN-SCAN] " drop\n'
            '        #%sip saddr != @china_ipv4 drop' % (pfx, pfx))


def _apply_knock_protocol(template, protocol):
    """把敲门规则从 UDP 换成 TCP（只匹配纯 SYN 包）。

    protocol 不是 'tcp' 时**原样返回** —— UDP 模式的渲染结果必须与
    改动前逐字节一致（OpenWrt 既有行为一个字都不能动）。

    为什么可以在变量替换之前做：模板里的敲门端口是 `$KNOCK1_PORT` 这种
    **引用**，变量替换只改 `define KNOCK1_PORT = 1` 那一行本身
    （见本文件第 3 步），规则正文里的引用原样保留 ⇒ 两种顺序都能准确命中。
    """
    if str(protocol or '').strip().lower() != 'tcp':
        return template
    out = []
    for line in template.split('\n'):
        # 注释行不动：模板里有被注释掉的敲门示例（UDP 写法）。
        if line.lstrip().startswith('#'):
            out.append(line)
            continue
        out.append(_KNOCK_UDP_RE.sub(lambda m: _KNOCK_TCP_PREFIX + m.group(1), line))
    return '\n'.join(out)


_TOTP_KNOCK_GROUP_RE = re.compile(
    r'\{\s*\$KNOCK1_PORT\s*,\s*\$KNOCK2_PORT\s*,\s*'
    r'\$KNOCK3_PORT\s*,\s*\$KNOCK4_PORT\s*\}')
_TOTP_KNOCK_SINGLE_RE = re.compile(r'\$KNOCK([1-4])_PORT(?![A-Za-z0-9_])')


def _parse_totp_ports(raw, name):
    s = str(raw or '').strip()
    if not s:
        print('[WARN] %s 为空，TOTP 动态敲门集合未注入' % name, flush=True)
        return None
    ports = []
    for tok in s.split(','):
        t = tok.strip()
        if not t or not (t.isascii() and t.isdigit()) or len(t) > 5:
            print('[WARN] %s 非法，TOTP 动态敲门集合未注入' % name, flush=True)
            return None
        n = int(t)
        if not 1 <= n <= 65535:
            print('[WARN] %s 越界，TOTP 动态敲门集合未注入' % name, flush=True)
            return None
        if n not in ports:
            ports.append(n)
    if not ports:
        print('[WARN] %s 为空，TOTP 动态敲门集合未注入' % name, flush=True)
        return None
    ports.sort()
    return ports


def _apply_totp_knock_mode(template, variables):
    """TOTP 动态端口敲门：注入 5 个内核 set 并把敲门端口引用换成 @set。

    默认关闭时原样返回 —— 渲染结果必须与改动前逐字节一致。
    开启时只改受控表内的非注释行，define 行不受影响。
    """
    if str(variables.get('TOTP_KNOCK_ENABLED') or '').strip().lower() != 'true':
        return template
    sets = {}
    for key, var_name in (('all', 'TOTP_ALL_PORTS'),
                          ('k1', 'TOTP_K1_PORTS'),
                          ('k2', 'TOTP_K2_PORTS'),
                          ('k3', 'TOTP_K3_PORTS'),
                          ('k4', 'TOTP_K4_PORTS')):
        ports = _parse_totp_ports(variables.get(var_name), var_name)
        if ports is None:
            return template
        sets[key] = ports
    spec = _spa_chain_spec(template)
    if spec is None:
        print('[WARN] 模板里认不出受控表名，TOTP 动态敲门集合未注入', flush=True)
        return template
    table_line = spec[0]
    lines = template.split('\n')
    try:
        table_idx = lines.index(table_line)
    except ValueError:
        print('[WARN] 模板里找不到表定义行，TOTP 动态敲门集合未注入', flush=True)
        return template
    table_close = _find_table_close_line(lines, table_idx)
    if table_close is None:
        print('[WARN] 模板里找不到表结束花括号，TOTP 动态敲门集合未注入', flush=True)
        return template
    for i in range(table_idx + 1, table_close):
        line = lines[i]
        if line.lstrip().startswith('#') or '$KNOCK' not in line:
            continue
        line = _TOTP_KNOCK_GROUP_RE.sub('@totp_knock_all', line)
        line = _TOTP_KNOCK_SINGLE_RE.sub(
            lambda m: '@totp_knock' + m.group(1), line)
        lines[i] = line
    block_lines = []
    for set_name, key in (('totp_knock_all', 'all'),
                          ('totp_knock1', 'k1'),
                          ('totp_knock2', 'k2'),
                          ('totp_knock3', 'k3'),
                          ('totp_knock4', 'k4')):
        elems = ', '.join(str(p) for p in sets[key])
        block_lines.extend([
            '    set %s {' % set_name,
            '        type inet_service;',
            '        flags interval;',
            '        elements = { %s }' % elems,
            '    }',
        ])
    lines[table_close:table_close] = block_lines
    return '\n'.join(lines)


def _inject_standalone_public_rules(template, variables):
    """独立反代 public_direct 端口：在敲门跳转之前直接放行。

    STANDALONE_PUBLIC_TCP_PORTS 为空时**原样返回** —— 没有启用公网直放
    规则时渲染结果必须与改动前逐字节一致。

    插入位置：目标链（OpenWrt input_wan / 云主机 input）中的敲门跳转行
    之前 —— 黑名单与国外 IP 拦截在链里更靠前，因此仍然先于直放生效。
    """
    raw = str(variables.get('STANDALONE_PUBLIC_TCP_PORTS') or '').strip()
    if not raw:
        return template
    ports = []
    for tok in raw.split(','):
        s = tok.strip()
        if not (s.isascii() and s.isdigit()) or len(s) > 5:
            print('[WARN] STANDALONE_PUBLIC_TCP_PORTS 非法，独立反代直放规则未注入',
                  flush=True)
            return template
        n = int(s)
        if n < 1 or n > 65535:
            print('[WARN] STANDALONE_PUBLIC_TCP_PORTS 越界，独立反代直放规则未注入',
                  flush=True)
            return template
        if n not in ports:
            ports.append(n)
    if not ports:
        return template
    ports.sort()
    spec = _spa_chain_spec(template)
    if spec is None:
        print('[WARN] 模板里认不出受控表名，独立反代直放规则未注入', flush=True)
        return template
    _table_line, chain_name, jump4, jump6 = spec
    lines = template.split('\n')
    span = _find_chain_span(lines, chain_name)
    if span is None:
        print('[WARN] 模板里找不到 %s 链，独立反代直放规则未注入' % chain_name,
              flush=True)
        return template
    idx = _find_jump_in_span(lines, span, jump4)
    if idx is None:
        idx = _find_jump_in_span(lines, span, jump6)
    if idx is None:
        print('[WARN] %s 链里找不到敲门跳转行，独立反代直放规则未注入' % chain_name,
              flush=True)
        return template
    if len(ports) == 1:
        expr = 'tcp dport %d' % ports[0]
    else:
        expr = 'tcp dport { ' + ', '.join(str(p) for p in ports) + ' }'
    rule = '        %s accept comment "standalone-rp-public"' % expr
    lines[idx:idx] = [rule]
    return '\n'.join(lines)


_KNOCK_JUMP_RE = re.compile(
    r'\bjump\s+(?:knock_wan_v4|knock_wan_v6|knock_lan|knock_v4|knock_v6)\s*$')


def _apply_knock_disabled(template, variables):
    """关闭端口敲门时移除受控表输入链里的所有敲门跳转行。

    必须在 SPA / WireGuard / 独立反代规则注入完成之后调用：这些注入都以
    jump knock_* 行作为锚点，先删跳转会让它们找不到插入位置。
    KNOCK_ENABLED 缺省或不是 false 时原样返回，保证既有渲染逐字节不变。
    """
    if str(variables.get('KNOCK_ENABLED') or 'true').strip().lower() != 'false':
        return template
    if not (re.search(r'^table inet ghost_fw \{$', template, re.M)
            or re.search(r'^table inet fw4 \{$', template, re.M)):
        print('[WARN] 模板里认不出受控表名，关闭敲门的跳转移除未执行', flush=True)
        return template
    lines = template.split('\n')
    remove = set()
    for cname in ('input_wan', 'input_lan', 'input'):
        span = _find_chain_span(lines, cname)
        if span is None:
            continue
        for i in range(span[0] + 1, span[1]):
            line = lines[i]
            if line.lstrip().startswith('#'):
                continue
            if _KNOCK_JUMP_RE.search(line):
                remove.add(i)
    if not remove:
        return template
    return '\n'.join(l for i, l in enumerate(lines) if i not in remove)


def generate_rules(variables, log_switches, list_elements=None):
    """
    根据变量和日志开关生成最终规则。

    variables: dict - 变量名到值的映射
    log_switches: dict - 日志开关名到布尔值的映射
    list_elements: dict - 名单成员 {allowed4:[...], blacklist4:[...], ...}，
                    用于在规则重建后把黑/白名单回填回 set（见 _inject_list_elements）

    返回: str - 生成的 nftables 规则文本
    """
    platform = variables.get('PLATFORM', 'openwrt')
    template = load_template(platform)

    # SPA 单包授权：开启时插一行限速放行规则。
    #
    # 顺序很关键：必须在 _apply_knock_protocol **之前**注入 ——
    # TCP 模式会把敲门那行改写成 'tcp flags & ... tcp dport {...}'，
    # 之后再找锚点就找不到了。而 SPA 这一行是纯 UDP 的，
    # 不会被敲门协议改写（那条正则只认 $KNOCK 开头的端口）。
    template = _inject_spa_rule(template, variables.get('SPA_ENABLED'),
                                variables.get('SPA_PORT'))

    # WireGuard：按平台注入放行/转发/NAT 规则（关闭时原样返回）。
    template = _inject_wg_rules(template, variables)
    # WG direct 模式下同样抑制 port-unreachable，避免未拉起时被 UDP 探测发现。
    template = _inject_wg_stealth_chain(template, variables)

    # 敲门协议：tcp 时把敲门规则从 UDP 换成 TCP（只匹配纯 SYN）。
    # udp（缺省）时这里是空操作 ⇒ 渲染结果与改动前逐字节一致。
    template = _apply_knock_protocol(template, variables.get('KNOCK_PROTOCOL', 'udp'))

    # TOTP 动态端口敲门：注入 5 个 set 并替换受控敲门链里的端口引用。
    # 关闭时原样返回，保证默认输出逐字节不变。
    template = _apply_totp_knock_mode(template, variables)

    # 独立反代 public_direct 端口：在敲门跳转之前放行（空串时原样返回）。
    template = _inject_standalone_public_rules(template, variables)

    # 关闭端口敲门：移除敲门入口跳转（必须排在所有以 jump knock_* 为锚点的注入之后）。
    template = _apply_knock_disabled(template, variables)

    # 0. 处理中国IP拦截开关（在日志开关之前，因为日志开关依赖这些行）
    if variables.get("CHINA_IP_BLOCK") == "true":
        template = template.replace("# CHINA_IP_SET_BLOCK",
            "    # 中国IP集合，根据集合文件自动更新\n    set china_ipv4 {\n        type ipv4_addr;\n        flags interval;\n    }")
        template = template.replace("# CHINA_IP_FILTER_BLOCK",
                                   _china_filter_block(platform))
        template = template.replace("# CHINA_IP_INCLUDE_BLOCK",
            '# 包含中国IP列表\ninclude "/etc/nftables/china-ips.nft"')
    else:
        template = template.replace("# CHINA_IP_SET_BLOCK", "")
        template = template.replace("# CHINA_IP_FILTER_BLOCK", "")
        template = template.replace("# CHINA_IP_INCLUDE_BLOCK", "")

    # 1. 处理日志开关
    # 逻辑：模板中注释行（带日志版）在前，启用行（无日志版）在后
    # 开关打开时：取消注释带日志行，注释掉无日志行

    # 境外IP拦截日志
    if log_switches.get("foreign_scan_log"):
        template = template.replace(_china_filter_block(platform),
                                   _china_log_block(platform))

    # WAN拒绝流量日志
    if log_switches.get("wan_drop_log"):
        template = template.replace(
            "        #meta nfproto ipv6 log prefix \"[IPv6-WAN-DROP] \" drop\n        #meta nfproto ipv4 log prefix \"[IPv4-WAN-DROP] \" drop\n        #以上是下面带日志的平替，需要查看拦截调试的时候解除注释\n        meta nfproto ipv6 drop\n        meta nfproto ipv4 drop",
            "        meta nfproto ipv6 log prefix \"[IPv6-WAN-DROP] \" drop\n        meta nfproto ipv4 log prefix \"[IPv4-WAN-DROP] \" drop\n        #以上是下面带日志的平替，需要查看拦截调试的时候解除注释\n        #meta nfproto ipv6 drop\n        #meta nfproto ipv4 drop"
        )

    # LAN拒绝流量日志：由 LAN_MODE_BLOCK 统一处理（在下方）

    # IPv6 WAN→LAN 访问日志
    if log_switches.get("ipv6_wan_lan_log"):
        template = template.replace(
            "#iifname $WAN_IF oifname $LAN_IF meta nfproto ipv6 \\\n        #    log prefix \"[IPv6-WAN-to-LAN-ATTEMPT] \"",
            "iifname $WAN_IF oifname $LAN_IF meta nfproto ipv6 \\\n            log prefix \"[IPv6-WAN-to-LAN-ATTEMPT] \""
        )

    # 2. 替换动态规则块（IPv6 集合、转发、拒绝规则，需在 FORWARD/NAT 之前）
    # RULESET_PREAMBLE 决定「清空到什么程度」，由 deploy_mode 决定：
    #   openwrt       → flush ruleset：接管整机规则集（项目核心设计，见审查记录 N-1）
    #   linux_gateway → 只重建本项目自己的表/链，绝不碰宿主机上 Docker /
    #                   管理员自建的其他规则
    # 默认走 openwrt 分支：即使变量缺失也不会退化成「不清理」导致重复应用失败。
    #
    # ⚠️ linux_gateway 分支的三条硬约束（Shannon 渗透测试 P0-8，2026-10-29
    #    在 .233 的隔离 netns 里用产品真实输出实测得出）：
    #
    # ① 必须先 `table inet fw4 { }` 再 flush。
    #    `flush table X` 在表**不存在**时报错：
    #      Error: No such file or directory; did you mean table 'fw4' in family inet?
    #    ⇒ 原版 preamble（只有一句 flush table inet fw4）在**首次部署**时
    #      整个规则集加载失败。这是原版里一直没被发现的问题。
    #
    # ② `table ip nat` 也必须清。
    #    nft 的 ruleset 文件里写 `table ip nat { chain prerouting { ... } }`
    #    是**往已有表里合并**，不是替换 —— 只有显式 flush/delete 才清空。
    #    原版只 flush 了 fw4，于是 `table ip nat` 里那些
    #      iifname $WAN_IF tcp dport { 41820 } dnat to 192.168.100.10
    #    之类的端口转发规则**永久残留**：用户在面板上删了转发规则、面板也
    #    显示已移除，内核里的 DNAT 还在跑 → 外网照样能连进内网。
    #    同理 postrouting 链里的 masquerade / MSS 钳制每 apply 叠加一份。
    #
    # ③ **不能**用 `flush table ip nat`。
    #    `table ip nat` 是宿主机上的**标准 NAT 表**，Docker / iptables-nft
    #    的规则都在里面（Docker 用大写 PREROUTING/DOCKER/POSTROUTING 链）。
    #    flush 整张表会把 Docker 的端口转发一起清掉 —— 实测：
    #      chain PREROUTING { ... }   ← Docker 的 dnat 规则没了
    #      chain POSTROUTING { ... }  ← Docker 的 masquerade 没了
    #    这与 linux_gateway 分支的设计原则（只重建本项目自己的东西，
    #    见 README「已预留 deploy_mode=linux_gateway（只重建自有表）」）
    #    直接冲突。
    #
    # ⇒ 采用「只重建本项目自己那两条链」的写法：
    #      先把这两条链**建出来**（delete 要求链存在，否则报错），
    #      再 delete 掉（连同里面的陈旧规则），模板正文随后重新定义它们。
    #
    #    为什么用 delete 而不是 flush chain：
    #      · flush chain 保留链对象和 hook ⇒ **preamble 里的 hook 声明
    #        才是最终生效的那个**。模板里 hook 一改（优先级/类型）而
    #        preamble 没跟上，实测直接 `Error: File exists` → 整个规则集
    #        apply 失败。
    #      · delete 把链整个删掉再由模板重建 ⇒ **模板永远是权威**，
    #        preamble 里那几行只是「让 delete 不报错」的脚手架，写错了
    #        也没有任何副作用。
    #
    #    同事务内 delete + 重建实测无空档：`nft -f` 整个文件是一个
    #    netlink 事务，实测 60 次连续 apply 违规连接 0 次、长连接中断 0 次
    #    （用「独立一次 nft 调用制造真实空档」做正控制，证明检测有效）。
    #    已建立的 TCP 连接也不受影响 —— conntrack 表不会因为规则集
    #    替换而清空，规则只作用于新的包。
    #
    # ⚠️ 下面 preamble 里那两条链的 hook 声明必须与
    #    templates/nftables.conf 里 `table ip nat` 的定义保持一致。
    #    tests/test_linux_gateway_preamble.py 里有断言盯着这件事
    #    （包括「模板里 table ip nat 的每一条链都必须被 preamble delete」，
    #    否则将来加第三条链忘了 delete，累积 bug 就复活了）。
    #
    # ⚠️ **链所有权假设**（DeepSeek 独立审查提出，已写进 README）：
    #    linux_gateway 模式**声称拥有 `table ip nat` 里这两条小写链** ——
    #    应用规则时它们会被整条删除再重建。
    #    Docker / iptables-nft 用的是**大写**链名（PREROUTING / DOCKER /
    #    POSTROUTING），大小写敏感，不会被碰到。
    #    但 nftables 官方示例里的经典 NAT 用例同样是**小写** `postrouting`
    #    —— 宿主机管理员手写的 ruleset 或其它 nft 原生工具若也用了小写
    #    链名，首次 apply 时那些规则会被一起删掉。宿主机有自定义 nft
    #    规则时请先确认。大版本可考虑改用专属链名（如 nftweb_prerouting）
    #    彻底消除共享命名空间。
    deploy_mode = variables.get("DEPLOY_MODE", "openwrt")
    if deploy_mode == "linux_gateway":
        preamble = (
            "# deploy_mode=linux_gateway: 仅重建本项目自己的表和链，\n"
            "# 不清空宿主机全局 ruleset（否则会连带清掉 Docker 等其他规则）\n"
            "#\n"
            "# ① 先建空表再 flush：flush table X 在表不存在时报错，\n"
            "#    原版在这里会「首次部署整个规则集加载失败」。\n"
            "table inet fw4 { }\n"
            "flush table inet fw4\n"
            "#\n"
            "# ② 只重建本项目自己那两条链：table ip nat 是宿主机标准 NAT 表，\n"
            "#    Docker 的规则也在里面（flush 整张表会打断 Docker 转发）。\n"
            "#    先建出来（delete 要求链存在），再 delete —— 连同里面\n"
            "#    用户早已删除、但仍留在内核里继续生效的端口转发规则。\n"
            "#    模板正文随后重新定义这两条链。\n"
            "table ip nat {\n"
            "    chain prerouting {\n"
            "        type nat hook prerouting priority dstnat;\n"
            "    }\n"
            "    chain postrouting {\n"
            "        type nat hook postrouting priority srcnat;\n"
            "    }\n"
            "}\n"
            "delete chain ip nat prerouting\n"
            "delete chain ip nat postrouting"
        )
    else:
        preamble = (
            "# deploy_mode=openwrt: 接管整机规则集，fw4 已被本项目停用\n"
            "flush ruleset"
        )
    template = template.replace("# RULESET_PREAMBLE", preamble)

    template = template.replace("# PORT_SETS_BLOCK", variables.get("PORT_SETS_BLOCK", ""))
    template = template.replace("# IPV6_SETS_BLOCK", variables.get("IPV6_SETS_BLOCK", ""))
    template = template.replace("# IPV6_FWD_RULES_BLOCK", variables.get("IPV6_FWD_RULES_BLOCK", ""))
    template = template.replace("# IPV6_DEN_RULES_BLOCK", variables.get("IPV6_DEN_RULES_BLOCK", ""))
    template = template.replace("# IPV6_LAN_WAN_DNS_BLOCK", variables.get("IPV6_LAN_WAN_DNS_BLOCK", ""))
    template = template.replace("# DNS_LAN_BLOCK", variables.get("DNS_LAN_BLOCK", ""))
    template = template.replace("# DNS_HIJACK_FWD_BLOCK", variables.get("DNS_HIJACK_FWD_BLOCK", ""))
    template = template.replace("# DNS_HIJACK_NAT_BLOCK", variables.get("DNS_HIJACK_NAT_BLOCK", ""))

    # 服务器 SSH 直放规则：只有云服务器模板里有这个占位符（OpenWrt 模板
    # 没有 ⇒ 这里的 replace 是空操作，既有 OpenWrt 路径完全不变）。
    template = template.replace("# SERVER_SSH_RULE_BLOCK",
                               variables.get("SERVER_SSH_RULE_BLOCK", ""))

    # LAN 模式切换 + LAN 自定义放行端口
    access_mode = variables.get("ACCESS_MODE", "trusted")
    lan_allowed_rules = variables.get("LAN_ALLOWED_RULES", "")
    if access_mode == "lan":
        lan_block = "        # LAN 模式：内网默认放行\n        meta nfproto ipv6 accept\n        meta nfproto ipv4 accept"
    elif log_switches.get("lan_drop_log"):
        # 信任模式 + 开启LAN丢弃日志
        lan_block = (f"{lan_allowed_rules}\n"
            "        # 信任模式：内网默认丢弃（带日志），仅放行基础协议 + 自定义端口 + 敲门/信任IP\n"
            "        meta nfproto ipv6 log prefix \"[IPv6-LAN-DROP] \" drop\n"
            "        meta nfproto ipv4 log prefix \"[IPv4-LAN-DROP] \" drop")
    else:
        # 信任模式：默认丢弃
        lan_block = (f"{lan_allowed_rules}\n"
            "        # 信任模式：内网默认丢弃，仅放行基础协议 + 自定义端口 + 敲门/信任IP\n"
            "        meta nfproto ipv6 drop\n"
            "        meta nfproto ipv4 drop")
    template = template.replace("# LAN_MODE_BLOCK", lan_block)

    # 白名单访问端口日志
    if log_switches.get("whitelist_access_log"):
        template = template.replace(
            "        # IPv4授权访问\n"
            "        #ip saddr @allowed4 tcp dport @tcp_services log prefix \"[I4-ALV-T] \" accept\n"
            "        #ip saddr @allowed4 udp dport @udp_services log prefix \"[I4-ALV-UDP] \" accept\n"
            "        ip saddr @allowed4 tcp dport @tcp_services accept\n"
            "        ip saddr @allowed4 udp dport @udp_services accept\n"
            "\n"
            "        # IPv6授权访问\n"
            "        #ip6 saddr @allowed6 tcp dport @tcp_services log prefix \"[I6-ALV-T] \" accept\n"
            "        #ip6 saddr @allowed6 udp dport @udp_services log prefix \"[I6-ALV-UDP] \" accept\n"
            "        ip6 saddr @allowed6 tcp dport @tcp_services accept\n"
            "        ip6 saddr @allowed6 udp dport @udp_services accept",
            "        # IPv4授权访问\n"
            "        ip saddr @allowed4 tcp dport @tcp_services log prefix \"[I4-ALV-T] \" accept\n"
            "        ip saddr @allowed4 udp dport @udp_services log prefix \"[I4-ALV-UDP] \" accept\n"
            "        #ip saddr @allowed4 tcp dport @tcp_services accept\n"
            "        #ip saddr @allowed4 udp dport @udp_services accept\n"
            "\n"
            "        # IPv6授权访问\n"
            "        ip6 saddr @allowed6 tcp dport @tcp_services log prefix \"[I6-ALV-T] \" accept\n"
            "        ip6 saddr @allowed6 udp dport @udp_services log prefix \"[I6-ALV-UDP] \" accept\n"
            "        #ip6 saddr @allowed6 tcp dport @tcp_services accept\n"
            "        #ip6 saddr @allowed6 udp dport @udp_services accept"
        )

    # 3. 替换动态转发规则块
    template = template.replace("# FORWARD_RULES_BLOCK", variables.get("FORWARD_RULES_BLOCK", ""))
    template = template.replace("# NAT_RULES_BLOCK", variables.get("NAT_RULES_BLOCK", ""))

    # 3. 替换变量（define KEY = value 格式）
    for key, value in variables.items():
        # 列表类型：转 nftables 集合语法 { elem1, elem2, ... }
        # 例: ["192.168.1.1", "192.168.1.2"] → { 192.168.1.1, 192.168.1.2 }
        if isinstance(value, list):
            # 空列表 / 全是空字符串：跳过替换，保留模板的原始占位符
            non_empty = [e for e in value if str(e).strip()]
            if not non_empty:
                continue
            elements = []
            for elem in non_empty:
                if isinstance(elem, str):
                    # 数字字符串保持原样，否则加引号
                    if elem.isdigit():
                        elements.append(elem)
                    else:
                        elements.append(f'"{elem}"')
                else:
                    elements.append(str(elem))
            value = '{ ' + ', '.join(elements) + ' }'
        # 空值保护：保留引号避免 nftables 解析错误（空值也必须是 ""）
        elif value == "":
            value = '""'
        # 单行匹配
        # 用 lambda 传 replacement：re.sub 会把 replacement 里的 \1 \g<name> \ 当作
        # 替换指令解析，变量值里只要有一个反斜杠就会抛 re.error 让整个规则生成失败。
        pattern = rf'define {key}\s*=\s*.+'
        new_line = f'define {key} = {value}'
        template = re.sub(pattern, lambda _m, _n=new_line: _n, template)

    # 4. 信任 IP 相关规则：条件生成
    #
    # TRUSTED_IP4/6 现在是 fail-closed 的（_safe_ip(..., strict=True)）：
    # 用户填错或清空时返回空串。模板里若还硬写 `ip saddr $TRUSTED_IP4 accept`，
    # 空串会展开成 `ip saddr "" accept` —— nft 语法错误，整套规则加载失败。
    # 所以这两处必须按「有没有配」来生成。
    trusted4 = str(variables.get('TRUSTED_IP4', '') or '').strip()
    trusted6 = str(variables.get('TRUSTED_IP6', '') or '').strip()

    accept_lines = ['        # 未配置信任IP：不生成该放行规则（fail-closed）']
    if trusted4:
        accept_lines.append(f'        ip saddr {trusted4} accept')
    if trusted6:
        accept_lines.append(f'        ip6 saddr {trusted6} accept')
    template = template.replace('__TRUSTED_ACCEPT_BLOCK__', '\n'.join(accept_lines))

    # 敲门链：没有信任 IP 时去掉 `ip saddr != $TRUSTED_IP4` 条件，
    # 让所有来源都走正常敲门流程（而不是留下一条恒真的判断）。
    guard = f'ip saddr != {trusted4}' if trusted4 else ''
    template = template.replace('__TRUSTED_GUARD__', guard)

    # 4.5 LAN→WAN 普通流量放行：条件生成
    #
    # 原来是模板里一条无条件 `iifname $LAN_IF oifname $WAN_IF accept`，
    # 紧跟在两条 DNS 定向放行之后 —— 它无条件为真，把上面「内网只能访问
    # 指定 DNS」的收紧整个吃掉，内网可以随便指向任意 DNS。
    # 现在：dns_lan_resolver_enabled 打开时，本机做 DNS 递归解析，
    # 只放行「指向路由器自己」的 DNS，不放行直连公网 DNS；
    # 关闭时才放行普通 LAN→WAN（保持原有默认行为，不擅自改变用户意图）。
    # ⚠️ 这里**无条件**放行普通 LAN→WAN 流量（2026-12-12 修）。
    #
    #    原来按 DNS_LAN_RESOLVER_ENABLED 分支：开关打开时**不生成**这条 accept，
    #    只留一条 IPv4 DNS drop。但 forward 链末尾还有 `meta nfproto ipv4/ipv6 drop`
    #    兜底 ⇒ **所有** LAN→WAN 流量全被丢 ⇒ 内网直接断网。
    #    （.193 现网 dns_lan_resolver_enabled=true，一旦下发新规则集就会中招；
    #    netns 模拟实测：LAN→WAN TCP 80 超时，而规则里没有任何一条要拦它。）
    #
    #    DNS 防绕过不该由这个开关管 —— 它由 dns_hijack_mode（off/drop/redirect）
    #    驱动，规则在 DNS_HIJACK_FWD_BLOCK 里生成（IPv4 + IPv6 都管），
    #    且位置就在本条 accept **之前** ⇒ 限制先判、放行后判，两者不打架。
    general = '        # 允许其他所有LAN→WAN\n        iifname $LAN_IF oifname $WAN_IF accept'
    template = template.replace('# LAN_WAN_GENERAL_BLOCK\n', '')
    template = template.replace('# LAN_WAN_GENERAL_BLOCK', '')
    template = template.replace('__LAN_WAN_GENERAL__', general)

    # 5. 名单元素回填
    #
    # 为什么需要：模板以 `flush ruleset` 开头，完全重建 table inet fw4。
    # 黑/白名单的成员此前只存在于内核 set 里，用户点「应用规则」或重启
    # 触发重建时，整个 set 变回空声明 —— 名单静默清空，用户毫无感知。
    # 所以成员必须落盘，在每次生成规则时回填进 set 声明体内。
    template = _inject_list_elements(template, list_elements or {})

    return template


def _format_set_elements(elements):
    """把一批 IP 渲染成 nft set 的 elements 声明。

    注意必须带 `elements =` 关键字：nft 的声明式写法是
        set s { type ipv4_addr; elements = { 1.2.3.4, 5.6.7.8 } }
    直接把裸 IP 一行一个塞进 set 体里是语法错误（真机 nft -c 实测报
    "syntax error, unexpected string"），单测只查字符串存在性抓不到。
    """
    seen, out = set(), []
    for raw in elements or []:
        s = str(raw).strip()
        if not s or s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


def _inject_list_elements(template, elements):
    """把名单元素填进模板里对应的占位符。

    元素在写入前必须逐个过一遍 IP 校验 —— 这个文件来自落盘数据，
    一旦被手工改坏（写进 `delete table` 之类），会随规则集一起 nft -f 下去。
    校验失败就丢弃该元素并继续，绝不把可疑内容拼进规则。

    ⚠️ 光靠 `ipaddress.ip_address()` 的解析结果**不够**（2026-11-08 补，
    对账残留 C2 的第四个口子）：

      Python 3.9+ 的 `ipaddress` **认** IPv6 的 scope-id ——
      `IPv6Address('fe80::1%br-lan')` 解析成功
      ⇒ 下面那个 `except ValueError` 根本不触发
      ⇒ 带 scope-id 的元素被原样拼进 `elements = { ... }` 行
      ⇒ **nft 加载失败**（nft 1.1.7 实测：syntax error, unexpected junk）。

      这条路径是「点应用规则」时**生成整份规则集**的那条 ——
      也就是说名单文件里的一个脏值能让面板从此**每一次 apply 都失败**
      （`nft -c -f` 语法预检直接挂，预检在 os.replace 之前，
      所以已生效的规则不变，但面板失去了对防火墙的控制能力）。

      为什么这里必须自己判：这个模块**不依赖 app.py**
      （模板引擎是独立的），拿不到 `_valid_ip` ⇒ 只能就地判。
    """
    import ipaddress
    for placeholder, key in (
        ('# ALLOWED4_ELEMENTS', 'allowed4'),
        ('# ALLOWED6_ELEMENTS', 'allowed6'),
        ('# BLACKLIST4_ELEMENTS', 'blacklist4'),
        ('# BLACKLIST6_ELEMENTS', 'blacklist6'),
    ):
        want6 = key.endswith('6')
        lines, dropped = [], 0
        for elem in _format_set_elements(elements.get(key)):
            s = elem.strip()
            # 元素可能是 'IP' 或 'IP timeout Ns'（元素级 timeout）两种形态，
            # 校验只针对 IP 部分 —— timeout 子句由 split_list_elem 负责把关。
            ip, _clause = split_list_elem(s)
            if not ip:
                dropped += 1
                continue
            if '%' in s:       # IPv6 scope-id 后缀 ⇒ nft 不认，丢弃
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
            lines.append(s)
        if dropped:
            print(f'[WARN] 名单 {key} 有 {dropped} 个非法元素被丢弃，不写入规则', flush=True)
        if lines:
            # 一行写完，元素多时 nft 会自动折行；折行样式由 nft 自己负责
            block = '        elements = { ' + ', '.join(lines) + ' }'
            template = template.replace(placeholder + '\n', block + '\n')
        else:
            # 没有元素就把占位符整行删掉，不能让注释残留在最终规则集里
            template = template.replace(placeholder + '\n', '')
            template = template.replace(placeholder, '')
    return template
