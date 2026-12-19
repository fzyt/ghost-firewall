#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权安全加固变异验证。

运行:
    PYTHONDONTWRITEBYTECODE=1 NFT_BIN=/path/to/nft \
        /tmp/nftables-test-venv/bin/python3 tests/mutation_check_spa_fwknop.py

每条变异重新写源文件并跑 tests/test_spa_fwknop.py；只有输出里出现
[FAIL] 断言失败行（且非测试自身崩溃）才算捕获。

覆盖 H1-H3、M1-M7、L1、L3、L4：
  H1 OpenWrt 精准注入 input_wan / 位于 jump knock 之前
  H3 逐源分桶限速集合与规则
  ST output_spa_stealth 停机隐身链注入与 WAN/非回环限定
  H2 非 ASCII 预筛 + handle_packet 最外层兜底
  M1 解密前重放拦截 + nft 失败不提前封存
  M2 禁止放行地址与 % 作用域
  M3 保留端口冲突校验 + 独占绑定
  M4 密钥原子写
  M5 stop 退出线程 + reload 换端口重绑
  M6 配置/密钥缓存 + 包长上限
  M7 libfko HMAC 覆盖完整带前缀密文、SHA-512、fwknoprc 键名、客户端命令
  L1 用户名字段白名单 / 访问串白名单
  L3 前端重置密钥二次确认
  L4 配置写盘失败回滚旧密钥
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPA = os.path.join(ROOT, 'backend', 'spa_fwknop.py')
TPL = os.path.join(ROOT, 'backend', 'template_engine.py')
APP = os.path.join(ROOT, 'backend', 'app.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
TEST = os.path.join(ROOT, 'tests', 'test_spa_fwknop.py')
VENV_PY = '/tmp/nftables-test-venv/bin/python3'
PYTHON = VENV_PY if os.path.exists(VENV_PY) else sys.executable

ORIG = {
    SPA: open(SPA, encoding='utf-8').read(),
    TPL: open(TPL, encoding='utf-8').read(),
    APP: open(APP, encoding='utf-8').read(),
    APP_JS: open(APP_JS, encoding='utf-8').read(),
}

MUTATIONS = [
    # H1: 目标链/跳转误伤到 input_lan（旧正则会误插 LAN 链）
    ('H1  OpenWrt 注入链改为 input_lan（WAN 无规则、LAN 被放通）',
     TPL,
     [(r"""    if re.search(r'^table inet fw4 \{$', template, re.M):
        return ('table inet fw4 {', 'input_wan',
                'knock_wan_v4', 'knock_wan_v6')""",
       r"""    if re.search(r'^table inet fw4 \{$', template, re.M):
        return ('table inet fw4 {', 'input_lan',
                'knock_lan', 'knock_lan')""")]),

    # H1: 规则插到 jump knock 之后（跳转链先行处理，SPA 放行失效）
    ('H1  SPA 规则插到 jump knock 行之后',
     TPL,
     [("""    lines[j6:j6] = [_SPA_RULE_V6_FMT % port]
    lines[j4:j4] = [_SPA_RULE_V4_FMT % port]""",
       """    lines[j6 + 1:j6 + 1] = [_SPA_RULE_V6_FMT % port]
    lines[j4 + 1:j4 + 1] = [_SPA_RULE_V4_FMT % port]""")]),

    # H3: 退回全局单桶限速（任意公网 IP 可耗光令牌桶）
    ('H3  v4 放行规则退回全局单桶限速',
     TPL,
     [("""_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '
                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '
                    'limit rate 30/second burst 60 packets '
                    'accept comment "spa-fwknop-v4"')""",
       """_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '
                    'limit rate 5/second burst 10 packets '
                    'accept comment "spa-fwknop-v4"')""")]),

    # H3: 全局总上限放到逐源限速之前（单源可耗尽全局桶或失去逐源保护）
    ('H3  SPA 规则把全局总上限挪到逐源限速之前',
     TPL,
     [("""_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '
                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '
                    'limit rate 30/second burst 60 packets '
                    'accept comment "spa-fwknop-v4"')""",
       """_SPA_RULE_V4_FMT = ('        meta nfproto ipv4 udp dport %d '
                    'limit rate 30/second burst 60 packets '
                    'add @spa_rate4 { ip saddr limit rate 5/minute burst 5 packets } '
                    'accept comment "spa-fwknop-v4"')"""),
      ("""_SPA_RULE_V6_FMT = ('        meta nfproto ipv6 udp dport %d '
                    'add @spa_rate6 { ip6 saddr limit rate 5/minute burst 5 packets } '
                    'limit rate 30/second burst 60 packets '
                    'accept comment "spa-fwknop-v6"')""",
       """_SPA_RULE_V6_FMT = ('        meta nfproto ipv6 udp dport %d '
                    'limit rate 30/second burst 60 packets '
                    'add @spa_rate6 { ip6 saddr limit rate 5/minute burst 5 packets } '
                    'accept comment "spa-fwknop-v6"')""")]),

    # H3: 限速集合不是 dynamic（逐源分桶失效）
    ('H3  逐源限速集合去掉 dynamic 标志',
     TPL,
     [("""    set spa_rate4 {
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
    }""",
       """    set spa_rate4 {
        type ipv4_addr;
        flags timeout;
        size 65535;
        timeout 60s;
    }
    set spa_rate6 {
        type ipv6_addr;
        flags timeout;
        size 65535;
        timeout 60s;
    }""")]),

    # H3: 动态限流集合去掉容量上限（可被大量伪造源打爆内存/加载失败）
    ('H3  spa_rate4/spa_rate6 去掉 size 65535 容量上限',
     TPL,
     [("""    set spa_rate4 {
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
    }""",
       """    set spa_rate4 {
        type ipv4_addr;
        flags dynamic,timeout;
        timeout 60s;
    }
    set spa_rate6 {
        type ipv6_addr;
        flags dynamic,timeout;
        timeout 60s;
    }""")]),

    # H3: 动态限流集合超时退回 2m（元素滞留过久）
    ('H3  spa_rate4/spa_rate6 超时退回 2m',
     TPL,
     [("""    set spa_rate4 {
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
    }""",
       """    set spa_rate4 {
        type ipv4_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 2m;
    }
    set spa_rate6 {
        type ipv6_addr;
        flags dynamic,timeout;
        size 65535;
        timeout 2m;
    }""")]),

    # H2: 去掉入口 ASCII Base64 预筛
    ('H2  去掉入口 ASCII Base64 字节预筛',
     SPA,
     [("""            if any(b not in _ASCII_B64_BYTES for b in raw):
                return self._reject('包包含非 ASCII Base64 字符')""",
       """            if False:
                return self._reject('包包含非 ASCII Base64 字符')""")]),

    # H2: 去掉 handle_packet 最外层兜底（异常冒泡到 _run 触发 wait(1.0)）
    ('H2  handle_packet 去掉最外层异常兜底',
     SPA,
     [("""        except Exception as e:
            # 兜底：任何未预期异常都转静默丢弃并计数。
            return self._reject('内部错误: %s' % type(e).__name__)""",
       """        except Exception:
            raise""")]),

    # M6: 放宽最大包长（巨包进入解码流程）
    ('M6  MAX_SPA_PACKET_BYTES 放宽到 999999',
     SPA,
     [("MAX_SPA_PACKET_BYTES = 2048",
       "MAX_SPA_PACKET_BYTES = 999999")]),

    # M1: 去掉解密前 HMAC 重放只读查重（重放包重复启动 openssl）
    ('M1  去掉解密前 HMAC 重放查重',
     SPA,
     [("""            if self._hmac_replay.has(mac_b64):
                return self._reject('重放包已丢弃')""",
       """            if False:
                return self._reject('重放包已丢弃')""")]),

    # M1/L4: nft 前就把包记入重放缓存（瞬时失败后无法重试）
    ('M1  nft 放行成功前就登记重放缓存',
     SPA,
     [("""            set_name = 'allowed6' if addr.version == 6 else 'allowed4'
            with self._lock:
                raw_cfg = self._raw_cfg or {}""",
       """            self._hmac_replay.remember(mac_b64, ttl)
            self._replay.remember(info['digest'], ttl)
            set_name = 'allowed6' if addr.version == 6 else 'allowed4'
            with self._lock:
                raw_cfg = self._raw_cfg or {}""")]),

    # M2: 不拒绝回环/组播/链路本地/保留包内地址
    ('M2  去掉包内地址危险范围校验',
     SPA,
     [("""            if (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                    or addr.is_link_local or addr.is_reserved):
                raise SpaError('包内 IP 属于禁止放行地址: %r' % cand)""",
       """            if False:
                raise SpaError('包内 IP 属于禁止放行地址: %r' % cand)""")]),

    # M2: parse_access 放行 % 作用域后缀
    ('M2  parse_access 不再拒绝 % 作用域',
     SPA,
     [("""    if '%' in ip_s:
        raise SpaError('访问串里的 IP 不允许作用域后缀: %r' % ip_s)""",
       """    if False:
        raise SpaError('访问串里的 IP 不允许作用域后缀: %r' % ip_s)""")]),

    # M3: 不拒绝保留/冲突端口
    ('M3  validate_spa_config 跳过保留端口校验',
     SPA,
     [("""    if conf['port'] in reserved:
        raise SpaError('port 与保留/冲突端口冲突: %d' % conf['port'])""",
       """    if False:
        raise SpaError('port 与保留/冲突端口冲突: %d' % conf['port'])""")]),

    # M3: socket 重新启用 SO_REUSEADDR
    ('M3  _make_sockets 重新启用 SO_REUSEADDR',
     SPA,
     [("""        s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s4.bind(('0.0.0.0', port))""",
       """        s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s4.bind(('0.0.0.0', port))""")]),

    # M4: 密钥保存改回直接覆盖写，不走临时文件 + os.replace
    ('M4  save_spa_keys 不再使用 os.replace 原子替换',
     SPA,
     [("""        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        tmp_path = None""",
       """        os.chmod(tmp_path, 0o600)
        os.unlink(tmp_path)
        with open(path, 'w', encoding='utf-8') as out:
            out.write(json.dumps({'key_b64': key_b64,
                                  'hmac_key_b64': hmac_key_b64}))
        tmp_path = None""")]),

    # M5: stop 不设置停止事件（线程不退出）
    ('M5  stop 不设置 _stop 事件（监听线程不退出）',
     SPA,
     [("""        with self._lock:
            self._stop.set()
            self._reload_event.set()
            self._generation += 1
            thread = self._thread""",
       """        with self._lock:
            self._reload_event.set()
            self._generation += 1
            thread = self._thread""")]),

    # M5: reload 变空操作（配置/密钥变更后不重绑、不刷新缓存）
    ('M5  reload 变成空操作',
     SPA,
     [("""    def reload(self):
        \"\"\"配置或密钥变了：清缓存、推进 generation、唤醒监听线程重绑。\"\"\"
        with self._lock:
            self._bound = None
            self._generation += 1
            self._conf_cache = None
            self._conf_at = 0.0
            self._keys_cache = None
            self._keys_stat = None
        self._reload_event.set()""",
       """    def reload(self):
        \"\"\"配置或密钥变了：清缓存、推进 generation、唤醒监听线程重绑。\"\"\"
        return""")]),

    # M6: 去掉配置 TTL 缓存（每包都读配置）
    ('M6  _effective_config 去掉配置缓存',
     SPA,
     [("""            if (not force and cached is not None
                    and (now - self._conf_at) < self._CONFIG_TTL):
                return dict(cached)""",
       """            if False:
                return dict(cached)""")]),

    # M6: 密钥文件解析失败时不再保留旧快照
    ('M6  密钥文件损坏时不保留上次有效快照',
     SPA,
     [("""    except (OSError, ValueError) as e:
        _warn_key_failure(e)
        with _KEY_CACHE_LOCK:
            ent = _KEY_CACHE.get(abs_path)
            if ent is not None:
                return dict(ent['keys'])
        return {}""",
       """    except (OSError, ValueError) as e:
        _warn_key_failure(e)
        return {}""")]),

    # M7: HMAC 只覆盖去掉前缀的 wire 密文（与 libfko 不一致）
    ('M7  HMAC 不覆盖 U2FsdGVkX1 前缀',
     SPA,
     [("""    mac = _b64e_nopad(hmac.new(hmac_key_bytes, full_enc_b64.encode('ascii'),
                               hashlib.sha256).digest())""",
       """    mac = _b64e_nopad(hmac.new(
        hmac_key_bytes,
        full_enc_b64[len(_OPENSSL_B64_PREFIX):].encode('ascii'),
        hashlib.sha256).digest())""")]),

    # M7: 移除 SHA-512 明文摘要支持
    ('M7  不再支持 SHA-512 明文摘要',
     SPA,
     [("""    elif len(digest_b64) == 86:
        expect_digest = _b64e_nopad(
            hashlib.sha512(head.encode('utf-8')).digest())
        digest_type = 'sha512'""",
       """    elif False:
        expect_digest = _b64e_nopad(
            hashlib.sha512(head.encode('utf-8')).digest())
        digest_type = 'sha512'""")]),

    # M7: fwknoprc 使用错误键名 ENCRYPTION_KEY_BASE64
    ('M7  fwknoprc 使用错误键名 ENCRYPTION_KEY_BASE64',
     SPA,
     [("        lines.append('KEY_BASE64 %s' % keys['key_b64'])",
       "        lines.append('ENCRYPTION_KEY_BASE64 %s' % keys['key_b64'])")]),

    # M7: 客户端命令退回错误参数（-a / -m 1 / -u ghost / -f）
    ('M7  客户端命令退回错误的 fwknop 参数',
     SPA,
     [("""    return ('fwknop -n %s --rc-file ~/.fwknoprc\\n'
            'fwknop -A %s %s -D %s -p %d --rc-file ~/.fwknoprc'
            % (stanza, DEFAULT_ACCESS_SERVICE, mode_args,
               server or '<服务器地址>', port))""",
       """    return ('fwknop -n default --rc-file ~/.fwknoprc\\n'
            'fwknop -A %s -m 1 -u ghost -p %d -f ~/.fwknoprc'
            % (DEFAULT_ACCESS_SERVICE, port))""")]),

    # M7: fwknoprc 丢掉官方顶部空 [default] 全局节
    ('M7  fwknoprc 丢掉顶部空 [default] 全局节',
     SPA,
     [("""    lines = [
        '[default]',
        '',
        '[%s]' % stanza,""",
       """    lines = [
        '[%s]' % stanza,""")]),

    # M7: fwknoprc 丢掉 SPA_SERVER_PROTO udp
    ('M7  fwknoprc 丢掉 SPA_SERVER_PROTO udp',
     SPA,
     [("        'SPA_SERVER_PROTO udp',\n", "")]),

    # M7: validate_spa_stanza 不再把 default 规范化
    ('M7  validate_spa_stanza 不再把 default 规范化',
     SPA,
     [("""    if not s or s.lower() == 'default':
        return DEFAULT_SPA_STANZA""",
       """    if not s:
        return DEFAULT_SPA_STANZA""")]),

    # M7: DEFAULT_SPA_STANZA 回落成 default
    ('M7  DEFAULT_SPA_STANZA 回落成 default',
     SPA,
     [("DEFAULT_SPA_STANZA = 'ghost-firewall'",
       "DEFAULT_SPA_STANZA = 'default'")]),

    # M8: strict_match 去掉包内 IP 与真实源 IP 相等校验（MITM 抢跑生效）
    ('M8  strict_match 去掉包内 IP 与真实源 IP 相等校验',
     SPA,
     [("""        if saddr != caddr:
            raise SpaError('strict_match 包内 IP 与真实源 IP 不一致')""",
       """        if False:
            raise SpaError('strict_match 包内 IP 与真实源 IP 不一致')""")]),

    # M8: source_ip_mode 非法值不再被校验拒绝
    ('M8  validate_spa_config 不再拒绝非法 source_ip_mode',
     SPA,
     [("""        if mode not in SOURCE_IP_MODES:
            raise SpaError('source_ip_mode 必须是 %s 之一: %r'
                           % ('/'.join(SOURCE_IP_MODES), raw_mode))""",
       """        if False:
            raise SpaError('source_ip_mode 必须是 %s 之一: %r'
                           % ('/'.join(SOURCE_IP_MODES), raw_mode))""")]),

    # M9: ReplayCache 启动不加载持久化文件（重启后重放绕过）
    ('M9  ReplayCache 启动不加载持久化文件',
     SPA,
     [("""        self._persist_path = persist_path or None
        if self._persist_path:
            self._load()""",
       """        self._persist_path = persist_path or None
        if False:
            self._load()""")]),

    # M9: ReplayCache 新增条目不写盘（重启后重放绕过）
    ('M9  ReplayCache remember 不落盘',
     SPA,
     [("""            snapshot = dict(self._items)
        self._persist(snapshot)""",
       """            snapshot = dict(self._items)
        pass""")]),

    # ST: 摘掉 output_spa_stealth 停机隐身链注入
    ('ST  去掉 output_spa_stealth 输出链注入',
     TPL,
     [(r"""    lines[table_close:table_close] = (
        _SPA_STEALTH_CHAIN_FMT % (oif, oif)).split('\n')""",
       """    pass""")]),

    # ST: OpenWrt 隐身链丢掉 oifname $WAN_IF 限定
    ('ST  output_spa_stealth 去掉 oifname $WAN_IF 限定',
     TPL,
     [("        oif = 'oifname $WAN_IF'",
       "        oif = ''")]),

    # ST: 云主机隐身链丢掉 oifname != "lo" 限定
    ('ST  output_spa_stealth 去掉 oifname != "lo" 限定',
     TPL,
     [("        oif = 'oifname != \"lo\"'",
       "        oif = ''")]),

    # L1: 去掉用户名字符集/长度白名单
    ('L1  用户名字符集/长度白名单失效',
     SPA,
     [("""    if not _USERNAME_RE.fullmatch(username):
        raise SpaError('用户名字符集或长度非法')""",
       """    if False:
        raise SpaError('用户名字符集或长度非法')""")]),

    # L1: 去掉访问串协议/端口白名单
    ('L1  访问串协议/端口白名单失效',
     SPA,
     [("""    if not service or len(service) > 128 or not _SERVICE_RE.fullmatch(service):
        raise SpaError('访问串协议/端口非法: %r' % service)""",
       """    if False:
        raise SpaError('访问串协议/端口非法: %r' % service)""")]),

    # L3: 前端重新生成密钥去掉二次确认
    ('L3  generateSpaKeys 去掉已有密钥二次确认',
     APP_JS,
     [("""      if (this.spa.keys_set && !confirm('已有 SPA 密钥。重新生成会使旧密钥立即失效，已配置的客户端需要重新配置。确定继续吗？')) {
        return;
      }""",
       """      if (false) {
        return;
      }""")]),

    # L4: 配置写盘失败时不再回滚旧密钥
    ('L4  配置写盘失败时不回滚旧密钥',
     APP,
     [("""                if old_keys:
                    spa_fwknop.save_spa_keys(old_keys['key_b64'],
                                             old_keys['hmac_key_b64'],
                                             secret_path)
                else:""",
       """                if False:
                    spa_fwknop.save_spa_keys(old_keys['key_b64'],
                                             old_keys['hmac_key_b64'],
                                             secret_path)
                else:""")]),
]


def run_test():
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    try:
        r = subprocess.run([PYTHON, TEST], capture_output=True, text=True,
                           cwd=ROOT, timeout=90, env=env)
    except subprocess.TimeoutExpired:
        return 1, 'TIMEOUT'
    return r.returncode, (r.stdout or '') + (r.stderr or '')


def _judge_capture(rc, out):
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    return False


def restore():
    for path, content in ORIG.items():
        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write(content)
        except OSError:
            pass


def restore_inplace(path, mutated_src, edits):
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


def main():
    _install_fuse()
    print('=' * 66)
    print('SPA 单包授权安全加固变异验证')
    print('=' * 66)

    print('\n=== 基线：未变异时测试必须全绿 ===')
    rc, out = run_test()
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
                print('  [FAIL] 锚点未命中 [%s]: 旧串出现 %d 次'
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
            print('  [FAIL] %s —— 写不进去: %s' % (name, e))
            noanchor.append(name)
            continue

        rc, out = run_test()
        if _judge_capture(rc, out):
            first = next((l.strip() for l in out.splitlines()
                          if '[FAIL]' in l and '[PASS]' not in l), '')
            print('  [PASS] %s —— 被捕获' % name)
            if first:
                print('      %s' % first[:160])
            caught += 1
        else:
            print('  [FAIL] %s —— 漏网（测试未产生断言失败行）' % name)
            missed += 1

        how = restore_inplace(path, src, edits)
        if how.startswith('整体还原失败') or how.startswith('就地还原失败'):
            print('      [注意] %s' % how)

    restore()

    total = len(MUTATIONS)
    print('\n变异 %d 处  捕获 %d  漏网 %d  锚点未命中 %d'
          % (total, caught, missed, len(noanchor)))
    if noanchor:
        print('  锚点未命中:', noanchor)
    if caught == total and not noanchor and not missed:
        print('[PASS] 全部变异均被捕获')
        return 0
    print('[FAIL] 有漏网或锚点未命中的变异')
    return 1


if __name__ == '__main__':
    sys.exit(main())
