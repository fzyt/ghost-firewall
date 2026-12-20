"""配置保存隔离 + X-Config-Rev + WireGuard 双导出的变异验证。

运行: PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
        tests/mutation_check_config_save_isolation_and_wg_dual.py
"""
import atexit
import os
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
WG_PY = os.path.join(ROOT, 'backend', 'wg_vpn.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
TEST_PY = os.path.join(ROOT, 'tests',
                       'test_config_save_isolation_and_wg_dual.py')
TEST_JS = os.path.join(ROOT, 'tests',
                       'test_config_isolation_and_wg_dual_frontend.js')

ORIG = {
    APP_PY: open(APP_PY, encoding='utf-8').read(),
    WG_PY: open(WG_PY, encoding='utf-8').read(),
    APP_JS: open(APP_JS, encoding='utf-8').read(),
    INDEX_HTML: open(INDEX_HTML, encoding='utf-8').read(),
}


def _judge_capture(rc, out):
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    print('      [注意] 测试脚本崩溃（输出里没有断言失败行）=> 不算捕获')
    return False


def run_tests_for(path):
    env = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
    if path == APP_PY or path == WG_PY:
        cmd = [sys.executable, TEST_PY]
    else:
        cmd = ['node', TEST_JS]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                       timeout=300, env=env)
    return r.returncode, r.stdout + r.stderr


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


# (描述, 文件, [(旧串, 新串), ...])
MUTATIONS = [
    ('I1  独立写接口落盘后不再记录 X-Config-Rev',
     APP_PY,
     [("""def _record_config_rev(config):
    \"\"\"请求上下文内记录最新配置版本号，供 after_request 回传 X-Config-Rev。\"\"\"
    if not has_request_context():
        return""",
       """def _record_config_rev(config):
    \"\"\"请求上下文内记录最新配置版本号，供 after_request 回传 X-Config-Rev。\"\"\"
    if True:
        return""")]),

    ('I2  after_request 不再设置 X-Config-Rev 响应头',
     APP_PY,
     [("""    latest_rev = getattr(g, '_latest_config_rev', None)
    if resp.status_code < 400 and latest_rev:
        resp.headers['X-Config-Rev'] = latest_rev""",
       """    latest_rev = getattr(g, '_latest_config_rev', None)
    if False and resp.status_code < 400 and latest_rev:
        resp.headers['X-Config-Rev'] = latest_rev""")]),

    ('I3  POST /api/config 不再剔除旧 spa 快照',
     APP_PY,
     [("""        spa_hits = sorted(k for k in incoming if k in SPA_OWNED_CONFIG_KEYS)
        for k in SPA_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)""",
       """        spa_hits = sorted(k for k in incoming if k in SPA_OWNED_CONFIG_KEYS)
        for k in SPA_OWNED_CONFIG_KEYS:
            incoming.get(k)""")]),

    ('I4  POST /api/config 不再剔除旧 wg_vpn/wg 快照',
     APP_PY,
     [("""        wg_hits = sorted(k for k in incoming if k in WG_OWNED_CONFIG_KEYS)
        for k in WG_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)""",
       """        wg_hits = sorted(k for k in incoming if k in WG_OWNED_CONFIG_KEYS)
        for k in WG_OWNED_CONFIG_KEYS:
            incoming.get(k)""")]),

    ('I5  POST /api/config 不再剔除旧 knock_notify 快照',
     APP_PY,
     [("""        knock_notify_hits = sorted(
            k for k in incoming if k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS)
        for k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS:
            incoming.pop(k, None)""",
       """        knock_notify_hits = sorted(
            k for k in incoming if k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS)
        for k in KNOCK_NOTIFY_OWNED_CONFIG_KEYS:
            incoming.get(k)""")]),

    ('I6  preview-changes 不再剔除 SPA 专属字段',
     APP_PY,
     [("""    for k in SPA_OWNED_CONFIG_KEYS:
        proposed.pop(k, None)""",
       """    for k in SPA_OWNED_CONFIG_KEYS:
        proposed.get(k)""")]),

    ('I7  版本闸被绕过（旧 rev 也能保存）',
     APP_PY,
     [("""        if sent_rev != cur_rev:
            raise _ConfigRejected(
                'CONFIG_STALE',""",
       """        if False and sent_rev != cur_rev:
            raise _ConfigRejected(
                'CONFIG_STALE',""")]),

    ('W1  Shadowrocket IPv6 Endpoint 不加方括号',
     WG_PY,
     [("""    if ':' in data['server']:
        authority = '[%s]:%d' % (data['server'], data['port'])""",
       """    if False and ':' in data['server']:
        authority = '[%s]:%d' % (data['server'], data['port'])""")]),

    ('W2  Shadowrocket URI 参数不做 URL 编码',
     WG_PY,
     [("""    return 'wg://%s?%s#%s' % (
        authority, urlencode(params), quote(data['name']))""",
       """    return 'wg://%s?%s#%s' % (
        authority, '&'.join('%s=%s' % (k, v) for k, v in params),
        quote(data['name']))""")]),

    ('W3  Shadowrocket client ip 未去掉 /32 后缀',
     WG_PY,
     [("""    address = _validate_peer_address(peer.get('address'))
    ip = address.split('/', 1)[0]""",
       """    address = _validate_peer_address(peer.get('address'))
    ip = address""")]),

    ('W4  Shadowrocket 无 PSK 时仍输出 presharedKey 参数',
     WG_PY,
     [("""    if data['preshared_key']:
        params.append(('presharedKey', data['preshared_key']))""",
       """    if True or data['preshared_key']:
        params.append(('presharedKey', data['preshared_key']))""")]),

    ('W5  Shadowrocket all 模式分流规则退回 lan 模式',
     WG_PY,
     [("""    if mode == 'all':
        return ('当前设备为全局代理模式（AllowedIPs = 0.0.0.0/0, ::/0），'""",
       """    if False and mode == 'all':
        return ('当前设备为全局代理模式（AllowedIPs = 0.0.0.0/0, ::/0），'""")]),

    ('W6  GET /api/wg/peers/<id>/config 丢失 shadowrocket_uri',
     APP_PY,
     [("""        'qr_svg': svg,
        'qr_data_uri': uri,
        'shadowrocket_uri': shadowrocket_uri,""",
       """        'qr_svg': svg,
        'qr_data_uri': uri,
        'shadowrocket_uri': '',""")]),

    ('W7  POST /api/wg/peers 不返回分字段对照',
     APP_PY,
     [("""        'shadowrocket_rules': shadowrocket_rules,
        'shadowrocket_fields': shadowrocket_fields,
        'applied': applied,""",
       """        'shadowrocket_rules': shadowrocket_rules,
        'shadowrocket_fields': {},
        'applied': applied,""")]),

    ('F1  saveConfig 不走 savedConfig 基线（把其他页草稿一起提交）',
     APP_JS,
     [("""      if (scope && this.savedConfig && CONFIG_SCOPE_KEYS[scope]) {
        proposed = JSON.parse(JSON.stringify(this.savedConfig));""",
       """      if (false && scope && this.savedConfig && CONFIG_SCOPE_KEYS[scope]) {
        proposed = JSON.parse(JSON.stringify(this.savedConfig));""")]),

    ('F2  confirmSaveConfig 只同步当前 scope 的逻辑失效',
     APP_JS,
     [("""        const rdata = (resp && resp.data) || {};
        if (rdata.config_rev) this.config.config_rev = rdata.config_rev;
        if (this.savedConfig) {
          if (pendingScope && CONFIG_SCOPE_KEYS[pendingScope]) {""",
       """        const rdata = (resp && resp.data) || {};
        if (rdata.config_rev) this.config.config_rev = rdata.config_rev;
        if (this.savedConfig) {
          if (false && pendingScope && CONFIG_SCOPE_KEYS[pendingScope]) {""")]),

    ('F3  resetScopeConfig 不还原本页字段',
     APP_JS,
     [("""        if (Object.prototype.hasOwnProperty.call(this.savedConfig, k)) {
          this.config[k] = JSON.parse(JSON.stringify(this.savedConfig[k]));
        }""",
       """        if (Object.prototype.hasOwnProperty.call(this.savedConfig, k)) {
          this.config[k] = this.config[k];
        }""")]),

    ('F4  CONFIG_SCOPE_KEYS.dns 漏掉 dns_lan_log 字段',
     APP_JS,
     [("""  dns: ['dns_lan_resolver_enabled', 'dns_lan_servers', 'dns_lan_log',
        'dns_hijack_mode', 'dns_hijack_target'],""",
       """  dns: ['dns_lan_resolver_enabled', 'dns_lan_servers',
        'dns_hijack_mode', 'dns_hijack_target'],""")]),

    ('F5  X-Config-Rev 事件名拼错，前端收不到版本号更新',
     APP_JS,
     [("""    window.dispatchEvent(new CustomEvent('config-rev-updated',
      { detail: { config_rev: rev } }));""",
       """    window.dispatchEvent(new CustomEvent('config-rev-noop',
      { detail: { config_rev: rev } }));""")]),

    ('F6  init 不注册 config-rev-updated 监听',
     APP_JS,
     [("""      window.addEventListener('config-rev-updated', this._onConfigRevUpdated);""",
       """      window.addEventListener('config-rev-updated', () => {});""")]),

    ('F7  closeWgQrModal 残留 shadowrocket_uri 私钥链接',
     APP_JS,
     [("""        tab: 'wireguard',
        client_conf: '',
        qr_data_uri: '',
        shadowrocket_uri: '',
        shadowrocket_qr_data_uri: '',
        shadowrocket_rules: '',
        shadowrocket_fields: null,
      };
    },

    async copyWgClientConf() {""",
       """        tab: 'wireguard',
        client_conf: '',
        qr_data_uri: '',
        shadowrocket_uri: (this.wg && this.wg.qrModal && this.wg.qrModal.shadowrocket_uri) || '',
        shadowrocket_qr_data_uri: '',
        shadowrocket_rules: '',
        shadowrocket_fields: null,
      };
    },

    async copyWgClientConf() {""")]),

    ('F8  clearSensitiveState 不清 savedConfig',
     APP_JS,
     [("""    clearSensitiveState() {
      this.config = {};
      this.savedConfig = null;""",
       """    clearSensitiveState() {
      this.config = {};
      this.savedConfig = this.savedConfig;""")]),

    ('F9  安全策略页保存按钮丢了 security scope',
     INDEX_HTML,
     [(''': saveConfig('security')" :disabled="saving"''',
       ''': saveConfig()" :disabled="saving"''')]),

    ('F10 WG 弹窗分流规则复制按钮绑定丢失',
     INDEX_HTML,
     [('''@click="copyShadowrocketRules()"''',
       '''@click="copyShadowrocketUri()"''')]),
]


def main():
    _install_fuse()
    print('=' * 66)
    print('配置保存隔离 + X-Config-Rev + WireGuard 双导出变异验证')
    print('=' * 66)

    print('\n=== 基线：未变异时测试必须全绿 ===')
    for label, cmd in (('后端', [sys.executable, TEST_PY]),
                       ('前端', ['node', TEST_JS])):
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                           timeout=300, env={**os.environ,
                                             'PYTHONDONTWRITEBYTECODE': '1'})
        if r.returncode != 0:
            print(r.stdout + r.stderr)
            print('\n[FAIL] %s基线就不绿 —— 先修好再谈变异' % label)
            return 2
    print('  [PASS] 前后端基线均通过')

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

        rc, out = run_tests_for(path)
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
    if missed or noanchor:
        print('[FAIL] 有漏网或锚点未命中的变异 —— 这些缺陷从此没人守')
        return 1
    print('[PASS] 全部捕获')
    return 0


if __name__ == '__main__':
    sys.exit(main())
