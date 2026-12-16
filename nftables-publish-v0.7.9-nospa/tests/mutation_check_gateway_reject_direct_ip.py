"""认证网关「禁止 IP / 未知域名直连」的变异验证。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/mutation_check_gateway_reject_direct_ip.py

把新功能的关键约束逐个退化，确认 tests/test_gateway_reject_direct_ip.py 会判红。
只备份/还原本脚本实际改动的那几个文件，沿用按文件精确还原的模式。
"""
import atexit
import os
import shutil
import signal
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
DEPLOY_SH = os.path.join(ROOT, 'tools', 'deploy.sh')
TEST_PY = os.path.join(ROOT, 'tests', 'test_gateway_reject_direct_ip.py')

TARGETS = [APP_PY, APP_JS, INDEX_HTML, DEPLOY_SH]
ORIG = {path: open(path, encoding='utf-8').read() for path in TARGETS}

MUTATIONS = [
    # ── backend/app.py：配置模型与校验 ──────────────────────────
    ('M1 默认值把 gateway_reject_direct_ip 改成开启',
     APP_PY, [(
         '    "gateway_reject_direct_ip": False,',
         '    "gateway_reject_direct_ip": True,',
     )]),
    ('M2 从 GATEWAY_OWNED_CONFIG_KEYS 丢掉 gateway_domain',
     APP_PY, [(
         """    'gateway_reject_direct_ip',
    'gateway_domain',
    'auth_lan_bypass',
})""",
         """    'gateway_reject_direct_ip',
    'auth_lan_bypass',
})""",
     )]),
    ('M3 主域名净化不再拒绝 localhost 保留名',
     APP_PY, [(
         'if h == "localhost" or h.endswith(".localhost"):',
         'if False:',
     )]),
    ('M4 主域名净化不再拒绝末段纯数字的变形 IP',
     APP_PY, [(
         'if tld.isdigit():',
         'if False:',
     )]),
    ('M5 validate_config 不再严格拒绝非 bool 的 gateway_reject_direct_ip',
     APP_PY, [(
         "if 'gateway_reject_direct_ip' in cfg and not isinstance(reject_raw, bool):",
         'if False:',
     )]),
    ('M6 validate_config 不再检查主域名与已启用服务 host 冲突',
     APP_PY, [(
         'if other_host and other_host.lower() == gateway_domain_clean.lower():',
         'if False:',
     )]),
    ('M7 validate_config 开启禁直连时不再强制要求主域名',
     APP_PY, [(
         'if reject_direct_active and gateway_domain_valid and not gateway_domain_clean:',
         'if False:',
     )]),
    # ── backend/app.py：nginx 生成 ─────────────────────────────
    ('M8 开启后不再生成兜底拒绝 server 块',
     APP_PY, [(
         """    if reject_direct:
        L.append("# ==== 禁止 IP 直连与未知域名（TLS 握手级拒绝，不下发证书） ====")""",
         """    if False:
        L.append("# ==== 禁止 IP 直连与未知域名（TLS 握手级拒绝，不下发证书） ====")""",
     )]),
    ('M9 主门户 server 块不再写入显式 server_name 主域名',
     APP_PY, [(
         """    L.append("server {")
    if reject_direct:
        L.append(f"    server_name {gw_domain};")""",
         """    L.append("server {")
    if False:
        L.append(f"    server_name {gw_domain};")""",
     )]),
    ('M10 兜底拒绝块把 ssl_reject_handshake 改成 off',
     APP_PY, [(
         '        L.append("    ssl_reject_handshake on;")',
         '        L.append("    ssl_reject_handshake off;")',
     )]),
    ('M10b 兜底拒绝块把 server_tokens 改成 on',
     APP_PY, [(
         """        L.append("    server_name _;")
        L.append("    server_tokens off;")""",
         """        L.append("    server_name _;")
        L.append("    server_tokens on;")""",
     )]),
    # ── backend/app.py：API 写读路径 ───────────────────────────
    ('M11 /api/gateway/config 不再规范化 gateway_domain',
     APP_PY, [(
         """        if k == "gateway_domain" and isinstance(v, str):
            v = v.strip().lower()
            if v.endswith("."):
                v = v[:-1]""",
         """        if k == "gateway_domain" and isinstance(v, str):
            pass""",
     )]),
    ('M12 /api/gateway/status 开启禁直连时 public_url 不用主域名',
     APP_PY, [(
         """    if gw_enabled and reject_direct_ip and gw_domain:
        public_url = f"https://{gw_domain}:{gw_port}/""",
         """    if False:
        public_url = f"https://{gw_domain}:{gw_port}/""",
     )]),
    ('M13 /api/gateway/status 不再净化落盘的脏主域名',
     APP_PY, [(
         """    gw_domain = _safe_gateway_domain(config.get("gateway_domain", "") or "")
    reject_direct_ip = config.get("gateway_reject_direct_ip") is True""",
         """    gw_domain = config.get("gateway_domain", "") or ""
    reject_direct_ip = config.get("gateway_reject_direct_ip") is True""",
     )]),
    ('M14 /api/gateway/config 开启禁直连时不再追加访问提醒',
     APP_PY, [(
         """    if (new_cfg.get("gateway_enabled") is True
            and new_cfg.get("gateway_reject_direct_ip") is True
            and _gw_domain_notice):""",
         """    if False:""",
     )]),
    # ── frontend/app.js ────────────────────────────────────────
    ('M15 app.js 中 gw 默认把 gateway_reject_direct_ip 改成 true',
     APP_JS, [(
         '      gateway_reject_direct_ip: false,',
         '      gateway_reject_direct_ip: true,',
     )]),
    ('M16 app.js loadGatewayStatus 回填时忽略服务端 reject_direct_ip',
     APP_JS, [(
         'this.gw.gateway_reject_direct_ip = rejectDirect === true',
         'this.gw.gateway_reject_direct_ip = false',
     )]),
    ('M17 app.js saveGatewayConfig 去掉开启但缺主域名的前置校验',
     APP_JS, [(
         'if (this.gw.gateway_reject_direct_ip && !gwDomain) {',
         'if (false) {',
     )]),
    ('M18 app.js saveGatewayConfig payload 丢弃 gateway_domain',
     APP_JS, [(
         '          gateway_domain: gwDomain,',
         "          gateway_domain: '',",
     )]),
    ('M19 app.js gwStatus 摘要去掉禁止 IP 直连提示',
     APP_JS, [(
         '禁止 IP 直连',
         '禁止直连',
     )]),
    # ── frontend/index.html ────────────────────────────────────
    ('M20 index.html 开关 x-model 绑定改名',
     INDEX_HTML, [(
         'x-model="gw.gateway_reject_direct_ip"',
         'x-model="gw.reject_direct_ip"',
     )]),
    ('M21 index.html 主域名 placeholder 不再引用 suggested_base_domain',
     INDEX_HTML, [(
         "gw.suggested_base_domain ? ('gw.' + gw.suggested_base_domain) : 'gw.example.com'",
         "'gw.example.com'",
     )]),
    ('M22 index.html 主域名输入框 x-model 改名',
     INDEX_HTML, [(
         'x-model="gw.gateway_domain"',
         'x-model="gw.main_domain"',
     )]),
    # ── tools/deploy.sh ────────────────────────────────────────
    ('M23 deploy.sh 不再按配置走 SNI 探测分支',
     DEPLOY_SH, [(
         'if [ -n "$gw_domain_cfg" ] && { [ "$gw_reject_cfg" = "true" ] || [ "$gw_reject_cfg" = "1" ]; }; then',
         'if false; then',
     )]),
    ('M24 deploy.sh 读错主域名配置键',
     DEPLOY_SH, [(
         '@.gateway_domain',
         '@.domain',
     )]),
    ('M25 deploy.sh IP 直连探测误期望返回 200',
     DEPLOY_SH, [(
         'check_eq "网关 IP 直连被 TLS 握手拒绝（返回 000）" "000" "$ip_code"',
         'check_eq "网关 IP 直连被 TLS 握手拒绝（返回 000）" "200" "$ip_code"',
     )]),
]


def _judge_capture(rc, out):
    """判定这次变异算不算被捕获：必须真的出现断言失败行，不能只看 rc。"""
    if rc == 0:
        return False
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    print('      [注意] 测试脚本崩溃（输出里没有断言失败行）=> 不算捕获')
    return False


def run_tests():
    r = subprocess.run([sys.executable, TEST_PY], capture_output=True,
                       text=True, cwd=ROOT, timeout=300,
                       env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    return r.returncode, (r.stdout + r.stderr)


def restore():
    for path, content in ORIG.items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)
    for d in (os.path.join(ROOT, 'backend', '__pycache__'),
              os.path.join(ROOT, 'tests', '__pycache__')):
        if os.path.isdir(d):
            shutil.rmtree(d, ignore_errors=True)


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
    print('=== 基线：未变异时测试必须全绿 ===')
    restore()
    rc, out = run_tests()
    if rc != 0:
        print('[FAIL] 基线就不绿，变异验证无意义 —— 先修测试')
        print(out[-3000:])
        return 1
    print('  [PASS] 基线通过')
    print()

    caught = missed = 0
    for name, path, edits in MUTATIONS:
        src = ORIG[path]
        bad = []
        for old, _ in edits:
            occur = src.count(old)
            if occur != 1:
                bad.append((old, occur))
        if bad:
            print(f'  [FAIL] {name}')
            print('      变异锚点未唯一命中（源码变了？），跳过')
            for old, occur in bad:
                print(f'        命中 {occur} 次: {old[:60]!r}')
            missed += 1
            continue
        try:
            mutated = src
            for old, new in edits:
                mutated = mutated.replace(old, new)
            with open(path, 'w', encoding='utf-8') as f:
                f.write(mutated)
            rc, out = run_tests()
            if _judge_capture(rc, out):
                first = next((l.strip() for l in out.splitlines()
                              if '[FAIL]' in l), '')
                print(f'  [PASS] {name}  -- 被捕获')
                print(f'      -> {first}')
                caught += 1
            else:
                print(f'  [FAIL] {name}  -- 漏网！测试没抓住')
                missed += 1
        finally:
            restore()

    print()
    print(f'======== 结果：捕获 {caught} / {caught + missed} ========')
    if missed:
        print('源码已全部还原，但有漏网项 —— 上面标 [FAIL] 的测试是假测试')
    else:
        print('源码已全部还原')
    return 0 if missed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
