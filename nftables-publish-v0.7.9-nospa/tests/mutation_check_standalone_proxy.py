#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""独立反代（免认证网关登录）变异验证。

运行:
  NFT_BIN=/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft \
    PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/mutation_check_standalone_proxy.py
"""
import os
import shutil
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _mutation_guard import MutationGuard  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SP_PY = os.path.join(ROOT, 'backend', 'standalone_proxy.py')
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
TPL_PY = os.path.join(ROOT, 'backend', 'template_engine.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
DEPLOY_SH = os.path.join(ROOT, 'tools', 'deploy.sh')
TEST_PY = os.path.join(ROOT, 'tests', 'test_standalone_proxy.py')
TEST_JS = os.path.join(ROOT, 'tests', 'test_standalone_proxy_frontend.js')

TARGETS = [SP_PY, APP_PY, TPL_PY, APP_JS, INDEX_HTML, DEPLOY_SH]
ORIG = {path: open(path, encoding='utf-8').read() for path in TARGETS}

MUTATIONS = [
    # ── backend/standalone_proxy.py：常量与字段校验 ─────────────────
    ('S1 独立 nginx 文件名改成认证网关文件名',
     SP_PY, [(
         'STANDALONE_CONF_NAME = "10-nftables-web-standalone-rp.conf"',
         'STANDALONE_CONF_NAME = "00-nftables-web-gateway.conf"',
     )]),
    ('S2 端口解析不再拒绝布尔值',
     SP_PY, [(
         '    if isinstance(v, bool):\n'
         '        raise StandaloneProxyError(f"{field} 必须是 1-65535 的整数，不能是布尔值")',
         '    if False:\n'
         '        raise StandaloneProxyError(f"{field} 必须是 1-65535 的整数，不能是布尔值")',
     )]),
    ('S3 域名净化不再拒绝 localhost 保留名',
     SP_PY, [(
         'if h == "localhost" or h.endswith(".localhost"):',
         'if False:',
     )]),
    ('S4 域名净化不再拒绝末段纯数字的变形 IP',
     SP_PY, [(
         '    if labels[-1].isdigit() or all(lb.isdigit() for lb in labels):',
         '    if False:',
     )]),
    ('S5 client_max_body_size 格式校验被绕过',
     SP_PY, [(
         '    if not _BODY_SIZE_RE.match(v):',
         '    if False:',
     )]),
    ('S6 reject_direct_ip 开启时不再强制 HTTPS',
     SP_PY, [(
         '    if clean["reject_direct_ip"]:\n'
         '        if not clean["ssl_enabled"]:',
         '    if clean["reject_direct_ip"]:\n'
         '        if False:',
     )]),
    ('S7 规则名称不再拒绝空字符串',
     SP_PY, [(
         '    if not s:\n'
         '        raise StandaloneProxyError("name 不能为空（1-64 字符）")',
         '    if False:\n'
         '        raise StandaloneProxyError("name 不能为空（1-64 字符）")',
     )]),
    ('S8 校验不再拒绝重复规则 id',
     SP_PY, [(
         '        if rule["id"] in seen_ids:',
         '        if False:',
     )]),
    ('S9 校验不再拒绝面板/网关/认证服务保留端口',
     SP_PY, [(
         '        if port in reserved:',
         '        if False:',
     )]),
    ('S10 校验不再拒绝同端口 HTTPS/HTTP 混用',
     SP_PY, [(
         '        if len(ssl_modes) > 1:',
         '        if False:',
     )]),
    ('S11 校验不再要求同端口多条启用规则都填域名',
     SP_PY, [(
         '                if not r["domain"]:\n'
         '                    raise StandaloneProxyError(\n'
         '                        f"端口 {port} 有多条启用规则时每条都必须填写域名（rules[{idx}] 为空）")',
         '                if False:\n'
         '                    raise StandaloneProxyError(\n'
         '                        f"端口 {port} 有多条启用规则时每条都必须填写域名（rules[{idx}] 为空）")',
     )]),
    ('S12 校验不再拒绝同端口重复域名',
     SP_PY, [(
         '                if r["domain"] in seen_domains:',
         '                if False:',
     )]),
    # ── backend/standalone_proxy.py：端口提取与 nginx 生成 ──────────
    ('S13 端口提取把已停用规则也当启用',
     SP_PY, [(
         '        if not isinstance(en, bool) or not en:\n            continue',
         '        if not isinstance(en, bool):\n            continue',
     )]),
    ('S14 knock_tcp_ports 匹配错访问模式',
     SP_PY, [(
         '            if mode == "knock_required"}',
         '            if mode == "lan_only"}',
     )]),
    ('S15 public_direct_tcp_ports 匹配错访问模式',
     SP_PY, [(
         '                   if mode == "public_direct"})',
         '                   if mode == "lan_only"})',
     )]),
    ('S16 nginx 生成不再过滤已停用规则',
     SP_PY, [(
         '        if rule["enabled"]:\n            rules.append(rule)',
         '        if True:\n            rules.append(rule)',
     )]),
    ('S17 有 websocket 规则时不再输出 map',
     SP_PY, [(
         '    if any(r["websocket"] for r in rules):',
         '    if False:',
     )]),
    ('S18 开启禁 IP 直连时不再生成兜底 default_server',
     SP_PY, [(
         '        if any(r["reject_direct_ip"] and r["ssl_enabled"] for r in port_rules):',
         '        if False:',
     )]),
    ('S19 兜底拒绝块 ssl_reject_handshake 改成 off',
     SP_PY, [(
         '            L.append("    ssl_reject_handshake on;")',
         '            L.append("    ssl_reject_handshake off;")',
     )]),
    ('S20 两处 server_tokens 都改成 on',
     SP_PY, [
         ('            L.append("    server_name _;")\n'
          '            L.append("    server_tokens off;")',
          '            L.append("    server_name _;")\n'
          '            L.append("    server_tokens on;")'),
         ('            L.append("    server_tokens off;")\n'
          '            if r["domain"]:',
          '            L.append("    server_tokens on;")\n'
          '            if r["domain"]:'),
     ]),
    ('S21 lan_only 不再输出内网 allow/deny',
     SP_PY, [(
         '            if r["access_mode"] == "lan_only":',
         '            if False:',
     )]),
    ('S22 443 端口 Host 头也拼上 $server_port',
     SP_PY, [(
         '            host_header = "$host" if port in (80, 443) else "$host:$server_port"',
         '            host_header = "$host:$server_port"',
     )]),
    ('S23 https 上游不再输出 proxy_ssl_server_name',
     SP_PY, [(
         '            if proto == "https":',
         '            if False:',
     )]),
    ('S24 基础安全响应头 nosniff 被改掉',
     SP_PY, [(
         '            L.append(\'        add_header X-Content-Type-Options "nosniff" always;\')',
         '            L.append(\'        add_header X-Content-Type-Options "sniff" always;\')',
     )]),
    ('S25 证书路径校验失败时仍写入非法路径',
     SP_PY, [(
         '        if cp and kp:',
         '        if True:',
     )]),
    # ── backend/app.py：校验、配置变量、配置剥离与部署 ──────────────
    ('A1 validate_config 不再调用独立反代校验',
     APP_PY, [(
         '    try:\n'
         '        standalone_proxy.validate_standalone_proxy(cfg, https_port=HTTPS_PORT)\n'
         '    except standalone_proxy.StandaloneProxyError as e:\n'
         '        errs.append(f"standalone_proxy 配置非法: {e}")',
         '    pass',
     )]),
    ('A2 config_to_variables 不再并入 knock_required 端口',
     APP_PY, [(
         '    for _sp_port in standalone_proxy.knock_tcp_ports(config):\n'
         '        all_tcp.add(_sp_port)',
         '    pass',
     )]),
    ('A3 STANDALONE_PUBLIC_TCP_PORTS 永远输出空串',
     APP_PY, [(
         '        "STANDALONE_PUBLIC_TCP_PORTS": ", ".join(\n'
         '            str(p) for p in standalone_proxy.public_direct_tcp_ports(config)),',
         '        "STANDALONE_PUBLIC_TCP_PORTS": "",',
     )]),
    ('A4 /api/config 不再剔除旧快照里的 standalone_proxy',
     APP_PY, [(
         '        for k in STANDALONE_PROXY_OWNED_CONFIG_KEYS:\n'
         '            incoming.pop(k, None)',
         '        for k in ():\n'
         '            incoming.pop(k, None)',
     )]),
    ('A5 /api/rules/preview-changes 不再剔除 standalone_proxy',
     APP_PY, [(
         '    for k in STANDALONE_PROXY_OWNED_CONFIG_KEYS:\n'
         '        proposed.pop(k, None)',
         '    pass',
     )]),
    ('A6 独立部署候选校验使用认证网关文件名',
     APP_PY, [(
         '                content, filename=standalone_proxy.STANDALONE_CONF_NAME)',
         '                content, filename=GATEWAY_CONF_NAME)',
     )]),
    ('A7 删除独立 conf 时不再检查受管标记',
     APP_PY, [(
         '                    if first == standalone_proxy.STANDALONE_CONF_MARKER:',
         '                    if False:',
     )]),
    ('A8 nginx -t 失败时不再回滚独立 conf',
     APP_PY, [(
         '        ok, msg = _nginx_test()\n'
         '        if not ok:\n'
         '            return _undo(f"nginx -t 失败：{msg}")\n'
         '\n'
         '        r_ok, r_msg = _nginx_reload()\n'
         '        if not r_ok:\n'
         '            return False, f"独立反代配置已写入，但 nginx 重载失败：{r_msg}"',
         '        ok, msg = _nginx_test()\n'
         '        if False:\n'
         '            return _undo(f"nginx -t 失败：{msg}")\n'
         '\n'
         '        r_ok, r_msg = _nginx_reload()\n'
         '        if not r_ok:\n'
         '            return False, f"独立反代配置已写入，但 nginx 重载失败：{r_msg}"',
     )]),
    ('A9 无启用规则且无旧文件时仍然跑 nginx 测试与 reload',
     APP_PY, [(
         '    if content is None and not os.path.exists(conf_path):',
         '    if False:',
     )]),
    ('A10 POST 新增规则信任用户传入的 id',
     APP_PY, [(
         '    new_id = standalone_proxy.new_rule_id(existing_ids)',
         '    new_id = data.get("id") or standalone_proxy.new_rule_id(existing_ids)',
     )]),
    ('A11 toggle 不再翻转启用状态',
     APP_PY, [(
         '        new_enabled = not bool(rule.get("enabled", True))',
         '        new_enabled = bool(rule.get("enabled", True))',
     )]),
    ('A12 POST 新增规则跳过 nginx 部署直接落盘',
     APP_PY, [(
         '    deploy_ok, deploy_msg = _deploy_standalone_proxy_nginx(config)\n'
         '    if not deploy_ok:\n'
         '        sp["rules"].pop()',
         '    deploy_ok, deploy_msg = True, "ok"\n'
         '    if False:\n'
         '        sp["rules"].pop()',
     )]),
    # ── backend/template_engine.py：防火墙渲染期注入 ────────────────
    ('T1 generate_rules 不再调用独立反代通配符放行注入',
     TPL_PY, [(
         '    template = _inject_standalone_public_rules(template, variables)',
         '    pass',
     )]),
    ('T2 注入端口范围校验被绕过',
     TPL_PY, [(
         '        if n < 1 or n > 65535:',
         '        if False:',
     )]),
    ('T3 直放规则插到文件末尾而不是敲门跳转之前',
     TPL_PY, [(
         '    lines[idx:idx] = [rule]',
         '    lines.append(rule)',
     )]),
    ('T4 直放规则注释标记被改掉',
     TPL_PY, [(
         "    rule = '        %s accept comment \"standalone-rp-public\"' % expr",
         "    rule = '        %s accept comment \"standalone-public\"' % expr",
     )]),
    # ── frontend/app.js：状态清理、表单校验与 API 调用 ──────────────
    ('F1 clearSensitiveState 不再清空独立反代状态与编辑态',
     APP_JS, [(
         '      if (this.sp) {\n'
         '        this.sp = { rules: [], certificates: [], gateway_port: 8443, loading: false };\n'
         '      }\n'
         '      this.spEditingRule = null;',
         '      /* mutated: keep standalone state */',
     )]),
    ('F2 前端端口冲突不再拦截 5443',
     APP_JS, [(
         "      if (port === 5443) return '监听端口不能是 5443（面板 HTTPS 端口）';",
         "      if (false) return '监听端口不能是 5443（面板 HTTPS 端口）';",
     )]),
    ('F3 前端表单不再校验禁 IP 直连必须启用 HTTPS',
     APP_JS, [(
         "        if (rule.ssl_enabled === false) return '开启禁 IP 直连时必须启用 HTTPS';",
         "        if (false) return '开启禁 IP 直连时必须启用 HTTPS';",
     )]),
    ('F4 saveSpRule 提交前不再做表单校验',
     APP_JS, [(
         '      if (!editing || !this.spRuleFormValid()) {',
         '      if (!editing) {',
     )]),
    ('F5 前端 toggle 永远发送启用',
     APP_JS, [(
         '      const next = rule.enabled === false;',
         '      const next = true;',
     )]),
    ('F6 loadStandaloneProxy 请求错接口地址',
     APP_JS, [(
         "        const resp = await api.get('/api/standalone-proxy/rules');",
         "        const resp = await api.get('/api/reverse-proxy/rules');",
     )]),
    ('F7 编辑保存错用 POST 而非 PUT',
     APP_JS, [(
         "          const resp = await api.put('/api/standalone-proxy/rules/' + this.sp.rules[idx].id, rule);",
         "          const resp = await api.post('/api/standalone-proxy/rules/' + this.sp.rules[idx].id, rule);",
     )]),
    # ── frontend/index.html：标签分离与独立面板 ────────────────────
    ('H1 独立反代标签按钮指向错误标签',
     INDEX_HTML, [(
         '<button @click="rpTab = \'standalone\'"',
         '<button @click="rpTab = \'settings\'"',
     )]),
    ('H2 独立反代面板显示条件错绑到 rules',
     INDEX_HTML, [(
         '<div x-show="rpTab === \'standalone\'">',
         '<div x-show="rpTab === \'rules\'">',
     )]),
    ('H3 独立反代定位说明文案被删掉',
     INDEX_HTML, [(
         '独立端口运行、不经过认证网关登录页',
         '独立端口',
     )]),
    # ── tools/deploy.sh：部署校验清单 ──────────────────────────────
    ('D1 deploy.sh 的 md5 校验清单漏掉 standalone_proxy.py',
     DEPLOY_SH, [(
         'for _extra_mod in wg_vpn.py qr_svg.py spa_fwknop.py platform_mode.py wan_detect.py standalone_proxy.py; do',
         'for _extra_mod in wg_vpn.py qr_svg.py spa_fwknop.py platform_mode.py wan_detect.py; do',
     )]),
]


def _run(cmd):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    if not env.get('NFT_BIN'):
        cand = '/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft'
        if os.path.isfile(cand):
            env['NFT_BIN'] = cand
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT,
                       timeout=300, env=env)
    return r.returncode, (r.stdout + r.stderr)


def run_tests():
    rc_py, out_py = _run([sys.executable, TEST_PY])
    if rc_py != 0 and _has_fail_line(out_py):
        return rc_py, out_py
    rc_js, out_js = _run(['node', TEST_JS])
    return rc_js, out_js if rc_js != 0 else out_py + '\n' + out_js


def _has_fail_line(out):
    for line in out.splitlines():
        s = line.strip()
        if '[FAIL]' in s and '[PASS]' not in s:
            return True
    return False


def restore():
    for path, content in ORIG.items():
        with open(path, 'w', encoding='utf-8') as f:
            f.write(content)


def main():
    guard = MutationGuard(ROOT)
    guard.snapshot()
    try:
        restore()
        print('=== 基线：未变异时后端与前端测试必须全绿 ===')
        rc_py, out_py = _run([sys.executable, TEST_PY])
        rc_js, out_js = _run(['node', TEST_JS])
        if rc_py != 0 or rc_js != 0:
            print('[FAIL] 基线就不绿，变异验证无意义 —— 先修测试')
            if rc_py != 0:
                print(out_py[-3000:])
            if rc_js != 0:
                print(out_js[-3000:])
            return 1
        print('  [PASS] 基线通过')
        print()

        caught = missed = 0
        total = len(MUTATIONS)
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
                    print(f'        命中 {occur} 次: {old[:80]!r}')
                missed += 1
                continue
            try:
                mutated = src
                for old, new in edits:
                    mutated = mutated.replace(old, new)
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(mutated)
                rc, out = run_tests()
                if rc != 0 and _has_fail_line(out):
                    first = next((l.strip() for l in out.splitlines()
                                  if '[FAIL]' in l and '[PASS]' not in l), '')
                    print(f'  [PASS] {name}  -- 被捕获')
                    print(f'      -> {first[:160]}')
                    caught += 1
                else:
                    print(f'  [FAIL] {name}  -- 漏网！测试没抓住')
                    missed += 1
            finally:
                restore()

        print()
        print(f'======== 结果：捕获 {caught} / {total} ========')
        if missed:
            print('源码已全部还原，但有漏网项 —— 上面标 [FAIL] 的测试是假测试')
        else:
            print('源码已全部还原')
        return 0 if missed == 0 else 1
    finally:
        restore()
        guard.restore()


if __name__ == '__main__':
    sys.exit(main())
