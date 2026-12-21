#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""方案 A（官方 .fwknoprc 导出 + TOTP 动态端口敲门）变异验证。

运行:
  PYTHONDONTWRITEBYTECODE=1 /tmp/nftables-test-venv/bin/python3 \
    tests/mutation_check_totp_knock_and_fwknoprc.py
"""
import os
import subprocess
import sys

os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _mutation_guard import MutationGuard  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOTP_PY = os.path.join(ROOT, 'backend', 'totp_knock.py')
SPA_PY = os.path.join(ROOT, 'backend', 'spa_fwknop.py')
TPL_PY = os.path.join(ROOT, 'backend', 'template_engine.py')
APP_PY = os.path.join(ROOT, 'backend', 'app.py')
APP_JS = os.path.join(ROOT, 'frontend', 'app.js')
INDEX_HTML = os.path.join(ROOT, 'frontend', 'index.html')
DEPLOY_SH = os.path.join(ROOT, 'tools', 'deploy.sh')
TEST_PY = os.path.join(ROOT, 'tests', 'test_totp_knock_and_fwknoprc.py')
TEST_JS = os.path.join(ROOT, 'tests', 'test_totp_fwknoprc_frontend.js')

TARGETS = [TOTP_PY, SPA_PY, TPL_PY, APP_PY, APP_JS, INDEX_HTML, DEPLOY_SH]
ORIG = {path: open(path, encoding='utf-8').read() for path in TARGETS}

MUTATIONS = [
    # ── backend/totp_knock.py：密钥、派生、校验、刷新脚本、轮换线程、视图 ──
    ('K1 生成密钥字节数改成 19（长度不再是 32 位 Base32）',
     TOTP_PY, [(
         "return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')",
         "return base64.b32encode(secrets.token_bytes(19)).decode('ascii').rstrip('=')",
     )]),
    ('K2 validate_secret 不再拒绝解码不足 16 字节的密钥',
     TOTP_PY, [(
         "    if len(key) < 16:\n"
         "        raise TotpKnockError('secret 解码后不足 16 字节')",
         "    if len(key) < 1:\n"
         "        raise TotpKnockError('secret 解码后不足 16 字节')",
     )]),
    ('K3 服务端派生端口把 k 偏移 1，与导出的客户端脚本不一致',
     TOTP_PY, [(
         "                key,\n"
         "                struct.pack('>QBB', int(step), k, attempt),\n"
         "                hashlib.sha256,\n",
         "                key,\n"
         "                struct.pack('>QBB', int(step), k + 1, attempt),\n"
         "                hashlib.sha256,\n",
     )]),
    ('K4 window_port_sets remaining 固定 period-1',
     TOTP_PY, [(
         '    remaining = period - (int(now) % period)',
         '    remaining = period - 1',
     )]),
    ('K5 window_port_sets 不再包含当前步之前的容忍窗口',
     TOTP_PY, [(
         '    else:\n'
         '        current_ports = derive_ports(secret_b32, cur_step, pmin, pmax)\n'
         '        for s in range(lo, hi + 1):',
         '    else:\n'
         '        current_ports = derive_ports(secret_b32, cur_step, pmin, pmax)\n'
         '        for s in range(cur_step, hi + 1):',
     )]),
    ('K6 window_port_sets 不再校验 period 白名单',
     TOTP_PY, [(
         "        if (isinstance(period, bool) or not isinstance(period, int)\n"
         "                or period not in ALLOWED_PERIODS):",
         "        if False:",
     )]),
    ('K7 window_port_sets 不再校验 window 白名单',
     TOTP_PY, [(
         "    if (isinstance(window, bool) or not isinstance(window, int)\n"
         "            or window not in ALLOWED_WINDOWS):",
         "    if False:",
     )]),
    ('K8 validate_totp_knock_config 不再校验 period 白名单',
     TOTP_PY, [(
         "    if period not in ALLOWED_PERIODS:\n"
         "        raise TotpKnockError('period 仅允许 30 / 60 / 120')",
         "    if False:\n"
         "        raise TotpKnockError('period 仅允许 30 / 60 / 120')",
     )]),
    ('K9 validate_totp_knock_config 不再校验 window 白名单',
     TOTP_PY, [(
         "    if window not in ALLOWED_WINDOWS:\n"
         "        raise TotpKnockError('window 仅允许 0 / 1 / 2')",
         "    if False:\n"
         "        raise TotpKnockError('window 仅允许 0 / 1 / 2')",
     )]),
    ('K10 端口范围最小跨度检查放宽到 100',
     TOTP_PY, [(
         "    if pmax - pmin < 1000:\n"
         "        raise TotpKnockError('端口范围跨度过小（至少 1000）')",
         "    if pmax - pmin < 100:\n"
         "        raise TotpKnockError('端口范围跨度过小（至少 1000）')",
     )]),
    ('K11 enabled=True 时不再要求 TOTP 密钥文件存在',
     TOTP_PY, [(
         "        if not secret:\n"
         "            raise TotpKnockError('启用 TOTP 动态敲门前请先生成密钥')",
         "        if False:\n"
         "            raise TotpKnockError('启用 TOTP 动态敲门前请先生成密钥')",
     )]),
    ('K12 刷新脚本漏掉 totp_knock4',
     TOTP_PY, [(
         "        ('totp_knock4', 'k4'),\n"
         "    )",
         "    )",
     )]),
    ('K13 刷新脚本表名校验接受任意表名',
     TOTP_PY, [(
         "    m = re.fullmatch(r'(?:inet\\s+)?(fw4|ghost_fw)', s)",
         "    m = re.fullmatch(r'(?:inet\\s+)?(\\S+)', s)",
     )]),
    ('K14 关闭时渲染变量 TOTP_KNOCK_ENABLED 改成 true',
     TOTP_PY, [(
         "        'TOTP_KNOCK_ENABLED': 'false',",
         "        'TOTP_KNOCK_ENABLED': 'true',",
     )]),
    ('K15 save_secret 落盘权限改成 0644',
     TOTP_PY, [(
         '        os.chmod(tmp_path, 0o600)',
         '        os.chmod(tmp_path, 0o644)',
     )]),
    ('K16 导出客户端脚本取摘要前 2 字节而非 4 字节',
     TOTP_PY, [(
         "            p = PORT_MIN + (int.from_bytes(d[:4], 'big') % span)",
         "            p = PORT_MIN + (int.from_bytes(d[:2], 'big') % span)",
     )]),
    ('K17 客户端 URI 协议写死 udp',
     TOTP_PY, [(
         "                quote(server, safe=''), proto))",
         "                quote(server, safe=''), 'udp'))",
     )]),
    ('K18 Rotator 写入失败不再记录 last_error',
     TOTP_PY, [(
         "            self._last_error = str(msg or '')[:300]",
         "            self._last_error = ''",
     )]),
    ('K19 Rotator status 永远报告 running=True',
     TOTP_PY, [(
         "                'running': self.is_running(),",
         "                'running': True,",
     )]),
    ('K20 get_view 泄露 TOTP 密钥明文',
     TOTP_PY, [(
         "        'keys_set': keys_set,\n"
         "        'preview': preview,",
         "        'keys_set': keys_set,\n"
         "        'secret': secret,\n"
         "        'preview': preview,",
     )]),
    ('K21 RFC6238 截断偏移写错（取首字节低 4 位）',
     TOTP_PY, [(
         "    offset = digest[-1] & 0x0F",
         "    offset = digest[0] & 0x0F",
     )]),
    ('K22 derive_draytek_ports 动态端口前后 3 位写反',
     TOTP_PY, [(
         "    return (p1, p2, 1000 + int(code[:3]), 2000 + int(code[3:]))",
         "    return (p1, p2, 1000 + int(code[3:]), 2000 + int(code[:3]))",
     )]),
    ('K23 前置端口不再避开 1000-2999 动态区间',
     TOTP_PY, [(
         "        if DRAYTEK_DYNAMIC_MIN <= p <= DRAYTEK_DYNAMIC_MAX:",
         "        if False:",
     )]),
    ('K24 两个前置固定端口允许相同',
     TOTP_PY, [(
         "    if p1 == p2:",
         "    if False:",
     )]),
    ('K25 validate_totp_knock_config 在 draytek 模式不强制 30 秒周期',
     TOTP_PY, [(
         "    if conf['mode'] == 'draytek_totp':\n"
         "        # RFC 6238 / iOS PortKnock 固定 30 秒步长。\n"
         "        period = DRAYTEK_PERIOD",
         "    if conf['mode'] == 'draytek_totp':\n"
         "        # RFC 6238 / iOS PortKnock 固定 30 秒步长。\n"
         "        pass",
     )]),
    ('K26 window_port_sets 在 draytek 模式不强制 30 秒步长',
     TOTP_PY, [(
         "    if mode == 'draytek_totp':\n"
         "        period = DRAYTEK_PERIOD\n",
         "    if mode == 'draytek_totp':\n"
         "        pass\n",
     )]),
    ('K27 validate_totp_knock_config 跳过保留端口冲突校验',
     TOTP_PY, [(
         "            if p in reserved:",
         "            if False:",
     )]),
    ('K28 build_otpauth_uri 位数写成 8 位',
     TOTP_PY, [(
         "            '&digits=6&period=30' % (",
         "            '&digits=8&period=30' % (",
     )]),
    ('K29 window_port_sets 返回空 totp_code_6',
     TOTP_PY, [(
         "        'totp_code_6': rfc6238_totp_code(secret_b32, int(now // DRAYTEK_PERIOD)),",
         "        'totp_code_6': '',",
     )]),
    ('K30 draytek 客户端脚本交换两个前置端口',
     TOTP_PY, [(
         "                .replace('__PREFIX1__', str(norm['prefix_port1']))\n"
         "                .replace('__PREFIX2__', str(norm['prefix_port2']))",
         "                .replace('__PREFIX1__', str(norm['prefix_port2']))\n"
         "                .replace('__PREFIX2__', str(norm['prefix_port1']))",
     )]),
    ('K31 get_render_variables 忽略 mode 按 ghost_4port 渲染',
     TOTP_PY, [(
         "                                mode=conf['mode'],\n"
         "                                prefix_port1=conf['prefix_port1'],\n"
         "                                prefix_port2=conf['prefix_port2'])",
         "                                mode='ghost_4port',\n"
         "                                prefix_port1=conf['prefix_port1'],\n"
         "                                prefix_port2=conf['prefix_port2'])",
     )]),
    ('K32 get_view 预览不返回 6 位验证码',
     TOTP_PY, [(
         "                'totp_code_6': sets['totp_code_6'],",
         "                'totp_code_6': '',",
     )]),
    ('K33 build_client_script_python 忽略 draytek_totp 模式',
     TOTP_PY, [(
         "    if norm['mode'] == 'draytek_totp':\n"
         "        return (DRAYTEK_CLIENT_TEMPLATE",
         "    if False:\n"
         "        return (DRAYTEK_CLIENT_TEMPLATE",
     )]),
    ('K34 validate_totp_knock_config 接受非法 mode',
     TOTP_PY, [(
         "    if not isinstance(mode, str) or mode.strip() not in ALLOWED_MODES:\n"
         "        raise TotpKnockError('mode 仅允许 ghost_4port / draytek_totp')",
         "    if False:\n"
         "        raise TotpKnockError('mode 仅允许 ghost_4port / draytek_totp')",
     )]),

    # ── backend/spa_fwknop.py：stanza/server 校验与 .fwknoprc 生成 ──
    ('S1 validate_spa_stanza 把 default 原样返回',
     SPA_PY, [(
         "    if not s or s.lower() == 'default':\n"
         "        return DEFAULT_SPA_STANZA",
         "    if not s:\n"
         "        return DEFAULT_SPA_STANZA",
     )]),
    ('S2 validate_spa_stanza 长度上限放宽到 64',
     SPA_PY, [(
         "_SPA_STANZA_RE = re.compile(r'^[A-Za-z0-9_.-]{1,48}$')",
         "_SPA_STANZA_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')",
     )]),
    ('S3 validate_spa_server 对 IP 输入返回空串',
     SPA_PY, [(
         "        ipaddress.ip_address(s)\n"
         "        return s",
         "        ipaddress.ip_address(s)\n"
         "        return ''",
     )]),
    ('S4 build_fwknoprc 节头写死 [default]',
     SPA_PY, [(
         "        '[%s]' % stanza,",
         "        '[default]',",
     )]),
    ('S5 build_fwknoprc SPA_SERVER 始终用占位符',
     SPA_PY, [(
         "        'SPA_SERVER %s' % server,",
         "        'SPA_SERVER <服务器地址>',",
     )]),
    ('S6 build_fwknoprc 永远不输出真实 KEY_BASE64/HMAC',
     SPA_PY, [(
         "    if keys and keys.get('key_b64') and keys.get('hmac_key_b64'):",
         "    if False:",
     )]),
    ('S7 strict_match 模式下 ALLOW_IP 不再写 resolve',
     SPA_PY, [(
         "    if mode == 'strict_match':\n"
         "        allow_ip = 'resolve'",
         "    if mode == 'strict_match':\n"
         "        allow_ip = 'source'",
     )]),
    ('S8 build_client_command 忽略 stanza 硬编码 default',
     SPA_PY, [(
         "% (stanza, DEFAULT_ACCESS_SERVICE, mode_args,",
         "% ('default', DEFAULT_ACCESS_SERVICE, mode_args,",
     )]),
    ('S9 validate_spa_config 不再保存 server',
     SPA_PY, [(
         "    conf['server'] = validate_spa_server(raw.get('server'))",
         "    conf['server'] = ''",
     )]),
    ('S10 validate_spa_config 不再保存 stanza',
     SPA_PY, [(
         "    conf['stanza'] = validate_spa_stanza(raw.get('stanza'))",
         "    conf['stanza'] = 'default'",
     )]),
    ('S11 build_fwknoprc 丢掉顶部空 [default] 全局节',
     SPA_PY, [(
         "    lines = [\n"
         "        '[default]',\n"
         "        '',\n"
         "        '[%s]' % stanza,",
         "    lines = [\n"
         "        '[%s]' % stanza,",
     )]),
    ('S12 build_fwknoprc 丢掉 SPA_SERVER_PROTO udp',
     SPA_PY, [(
         "        'SPA_SERVER_PROTO udp',",
         "        'SPA_SERVER_PROTO tcp',",
     )]),

    # ── backend/template_engine.py：TOTP 模式注入 ─────────────────
    ('T1 generate_rules 不再调用 _apply_totp_knock_mode',
     TPL_PY, [(
         '    template = _apply_totp_knock_mode(template, variables)',
         '    pass',
     )]),
    ('T2 四端口组替换成 @totp_knock1 而非 @totp_knock_all',
     TPL_PY, [(
         "        line = _TOTP_KNOCK_GROUP_RE.sub('@totp_knock_all', line)",
         "        line = _TOTP_KNOCK_GROUP_RE.sub('@totp_knock1', line)",
     )]),
    ('T3 单端口引用全部替换成 @totp_knock1',
     TPL_PY, [(
         "        line = _TOTP_KNOCK_SINGLE_RE.sub(\n"
         "            lambda m: '@totp_knock' + m.group(1), line)",
         "        line = _TOTP_KNOCK_SINGLE_RE.sub(\n"
         "            lambda m: '@totp_knock1', line)",
     )]),
    ('T4 不再跳过注释行，注释里的 UDP 示例也被替换',
     TPL_PY, [(
         "        if line.lstrip().startswith('#') or '$KNOCK' not in line:",
         "        if '$KNOCK' not in line:",
     )]),
    ('T5 5 个 set 的元素全部写成 all 集合',
     TPL_PY, [(
         "        elems = ', '.join(str(p) for p in sets[key])",
         "        elems = ', '.join(str(p) for p in sets['all'])",
     )]),

    # ── backend/app.py：API、独占字段、no-store、锁与线程 ─────────
    ('A1 _totp_nft_batch_writer 不再持 _FW_APPLY_LOCK',
     APP_PY, [(
         "        with _FW_APPLY_LOCK:\n"
         "            proc = subprocess.run(['nft', '-f', '-'], input=script,",
         "        if True:\n"
         "            proc = subprocess.run(['nft', '-f', '-'], input=script,",
     )]),
    ('A2 GET /api/spa/config 不返回 suggested_server',
     APP_PY, [(
         "        data = spa_fwknop.get_spa_view(cfg)\n"
         "        data['suggested_server'] = _suggested_spa_server(cfg)",
         "        data = spa_fwknop.get_spa_view(cfg)\n"
         "        data['suggested_server'] = ''",
     )]),
    ('A3 _suggested_spa_server 不再取 gateway_domain',
     APP_PY, [(
         "    gw = str(cfg.get('gateway_domain') or '').strip()",
         "    gw = ''",
     )]),
    ('A4 TOTP_KNOCK_OWNED_CONFIG_KEYS 不含 totp_knock',
     APP_PY, [(
         "TOTP_KNOCK_OWNED_CONFIG_KEYS = frozenset({\n"
         "    'totp_knock',\n"
         "})",
         "TOTP_KNOCK_OWNED_CONFIG_KEYS = frozenset({\n"
         "    'other_block',\n"
         "})",
     )]),
    ('A5 preview_rules_changes 不再剥除 TOTP 独占配置块',
     APP_PY, [(
         "    for k in TOTP_KNOCK_OWNED_CONFIG_KEYS:\n"
         "        proposed.pop(k, None)",
         "    pass",
     )]),
    ('A6 export-fwknoprc 不再检查登录态',
     APP_PY, [(
         "    \"\"\"导出可直接落盘的官方 .fwknoprc（含密钥明文，必须登录 + no-store）。\"\"\"\n"
         "    if not _is_authenticated():",
         "    \"\"\"导出可直接落盘的官方 .fwknoprc（含密钥明文，必须登录 + no-store）。\"\"\"\n"
         "    if False:",
     )]),
    ('A7 export-fwknoprc 未生成密钥时不再返回 400',
     APP_PY, [(
         "        if not keys.get('key_b64') or not keys.get('hmac_key_b64'):",
         "        if False:",
     )]),
    ('A8 export-fwknoprc 忽略请求里的 stanza 覆盖',
     APP_PY, [(
         "            conf['stanza'] = spa_fwknop.validate_spa_stanza(body.get('stanza'))",
         "            conf['stanza'] = 'default'",
     )]),
    ('A9 export-fwknoprc 的 chmod_hint 被清空',
     APP_PY, [(
         "        'chmod_hint': 'chmod 600 ~/.fwknoprc',",
         "        'chmod_hint': '',",
     )]),
    ('A10 export-fwknoprc format=file 文件名写成 fwknoprc.txt',
     APP_PY, [(
         "        resp.headers['Content-Disposition'] = 'attachment; filename=\"fwknoprc\"'",
         "        resp.headers['Content-Disposition'] = 'attachment; filename=\"fwknoprc.txt\"'",
     )]),
    ('A11 TOTP export-client format=file 文件名写错',
     APP_PY, [(
         "        resp.headers['Content-Disposition'] = 'attachment; filename=\"totp_knock_client.py\"'",
         "        resp.headers['Content-Disposition'] = 'attachment; filename=\"client.py\"'",
     )]),
    ('A12 generate-secret 响应不再设置 no-store',
     APP_PY, [(
         "        'message': '密钥已生成并保存到 0600 文件。请立即导出或复制客户端脚本 —— 刷新页面后不再显示明文。',\n"
         "    }})\n"
         "    resp.headers['Cache-Control'] = 'no-store'",
         "        'message': '密钥已生成并保存到 0600 文件。请立即导出或复制客户端脚本 —— 刷新页面后不再显示明文。',\n"
         "    }})\n"
         "    resp.headers['Cache-Control'] = 'public'",
     )]),
    ('A13 保存 TOTP 配置启用时不再启动 rotator',
     APP_PY, [(
         "        if clean.get('enabled'):\n"
         "            rot = totp_knock.start_rotator(load_config, _totp_nft_batch_writer)\n"
         "            rot.reload()",
         "        if clean.get('enabled'):\n"
         "            totp_knock.get_rotator()",
     )]),
    ('A14 保存 TOTP 配置关闭时不再停止 rotator',
     APP_PY, [(
         "        else:\n"
         "            totp_knock.stop_rotator()",
         "        else:\n"
         "            pass",
     )]),
    ('A15 export-client 未生成密钥时不再返回明确提示',
     APP_PY, [(
         "    if not secret:\n"
         "        return jsonify({'success': False, 'code': 'TOTP_KEYS_NOT_SET',",
         "    if False:\n"
         "        return jsonify({'success': False, 'code': 'TOTP_KEYS_NOT_SET',",
     )]),
    ('A16 config_to_variables draytek_totp 不再强制 tcp',
     APP_PY, [(
         "    if totp_conf.get(\"enabled\") and totp_conf.get(\"mode\") == \"draytek_totp\":\n"
         "        # iOS PortKnock (DrayTek TOTP) 追加的动态端口固定发 TCP 纯 SYN。\n"
         "        _knock_protocol = \"tcp\"",
         "    if False:\n"
         "        _knock_protocol = \"tcp\"",
     )]),
    ('A17 _apply_ruleset_locked 成功后不调用 rotator.refresh_now',
     APP_PY, [(
         "        totp_cfg = config.get(\"totp_knock\") if isinstance(config, dict) else None\n"
         "        if isinstance(totp_cfg, dict) and totp_cfg.get(\"enabled\"):",
         "        totp_cfg = config.get(\"totp_knock\") if isinstance(config, dict) else None\n"
         "        if False:",
     )]),
    ('A18 generate-secret 不再返回 otpauth_uri',
     APP_PY, [(
         """        'otpauth_uri': otpauth_uri,
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
        'preview': preview,
        'runtime': view.get('runtime'),
        'mode': conf.get('mode', 'ghost_4port'),""",
         """        'otpauth_uri': '',
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
        'preview': preview,
        'runtime': view.get('runtime'),
        'mode': conf.get('mode', 'ghost_4port'),""",
     )]),
    ('A19 export-client 不再返回 secret',
     APP_PY, [(
         """        'mode': conf.get('mode', 'ghost_4port'),
        'secret': secret,
        'client_uri': uri,""",
         """        'mode': conf.get('mode', 'ghost_4port'),
        'secret': '',
        'client_uri': uri,""",
     )]),
    ('A20 export-client 响应不再设置 no-store',
     APP_PY, [(
         """        'otpauth_uri': otpauth_uri,
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
    }})
    resp.headers['Cache-Control'] = 'no-store'
    return resp""",
         """        'otpauth_uri': otpauth_uri,
        'otpauth_qr_data_uri': qr_svg.make_qr_data_uri(otpauth_uri),
        'totp_code_6': totp_code_6,
    }})
    resp.headers['Cache-Control'] = 'public'
    return resp""",
     )]),
    ('A21 export-client draytek 模式不再强制 knock_protocol=tcp',
     APP_PY, [(
         """    proto = str((cfg or {}).get('knock_protocol', 'udp') or 'udp').strip().lower()
    if conf.get('mode') == 'draytek_totp':
        proto = 'tcp'""",
         """    proto = str((cfg or {}).get('knock_protocol', 'udp') or 'udp').strip().lower()
    if False:
        proto = 'tcp'""",
     )]),
    ('A22 generate-secret 不返回新密钥 preview',
     APP_PY, [(
         """        'totp_code_6': totp_code_6,
        'preview': preview,
        'runtime': view.get('runtime'),
        'mode': conf.get('mode', 'ghost_4port'),""",
         """        'totp_code_6': totp_code_6,
        'preview': None,
        'runtime': view.get('runtime'),
        'mode': conf.get('mode', 'ghost_4port'),""",
     )]),
    ('A23 generate-secret 不返回 runtime',
     APP_PY, [(
         """        'preview': preview,
        'runtime': view.get('runtime'),""",
         """        'preview': preview,
        'runtime': None,""",
     )]),
    ('A24 generate-secret 不读取新密钥视图',
     APP_PY, [(
         """    try:
        view = _totp_view_data(cfg)
    except Exception as e:""",
         """    try:
        view = {}
    except Exception as e:""",
     )]),
    ('A25 generate-secret 的 totp_code_6 不与 preview 对齐',
     APP_PY, [(
         """    if isinstance(preview, dict) and preview.get('totp_code_6'):
        totp_code_6 = preview['totp_code_6']""",
         """    if isinstance(preview, dict) and preview.get('totp_code_6'):
        totp_code_6 = '000000'""",
     )]),

    # ── frontend/app.js：清理、保存、导出与倒计时 ──────────────────
    ('F1 clearSensitiveState 不清空 spa.exported.qr_visible',
     APP_JS, [(
         "        this.spa.exported = {\n"
         "          fwknoprc: '', client_command: '', stanza: 'ghost-firewall', server: '',\n"
         "          qr_data_uri: '', qr_visible: false,\n"
         "        };",
         "        this.spa.exported = {\n"
         "          fwknoprc: '', client_command: '', stanza: 'ghost-firewall', server: '',\n"
         "          qr_data_uri: '', qr_visible: true,\n"
         "        };",
     )]),
    ('F2 clearSensitiveState 不清理 TOTP 定时器',
     APP_JS, [(
         "        if (typeof clearInterval === 'function') clearInterval(this._totpTimer);",
         "        if (typeof clearInterval === 'function') clearInterval(0);",
     )]),
    ('F3 clearSensitiveState 对缺失 totpKnock 不再防御',
     APP_JS, [(
         '      if (this.totpKnock) {',
         '      if (true) {',
     )]),
    ('F4 saveSpaConfig 不再提交 server/stanza',
     APP_JS, [(
         "          use_source_ip: mode !== 'packet_ip',\n"
         "          server: this.spa.server || '',\n"
         "          stanza: this.spa.stanza || 'ghost-firewall',",
         "          use_source_ip: mode !== 'packet_ip',\n"
         "          server: '',\n"
         "          stanza: 'default',",
     )]),
    ('F5 exportSpaFwknoprc 请求错接口',
     APP_JS, [(
         "        const r = await api.post('/api/spa/export-fwknoprc', {",
         "        const r = await api.post('/api/spa/config', {",
     )]),
    ('F6 downloadSpaFwknoprc 下载文件名写错',
     APP_JS, [(
         "      a.download = 'fwknoprc';",
         "      a.download = 'fwknoprc.txt';",
     )]),
    ('F7 generateSpaKeys 不再保存二维码',
     APP_JS, [(
         "          fwknoprc: d.fwknoprc || '',\n"
         "          client_command: d.client_command || '',\n"
         "          qr_data_uri: d.qr_data_uri || '',\n"
         "        };",
         "          fwknoprc: d.fwknoprc || '',\n"
         "          client_command: d.client_command || '',\n"
         "          qr_data_uri: '',\n"
         "        };",
     )]),
    ('F8 generateTotpSecret 绕过已有密钥二次确认',
     APP_JS, [(
         "      if (this.totpKnock.keys_set && !confirm('已有 TOTP 密钥。重新生成会使旧密钥与已导出的客户端立即失效，确定继续吗？')) {",
         "      if (false && !confirm('已有 TOTP 密钥。重新生成会使旧密钥与已导出的客户端立即失效，确定继续吗？')) {",
     )]),
    ('F9 applyTotpKnockData 把 window=0 回落成 1',
     APP_JS, [(
         "      this.totpKnock.window = [0, 1, 2].includes(win) ? win : 1;",
         "      this.totpKnock.window = [0, 1, 2].includes(win) ? 1 : 1;",
     )]),
    ('F10 倒计时归零不把 countdown 归零',
     APP_JS, [(
         "        this.totpKnock.countdown = left > 0 ? left : 0;",
         "        this.totpKnock.countdown = left > 0 ? left : 5;",
     )]),
    ('F11 saveTotpKnockConfig 提交固定 window=1',
     APP_JS, [(
         "          window: win,",
         "          window: 1,",
     )]),
    ('F12 downloadTotpClient 以 format=json 请求',
     APP_JS, [(
         "          body: JSON.stringify({ format: 'file', server: this.totpKnock.server || '' }),",
         "          body: JSON.stringify({ format: 'json', server: this.totpKnock.server || '' }),",
     )]),
    ('F13 exportTotpClient 请求错接口',
     APP_JS, [(
         "        const r = await api.post('/api/totp-knock/export-client', {",
         "        const r = await api.post('/api/totp-knock/config', {",
     )]),
    ('F14 clearGeneratedTotpSecret 不清空 exported.client_script',
     APP_JS, [(
         "    clearGeneratedTotpSecret() {\n"
         "      this.totpKnock.generated = {\n"
         "        secret: '', client_script: '', client_uri: '',\n"
         "        filename: 'totp_knock_client.py', qr_data_uri: '',\n"
         "        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',\n"
         "      };\n"
         "      this.totpKnock.exported = {\n"
         "        client_script: '', client_uri: '',",
         "    clearGeneratedTotpSecret() {\n"
         "      this.totpKnock.generated = {\n"
         "        secret: '', client_script: '', client_uri: '',\n"
         "        filename: 'totp_knock_client.py', qr_data_uri: '',\n"
         "        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',\n"
         "      };\n"
         "      this.totpKnock.exported = {\n"
         "        client_script: 'leak', client_uri: '',",
     )]),

    ('F15 knockModeSummary 把 DrayTek 模式误报为 TOTP 全动态',
     APP_JS, [(
         """      if (this.savedKnockMode === 'draytek_totp') return 'iOS PortKnock (DrayTek TOTP)';""",
         """      if (this.savedKnockMode === 'draytek_totp') return 'TOTP 全动态 4 端口';""",
     )]),
    ('F16 selectKnockMode 不标记未保存改动',
     APP_JS, [(
         """      this.knockDirty = (mode !== this.savedKnockMode) || this.knockDirty;""",
         """      this.knockDirty = false;""",
     )]),
    ('F17 selectKnockMode 拒绝 draytek_totp',
     APP_JS, [(
         """      if (!['off', 'static', 'ghost_4port', 'draytek_totp'].includes(mode)) return;""",
         """      if (!['off', 'static', 'ghost_4port'].includes(mode)) return;""",
     )]),
    ('F18 markKnockDirty 不清空旧保存反馈',
     APP_JS, [(
         """    markKnockDirty() {
      this.knockDirty = true;
      this.knockMessage = '';
    },""",
         """    markKnockDirty() {
      this.knockDirty = true;
    },""",
     )]),
    ('F19 afterKnockStaticSaved 不自动关闭 TOTP',
     APP_JS, [(
         """      if (this.knockMode === 'static' && this.totpKnock && this.totpKnock.enabled) {""",
         """      if (false) {""",
     )]),
    ('F20 saveTotpKnockConfig 提交固定 ghost_4port',
     APP_JS, [(
         """          enabled: true,
          mode: mode,""",
         """          enabled: true,
          mode: 'ghost_4port',""",
     )]),
    ('F21 saveTotpKnockConfig 不启用 TOTP',
     APP_JS, [(
         """          enabled: true,
          mode: mode,""",
         """          enabled: false,
          mode: mode,""",
     )]),
    ('F22 saveTotpKnockConfig 把 draytek 周期提交成 60',
     APP_JS, [(
         """          period: mode === 'draytek_totp' ? 30 : period,""",
         """          period: mode === 'draytek_totp' ? 60 : period,""",
     )]),
    ('F23 applyTotpKnockData 忽略 draytek_totp 模式',
     APP_JS, [(
         """      this.totpKnock.mode = data.mode === 'draytek_totp' ? 'draytek_totp' : 'ghost_4port';""",
         """      this.totpKnock.mode = 'ghost_4port';""",
     )]),
    ('F24 applyTotpKnockData 未保存改动时仍覆盖 knockMode',
     APP_JS, [(
         """      if (!this.knockDirty) {
        this.knockMode = this.savedKnockMode;
      }""",
         """      if (true) {
        this.knockMode = this.savedKnockMode;
      }""",
     )]),
    ('F25 generateTotpSecret 不保存 otpauth_uri',
     APP_JS, [(
         """          otpauth_uri: d.otpauth_uri || '',
          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.exported = {""",
         """          otpauth_uri: '',
          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.exported = {""",
     )]),
    ('F26 exportTotpClient 不保存 otpauth 二维码',
     APP_JS, [(
         """          otpauth_qr_data_uri: d.otpauth_qr_data_uri || '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.message = '已导出动态敲门客户端脚本与离线二维码';""",
         """          otpauth_qr_data_uri: '',
          totp_code_6: d.totp_code_6 || '',
        };
        this.totpKnock.message = '已导出动态敲门客户端脚本与离线二维码';""",
     )]),
    ('F27 clearGeneratedTotpSecret 不清空 exported otpauth 二维码',
     APP_JS, [(
         """        otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
      };
      this.totpKnock.message = '已清空页面中的密钥与脚本显示';""",
         """        otpauth_uri: '', otpauth_qr_data_uri: 'leak', totp_code_6: '',
      };
      this.totpKnock.message = '已清空页面中的密钥与脚本显示';""",
     )]),
    ('F28 clearSensitiveState 不清空 TOTP generated otpauth 二维码',
     APP_JS, [(
         """      if (this.totpKnock) {
        this.totpKnock.generated = {
          secret: '', client_script: '', client_uri: '',
          filename: 'totp_knock_client.py', qr_data_uri: '',
          otpauth_uri: '', otpauth_qr_data_uri: '', totp_code_6: '',
        };""",
         """      if (this.totpKnock) {
        this.totpKnock.generated = {
          secret: '', client_script: '', client_uri: '',
          filename: 'totp_knock_client.py', qr_data_uri: '',
          otpauth_uri: '', otpauth_qr_data_uri: 'leak', totp_code_6: '',
        };""",
     )]),
    ('F29 clearSensitiveState 不重置 knockDirty',
     APP_JS, [(
         """      this.knockDirty = false;
      this.knockMessage = '';
      if (this._totpTimer) {""",
         """      this.knockDirty = true;
      this.knockMessage = '';
      if (this._totpTimer) {""",
     )]),
    ('F30 exportSpaFwknoprc 不自动带入 suggested_server',
     APP_JS, [(
         """      if (!this.spa.server && this.spa.suggested_server) {
        this.spa.server = this.spa.suggested_server;
      }""",
         """      if (false) {
        this.spa.server = this.spa.suggested_server;
      }""",
     )]),
    ('F31 exportSpaFwknoprc 服务器为空时不拦截导出',
     APP_JS, [(
         """      if (!this.spa.server) {
        this.spa.exporting = false;""",
         """      if (false) {
        this.spa.exporting = false;""",
     )]),
    ('F32 generateSpaKeys 不清空旧 spa.exported',
     APP_JS, [(
         """        // 重新生成后旧的导出结果属于已失效密钥，必须同步清空。
        this.spa.exported = {
          fwknoprc: '',
          client_command: '',
          stanza: this.spa.stanza || 'ghost-firewall',
          server: '',
          qr_data_uri: '',
          qr_visible: false,
        };""",
         """        // 重新生成后旧的导出结果属于已失效密钥，必须同步清空。
        this.spa.exported.qr_visible = false;""",
     )]),
    ('F33 generateSpaKeys 清空后仍显示旧二维码',
     APP_JS, [(
         """        this.spa.exported = {
          fwknoprc: '',
          client_command: '',
          stanza: this.spa.stanza || 'ghost-firewall',
          server: '',
          qr_data_uri: '',
          qr_visible: false,
        };""",
         """        this.spa.exported = {
          fwknoprc: '',
          client_command: '',
          stanza: this.spa.stanza || 'ghost-firewall',
          server: '',
          qr_data_uri: '',
          qr_visible: true,
        };""",
     )]),
    ('F34 generateTotpSecret 忽略响应里的新 preview',
     APP_JS, [(
         """        if (d.preview) {""",
         """        if (false) {""",
     )]),
    ('F35 generateTotpSecret 不采用响应里的新 preview',
     APP_JS, [(
         """        if (d.preview) {
          this.totpKnock.preview = d.preview;""",
         """        if (d.preview) {
          this.totpKnock.preview = this.totpKnock.preview;""",
     )]),
    ('F36 generateTotpSecret preview 缺失时不回退拉取配置',
     APP_JS, [(
         """          this.totpKnock.preview = null;
          this.totpKnock.countdown = 0;
          this.totpKnock.preview_expires_at = 0;
          await this.loadTotpKnockConfig();""",
         """          this.totpKnock.preview = null;
          this.totpKnock.countdown = 0;
          this.totpKnock.preview_expires_at = 0;
          await Promise.resolve();""",
     )]),
    ('F37 generateTotpSecret 不更新 runtime',
     APP_JS, [(
         """        if (d.runtime) {
          this.totpKnock.runtime = d.runtime;
        }""",
         """        if (false) {
          this.totpKnock.runtime = d.runtime;
        }""",
     )]),
    ('F38 generateTotpSecret 不立即更新 preview 倒计时',
     APP_JS, [(
         """          this.totpKnock.preview = d.preview;
          const rem = Number(d.preview.remaining || 0);
          this.totpKnock.countdown = rem > 0 ? rem : 0;""",
         """          this.totpKnock.preview = d.preview;
          const rem = Number(d.preview.remaining || 0);
          this.totpKnock.countdown = 0;""",
     )]),

    # ── frontend/index.html：卡片文案、二维码绑定与按钮 ────────────
    ('F39 applyTotpKnockData 向导编辑期间不再保护表单（直接覆盖并退出向导）',
     APP_JS, [(
         """      // 向导编辑期间仅刷新实时只读字段，不覆盖表单、不退出向导
      if (this.totpKnock.uiMode === 'wizard') {""",
         """      if (false) {""",
     )]),
    ('F40 activeTotpQrUri 在 draytek_totp 返回 totpknock 二维码',
     APP_JS, [(
         """      if (this.knockMode === 'draytek_totp') {
        return g.otpauth_qr_data_uri || e.otpauth_qr_data_uri || '';
      }""",
         """      if (this.knockMode === 'draytek_totp') {
        return g.qr_data_uri || e.qr_data_uri || '';
      }""",
     )]),
    ('F41 activeTotpQrUri 在 ghost_4port 返回 otpauth 二维码',
     APP_JS, [(
         """      if (this.knockMode === 'ghost_4port') {
        return g.qr_data_uri || e.qr_data_uri || '';
      }""",
         """      if (this.knockMode === 'ghost_4port') {
        return g.otpauth_qr_data_uri || e.otpauth_qr_data_uri || '';
      }""",
     )]),
    ('F42 startTotpWizard 不保存编辑快照（取消无法还原）',
     APP_JS, [(
         """    startTotpWizard() {
      this.totpKnock.editSnapshot = this.snapshotTotpForm();""",
         """    startTotpWizard() {
      this.totpKnock.editSnapshot = null;""",
     )]),
    ('F43 cancelTotpWizard 不还原本地编辑值',
     APP_JS, [(
         """      if (s) {
        this.totpKnock.period = s.period;""",
         """      if (false) {
        this.totpKnock.period = s.period;""",
     )]),
    ('F44 saveTotpWizardStep1 保存成功也不推进到步骤 2',
     APP_JS, [(
         """      const ok = await this.saveTotpKnockConfig();
      if (ok) this.totpKnock.wizardStep = 2;""",
         """      const ok = await this.saveTotpKnockConfig();
      if (ok) this.totpKnock.wizardStep = 1;""",
     )]),
    ('F45 selectKnockMode 待切换时不进入 unconfigured 引导态',
     APP_JS, [(
         """        if (this.totpKnock.uiMode !== 'wizard') {
          this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
        }
      }
      this.knockDirty = (mode !== this.savedKnockMode) || this.knockDirty;""",
         """        if (false) {
          this.totpKnock.uiMode = this.totpSummaryReady() ? 'summary' : 'unconfigured';
        }
      }
      this.knockDirty = (mode !== this.savedKnockMode) || this.knockDirty;""",
     )]),

    ('F46 saveTotpKnockConfig 向导保存后不把 enabled 同步为 true',
     APP_JS, [(
         """        if (this.totpKnock.uiMode === 'wizard') {
          this.totpKnock.enabled = true;""",
         """        if (this.totpKnock.uiMode === 'wizard') {
          this.totpKnock.enabled = false;""",
     )]),
    ('F47 saveTotpKnockConfig 向导保存后不同步 savedKnockMode',
     APP_JS, [(
         """          this.totpKnock.mode = mode;
          this.savedKnockMode = mode;
          this.knockMode = mode;""",
         """          this.totpKnock.mode = mode;
          this.savedKnockMode = this.savedKnockMode;
          this.knockMode = mode;""",
     )]),
    ('F48 唯一二维码导出按钮在隐藏二维码时仍与切换按钮重复显示',
     INDEX_HTML, [(
         '                <button type="button" @click="exportTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  x-show="!activeTotpQrUri()"',
         '                <button type="button" @click="exportTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  x-show="!activeTotpQrUri() || !totpKnock.exported.qr_visible"',
     )]),
    ('F49 只读概览底部动作条恢复重复的修改配置按钮',
     INDEX_HTML, [(
         '              <div class="flex items-center gap-2 flex-wrap">\n'
         '                <button type="button" @click="exportTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  class="px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50">\n'
         "                  <span x-text=\"totpKnock.exporting ? '导出中...' : '查看二维码 / 导出客户端'\"></span>",
         '              <div class="flex items-center gap-2 flex-wrap">\n'
         '                <button type="button" @click="editTotpConfig()"\n'
         '                  class="px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100">修改配置</button>\n'
         '                <button type="button" @click="exportTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  class="px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50">\n'
         "                  <span x-text=\"totpKnock.exporting ? '导出中...' : '查看二维码 / 导出客户端'\"></span>",
     )]),

    ('H1 顶部总览条端口敲门摘要绑定错方法',
     INDEX_HTML, [(
         '<div class="text-sm font-medium mt-1" x-text="knockModeSummary()"></div>',
         '<div class="text-sm font-medium mt-1" x-text="spaSummary()"></div>',
     )]),
    ('H2 唯一 TOTP 二维码改成 x-html 注入',
     INDEX_HTML, [(
         '                <img :src="activeTotpQrUri()" alt="TOTP 动态敲门离线二维码"',
         '                <img x-html="activeTotpQrUri()" alt="TOTP 动态敲门离线二维码"',
     )]),
    ('H3 TOTP 下载按钮文案改掉',
     INDEX_HTML, [(
         '                <button type="button" @click="downloadTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  class="px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50">\n'
         '                  <span>下载 totp_knock_client.py</span>',
         '                <button type="button" @click="downloadTotpClient()" :disabled="totpKnock.exporting"\n'
         '                  class="px-3 py-1 border rounded text-xs bg-white hover:bg-gray-100 disabled:opacity-50">\n'
         '                  <span>下载客户端</span>',
     )]),
    ('H4 SPA 导出按钮不再按 keys_set 显示',
     INDEX_HTML, [(
         '            <button type="button" @click="exportSpaFwknoprc()" :disabled="spa.exporting" x-show="spa.keys_set"',
         '            <button type="button" @click="exportSpaFwknoprc()" :disabled="spa.exporting"',
     )]),
    ('H5 SPA 导出区去掉 chmod 600 提醒',
     INDEX_HTML, [(
         '官方 .fwknoprc（含密钥明文，请保存到客户端并执行 chmod 600 ~/.fwknoprc）',
         '官方 .fwknoprc（含密钥明文，请保存到客户端）',
     )]),
    ('H6 SPA 二维码切换按钮点错方法',
     INDEX_HTML, [(
         '              <button type="button" @click="toggleSpaQr()"',
         '              <button type="button" @click="toggleSpaQR()"',
     )]),
    ('H7 TOTP 周期下拉绑定错字段',
     INDEX_HTML, [(
         '                      <select x-model.number="totpKnock.period"',
         '                      <select x-model.number="totpKnock.periods"',
     )]),
    ('H8 SPA 子标签点击跳到端口敲门',
     INDEX_HTML, [(
         "          <button type=\"button\" @click=\"knockTab = 'spa'\"",
         "          <button type=\"button\" @click=\"knockTab = 'knock'\"",
     )]),
    ('H9 DrayTek 模式卡片点击切错模式',
     INDEX_HTML, [(
         "            <button type=\"button\" @click=\"selectKnockMode('draytek_totp')\"",
         "            <button type=\"button\" @click=\"selectKnockMode('ghost_4port')\"",
     )]),
    ('H10 唯一二维码节点不走 activeTotpQrUri 去重（直接绑定 exported otpauth）',
     INDEX_HTML, [(
         '                <img :src="activeTotpQrUri()" alt="TOTP 动态敲门离线二维码"',
         '                <img :src="totpKnock.exported.otpauth_qr_data_uri" alt="TOTP 动态敲门离线二维码"',
     )]),
    ('H11 Validate 验证码绑定错字段',
     INDEX_HTML, [(
         "                <div x-show=\"knockMode === 'draytek_totp'\" class=\"space-y-1\">\n"
         "                  <div>实时 Validate 验证码（6 位）：\n"
         "                    <span class=\"font-mono text-base font-semibold text-gray-900 tracking-widest\"\n"
         "                      x-text=\"totpKnock.preview && totpKnock.preview.totp_code_6 ? totpKnock.preview.totp_code_6 : '------'\"></span>",
         "                <div x-show=\"knockMode === 'draytek_totp'\" class=\"space-y-1\">\n"
         "                  <div>实时 Validate 验证码（6 位）：\n"
         "                    <span class=\"font-mono text-base font-semibold text-gray-900 tracking-widest\"\n"
         "                      x-text=\"totpKnock.preview && totpKnock.preview.step ? totpKnock.preview.step : '------'\"></span>",
     )]),
    ('H12 前置端口 2 输入框绑定到 prefix_port1',
     INDEX_HTML, [(
         'x-model.number="totpKnock.prefix_port2"',
         'x-model.number="totpKnock.prefix_port1"',
     )]),
    ('H13 SPA 节名输入框默认占位符写成 default',
     INDEX_HTML, [(
         '<input type="text" x-model.trim="spa.stanza" placeholder="ghost-firewall"',
         '<input type="text" x-model.trim="spa.stanza" placeholder="default"',
     )]),
    ('H14 SPA 卡片的空 [default] 全局节说明被删',
     INDEX_HTML, [(
         '官方 .fwknoprc 顶部保留空 [default] 全局节，具体配置写入此具名节（iOS PortKnock 只识别具名节）',
         '官方 .fwknoprc 顶部保留全局节，具体配置写入此具名节',
     )]),
    ('H16 生成态 otpauth URI 文本框绑定错字段',
     INDEX_HTML, [(
         '<textarea readonly x-model="totpKnock.generated.otpauth_uri" rows="2"',
         '<textarea readonly x-model="totpKnock.generated.otpauth_qr_data_uri" rows="2"',
     )]),

    # ── tools/deploy.sh：新增模块 md5 校验 ────────────────────────
    ('D1 deploy.sh 的 totp_knock.py 校验路径错',
     DEPLOY_SH, [(
         '    _totp_mod_real="$APP_DIR/backend/totp_knock.py"',
         '    _totp_mod_real="$APP_DIR/backend/totp_knock2.py"',
     )]),
    ('D2 deploy.sh 校验本地 totp_knock.py 的 md5 路径错',
     DEPLOY_SH, [(
         '    _totp_mod_md5_local="$(md5sum "$SRC/backend/totp_knock.py" 2>/dev/null | cut -d\' \' -f1 || true)"',
         '    _totp_mod_md5_local="$(md5sum "$SRC/backend/other_mod.py" 2>/dev/null | cut -d\' \' -f1 || true)"',
     )]),
]


def _run(cmd):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
               TOTP_TEST_SKIP_LIVE='1')
    if not env.get('NFT_BIN'):
        cand = '/home/kirito/.orca/bots/bot/tmp/nftdl/root/usr/sbin/nft'
        if os.path.isfile(cand):
            env['NFT_BIN'] = cand
    if not env.get('FWKNOP_BIN'):
        cand = '/home/kirito/.orca/bots/bot/tmp/fwknopdl/root/usr/bin/fwknop'
        if os.path.isfile(cand):
            env['FWKNOP_BIN'] = cand
    if not env.get('LD_LIBRARY_PATH'):
        cand = '/home/kirito/.orca/bots/bot/tmp/fwknopdl/root/usr/lib/x86_64-linux-gnu'
        if os.path.isdir(cand):
            env['LD_LIBRARY_PATH'] = cand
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
