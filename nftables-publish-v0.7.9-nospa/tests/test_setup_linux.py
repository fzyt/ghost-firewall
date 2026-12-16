#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Linux 云服务器一键安装脚本（setup/setup-linux.sh）的行为测试。

运行:  PYTHONDONTWRITEBYTECODE=1 python3 tests/test_setup_linux.py

为什么真跑 shell 而不是 grep 源码
---------------------------------
「SSH 端口探测要跳过注释掉的 Port」「--ssh-port 0 表示不直放」
「精简拷贝不带走 tests/」这类约束，写成文本断言的话换个写法照样通过
（本仓库的 M15/M29 锚点失配就是同一个道理：断言看着在，其实在测别的东西）。
所以这里把脚本 source 起来**真的跑一遍**，看它实际的输出与落盘结果。

只读脚本本身，所有产物都写在临时目录里：
不碰 /opt/nftables-web-v2，不碰 /etc/nftables，不碰任何真机。
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP = os.path.join(ROOT, 'setup', 'setup-linux.sh')
SYSTEMD_DIR = os.path.join(ROOT, 'setup', 'systemd')

PASS, FAIL = [], []


def check(name, ok, detail=''):
    (PASS if ok else FAIL).append(name)
    print(('  [PASS] ' if ok else '  [FAIL] ') + name + (f'  — {detail}' if detail else ''))


def sec(title):
    print(f'\n=== {title} ===')


def sh(cmd, env=None, timeout=60):
    """跑一段 sh。脚本通过 NFTWEB_SETUP 环境变量指路。"""
    e = dict(os.environ)
    e['NFTWEB_SETUP'] = SETUP
    e['NFTWEB_SETUP_DIR'] = os.path.join(ROOT, 'setup')
    e['NFTWEB_SETUP_LINUX_NO_MAIN'] = '1'
    e.update(env or {})
    p = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True,
                       env=e, timeout=timeout)
    return p


def source(cmd, env=None):
    """source 脚本后执行一段命令。"""
    return sh('. "$NFTWEB_SETUP"\n' + cmd, env=env)


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


# ============================================================
sec('SSH 端口探测')
# ============================================================
with tempfile.TemporaryDirectory() as td:
    cfg = os.path.join(td, 'sshd_config')
    with open(cfg, 'w', encoding='utf-8') as f:
        f.write('#Port 2222\n'
                'Port 2200\n'
                'Port 3300\n'
                '\n')
    out = source('detect_sshd_port "%s"' % cfg).stdout.strip()
    check('探测到第一个合法 Port（跳过注释行，取 2200 而非 2222/3300）',
          out == '2200', '实际=%r' % out)

    cfg2 = os.path.join(td, 'sshd_config2')
    with open(cfg2, 'w', encoding='utf-8') as f:
        f.write('#Port 2222\nPort 0\nPort 99999\n')
    out = source('detect_sshd_port "%s"' % cfg2).stdout.strip()
    check('只有注释/越界端口时回落 22', out == '22', '实际=%r' % out)

    out = source('detect_sshd_port "%s"' % os.path.join(td, 'nope')).stdout.strip()
    check('配置文件不存在时回落 22', out == '22', '实际=%r' % out)


# ============================================================
sec('--ssh-port 参数与 0 / none')
# ============================================================
out = source('parse_args --ssh-port 2222\n'
             'parse_ssh_port_arg "$ARG_SSH_PORT"\n'
             'echo "$SSH_OPEN $SSH_PORT"').stdout.strip()
check('--ssh-port 2222 → 直放 2222', out == '1 2222', '实际=%r' % out)

out = source('parse_args --ssh-port 0\n'
             'parse_ssh_port_arg "$ARG_SSH_PORT"\n'
             'echo "$SSH_OPEN $SSH_PORT"').stdout.strip()
check('--ssh-port 0 → 不直放', out == '0 0', '实际=%r' % out)

out = source('parse_args --ssh-port none\n'
             'parse_ssh_port_arg "$ARG_SSH_PORT"\n'
             'echo "$SSH_OPEN $SSH_PORT"').stdout.strip()
check('--ssh-port none → 不直放', out == '0 0', '实际=%r' % out)

# 取最后一行：脚本会往 stdout 打提示（[INFO] ...），那不是判定值。
out = source('parse_args --no-ssh-open\n'
             'resolve_ssh_settings\n'
             'echo "$SSH_OPEN $SSH_PORT"').stdout.strip().splitlines()[-1].strip()
check('--no-ssh-open → 不直放', out == '0 0', '实际=%r' % out)

p = source('parse_args --ssh-port 70000\nparse_ssh_port_arg "$ARG_SSH_PORT"')
check('越界端口被拒（退出码非 0）', p.returncode != 0,
      'rc=%d stderr=%s' % (p.returncode, p.stderr.strip()[:80]))

p = source('parse_args --ssh-port abc\nparse_ssh_port_arg "$ARG_SSH_PORT"')
check('非数字端口被拒（退出码非 0）', p.returncode != 0,
      'rc=%d stderr=%s' % (p.returncode, p.stderr.strip()[:80]))

p = source('parse_args --ssh-port 2200\n'
           'echo "ARG=$ARG_SSH_PORT"')
check('--ssh-port 参数被解析保存', p.stdout.strip() == 'ARG=2200',
      '实际=%r' % p.stdout.strip())


# ============================================================
sec('初始配置生成')
# ============================================================
with tempfile.TemporaryDirectory() as td:
    cfg_file = os.path.join(td, 'nftables-web-config.json')
    env = {'NFTWEB_CONFIG_DIR': td,
           'NFTWEB_CONFIG_FILE': cfg_file}
    p = source('write_initial_config 1 22', env=env)
    check('write_initial_config 退出码为 0', p.returncode == 0, p.stderr.strip()[:120])
    if os.path.exists(cfg_file):
        cfg = json.loads(read(cfg_file))
        check('platform = linux_server', cfg.get('platform') == 'linux_server',
              '实际=%r' % cfg.get('platform'))
        check('server_ssh_open = true', cfg.get('server_ssh_open') is True,
              '实际=%r' % cfg.get('server_ssh_open'))
        check('server_ssh_port = 22', cfg.get('server_ssh_port') == 22,
              '实际=%r' % cfg.get('server_ssh_port'))
        check('panel_allowed_nets = ["127.0.0.1/32"]',
              cfg.get('panel_allowed_nets') == ['127.0.0.1/32'],
              '实际=%r' % cfg.get('panel_allowed_nets'))
        check('敲门端口 1/2/3/4 写进配置',
              [cfg.get('knock%d_port' % i) for i in (1, 2, 3, 4)] == [1, 2, 3, 4],
              '实际=%r' % [cfg.get('knock%d_port' % i) for i in (1, 2, 3, 4)])
    else:
        check('初始配置文件已生成', False, '文件不存在: %s' % cfg_file)

    p = source('write_initial_config 0 0', env=env)
    cfg = json.loads(read(cfg_file))
    check('不直放时 server_ssh_open=false / port=0',
          cfg.get('server_ssh_open') is False and cfg.get('server_ssh_port') == 0,
          '实际=%r / %r' % (cfg.get('server_ssh_open'), cfg.get('server_ssh_port')))

    # 重跑安装脚本不能把管理员改过的配置抹掉
    with open(cfg_file, 'w', encoding='utf-8') as f:
        json.dump({'platform': 'linux_server', 'server_ssh_open': True,
                   'server_ssh_port': 22, 'panel_allowed_nets': ['127.0.0.1/32'],
                   'access_mode': 'trusted', 'trusted_ip4': '10.0.0.9'}, f)
    p = source('parse_args\nensure_initial_config 1 22', env=env)
    cfg = json.loads(read(cfg_file))
    check('配置已存在且没给 SSH 参数时保留原样',
          cfg.get('trusted_ip4') == '10.0.0.9' and cfg.get('access_mode') == 'trusted',
          '实际=%r' % cfg.get('trusted_ip4'))
    check('保留时不动 SSH 两项', cfg.get('server_ssh_port') == 22,
          '实际=%r' % cfg.get('server_ssh_port'))

    p = source('parse_args --ssh-port 2200\nensure_initial_config 1 2200', env=env)
    cfg = json.loads(read(cfg_file))
    check('给了 --ssh-port 时只改 SSH 两项',
          cfg.get('server_ssh_port') == 2200 and cfg.get('trusted_ip4') == '10.0.0.9',
          '实际=%r / %r' % (cfg.get('server_ssh_port'), cfg.get('trusted_ip4')))


# ============================================================
sec('systemd 单元内容')
# ============================================================
panel_path = os.path.join(SYSTEMD_DIR, 'ghost-firewall.service')
auth_path = os.path.join(SYSTEMD_DIR, 'ghost-firewall-auth.service')
check('面板单元文件存在', os.path.exists(panel_path), panel_path)
check('网关单元文件存在', os.path.exists(auth_path), auth_path)

if os.path.exists(panel_path):
    panel = read(panel_path)
    for name, needle in (
        ('面板单元含 NFTABLES_WEB_PLATFORM=linux_server',
         'Environment=NFTABLES_WEB_PLATFORM=linux_server'),
        ('面板单元含 NFTABLES_WEB_BIND=127.0.0.1',
         'Environment=NFTABLES_WEB_BIND=127.0.0.1'),
        ('面板单元 ExecStart 指向 backend/app.py',
         'ExecStart=/usr/bin/python3 /opt/nftables-web-v2/backend/app.py'),
        ('面板单元 Restart=on-failure', 'Restart=on-failure'),
        ('面板单元 After 含 network-online.target 与 nftables.service',
         'After=network-online.target nftables.service'),
    ):
        check(name, needle in panel, '缺: %s' % needle)

if os.path.exists(auth_path):
    auth = read(auth_path)
    for name, needle in (
        ('网关单元含 NFTABLES_WEB_PLATFORM=linux_server',
         'Environment=NFTABLES_WEB_PLATFORM=linux_server'),
        ('网关单元 ExecStart 指向 backend/auth_gateway.py',
         'ExecStart=/usr/bin/python3 /opt/nftables-web-v2/backend/auth_gateway.py'),
        ('网关单元 Restart=on-failure', 'Restart=on-failure'),
        ('网关单元 After=network-online.target', 'After=network-online.target'),
        ('网关单元以 nftweb 运行（systemd 原生降权）', 'User=nftweb'),
    ):
        check(name, needle in auth, '缺: %s' % needle)


# ============================================================
sec('精简拷贝')
# ============================================================
with tempfile.TemporaryDirectory() as td:
    src = os.path.join(td, 'src')
    os.makedirs(os.path.join(src, 'backend', '__pycache__'))
    os.makedirs(os.path.join(src, 'frontend'))
    os.makedirs(os.path.join(src, 'setup'))
    os.makedirs(os.path.join(src, 'tests'))
    for rel in ('backend/app.py', 'backend/__pycache__/app.cpython-312.pyc',
                'frontend/index.html', 'setup/setup.sh', 'tests/test_x.py'):
        with open(os.path.join(src, rel), 'w', encoding='utf-8') as f:
            f.write('x\n')
    for rel in ('VERSION', 'README.md', 'CHANGELOG.md'):
        with open(os.path.join(src, rel), 'w', encoding='utf-8') as f:
            f.write('v\n')

    dst = os.path.join(td, 'dst')
    p = source('copy_runtime_files "%s" "%s"' % (src, dst))
    check('copy_runtime_files 退出码为 0', p.returncode == 0, p.stderr.strip()[:120])
    for rel in ('backend/app.py', 'frontend/index.html', 'setup/setup.sh',
                'VERSION', 'README.md', 'CHANGELOG.md'):
        check('拷到 %s' % rel, os.path.exists(os.path.join(dst, rel)))
    check('不带 tests/', not os.path.exists(os.path.join(dst, 'tests')))
    check('不带 __pycache__/',
          not os.path.exists(os.path.join(dst, 'backend', '__pycache__')))
    check('不带 *.pyc',
          not any(f.endswith('.pyc') for _, _, fs in os.walk(dst) for f in fs))


# ============================================================
sec('codeload / GH_PROXY')
# ============================================================
out = source('project_pack_url main').stdout.strip()
check('main 走 codeload',
      out == 'https://codeload.github.com/fzyt/ghost-firewall/tar.gz/refs/heads/main',
      '实际=%r' % out)

out = source('project_pack_url v0.20.0').stdout.strip()
check('tag 走 codeload 的 refs/tags',
      out == 'https://codeload.github.com/fzyt/ghost-firewall/tar.gz/refs/tags/v0.20.0',
      '实际=%r' % out)

out = source('project_pack_url_fallback v0.20.0').stdout.strip()
check('备用源是 github.com 的 archive 地址',
      out == 'https://github.com/fzyt/ghost-firewall/archive/refs/tags/v0.20.0.tar.gz',
      '实际=%r' % out)

out = source('apply_gh_proxy "$(project_pack_url main)"').stdout.strip()
check('没有 GH_PROXY 时不改 URL',
      out == 'https://codeload.github.com/fzyt/ghost-firewall/tar.gz/refs/heads/main',
      '实际=%r' % out)

out = source('apply_gh_proxy "$(project_pack_url main)"',
             env={'GH_PROXY': 'https://ghproxy.example.com/'}).stdout.strip()
check('GH_PROXY 非空时拼前缀',
      out == 'https://ghproxy.example.com/https://codeload.github.com/fzyt/ghost-firewall/tar.gz/refs/heads/main',
      '实际=%r' % out)


# ============================================================
sec('WireGuard 依赖')
# ============================================================
_setup_text = read(SETUP)
check('依赖清单包含 wireguard-tools', 'wireguard-tools' in _setup_text)
check('依赖清单包含 iproute2', 'iproute2' in _setup_text)


# ============================================================
sec('防锁机与其它约束')
# ============================================================
script = read(SETUP)
check('脚本不含 nft flush ruleset（不接管宿主机整机规则集）',
      'flush ruleset' not in script)
# 只看**可执行行**：注释里提到这个路径是为了说明「不写它」，
# 按整份文本判会把说明本身当成证据。
code_lines = [ln for ln in script.splitlines()
              if ln.strip() and not ln.strip().startswith('#')]
code_text = '\n'.join(code_lines)
check('脚本的可执行行不碰 /etc/nftables.conf（不替换宿主机 nftables 配置）',
      '/etc/nftables.conf' not in code_text)
# 空的口令文件会被 _password_set() 判成「密码已设置」⇒ 面板锁死。
check('脚本不创建空的口令文件（面板要靠它缺失来显示首次设置框）',
      not re.search(r'>\s*"?\$[A-Z_]*"?[^\n]*nftables-web-password', code_text))
check('脚本含 --ssh-port / --no-ssh-open / --force / --help 四个参数',
      all(x in script for x in ('--ssh-port', '--no-ssh-open', '--force', '--help')))
check('脚本不改现有的 setup/setup.sh（独立文件）',
      os.path.abspath(SETUP) != os.path.abspath(os.path.join(ROOT, 'setup', 'setup.sh')))

p = subprocess.run(['sh', SETUP, '--help'], capture_output=True, text=True, timeout=30)
check('--help 退出码为 0 且打印用法', p.returncode == 0 and '用法' in p.stdout,
      'rc=%d' % p.returncode)


# ============================================================
print()
print('通过 %d / %d' % (len(PASS), len(PASS) + len(FAIL)))
if FAIL:
    print('失败项:')
    for f in FAIL:
        print('  - ' + f)
    sys.exit(1)
sys.exit(0)
