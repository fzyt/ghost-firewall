"""
平台适配层：区分「OpenWrt 路由器」与「普通 Linux 云服务器」两种运行环境。

为什么需要这一层
----------------
本项目原本只跑在 OpenWrt 上，这套假设在云服务器上全都不成立：

  · 规则集以 flush ruleset 接管整机 —— 云主机上会把 Docker /
    Tailscale 等工具的表与链一起清掉（见 templates/nftables-server.conf）。
  · 内核日志在 logread 里 —— 云主机是 journald。
  · nginx 由 /etc/init.d/nginx 管 —— 云主机是 systemd。
  · 面板只绑「内网网卡」 —— 云主机没有内网网段这回事。

平台判定口径（必须显式触发）
--------------------------------
只有两种情况算 linux_server：

  1. 环境变量 NFTABLES_WEB_PLATFORM=linux_server
  2. 配置里 config['platform'] == 'linux_server'

否则一律 openwrt。

注意：绝不能靠「有没有 /etc/openwrt_release」判断：开发机本身就是 Ubuntu
   （没有这个文件）⇒ 那样判会让所有 OpenWrt 场景的测试全部误切成
   linux_server，既有 OpenWrt 单测全线变红。这里只认显式信号。
"""

import os
import re
import shutil
import subprocess

PLATFORM_ENV = 'NFTABLES_WEB_PLATFORM'
PLATFORM_OPENWRT = 'openwrt'
PLATFORM_LINUX_SERVER = 'linux_server'

# nftables 表名：OpenWrt 是 fw4（fw4 被本项目停用后接管），云服务器独立用表。
NFT_TABLE_OPENWRT = 'fw4'
NFT_TABLE_LINUX_SERVER = 'ghost_fw'

DEFAULT_SSHD_PORT = 22

# sshd_config 里的 Port 指令：允许行尾注释（sshd_config 支持）。
_RE_SSHD_PORT = re.compile(r'^\s*Port\s+(\d+)\s*(?:#.*)?$', re.M)


def get_platform(config=None):
    """当前平台：'openwrt' 或 'linux_server'。

    判定只看两个显式信号（环境变量 / 配置里的 platform 字段），
    任何「猜测」（有没有 openwrt_release、发行版名字……）都不参与 ——
    猜错的代价是整套规则集加载到错误的表里。
    """
    env = os.environ.get(PLATFORM_ENV, '') or ''
    if env.strip().lower() == PLATFORM_LINUX_SERVER:
        return PLATFORM_LINUX_SERVER
    if isinstance(config, dict):
        val = config.get('platform')
        if isinstance(val, str) and val.strip().lower() == PLATFORM_LINUX_SERVER:
            return PLATFORM_LINUX_SERVER
    return PLATFORM_OPENWRT


def is_linux_server(config=None):
    """是否运行在普通 Linux 云服务器上。"""
    return get_platform(config) == PLATFORM_LINUX_SERVER


def nft_table_name(config=None):
    """本平台使用的 nftables 表名。"""
    return NFT_TABLE_LINUX_SERVER if is_linux_server(config) else NFT_TABLE_OPENWRT


def detect_sshd_port(config_path='/etc/ssh/sshd_config'):
    """从 sshd_config 里读第一个合法端口；读不到回落 22。

    sshd 允许多个 Port（多地址监听），这里取第一个合法值。
    非法行（注释掉的、越界的、非数字的）一律跳过，不猜。
    """
    try:
        with open(config_path, 'r', encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return DEFAULT_SSHD_PORT
    for m in _RE_SSHD_PORT.finditer(text):
        try:
            port = int(m.group(1))
        except ValueError:
            continue
        if 1 <= port <= 65535:
            return port
    return DEFAULT_SSHD_PORT


def read_kernel_logs_journalctl(limit=2000):
    """读内核日志（journalctl -k）。返回 (文本, 错误信息)；错误信息为空即成功。

    与 logread 的区别：journalctl 没有「环形缓冲区水位」这回事，
    所以调用方拿到的行数就是 journalctl 给的行数（上限 -n）。
    """
    try:
        limit = max(1, int(limit))
    except (TypeError, ValueError):
        limit = 2000
    try:
        proc = subprocess.run(
            ['journalctl', '-k', '-n', str(limit), '--no-pager'],
            capture_output=True, text=True, errors='replace', timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        return '', 'journalctl 执行失败: %s' % e
    if proc.returncode != 0:
        return '', (proc.stderr or '').strip() or 'journalctl 执行失败'
    return proc.stdout or '', ''


def reload_nginx_systemd():
    """systemd 环境下重载 nginx。返回 (ok, 说明)。

    顺序：systemctl reload nginx → nginx -s reload → systemctl start nginx。
    最后一步对应「nginx 没在跑就启动它」——与 OpenWrt 分支
    （nginx -s reload → nginx）的语义保持一致。
    """
    errors = []
    try:
        proc = subprocess.run(['systemctl', 'reload', 'nginx'],
                              capture_output=True, text=True,
                              errors='replace', timeout=15)
        if proc.returncode == 0:
            return True, 'nginx 已通过 systemctl reload 重载'
        errors.append((proc.stderr or '').strip() or 'systemctl reload nginx 失败')
    except (OSError, subprocess.SubprocessError) as e:
        errors.append('systemctl reload nginx 失败: %s' % e)

    nginx_bin = shutil.which('nginx')
    if nginx_bin:
        try:
            proc = subprocess.run([nginx_bin, '-s', 'reload'],
                                  capture_output=True, text=True,
                                  errors='replace', timeout=15)
            if proc.returncode == 0:
                return True, 'nginx 已通过 nginx -s reload 重载'
            errors.append((proc.stderr or '').strip() or 'nginx -s reload 失败')
        except (OSError, subprocess.SubprocessError) as e:
            errors.append('nginx -s reload 失败: %s' % e)

    try:
        proc = subprocess.run(['systemctl', 'start', 'nginx'],
                              capture_output=True, text=True,
                              errors='replace', timeout=30)
        if proc.returncode == 0:
            return True, 'nginx 未在运行，已通过 systemctl start 启动'
        errors.append((proc.stderr or '').strip() or 'systemctl start nginx 失败')
    except (OSError, subprocess.SubprocessError) as e:
        errors.append('systemctl start nginx 失败: %s' % e)

    return False, 'nginx 重载失败: %s' % '; '.join(errors)
