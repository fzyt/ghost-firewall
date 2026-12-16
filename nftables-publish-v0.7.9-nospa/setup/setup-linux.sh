#!/bin/sh
# ============================================================
# Ghost Firewall —— Linux 云服务器一键安装
# ============================================================
#
# 目标系统：Debian 11 / 12 / 13、Ubuntu 22.04 / 24.04（apt-get + systemd）。
#
# 与 setup/setup.sh（OpenWrt 版）**完全独立**：两个脚本互不调用、互不覆盖，
# 各自服务各自的平台。OpenWrt 的 init 脚本（backend/nftables-web*.init）
# 在这台机器上一概不碰。
#
# 用法
# ----
#   # 从 GitHub 拉指定版本安装（首次装机最常见的用法）
#   curl -fsSL https://raw.githubusercontent.com/fzyt/ghost-firewall/main/setup/setup-linux.sh \
#       | sudo sh -s -- --version v0.20.0
#
#   # 本地目录安装
#   sudo sh setup/setup-linux.sh --local /path/to/nftables-publish-v0.7.9-nospa
#
#   # 指定 SSH 直放端口（0 / none = 不直放，只靠敲门或白名单进）
#   sudo sh setup/setup-linux.sh --local . --ssh-port 2222
#
# 防锁机
# ------
# 本脚本**不碰本机现有的 nftables 规则**：不写 /etc/nftables.conf、
# 不执行 nft、不替换宿主机上任何表或链。面板启动后的规则由用户在面板里
# 确认后再点「应用规则」。
#
# 但有一处必须说明：面板进程启动时有一条自愈链（backend/app.py 的
# _auto_recover_ruleset_if_empty），它会按当前配置装一次本项目自己的表
# （云服务器上是 ghost_fw，只重建自己那张表，不动宿主机其它表）。
# 这条自愈链能装上，靠的就是初始配置里 server_ssh_open + server_ssh_port
# 把 SSH 端口显式放行 —— 所以 SSH 端口探测与交互提示不是装饰，是防锁机
# 的关键一环，不能省。

# ---------- 可被环境变量覆盖的路径（测试用） ----------
INSTALL_DIR="${NFTWEB_INSTALL_DIR:-/opt/nftables-web-v2}"
CONFIG_DIR="${NFTWEB_CONFIG_DIR:-/etc/nftables}"
CONFIG_FILE="${NFTWEB_CONFIG_FILE:-${CONFIG_DIR}/nftables-web-config.json}"
SYSTEMD_UNIT_DIR="${NFTWEB_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
SSL_DIR="${NFTWEB_SSL_DIR:-/etc/nginx/ssl/nftables-web}"
AUDIT_LOG="${NFTWEB_AUDIT_LOG:-/var/log/nftables-web-auth.log}"
SSH_CONFIG="${NFTWEB_SSH_CONFIG:-/etc/ssh/sshd_config}"

GITHUB_REPO="${NFTWEB_GITHUB_REPO:-fzyt/ghost-firewall}"
PROJECT_NAME="nftables-publish-v0.7.9-nospa"
NFTWEB_USER="nftweb"
DEFAULT_SSHD_PORT=22
ACME_CA_URL="https://acme-v02.api.letsencrypt.org/directory"
# 敲门端口。与 backend/app.py 的 DEFAULT_CONFIG 保持一致（1/2/3/4）。
KNOCK_PORTS="1 2 3 4"

# ---------- 参数 ----------
ARG_LOCAL=""
ARG_VERSION="main"
ARG_SSH_PORT=""
ARG_NO_SSH_OPEN=0
ARG_FORCE=0

# ---------- 运行时状态 ----------
SSH_OPEN=1
SSH_PORT=""
SCRIPT_DIR="${NFTWEB_SETUP_DIR:-$(cd "$(dirname "$0")" 2>/dev/null && pwd)}"

# ============================================================
# 输出
# ============================================================
info() { printf '[INFO] %s\n' "$*"; }
ok()   { printf '[OK] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
err()  { printf '[ERROR] %s\n' "$*" >&2; }
die()  { err "$*"; exit 1; }

is_interactive() {
    [ -t 0 ] && [ -t 1 ]
}

usage() {
    cat <<'USAGE'
Ghost Firewall —— Linux 云服务器一键安装（Debian / Ubuntu）

用法: setup-linux.sh [选项]

选项:
  --local <path>     从本地目录安装（该目录里要有 backend/ 与 frontend/）
  --version <tag>    安装指定版本（tag 或分支名，默认 main）
  --ssh-port <port>  SSH 直放端口（1-65535）
                     填 0 或 none 表示不直放 —— 只允许敲门成功或白名单来源访问 SSH
  --no-ssh-open      等同于 --ssh-port 0
  --force            目标目录已存在时直接覆盖，不再询问
  --help             显示本帮助

环境变量:
  GH_PROXY           下载前缀，例: https://ghproxy.example.com
USAGE
}

# ============================================================
# 参数解析
# ============================================================
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --local)      [ $# -ge 2 ] || die "--local 缺参数"; ARG_LOCAL="$2"; shift 2 ;;
            --local=*)    ARG_LOCAL="${1#*=}"; shift ;;
            --version)    [ $# -ge 2 ] || die "--version 缺参数"; ARG_VERSION="$2"; shift 2 ;;
            --version=*)  ARG_VERSION="${1#*=}"; shift ;;
            --ssh-port)   [ $# -ge 2 ] || die "--ssh-port 缺参数"; ARG_SSH_PORT="$2"; shift 2 ;;
            --ssh-port=*) ARG_SSH_PORT="${1#*=}"; shift ;;
            --no-ssh-open) ARG_NO_SSH_OPEN=1; shift ;;
            --force)      ARG_FORCE=1; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "未知参数: $1（--help 看用法）" ;;
        esac
    done
}

# ============================================================
# 系统检测
# ============================================================
check_os() {
    command -v apt-get >/dev/null 2>&1 || die "本脚本只支持 apt 系（Debian / Ubuntu），当前系统没有 apt-get"
    command -v systemctl >/dev/null 2>&1 || die "本脚本需要 systemd（没有 systemctl）"

    _id=""
    _ver=""
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        _id="${ID:-}"
        _ver="${VERSION_ID:-}"
    fi
    case "$_id" in
        debian)
            case "$_ver" in
                11|12|13) : ;;
                *) warn "Debian $_ver 不在已验证范围（11/12/13），继续但可能有问题" ;;
            esac
            ;;
        ubuntu)
            case "$_ver" in
                22.04|24.04) : ;;
                *) warn "Ubuntu $_ver 不在已验证范围（22.04/24.04），继续但可能有问题" ;;
            esac
            ;;
        *) warn "未识别的发行版（ID=$_id VERSION_ID=$_ver），继续但可能有问题" ;;
    esac
    [ "$(id -u)" = "0" ] || die "需要 root 权限（请用 sudo 运行）"
    ok "系统检测通过（$_id $_ver）"
}

# ============================================================
# SSH 端口探测与放行决策
# ============================================================
detect_sshd_port() {
    _f="${1:-$SSH_CONFIG}"
    _p=""
    if [ -r "$_f" ]; then
        # 只认「行首 Port <数字>」：注释掉的（#Port 22）与带行尾注释的都不算。
        _p=$(awk '
            /^[[:space:]]*Port[[:space:]]+[0-9]+/ {
                p = $2 + 0
                if (p >= 1 && p <= 65535) { print p; exit }
            }' "$_f" 2>/dev/null)
    fi
    if [ -n "$_p" ]; then
        printf '%s\n' "$_p"
    else
        printf '%s\n' "$DEFAULT_SSHD_PORT"
    fi
}

# 端口字符串 → 1（直放）/ 0（不直放）。非法值直接报错退出。
parse_ssh_port_arg() {
    case "$1" in
        ''|0|none|None|NONE|no|off)
            SSH_OPEN=0
            SSH_PORT=0
            return 0
            ;;
    esac
    case "$1" in
        *[!0-9]*) die "SSH 端口非法: $1（只允许 1-65535，0 / none 表示不直放）" ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ] \
        || die "SSH 端口越界: $1（只允许 1-65535）"
    SSH_OPEN=1
    SSH_PORT="$1"
}

resolve_ssh_settings() {
    if [ "$ARG_NO_SSH_OPEN" -eq 1 ]; then
        SSH_OPEN=0
        SSH_PORT=0
        info "按参数要求：SSH 不直放（仅敲门 / 白名单访问）"
        return 0
    fi

    if [ -n "$ARG_SSH_PORT" ]; then
        parse_ssh_port_arg "$ARG_SSH_PORT"
        return 0
    fi

    _detected=$(detect_sshd_port)
    if is_interactive; then
        printf 'SSH 放行端口（回车用探测到的 %s，输入 0 或 none 表示不直放）：' "$_detected"
        read -r _ans || _ans=""
        case "$_ans" in
            '')
                SSH_OPEN=1; SSH_PORT="$_detected"
                ;;
            0|none|None|NONE|no|off)
                SSH_OPEN=0; SSH_PORT=0
                ;;
            *)
                parse_ssh_port_arg "$_ans"
                ;;
        esac
    else
        SSH_OPEN=1
        SSH_PORT="$_detected"
        info "非交互模式：默认直接放行探测到的 SSH 端口 ${SSH_PORT}"
        info "（要改：用 --ssh-port <port>，不直放用 --no-ssh-open 或 --ssh-port 0）"
    fi
}

# ============================================================
# 依赖
# ============================================================
install_deps() {
    info "安装系统依赖..."
    DEBIAN_FRONTEND=noninteractive
    export DEBIAN_FRONTEND
    apt-get update >/dev/null 2>&1 || warn "apt-get update 失败，继续尝试安装"
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        nftables nginx python3 python3-flask python3-requests \
        openssl curl ca-certificates \
        || die "系统依赖安装失败"
    # WireGuard 依赖单独软安装：源里缺包只告警，不阻断防火墙主安装
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        wireguard-tools iproute2 >/dev/null 2>&1 \
        || warn "WireGuard 依赖安装失败（wireguard-tools / iproute2，不影响防火墙主功能）"
    ok "系统依赖已就位"
    ensure_blinker
}

# blinker：Flask 3.x 需要它。三条路：apt 的 python3-blinker → pip → 随包源码。
ensure_blinker() {
    if python3 -c 'import blinker' >/dev/null 2>&1; then
        ok "blinker 已就位"
        return 0
    fi
    if DEBIAN_FRONTEND=noninteractive apt-get install -y python3-blinker >/dev/null 2>&1 \
        && python3 -c 'import blinker' >/dev/null 2>&1; then
        ok "已安装 python3-blinker"
        return 0
    fi
    if command -v pip3 >/dev/null 2>&1; then
        # Debian 12+ / Ubuntu 24.04 有 PEP 668 保护，普通 pip install 会被拒，
        # 退回 --break-system-packages 再试一次。
        pip3 install blinker >/dev/null 2>&1 \
            || pip3 install --break-system-packages blinker >/dev/null 2>&1
        if python3 -c 'import blinker' >/dev/null 2>&1; then
            ok "已用 pip 安装 blinker"
            return 0
        fi
    fi
    _vdir="$(find_vendor_dir)"
    if [ -n "$_vdir" ] && [ -d "${_vdir}/blinker" ]; then
        _site=$(python3 -c 'import site; print(site.getsitepackages()[0])' 2>/dev/null)
        if [ -z "$_site" ]; then
            _site=$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])' 2>/dev/null)
        fi
        if [ -n "$_site" ] && [ -d "$_site" ]; then
            cp -r "${_vdir}/blinker" "$_site/" || true
            if python3 -c 'import blinker' >/dev/null 2>&1; then
                ok "已安装随包 blinker 到 $_site"
                return 0
            fi
        fi
    fi
    warn "blinker 没能装上 —— 面板可能起不来（缺 blinker）"
    return 1
}

# 随包 vendor 目录（setup/vendor）。脚本在 setup/ 下，vendor 就在旁边。
find_vendor_dir() {
    for _d in "${SCRIPT_DIR}/vendor" "${SCRIPT_DIR}/../vendor" "${SCRIPT_DIR}/../setup/vendor"; do
        if [ -d "$_d/blinker" ] || [ -d "$_d/acme-dnsapi" ]; then
            (cd "$_d" 2>/dev/null && pwd)
            return 0
        fi
    done
    return 1
}

# ============================================================
# acme.sh：主脚本就位 + 随包 dnsapi 插件
# ============================================================
setup_acme() {
    _main=""
    for _c in /root/.acme.sh/acme.sh /usr/lib/acme/client/acme.sh \
              /usr/share/acme/acme.sh /usr/bin/acme.sh /usr/local/bin/acme.sh; do
        [ -f "$_c" ] || continue
        _main="$_c"
        break
    done
    if [ -z "$_main" ]; then
        warn "未找到 acme.sh —— 面板的「申请证书」不可用（不影响其它功能）"
        return 0
    fi

    # 就位到 /root/.acme.sh/acme.sh：后端 ACME_SH_CANDIDATES 的首选路径
    # （面板以 root 跑，HOME=/root）。
    mkdir -p /root/.acme.sh
    if [ "$_main" != "/root/.acme.sh/acme.sh" ]; then
        cp "$_main" /root/.acme.sh/acme.sh || warn "复制 acme.sh 到 /root/.acme.sh 失败"
    fi
    chmod +x /root/.acme.sh/acme.sh 2>/dev/null || true

    # 随包 dnsapi 插件（面板支持的 DNS 提供商一一对应，少一个就申请不了证书）
    _vdir="$(find_vendor_dir)"
    if [ -n "$_vdir" ] && [ -d "${_vdir}/acme-dnsapi" ]; then
        mkdir -p /root/.acme.sh/dnsapi
        for _p in "${_vdir}/acme-dnsapi/"dns_*.sh; do
            [ -f "$_p" ] || continue
            cp -f "$_p" /root/.acme.sh/dnsapi/ || true
        done
        chmod +x /root/.acme.sh/dnsapi/dns_*.sh 2>/dev/null || true
    fi

    # 固定 CA：acme.sh 默认走 ZeroSSL，而 ZeroSSL 强制要邮箱 ⇒ 面板申请证书必失败。
    if ! grep -q DEFAULT_ACME_SERVER /root/.acme.sh/account.conf 2>/dev/null; then
        printf 'DEFAULT_ACME_SERVER="%s"\n' "$ACME_CA_URL" > /root/.acme.sh/account.conf
        chmod 600 /root/.acme.sh/account.conf
    fi
    ok "acme.sh 已就位（/root/.acme.sh/acme.sh）"
}

# ============================================================
# 用户、目录与文件权限
# ============================================================
ensure_nftweb_user() {
    if ! getent group "$NFTWEB_USER" >/dev/null 2>&1; then
        groupadd -r "$NFTWEB_USER" || die "创建组 $NFTWEB_USER 失败"
    fi
    if ! id -u "$NFTWEB_USER" >/dev/null 2>&1; then
        _nologin=/usr/sbin/nologin
        [ -x "$_nologin" ] || _nologin=/sbin/nologin
        useradd -r -g "$NFTWEB_USER" -d /var/nftables-web -s "$_nologin" "$NFTWEB_USER" \
            || die "创建用户 $NFTWEB_USER 失败"
        ok "已创建系统用户 $NFTWEB_USER"
    else
        ok "系统用户 $NFTWEB_USER 已存在"
    fi
    mkdir -p /var/nftables-web
}

# 生成随机十六进制串（不用 openssl rand，避开各发行版参数差异）。
random_hex() {
    _n="${1:-32}"
    (umask 077; head -c "$_n" /dev/urandom | od -An -tx1 | tr -d ' \n')
}

# 初始配置。
#
# 为什么只写这几个键：后端 load_config() 会把磁盘上的配置与 DEFAULT_CONFIG
# 合并，所以缺省项走默认值即可。
#
# panel_allowed_nets = 127.0.0.1/32：面板绑 127.0.0.1，管理入口走 SSH 隧道，
# 隧道过来的源地址就是 127.0.0.1 —— 这是云服务器上唯一稳定的带外通道。
write_initial_config() {
    _open="$1"
    _port="$2"
    _bool=true
    [ "$_open" = "1" ] || _bool=false
    cat > "$CONFIG_FILE" <<EOF
{
  "platform": "linux_server",
  "server_ssh_open": $_bool,
  "server_ssh_port": $_port,
  "panel_allowed_nets": ["127.0.0.1/32"],
  "knock1_port": 1,
  "knock2_port": 2,
  "knock3_port": 3,
  "knock4_port": 4,
  "fw_watchdog_enabled": false
}
EOF
    ok "已生成初始配置: $CONFIG_FILE"
}

# 已有配置：只改用户显式指定的 SSH 放行两项，其余一律保留。
#
# 为什么不能直接重写配置：那会把管理员在面板里改过的所有设置抹掉 ——
# 而这个脚本是可能被重复执行的（换版本、改 SSH 端口）。
update_ssh_settings_in_config() {
    _open="$1"
    _port="$2"
    python3 - "$CONFIG_FILE" "$_open" "$_port" <<'PY'
import json
import sys

path, open_, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(path, encoding='utf-8') as f:
    cfg = json.load(f)
cfg['server_ssh_open'] = (open_ == '1')
cfg['server_ssh_port'] = port
with open(path, 'w', encoding='utf-8') as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
    f.write('\n')
PY
}

# 首次安装写初始配置；重跑时保留已有配置（除非用户显式给了 SSH 参数）。
ensure_initial_config() {
    _open="$1"
    _port="$2"
    if [ -f "$CONFIG_FILE" ]; then
        if [ -n "$ARG_SSH_PORT" ] || [ "$ARG_NO_SSH_OPEN" -eq 1 ]; then
            update_ssh_settings_in_config "$_open" "$_port" \
                || die "更新配置里的 SSH 放行设置失败: $CONFIG_FILE"
            ok "已按参数更新配置里的 SSH 放行设置"
        else
            info "配置已存在，保留原样（不覆盖已有配置）"
        fi
    else
        write_initial_config "$_open" "$_port"
    fi
}

# 目录与机密文件权限。
#
# 权限模型与 OpenWrt 的 backend/nftables-web-auth.init 里
# prepare_nftweb_files 完全一致（网关以 nftweb 运行）：
#   /etc/nftables                                  2750 root:nftweb
#   nftables-web-secret                            0640 root:nftweb  网关读
#   nftables-web-password                          0640 root:nftweb  网关读
#   nftables-web-config.json                       0640 root:nftweb  网关读
#   nftables-web-session-secret                    0600 root:root    只有面板读
#   nftables-web-auth-ratelimit.json              0600 nftweb       网关写
#   nftables-web-auth-ratelimit-revoked.json      0600 nftweb       网关写
#   /var/log/nftables-web-auth.log                 0640 nftweb       网关写
prepare_nftweb_files() {
    mkdir -p "$CONFIG_DIR"
    chgrp "$NFTWEB_USER" "$CONFIG_DIR" || die "把 $CONFIG_DIR 的属组改成 $NFTWEB_USER 失败"
    chmod 2750 "$CONFIG_DIR" || die "设置 $CONFIG_DIR 权限失败"

    _sec="$CONFIG_DIR/nftables-web-secret"
    [ -s "$_sec" ] || random_hex 32 > "$_sec"
    chgrp "$NFTWEB_USER" "$_sec"; chmod 640 "$_sec"

    _ss="$CONFIG_DIR/nftables-web-session-secret"
    [ -s "$_ss" ] || random_hex 32 > "$_ss"
    chown 0:0 "$_ss"; chmod 600 "$_ss"

    # 口令文件**只改权限，不创建**。
    #
    # backend/app.py 的 _password_set() 判的是「文件在不在」，不是「有没有内容」：
    # 建一个 0 字节的口令文件 ⇒ 面板以为「密码已设置」⇒ 显示登录框而不是
    # 首次设置框 ⇒ 管理员输任何密码都登不进去 ⇒ 面板彻底锁死。
    # 这个文件由管理员在面板里首次设置密码时生成（_write_password_hash）。
    if [ -f "$CONFIG_DIR/nftables-web-password" ]; then
        chgrp "$NFTWEB_USER" "$CONFIG_DIR/nftables-web-password"
        chmod 640 "$CONFIG_DIR/nftables-web-password"
    fi

    chgrp "$NFTWEB_USER" "$CONFIG_FILE"; chmod 640 "$CONFIG_FILE"

    for _f in nftables-web-auth-ratelimit.json nftables-web-auth-ratelimit-revoked.json; do
        _p="$CONFIG_DIR/$_f"
        # 必须播种成合法 JSON {}：0 字节空文件不是合法 JSON，
        # 吊销表读不出来 ⇒ 所有令牌被判「已吊销」⇒ 全新装完登不进去。
        [ -s "$_p" ] || printf '{}' > "$_p"
        chown "$NFTWEB_USER:$NFTWEB_USER" "$_p"; chmod 600 "$_p"
    done

    [ -f "$AUDIT_LOG" ] || : > "$AUDIT_LOG"
    chown "$NFTWEB_USER:$NFTWEB_USER" "$AUDIT_LOG"; chmod 640 "$AUDIT_LOG"
    ok "机密文件权限已就位"
}

# 自签证书：面板的 HTTPS（5443）与网关的 nginx 站点都用它。
# 面板自己也会在证书缺失时生成一份（同样的路径），这里先生成好，
# 免得面板第一次启动前 nginx 站点没有证书可用。
generate_self_signed_cert() {
    mkdir -p "$SSL_DIR"
    _cert="$SSL_DIR/fullchain.pem"
    _key="$SSL_DIR/privkey.pem"
    if [ -s "$_cert" ] && [ -s "$_key" ]; then
        ok "证书已存在，保留原文件: $_cert"
        return 0
    fi
    _cn="$(hostname -f 2>/dev/null || hostname 2>/dev/null || localhost)"
    if openssl req -x509 -newkey rsa:2048 -keyout "$_key" -out "$_cert" \
        -days 3650 -nodes -subj "/CN=$_cn" \
        -addext "subjectAltName=DNS:$_cn,IP:127.0.0.1" >/dev/null 2>&1; then
        chmod 600 "$_key"
        chmod 644 "$_cert"
        # nginx worker 要读私钥：给 worker 组补读权限（对其他用户仍关闭）
        if getent group www-data >/dev/null 2>&1; then
            chgrp www-data "$_key" && chmod 640 "$_key"
        fi
        ok "已生成自签证书: $_cert"
    else
        warn "自签证书生成失败（面板启动时会自己再试一次）"
    fi
}

# ============================================================
# 部署代码（精简拷贝）
# ============================================================
copy_runtime_files() {
    _src="$1"
    _dst="$2"
    [ -d "$_src" ] || die "源目录不存在: $_src"
    mkdir -p "$_dst"
    for _item in backend frontend setup; do
        [ -d "${_src}/${_item}" ] || continue
        cp -r "${_src}/${_item}" "$_dst/"
    done
    for _item in VERSION README.md CHANGELOG.md; do
        [ -f "${_src}/${_item}" ] || continue
        cp "${_src}/${_item}" "$_dst/"
    done
    # 运行期产物不带过去
    find "$_dst" -name '__pycache__' -type d -prune -exec rm -rf '{}' + 2>/dev/null || true
    find "$_dst" -name '*.pyc' -type f -delete 2>/dev/null || true
    ok "已部署到 $_dst"
}

# ============================================================
# systemd
# ============================================================
install_systemd_units() {
    _src="$SCRIPT_DIR/systemd"
    [ -d "$_src" ] || die "找不到 systemd 单元模板目录: $_src"
    for _u in ghost-firewall.service ghost-firewall-auth.service; do
        [ -f "${_src}/${_u}" ] || die "缺少单元模板: ${_src}/${_u}"
        cp "${_src}/${_u}" "${SYSTEMD_UNIT_DIR}/${_u}" || die "安装 $_u 失败"
    done
    systemctl daemon-reload || die "systemctl daemon-reload 失败"
    systemctl enable ghost-firewall.service >/dev/null 2>&1 || warn "enable ghost-firewall.service 失败"
    systemctl enable ghost-firewall-auth.service >/dev/null 2>&1 || warn "enable ghost-firewall-auth.service 失败"
    systemctl restart ghost-firewall.service || warn "启动 ghost-firewall.service 失败（看 journalctl -u ghost-firewall）"
    systemctl restart ghost-firewall-auth.service || warn "启动 ghost-firewall-auth.service 失败（看 journalctl -u ghost-firewall-auth）"
    ok "两个 systemd 服务已安装并启动"
}

# ============================================================
# 远程自举
# ============================================================
project_pack_url() {
    _tag="$1"
    if [ "$_tag" = "main" ]; then
        printf 'https://codeload.github.com/%s/tar.gz/refs/heads/main\n' "$GITHUB_REPO"
    else
        printf 'https://codeload.github.com/%s/tar.gz/refs/tags/%s\n' "$GITHUB_REPO" "$_tag"
    fi
}

project_pack_url_fallback() {
    _tag="$1"
    if [ "$_tag" = "main" ]; then
        printf 'https://github.com/%s/archive/refs/heads/main.tar.gz\n' "$GITHUB_REPO"
    else
        printf 'https://github.com/%s/archive/refs/tags/%s.tar.gz\n' "$GITHUB_REPO" "$_tag"
    fi
}

# GH_PROXY：非空且目标是 https:// 时拼前缀。
apply_gh_proxy() {
    _url="$1"
    if [ -n "${GH_PROXY:-}" ]; then
        case "$_url" in
            https://*) printf '%s\n' "${GH_PROXY%/}/${_url}"; return 0 ;;
        esac
    fi
    printf '%s\n' "$_url"
}

fetch_url() {
    _url="$1"
    _out="$2"
    _timeout="${3:-300}"
    _url="$(apply_gh_proxy "$_url")"
    if command -v curl >/dev/null 2>&1; then
        curl --connect-timeout 30 --max-time "$_timeout" --retry 2 --retry-delay 3 \
            -fsSL -o "$_out" "$_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T "$_timeout" -O "$_out" "$_url"
    else
        err "系统里既没有 curl 也没有 wget，无法下载"
        return 1
    fi
}

# 在解压目录里定位项目根（同时有 backend/ 和 frontend/ 的那一层）。
#
# GitHub 打包的层级不固定：可能是 <repo>-<tag>/ 本身，也可能是它下面一层。
# 优先找名字等于项目名的那层，找不到再退回「哪层有 backend/ 和 frontend/」。
locate_project_root() {
    _base="$1"
    _found=""
    [ -n "$_base" ] || return 1
    for _d in "${_base}" "${_base}"/*/ "${_base}"/*/*/; do
        _d="${_d%/}"
        [ -d "$_d" ] || continue
        if [ -d "${_d}/backend" ] && [ -d "${_d}/frontend" ]; then
            if [ "$(basename "$_d")" = "$PROJECT_NAME" ]; then
                printf '%s\n' "$_d"
                return 0
            fi
            if [ -z "${_found:-}" ]; then
                _found="$_d"
            fi
        fi
    done
    if [ -n "${_found:-}" ]; then
        printf '%s\n' "$_found"
        return 0
    fi
    return 1
}

# 远程自举：拉包 → 解压 → 交给包里的 setup/setup-linux.sh 继续装。
#
# 注意：这里**不**用 exec —— 被 exec 接管之后就没有机会清理临时目录了，
# 而临时目录里正是子脚本要用的项目。用子进程 + 收尾清理 + 透传退出码，
# 效果与 exec 相同，但临时目录一定被清掉。
bootstrap_remote() {
    _tmp=$(mktemp -d /tmp/nftweb-linux.XXXXXX) || die "在 /tmp 下建临时目录失败"
    _rc=0

    info "从 GitHub 拉取项目包（${ARG_VERSION}）..."
    _url="$(project_pack_url "$ARG_VERSION")"
    _alt="$(project_pack_url_fallback "$ARG_VERSION")"
    if ! fetch_url "$_url" "${_tmp}/archive.tar.gz" 300; then
        warn "主下载源失败，换备用源: $_alt"
        fetch_url "$_alt" "${_tmp}/archive.tar.gz" 300 \
            || { _rc=1; err "两个下载源都失败"; }
    fi
    if [ "$_rc" -eq 0 ]; then
        tar -xzf "${_tmp}/archive.tar.gz" -C "$_tmp" || { _rc=1; err "解压失败"; }
    fi
    if [ "$_rc" -eq 0 ]; then
        _proj="$(locate_project_root "$_tmp")" || { _rc=1; err "包里没找到项目目录（缺 backend/ 或 frontend/）"; }
    fi
    if [ "$_rc" -eq 0 ]; then
        [ -f "${_proj}/setup/setup-linux.sh" ] || { _rc=1; err "包里没有 setup/setup-linux.sh"; }
    fi
    if [ "$_rc" -eq 0 ]; then
        ok "自举完成，改用包里的 setup-linux.sh 继续安装: $_proj"
        # 透传参数。注意：开关类参数必须显式判断 ——
        # ${VAR:+...} 在 VAR="0" 时也会展开（0 是非空串），会把
        # --no-ssh-open / --force 无条件传下去。
        _passthrough="--local $_proj --version $ARG_VERSION"
        [ -n "$ARG_SSH_PORT" ] && _passthrough="$_passthrough --ssh-port $ARG_SSH_PORT"
        [ "$ARG_NO_SSH_OPEN" -eq 1 ] && _passthrough="$_passthrough --no-ssh-open"
        [ "$ARG_FORCE" -eq 1 ] && _passthrough="$_passthrough --force"
        # shellcheck disable=SC2086
        "${_proj}/setup/setup-linux.sh" $_passthrough
        _rc=$?
    fi

    rm -rf "$_tmp"
    exit "$_rc"
}

# ============================================================
# 收尾提示
# ============================================================
print_summary() {
    _ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    [ -n "$_ip" ] || _ip="<服务器IP>"

    echo
    echo "============================================================"
    echo " 安装完成"
    echo "============================================================"
    echo " 面板服务 : ghost-firewall.service        (127.0.0.1:5443)"
    echo " 认证网关 : ghost-firewall-auth.service  (127.0.0.1:8444)"
    echo " 访问方式 : SSH 隧道（面板只绑回环，不直接对外）"
    echo
    echo "   ssh -L 127.0.0.1:5443:127.0.0.1:5443 root@$_ip"
    echo "   然后浏览器打开 https://127.0.0.1:5443"
    echo
    if [ "$SSH_OPEN" = "1" ]; then
        echo " SSH 直放 : 已开启（端口 $SSH_PORT）"
    else
        echo " SSH 直放 : 已关闭 —— 仅允许敲门成功或白名单来源访问 SSH"
    fi
    echo
    echo " 还需要在云厂商侧放行（安全组 / GCP 防火墙）："
    echo "    · 敲门端口 : $(echo $KNOCK_PORTS | tr ' ' ',')（UDP）"
    echo "    · 网关端口 : 8443（TCP，认证门户入口）"
    echo
    echo " 本脚本没有改动本机现有的 nftables 规则。"
    echo " 面板启动时只会重建本项目自己的表（ghost_fw），宿主机其它表不动。"
    echo "============================================================"
}

# ============================================================
# 主流程
# ============================================================
main() {
    parse_args "$@"

    # 本地源：--local 优先；否则脚本自己在项目里就用项目根；
    # 都没有（单文件执行 / curl 管道）才远程自举。
    _src=""
    if [ -n "$ARG_LOCAL" ]; then
        _src="$(locate_project_root "$ARG_LOCAL")" \
            || die "本地路径缺少 backend/ 或 frontend/ 目录: $ARG_LOCAL"
    elif [ -d "${SCRIPT_DIR}/../backend" ] && [ -d "${SCRIPT_DIR}/../frontend" ]; then
        _src="$(locate_project_root "${SCRIPT_DIR}/..")" || die "定位项目根失败"
        info "使用脚本所在的项目目录: $_src"
    else
        check_os
        resolve_ssh_settings
        bootstrap_remote "$@"
        return $?
    fi

    check_os
    resolve_ssh_settings

    if [ -d "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
        if [ "$ARG_FORCE" -ne 1 ] && is_interactive; then
            printf '目标目录 %s 已存在且非空，是否覆盖？[y/N] ' "$INSTALL_DIR"
            read -r _ans || _ans=""
            case "$_ans" in
                y|Y|yes|YES) : ;;
                *) die "已取消（目标目录未改动）" ;;
            esac
        else
            info "目标目录已存在，将覆盖安装目录（配置与凭据在 $CONFIG_DIR，不受影响）"
        fi
    fi

    install_deps
    setup_acme
    ensure_nftweb_user
    ensure_initial_config "$SSH_OPEN" "$SSH_PORT"
    prepare_nftweb_files
    generate_self_signed_cert
    copy_runtime_files "$_src" "$INSTALL_DIR"
    install_systemd_units
    print_summary
}

# 被 source 时只定义函数（测试脚本用），不执行 main。
if [ "${NFTWEB_SETUP_LINUX_NO_MAIN:-0}" != "1" ]; then
    main "$@"
fi
