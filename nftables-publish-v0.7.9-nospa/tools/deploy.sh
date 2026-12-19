#!/usr/bin/env bash
# =============================================================================
# nftables-web-v2 一键部署（开发机执行，SSH 驱动 OpenWrt 设备）
#
# 用法:
#   ./tools/deploy.sh --host 192.168.100.233
#   ./tools/deploy.sh --host 192.168.100.233 --apply
#   ./tools/deploy.sh --host 192.168.100.233 --dry-run
#
# 两条路径（自动判定，--fresh 可强制）:
#   upgrade  设备上已经装过 Ghost Firewall → **只换代码**，不动任何用户状态
#   fresh    设备上还没有（或已被重置）→ 走 setup.sh 全新安装
#
# 设计上的几条硬规矩:
#   1. **只覆盖，不删除。** 配置文件、口令、密钥、限流表一个都不碰。
#      （老 redeploy.sh 里的 `rm -rf $APP` 会把「谁能进这台路由器」的
#      凭据一起删掉 —— 那不是清装，那是把门拆了。）
#   2. **换代码 ≠ 生效。** 规则集和 nginx 网关配置都是面板**运行时**生成的，
#      部署代码不会让它们变。想生效要显式 --apply。
#   3. **令牌密钥不能变。** nftables-web-secret 变了 = 所有设备的网关令牌
#      全部作废 = 用户全部要重新登录。部署前后比对 md5，不一致就大声报。
#   4. **不重启路由器。** 只重启本项目的两个服务。
#   5. **失败就回滚。** 备份目录里带一份 restore.sh，任何一步失败自动回滚。
#
# 退出码: 0 = 成功（含自检全过）；1 = 失败（已回滚）；2 = 参数/环境问题
# =============================================================================
set -euo pipefail

# ── 设备侧路径（与产品代码里的常量保持一致）───────────────────────────
APP_DIR="/opt/nftables-web-v2"
CFG_DIR="/etc/nftables"
RULES_FILE="/etc/nftables.d/99-custom-rules.nft"
GW_CONF="/etc/nginx/conf.d/00-nftables-web-gateway.conf"
PANEL_INIT="/etc/init.d/nftables-web"
GW_INIT="/etc/init.d/nftables-web-auth"
PANEL_PID="/var/run/nftables-web.pid"
GW_PID="/var/run/nftables-web-auth.pid"
PANEL_LOG="/var/log/nftables-web.log"
GW_LOG="/var/log/nftables-web-auth-gateway.log"
BACKUP_ROOT="/root/nftables-web-backups"
NFTWEB_USER="nftweb"
PANEL_PORT="5443"
GW_PORT="8443"
AUTH_PORT="8444"

# ── 参数 ─────────────────────────────────────────────────────────────
HOST=""
SSH_USER="root"
SSH_PORT="22"
SSH_IDENTITY="${HOME}/.ssh/id_ed25519"
SRC=""
APPLY=0
FRESH=0
DRY_RUN=0
ASSUME_YES=0
NO_VERIFY=0
KEEP_BACKUPS="5"

# ── 运行时状态 ───────────────────────────────────────────────────────
MODE=""
BACKUP_DIR=""
TS=""
LOCAL_VERSION=""
REMOTE_LAN_ADDR=""
ROLLBACK_DONE=0
IS_OPENWRT=0
HAS_INSTALL=0
FAILED_CHECKS=0
RULE_MD5_BEFORE=""
CRON_COUNT_BEFORE=""
CRON_BEFORE=""
TOKEN_SECRET_MD5_BEFORE=""
CHECK_FAILURES=()
GW_PORT_CFG=""

# ── 输出 ─────────────────────────────────────────────────────────────
if [ -t 1 ]; then
    C_BLUE=$'\033[36m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
    C_RED=$'\033[31m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
    C_BLUE=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_DIM=""; C_OFF=""
fi

say()  { printf '%s==> %s%s\n' "$C_BLUE" "$*" "$C_OFF"; }
step() { printf '%s    %s%s\n' "$C_DIM" "$*" "$C_OFF"; }
ok()   { printf '%s  ✅ %s%s\n' "$C_GREEN" "$*" "$C_OFF"; }
warn() { printf '%s  ⚠️  %s%s\n' "$C_YELLOW" "$*" "$C_OFF"; }
err()  { printf '%s  ❌ %s%s\n' "$C_RED" "$*" "$C_OFF"; }
die()  { err "$*"; exit 2; }

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
    cat <<'EOF'

选项:
  --host <ip>        目标设备地址（必填）
  --user <name>      SSH 用户（默认 root）
  --port <n>         SSH 端口（默认 22）
  --identity <file>  SSH 私钥（默认 ~/.ssh/id_ed25519）
  --source <dir>     源码目录（默认本脚本所在的产品目录）
  --apply            部署后**应用**规则集并重新生成 nginx 网关配置
                     （默认不应用：换代码不动线上防火墙行为）
  --fresh            强制走全新安装路径（默认自动判定）
  --dry-run          只打印计划，不动设备
  --yes              不做交互确认
  --no-verify        跳过部署后的自检
  --keep <n>         设备上保留最近几份备份（默认 5，0 = 全留）
EOF
}

# ── 参数解析 ─────────────────────────────────────────────────────────
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --host)      HOST="${2:-}"; shift 2 ;;
            --user)      SSH_USER="${2:-}"; shift 2 ;;
            --port)      SSH_PORT="${2:-}"; shift 2 ;;
            --identity)  SSH_IDENTITY="${2:-}"; shift 2 ;;
            --source)    SRC="${2:-}"; shift 2 ;;
            --apply)     APPLY=1; shift ;;
            --fresh)     FRESH=1; shift ;;
            --dry-run)   DRY_RUN=1; shift ;;
            --yes|-y)    ASSUME_YES=1; shift ;;
            --no-verify) NO_VERIFY=1; shift ;;
            --keep)      KEEP_BACKUPS="${2:-}"; shift 2 ;;
            -h|--help)   usage; exit 0 ;;
            *)           die "未知参数: $1（--help 看用法）" ;;
        esac
    done
    [ -n "$HOST" ] || die "缺少 --host"
    [ -n "$SSH_IDENTITY" ] || die "--identity 不能为空"
    [ -f "$SSH_IDENTITY" ] || die "SSH 私钥不存在: $SSH_IDENTITY"
    case "$KEEP_BACKUPS" in ''|*[!0-9]*) die "--keep 必须是数字" ;; esac

    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    if [ -z "$SRC" ]; then
        SRC="$(cd "$SCRIPT_DIR/.." && pwd)"
    fi
    [ -d "$SRC/backend" ] || die "源码目录里没有 backend/: $SRC"
    [ -f "$SRC/VERSION" ] || die "源码目录里没有 VERSION: $SRC"
    LOCAL_VERSION="$(tr -d ' \t\n\r' < "$SRC/VERSION")"
}

SSH_OPTS=()
SSH_TARGET=""

build_ssh_opts() {
    SSH_OPTS=(
        -o BatchMode=yes
        -o StrictHostKeyChecking=accept-new
        -o ConnectTimeout=10
        -o IdentitiesOnly=yes
        -o LogLevel=ERROR
        -p "$SSH_PORT"
        -i "$SSH_IDENTITY"
    )
}

rssh() { ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "$@"; }
# 在设备上跑一段 sh 脚本（stdin）
rsh()  { ssh "${SSH_OPTS[@]}" "$SSH_TARGET" "sh -s"; }

# ── 设备上「受管目录里不属于 git 跟踪清单」的文件 ─────────────────────
#
# 受管目录 = backend/ frontend/ tools/ tests/
# （setup/ docker/ README 这些不在受管范围，不会被误删）
#
# 排除运行时产物：__pycache__ / *.pyc —— 它们每次服务启动都会被 Python
# 重新生成，删了也留不住，拿它们判失败是**误报**（踩过：第一次加这条自检
# 时就是被 __pycache__ 判红，然后自动回滚了，而部署其实没问题）。
#
# ⚠️ 两个踩过的坑，都写在这里免得再犯：
#
#  1) busybox 的 sort **不支持 -o**。`sort "$F" -o "$F"` 在设备上会把
#     排序结果**打到 stdout** —— 混进下面的差集输出里，于是 114 个正常
#     文件全被当成了「陈旧」并删掉（当场被预检抓到 → 自动回滚救回来）。
#     所以这里**不在设备上排序**：清单在本地就已经排好序了。
#
#  2) 设备上没有 comm（busybox），用 grep -vxF -f 做差集；
#     两边都必须是 LC_ALL=C 排序，否则 locale 不同会让差集完全失真
#     （踩过：同一批文件同时出现在「多出」和「缺」两个列表里）。
#
# 结果先写到文件再 cat 出来 —— stdout 里只应该有差集本身，
# 任何别的输出混进来都会变成「要删的文件」。
device_stale_files() {
    rssh 'APP_DIR=/opt/nftables-web-v2
EXPECT=/tmp/nftables-web-track.list
[ -f "$EXPECT" ] || exit 0
find "$APP_DIR/backend" "$APP_DIR/frontend" "$APP_DIR/tools" "$APP_DIR/tests" -type f 2>/dev/null \
  | sed "s|^$APP_DIR/||" \
  | grep -v -E "__pycache__|\.pyc$|^tests/reports/" \
  | LC_ALL=C sort > /tmp/nftables-web-actual.list 2>/dev/null
LC_ALL=C grep -vxF -f "$EXPECT" /tmp/nftables-web-actual.list > /tmp/nftables-web-stale.list 2>/dev/null
cat /tmp/nftables-web-stale.list' || true
}

# 删掉设备上的陈旧/未跟踪文件。**整个差集计算 + 删除都在设备侧完成**，
# 文件清单不来回传 stdout —— 少一个能出错的环节。
#
# 数量上限是安全网：差集正常情况下只有个位数（最多一两个 .bak）。
# 一旦超过上限，说明**差集算法出错了**（比如 busybox sort 的 -o 那个坑），
# 这时候绝不能继续删 —— 直接中止，让部署停下来报错。
device_remove_stale() {
    local limit="$1"
    # ⚠️ heredoc 用引号版（'EOS'）⇒ 里面的 $1 **不会**在本地展开，
    #    设备上的 `sh -s` 又拿不到参数 ⇒ LIMIT 会是空的。
    #    所以把 limit 作为 `sh -s` 的位置参数传过去（$1 才是它）。
    rssh "sh -s -- '$limit'" <<'EOS' || return 1
APP_DIR=/opt/nftables-web-v2
EXPECT=/tmp/nftables-web-track.list
LIMIT="$1"
[ -f "$EXPECT" ] || exit 0
find "$APP_DIR/backend" "$APP_DIR/frontend" "$APP_DIR/tools" "$APP_DIR/tests" -type f 2>/dev/null \
  | sed "s|^$APP_DIR/||" \
  | grep -v -E "__pycache__|\.pyc$|^tests/reports/" \
  | LC_ALL=C sort > /tmp/nftables-web-actual.list 2>/dev/null
LC_ALL=C grep -vxF -f "$EXPECT" /tmp/nftables-web-actual.list > /tmp/nftables-web-stale.list 2>/dev/null
N=$(wc -l < /tmp/nftables-web-stale.list)
echo "陈旧文件数: $N"
if [ "$N" -gt "$LIMIT" ]; then
    echo "❌ 超过上限 $LIMIT —— 差集算法可能出错了，不删"
    echo "（前 5 个:）"
    head -5 /tmp/nftables-web-stale.list
    exit 3
fi
while IFS= read -r f; do
    [ -n "$f" ] || continue
    rm -f "$APP_DIR/$f" && echo "  已删除 $f"
done < /tmp/nftables-web-stale.list
exit 0
EOS
}

# ── 本地预检 ─────────────────────────────────────────────────────────
precheck_local() {
    say "本地预检"
    local c
    for c in ssh tar gzip md5sum git; do
        command -v "$c" >/dev/null 2>&1 || die "本机缺少命令: $c"
    done
    ok "命令齐全"
    step "源码目录: $SRC"
    step "待部署版本: v$LOCAL_VERSION"
    # 传输只传 **git 跟踪的文件**（清单驱动），所以源码目录必须在 git 仓库里。
    # 不在的话后面拿不到清单 —— 与其那时才报错，不如现在说清楚。
    if ! git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1; then
        die "源码目录不在 git 仓库里: $SRC
     部署脚本只传 **git 跟踪的文件**（.gitignore 挡掉的东西不该上设备，
     比如 frontend/index.html.bak 会被面板当静态文件对外提供），
     所以必须从仓库里跑。"
    fi
    if git -C "$SRC" rev-parse --git-dir >/dev/null 2>&1; then
        local rev branch dirty
        rev="$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo '?')"
        branch="$(git -C "$SRC" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
        if [ -n "$(git -C "$SRC" status --porcelain 2>/dev/null)" ]; then
            dirty="　⚠️ 工作区有未提交改动"
        else
            dirty=""
        fi
        step "git: ${branch}@${rev}${dirty}"
    fi
}

# ── 阶段 1：连通 + 身份确认 ──────────────────────────────────────────
phase_connect() {
    say "阶段 1/10　连通性与身份确认"
    SSH_TARGET="${SSH_USER}@${HOST}"
    build_ssh_opts

    local uname
    uname="$(rssh 'uname -a' 2>/dev/null)" \
        || die "SSH 不通: ${SSH_TARGET}（端口 $SSH_PORT，密钥 $SSH_IDENTITY）"
    step "$uname"

    if rssh 'test -f /etc/openwrt_release' 2>/dev/null; then
        local desc
        desc="$(rssh 'grep DISTRIB_DESCRIPTION /etc/openwrt_release' 2>/dev/null | cut -d"'" -f2)"
        ok "确认是 OpenWrt: ${desc:-未知}"
        IS_OPENWRT=1
    else
        IS_OPENWRT=0
        warn "不是 OpenWrt —— 只支持 linux_gateway 部署形态，请确认后再继续"
        if [ "$ASSUME_YES" != 1 ] && [ "$DRY_RUN" != 1 ]; then
            confirm "仍然继续？" || die "已取消"
        fi
    fi

    if rssh 'test -d /opt/nftables-web-v2/backend' 2>/dev/null; then
        step "检测到已安装的 Ghost Firewall"
        HAS_INSTALL=1
    else
        step "未检测到已安装的 Ghost Firewall"
        HAS_INSTALL=0
    fi
}

# ── 阶段 2：判定路径 ────────────────────────────────────────────────
phase_detect_mode() {
    say "阶段 2/10　判定部署路径"
    if [ "$FRESH" = 1 ]; then
        MODE="fresh"
    elif [ "$HAS_INSTALL" = 1 ]; then
        MODE="upgrade"
    else
        MODE="fresh"
    fi
    if [ "$MODE" = "fresh" ]; then
        ok "路径：**全新安装**（装依赖 → 生成配置 → 装服务）"
        [ "$IS_OPENWRT" = 1 ] || warn "全新安装依赖 setup.sh，只在 OpenWrt 上可用"
    else
        ok "路径：**升级**（只换代码，不动用户状态、不动线上规则）"
    fi
}

# ── 阶段 3：备份（升级路径）─────────────────────────────────────────
phase_backup() {
    if [ "$MODE" != "upgrade" ]; then
        say "阶段 3/10　备份"
        step "全新安装，无既有状态可备份"
        return 0
    fi
    say "阶段 3/10　备份"

    # ⚠ 备份**之前**先轮转旧备份（2026-11-19 实测踩到）
    #
    # 设备的 /overlay 只有 86MB，而每份备份 3.6MB（backend+frontend 的代码）。
    # 备份目录堆到 5~6 份就写满了 ⇒ 备份阶段直接 "No space left on device"
    # ⇒ 部署失败 ⇒ 而这次失败的备份目录**又留在设备上**
    # ⇒ 越失败越没空间，下一次部署连备份都做不完（死循环）。
    #
    # 之前只在部署**成功后**轮转 ⇒ 失败路径下备份目录只增不减。
    # 先腾地方再备份，这个坑就不用每次都手动救。
    if [ "$KEEP_BACKUPS" -gt 1 ]; then
        prune_backups_keep "$((KEEP_BACKUPS - 1))"
        step "备份前先轮转旧备份（保留最近 $((KEEP_BACKUPS - 1)) 份）"
    fi

    # 空间预检：设备的 /overlay 总共才 86MB，备份一次要写 3.6MB。
    # 不预检的话，等 cp 报 "No space left on device" 时现场已经被写坏了一半
    # （备份残缺、回滚脚本也生成不出来），报错还指向 cp，
    # 根本看不出真因是「磁盘满了」。
    local avail_kb
    avail_kb="$(rssh "df -k '$BACKUP_ROOT' 2>/dev/null | awk 'NR==2{print \$4}'" || true)"
    case "${avail_kb:-}" in
        ''|*[!0-9]*) : ;;   # 读不到就跳过，别因为预检本身把部署卡死
        *)
            if [ "$avail_kb" -lt 10240 ]; then
                die "设备可用空间不足 10MB（实际 $((avail_kb / 1024))MB）—— 先清磁盘再部署（/overlay 总共才 86MB）"
            fi
            step "设备可用空间: $((avail_kb / 1024))MB"
            ;;
    esac

    TS="$(date +%Y%m%d-%H%M%S)"
    BACKUP_DIR="${BACKUP_ROOT}/${TS}"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] 将备份到 $BACKUP_DIR"
        return 0
    fi

    rssh "mkdir -p '$BACKUP_DIR'" || die "备份目录创建失败"

    # 备份脚本。BK 通过环境变量传进去（heredoc 是 quoted 的，不能直接展开）。
    rssh "BK='$BACKUP_DIR'; export BK; sh -s" <<'EOS' || die "备份过程出错"
set -e
mkdir -p "$BK"

# 代码
[ -d /opt/nftables-web-v2/backend ] && cp -a /opt/nftables-web-v2/backend "$BK/backend" || true
[ -d /opt/nftables-web-v2/frontend ] && cp -a /opt/nftables-web-v2/frontend "$BK/frontend" || true
[ -f /opt/nftables-web-v2/VERSION ] && cp -a /opt/nftables-web-v2/VERSION "$BK/VERSION" || true

# init 脚本
[ -f /etc/init.d/nftables-web ] && cp -a /etc/init.d/nftables-web "$BK/initd-nftables-web" || true
[ -f /etc/init.d/nftables-web-auth ] && cp -a /etc/init.d/nftables-web-auth "$BK/initd-nftables-web-auth" || true

# 用户状态（配置 / 密钥 / 口令 / 限流表）
[ -d /etc/nftables ] && cp -a /etc/nftables "$BK/etc-nftables" || true

# 规则文件 + nginx 网关配置
[ -f /etc/nftables.d/99-custom-rules.nft ] && cp -a /etc/nftables.d/99-custom-rules.nft "$BK/rules-99-custom-rules.nft" || true
[ -f /etc/nginx/conf.d/00-nftables-web-gateway.conf ] && cp -a /etc/nginx/conf.d/00-nftables-web-gateway.conf "$BK/gateway.conf" || true

# 现场快照（只读，用来对比和排查）
nft list ruleset > "$BK/ruleset-active.txt" 2>/dev/null || true
crontab -l > "$BK/crontab.txt" 2>/dev/null || true
uci export > "$BK/uci-export.txt" 2>/dev/null || true

# 关键文件的 md5 清单（部署前后对比用）
: > "$BK/manifest-before.txt"
for f in /etc/nftables/nftables-web-config.json \
         /etc/nftables/nftables-web-secret \
         /etc/nftables/nftables-web-session-secret \
         /etc/nftables/nftables-web-password \
         /etc/nftables.d/99-custom-rules.nft \
         /etc/nginx/conf.d/00-nftables-web-gateway.conf; do
    if [ -f "$f" ]; then md5sum "$f" >> "$BK/manifest-before.txt"; fi
done
echo "已备份 $(wc -l < "$BK/manifest-before.txt") 个关键文件的清单"
EOS

    # 备份完整性校验：代码必须备份到，否则回滚无意义
    if ! rssh "test -d '$BACKUP_DIR/backend'"; then
        die "备份不完整（没有 $BACKUP_DIR/backend），中止 —— 不动设备"
    fi
    ok "已备份到 $BACKUP_DIR"

    # 现场基线（部署后对比）
    RULE_MD5_BEFORE="$(rssh "md5sum '$RULES_FILE' 2>/dev/null | cut -d' ' -f1" || true)"
    # 注意这里内层用单引号：写成 "$(rssh "… || true")" 的话，内层双引号在
    # $( ) 里没配平，bash 会把右括号吞进引号里 → 「寻找匹配的 ) 时遇到了
    # 未预期的 EOF」。这个坑踩过一次。
    CRON_COUNT_BEFORE="$(rssh 'crontab -l 2>/dev/null | grep -c . || true')"
    # 逐行内容也要留一份：自检的判据是「原有条目一条都没丢」，
    # 光有条数不够 —— 丢一条又加一条，条数照样不变，看着像没动过。
    CRON_BEFORE="$(rssh 'crontab -l 2>/dev/null' || true)"
    TOKEN_SECRET_MD5_BEFORE="$(rssh "md5sum '$CFG_DIR/nftables-web-secret' 2>/dev/null | cut -d' ' -f1" || true)"
    step "规则集 md5（部署前）: ${RULE_MD5_BEFORE:-无}"
    step "crontab 条数（部署前）: ${CRON_COUNT_BEFORE:-0}"
    step "令牌密钥 md5（部署前）: ${TOKEN_SECRET_MD5_BEFORE:-无}"

    write_restore_script
}

write_restore_script() {
    # 生成回滚脚本。
    #
    # 注意这里为什么是「heredoc 走 stdin + 单独一条 rssh」：如果把 heredoc
    # 塞进 rssh 的双引号参数里，脚本正文中的 " 会把那个双引号字符串提前闭合，
    # bash 解析直接崩（这个坑踩过一次）。
    # 现在：rssh 跑 `cat > 文件`，正文从 stdin 进去；正文里用 __BK__ 占位，
    # 落盘后再用 sed 把真实路径替换进去。
    rssh "cat > '$BACKUP_DIR/restore.sh'" <<'EOS' || die "回滚脚本生成失败"
#!/bin/sh
# 由 deploy.sh 自动生成 —— 回滚到部署前的状态。
# 用法: sh <备份目录>/restore.sh
set -e
BK='__BK__'

echo '==> 停止服务'
/etc/init.d/nftables-web stop 2>/dev/null || true
/etc/init.d/nftables-web-auth stop 2>/dev/null || true
sleep 1

echo '==> 恢复代码'
if [ -d "$BK/backend" ]; then
    rm -rf /opt/nftables-web-v2/backend
    cp -a "$BK/backend" /opt/nftables-web-v2/backend
fi
if [ -d "$BK/frontend" ]; then
    rm -rf /opt/nftables-web-v2/frontend
    cp -a "$BK/frontend" /opt/nftables-web-v2/frontend
fi
[ -f "$BK/VERSION" ] && cp -a "$BK/VERSION" /opt/nftables-web-v2/VERSION

echo '==> 恢复 init 脚本'
[ -f "$BK/initd-nftables-web" ] && cp -a "$BK/initd-nftables-web" /etc/init.d/nftables-web
[ -f "$BK/initd-nftables-web-auth" ] && cp -a "$BK/initd-nftables-web-auth" /etc/init.d/nftables-web-auth

echo '==> 恢复用户状态（配置 / 密钥 / 口令 / 限流表）'
[ -d "$BK/etc-nftables" ] && cp -a "$BK/etc-nftables/." /etc/nftables/

echo '==> 恢复规则文件与 nginx 配置'
[ -f "$BK/rules-99-custom-rules.nft" ] && cp -a "$BK/rules-99-custom-rules.nft" /etc/nftables.d/99-custom-rules.nft
[ -f "$BK/gateway.conf" ] && cp -a "$BK/gateway.conf" /etc/nginx/conf.d/00-nftables-web-gateway.conf

echo '==> 恢复 crontab'
# 面板启动时会自己装 cron 条目 ⇒ 只还原代码的话，crontab 会比备份时多几条，
# 设备就留在「代码是旧的、cron 是新的」这种混合状态
# （2026-11-19 实测踩到：访问日志封顶的 cron 就是这么留在设备上的）。
#
# ⚠ 必须判文件非空再还原：`crontab <空文件>` 等于**清空整个 crontab**
# （备份时 `crontab -l` 失败就会留下空文件）。
if [ -s "$BK/crontab.txt" ]; then
    crontab "$BK/crontab.txt" 2>/dev/null || echo '   crontab 还原失败，请手动核对'
else
    echo '   备份里的 crontab 是空的，跳过还原（空文件会让 crontab - 清空整张表）'
fi

echo '==> 重启服务'
/etc/init.d/nftables-web start 2>/dev/null || true
/etc/init.d/nftables-web-auth start 2>/dev/null || true
sleep 3

echo '==> 完成。如需强制回滚规则集: nft -f /etc/nftables.d/99-custom-rules.nft'
EOS
    rssh "sed -i 's|__BK__|$BACKUP_DIR|g' '$BACKUP_DIR/restore.sh' && chmod 755 '$BACKUP_DIR/restore.sh'" \
        || die "回滚脚本路径替换失败"
    ok "回滚脚本: $BACKUP_DIR/restore.sh"
}

# ── 阶段 4：传输 ─────────────────────────────────────────────────────
phase_transfer() {
    say "阶段 4/10　传输文件"

    # ------------------------------------------------------------
    # 只传 **git 跟踪的文件**（清单驱动），不是整个目录
    # ------------------------------------------------------------
    #
    # 为什么不能 tar 整个目录：目录里混着 .gitignore 挡掉的东西 ——
    #   frontend/index.html.bak   8 月的旧版管理 SPA 完整副本（107KB），
    #                             面板会把它当静态文件**对外提供**
    #                             （2026-10-30 在 .232 实测：带会话 HTTP 200）
    #   backend/__pycache__/*.pyc 旧字节码，会让新代码不生效
    #   docker/.env               **每台机器各自的本机配置**（放行网段等）
    #   docs/ backups/            本地文档与备份
    # 这些都不是产品代码。整个目录传上去 = 把本机的东西泄到设备上。
    #
    # git ls-files 的输出是**相对当前目录**的（实测：在产品目录里跑
    # `git ls-files -- .` 得到的是 backend/app.py 这种相对路径），
    # 可以直接喂给 tar -T -。
    local track_list
    track_list="/tmp/nftables-web-track-$$.list"
    if [ "$MODE" = "fresh" ]; then
        git -C "$SRC" ls-files -z -- . > "$track_list" 2>/dev/null \
            || { mv -f "$track_list" /tmp/ 2>/dev/null || true; die "读取 git 跟踪文件清单失败"; }
    else
        # 升级路径覆盖这几处，但仍然只取其中**被 git 跟踪**的。
        #
        # ⚠️ `setup` 必须在清单里（2026-11-11 补）。
        #   之前升级路径只传 backend frontend tools tests VERSION ⇒
        #   设备上 `/opt/nftables-web-v2/setup/setup.sh` 永远是**装机器时那份旧的**。
        #   ⇒ 批 B 的 S2 修复（部署后无条件重启面板）到不了设备：
        #   用户在设备上跑 `setup.sh --local` 二次部署时，跑的是没有
        #   `restart_panel_service` 的旧脚本 ⇒ 部署完不重启 ⇒
        #   新代码不生效 —— 正是 S2 要修的那个 bug 原样复发。
        #   （2026-11-11 在 .232 实测发现：设备上 setup.sh 缺 restart_panel_service。）
        #
        #   setup/ 里的 setup-lib.sh **不在 git 跟踪清单里** ⇒ 不会传、
        #   设备上那份保留 —— 它是历史遗留文件，setup.sh 本身也不引用它。
        git -C "$SRC" ls-files -z -- backend frontend tools tests setup VERSION > "$track_list" 2>/dev/null \
            || { mv -f "$track_list" /tmp/ 2>/dev/null || true; die "读取 git 跟踪文件清单失败"; }
    fi
    local nfiles
    nfiles="$(tr '\0' '\n' < "$track_list" | grep -c . || true)"
    [ "${nfiles:-0}" -gt 0 ] || { mv -f "$track_list" /tmp/ 2>/dev/null || true; die "git 跟踪文件清单是空的"; }
    step "git 跟踪文件 $nfiles 个（只传这些，不传 .gitignore 挡掉的）"

    # 受管目录的跟踪清单要单独一份送到设备上 —— 设备侧拿它做差集，
    # 找出「不在仓库里却还在设备上」的文件（见 device_stale_files 的注释）。
    local track_managed
    track_managed="/tmp/nftables-web-managed-$$.list"
    git -C "$SRC" ls-files -z -- backend frontend tools tests 2>/dev/null \
        | tr '\0' '\n' | LC_ALL=C sort > "$track_managed" \
        || { mv -f "$track_list" "$track_managed" /tmp/ 2>/dev/null || true; die "读取受管目录清单失败"; }

    if [ "$MODE" = "fresh" ]; then
        # 全新安装：先传到暂存目录，再由 setup.sh 复制到安装目录。
        # （不能直接传到 $APP_DIR 再让 setup.sh --local $APP_DIR ——
        #   cp -r 同目录会报错，setup.sh 的 set -e 会让它当场死掉。）
        local stage="/tmp/nftables-web-stage"
        step "传到暂存目录 $stage"
        if [ "$DRY_RUN" = 1 ]; then
            step "[dry-run] tar -C $SRC --null -T <git清单> -czf - | ssh ... tar -C $stage -xzf -"
            step "[dry-run] sh $stage/setup/setup.sh --local $stage --force"
            mv -f "$track_list" /tmp/ 2>/dev/null || true
            return 0
        fi
        rssh "rm -rf '$stage' && mkdir -p '$stage'"
        # 传整个仓库的**跟踪文件**，这样 setup.sh --local 复制出来的
        # 安装目录跟官方 GitHub 安装路径一致（tools/ tests/ setup/ 也在里面）。
        tar -C "$SRC" --null -T "$track_list" -czf - \
            | rssh "tar -C '$stage' -xzf -" || die "传输失败"
        ok "已传输到暂存目录"

        say "阶段 4b/9　全新安装（setup.sh）"
        step "setup.sh --local $stage --force"
        rssh "sh '$stage/setup/setup.sh' --local '$stage' --force" \
            || die "setup.sh 失败（详见设备上 /var/log/nftables-web-setup.log）"
        ok "setup.sh 完成"

        # 全新安装时安装目录是 setup.sh 从暂存目录拷出来的，暂存目录里
        # 只有跟踪文件 ⇒ 理论上不会有陈旧文件。但设备上**可能本来就装过**
        # 旧版本（setup.sh 是 cp -r 覆盖，不删），所以同样跑一次差集清理。
        rssh "cat > /tmp/nftables-web-track.list" < "$track_managed" \
            || die "传输跟踪清单失败"
        device_remove_stale 20 || die "清理陈旧文件失败（差集超过上限，已中止；设备未被删改）"
        mv -f "$track_list" "$track_managed" /tmp/ 2>/dev/null || true
        return 0
    fi

    # 升级：覆盖代码。frontend/ 也要 —— 面板的 UI 是从 ../frontend 提供的
    # （app.py: send_from_directory('../frontend', 'index.html')），
    # 不是 backend/static/（后者是网关自己的登录页和门户）。
    #
    # tools/ tests/ 也一起同步：设备上要跑真机复验脚本
    # （tools/verify-fixes.sh、tests/nft_semantic_check.sh），
    # 留着 10-27 的旧副本会误导人。
    step "覆盖 backend/ frontend/ tools/ tests/ VERSION"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] tar -C $SRC --null -T <git清单> -czf - | ssh ... tar -C $APP_DIR -xzf -"
        mv -f "$track_list" /tmp/ 2>/dev/null || true
        return 0
    fi
    rssh "mkdir -p '$APP_DIR'"
    tar -C "$SRC" --null -T "$track_list" -czf - \
        | rssh "tar -C '$APP_DIR' -xzf -" || die "传输失败"

    # ---- 清掉设备上的陈旧/未跟踪文件 ----
    #
    # tar 覆盖是「加 / 改」，**不「删」** —— 已从仓库删掉的文件会永远留在
    # 设备上，变成跑着旧逻辑的死代码。2026-10-30 在 .232 实测：
    # frontend/index.html.bak（8 月的旧版管理 SPA 完整副本，107KB）就在
    # 设备上，而面板的 web 根目录正是 frontend/ ⇒ 它被当静态文件对外提供
    # （带会话 HTTP 200 直接能下）。
    #
    # 所以这里拿 git 跟踪清单做差集，把「不在仓库里」的文件删掉。
    # 只在**受管目录**里做（setup/ docker/ README 不在受管范围）。
    # 差集计算 + 删除都在设备侧完成，文件清单不来回传 stdout。
    rssh "cat > /tmp/nftables-web-track.list" < "$track_managed" \
        || die "传输跟踪清单失败"
    device_remove_stale 20 || die "清理陈旧文件失败（差集超过上限，已中止；设备未被删改）"

    # busybox 的 find **不支持** `-exec ... {} +`（只支持 `{} \;`），
    # 也不支持 `-delete` —— 原来那条清理命令在设备上是**静默失败**的。
    # 这里逐个改成 busybox 真的支持的写法。
    rssh "find '$APP_DIR' -name '__pycache__' -type d -prune -exec rm -rf {} \; 2>/dev/null || true"
    rssh "find '$APP_DIR' -name '*.pyc' -type f -exec rm -f {} \; 2>/dev/null || true"
    # tests/reports/ 是**未跟踪的测试产物**（e2e 输出、旧的 Shannon 报告），
    # 不是产品代码也不是用户状态 —— 清掉，避免把上一轮的结论当成既有事实。
    # 注意这跟「只覆盖不删除」不冲突：那条规矩针对的是配置/口令/密钥/限流表，
    # 这些是**用户状态**，删了就回不来；测试产物是随时能重新生成的。
    rssh "rm -rf '$APP_DIR/tests/reports' 2>/dev/null || true"
    ok "代码已覆盖"

    step "安装 init 脚本"
    rssh "cp -f '$APP_DIR/backend/nftables-web.init' '$PANEL_INIT' && chmod 755 '$PANEL_INIT'"
    rssh "cp -f '$APP_DIR/backend/nftables-web-auth.init' '$GW_INIT' && chmod 755 '$GW_INIT'"
    ok "init 脚本已更新"
    mv -f "$track_list" "$track_managed" /tmp/ 2>/dev/null || true
}

# ── 阶段 5：权限与密钥 ──────────────────────────────────────────────
phase_permissions() {
    say "阶段 5/10　权限与密钥"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] 校正 /etc/nftables 下各文件的权限"
        return 0
    fi

    # 只在文件**已存在**时改权限 —— 绝不在这里创建文件。
    # 谁负责创建、什么时候创建，是 init 脚本和面板的事。
    rssh "sh -s" <<'EOS' || die "权限校正失败"
set -e
CFG=/etc/nftables
NFTWEB=nftweb

# 面板会话签名密钥：0600 root:root —— 网关读不到（v0.8.7 的 P0-3）
if [ -f "$CFG/nftables-web-session-secret" ]; then
    chown 0:0 "$CFG/nftables-web-session-secret"
    chmod 600 "$CFG/nftables-web-session-secret"
fi
# 网关令牌密钥：0640 root:nftweb —— 只有网关读得到
if [ -f "$CFG/nftables-web-secret" ]; then
    chgrp "$NFTWEB" "$CFG/nftables-web-secret"
    chmod 640 "$CFG/nftables-web-secret"
fi
# 共享配置：0640 root:nftweb —— 网关要读（dns_credentials 是它的一部分）
if [ -f "$CFG/nftables-web-config.json" ]; then
    chgrp "$NFTWEB" "$CFG/nftables-web-config.json"
    chmod 640 "$CFG/nftables-web-config.json"
fi
# 口令哈希：0640 root:nftweb —— 网关要读
if [ -f "$CFG/nftables-web-password" ]; then
    chgrp "$NFTWEB" "$CFG/nftables-web-password"
    chmod 640 "$CFG/nftables-web-password"
fi
# 目录 setgid：新文件默认组跟目录走
if [ -d "$CFG" ]; then
    chgrp "$NFTWEB" "$CFG"
    chmod g+s "$CFG"
fi
true
EOS
    ok "权限已校正（session-secret 600 root:root；secret/config/password 640 root:nftweb）"

    # 令牌密钥必须没变
    local after
    after="$(rssh "md5sum '$CFG_DIR/nftables-web-secret' 2>/dev/null | cut -d' ' -f1" || true)"
    if [ -n "$TOKEN_SECRET_MD5_BEFORE" ] && [ -n "$after" ]; then
        if [ "$after" = "$TOKEN_SECRET_MD5_BEFORE" ]; then
            ok "令牌密钥未变（网关令牌仍然有效，用户不用重新登录）"
        else
            warn "令牌密钥变了！所有设备的网关令牌已作废，用户需要重新登录一次"
        fi
    fi
}

# ── 阶段 6：语法预检 ────────────────────────────────────────────────
phase_precheck() {
    say "阶段 6/10　语法预检（动服务之前）"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] sh -n init 脚本 / python import / nft -c -f 规则集"
        return 0
    fi

    rssh "sh -n '$PANEL_INIT'" || die "面板 init 脚本语法错误"
    rssh "sh -n '$GW_INIT'" || die "网关 init 脚本语法错误"
    ok "两个 init 脚本语法正确"

    rssh "cd '$APP_DIR/backend' && python3 -c 'import app'" \
        || die "app.py import 失败（语法错误或缺依赖）"
    rssh "cd '$APP_DIR/backend' && python3 -c 'import auth_gateway'" \
        || die "auth_gateway.py import 失败（语法错误或缺依赖）"
    ok "两个 Python 模块都能 import"

    # 规则集语法预检：只 check，不 apply。
    # `nft -c -f` 是 --check，不真正加载；但它会解析整个文件，
    # 所以语法错、hook 冲突、表不存在这些都能提前抓到。
    rssh "sh -s" <<'EOS' || die "规则集语法预检失败 —— 中止，不动现有服务"
set -e
cd /opt/nftables-web-v2/backend
python3 - <<'PYEOF'
import app
cfg = app.load_config()
r = app.build_rules(cfg)
open('/tmp/precheck.nft', 'w').write(r)
print('生成规则行数:', len(r.splitlines()))
PYEOF
nft -c -f /tmp/precheck.nft
echo "nft -c 通过"
rm -f /tmp/precheck.nft
EOS
    ok "规则集语法预检通过（nft -c -f，未实际加载）"
}

# ── 阶段 7：重启服务 ────────────────────────────────────────────────
# ── 阶段 7：重新生成阿里云 DDNS 脚本 ────────────────────────────────
#
# ⚠️ 这一步是 2026-11-11 真机部署时才发现的（.232 实测）：
#   设备上的 `aliyun-ddns-update.py` 是**装机器时生成的那一份**，
#   它不随 backend/app.py 的模板更新而更新 ⇒
#   模板里修好的东西（Line/TTL 回传、TXT/CNAME 归一化、RecordId 处理…）
#   **在真正被 cron 执行的那份脚本里根本没有**。
#
#   ⇒ 部署完自检照样全过、版本号照样更新，但**cron 跑的还是旧逻辑**
#   ⇒ 面板上看到的「已修复」与 cron 实际做的事不是一回事。
#
# 为什么不能用 `import app` 调函数：app.py 顶层可能起后台线程
# ⇒ 在设备上 import 有触发防火墙规则切换的风险（= 失联风险）。
# ⇒ 用 backend/regen_ddns_script.py：它用 AST 提取模板，零副作用。
#
# 失败**不中断部署**：面板上点一次「保存配置并生成脚本」是等价的兜底路径。
phase_regen_ddns() {
    say "阶段 7/10　重新生成阿里云 DDNS 自动更新脚本"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] python3 $APP_DIR/backend/regen_ddns_script.py"
        return 0
    fi
    local out rc=0
    # ⚠ `env -u` 清掉 NFTABLES_WEB_DDNS_SCRIPT：那个环境变量**只给测试用**，
    #   设备上必须走 app.py 里的真源路径（否则写到别处去，
    #   而 cron 跑的还是旧文件 ⇒ 修复静默失效、这里还报「已重新生成」）。
    #
    # ⚠ 退出码必须**直接从命令里取**，不能写成
    #   `out="$(cmd || true)"; rc=$?` —— 那样 $? 取到的是 `true` 的退出码，
    #   永远是 0 ⇒ regen 失败会被当成成功（2026-11-11 首次真机部署就踩了）。
    #   正确写法：让 rssh 自己带退出码出来。
    out="$(rssh "cd '$APP_DIR/backend' && env -u NFTABLES_WEB_DDNS_SCRIPT python3 ./regen_ddns_script.py 2>&1")"
    rc=$?
    # ⚠ 这里用 step（deploy.sh 的辅助函数是 step）——
    #   setup.sh 里叫 info，两边名字不同，照抄会直接「未找到命令」而中断部署。
    [ -n "$out" ] && step "${out}"
    if [ "$rc" -ne 0 ]; then
        warn "阿里云 DDNS 自动更新脚本重新生成失败（退出码 ${rc}）；面板上点一次「保存配置并生成脚本」即可"
        return 0
    fi
    ok "阿里云 DDNS 自动更新脚本已重新生成"
}

# ── 阶段 8：重启服务 ────────────────────────────────────────────────
phase_restart() {
    say "阶段 8/10　重启服务"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] $PANEL_INIT restart; $GW_INIT restart"
        return 0
    fi
    rssh "'$PANEL_INIT' restart" || warn "面板重启返回非零（看 $PANEL_LOG）"
    rssh "'$GW_INIT' restart" || warn "网关重启返回非零（看 $GW_LOG）"

    # 等端口（带退避，别一上去就判失败）
    local i
    for i in $(seq 1 20); do
        if rssh "netstat -tln 2>/dev/null | grep -q ':${AUTH_PORT} '"; then
            break
        fi
        sleep 1
    done
    ok "服务已重启"
}

# ── 阶段 8：应用（可选）─────────────────────────────────────────────
phase_apply() {
    say "阶段 9/10　应用规则集 + 重新生成 nginx 网关配置"
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] python3 -c 'app._deploy_all_rules(); app._deploy_gateway_nginx()'"
        return 0
    fi
    rssh "sh -s" <<'EOS' || die "应用失败（规则集/nginx 配置可能处于半更新状态，用备份回滚）"
set -e
cd /opt/nftables-web-v2/backend
python3 - <<'PYEOF'
import app
cfg = app.load_config()
ok1, msg1 = app._deploy_all_rules(cfg)
print('规则集:', ok1, msg1)
ok2, msg2 = app._deploy_gateway_nginx(cfg)
print('nginx 网关配置:', ok2, msg2)
if not ok1:
    raise SystemExit('规则集应用失败')
if not ok2:
    raise SystemExit('nginx 网关配置应用失败')
PYEOF
EOS
    ok "规则集与 nginx 配置已应用"
}

# ── 阶段 9：自检 ────────────────────────────────────────────────────
phase_verify() {
    say "阶段 10/10　部署后自检"
    if [ "$NO_VERIFY" = 1 ]; then
        warn "已按要求跳过自检"
        return 0
    fi
    if [ "$DRY_RUN" = 1 ]; then
        step "[dry-run] 跳过自检"
        return 0
    fi

    # 进程：活着 + uid 正确
    local ppid gpuid ppuid
    ppid="$(rssh "cat '$PANEL_PID' 2>/dev/null" || true)"
    ppuid="$(rssh "awk '/^Uid:/{print \$2; exit}' '/proc/${ppid:-0}/status' 2>/dev/null" || true)"
    check_eq "面板进程在运行且 uid=0（root）" "0" "$ppuid"

    local gpid
    gpid="$(rssh "cat '$GW_PID' 2>/dev/null" || true)"
    gpuid="$(rssh "awk '/^Uid:/{print \$2; exit}' '/proc/${gpid:-0}/status' 2>/dev/null" || true)"
    check_eq "网关进程在运行且 uid=1000（nftweb，降权未丢）" "1000" "$gpuid"

    # 端口一律**从配置里读**，不写死 —— 用户改过 gateway_port / auth_api_port
    # 的话，写死的检查会对着一个没人监听的端口要结果。
    local gw_on auth_port_cfg gw_reject_cfg gw_domain_cfg
    gw_on="$(rssh "jsonfilter -i '$CFG_DIR/nftables-web-config.json' -e '@.gateway_enabled' 2>/dev/null" || true)"
    gw_port_cfg="$(rssh "jsonfilter -i '$CFG_DIR/nftables-web-config.json' -e '@.gateway_port' 2>/dev/null" || true)"
    auth_port_cfg="$(rssh "jsonfilter -i '$CFG_DIR/nftables-web-config.json' -e '@.auth_api_port' 2>/dev/null" || true)"
    gw_reject_cfg="$(rssh "jsonfilter -i '$CFG_DIR/nftables-web-config.json' -e '@.gateway_reject_direct_ip' 2>/dev/null" || true)"
    gw_domain_cfg="$(rssh "jsonfilter -i '$CFG_DIR/nftables-web-config.json' -e '@.gateway_domain' 2>/dev/null" || true)"
    [ -n "$gw_port_cfg" ] || gw_port_cfg="$GW_PORT"
    GW_PORT_CFG="$gw_port_cfg"
    [ -n "$auth_port_cfg" ] || auth_port_cfg="$AUTH_PORT"

    # 注意：netstat 里一个端口可能有**两行**（IPv4 0.0.0.0 + IPv6 :::），
    # 所以不能用 `grep -c` 的结果去等值比较 —— 得判「>= 1」。
    # （第一版写成 == 1，被自检抓了个正着，然后自动回滚了。）
    local p_listen g_listen a_listen
    p_listen="$(rssh "netstat -tln 2>/dev/null | grep -c ':${PANEL_PORT} '" || true)"
    check_eq "面板端口 ${PANEL_PORT} 在监听" "yes" "$(count_to_yes "$p_listen")"
    a_listen="$(rssh "netstat -tln 2>/dev/null | grep -c '127.0.0.1:${auth_port_cfg} '" || true)"
    check_eq "认证 API ${auth_port_cfg} 在监听（仅 127.0.0.1）" "yes" "$(count_to_yes "$a_listen")"

    # HTTP：面板绑的是 LAN 地址（不是 127.0.0.1），从监听套接字取地址
    REMOTE_LAN_ADDR="$(rssh "netstat -tln 2>/dev/null | awk '/:${PANEL_PORT} /{print \$4}' | head -1 | sed 's/:${PANEL_PORT}$//'" || true)"
    if [ -n "$REMOTE_LAN_ADDR" ]; then
        step "面板绑定地址: $REMOTE_LAN_ADDR"
        local pcode
        pcode="$(rssh "curl -sk -o /dev/null -w '%{http_code}' --max-time 8 https://${REMOTE_LAN_ADDR}:${PANEL_PORT}/" || true)"
        check_eq "面板 HTTPS 返回 200" "200" "$pcode"
    else
        warn "取不到面板绑定地址，跳过面板 HTTP 检查"
    fi

    # 公网入口（网关）的检查**按配置开关**走。
    #
    # gateway_enabled 默认就是 false —— 全新安装出来就是这样，
    # 面板不会写 00-nftables-web-gateway.conf，8443 根本没人监听。
    # 如果无条件要求 8443 在听，一次**成功的**全新安装会被自己的自检
    # 判成失败，然后（在没有备份的全新路径上）以退出码 1 结束 ——
    # 用户看到的是「部署失败」，实际部署是好的。这个坑必须在重置前修掉。
    local gcode acode sni_code ip_code
    if [ "$gw_on" = "1" ] || [ "$gw_on" = "true" ]; then
        g_listen="$(rssh "netstat -tln 2>/dev/null | grep -c ':${gw_port_cfg} '" || true)"
        check_eq "网关端口 ${gw_port_cfg} 在监听（nginx）" "yes" "$(count_to_yes "$g_listen")"
        if [ -n "$gw_domain_cfg" ] && { [ "$gw_reject_cfg" = "true" ] || [ "$gw_reject_cfg" = "1" ]; }; then
            sni_code="$(rssh "curl -sk --resolve '${gw_domain_cfg}:${gw_port_cfg}:127.0.0.1' -o /dev/null -w '%{http_code}' --max-time 8 'https://${gw_domain_cfg}:${gw_port_cfg}/'" || true)"
            check_eq "网关合法域名入口 HTTPS 返回 200" "200" "$sni_code"
            ip_code="$(rssh "curl -sk -o /dev/null -w '%{http_code}' --max-time 8 https://127.0.0.1:${gw_port_cfg}/" || true)"
            check_eq "网关 IP 直连被 TLS 握手拒绝（返回 000）" "000" "$ip_code"
        else
            gcode="$(rssh "curl -sk -o /dev/null -w '%{http_code}' --max-time 8 https://127.0.0.1:${gw_port_cfg}/" || true)"
            check_eq "网关 HTTPS 返回 200" "200" "$gcode"
        fi
    else
        warn "公网入口未启用（gateway_enabled=${gw_on:-未设置}）—— 跳过 ${gw_port_cfg} 端口的检查"
        warn "  全新安装默认关闭公网入口，需要在面板里启用并配置反代规则后才会有 ${gw_port_cfg}"
    fi

    acode="$(rssh "curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://127.0.0.1:${auth_port_cfg}/auth/status" || true)"
    check_eq "认证 API /auth/status 返回 200" "200" "$acode"

    # 受管目录里不该有「不在 git 跟踪清单里」的文件。
    #
    # 这条不是洁癖，两个理由：
    #  ① 面板的 web 根目录就是 frontend/，落在那里的任何文件都会被 Flask
    #     当静态资源**对外提供**。2026-10-30 在 .232 实测：
    #     frontend/index.html.bak（8 月的旧版管理 SPA 完整副本，107KB）
    #     带着会话能直接下到（HTTP 200）—— 而它是被 .gitignore 挡掉的，
    #     只因为部署脚本拷的是**整个目录**才上了设备。
    #  ② tar 覆盖只加/改不删 ⇒ 已从仓库删掉的文件会永远留在设备上，
    #     变成跑着旧逻辑的死代码。
    #
    # 运行时产物（__pycache__ / *.pyc）**不参与比对** —— 它们每次服务启动
    # 都会被 Python 重新生成，删了也留不住，拿它们判失败是误报
    # （踩过：第一次加这条自检就是被 __pycache__ 判红 → 触发了自动回滚，
    #  而部署其实没问题）。
    local stale
    stale="$(device_stale_files | head -5 | tr '\n' ' ')"
    check_eq "受管目录里没有陈旧/未跟踪的文件（如 *.bak）" "" "$stale"

    # 权限（busybox ls -l：$1 权限位 $3 属主 $4 属组）
    local perms
    perms="$(rssh "ls -l '$CFG_DIR/nftables-web-session-secret' 2>/dev/null | awk '{print \$1, \$3, \$4}'" || true)"
    check_eq "面板会话密钥 0600 root:root" "-rw------- root root" "$perms"
    perms="$(rssh "ls -l '$CFG_DIR/nftables-web-secret' 2>/dev/null | awk '{print \$1, \$3, \$4}'" || true)"
    check_eq "网关令牌密钥 0640 root:nftweb" "-rw-r----- root nftweb" "$perms"
    perms="$(rssh "ls -l '$CFG_DIR/nftables-web-config.json' 2>/dev/null | awk '{print \$1, \$3, \$4}'" || true)"
    check_eq "共享配置 0640 root:nftweb" "-rw-r----- root nftweb" "$perms"

    # 网关的 gid 必须等于配置文件的组 gid。
    #
    # 这一条不是凑数：网关读不到配置时**不报错**，只是静默回退到默认值
    # （auth_gateway.py 的 load_gateway_config：读失败返回空 dict）。
    # 于是「配置写着 A、网关按 B 跑」—— 现场极难查。
    # 全新安装踩过一次：setup.sh 把配置写成 0600 root:root，
    # 网关一直读不到，用户看到的现象是「配了但没生效」。
    local gwgid cfggrp
    gwgid="$(rssh "awk '/^Gid:/{print \$3; exit}' '/proc/${gpid:-0}/status' 2>/dev/null" || true)"
    cfggrp="$(rssh "ls -ln '$CFG_DIR/nftables-web-config.json' 2>/dev/null | awk '{print \$4}'" || true)"
    check_eq "网关的 gid = 配置文件的组 gid（读得到配置）" "$gwgid" "$cfggrp"

    # 版本号
    local rver
    rver="$(rssh "tr -d ' \t\n\r' < '$APP_DIR/VERSION' 2>/dev/null" || true)"
    check_eq "设备上的版本 = 本地版本 v$LOCAL_VERSION" "$LOCAL_VERSION" "$rver"

    # ⚠️ cron 脚本必须与**当前模板**一致（2026-11-11 真机实测发现的缺口）。
    #   设备上的 aliyun-ddns-update.py 是「装机器时生成的那一份」，
    #   它不随 app.py 模板更新 ⇒ 模板里修好的东西在 cron 实际跑的那份里没有。
    #   ⇒ 判据不能只查「版本号对上了」—— 那查不出「某个文件是旧的」。
    #
    #   比对方式：把当前模板 regen 到**临时路径**，与设备上那份比 md5。
    #   ⇒ 一次性、零副作用（不动设备上正在被 cron 用的那份）。
    local cron_real cron_gen cron_md5_real cron_md5_gen
    cron_real="$APP_DIR/aliyun-ddns-update.py"
    if rssh "test -f '$cron_real'" 2>/dev/null; then
        cron_md5_real="$(rssh "md5sum '$cron_real' 2>/dev/null | cut -d' ' -f1" || true)"
        # 在设备上生成一份到**临时路径**（regen 脚本支持 NFTABLES_WEB_DDNS_SCRIPT
        # 指定输出路径）⇒ 一次性、零副作用，不动 cron 正在用的那份。
        # ⚠ 这里**要**设 NFTABLES_WEB_DDNS_SCRIPT（指向临时路径），
        #   不能像 phase_regen_ddns 那样 env -u（那是让 regen 走 app.py 真源路径）。
        cron_gen="/tmp/nftables-web-cron-check.py"
        cron_md5_gen="$(rssh "cd '$APP_DIR/backend' && NFTABLES_WEB_DDNS_SCRIPT='$cron_gen' python3 ./regen_ddns_script.py >/dev/null 2>&1 && md5sum '$cron_gen' 2>/dev/null | cut -d' ' -f1" || true)"
        rssh "rm -f '$cron_gen'" 2>/dev/null || true
        if [ -n "$cron_md5_real" ] && [ -n "$cron_md5_gen" ]; then
            check_eq "cron 脚本与当前模板一致（不是装机器时那份旧的）" \
                     "$cron_md5_gen" "$cron_md5_real"
        else
            warn "取不到 cron 脚本的 md5（脚本不存在或生成失败），跳过该项检查"
        fi
    else
        warn "设备上还没有 cron 脚本（没配过阿里云 DDNS），跳过该项检查"
    fi

    # ⚠️ 后端新增模块必须**真的到位**（2026-11-12 补）。
    #   传输清单走 `git ls-files` ⇒ **新文件没 git add 就不会传过去**，
    #   设备上 backend/dhcp_hosts.py 就不存在 ⇒ app.py 的 `import dhcp_hosts`
    #   直接 ImportError ⇒ 整个面板起不来（不是「功能不好用」，是「打不开」）。
    #
    #   这和批 F 的教训是同一类：「改模板 ≠ 改设备上跑的那个东西」。
    #   版本号对上了**证明不了**某个新文件到位 ⇒ 必须逐个比 md5。
    local mod_real mod_md5_real mod_md5_local
    mod_real="$APP_DIR/backend/dhcp_hosts.py"
    mod_md5_local="$(md5sum "$SRC/backend/dhcp_hosts.py" 2>/dev/null | cut -d' ' -f1 || true)"
    mod_md5_real="$(rssh "md5sum '$mod_real' 2>/dev/null | cut -d' ' -f1" || true)"
    if [ -n "$mod_md5_local" ] && [ -n "$mod_md5_real" ]; then
        check_eq "设备上的 dhcp_hosts.py 与本地一致（写操作模块确实到位）" \
                 "$mod_md5_local" "$mod_md5_real"
    else
        err "取不到 dhcp_hosts.py 的 md5（本地或设备上缺这个文件）—— 新文件没 git add 就不会传过去"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("dhcp_hosts.py 没到位（本地或设备上缺这个文件）")
    fi

    local dns_mod_real dns_mod_md5_real dns_mod_md5_local
    dns_mod_real="$APP_DIR/backend/dns_config.py"
    dns_mod_md5_local="$(md5sum "$SRC/backend/dns_config.py" 2>/dev/null | cut -d' ' -f1 || true)"
    dns_mod_md5_real="$(rssh "md5sum '$dns_mod_real' 2>/dev/null | cut -d' ' -f1" || true)"
    if [ -n "$dns_mod_md5_local" ] && [ -n "$dns_mod_md5_real" ]; then
        check_eq "设备上的 dns_config.py 与本地一致（DNS 配置模块确实到位）" \
                 "$dns_mod_md5_local" "$dns_mod_md5_real"
    else
        err "取不到 dns_config.py 的 md5（本地或设备上缺这个文件）—— 新文件没 git add 就不会传过去"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("dns_config.py 没到位（本地或设备上缺这个文件）")
    fi

    local kn_mod_real kn_mod_md5_real kn_mod_md5_local
    kn_mod_real="$APP_DIR/backend/knock_notify.py"
    kn_mod_md5_local="$(md5sum "$SRC/backend/knock_notify.py" 2>/dev/null | cut -d' ' -f1 || true)"
    kn_mod_md5_real="$(rssh "md5sum '$kn_mod_real' 2>/dev/null | cut -d' ' -f1" || true)"
    if [ -n "$kn_mod_md5_local" ] && [ -n "$kn_mod_md5_real" ]; then
        check_eq "设备上的 knock_notify.py 与本地一致（敲门邮件通知模块确实到位）" \
                 "$kn_mod_md5_local" "$kn_mod_md5_real"
    else
        err "取不到 knock_notify.py 的 md5（本地或设备上缺这个文件）—— 新文件没 git add 就不会传过去"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("knock_notify.py 没到位（本地或设备上缺这个文件）")
    fi

    # WireGuard / 离线二维码 / SPA / 平台判定 / WAN 探测模块同样必须逐个比 md5 到位。
    local _extra_mod _extra_real _extra_md5_local _extra_md5_real
    for _extra_mod in wg_vpn.py qr_svg.py spa_fwknop.py platform_mode.py wan_detect.py standalone_proxy.py; do
        _extra_real="$APP_DIR/backend/$_extra_mod"
        _extra_md5_local="$(md5sum "$SRC/backend/$_extra_mod" 2>/dev/null | cut -d' ' -f1 || true)"
        _extra_md5_real="$(rssh "md5sum '$_extra_real' 2>/dev/null | cut -d' ' -f1" || true)"
        if [ -n "$_extra_md5_local" ] && [ -n "$_extra_md5_real" ]; then
            check_eq "设备上的 $_extra_mod 与本地一致" \
                     "$_extra_md5_local" "$_extra_md5_real"
        else
            err "取不到 $_extra_mod 的 md5（本地或设备上缺这个文件）"
            FAILED_CHECKS=$((FAILED_CHECKS + 1))
            CHECK_FAILURES+=("$_extra_mod 没到位（本地或设备上缺这个文件）")
        fi
    done

    local _totp_mod_real _totp_mod_md5_local _totp_mod_md5_real
    _totp_mod_real="$APP_DIR/backend/totp_knock.py"
    _totp_mod_md5_local="$(md5sum "$SRC/backend/totp_knock.py" 2>/dev/null | cut -d' ' -f1 || true)"
    _totp_mod_md5_real="$(rssh "md5sum '$_totp_mod_real' 2>/dev/null | cut -d' ' -f1" || true)"
    if [ -n "$_totp_mod_md5_local" ] && [ -n "$_totp_mod_md5_real" ]; then
        check_eq "设备上的 totp_knock.py 与本地一致" \
                 "$_totp_mod_md5_local" "$_totp_mod_md5_real"
    else
        err "取不到 totp_knock.py 的 md5（本地或设备上缺这个文件）"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("totp_knock.py 没到位（本地或设备上缺这个文件）")
    fi

    # 全新安装的初始状态：还没设密码（第一次打开面板时设置）
    if [ "$MODE" = "fresh" ]; then
        # ⚠️ password_set 在**面板**的 /api/auth/status 里（backend/app.py:9539），
        #    网关的 /auth/status 只返回 {"authenticated": ...}，压根没这个字段。
        #    第一版去问网关 ⇒ 永远问不到，还错用了 https（网关是纯 HTTP，
        #    TLS 握手会打成 400，body 为空）—— 两个错叠在一起，
        #    结果每次全新安装都报一条「网关读不到配置？」的假警报。
        local pset
        if [ -n "$REMOTE_LAN_ADDR" ]; then
            pset="$(rssh "curl -sk --max-time 8 https://${REMOTE_LAN_ADDR}:${PANEL_PORT}/api/auth/status 2>/dev/null | grep -o '\"password_set\":[a-z]*' | head -1" || true)"
            [ -n "$pset" ] && ok "面板报告口令状态: $pset" || warn "面板 /api/auth/status 没返回 password_set"
        else
            warn "取不到面板绑定地址，跳过口令状态检查"
        fi
        # 面板的 password_set 就是「口令文件存不存在」（app.py:_password_set），
        # 所以磁盘上的文件必须和面板说的对得上 —— 两边不一致说明状态乱了。
        if [ -f "$CFG_DIR/nftables-web-password" ]; then
            warn "口令文件已存在 —— 全新装出来却有旧口令？检查一下是不是没真的重置"
            [ "$pset" = '"password_set":true' ] || warn "  但面板报告 $pset —— 两边对不上"
        else
            ok "口令文件不存在（全新状态正确，首次打开面板时设置）"
            [ "$pset" = '"password_set":false' ] || [ -z "$pset" ] || \
                warn "  但面板报告 $pset —— 两边对不上"
        fi
    fi

    # 旁证：规则集与 crontab 没被动过（升级路径）
    if [ "$MODE" = "upgrade" ]; then
        local rmd5
        rmd5="$(rssh "md5sum '$RULES_FILE' 2>/dev/null | cut -d' ' -f1" || true)"
        check_eq "规则集文件 md5 未变（没碰线上防火墙）" "$RULE_MD5_BEFORE" "$rmd5"
        check_crontab_intact
    fi

    if [ "$FAILED_CHECKS" -gt 0 ]; then
        err "自检 ${FAILED_CHECKS} 项不通过："
        local f
        for f in "${CHECK_FAILURES[@]}"; do
            err "    - $f"
        done
        return 1
    fi
    ok "自检全部通过"
}

# 监听条数 → yes/no。一个端口在 netstat 里可能有 IPv4 + IPv6 两行，
# 所以判的是「至少一行」，不是「恰好一行」。
count_to_yes() {
    case "${1:-0}" in
        ''|*[!0-9]*) echo no ;;
        *) if [ "$1" -ge 1 ]; then echo yes; else echo no; fi ;;
    esac
}

# ── crontab 完整性自检 ─────────────────────────────────────────────────
#
# 为什么不再判「条数未变」
# ----------------------
# 这条不变式的**本意**是：部署不许抹掉用户原有的 cron 条目
# （P0-10 事故：crontab 被整体覆盖，acme 续期和证书续期双双消失）。
#
# 但「条数未变」这个判据太粗：面板**启动时**会自己装 cron
# （IPv6 自动更新、证书续期、访问日志封顶），而部署本来就要重启面板
# ⇒ crontab 合法地多了一条 ⇒ 被判成「部署动了 crontab」⇒ 自动回滚。
#
# 2026-11-19 实测踩到：访问日志封顶的 cron 一装上，部署自检立刻判红并回滚，
# 而部署本身一点问题都没有。更糟的是回滚只还原代码、不还原 crontab
# ⇒ 设备留在混合状态：代码是旧的，cron 条目和封顶脚本却是新的。
#
# 现在改成三条更准的判据
# ----------------------
#   ① 原有条目一条都没丢、也没被改（逐行精确比对）—— 这才是不变式的本意
#   ② 同一条目没有被多装一遍
#   ③ 新增的条目只允许指向面板自己管的脚本目录，且那个脚本必须可执行
check_crontab_intact() {
    local after lost grew added bad ln cpath nb na
    # 基线读不到就别判 —— 否则会把「部署前就没读到」误判成「部署后多了条目」
    if [ -z "$CRON_BEFORE" ]; then
        warn "crontab 基线为空（部署前读不到），跳过 crontab 完整性检查"
        return 0
    fi
    after="$(rssh 'crontab -l 2>/dev/null' || true)"

    # ① 原有条目一条都不能少
    lost=""
    while IFS= read -r ln; do
        [ -n "$ln" ] || continue
        printf '%s\n' "$after" | grep -Fxq -- "$ln" || lost="${lost}${ln}"$'\n'
    done <<< "$CRON_BEFORE"
    if [ -z "$lost" ]; then
        ok "crontab 原有条目一条都没丢"
    else
        err "crontab 原有条目丢了："
        printf '%s' "$lost" | sed 's/^/       /'
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("crontab 原有条目丢了")
    fi

    # ② 任何条目都不许被多装一遍
    #
    # 遍历的是**部署后**的列表，不是部署前的 ——
    # 重复装的往往是**新增**的那条（面板把自己那行写了两遍），
    # 只盯着部署前的条目就看不见它了。
    grew=""
    while IFS= read -r ln; do
        [ -n "$ln" ] || continue
        nb="$(printf '%s\n' "$CRON_BEFORE" | grep -Fxc -- "$ln" || true)"
        na="$(printf '%s\n' "$after" | grep -Fxc -- "$ln" || true)"
        if [ "${na:-0}" -gt 1 ] && [ "${na:-0}" -gt "${nb:-0}" ]; then
            grew="${grew}${ln}"$'\n'
        fi
    done <<< "$after"
    if [ -z "$grew" ]; then
        ok "crontab 没有条目被重复安装"
    else
        err "crontab 有条目被重复安装："
        printf '%s' "$grew" | sed 's/^/       /'
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("crontab 有条目被重复安装")
    fi

    # ③ 新增条目只允许指向面板自己管的脚本目录，且脚本必须可执行
    added=""
    while IFS= read -r ln; do
        [ -n "$ln" ] || continue
        printf '%s\n' "$CRON_BEFORE" | grep -Fxq -- "$ln" && continue
        added="${added}${ln}"$'\n'
    done <<< "$after"
    bad=""
    while IFS= read -r ln; do
        [ -n "$ln" ] || continue
        cpath="$(printf '%s\n' "$ln" | awk '{print $NF}')"
        case "$cpath" in
            /opt/nftables-web/*) ;;
            *) bad="${bad}${ln}（路径不在 /opt/nftables-web/ 下）"$'\n'; continue ;;
        esac
        rssh "test -x '$cpath'" >/dev/null 2>&1 || bad="${bad}${ln}（脚本不可执行）"$'\n'
    done <<< "$added"
    if [ -n "$bad" ]; then
        err "crontab 出现了来路不明的条目："
        printf '%s' "$bad" | sed 's/^/       /'
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("crontab 出现了来路不明的条目")
    elif [ -n "$added" ]; then
        ok "crontab 新增的条目都是面板自己装的脚本："
        printf '%s' "$added" | sed 's/^/       /'
    else
        ok "crontab 没有新增条目"
    fi
}

# 比较「实际值」与「期望值」，不一致就记进失败清单
check_eq() {
    local desc="$1" expect="$2" got="$3"
    if [ "$got" = "$expect" ]; then
        ok "$desc"
    else
        err "$desc —— 期望 ${expect}，实际 ${got:-无}"
        FAILED_CHECKS=$((FAILED_CHECKS + 1))
        CHECK_FAILURES+=("$desc（期望 ${expect}，实际 ${got:-无}）")
    fi
}

# ── 收尾 ─────────────────────────────────────────────────────────────
phase_summary() {
    echo
    say "部署完成"
    local panel_addr
    panel_addr="$REMOTE_LAN_ADDR"
    if [ -z "$panel_addr" ]; then
        panel_addr="$(rssh "netstat -tln 2>/dev/null | awk '/:${PANEL_PORT} /{print \$4}' | head -1 | sed 's/:${PANEL_PORT}$//'" || true)"
    fi
    echo "  面板:    https://${panel_addr:-<设备LAN地址>}:${PANEL_PORT}"
    echo "  网关:    https://${HOST}:${GW_PORT_CFG:-$GW_PORT}"
    echo "  版本:    v$LOCAL_VERSION"
    if [ -n "$BACKUP_DIR" ]; then
        echo "  备份:    $BACKUP_DIR"
        echo "  回滚:    ssh ${SSH_USER}@${HOST} 'sh $BACKUP_DIR/restore.sh'"
    fi
    if [ "$MODE" = "fresh" ]; then
        echo
        echo "  全新安装还需一步：首次打开面板会要求设置管理员密码"
        echo "    https://${panel_addr:-<设备LAN地址>}:${PANEL_PORT}"
        echo "  公网入口（8443）默认是关的，需要在面板里启用并配置反代规则。"
    elif [ "$APPLY" = 0 ]; then
        echo
        echo "  注意：本次**只换了代码**，线上规则集和 nginx 配置没动。"
        echo "        规则集/网关配置是面板运行时生成的 —— 要让改动生效，"
        echo "        在面板里点「应用」，或下次部署时加 --apply。"
    fi
    echo
}

# 备份轮转：只留最近 N 份
# $1 = 保留几份（0 = 不删）
prune_backups_keep() {
    local keep="$1"
    [ "$keep" -gt 0 ] || return 0
    rssh "ls -1dt '$BACKUP_ROOT'/*/ 2>/dev/null | tail -n +$((keep + 1)) | while read d; do rm -rf \"\$d\"; done" || true
}

prune_backups() {
    [ "$MODE" = "upgrade" ] || return 0
    [ "$KEEP_BACKUPS" -gt 0 ] || return 0
    [ -n "$BACKUP_DIR" ] || return 0
    prune_backups_keep "$KEEP_BACKUPS"
    step "备份轮转：保留最近 $KEEP_BACKUPS 份"
}

# ── 交互确认 ─────────────────────────────────────────────────────────
confirm() {
    [ "$ASSUME_YES" = 1 ] && return 0
    [ -t 0 ] || return 0
    printf '  %s [y/N] ' "$1"
    local a
    read -r a || return 1
    case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# ── 失败回滚 ─────────────────────────────────────────────────────────
do_rollback() {
    [ "$ROLLBACK_DONE" = 1 ] && return 0
    ROLLBACK_DONE=1
    if [ -z "$BACKUP_DIR" ] || [ "$DRY_RUN" = 1 ]; then
        warn "没有可回滚的备份（失败发生在备份之前，设备未被改动）"
        return 0
    fi
    err "正在回滚：$BACKUP_DIR/restore.sh"
    if rssh "sh '$BACKUP_DIR/restore.sh'" >/dev/null 2>&1; then
        ok "已回滚到部署前状态"
    else
        err "自动回滚失败！请手工执行：ssh ${SSH_USER}@${HOST} 'sh $BACKUP_DIR/restore.sh'"
    fi
}

on_exit() {
    local rc=$?
    if [ "$rc" -ne 0 ] && [ "$ROLLBACK_DONE" = 0 ] && [ -n "$BACKUP_DIR" ] && [ "$MODE" = "upgrade" ]; then
        do_rollback
    fi
    exit "$rc"
}

# ── 主流程 ───────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    precheck_local
    phase_connect
    phase_detect_mode
    phase_backup
    phase_transfer
    phase_permissions
    phase_precheck
    # ⚠ 顺序要紧：脚本要先重新生成，再重启面板 ——
    #   重启后如果用户立刻点「保存配置」，面板会拿新模板生成一份，
    #   而 regen 已经先生成好了 ⇒ 两边一致，不会互相覆盖。
    phase_regen_ddns
    phase_restart
    if [ "$APPLY" = 1 ]; then
        phase_apply
    fi
    phase_verify
    phase_summary
    prune_backups
    trap - EXIT
    exit 0
}

trap on_exit EXIT
main "$@"
