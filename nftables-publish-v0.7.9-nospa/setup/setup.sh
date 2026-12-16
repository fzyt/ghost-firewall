#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# nftables-web-v2 一键安装脚本
# 兼容 OpenWrt 21.02+ / 23.05+
# 项目: https://github.com/username/nftables-web-v2
#

set -e

# ============================================================
# 变量定义
# ============================================================
VERSION="unknown"
# 真实版本从**同级的 VERSION 文件**读（setup/ 的上一级就是仓库根）。
# 写死的后果是「装的是 v0.8.8 的代码，屏幕上写的是 v0.7.9.1」——
# 比不显示版本更糟，因为它看起来是对的。
# 兜底用 "unknown" 而不是某个具体版本号：宁可说"不知道"，
# 也不要报一个**看起来对但其实过期**的版本。
_VERSION_FILE="$(dirname "$0")/../VERSION"
if [ -f "$_VERSION_FILE" ]; then
    _v="$(tr -d ' \t\n\r' < "$_VERSION_FILE" 2>/dev/null)"
    [ -n "$_v" ] && VERSION="$_v"
else
    echo "警告: 找不到 VERSION 文件（$_VERSION_FILE），版本号显示为 unknown" >&2
fi
PROJECT_NAME="nftables-web-v2"
INSTALL_DIR="/opt/nftables-web-v2"
CONFIG_DIR="/etc/nftables"
CONFIG_FILE="${CONFIG_DIR}/nftables-web-config.json"
NFTABLES_CONF="/etc/nftables.conf"
INITD_SCRIPT="/etc/init.d/nftables-web"
# 认证服务的 init 脚本（单独一个变量：既是安装目标，也是"服务阶段已完成"的判据之一）
AUTH_INITD_SCRIPT="/etc/init.d/nftables-web-auth"
# LuCI 的两个开关点。25.x 的 LuCI 由 uhttpd 提供，老版本由 nginx 提供 ——
# 两个都要认（见 stage_luci_done 的注释）。
UHTTPd_CONF="/etc/config/uhttpd"
NGINX_UCI_CONF="/etc/config/nginx"
LOG_FILE="/var/log/nftables-web-setup.log"
# 接口名钉定的四个产物（钉名脚本 + 映射表生成器 + init 兜底 + 映射表）。
# 作用：按 MAC 把网卡钉成固定名字，治「重启后 ethN 对应的物理口会漂」。
# 详见 setup/iface-pin.sh 的注释与 stage_iface_pin_done。
IFACE_PIN_SCRIPT="${INSTALL_DIR}/setup/iface-pin.sh"
IFACE_PIN_MAPGEN="${INSTALL_DIR}/setup/iface-pin-map.sh"
IFACE_PIN_INITD="/etc/init.d/nftables-iface-pin"
IFACE_PIN_MAP="/etc/nftables/iface-pin.json"
GITHUB_REPO="fzyt/ghost-firewall"
ACME_EMAIL="admin@example.com"

# ACME CA 的目录地址。写进 ~/.acme.sh/account.conf 的 DEFAULT_ACME_SERVER。
#
# ⚠️ 为什么必须显式指定（2026-10-31 在 .232 / .230 实测）：
#   acme.sh v3.1.3 硬编码 `DEFAULT_CA=$CA_ZEROSSL`（源码第 37 行），
#   而 ZeroSSL **强制要求账户绑邮箱**，没有邮箱就抛
#   "Please update your account with an email address first." 然后退出。
#   后端调的是 `acme.sh --issue ...`（不带 --server）⇒ 必然走 ZeroSSL ⇒
#   面板点「申请证书」**必然失败**，跟插件、跟阿里云凭据都无关。
#
#   Let's Encrypt：不要邮箱、无 EAB、签发快。
ACME_CA_URL="https://acme-v02.api.letsencrypt.org/directory"
ARG_FORCE=0

# ------------------------------------------------------------
# 断点续装：阶段状态
# ------------------------------------------------------------
#
# 目标（用户要求，2026-10-31）：
#   「保证用户能一个命令完成安装；走到哪一步报错了，就提示可以重新执行
#     sh 安装程序继续重试；之前完成的检测到就直接跳过」
#
# STATE_FILE 只是一份**流水账**（给人看的：上次跑到哪、什么时间），
# 真正的"是否已完成"判据是每个阶段自己的 check 函数 —— 它看的是**产物**
# （文件在不在、内容对不对），不是"上次跑过没跑过"的标记。
# 这么分的原因：状态文件可能被删、被清、被手工改，而产物不会说谎；
# 反过来光看状态文件的话，清掉状态文件就会把一台装好的机器重新装一遍。
STATE_DIR="/var/lib/nftables-web"
STATE_FILE="${STATE_DIR}/setup.state"

# CURRENT_STAGE：当前正在执行的阶段名。失败提示里要告诉用户"卡在哪一步"。
CURRENT_STAGE="启动"
# INSTALL_COMPLETED：全部阶段都过了才置 1。EXIT trap 用它判断"该不该给重试指引"。
INSTALL_COMPLETED=0
# RETRY_HINT_SHOWN：重试指引只打一次（die 和 EXIT trap 都可能想打）。
RETRY_HINT_SHOWN=0

# 面板端口。服务阶段的"已完成"判据要靠它（文件在 ≠ 服务活着）。
PANEL_PORT=5443

# 自动检测包管理器
detect_pkg_manager() {
    if command -v opkg >/dev/null 2>&1; then
        PKG_MANAGER="opkg"
    elif command -v apk >/dev/null 2>&1; then
        PKG_MANAGER="apk"
    else
        die "未找到包管理器（opkg 或 apk）"
    fi
}

# 单包安装的最大尝试次数（弱网下 apk 单次失败很常见）
PKG_RETRY=${PKG_RETRY:-3}

# ------------------------------------------------------------
# apk 单包安装（带重试 + 索引自愈）
# ------------------------------------------------------------
#
# 为什么必须重试（2026-10-30 在 .232 全新机上实测）：
#   弱网下 apk 把**索引文件**（packages.adb）拉到一半断线：
#       WARNING: fetching .../packages.adb: unexpected end of file
#   索引残缺时 apk 会认为包里根本没有这个包：
#       ERROR: unable to select packages:
#         python3-flask (no such package)
#   注意它报的**不是** "network error"，而是 "no such package" ——
#   一个纯网络问题被伪装成了"这个包不存在"，旧版这里只 warn 一次就跳过，
#   于是这个包**永远**装不上，面板最后起不来，而报错指向完全不相干的地方。
#
#   修法：失败后先 `apk update` 把残缺的索引重下一遍，再重试。
#   （只重试不加 update 是不够的 —— 坏的索引还在，照样 no such package。）
pkg_install_apk() {
    local pkg="$1" attempt=1
    while [ "$attempt" -le "$PKG_RETRY" ]; do
        # --no-cache：apk 的下载缓存在 /var/cache/apk，那是在 **overlay** 上
        # （不是 tmpfs）。不清理的话下载的包会再存一份 —— OpenWrt 的
        # overlay 常常只有 80~90MB，一份 50MB 的缓存直接把它撑满。
        #
        # ⚠️ --timeout（2026-11-04 修的三个 apk 缺陷之一）：
        #   apk-tools 3.x 的全局选项，语义是「连接**没有进展**就超时」
        #   （--timeout TIME  Timeout network connections if no progress is made）。
        #   原来这里是**裸调 apk add**，没有任何超时保护 ⇒ 卡住就是死等：
        #   .238 全新部署实测「4 分钟零字节」，apk update 有 run_with_timeout
        #   而 install 没有 —— 同类问题只修了一半。
        #   两层保险：apk 自己的 --timeout（连接无进展即中止，不会留下锁）
        #   + 外层 run_with_timeout（万一 apk 自己卡死，兜底把它收掉）。
        #   ⚠️ apk 2.x（老 OpenWrt）没有这个选项，写死会直接报 unknown option
        #   ⇒ 先探测再拼参数。
        local apk_opts="--no-cache"
        apk_supports_timeout && apk_opts="${apk_opts} --timeout ${APK_NET_TIMEOUT}"
        if run_with_timeout "${APK_INSTALL_TIMEOUT:-600}" apk add ${apk_opts} "$pkg"; then
            return 0
        fi
        attempt=$((attempt + 1))
        if [ "$attempt" -le "$PKG_RETRY" ]; then
            warn "  安装 ${pkg} 失败（第 ${attempt} 次尝试），刷新索引后重试..."
            # 重下索引：上一次的失败很可能把 .adb 拉残了。
            # ⚠️ 这一步会带上超时和国内镜像切换 —— 原来的裸 `apk update`
            #   在坏源上要卡 4 分钟，重试 3 次 = 白等 12 分钟还必然失败。
            apk_update_with_failover || true
            # ⚠️ 索引刷新成功**不代表**当前源的包体下得到。
            #   实测有镜像「索引全、包体缺」（nginx-full / wget-ssl /
            #   python3-pip / acme-acmesh 在 ustc 上都是 404），
            #   而那种源 `apk update` 是**成功**的 ⇒ 只靠上面的 failover
            #   永远不会换源 ⇒ 同一个包反复失败，最后报一个
            #   "file format is invalid or inconsistent"
            #   （镜像问题被伪装成包格式问题，排查方向全偏）。
            #   ⇒ 失败后**强制轮换**到下一个镜像。
            apk_rotate_mirror || true
            sleep $((attempt * 2))
        fi
    done

    # ---- 兜底：换一条下载路径，手工下包再本地安装 ----
    #
    # 为什么需要（2026-10-30/31 在 .156 / .142 / .230 连续三台复现）：
    #   `apk add` 下载大包时会中途断流 ⇒ apk 校验哈希对不上，
    #   同一个事务里的其它包（openssl-util / socat / ca-certificates）
    #   会被一起带崩。
    #
    #   ⚠️ 原来这里写的是「而 `apk fetch` 用的是 apk **自带**的下载器
    #   （不走外部 wget），实测同一个包（nginx-full 446421 字节）下载得
    #   干干净净 ⇒ 换下载器就绕开了故障点」—— **这条在 25.12 上不成立**
    #   （实测细节见 apk_install_via_local_file 上方的说明）：apk-tools 3.0.5
    #   下载索引和包体**都会外调外部下载器**，换命令并不换下载路径。
    #   ⇒ 兜底真正的价值是「拿到一个可以单独校验、单独重试的文件」。
    if apk_install_via_local_file "$pkg"; then
        ok "  ✅ ${pkg} 已通过「下载到本地再安装」的方式装上"
        return 0
    fi

    warn "安装失败: ${pkg}（已重试 $PKG_RETRY 次 + 本地文件兜底）"
    return 1
}

# 兜底安装：apk fetch 下到本地，再 apk add 本地文件。
#
# ⚠️ 关于 --allow-untrusted：
#   apk 对**独立的 .apk 文件**用的是另一套签名信任链 —— 实测直接装本地文件
#   会报 "UNTRUSTED signature"（设备的 /etc/apk/keys 里只有
#   openwrt-25.12.pem，仓库索引里的签名并不进本地信任库）。
#   正常路径（apk add <包名>，从仓库装）仍然**完整校验签名**，
#   这里只在正常路径已经失败之后才用，且包的来源就是当前配置的镜像。
#
# ⚠️ 2026-11-04 更正一条**与事实不符**的注释（三个 apk 缺陷之一）：
#   原来这里写着「apk fetch 用的是 apk 自带的下载器（不走外部 wget），
#   实测同一个包下载得干干净净」—— **在 25.12 上不成立**：
#   apk-tools 3.0.5 下载**索引和包体都会外调外部下载器**。
#   ⇒ 这条兜底路径在 25.12 上**并不比正常路径更可靠**，
#     它真正的价值是「拿到一个可以单独校验、单独重试的文件」。
#   ⇒ 所以下面加了 apk_file_looks_valid 校验：镜像缺包体时下载器拿到的是
#     一张 HTML 错误页，直接装会报 "file format is invalid or inconsistent"。
#
# ⚠️ 2026-11-05 在 .232 真机把上面这段的细节又校准了一次（.232 = OpenWrt 25.12.5）：
#   · apk 外调下载器时用的参数是 **uclient-fetch 风格**的
#     `-q -T 60 <url> -O -`（实测 ps 里抓到的调用）。
#   · 这套参数 **GNU wget（wget-ssl）和 busybox uclient-fetch 都接受** ——
#     实测 .232 上 /usr/bin/wget 指向 /usr/libexec/wget-ssl（GNU Wget 1.25.0），
#     不是 uclient-fetch 软链；原来注释里那句「/usr/bin/wget 是 uclient-fetch
#     软链」是设备相关的描述，换台机器就不成立。
#   · apk 自己的 HTTP 栈（链接的是 libmbedcrypto）负责 https，
#     外调下载器这条路径失败时它会兜底。
apk_install_via_local_file() {
    local pkg="$1"
    local work="/tmp/apk-local.$$"
    mkdir -p "$work" 2>/dev/null || return 1

    local fetch_opts=""
    apk_supports_timeout && fetch_opts="--timeout ${APK_NET_TIMEOUT}"
    if ! ( cd "$work" && apk fetch ${fetch_opts} "$pkg" >/dev/null 2>&1 ); then
        rm -rf "$work"
        return 1
    fi

    local f
    f="$(ls "$work"/*.apk 2>/dev/null | head -1)"
    if [ -z "$f" ]; then
        rm -rf "$work"
        return 1
    fi

    # ⚠️ 2026-11-04：下载到的可能**根本不是包**。
    #   镜像的索引里有这个名字、但包体 404 ⇒ 下载器拿到一张 HTML 错误页。
    #   直接装的话 apk 报 "file format is invalid or inconsistent" ——
    #   一个镜像问题被伪装成「包格式不对」，排查方向完全被带偏。
    #   （.232 真机实测的错误原文；不是 "ADB integrity error" —— 那是
    #    「包体被截断」时 apk 自己的哈希校验报的话，两者别混。）
    if ! apk_file_looks_valid "$f"; then
        warn "  下载到的不是有效的 apk 包（当前镜像缺包体：$(basename "$f")，$(wc -c < "$f" 2>/dev/null | tr -d ' ') 字节）"
        rm -rf "$work"
        return 1
    fi

    if apk add --no-cache --allow-untrusted "$f"; then
        rm -rf "$work"
        return 0
    fi
    rm -rf "$work"
    return 1
}

pkg_install_opkg() {
    local pkg="$1" attempt=1
    while [ "$attempt" -le "$PKG_RETRY" ]; do
        if opkg install "$pkg"; then
            return 0
        fi
        attempt=$((attempt + 1))
        if [ "$attempt" -le "$PKG_RETRY" ]; then
            warn "  安装 ${pkg} 失败（第 ${attempt} 次尝试），重试中..."
            opkg update >/dev/null 2>&1 || true
            sleep $((attempt * 2))
        fi
    done
    warn "安装失败: ${pkg}（已重试 $PKG_RETRY 次）"
    return 1
}

pkg_install() {
    for pkg in "$@"; do
        case "$PKG_MANAGER" in
            opkg)
                if opkg list-installed | grep -q "^${pkg} "; then
                    info "已安装: ${pkg}"; continue
                fi
                info "安装: ${pkg}"
                pkg_install_opkg "$pkg" || true
                ;;
            apk)
                if apk info -e "$pkg" >/dev/null 2>&1; then
                    info "已安装: ${pkg}"; continue
                fi
                info "安装: ${pkg}"
                pkg_install_apk "$pkg" || true
                ;;
        esac
    done
}

# ============================================================
# 下载器自愈（OpenWrt 25.x 的鸡生蛋问题）
# ============================================================
#
# 现象（2026-10-20 在 .245 实测）：
#   `apk add nginx-full ... wget-ssl` 同一个事务里，wget-ssl 的 postinst
#   把 /usr/bin/wget 换成 SSL 版，而它依赖 libssl.so.3（libopenssl3 包）。
#   libopenssl3 恰恰要靠 wget 下载 —— apk 用 wget 下到一半，wget 已经坏了：
#       ERROR: wget: exited with error 127
#       ERROR: unable to select packages: libopenssl3 (no such package)
#   结果不是"少装一个包"，是**apk 的下载器自己被装坏了**，之后什么都下不来。
#   nginx-full / wget-ssl / openssl-util / python3-openssl 全部依赖 libopenssl3。
#
# 解法：curl 在 OpenWrt 上链的是 **mbedTLS 而不是 OpenSSL**，不依赖 libssl.so.3
# ⇒ 拿 curl 顶替 wget 把 libopenssl3 拉下来，wget-ssl 随即恢复正常。
#
# 为什么必须自愈而不是让用户手动处理：这一步失败时报的是
# "unable to select packages"，完全看不出真正的原因是"下载器自己坏了"，
# 用户只会反复重试安装，而重试永远失败。
#
# ⚠️ 判据必须是「输出特征」，**不能**拿 `wget --version` 的退出码当判据
#   （2026-10-20 在 .147 全新机上踩过这个坑）：
#   OpenWrt 25.x 原装的 /usr/bin/wget 是指向 /bin/uclient-fetch 的软链，
#   而 uclient-fetch **不支持 --version**：
#       $ wget --version
#       wget: unrecognized option: version        （退出码 1）
#   拿退出码当判据 ⇒ 把**好用的**下载器误判成坏掉 ⇒ 装上一堆依赖 curl 的
#   shim，可全新机上 curl 还没装 ⇒ 整个安装全盘失败。
#
#   真坏掉（wget-ssl 缺 libssl.so.3）的特征是**动态链接失败**：
#       /usr/libexec/wget-ssl: Error relocating ...: symbol not found: ...
#   两种输出特征完全不同，不会混淆。
#
downloader_healthy() {
    # 压根没有 wget = 坏
    if ! command -v wget >/dev/null 2>&1; then
        return 1
    fi
    local out
    out="$(wget --version 2>&1 || true)"
    # 动态链接失败 / 共享库缺失 —— wget-ssl 缺 libssl.so.3 的典型特征
    if echo "$out" | grep -qE "Error relocating|symbol not found|error while loading shared libraries"; then
        return 1
    fi
    return 0
}

repair_downloader() {
    # 只在 apk 上有这个问题（opkg 的 wget 依赖关系不同）
    [ "$PKG_MANAGER" = "apk" ] || return 0

    # 下载器能用就不动它
    if downloader_healthy; then
        return 0
    fi

    warn "wget 不可用（多半是缺 libssl.so.3 —— libopenssl3 要靠 wget 下，wget-ssl 却依赖它）"
    if [ -x /usr/bin/curl ]; then
        info "临时用 curl 顶替 wget（curl 链的是 mbedTLS，不依赖 libssl.so.3）"
    elif [ -x /bin/uclient-fetch ]; then
        info "临时用 uclient-fetch 顶替 wget（curl 还没装，先用 busybox 自带的）"
    else
        die "wget 不可用，且既没有 curl 也没有 /bin/uclient-fetch —— 无法继续下载依赖"
    fi

    local shim=/usr/bin/wget
    if [ -e "$shim" ]; then
        mv "$shim" "${shim}.broken" 2>/dev/null || true
    fi
    cat > "$shim" <<'SHIM'
#!/bin/sh
# wget -> curl / uclient-fetch 兼容 shim（临时用，见 setup.sh 的 repair_downloader 注释）
URL=""; OUT="-"; TMO=600; NOCHECK=0
while [ $# -gt 0 ]; do
  case "$1" in
    -q|--quiet|--no-verbose) shift ;;
    --no-check-certificate) NOCHECK=1; shift ;;
    -T) TMO="$2"; shift 2 ;;
    --timeout=*) TMO="${1#--timeout=}"; shift ;;
    --tries=*|--tries) shift ;;
    -O) OUT="$2"; shift 2 ;;
    --output-document=*) OUT="${1#--output-document=}"; shift ;;
    -U|--user-agent) shift 2 ;;
    -*) shift ;;
    *) URL="$1"; shift ;;
  esac
done
[ -z "$URL" ] && exit 1
# apk 给的 -T 60 对慢速出口不够（实测 2.3MB/60s 就超时），放大并加断点续传
[ "$TMO" -lt 600 ] 2>/dev/null && TMO=600
# 没有 CA 证书库的时候没法校验，只能放弃校验
[ -d /etc/ssl/certs ] || NOCHECK=1
[ -n "$(ls -A /etc/ssl/certs 2>/dev/null)" ] || NOCHECK=1

# 后端优先级：curl → /bin/uclient-fetch
# ⚠️ 运行时才判断，不能写死在安装时 —— 全新机上装 curl 之前 shim 就得能用。
if [ -x /usr/bin/curl ]; then
  # ⚠️ 必须带 -f（--fail）：curl 默认对 HTTP 404 **也返回 exit 0**，
  # 而 apk 只看退出码 —— 不加 -f 的话，apk 会把一个 146 字节的
  # "404 Not Found" 错误页当成 .apk 装上去，报错信息完全对不上真正原因。
  CK=""; [ "$NOCHECK" = "1" ] && CK="-k"
  if [ "$OUT" = "-" ]; then
    exec /usr/bin/curl -fsSL $CK --max-time "$TMO" --retry 8 --retry-delay 3 --retry-all-errors "$URL"
  else
    exec /usr/bin/curl -fsSL $CK --max-time "$TMO" --retry 8 --retry-delay 3 --retry-all-errors -C - -o "$OUT" "$URL"
  fi
elif [ -x /bin/uclient-fetch ]; then
  # uclient-fetch 没有 --fail / --retry，但 HTTP 错误码它自己会返回非 0。
  # ⚠️ 它不支持 `-O -`（会把 "-" 当成文件名），走 stdout 时干脆不传 -O。
  UC=""; [ "$NOCHECK" = "1" ] && UC="--no-check-certificate"
  if [ "$OUT" = "-" ]; then
    exec /bin/uclient-fetch -q -T "$TMO" $UC "$URL"
  else
    exec /bin/uclient-fetch -q -T "$TMO" $UC --continue -O "$OUT" "$URL"
  fi
else
  echo "wget shim: 找不到 curl，也没有 /bin/uclient-fetch" >&2
  exit 127
fi
SHIM
    chmod +x "$shim" 2>/dev/null || true
}

# 装完（且 libopenssl3 已就位）之后把 wget 换回原版
restore_downloader() {
    [ "$PKG_MANAGER" = "apk" ] || return 0
    # ⚠️ 要检查 **wget-ssl 本体**能不能跑，不能检查 `wget --version` ——
    # 那时 /usr/bin/wget 已经是我们装的 shim，它当然能跑，
    # 用它当判据会把「还没修好」误判成「修好了」。
    local ssl_bin=""
    for cand in /usr/libexec/wget-ssl /usr/libexec/wget; do
        if [ -x "$cand" ]; then ssl_bin="$cand"; break; fi
    done
    if [ -n "$ssl_bin" ] && "$ssl_bin" --version >/dev/null 2>&1; then
        # 让 /usr/bin/wget 指向 wget-ssl —— apk 的 postinst 本来就是这么干的，
        # 但如果中途被我们的 shim 顶掉了，这里补回来。
        if [ -L /usr/bin/wget ] && [ "$(readlink /usr/bin/wget)" = "$ssl_bin" ]; then
            ok "✅ wget 已是 wget-ssl"
        else
            mv -f /usr/bin/wget /usr/bin/wget.shim 2>/dev/null || true
            ln -sf "$ssl_bin" /usr/bin/wget 2>/dev/null || true
            ok "✅ wget 已指向 wget-ssl"
        fi
        # ⚠️ 旧的原件（.broken）**不回填** —— 回填会把「apk 刚装好的 SSL wget」
        # 换回旧的 uclient-fetch 软链，等于把 https 支持又拆了。
        # 留个 .orig 备份就行。
        if [ -e /usr/bin/wget.broken ]; then
            mv -f /usr/bin/wget.broken /usr/bin/wget.broken.orig 2>/dev/null || true
        fi
    else
        info "wget-ssl 仍不可用，保留兼容 shim（不影响安装，但 wget 的 https 依赖它）"
    fi
}

# ============================================================
# nginx 能力自检（v0.8.0 网关的硬前置）
# ============================================================
# 认证网关的每个公网请求都要经 auth_request 转发给认证服务核对 token。
# 缺这个模块不是「降级」，是网关必然 500 —— 所以这里不做 warn+skip，
# 直接 die：让装完的人立刻知道，而不是部署完才发现网关不通。
check_nginx_modules() {
    if ! command -v nginx >/dev/null 2>&1; then
        die "nginx 未安装成功 —— 网关无法工作，请检查网络后重试"
    fi

    # ⚠️ 先分清「nginx 跑不起来」和「nginx 起来了但缺模块」——
    # 这两种的修法完全不同，报错混在一起会把人带沟里。
    #
    # 跑不起来的最常见原因：缺 libssl.so.3（libopenssl3 包）。
    # 那台机器上 nginx -V 一行 configure 参数都不输出，只有一串
    # "Error relocating /usr/sbin/nginx: symbol not found" ——
    # 肉眼看过去跟"没装 auth_request"一模一样。
    if ! nginx -V >/dev/null 2>&1; then
        local why
        why="$(nginx -V 2>&1 | head -1)"
        if echo "$why" | grep -q "libssl.so.3\|libcrypto.so.3"; then
            die "nginx 缺少 libssl.so.3 / libcrypto.so.3（libopenssl3 包）
     多半是 apk 装 wget-ssl 时把自己的依赖 libopenssl3 顶掉了 ——
     wget-ssl 的 postinst 替换了 /usr/bin/wget，而 apk 正是用 wget 下载包的。
     修法见 README「OpenWrt 25.x 已知问题」一节。
     原始报错: ${why}"
        fi
        die "nginx 无法执行（${why}）—— 请先修好 nginx 再重试"
    fi

    if ! nginx -V 2>&1 | grep -q "http_auth_request_module"; then
        die "当前 nginx 缺少 auth_request 模块（多半装的是 nginx-ssl），而 v0.8.0 认证网关强依赖它。请安装 nginx-full：opkg install nginx-full"
    fi

    if ! nginx -V 2>&1 | grep -q "http_realip_module"; then
        # 缺 realip 不致命（只影响日志里客户端 IP 的还原），不阻断安装
        warn "nginx 缺少 realip 模块，网关访问日志里的客户端 IP 可能显示为代理地址"
    fi

    ok "✅ nginx 模块自检通过（auth_request 就绪）"
}

# ============================================================
# 带超时的命令执行（OpenWrt 上没有 timeout 命令）
# ============================================================
#
# 为什么需要（2026-10-31 在 .230 实测）：
#   OpenWrt 官方源 downloads.openwrt.org 在这个网络里会**卡死** ——
#   `apk update` 跑了 4 分钟还没结束。而 setup.sh 原本是裸调 `apk update`，
#   ⇒ 装机的第一件事就挂住，用户既看不到进度也拿不到错误，只能干等；
#   就算等下来，失败后只有一句 warn，然后每个包再撞一次同样的墙。
#
# busybox ash 没有 timeout，但有 /proc —— 用「后台跑 + 轮询 /proc/<pid>」
# 实现超时，超时就把那一个进程 kill -9 掉。
#
# ⚠️ 判存活用 `[ -d /proc/$pid ]` 而不是 `kill -0 $pid`：
#   busybox 的 kill 不支持 `-0`（"test if process exists"）这个语义，
#   传 -0 会被当成信号名报错，"还活着吗"这个问题就问错了。
run_with_timeout() {
    local limit="$1"; shift
    "$@" &
    local pid=$!
    local waited=0
    local rc=0
    while [ -d "/proc/$pid" ]; do
        if [ "$waited" -ge "$limit" ]; then
            warn "命令超时（${limit}s），已终止: $*"
            kill -9 "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || rc=$?
            return 124
        fi
        sleep 1
        waited=$((waited + 1))
    done
    wait "$pid" 2>/dev/null || rc=$?
    return $rc
}

# ------------------------------------------------------------
# apk 源（镜像）切换
# ------------------------------------------------------------
#
# 为什么需要（2026-10-30/31 在 .156 / .142 / .230 连续三台复现）：
#   OpenWrt 官方源在国内网络**大文件会截断**：
#       WARNING: fetching .../packages.adb: unexpected end of file
#   小文件（108KB）能下 ⇒ 手工单测会误判成"源没问题"，
#   而 apk update / apk add 走的正是大文件路径。
#   切到国内镜像后实测：apk update 3 秒完成，可见包数 7654 → 11252。
#
# 切换方式：换主机，**并把路径前缀 /releases/ 改成 /openwrt/releases/**：
#   官方   https://downloads.openwrt.org/releases/25.12.5/...
#   镜像   https://mirrors.ustc.edu.cn/openwrt/releases/25.12.5/...
# 国内镜像的 OpenWrt 仓库挂在 /openwrt/ 下面（不带 s），和官方源差一层。
#
# ⚠️ 2026-11-15 在 .120（OpenWrt 25.12.5）实测踩到：原实现只换 host、
#   路径原样保留，于是切过去的 URL 变成
#       https://mirrors.ustc.edu.cn/releases/25.12.5/...
#   三个国内镜像上**全是 404**（实测 curl 三个 host × 两种前缀都验过）：
#       404  https://mirrors.ustc.edu.cn/releases/25.12.5/packages/x86_64/base/packages.adb
#       200  https://mirrors.ustc.edu.cn/openwrt/releases/25.12.5/packages/x86_64/base/packages.adb
#   ⇒ 切镜像这个「救急」动作反而把能用的官方源弄坏了（apk update 报
#   "unexpected end of file"，因为 404 的响应体不是索引文件）。
#   症状和「官方源被截断」一模一样，但根因完全不同 —— 排查时极易误判。
#
# 顺序按实测速度排：中科大（.230 上 apk update 3 秒）→ 南大（.232 设备自带）
# → 清华。官方源留作最后手段（它在本网络会卡死，不该排在前面）。
APK_MIRROR_CANDIDATES="mirrors.ustc.edu.cn mirror.nju.edu.cn mirrors.tuna.tsinghua.edu.cn"

# apk 的仓库清单文件在哪。OpenWrt 25.x 是 /etc/apk/repositories.d/distfeeds.list，
# 老版本是 /etc/apk/repositories —— 两个都认。
apk_repo_file() {
    local c
    for c in /etc/apk/repositories.d/distfeeds.list /etc/apk/repositories; do
        if [ -f "$c" ]; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

# 把仓库清单里的主机换成 $1。失败返回 1（保持原状）。
switch_apk_mirror() {
    local host="$1"
    local repo
    repo="$(apk_repo_file)" || return 1
    # 原始配置只备份一次：反复切换时不要把 .orig 覆盖成中间态。
    if [ ! -f "${repo}.orig" ]; then
        cp "$repo" "${repo}.orig" 2>/dev/null || true
    fi
    local tmp="${repo}.nftweb.tmp"
    # 一条 sed 搞定：换主机 + 把路径前缀统一成 /openwrt/releases/。
    #
    # ⚠️ 为什么不能只换主机：国内镜像的 OpenWrt 仓库挂在 /openwrt/ 下面，
    #   官方源是 /releases/ 直挂（见上面注释里的实测）。
    # ⚠️ 为什么 \(openwrt/\)\? 是可选的：apk_update_with_failover 会依次试
    #   多个镜像，每次都调本函数，第二次调用时文件里**已经带 openwrt/ 了**。
    #   可选组让「已带」和「没带」两种输入都收敛到同一个结果
    #   （实测连切三次：ustc → nju → tuna，路径形态始终是 openwrt/releases/）。
    # ⚠️ 分隔符用 # 而不是 / —— 主机名里没有 #，但 URL 路径里全是 /。
    # ⚠️ 用 \{0,1\} 而不是 \?：busybox sed 对 \? 的支持随版本不同，
    #   \{0,1\} 是 BRE 里到处都支持的那种写法。
    sed "s#^\(https\{0,1\}://\)[^/]*/\(openwrt/\)\?releases/#\1${host}/openwrt/releases/#" \
        "$repo" > "$tmp" 2>/dev/null || return 1
    if [ ! -s "$tmp" ] || ! grep -q "${host}" "$tmp" 2>/dev/null; then
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$repo" || { rm -f "$tmp"; return 1; }
    return 0
}

# apk 的网络超时（秒）。apk-tools 3.x 的全局选项，语义是
# 「连接**没有进展**就超时」（--timeout TIME  Timeout network connections
# if no progress is made）——正好治「4 分钟零字节」那种卡死。
# ⚠️ apk 2.x 没有这个选项 ⇒ 用之前先 apk_supports_timeout 探测。
APK_NET_TIMEOUT="${APK_NET_TIMEOUT:-30}"

# 这个 apk 支持 --timeout 吗？（apk-tools 3.x 支持，2.x 不支持）
# 探测一次就缓存结果 —— 每次装包都跑一次 `apk add --help` 太浪费。
APK_HAS_TIMEOUT=""
apk_supports_timeout() {
    if [ -z "$APK_HAS_TIMEOUT" ]; then
        if apk add --help 2>&1 | grep -q -- '--timeout'; then
            APK_HAS_TIMEOUT=1
        else
            APK_HAS_TIMEOUT=0
        fi
    fi
    [ "$APK_HAS_TIMEOUT" = "1" ]
}

# 判断下载到的文件是不是**真的 apk 包**。
#
# 为什么需要（2026-11-04 在 .238 全新部署时踩到）：
#   某个镜像的**索引里有这个包名，包体却是 404** ⇒ 下载器把一张 HTML
#   错误页存成了 .apk。直接 apk add 会报：
#       file format is invalid or inconsistent
#   —— 一个「镜像缺包体」的网络问题，被伪装成了「包格式不对」，
#   排查方向整个偏掉（人会去查 apk、去找包体）。
#
# ⚠️ 2026-11-05 在 .232（OpenWrt 25.12.5 / apk-tools 3.0.5）真机实测，
#    修正了原实现里**两条写错了的判据**（错的那版见 CHANGELOG v0.19.3）：
#
#   ① 包头不是 gzip 魔数！
#      apk-tools 3.x 的包是 **ADB v3** 格式，头 3 字节是 "ADB"（41 44 42），
#      完整 4 字节是 "ADBd"；连索引文件 APKINDEX.*.tar.gz 也是 ADB 格式
#      （文件名带 .tar.gz，内容根本不是 gzip，实测 gzip -t 直接报 invalid magic）。
#      ⇒ 原来判 "1f8b"（gzip）**在 25.12 上永远为假**，合法包全被当成无效
#        ⇒ 兜底安装路径等于死代码（本地测试跑在有 od 的开发机上，发现不了）。
#      apk-tools 2.x（OpenWrt 24.10）的包才是 tar.gz（1f8b）⇒ 两种都得认。
#
#   ② 读字节**不能用 od**！
#      OpenWrt 25.12.5 上**根本没有 od**（busybox 也不带这个 applet），
#      实测 `od -An -tx1` 直接报 "od: not found" ⇒ 魔数读出来是空串
#      ⇒ 判定恒为假 ⇒ 同上，兜底路径在真机上等于死代码。
#      busybox 自带 hexdump（实测 /usr/bin/hexdump -> busybox），用它；
#      再不行就用 shell 内建 read -n 读定长字节（busybox ash 实测支持）。
#
# 体积下限 64 字节顺带挡掉「0 字节 / 几十字节」的半截文件。
# ⚠️ 「下载中断的半截包」不在本函数的职责内 —— 那种文件头是合法的，
#   由 apk 自己的哈希校验兜住（报错是 apk 自己的措辞，测得 "Connection aborted"）。
apk_file_looks_valid() {
    local f="$1"
    [ -s "$f" ] || return 1
    local sz
    sz="$(wc -c < "$f" 2>/dev/null | tr -d ' ')"
    [ -n "$sz" ] && [ "$sz" -ge 64 ] || return 1
    apk_file_has_apk_magic "$f"
}

# 文件头是不是 apk 包的魔数？
#
# ⚠️ 三层降级是**必需的**，不是防御性过度：
#   od      —— 开发机 / 部分 Linux 有；**OpenWrt 上没有**
#   hexdump —— busybox applet，OpenWrt 一定有（实测 /usr/bin/hexdump -> busybox）
#   read -n —— shell 内建，最后兜底，不依赖任何外部命令
#   实测（.232, OpenWrt 25.12.5）：od 缺失、hexdump 可用、read -n 可用。
apk_file_has_apk_magic() {
    local f="$1" magic="" b=""
    # ① od（开发机 / 部分 Linux 有）
    if command -v od >/dev/null 2>&1; then
        magic="$(od -An -tx1 -N3 "$f" 2>/dev/null | tr -d ' \n')"
        if [ -n "$magic" ]; then
            case "$magic" in
                414442*|1f8b*) return 0 ;;
            esac
            return 1
        fi
    fi
    # ② hexdump（busybox applet，OpenWrt 一定有）
    if command -v hexdump >/dev/null 2>&1; then
        magic="$(hexdump -v -n 3 -e '1/1 "%02x"' "$f" 2>/dev/null | tr -d ' \n')"
        if [ -n "$magic" ]; then
            case "$magic" in
                414442*|1f8b*) return 0 ;;
            esac
            return 1
        fi
    fi
    # ③ 最后兜底：shell 内建读定长字节，直接和魔数**原始字节**比
    #    （busybox ash 实测 read -n 能读二进制字节）
    b=""
    IFS= read -r -n 3 b < "$f" 2>/dev/null
    [ "$b" = "ADB" ] && return 0
    b=""
    IFS= read -r -n 2 b < "$f" 2>/dev/null
    [ "$b" = "$(printf '\037\213')" ] && return 0
    return 1
}

# 强制轮换到**下一个**镜像（不跟当前的重复）。
#
# 为什么需要（三个 apk 缺陷之二）：
#   实测有镜像「索引全、包体缺」——`apk update` 在这种源上是**成功**的，
#   所以只靠 apk_update_with_failover 永远不会换源 ⇒ 同一个包反复失败，
#   最后报一个毫无线索的 "file format is invalid or inconsistent"
#   （.232 真机实测：拿一张 HTML 错误页当 .apk 装，报的就是这句）。
#   ⇒ 装包失败时，除了刷索引，还要**主动换一个源**再试。
apk_rotate_mirror() {
    local repo cur host
    repo="$(apk_repo_file)" || return 1
    # 当前源的主机名（仓库清单里第一行的 ://host/）
    cur="$(sed -n 's#.*://\([^/]*\)/.*#\1#p' "$repo" 2>/dev/null | head -1)"
    for host in ${APK_MIRROR_CANDIDATES}; do
        [ "$host" = "$cur" ] && continue
        if switch_apk_mirror "$host"; then
            info "已轮换 apk 源 → ${host}（当前源的包体可能缺失）"
            # 换源后要把索引也拉一遍（索引与包体必须来自同一个源）
            apk_update_once "${APK_UPDATE_TIMEOUT:-180}" || true
            return 0
        fi
    done
    return 1
}

# 跑一次 apk update 并判断**结果**，不是只看退出码。
#
# ⚠️ apk update 遇到被截断的索引时**可能仍然返回 0**（只打一条 WARNING）——
#   这就是"手工测小文件能下、正式跑却失败"的根源。
#   所以必须扫输出里的错误特征：
#       WARNING: fetching .../packages.adb: unexpected end of file
apk_update_once() {
    local timeout="$1"
    local out="/tmp/apk-update.$$.log"
    local rc=0
    run_with_timeout "$timeout" apk update > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        if [ "$rc" -eq 124 ]; then
            warn "apk update 超时（${timeout}s）"
        else
            warn "apk update 失败（退出码 ${rc}）"
        fi
        tail -3 "$out" 2>/dev/null | while IFS= read -r line; do warn "  ${line}"; done
        rm -f "$out"
        return 1
    fi
    local bad
    bad="$(grep -E "unexpected end of file|ERROR:" "$out" 2>/dev/null | head -1)"
    rm -f "$out"
    if [ -n "$bad" ]; then
        warn "apk update 报错: ${bad}"
        return 1
    fi
    return 0
}

# 更新索引：当前源 → 依次试国内镜像。
#
# 失败时把仓库配置**还原**成原始状态：不能把设备留在一个我们随手挑的、
# 用户从没选过的源上（那会让后面"换个源就好了"的排查彻底失去参照系）。
apk_update_with_failover() {
    local timeout="${APK_UPDATE_TIMEOUT:-180}"
    local host repo
    # 仓库清单路径要先拿到：后面打印备份位置、失败还原都要用。
    repo="$(apk_repo_file)" || repo=""

    if apk_update_once "$timeout"; then
        ok "✅ apk 索引就绪"
        return 0
    fi

    warn "当前 apk 源不可用或超时，尝试切换国内镜像..."
    for host in ${APK_MIRROR_CANDIDATES}; do
        if switch_apk_mirror "$host"; then
            info "已切换 apk 源 → ${host}（原始配置备份在 ${repo}.orig）"
            if apk_update_once "$timeout"; then
                ok "✅ apk 索引就绪（镜像 ${host}）"
                return 0
            fi
        fi
    done

    if [ -n "$repo" ] && [ -f "${repo}.orig" ]; then
        cp "${repo}.orig" "$repo" 2>/dev/null || true
        warn "已还原原始 apk 源配置"
    fi
    return 1
}

pkg_update() {
    case "$PKG_MANAGER" in
        opkg)
            run_with_timeout "${OPKG_UPDATE_TIMEOUT:-180}" opkg update
            ;;
        apk)
            apk_update_with_failover
            ;;
    esac
}

# ------------------------------------------------------------
# 释放 apk 的**包体**缓存（保留索引）
# ------------------------------------------------------------
#
# apk 下载的 .apk 包体缓存在 /var/cache/apk/ —— 那是在 **overlay** 上
# （不是 tmpfs）。OpenWrt 常见的 80~90MB overlay，几 MB 就能把盘撑满，
# 撑满之后 apk 装不动、日志写不进去、设备表现为一堆莫名其妙的失败。
#
# ⚠️ 只删 *.apk（包体），**保留 APKINDEX.*.tar.gz（索引）**：
#   索引删了的话，后面每个包都要重下一遍全量索引（15 个包 = 15 次全量下载）。
#   索引在国产网络是最容易被截断的那一坨，留着它反而能省掉重复踩坑。
free_package_cache() {
    [ "$PKG_MANAGER" = "apk" ] || return 0
    local n
    n="$(ls /var/cache/apk/*.apk 2>/dev/null | wc -l)"
    if [ "${n:-0}" -gt 0 ]; then
        rm -f /var/cache/apk/*.apk 2>/dev/null || true
        info "已清理 apk 包缓存（${n} 个 .apk），索引保留（避免重复下载被截断的索引）"
    fi
}

# 参数解析
ARG_VERSION=""
ARG_LOCAL=""
SKIP_NGINX=0

# ============================================================
# 颜色输出
# ============================================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log() {
    local level="$1"; shift
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    # ⚠️ tee 失败不能把整个安装带崩。
    #   日志写不进去（磁盘满 / 目录不存在）本身是"记录问题"，
    #   不是"安装失败的原因" —— 吞掉它，脚本才能继续跑到真正的失败点。
    echo -e "${ts} [${level}] $*" | tee -a "$LOG_FILE" || true
}

info()  { log "INFO " "$*"; }
warn()  { log "WARN " "${YELLOW}$*${NC}"; }
error() { log "ERROR" "${RED}$*${NC}"; }
ok()    { log "OK   " "${GREEN}$*${NC}"; }

# sha256 摘要（安装包完整性校验用）
# 优先 sha256sum，缺了退回 openssl dgst ——
#   openssl-util 是本安装器的硬依赖（见依赖安装段），coreutils 未必装了。
#   两条路径都只取摘要本身，输出统一成 64 位小写 hex。
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    fi
}

# ------------------------------------------------------------
# 失败时的「重跑即可续装」指引
# ------------------------------------------------------------
#
# 为什么每次失败都要打这段（用户要求，2026-10-31）：
#   旧版失败就是一句 "安装中止，请检查上方日志。" —— 用户看到的是
#   一个**没有出口**的现场：不知道跑到哪了，不知道重跑会不会把已经
#   装好的东西弄坏，只能从头再来，或者干脆放弃。
#
#   这段话要回答三个问题：
#     1. 卡在哪一步？（CURRENT_STAGE）
#     2. 重跑安全吗？（已完成的阶段会自动跳过）
#     3. 重跑用什么命令？（原样给出，包括 --local 这种不能丢的参数）
print_retry_hint() {
    if [ "$RETRY_HINT_SHOWN" -eq 1 ]; then
        return 0
    fi
    RETRY_HINT_SHOWN=1
    local cmd="sh $(basename "$0")"
    if [ -n "$ARG_LOCAL" ]; then
        cmd="${cmd} --local ${ARG_LOCAL}"
    fi
    echo ""
    echo -e "${RED}════════════════════════════════════════════════${NC}"
    echo -e "${RED}  ❌ 安装未完成 —— 停在【${CURRENT_STAGE}】阶段${NC}"
    echo -e "${RED}════════════════════════════════════════════════${NC}"
    echo "  已完成的阶段会自动跳过，重新执行下面这条命令即可从断点继续："
    echo -e "    ${BLUE}${cmd}${NC}"
    echo "  失败详情见日志: ${LOG_FILE}"
    echo "  （加 --force 可强制重做所有阶段）"
}

die() {
    error "$@"
    error "安装中止。"
    print_retry_hint
    exit 1
}

# ------------------------------------------------------------
# EXIT 兜底
# ------------------------------------------------------------
#
# die() 会自己打指引，但脚本还有**不是 die 的失败路径**：
#   set -e 撞上任何一条没兜住的命令、某个函数返回非 0、
#   被 Ctrl-C / SSH 断连打断……
# 这些路径如果不处理，用户看到的就是一行 bash 的报错，完全不知道
# "重跑一下" 就能续上。EXIT trap 把这个口补上。
#
# ⚠️ busybox ash 支持 EXIT trap（实测 ash -c "trap ... EXIT" 正常触发）。
#   陷阱执行时 $? 是脚本的退出码，必须在 trap 里第一时间取出来。
on_exit() {
    local rc="$1"
    if [ "$rc" -ne 0 ] && [ "$INSTALL_COMPLETED" -eq 0 ] && [ "$RETRY_HINT_SHOWN" -eq 0 ]; then
        error "安装意外中断（退出码 ${rc}）。"
        print_retry_hint
    fi
    # 自举临时目录：只删本脚本建的 /tmp/nftweb-bootstrap.*。
    # 注意：自举那一步是 exec 换进程，外层的 EXIT trap 不会触发 ——
    #   靠这个环境变量把清理责任交给内层脚本的 on_exit。
    if [ -n "${_NFTWEB_BOOTSTRAP_TMP:-}" ]; then
        case "$_NFTWEB_BOOTSTRAP_TMP" in
            /tmp/nftweb-bootstrap.*) rm -rf "$_NFTWEB_BOOTSTRAP_TMP" ;;
        esac
    fi
}
trap 'on_exit $?' EXIT

# ============================================================
# 阶段化执行（断点续装）
# ============================================================
#
# 每个阶段配一个 check 函数，返回 0 表示「这一步的产物已经在位」。
# 判据是**产物本身**，不是"上次跑过"的标记 —— 所以：
#   · 中途被打断 → 重跑时前面的阶段被跳过，从断点接着走
#   · 手工删了某个文件 → 那一阶段会自动重做
#   · 换了新版本 → 版本比对不过 → 部署阶段自动重做
mark_stage() {
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    printf '%s\t%s\n' "$1" "$(date '+%Y-%m-%d %H:%M:%S')" >> "$STATE_FILE" 2>/dev/null || true
}

run_stage() {
    local name="$1" check_fn="$2" act_fn="$3"
    CURRENT_STAGE="$name"
    # --force 时不跳过任何阶段（用户明确要求重做时用）。
    if [ "$ARG_FORCE" -eq 0 ] && "$check_fn" >/dev/null 2>&1; then
        info "⏭ 【${name}】已完成 —— 跳过"
        mark_stage "${name}: skipped"
        return 0
    fi
    info "---------- 【${name}】开始 ----------"
    # ⚠️ 这里**不能**写成 `if ! "$act_fn"; then ...`。
    #   set -e 在 if 的条件里是失效的 ⇒ act_fn 内部某条命令失败也不会中止，
    #   函数会接着往下跑，把"装到一半"的现场当成装好了。
    #   直接调用，让 set -e 正常工作：失败即中止，EXIT trap 给重试指引。
    "$act_fn"
    mark_stage "${name}: done"
    ok "✅ 【${name}】完成"
}

# ------------------------------------------------------------
# 各阶段的「已完成」判据
# ------------------------------------------------------------

# 依赖：python/flask/requests/blinker 能 import + nginx 带 auth_request。
stage_deps_done() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c "import flask, requests, blinker" >/dev/null 2>&1 || return 1
    command -v nginx >/dev/null 2>&1 || return 1
    nginx -V 2>&1 | grep -q "http_auth_request_module" || return 1
    return 0
}

# acme.sh：主脚本 + 6 个 DNS 插件 + 固定好的 CA。
stage_acme_done() {
    local home="${HOME}/.acme.sh"
    [ -f "$home/acme.sh" ] || return 1
    local p
    for p in ${ACME_DNSAPI_PLUGINS}; do
        [ -s "$home/dnsapi/$p.sh" ] || return 1
    done
    # 没有 DEFAULT_ACME_SERVER ⇒ 后端调 acme.sh --issue 会走 ZeroSSL，
    # 而 ZeroSSL 强制要邮箱 ⇒ 面板点「申请证书」必然失败（见 install_acme 的注释）。
    grep -q "DEFAULT_ACME_SERVER" "$home/account.conf" 2>/dev/null || return 1
    return 0
}

# nginx：本脚本管理的站点配置在位。
stage_nginx_done() {
    local f="/etc/nginx/conf.d/nftables-web.conf"
    [ -f "$f" ] || return 1
    grep -q "Managed by nftables-web-v2 setup.sh" "$f" 2>/dev/null || return 1
    return 0
}

# 项目文件：代码在位，且版本与本次要装的一致。
stage_deploy_done() {
    [ -f "$INSTALL_DIR/backend/app.py" ] || return 1
    [ -f "$INSTALL_DIR/frontend/index.html" ] || return 1
    # ⚠️ VERSION 文件**不存在**时也要判成"没装"。
    #   老版 setup.sh 装出来的目录里根本没有这个文件 —— 版本未知，
    #   可能比本次要装的旧得多。判成"已完成"就等于"新代码永远装不上"，
    #   重跑一百遍也还是旧代码（这正是"重装成假成功"的典型形态）。
    [ -f "${INSTALL_DIR}/VERSION" ] || return 1
    # 版本比对：装了旧版代码就重装（否则"重跑一遍"会把新版本悄悄跳过）。
    local v
    v="$(tr -d ' \t\n\r' < "${INSTALL_DIR}/VERSION" 2>/dev/null)"
    [ -n "$v" ] || return 1
    [ "$v" = "$VERSION" ] || return 1

    # ⚠️ 光看版本号**不够** —— 还要看**这次要装的源**是不是已经装上去了。
    #
    #   版本号相同、内容不同的情况真实存在：改了代码但没 bump VERSION
    #   （补丁版忘了改版本号 / 同一 tag 重新出了个包）。
    #   这时只看版本号 ⇒ "要装的东西还没装"会被判成"已完成" ⇒
    #   setup.sh 跳过部署 ⇒ 设备上跑的还是旧代码，而用户以为装好了。
    #
    #   比对**整棵代码树**（源里有的每一个文件，逐个比 md5）：
    #   · 只比一个代表文件是不够的 —— 2026-10-31 在 .232 实测：
    #     一次测试把 frontend/index.html 覆盖成了测试文件，
    #     而 backend/app.py 没变 ⇒ 只比 app.py 的判据完全没发现，
    #     "已完成"照报 ⇒ 面板前端坏着，而安装器说装好了。
    #   · 只比"源里有的文件"：安装目录里可能多出运行时产物
    #     （__pycache__/*.pyc），那些不算进来，否则永远判成"没装"。
    if [ -n "$ARG_LOCAL" ]; then
        local src_root
        src_root="$(locate_project_root "$ARG_LOCAL")" || return 1
        deploy_tree_matches "$src_root" "$INSTALL_DIR" || return 1
    fi
    return 0
}

# 按**给定的文件清单**算一棵树的 md5 汇总。
# 用相对路径（清单里就是相对路径）⇒ 两边输出天然可比。
tree_sum() {
    local root="$1" list="$2" f
    (
        cd "$root" 2>/dev/null || exit 1
        printf '%s\n' "$list" | while IFS= read -r f; do
            if [ -f "$f" ]; then
                md5sum "$f"
            fi
        done | md5sum 2>/dev/null | cut -d" " -f1
    )
}

# 源树与安装目录在"源里有的那些文件"上是否完全一致。
#
# 返回 0 = 一致（已装好）；非 0 = 不一致（要重装）。
# ⚠️ md5sum 不可用时 sum 为空 ⇒ 判成"不一致" ⇒ 走重装。
#    这是安全的方向：多拷一次，总比留着旧代码强。
deploy_tree_matches() {
    local src="$1" dst="$2"
    [ -d "$src/backend" ] || return 1
    [ -d "$src/frontend" ] || return 1
    [ -d "$dst/backend" ] || return 1
    [ -d "$dst/frontend" ] || return 1

    local list
    list="$(cd "$src" 2>/dev/null && find backend frontend -type f \
                ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '*.pyo' \
                2>/dev/null | LC_ALL=C sort)"
    [ -n "$list" ] || return 1

    local src_sum dst_sum
    src_sum="$(tree_sum "$src" "$list")"
    dst_sum="$(tree_sum "$dst" "$list")"
    [ -n "$src_sum" ] || return 1
    [ "$src_sum" = "$dst_sum" ] || return 1
    return 0
}

# 配置：文件在位**且是合法 JSON**。
#
# ⚠️ 必须验 JSON 合法性：配置被截断时面板会静默回退到默认配置
#   （trusted_ip4 变成 192.168.100.2 之类），接口照样返回 success，
#   现场看不出任何异常 —— 只看"文件存在"会把一台配错了的机器判成装好了。
stage_config_done() {
    [ -f "$CONFIG_FILE" ] || return 1
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$CONFIG_FILE" >/dev/null 2>&1 || return 1
    return 0
}

# ubus：守护进程活着（init.d 服务依赖它）。
stage_ubus_done() {
    ubus list >/dev/null 2>&1
}

# 服务：init 脚本在位**且面板端口在监听**。
#
# ⚠️ 「文件在」不等于「服务活着」：init 脚本拷到位但服务起不来
#   （依赖缺失、配置语法错、端口被占）时，文件检查会误判成已完成，
#   重跑时就把起不来的服务跳过去了 —— 正是"重跑也修不好"的经典成因。
stage_service_done() {
    [ -f "$INITD_SCRIPT" ] || return 1
    [ -f "$AUTH_INITD_SCRIPT" ] || return 1
    if netstat -lnt 2>/dev/null | grep -q ":${PANEL_PORT} "; then
        return 0
    fi
    return 1
}

# nftables 引导规则：配置文件在位且是本脚本生成的。
stage_nftables_done() {
    [ -f "$NFTABLES_CONF" ] || return 1
    grep -q "nftables-web-v2 引导配置" "$NFTABLES_CONF" 2>/dev/null || return 1
    return 0
}

# 接口名钉定：钉名脚本 + 映射表生成器 + init 兜底脚本 + 映射表都在位。
#
# 为什么需要（2026-11-15 在 .232 实测）：
#   Linux 给网卡编号（eth0/eth1/...）的规则是**按驱动上报设备的顺序**，
#   不是按 PCI 槽位，也不是按 MAC。.232 上第三张 vNIC 是开机 5.9 天后
#   才被内核 enable 的（dmesg: "virtio-pci 0000:06:14.0: enabling device"），
#   于是它拿到 eth2 ⇒ 下次开机的编号顺序可能变。
#   而 /etc/config/network 里绑的是**名字**（list ports 'eth0'），
#   名字一漂，配置就指向了错误的物理口。
#
# 判据要求四样都在位：钉名脚本、映射表生成器、init 兜底、映射表。
stage_iface_pin_done() {
    [ -f "$IFACE_PIN_SCRIPT" ] || return 1
    [ -f "$IFACE_PIN_MAPGEN" ] || return 1
    [ -f "$IFACE_PIN_INITD" ] || return 1
    [ -f "$IFACE_PIN_MAP" ] || return 1
    return 0
}

# LuCI：80/443 已经关掉（两种形态都认）。
#
# OpenWrt 24.10+ / 25.12 的 LuCI 由 **uhttpd** 提供（不是 nginx），
# 开关点是 /etc/config/uhttpd 里的 enabled。老版本由 nginx 提供，
# 开关点是 /etc/config/nginx 里的 _lan / _redirect2ssl 两个 section。
stage_luci_done() {
    if [ -f "$UHTTPd_CONF" ] && grep -q "/cgi-bin/luci" "$UHTTPd_CONF" 2>/dev/null; then
        grep -q "option enabled '0'" "$UHTTPd_CONF" 2>/dev/null || return 1
        if netstat -lnt 2>/dev/null | grep -qE ":80[[:space:]]|:443[[:space:]]"; then
            return 1
        fi
        return 0
    fi
    if [ -f "$NGINX_UCI_CONF" ]; then
        if grep -q "config server '_lan'\|config server '_redirect2ssl'" "$NGINX_UCI_CONF" 2>/dev/null; then
            return 1
        fi
    fi
    return 0
}

# ============================================================
# 探测 LAN 接口的 IPv4 网段 / 广播 / 主机地址
#
# 输出三行 shell 赋值（可直接 eval），探测不到时什么都不输出。
#
# 为什么必须带掩码（2026-10-15 修复，.224 实跑复现）：
# 旧实现是
#     ip -4 addr show "$LAN_IFACE" | grep inet | awk '{print $2}' \
#         | cut -d/ -f1 | sed 's/\.[0-9]*$/.0/'
# 三个缺陷叠在同一个管道里：
#   1. `cut -d/ -f1` 把掩码整个丢掉。192.168.100.224/24 → "192.168.100.0"，
#      写进配置后 _safe_cidr 归一化成 /32 —— 网关里 public=false 的反代
#      只放行 1 个地址，整个 LAN（256 台）都打不开。安装过程不报错。
#   2. 没有 head -1。LAN 接口挂第二个 IPv4（VLAN/多网段）时输出是两行，
#      直接嵌进 JSON 就成 "192.168.100.0\n10.8.0.0" —— **整个 config.json
#      变成非法 JSON**，启动时静默回退 DEFAULT_CONFIG，于是 trusted_ip4 变成
#      192.168.100.2、转发规则指向 192.168.4.226，而接口照样返回 success。
#      这比缺陷 1 严重得多。
#   3. broadcast4 靠 "${lan_subnet4%.*}.255" 拼，只对 /24 成立；
#      掩码补回来之后它还会拼成 "192.168.100.0/24.255" 这种非法值。
#
# 改用 python3 而不是 awk 手算位运算：python3 本来就是硬依赖（后端是 Flask，
# install_deps 会装，本函数由 init_config 在其之后调用），ipaddress 的
# 网络号/广播号语义不需要自己维护。
detect_lan_ipv4() {
    command -v python3 >/dev/null 2>&1 || return 0

    # 用文件传参而不是插值：接口名来自 uci，不可控
    python3 - "$1" <<'PYEOF'
import ipaddress
import subprocess
import sys

iface = sys.argv[1] if len(sys.argv) > 1 else ''
cidr = ''
host = ''

# 1) 从接口地址取「主机地址 + CIDR」。只取第一个 —— 多个 IPv4 绝不能拼进 JSON
#    （旧实现在这里没有 head -1，多地址 LAN 会写出非法 JSON）。
try:
    res = subprocess.run(['ip', '-4', 'addr', 'show', 'dev', iface],
                         capture_output=True, text=True, timeout=5)
    for line in res.stdout.splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] == 'inet':
            host = f[1].split('/', 1)[0]
            cidr = f[1]
            break
except (OSError, subprocess.SubprocessError):
    pass

# 2) 拿不到地址时，回落到内核 route 表里已经算好的「网络地址 + 掩码」。
#    单独用 route 是有意义的：某些环境 addr 拿不到但 route 在。
try:
    if not cidr:
        res = subprocess.run(
            ['ip', '-4', 'route', 'show', 'dev', iface,
             'proto', 'kernel', 'scope', 'link'],
            capture_output=True, text=True, timeout=5)
        for line in res.stdout.splitlines():
            f = line.split()
            if f and '/' in f[0] and f[0][0].isdigit():
                cidr = f[0]
                break
except (OSError, subprocess.SubprocessError):
    pass

if not cidr:
    sys.exit(0)

try:
    net = ipaddress.ip_network(cidr, strict=False)
except ValueError:
    sys.exit(0)
if net.version != 4:
    sys.exit(0)

print('lan_subnet4=%s' % net)
print('lan_broadcast4=%s' % net.broadcast_address)
if host:
    print('lan_host4=%s' % host)
PYEOF
}

# 从网段算出广播地址。只在探测不到接口地址时兜底 —— 掩码不一定是 /24，
# 拼 "${x%.*}.255" 在 /23、/8 上都是错的。
detect_lan_broadcast4() {
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$1" <<'PYEOF'
import ipaddress
import sys

try:
    net = ipaddress.ip_network(sys.argv[1] if len(sys.argv) > 1 else '',
                               strict=False)
except ValueError:
    sys.exit(0)
if net.version != 4:
    sys.exit(0)
print(net.broadcast_address)
PYEOF
}

# 从网段算出常用网关地址（网络地址 + 1）。只在探测不到主机地址时兜底。
detect_lan_ipv4_gateway() {
    command -v python3 >/dev/null 2>&1 || return 0
    python3 - "$1" <<'PYEOF'
import ipaddress
import sys

try:
    net = ipaddress.ip_network(sys.argv[1] if len(sys.argv) > 1 else '',
                               strict=False)
except ValueError:
    sys.exit(0)
if net.version != 4 or net.num_addresses < 2:
    sys.exit(0)
print(net.network_address + 1)
PYEOF
}

# ============================================================
# WAN 接口 4 级确定性判定（与 backend/wan_detect.py 口径一致）
# ============================================================
# 1) UCI wan.proto=pppoe 或 /sys/class/net/pppoe-wan 存在 → pppoe-wan
# 2) UCI wan.proto 非 pppoe 且 device/ifname 合法且非 LAN/虚拟口 → 该接口
# 3) /proc/net/route 默认路由出口，排除 LAN/桥成员/虚拟口 → 该接口
# 4) /sys/class/net 排除 lo/LAN 桥/桥成员/虚拟口，carrier=1 优先、
#    其次 operstate=up、再按字典序取第一个；全无返回空串。
_wan_iface_is_virtual() {
    case "$1" in
        ''|lo) return 0 ;;
    esac
    case "$1" in
        wg*|docker*|veth*|virbr*|tun*|tap*|sit*|gre*|ip6tnl*|ip6gre*|erspan*|ifb*|teql*|br-*|tailscale*|zt*|utun*|dummy*|miireg*) return 0 ;;
    esac
    return 1
}

_wan_iface_is_excluded() {
    local _name="$1" _lan="$2" _members="$3"
    if _wan_iface_is_virtual "$_name"; then return 0; fi
    if [ "$_name" = "$_lan" ]; then return 0; fi
    case " $_members " in
        *" $_name "*) return 0 ;;
    esac
    return 1
}

_wan_iface_is_preferred_wan() {
    case "$1" in
        wan) return 0 ;;
        wan*)
            case "${1#wan}" in
                ''|*[!0-9]*) return 1 ;;
                *) return 0 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

_wan_iface_is_dsa_master() {
    local sys_net="$1" name="$2" _e _peer
    for _e in "$sys_net/$name"/upper_*; do
        if [ -e "$_e" ] || [ -L "$_e" ]; then return 0; fi
    done
    for _peer in "$sys_net"/*; do
        [ -d "$_peer" ] || continue
        if [ "${_peer##*/}" = "$name" ]; then continue; fi
        if [ -e "$_peer/lower_$name" ] || [ -L "$_peer/lower_$name" ]; then
            return 0
        fi
    done
    if [ "$name" = "eth0" ]; then
        for _peer in "$sys_net"/*; do
            [ -d "$_peer" ] || continue
            case "${_peer##*/}" in
                wan|lan[0-9]*|wan[0-9]*) return 0 ;;
            esac
        done
    fi
    return 1
}

# 从 UCI 文本解析 wan 段与 LAN 桥成员口，输出 key=value 行。
_uci_detect_wan_fields() {
    local net_conf="$1" lan_iface="$2"
    if [ ! -r "$net_conf" ]; then
        return 0
    fi
    awk -v lan="$lan_iface" -v q="'" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function unq(s,   f, l) {
        s = trim(s)
        if (length(s) >= 2) {
            f = substr(s, 1, 1); l = substr(s, length(s), 1)
            if ((f == "\"" || f == q) && f == l) {
                s = substr(s, 2, length(s) - 2)
            }
        }
        return s
    }
    /^[ \t]*config[ \t]+/ {
        if (sect == "device" && dev_name == lan && dev_ports != "") {
            print "lan_ports=" dev_ports
        }
        line = trim($0)
        if (line ~ /^config[ \t]+interface[ \t]+/) {
            sect = "interface"
            tmp = line; sub(/^config[ \t]+interface[ \t]+/, "", tmp)
            split(tmp, a, /[ \t]+/)
            sec_name = unq(a[1])
        } else if (line ~ /^config[ \t]+device([ \t]+|$)/) {
            sect = "device"; sec_name = ""
        } else {
            sect = "other"; sec_name = ""
        }
        dev_name = ""; dev_ports = ""
        next
    }
    {
        line = trim($0)
        if (line == "" || substr(line, 1, 1) == "#") next
        if (line !~ /^(option|list)[ \t]+/) next
        kind = line; sub(/[ \t].*$/, "", kind)
        rest = line; sub(/^(option|list)[ \t]+/, "", rest)
        key = rest; sub(/[ \t].*$/, "", key)
        val = rest; sub(/^[^ \t]+[ \t]*/, "", val)
        if (sect == "interface" && sec_name == "wan" && kind == "option") {
            if (key == "proto") print "wan_proto=" unq(val)
            else if (key == "device") print "wan_device=" unq(val)
            else if (key == "ifname") print "wan_ifname=" unq(val)
        } else if (sect == "device") {
            if (kind == "option" && key == "name") dev_name = unq(val)
            else if (key == "ports") {
                t = val; gsub(/"/, "", t); gsub(q, "", t)
                n = split(t, arr, /[ \t]+/)
                for (i = 1; i <= n; i++)
                    if (arr[i] != "") dev_ports = dev_ports (dev_ports == "" ? "" : " ") arr[i]
            }
        }
    }
    END {
        if (sect == "device" && dev_name == lan && dev_ports != "")
            print "lan_ports=" dev_ports
    }
    ' "$net_conf" 2>/dev/null || true
}

detect_wan_iface() {
    local lan_iface="${1:-br-lan}"
    local sys_net="${SYS_NET_DIR:-/sys/class/net}"
    local proc_route="${PROC_ROUTE_FILE:-/proc/net/route}"
    local net_conf="${NETWORK_CONF_FILE:-/etc/config/network}"
    local wan_proto='' wan_device='' wan_ifname='' lan_ports=''
    local _k _v _uci_out _m _p members='' _iface _dest _rest
    local best='' best_rank=9 _name _carrier _oper _rank

    _uci_out="$(_uci_detect_wan_fields "$net_conf" "$lan_iface")"
    while IFS='=' read -r _k _v; do
        case "$_k" in
            wan_proto) wan_proto="$_v" ;;
            wan_device) wan_device="$_v" ;;
            wan_ifname) wan_ifname="$_v" ;;
            lan_ports) if [ -n "$_v" ]; then lan_ports="$_v"; fi ;;
        esac
    done <<EOF
${_uci_out}
EOF

    if [ -d "$sys_net/$lan_iface/brif" ]; then
        for _m in "$sys_net/$lan_iface/brif"/*; do
            if [ -e "$_m" ] || [ -L "$_m" ]; then
                _m="${_m##*/}"
                case " $members " in
                    *" $_m "*) ;;
                    *) members="$members $_m" ;;
                esac
            fi
        done
    fi
    if [ -n "$lan_ports" ]; then
        for _p in $lan_ports; do
            case " $members " in
                *" $_p "*) ;;
                *) members="$members $_p" ;;
            esac
        done
    fi
    members="$(printf '%s\n' "$members" | tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort -u | tr '\n' ' ' 2>/dev/null || true)"

    # 优先级 1：PPPoE 显式开启
    if [ "$wan_proto" = "pppoe" ] || [ -e "$sys_net/pppoe-wan" ] || [ -L "$sys_net/pppoe-wan" ]; then
        printf '%s\n' "pppoe-wan"
        return 0
    fi

    # 优先级 2：UCI 显式非 PPPoE WAN
    if [ -n "$wan_proto" ] && [ "$wan_proto" != "pppoe" ]; then
        local wan_dev="$wan_device"
        if [ -z "$wan_dev" ]; then wan_dev="$wan_ifname"; fi
        if [ -n "$wan_dev" ]; then
            if printf '%s' "$wan_dev" | LC_ALL=C grep -Eq '^[A-Za-z0-9_.-]{1,32}$'; then
                if ! _wan_iface_is_excluded "$wan_dev" "$lan_iface" "$members"; then
                    printf '%s\n' "$wan_dev"
                    return 0
                fi
            fi
        fi
    fi

    # 优先级 3：内核默认路由出口
    if [ -r "$proc_route" ]; then
        while read -r _iface _dest _rest; do
            if [ -n "$_iface" ] && [ "$_dest" = "00000000" ]; then
                if ! _wan_iface_is_excluded "$_iface" "$lan_iface" "$members"; then
                    if ! _wan_iface_is_dsa_master "$sys_net" "$_iface"; then
                        printf '%s\n' "$_iface"
                        return 0
                    fi
                fi
            fi
        done < "$proc_route"
    fi

    # 优先级 4：非 LAN 物理口排除法（carrier=1 > operstate=up > 字典序）
    if [ -d "$sys_net" ]; then
        for _name in $(ls "$sys_net" 2>/dev/null | LC_ALL=C sort); do
            if [ ! -d "$sys_net/$_name" ]; then continue; fi
            if _wan_iface_is_excluded "$_name" "$lan_iface" "$members"; then continue; fi
            if [ -d "$sys_net/$_name/brif" ]; then continue; fi
            if _wan_iface_is_dsa_master "$sys_net" "$_name"; then continue; fi
            _carrier='' _oper=''
            if [ -r "$sys_net/$_name/carrier" ]; then
                _carrier="$(cat "$sys_net/$_name/carrier" 2>/dev/null || true)"
            fi
            if [ -r "$sys_net/$_name/operstate" ]; then
                _oper="$(cat "$sys_net/$_name/operstate" 2>/dev/null || true)"
            fi
            if [ "$_carrier" = "1" ]; then _rank=0
            elif [ "$_oper" = "up" ]; then _rank=1
            else _rank=2; fi
            if ! _wan_iface_is_preferred_wan "$_name"; then _rank=$((_rank + 3)); fi
            if [ "$_rank" -lt "$best_rank" ]; then best="$_name"; best_rank="$_rank"; fi
        done
    fi
    if [ -n "$best" ]; then
        printf '%s\n' "$best"
    fi
    return 0
}

# ============================================================
# 工具函数
# ============================================================
is_interactive() {
    [ -t 0 ]
}

# ============================================================
# 帮助
# ============================================================
show_help() {
    cat <<EOF
nftables-web-v2 一键安装脚本 v${VERSION}

用法: $0 [选项]

选项:
  --version <tag>    安装指定版本（默认: v${VERSION}）
  --local <path>     从本地路径安装（开发用）
  --skip-nginx       跳过 nginx 安装与配置
  --force            强制覆盖已有项目文件
  --help             显示此帮助信息

示例:
  $0                        # 安装最新版本
  $0 --version v0.6.0       # 安装指定版本
  $0 --local ./             # 从本地路径安装
  $0 --skip-nginx           # 跳过 nginx
  $0 --force                # 强制覆盖

日志文件: ${LOG_FILE}
EOF
    exit 0
}

# ============================================================
# 参数解析
# ============================================================
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ -n "$2" ] || { error "--version 需要指定版本号"; show_help; }
                ARG_VERSION="$2"; shift 2 ;;
            --local)
                [ -n "$2" ] || { error "--local 需要指定本地路径"; show_help; }
                ARG_LOCAL="$2";   shift 2 ;;
            --skip-nginx) SKIP_NGINX=1;  shift ;;
            --force)      ARG_FORCE=1;   shift ;;
            --help)       show_help ;;
            *)
                error "未知参数: $1"
                show_help
                ;;
        esac
    done
}

# ============================================================
# 1. 环境检查
# ============================================================
check_env() {
    info "========== 环境检查 =========="

    # root 权限
    [ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行此脚本"

    # OpenWrt 检测
    if [ -f /etc/openwrt_release ]; then
        . /etc/openwrt_release
        ok "检测到 OpenWrt: ${DISTRIB_DESCRIPTION}"
    else
        die "未检测到 OpenWrt 系统（/etc/openwrt_release 不存在）"
    fi

    # 架构
    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64|aarch64|arm*|mips*) ok "架构: ${arch}" ;;
        *) warn "架构 ${arch} 可能不受支持，继续安装..." ;;
    esac

    # 磁盘空间
    local avail
    avail="$(df -k / | awk 'NR==2{print $4}')"
    if [ "$avail" -lt 10240 ] 2>/dev/null; then
        die "磁盘空间不足（可用: $((avail/1024))MB，至少需要 10MB）"
    fi
    ok "磁盘空间: $((avail/1024))MB 可用"

    detect_pkg_manager
    ok "包管理器: ${PKG_MANAGER}"

    ok "✅ 环境检查通过"
}

# ============================================================
# 2. 安装依赖（带重试）
# ============================================================
install_deps() {
    info "========== 安装依赖 =========="

    # 下载器先自愈 —— 见 repair_downloader 的注释。
    # 不先修的话，apk 会在事务中途把 wget 换成坏的那个，之后什么都下不来。
    repair_downloader

    # 先把 apk 的**包体**缓存清掉：那是 overlay 上的空间，
    # 80~90MB 的机器上被几个大包一撑就满了（满了之后 apk 装不动、
    # 日志写不进去，设备表现为一堆莫名其妙的失败）。
    free_package_cache

    pkg_update || warn "包列表更新失败，继续尝试安装..."

    # ⚠️ 顺序有讲究，别随手调换：
    #   1. libopenssl3（apk）必须**先**装 —— 它提供 libssl.so.3，
    #      而 wget-ssl / nginx-full / openssl-util / python3-openssl 都依赖它。
    #      它自己又要靠 wget 下载，所以得在 wget-ssl 之前到位
    #      （否则就是那个鸡生蛋）。
    #   2. wget-ssl 放**最后** —— 它的 postinst 会替换 /usr/bin/wget，
    #      放前面的话后续包的下载就全靠坏掉的 wget 了。
    case "$PKG_MANAGER" in
        apk)  pkg_install libopenssl3 ;;
        opkg) pkg_install libssl libcrypto ;;
    esac

    # ⚠️ libopenssl3 是硬前置：nginx-full / wget-ssl / openssl-util /
    # python3-openssl 全都依赖它提供的 libssl.so.3。装不上就早点死，
    # 不然后面每个包都失败，最后报一堆毫不相干的错。
    #
    # ⚠️ 判存在性**不能**用 `ls a b c` —— ls 只要有**任何一个**路径不存在
    # 就返回非 0，哪怕其余的都在（2026-10-20 在 .147 踩过：
    # libssl.so.3 明明装好了，却因为另外两个候选路径不存在被判成"没装"）。
    if [ "$PKG_MANAGER" = "apk" ]; then
        local ssl_lib=""
        for cand in /usr/lib/libssl.so.3 /lib/libssl.so.3; do
            [ -e "$cand" ] && { ssl_lib="$cand"; break; }
        done
        if [ -z "$ssl_lib" ]; then
            ssl_lib="$(ls /usr/lib/libssl.so.3* /lib/libssl.so.3* 2>/dev/null | head -1)"
        fi
        if [ -z "$ssl_lib" ]; then
            die "libopenssl3 安装失败（找不到 libssl.so.3）——
     nginx-full / wget-ssl / openssl-util 都依赖它。
     常见原因：apk 事务里 wget-ssl 的 postinst 抢先替换了 /usr/bin/wget，
     把 apk 自己的下载器换成了缺 libssl.so.3 的坏版本。
     修法：先单独 'apk add --no-cache libopenssl3'，再重跑 setup.sh"
        fi
        ok "✅ libssl.so.3 就位（$ssl_lib）"
    fi

    # ⚠️ curl 排在 nginx-full **前面**：它是 repair_downloader 的首选后端
    #   （curl 链的是 mbedTLS，不依赖 libssl.so.3）。
    #   排在后面的话，一旦 nginx-full 这类大包把事务带崩，
    #   自愈时 curl 还没装上，只能退到 busybox 的 uclient-fetch。
    pkg_install \
        curl \
        nftables \
        python3 python3-light python3-requests python3-flask \
        ddns-scripts \
        ddns-scripts-cloudflare ddns-scripts-dnspod \
        ddns-scripts-noip ddns-scripts-nsupdate \
        ddns-scripts-godaddy \
        nginx-full \
        openssl-util socat \
        ca-certificates

    # WireGuard 依赖：放 wget-ssl 之前；个别固件源缺包只警告，不阻断防火墙主安装
    pkg_install kmod-wireguard wireguard-tools

    # wget-ssl 单独放最后（理由见上）
    pkg_install wget-ssl

    # ⚠️ 事务里 wget-ssl 的 postinst 可能把 wget 换成坏的那个 ——
    # 再自愈一次（这时 curl 已经在上面的批次里装好了）。
    if ! downloader_healthy; then
        warn "安装过程中 wget 被换成了不可用的版本，重新自愈"
        repair_downloader
    fi

    restore_downloader

    # v0.8.0 的单端口认证网关完全建立在 nginx 的 auth_request 之上：
    # 每个公网请求都要先问认证服务「这个人有 token 吗」，没有就 401。
    # OpenWrt 的 nginx-ssl 不含该模块，装它 = 装完看着一切正常，
    # 一开网关就整片 500。所以这里必须用 nginx-full 并当场验模块。
    check_nginx_modules

    # 安装 Python 依赖（blinker）
    #
    # ⚠️ OpenWrt 25.12 的仓库里**没有 blinker 包**，而 python3-flask 的依赖里
    # 也不含它 —— 但 Flask 3.x 的代码 `from flask.signals import Namespace`
    # 会 import blinker ⇒ 不装就 ImportError。
    # 老办法是 `pip3 install blinker`，但 python3-pip 本身 52MB，
    # 在 80MB 的 overlay 上根本装不下 ⇒ 改成**随包携带**：
    # vendor/blinker/ 里有纯 Python 源码，直接放进 site-packages。
    if ! python3 -c "import blinker" 2>/dev/null; then
        info "安装 Python 依赖: blinker"
        # 候选位置（按顺序找）：
        #   setup/vendor/blinker  ← 随 setup.sh 一起分发（一键安装只下一个
        #     setup.sh 时也能用，因为 vendor 在 setup/ 里）
        #   ../vendor/blinker    ← 仓库根布局（--local 装整仓时）
        local site_pkgs vendored=""
        site_pkgs="$(python3 -c 'import site,sys; print((site.getsitepackages() or [sys.prefix+"/lib/site-packages"])[0])' 2>/dev/null)"
        for cand in "$(dirname "$0")/vendor/blinker" "$(dirname "$0")/../vendor/blinker" \
                    "$(dirname "$0")/vendor" "$(dirname "$0")/../vendor"; do
            [ -d "$cand" ] || continue
            # ⚠️ 候选可能指到 blinker 包本身（里面有 __init__.py），
            # 也可能指到装着 blinker 的上级目录（里面有 blinker/__init__.py）。
            # 两种布局都要认，否则 cp 会去拷一个不存在的
            # "<dir>/blinker/blinker" —— 2026-10-20 在 .226 实测踩过：
            #   cp: can't stat '/tmp/pkg5/setup/vendor/blinker/blinker':
            #       No such file or directory
            if [ -f "$cand/__init__.py" ]; then
                vendored="$cand"; break
            elif [ -f "$cand/blinker/__init__.py" ]; then
                vendored="$cand/blinker"; break
            fi
        done
        if [ -n "$site_pkgs" ] && [ -n "$vendored" ]; then
            mkdir -p "$site_pkgs" 2>/dev/null
            # ⚠️ 目标已存在时，cp -r 会把源拷成 <target>/blinker/blinker（套一层），
            # 结果 import 照样失败。这里先清掉旧目标再拷。
            # （走到这个分支说明 blinker 本来就 import 不了，留着旧目录没意义。）
            if [ -d "$site_pkgs/blinker" ]; then
                rm -rf "$site_pkgs/blinker" 2>/dev/null || true
            fi
            # ⚠️ cp 的错误**不能**吞掉（2>/dev/null）——
            # 吞掉之后只剩一句"随包安装失败"，跟真正原因（路径拼错）完全对不上，
            # 现场根本没法排查。失败时把 cp 的原话打出来。
            local cp_err
            cp_err="$(cp -r "$vendored" "$site_pkgs/" 2>&1)" || {
                warn "  随包安装失败: ${cp_err}"
                install_blinker_via_pip
            }
            if [ -z "$cp_err" ]; then
                info "  已从随包源码安装到 $site_pkgs/blinker（省掉 python3-pip 的 52MB）"
            fi
        else
            info "  未找到随包 blinker（setup/vendor/blinker），改为 pip"
            warn "  ⚠️ pip 兜底需要 python3-pip（约 52MB），overlay 小于 100MB 的机器会装不下"
            install_blinker_via_pip
        fi
    fi

    if ! python3 -c "import blinker" 2>/dev/null; then
        warn "blinker 未能安装 —— Flask 会 ImportError，面板起不来"
    else
        ok "✅ blinker 就绪"
    fi

    # ------------------------------------------------------------
    # 关键依赖的**可用性**硬校验（不是"装上了"，是"能 import"）
    # ------------------------------------------------------------
    #
    # 为什么不能只看"安装失败"的警告就放过（2026-10-30 在 .232 实测）：
    #   单个包安装失败只 warn 不中断 ⇒ setup.sh 会一路走到
    #   "✅ 依赖安装完成"，然后继续装 nginx、拷代码、注册服务，
    #   最后面板起不来 —— 报错在几百行之外，而且指向 nginx 或端口，
    #   跟真正缺的东西（flask）八竿子打不着。
    #
    #   这里在依赖阶段末尾当场验一次：缺什么就报什么，
    #   让人一眼看出是哪个包没装上，而不是"面板起不来"这种糊涂账。
    check_critical_deps
}

# 关键依赖可用性校验
check_critical_deps() {
    local missing=""

    # python3 本身
    if ! command -v python3 >/dev/null 2>&1; then
        missing="${missing}\n  - python3（命令不存在）"
    else
        # flask / requests：面板与认证网关的硬依赖
        python3 -c "import flask" 2>/dev/null || missing="${missing}\n  - python3-flask（import flask 失败）"
        python3 -c "import requests" 2>/dev/null || missing="${missing}\n  - python3-requests（import requests 失败）"
        python3 -c "import blinker" 2>/dev/null || missing="${missing}\n  - blinker（import blinker 失败）"
    fi

    # nginx：网关的承载体
    command -v nginx >/dev/null 2>&1 || missing="${missing}\n  - nginx-full（nginx 命令不存在）"

    if [ -n "$missing" ]; then
        die "关键依赖不可用，停止安装：${missing}
     这些是面板/网关的硬依赖，装不上后面必然起不来，先修好再重跑。
     常见原因（弱网下最常见）：apk 的索引文件 packages.adb 被下载截断，
     apk 会把这种情况误报成 'no such package'。
     修法：apk update 刷新索引后重跑，或手动 apk add --no-cache <包名>。"
    fi

    ok "✅ 关键依赖可用性校验通过（flask / requests / blinker / nginx）"
}

# blinker 的 pip 兜底（随包安装失败时才走）
install_blinker_via_pip() {
    # ⚠️ 磁盘闸：python3-pip 自己就 52MB，overlay 只有 80~90MB 的机器上
    # 装它会直接把根文件系统撑满 —— 撑满之后 apk 装不动、log 写不进去、
    # 设备表现为一堆莫名其妙的失败。这里宁可直接报错，也别把盘塞爆。
    local avail_kb avail_mb
    avail_kb="$(df -k / | awk 'NR==2{print $4}')"
    avail_mb=$((avail_kb / 1024))
    if ! command -v pip3 >/dev/null 2>&1; then
        if [ "${avail_mb:-0}" -lt 80 ]; then
            die "磁盘空间不足（剩 ${avail_mb}MB），装不了 python3-pip（约 52MB）——
     blinker 的随包源码也没能用上（setup/vendor/blinker）。
     两条路都走不通时请手动放一份 blinker 到 site-packages。"
        fi
        case "$PKG_MANAGER" in
            opkg) pkg_install python3-pip ;;
            apk)  pkg_install python3-pip ;;
        esac
    fi
    pip3 install blinker --break-system-packages 2>/dev/null \
        || pip3 install blinker 2>/dev/null \
        || warn "blinker 安装失败"
}

# ============================================================
# 3. 安装 acme.sh（优先 opkg，fallback pipe）
# ============================================================
# acme.sh 的 DNS 插件清单，与产品面板支持的 DNS 提供商一一对应。
# 少任何一个，那个提供商在面板上就会报「申请失败」。
ACME_DNSAPI_PLUGINS="dns_ali dns_tencent dns_cf dns_huaweicloud dns_porkbun dns_gd"

# 准备 acme.sh 主脚本 + DNS 插件到 ~/.acme.sh/ 下。
#
# 为什么不能直接用 OpenWrt 的 opkg acme-acmesh：
#   那个包装的是**裁剪版** acme.sh —— 只有主脚本，一个 dnsapi/dns_*.sh
#   都没有（实测 25.12.5：整个文件系统里找不到 dns_*.sh）。
#   `--dns dns_ali` 直接失败，面板点「申请证书」必然报错。
#
# 为什么不能直接用官方安装器：
#   官方安装器要下 https://github.com/.../archive/master.tar.gz
#   （codeload.github.com），国内网络经常 curl 56 失败（2026-10-28
#   在 .233 实测失败）；而主脚本本体走 raw.githubusercontent 是通的
#   （200 / 0.85s）。
#
# 所以拆成两半分别拿：主脚本用 OpenWrt 裁剪版（上游已把它改成
# #!/usr/bin/env sh，没有 bash 也能跑），插件按需单独取 ——
# 优先 raw.githubusercontent，不通就退到 Gitee 上的官方镜像
# （raw.githubusercontent 在国内是间歇性可达的，见下面的 base_list 注释）。
install_acme() {
    info "========== 安装 acme.sh =========="

    local acme_home="${HOME}/.acme.sh"
    local acme_main="${acme_home}/acme.sh"
    local c

    # ---- 主脚本 ----
    if [ ! -f "$acme_main" ]; then
        for c in /usr/lib/acme/client/acme.sh /usr/share/acme/acme.sh /usr/bin/acme.sh; do
            if [ -f "$c" ]; then
                mkdir -p "$acme_home"
                cp "$c" "$acme_main" && chmod +x "$acme_main" \
                    && ok "已就位 acme.sh 主脚本: $c → $acme_main" && break
            fi
        done
    fi

    if [ ! -f "$acme_main" ]; then
        info "尝试通过 ${PKG_MANAGER} 安装 acme-acmesh..."
        if pkg_install acme-acmesh 2>/dev/null; then
            for c in /usr/lib/acme/client/acme.sh /usr/share/acme/acme.sh /usr/bin/acme.sh; do
                if [ -f "$c" ]; then
                    mkdir -p "$acme_home"
                    cp "$c" "$acme_main" && chmod +x "$acme_main" && break
                fi
            done
        fi
    fi

    if [ ! -f "$acme_main" ]; then
        warn "${PKG_MANAGER} 安装 acme-acmesh 失败，尝试官方安装器..."
        warn "⚠️  安全提示：pipe 安装会从 get.acme.sh 下载并直接执行脚本"
        warn "    如果担心安全风险，请手动下载 acme.sh 源码后安装"
        curl -fsSL --connect-timeout 30 --retry 2 --max-time 120 https://get.acme.sh \
            | sh -s email="${ACME_EMAIL}" --home "$acme_home" --nocron \
            || warn "官方安装器也失败，HTTPS 证书自动申请将不可用"
        if [ -f "$acme_main" ]; then
            ok "✅ acme.sh 安装完成"
        else
            error "❌ acme.sh 安装失败，HTTPS 证书功能将不可用"
            return
        fi
    fi

    # ---- DNS 插件（面板的 DNS-01 验证全靠它们）----
    local dnsapi_dir="${acme_home}/dnsapi"
    mkdir -p "$dnsapi_dir"

    # ★ 优先用**随包携带**的插件（setup/vendor/acme-dnsapi/）。
    #
    # 为什么改成随包分发（2026-10-31 在 .230 / .142 / .156 连续踩坑）：
    #   ① raw.githubusercontent.com 在国内**间歇性**可达 —— 同一台机器上
    #      12:07 一次 curl 0.365 秒就通，12:11 同样的命令直接超时。
    #   ② 失败起来很慢：`--max-time 30 --retry 1` ⇒ 一个插件最坏烧 60 秒，
    #      6 个插件就是 **6 分钟**纯等待，最后还可能一个都没下下来。
    #   ③ setup.sh 原本只验「文件非空」，**不验内容是不是真插件** ——
    #      代理返回一个 200 的错误页也会被当成插件存下来，
    #      然后面板报「缺少 acme.sh DNS 插件」，而文件就在那儿。
    #   ④ .142 上最终报的就是这个错：插件"装了"但面板找不到
    #      （真正的根因是 HOME=/ ，见 backend/app.py 的 ACME_SH_CANDIDATES）。
    #
    # 随包分发把这 4 条全消灭了：52KB，纯 shell 脚本，无编译，
    # 装的时候不碰网络。跟 vendor/blinker 是同一套路。
    #
    # 仍然保留网络下载作为**兜底**：用户只下一个 setup.sh（不带 vendor/）
    # 的老用法不能因此坏掉。
    local vendor_dnsapi=""
    local vdir
    for vdir in "$(dirname "$0")/vendor/acme-dnsapi" "$(dirname "$0")/../vendor/acme-dnsapi" \
                "$(dirname "$0")/vendor" "$(dirname "$0")/../vendor"; do
        # 候选可能是「插件目录本身」也可能是「装着插件的上级目录」，
        # 两种布局都要认（跟下面 blinker 的处理一个道理）。
        if [ -f "${vdir}/dns_ali.sh" ]; then
            vendor_dnsapi="$vdir"; break
        elif [ -f "${vdir}/acme-dnsapi/dns_ali.sh" ]; then
            vendor_dnsapi="${vdir}/acme-dnsapi"; break
        fi
    done

    local p v_ok
    # 连续失败计数。**必须提到循环外** —— 它的语义是"连续几个插件都拿不到"，
    # 放在循环内每次都重置成 0，就永远达不到阈值，止损逻辑形同虚设。
    #
    # 为什么还要留这个止损：随包分发是主路径，但**兜底的网络下载**仍然可能
    # 遇到"源完全不可达"。这种情况下继续试每个插件要烧 6 分钟（6 × 60s），
    # 而结果必然还是拿不到 —— 连着两个失败就说明 host 不可达，直接收手。
    local consec_fail=0
    for p in ${ACME_DNSAPI_PLUGINS}; do
        if [ -f "${dnsapi_dir}/${p}.sh" ]; then
            continue
        fi

        # ---- 路径 1：随包携带（首选，完全离线）----
        v_ok=""
        if [ -n "$vendor_dnsapi" ] && [ -f "${vendor_dnsapi}/${p}.sh" ]; then
            # ⚠️ 验首行：随包文件也得防一手 —— 仓库里的文件被改成
            # 错误页/空文件时，宁可不装也不要留个"看起来装好了"的假象。
            if head -1 "${vendor_dnsapi}/${p}.sh" 2>/dev/null | grep -q '^#!'; then
                cp "${vendor_dnsapi}/${p}.sh" "${dnsapi_dir}/${p}.sh" \
                    && chmod +x "${dnsapi_dir}/${p}.sh" && v_ok="yes"
            else
                warn "随包插件 ${p}.sh 内容异常（首行不是 shebang），跳过"
            fi
        fi
        if [ -n "$v_ok" ]; then
            info "acme.sh DNS 插件 ${p}.sh 已就位（随包分发，离线）"
            consec_fail=0
            continue
        fi

        # ---- 路径 2：网络下载（兜底）----
        # 插件来源。**按顺序试**，第一个通的就算数。
        # Gitee 是 acme.sh 官方镜像，国内直连 200 / 0~1 秒，
        # raw.githubusercontent 是补充。
        local base_list="https://gitee.com/neilpang/acme.sh/raw/master/dnsapi
https://raw.githubusercontent.com/acmesh-official/acme.sh/master/dnsapi"

        # 连续失败计数：所有插件都在同样的几个 host 上，
        # 连着两个都拿不到 ⇒ 这些 host 就是不可达，继续试纯属浪费时间。
        if [ "$consec_fail" -ge 2 ]; then
            warn "连续 ${consec_fail} 个插件取不到，判定下载源不可达 —— 跳过剩余插件"
            warn "  面板的 DNS-01 证书申请会不可用（泛域名证书依赖它）"
            warn "  修法：让设备能访问 gitee.com 或 raw.githubusercontent.com，"
            warn "        或把 ${dnsapi_dir}/ 下的 dns_*.sh 手动拷进去"
            break
        fi

        local base got
        info "下载 acme.sh DNS 插件 ${p}.sh ..."
        got=""
        for base in ${base_list}; do
            # -4：OpenWrt 设备通常**没有 IPv6 默认路由**，而 DNS 又把 AAAA
            #     排在前面 ⇒ 指定 IPv4 少一个变量（不影响功能，去掉一类抖动）
            # --max-time 30 --retry 1：单个插件最坏 60 秒，而不是 3 分钟
            if curl -4 -fsSL --connect-timeout 10 --retry 1 --max-time 30 \
                    -o "${dnsapi_dir}/${p}.sh.part" "${base}/${p}.sh" 2>/dev/null; then
                # ⚠️ 必须验大小**和首行**：curl 拿到 404 页面时 -f 会报错，
                # 但万一代理返回了一个 200 的错误页，落地的是垃圾内容。
                # 只验「非空」不够 —— 200 错误页也是非空的。
                if [ -s "${dnsapi_dir}/${p}.sh.part" ] \
                   && head -1 "${dnsapi_dir}/${p}.sh.part" 2>/dev/null | grep -q '^#!'; then
                    mv "${dnsapi_dir}/${p}.sh.part" "${dnsapi_dir}/${p}.sh"
                    chmod +x "${dnsapi_dir}/${p}.sh"
                    got="yes"
                    break
                fi
            fi
            mv -f "${dnsapi_dir}/${p}.sh.part" "${dnsapi_dir}/${p}.sh.part.failed" 2>/dev/null || true
        done

        if [ -n "$got" ]; then
            consec_fail=0
        else
            consec_fail=$((consec_fail + 1))
            warn "插件 ${p}.sh 下载失败（该 DNS 提供商将不可用）"
        fi
    done

    # ---- ACME 账户与 CA 选择 ----
    #
    # ⚠️ 必须写 account.conf 里的 DEFAULT_ACME_SERVER（2026-10-31 实测）：
    #
    #   acme.sh v3.1.3 的第 37 行是 `DEFAULT_CA=$CA_ZEROSSL` ——
    #   **默认 CA 硬编码是 ZeroSSL**。而 ZeroSSL 强制要求账户绑邮箱，
    #   没有邮箱就直接抛这句然后退出：
    #       "Please update your account with an email address first."
    #
    #   后端 app.py 调的是 `acme.sh --issue ...`（不带 --server），
    #   于是走的必然是 ZeroSSL ⇒ 面板点「申请证书」**必然失败**，
    #   跟插件装没装好、阿里云凭据对不对都无关。
    #   （.232 和 .230 都实测复现过，报错一字不差。）
    #
    #   acme.sh 官方支持的持久化方式是 account.conf 里的
    #   DEFAULT_ACME_SERVER 键（第 2919 行 _readaccountconf 读它）。
    #   ⚠️ 没有 ca.conf 机制 —— 往 ca.conf 里写 CA_SERVER 是**无效**的，
    #   那是本次排查踩过的弯路，别再试。
    #
    #   选 Let's Encrypt：不要邮箱、无 EAB 凭据、签发快、国内可达性尚可。
    local account_conf="${acme_home}/account.conf"
    if [ ! -f "$account_conf" ] || ! grep -q "DEFAULT_ACME_SERVER" "$account_conf" 2>/dev/null; then
        printf 'DEFAULT_ACME_SERVER="%s"\n' "$ACME_CA_URL" > "$account_conf"
        chmod 600 "$account_conf"
        ok "已固定 ACME CA: ${ACME_CA_URL}"
    else
        info "ACME CA 已配置: $(grep DEFAULT_ACME_SERVER "$account_conf" 2>/dev/null | head -1)"
    fi

    ok "✅ acme.sh 就绪: $acme_main（插件目录 $dnsapi_dir）"
}

# ============================================================
# 4. nginx 配置
# ============================================================
setup_nginx() {
    [ "$SKIP_NGINX" -eq 1 ] && { warn "跳过 nginx 配置（--skip-nginx）"; return; }

    info "========== 配置 nginx =========="

    if ! command -v nginx >/dev/null 2>&1; then
        warn "nginx 未安装，跳过配置"
        return
    fi

    local nginx_conf="/etc/nginx/nginx.conf"
    local conf_d="/etc/nginx/conf.d"
    local site_conf="${conf_d}/nftables-web.conf"
    local marker="# Managed by nftables-web-v2 setup.sh"

    # 确保 conf.d 目录存在
    mkdir -p "$conf_d"

    # 4a. 处理主 nginx.conf：只写一次，确保 include conf.d/*.conf
    if [ -f "$nginx_conf" ]; then
        if [ ! -f "${nginx_conf}.bak" ]; then
            cp "$nginx_conf" "${nginx_conf}.bak"
            info "已备份原 nginx 配置"
        fi

        if ! grep -q "include.*conf\.d/\*\.conf" "$nginx_conf" 2>/dev/null; then
            warn "主 nginx.conf 缺少 include conf.d/*.conf，尝试添加..."
            # 在 http 块闭合前插入 include conf.d/*.conf。
            #
            # 原来这里用的是
            #     sed -i '/^http {/,/^}/{ /^}/i\    include conf.d/*.conf;\n'
            # 三个缺陷叠在一起，**在 BusyBox sed 上必然失败**（2026-10-16 .224
            # fresh install 实测复现，日志里稳定打「自动插入 include 失败」）：
            #   1. 范围首端 `/^http {/` 里的 `{` 是裸花括号。BusyBox 的正则解析器
            #      把它当区间量词的起始，直接报 `sed: unterminated {` 并放弃 ——
            #      连「文件不需要改」都不是，是根本没执行。
            #   2. 就算转义了，范围末端 `/^}/` 要求 `}` 在第 0 列，而 OpenWrt 的
            #      nginx.conf 里 http 的闭合括号是缩进的（`  }`），区间同样匹配不上。
            #   3. `i\` 文本里的 `\n` 和 `*.conf` 的 `*` 都没有按字面处理。
            #
            # 改用 awk 按花括号配平定位 http 的闭合位置，并且自带「已经插过就
            # 不插」的判断 —— 不依赖调用方的 grep 守卫，写成幂等操作。
            # 幂等与嵌套子块（http 里有 server{}）均在 .224 上实测通过。
            if awk '
                function bal(s,   t) { t = s; return gsub(/\{/, "{", t) - gsub(/\}/, "}", t) }
                /^[[:space:]]*http[[:space:]]*\{/ { inhttp = 1; has = 0; depth = 0 }
                {
                    if (inhttp && $0 ~ /^[[:space:]]*include[^#]*conf\.d\/\*\.conf/) has = 1
                    if (inhttp && !has && depth + bal($0) <= 0) { print "    include conf.d/*.conf;"; has = 1 }
                    print
                    if (inhttp) depth += bal($0)
                }
            ' "$nginx_conf" > "$nginx_conf.nftweb.tmp" 2>/dev/null && mv "$nginx_conf.nftweb.tmp" "$nginx_conf"; then
                if grep -q "include.*conf\.d/\*\.conf" "$nginx_conf" 2>/dev/null; then
                    ok "已添加 include conf.d/*.conf 到主配置"
                else
                    warn "自动插入后仍未找到 include conf.d/*.conf，请手动在 http 块内添加"
                fi
            else
                warn "自动插入 include 失败，请手动在 http 块内添加: include conf.d/*.conf;"
            fi
        fi
    else
        # 主配置不存在，写入最小配置
        cat > "$nginx_conf" <<'NGINX'
worker_processes auto;

events {
    worker_connections 512;
}

http {
    include       mime.types;
    default_type  application/octet-stream;

    sendfile      on;
    keepalive_timeout 65;
    server_tokens off;

    gzip on;
    gzip_types text/plain text/css application/json application/javascript text/xml;
    gzip_min_length 256;

    include conf.d/*.conf;
}
NGINX
        ok "已生成最小 nginx.conf"
    fi

    # 4b. 写入站点配置（conf.d/nftables-web.conf）
    if [ -f "$site_conf" ]; then
        if head -1 "$site_conf" | grep -q "nftables-web-v2 setup.sh"; then
            info "站点配置已存在（由本脚本管理），将更新"
        else
            warn "站点配置 ${site_conf} 已存在但非本脚本管理，跳过覆盖"
            warn "如需覆盖，请手动删除该文件后重新运行"
            return
        fi
    fi

    # 默认不写 nginx 站点配置。原因：
    #  1. 面板本体直连 HTTPS 5443，自带证书，不经过 nginx；
    #  2. 这里写的 `listen 80 default_server` 会抢占 80 端口的默认站点，
    #     和面板自己管理的反代规则（面板也监听 80）冲突，nginx 会因
    #     duplicate default server 起不来；
    #  3. v0.8.0 已移除后端的 HTTP 5000 跳转器（它自 10-01 起就被
    #     防火墙 policy drop 拦住，实际不可达），没有需要被 proxy_pass 的目标。
    # 反代站点请在面板「反向代理」里配置，由面板自己生成 /etc/nginx/conf.d/*.conf。
    cat > "$site_conf" <<'SITECONF'
# Managed by nftables-web-v2 setup.sh
# 面板本身不需要 nginx 站点；反代请在 Web 面板「反向代理」中配置。
# 本文件保留为空 server 块以避免 nginx 缺少默认站点报错。
server {
    listen 127.0.0.1:8080;
    server_name _;
    return 404;
}
SITECONF

    # OpenWrt 上真正被 nginx 跑起来的是 uci.conf（procd 从 uci.conf.template
    # + UCI 配置生成到 /var/lib/nginx/uci.conf，/etc/nginx/uci.conf 是它的软链），
    # 它并不被 /etc/nginx/nginx.conf include。只 `nginx -t` 校验 nginx.conf
    # 等于校验了一份没人跑的配置，真出语法错时这里照样「通过」。
    #
    # ⚠️ 必须传软链路径 /etc/nginx/uci.conf，不能传 /var/lib/nginx/uci.conf。
    # nginx 解析配置里的相对 include 时，用的是 -c 参数的**字面目录**做 prefix，
    # uci.conf 第 21 行的 `include mime.types;` 因此会去 /etc/nginx/ 找。
    # 传 realpath 会报 "open() /var/lib/nginx/mime.types failed" 而假报语法错误。
    # （已实测：软链路径 exit 0，realpath 路径 exit 1）
    if nginx -t >/dev/null 2>&1; then
        /etc/init.d/nginx restart 2>/dev/null || true
        # restart 会重新生成 uci.conf，这时才校验真正生效的那份
        if [ -f /etc/nginx/uci.conf ]; then
            if nginx -t -c /etc/nginx/uci.conf >/dev/null 2>&1; then
                ok "✅ nginx 配置校验通过（面板直连 5443，反代在面板内配置）"
            else
                warn "❌ 运行时配置 /etc/nginx/uci.conf 有语法错误，请执行: nginx -t -c /etc/nginx/uci.conf"
            fi
        else
            ok "✅ nginx 配置校验通过（面板直连 5443，反代在面板内配置）"
        fi
    else
        warn "❌ nginx 配置语法错误，请手动检查（未重启 nginx）"
    fi

    # 80/443 被 uhttpd 占着是 OpenWrt 常态。网关默认 8443 不会撞，
    # 但用户把公网端口自定义成 443 时，nginx 会因 bind 失败进入崩溃循环。
    # 这里不自动停 uhttpd（停了会失去 LuCI 管理界面，得由用户自己决定），
    # 只把这件事在安装阶段就讲清楚。
    warn_port_conflicts
}

# ============================================================
# 80/443 端口占用提示
# ============================================================
warn_port_conflicts() {
    command -v netstat >/dev/null 2>&1 || return 0

    local busy=""
    for p in 80 443; do
        if netstat -tln 2>/dev/null | grep -qE ":${p}[[:space:]].*LISTEN"; then
            busy="${busy} ${p}"
        fi
    done

    if [ -n "$busy" ]; then
        info "注意：端口${busy} 已被其他服务占用（通常是 uhttpd / LuCI）。"
        info "  · 网关默认端口 8443，不受影响，可直接使用；"
        info "  · 若你打算把公网端口改成 443，必须先自行处理占用者，例如："
        info "      /etc/init.d/uhttpd disable && /etc/init.d/uhttpd stop"
        info "    （这会关闭 LuCI 管理界面，请确认你还留着 SSH 或其他管理入口。）"
    fi
}

# ============================================================
# 5. 项目部署
# ============================================================
# ============================================================
# 清理已废弃的文件
# ============================================================
#
# 为什么部署完还要专门清一遍：
#   部署用的是 `cp -r` **覆盖** —— 它不会删掉目标目录里
#   源码**已经没有**的文件 ⇒ 设备上会留下**孤儿文件**。
#
#   fx.js 就是第一个：跟随鼠标的指针动效引擎，2026-11-08 整个删掉了。
#   留着它不会出错（index.html 不再引用它），但它是死代码；
#   而且静态服务按**扩展名**放行 ⇒ 任何人都能把它下下来。
#
# ⚠ 这里是**白名单式**清理：只删「明确知道已废弃」的那几个，
#   绝不写成「把 frontend/ 整个重建」——
#   那会连用户自己放进去的文件一起删掉。
remove_obsolete_files() {
    local rel p
    for rel in "frontend/fx.js"; do
        p="${INSTALL_DIR}/${rel}"
        # ⚠ rm 删的是**软链本身**不会跟随到目标 ⇒ 安全
        if [ -f "$p" ] || [ -L "$p" ]; then
            rm -f "$p"
            info "已清理废弃文件: ${rel}"
        fi
    done
}

# ============================================================
# 重新生成阿里云 DDNS 自动更新脚本
# ============================================================
#
# 为什么部署完必须重新生成
# ----------------------
# `${INSTALL_DIR}/aliyun-ddns-update.py` 是**生成物**：它由
# `backend/app.py` 里的 `_generate_ddns_update_script()` 写出来。
#
# 部署只换 app.py ⇒ 设备上那份脚本**不会自动更新** ⇒ 跑的仍是旧逻辑。
#
# ⚠ 这不是纸上担心：2026-11-11 在 .232 真机实测过 —— 改了「只有一条
#   记录时就更新它」的规则并部署了新版本，设备上那份脚本还是旧的，
#   于是真机跑出来仍是旧行为（同一个场景本地过、真机挂）。
#   重新生成后才符合预期。
#   ⇒ 不重新生成 ⇒ 修复等于没修，而且**现象照旧**，
#   很容易被误判成「没修好」。
#
# 为什么放在 deploy_project **外面**、单独走一步
# -------------------------------------------
# 放进 deploy_project 只能覆盖「这次真的部署了」的情况。
# 而「上一版 setup.sh 装好的（那时还没有这一步）+ 这一版重跑、
# 部署阶段被判定成已完成而跳过」⇒ 设备上的脚本还是旧的，坑照旧。
# ⇒ 这一步**无条件**执行：设备上的 app.py 是哪一版，就重新生成哪一版。
#
# 为什么不用 `import app` 再调那个函数
# -----------------------------------
# app.py 顶层可能起后台线程（watchdog 之类）。在设备上 import 它，
# 有可能触发防火墙规则切换 ⇒ **有失联风险**。
# ⇒ 改用 backend/regen_ddns_script.py：它用 AST 提取模板，零副作用。
regen_ddns_script() {
    local gen="${INSTALL_DIR}/backend/regen_ddns_script.py"

    if [ ! -f "$gen" ]; then
        # 装的是不含这个文件的旧版本 ⇒ 没有可重新生成的逻辑
        warn "缺少 ${gen}，无法自动重新生成 DDNS 脚本；面板上点一次「保存配置并生成脚本」即可"
        return 0
    fi

    if ! command -v python3 >/dev/null 2>&1; then
        warn "没有 python3，跳过 DDNS 脚本重新生成；面板上点一次「保存配置并生成脚本」即可"
        return 0
    fi

    # ⚠ 失败**不能**中断安装：面板上点一次「保存配置并生成脚本」是等价的
    #   兜底路径，脚本本体此刻还没被 cron 用到（首次保存配置时才装 cron）。
    local out rc=0
    # ⚠ `env -u` 清掉 NFTABLES_WEB_DDNS_SCRIPT：那个环境变量**只给测试用**，
    #   设备上必须走 app.py 里的真源路径（否则会写到别处去，
    #   而 cron 跑的还是旧文件 ⇒ 修复静默失效、regen 还报「已重新生成」）。
    out="$(env -u NFTABLES_WEB_DDNS_SCRIPT python3 "$gen" 2>&1)" || rc=$?
    if [ -n "$out" ]; then
        info "${out}"
    fi

    if [ "$rc" -ne 0 ]; then
        warn "阿里云 DDNS 自动更新脚本重新生成失败（退出码 ${rc}）；面板上点一次「保存配置并生成脚本」即可"
        return 0
    fi

    # ⚠ 脚本自己会打 [SKIP]（app.py 不在 / 模板提取不到）——
    #   那不是「已重新生成」，别报成功。
    case "$out" in
        *"[SKIP]"*) warn "阿里云 DDNS 自动更新脚本未重新生成；面板上点一次「保存配置并生成脚本」即可" ;;
        *) ok "阿里云 DDNS 自动更新脚本已重新生成" ;;
    esac
    return 0
}

# ============================================================
# 重启面板服务（部署之后）
# ============================================================
#
# 为什么部署完必须重启
# --------------------
# 部署只换文件，**不换正在跑的进程**。Python 进程启动时就把 app.py
# 读进内存了 ⇒ 部署新版本后，设备上跑的还是**旧代码**。
#
# ⚠ 2026-11-11 在 .232 真机上踩的就是这个坑（连续两次部署）：
#   app.py 落盘时刻 12:54，面板进程启动时刻 12:34 —— 进程比文件还早 20 分钟，
#   也就是说**新代码根本没进到运行中的进程里**。
#   面板侧改的东西（record_id 精确定位、TTL/Line 回传）在真机上一样没生效，
#   现象照旧，很容易被误判成「没修好」。
#
# 为什么不能挂在服务阶段
# --------------------
# 服务阶段的判据是「端口在听」—— 旧进程也在听 ⇒ 判定成「已完成」⇒ 跳过
#   ⇒ 不重启。**端口在听证明不了跑的是新代码。**
#
# ⇒ 挂在部署侧：只要这次真的替换了文件，就无条件重启一次。
#   （部署被跳过时不需要重启 —— 代码没变，重启也只是白折腾。）
#
# 为什么只重启面板、不重启认证服务
# ------------------------------
# 本次改动全在 app.py 与 frontend/ 里，二者都由**面板进程**提供
# （app.py 的 send_from_directory('../frontend', ...)）。
# 认证服务（进程 B）只提供 backend/static/ 下的门户静态文件，
# 本次没动它 ⇒ 不必重启（少动一个进程少一个风险）。
restart_panel_service() {
    if [ ! -f "$INITD_SCRIPT" ]; then
        # 首次安装：init 脚本这时还没装（服务阶段才装）⇒ 没得重启。
        # 服务阶段本来就会启动它，所以这里跳过**不算漏**。
        return 0
    fi
    # 用 ${INITD_SCRIPT} 而不是写死 /etc/init.d/nftables-web ——
    # 常量值本来就是它，行为不变，但沙箱测试才能替换成假 init 脚本。
    if "${INITD_SCRIPT}" restart >/dev/null 2>&1; then
        ok "面板服务已重启（已加载本次部署的新代码）"
        return 0
    fi
    # ⚠ 重启失败不能中断安装：装完了就是装完了，
    #   但必须明确提示「新代码可能没生效」，否则等于白部署。
    warn "❌ 面板服务重启失败，本次部署的新代码可能未生效，请检查 /var/log/nftables-web.log"
    return 0
}

# ============================================================
# 远程下载 / 自举 / 精简拷贝
# ============================================================

# 公共下载助手：curl 优先，其次 uclient-fetch / wget。
#
# 为什么不用 GNU wget 的专属参数（--timeout / --tries / --retry-connrefused）：
#   OpenWrt 的 wget 就是 busybox uclient-fetch，GNU 参数它一个都不认，
#   传过去会直接报错退出（实测 uclient-fetch: unrecognized option）。
#   -q -T -O 三家都认 ⇒ 只用这三个。
#
# GH_PROXY：非空且目标是 https:// 时拼前缀（去掉前缀末尾多余的斜杠）。
fetch_url() {
    local url="$1" out="$2" timeout_sec="${3:-300}"
    if [ -n "${GH_PROXY:-}" ]; then
        case "$url" in
            https://*) url="${GH_PROXY%/}/${url}" ;;
        esac
    fi
    if command -v curl >/dev/null 2>&1; then
        curl --connect-timeout 30 --max-time "$timeout_sec" --retry 2 --retry-delay 3 \
             -fsSL -o "$out" "$url"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T "$timeout_sec" -O "$out" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T "$timeout_sec" -O "$out" "$url"
    else
        error "系统里既没有 curl 也没有 wget/uclient-fetch，无法下载"
        return 1
    fi
}

# 主源失败再试备用源（github.com 主站在国产网络经常超时，codeload 直连很快）。
fetch_with_fallback() {
    local url="$1" alt_url="$2" out="$3" timeout_sec="${4:-300}"
    if fetch_url "$url" "$out" "$timeout_sec"; then
        return 0
    fi
    warn "主下载源失败，换备用源: ${alt_url}"
    fetch_url "$alt_url" "$out" "$timeout_sec"
}

# 下载项目包并解到 dest 目录（tag 模式按 release 的 sha256 清单校验，fail-closed）。
#
# 下载失败返回非 0；校验不过直接 die（坏包绝不能落到设备上）。
download_project_pack() {
    local tag="$1" dest="$2" url alt_url sum_url="" archive
    if [ "$tag" = "main" ]; then
        # 主站 github.com 直连经常超时，codeload 秒通 ⇒ 主用 codeload。
        url="https://codeload.github.com/${GITHUB_REPO}/tar.gz/refs/heads/main"
        alt_url="https://github.com/${GITHUB_REPO}/archive/refs/heads/main.tar.gz"
    else
        url="https://codeload.github.com/${GITHUB_REPO}/tar.gz/refs/tags/${tag}"
        alt_url="https://github.com/${GITHUB_REPO}/archive/refs/tags/${tag}.tar.gz"
        # 清单与安装包放在同一个 release 上 —— 校验和的信任边界到此为止：
        # 它防的是传输损坏 / 中间人 / 资产被误改，**防不了 release 账号被攻破**
        # （那需要签名，不在校验和的能力范围内）。
        sum_url="https://github.com/${GITHUB_REPO}/releases/download/${tag}/sha256sums.txt"
    fi
    archive="${dest}/archive.tar.gz"

    if fetch_with_fallback "$url" "$alt_url" "$archive" 300; then

        # ── 安装包完整性校验（fail-closed）────────────────────────
        # 对不上就**中止**：坏包绝不能解到 root 目录里再谈别的。
        # 清单用标准 sha256sum 格式（`<hash>  <文件名>`），只认第一个
        # .tar.gz 条目 —— 发布流程约定清单里只放这一个。
        if [ -n "$sum_url" ]; then
            info "校验安装包 sha256 ..."
            if ! fetch_url "$sum_url" "${dest}/sha256sums.txt" 60; then
                rm -rf "$dest"
                error "取不到 sha256 清单，无法校验安装包"
                error "清单 URL: ${sum_url}"
                error "该版本可能没有发布带校验的安装包"
                warn "如需跳过校验，请改用 --local <path> 从本地安装"
                die "拒绝安装未经校验的安装包"
            fi
            local expect actual
            expect="$(awk '$2 ~ /\.tar\.gz$/ {print $1; exit}' "${dest}/sha256sums.txt" | tr -d '\r')"
            actual="$(sha256_of "$archive")"
            if [ -z "$expect" ] || [ "$expect" != "$actual" ]; then
                rm -rf "$dest"
                error "sha256 校验失败，拒绝安装"
                error "期望: ${expect:-<清单里没有 .tar.gz 条目>}"
                error "实际: ${actual}"
                die "安装包完整性校验未通过"
            fi
            ok "sha256 校验通过"
        else
            # main 是开发分支，没有 release 资产 ⇒ 无清单可比。
            # 开发分支本来就不保证可重现，标醒目警告而不是直接拒绝
            # （拒绝会把「装最新开发代码」这条正常路径堵死）。
            warn "main 是开发分支，没有 sha256 清单可校验"
            warn "正式安装请用 release 版本（--version <tag>）"
        fi

        info "解压..."
        tar -xzf "$archive" -C "$dest" || die "解压项目包失败"
        return 0
    fi
    error "下载 URL: ${url}"
    return 1
}

# 在解压目录里定位项目根（同时有 backend/ 和 frontend/ 的那一层）。
#
# GitHub 打包的层级不固定，四种布局都要认：
#   a) base_dir 本身就是项目根
#   b) base_dir/<项目名> 是项目根
#   c) base_dir/<任意子目录> 是项目根
#   d) base_dir/<归档名>/<项目名> 是项目根
#      ← codeload 真机就是这个（2026-12-14 在 .163 实测踩中）：
#        codeload 解出 ghost-firewall-main/，项目根还在它下面一层，
#        只认一层的旧实现三种布局全不匹配 ⇒ 全新机一条命令装不上。
# 都找不到返回非 0。
locate_project_root() {
    local base="$1" d
    [ -n "$base" ] || return 1
    # glob 没匹配上时原样保留（POSIX sh 行为），[ -d ] 会把它挡掉。
    for d in "${base}" "${base}"/*/ "${base}"/*/*/; do
        d="${d%/}"
        [ -d "$d" ] || continue
        if [ -d "${d}/backend" ] && [ -d "${d}/frontend" ]; then
            printf '%s\n' "$d"
            return 0
        fi
    done
    return 1
}

# 只拷运行必需的产物到安装目录。
#
# 不拷 tests/、.git/、报告/、01-代码/：对运行一点用没有，
# 却会把设备上仅剩 80MB 的 overlay 撑爆（2026-12-13 在 .163 实测）。
# 运行时产物（__pycache__ / *.pyc）同样不带。
copy_runtime_files() {
    local src="$1" dst="$2" item
    [ -d "$src" ] || return 1
    mkdir -p "$dst"
    for item in backend frontend setup; do
        [ -d "${src}/${item}" ] || continue
        cp -r "${src}/${item}" "$dst/"
    done
    for item in VERSION README.md CHANGELOG.md; do
        [ -f "${src}/${item}" ] || continue
        cp "${src}/${item}" "$dst/"
    done
    # 源目录里带缓存的话（本地仓库常有），拷完顺手清掉。
    find "$dst" -name '__pycache__' -type d -prune -exec rm -rf '{}' \; 2>/dev/null || true
    find "$dst" -name '*.pyc' -type f -exec rm -f '{}' \; 2>/dev/null || true
}

# 单文件远程执行自举：把项目整棵树从 GitHub 拉下来，再用仓库里的 setup.sh 接着装。
#
# 触发场景：sh /tmp/setup.sh（手上只有一个文件，没有 backend/、frontend/）。
# 全新 OpenWrt 上 github.com 主站直连超时，codeload.github.com 直连很快
# ⇒ 主下载源用 codeload，github.com 的 archive 地址留作备用。
#
# 临时目录放 /tmp：设备上 /overlay 只剩 80MB，/tmp 有 490MB。
# 目录名带固定前缀，on_exit 靠它识别并清理。
bootstrap_from_github() {
    local tag="${ARG_VERSION:-main}"
    local tmp_dir proj_dir
    tmp_dir="$(mktemp -d /tmp/nftweb-bootstrap.XXXXXX 2>/dev/null)" \
        || die "在 /tmp 下建临时目录失败"
    # 立刻登记：后面任何一步失败退出，on_exit 都得把它清掉。
    export _NFTWEB_BOOTSTRAP_TMP="$tmp_dir"

    info "从 GitHub 拉取项目包（${tag}）..."
    download_project_pack "$tag" "$tmp_dir" \
        || die "从 GitHub 下载项目包失败（两个源都试过了）"

    proj_dir="$(locate_project_root "$tmp_dir")" \
        || die "解压后没找到项目目录（缺 backend/ 或 frontend/）"
    [ -f "${proj_dir}/setup/setup.sh" ] || die "项目包里没有 setup/setup.sh"

    export _NFTWEB_BOOTSTRAPPED=1
    info "自举完成，改用仓库里的 setup.sh 继续安装: ${proj_dir}"
    # 换仓库里的脚本接着装：它知道自己的路径，部署阶段直接用本地目录。
    exec sh "${proj_dir}/setup/setup.sh" --local "$proj_dir" "$@"
}

deploy_project() {
    info "========== 部署项目 =========="

    # ⚠️ 目标目录已存在时**不再静默跳过**（2026-10-31 改）。
    #
    #   旧行为：目录非空且非交互 ⇒ 打一句 warn 就 return。
    #   后果是用户看到"安装完成"，设备上跑的还是**旧代码** ——
    #   而用户以为自己装的是新版本。这种"假成功"比直接失败更难查。
    #
    #   新行为：默认覆盖。安装目录里只有代码，配置/口令/密钥都在
    #   /etc/nftables，覆盖代码动不到它们。交互模式下仍然问一次，
    #   避免手滑覆盖掉正在调试的现场。
    if [ -d "$INSTALL_DIR" ] && [ "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
        if [ "$ARG_FORCE" -ne 1 ] && is_interactive; then
            echo -e "${YELLOW}目标目录 ${INSTALL_DIR} 已存在且非空。${NC}"
            printf "是否覆盖？[y/N] "
            read -r answer
            case "$answer" in
                y|Y|yes|YES) ;;
                *) warn "跳过项目部署（目标目录已存在）"; return ;;
            esac
        else
            info "目标目录已存在，将覆盖安装目录（配置与凭据在 ${CONFIG_DIR}，不受影响）"
        fi
    fi

    # 优先使用本地路径
    if [ -n "$ARG_LOCAL" ]; then
        info "从本地路径安装: ${ARG_LOCAL}"
        local src_root
        src_root="$(locate_project_root "$ARG_LOCAL")" \
            || die "本地路径缺少 backend/ 或 frontend/ 目录: ${ARG_LOCAL}"
        mkdir -p "$INSTALL_DIR"
        copy_runtime_files "$src_root" "$INSTALL_DIR"
        # 记下本次装进去的版本。
        # 「已完成」判据要靠它比对：版本不同 ⇒ 阶段自动重做，
        # 否则"重跑一遍"会把新版本悄悄跳过。
        # 源目录的 VERSION 优先（copy_runtime_files 已经拷过去了）；
        # 源里没有、但脚本自己知道版本时才补写 ——
        # 绝不用 unknown 覆盖真实版本号。
        if [ ! -f "${INSTALL_DIR}/VERSION" ] && [ "$VERSION" != "unknown" ]; then
            printf '%s\n' "$VERSION" > "${INSTALL_DIR}/VERSION"
        fi
        ok "✅ 本地部署完成"
        remove_obsolete_files
        restart_panel_service
        return
    fi

    # GitHub 安装
    local tag="${ARG_VERSION:-main}"
    local tmp_dir src_dir=""
    tmp_dir="$(mktemp -d)"

    info "下载 ${PROJECT_NAME} ${tag} ..."
    if download_project_pack "$tag" "$tmp_dir"; then

        # 找解压后的项目根（GitHub 打包的层级不固定，交给 locate_project_root 认）
        src_dir="$(locate_project_root "$tmp_dir")" || src_dir=""
        if [ -z "$src_dir" ]; then
            error "解压后未找到项目目录（缺 backend/ 或 frontend/）"
            rm -rf "$tmp_dir"
            return 1
        fi

        mkdir -p "$INSTALL_DIR"
        copy_runtime_files "$src_dir" "$INSTALL_DIR"

        rm -rf "$tmp_dir"
        # 版本：源包里的 VERSION 优先（copy_runtime_files 已经拷过去了）；
        # 源里没有、但脚本自己知道版本时才补写 —— 绝不用 unknown 覆盖真实版本号。
        if [ ! -f "${INSTALL_DIR}/VERSION" ] && [ "$VERSION" != "unknown" ]; then
            printf '%s\n' "$VERSION" > "${INSTALL_DIR}/VERSION"
        fi
        ok "✅ 项目部署完成 (${tag})"
        remove_obsolete_files
        restart_panel_service
    else
        rm -rf "$tmp_dir"
        error "从 GitHub 下载失败（两个源都试过了：仓库可能尚未公开或版本不存在）"
        error "错误详情：请检查网络连接或确认版本 ${tag} 是否存在"
        warn "请使用 --local <path> 从本地安装"
        die "❌ 无法获取项目文件"
    fi
}

# ============================================================
# 6. 初始化配置
# ============================================================
init_config() {
    info "========== 初始化配置 =========="

    mkdir -p "$CONFIG_DIR"

    if [ -f "$CONFIG_FILE" ]; then
        ok "配置文件已存在，跳过: ${CONFIG_FILE}"
        return
    fi

    # init_config 在 setup_nftables 之前运行，需要自行检测接口
    if [ -z "$LAN_IFACE" ]; then
        LAN_IFACE="$(uci -q get network.lan.device 2>/dev/null || uci -q get network.lan.ifname 2>/dev/null || echo 'br-lan')"
    fi
    if [ -z "$WAN_IFACE" ]; then
        WAN_IFACE="$(detect_wan_iface "$LAN_IFACE")"
        if [ -z "$WAN_IFACE" ]; then
            warn "未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内），WAN 接口留空"
        fi
    fi

    local lan_subnet4 broadcast4 router_ip4 trusted_ip4 trusted_ip6
    local lan_broadcast4 lan_host4
    lan_subnet4="" broadcast4="" router_ip4=""
    lan_broadcast4="" lan_host4=""

    # 掩码必须带、必须是单值 —— 两个都会直接决定防火墙的放行范围。
    # 详见 detect_lan_ipv4() 的注释（旧实现为什么是部署级阻断）。
    #
    # 注意变量名对不上是故意的：探测函数产出 lan_broadcast4/lan_host4，
    # 这里再映射到 init_config 用的 broadcast4/router_ip4 —— 不能直接
    # 依赖 eval 出来的名字，否则两者一改名就静默退化成下面的兜底值。
    eval "$(detect_lan_ipv4 "$LAN_IFACE")"
    broadcast4="$lan_broadcast4"
    router_ip4="$lan_host4"

    # 兜底：探测失败时用 OpenWrt 默认网段。
    # 兜底值一律带掩码 —— 无掩码会被 _safe_cidr 归一成 /32，
    # 让 public=false 的反代只对 1 个地址开放。
    [ -z "$lan_subnet4" ] && lan_subnet4="${LAN_SUBNET4_FALLBACK:-192.168.1.0/24}"
    if [ -z "$broadcast4" ]; then
        # 按掩码算广播，不能用 "${x%.*}.255"（只对 /24 成立）
        broadcast4="$(detect_lan_broadcast4 "$lan_subnet4")"
    fi
    [ -z "$broadcast4" ] && broadcast4="${lan_subnet4%/*}"'.255'
    if [ -z "$router_ip4" ]; then
        # 网关地址：网络地址 + 1（192.168.1.0/24 → 192.168.1.1）
        router_ip4="$(detect_lan_ipv4_gateway "$lan_subnet4")"
    fi
    [ -z "$router_ip4" ] && router_ip4="192.168.1.1"

    # 自动检测信任 IP（LAN 网关 IP）
    trusted_ip4="$router_ip4"

    # 自动检测 IPv6 信任 IP（ULA 前缀或 LAN IPv6 地址）
    trusted_ip6="$(ip -6 addr show "$LAN_IFACE" 2>/dev/null | grep 'inet6.*fd' | awk '{print $2}' | head -1 | cut -d/ -f1 || echo '')"

    # 自动检测 IPv6 前缀
    local wan_prefix6 ula_prefix6
    if [ -n "$WAN_IFACE" ]; then
        wan_prefix6="$(ip -6 addr show "$WAN_IFACE" 2>/dev/null | grep 'inet6.*global' | awk '{print $2}' | head -1 | cut -d/ -f1 || true)"
    else
        wan_prefix6=""
    fi
    ula_prefix6="$(ip -6 addr show "$LAN_IFACE" 2>/dev/null | grep 'inet6.*fd' | awk '{print $2}' | head -1 | cut -d/ -f1 || echo '')"

    # 随机端口敲门
    local k1=$((RANDOM % 50000 + 10000))
    local k2=$((RANDOM % 50000 + 10000))
    local k3=$((RANDOM % 50000 + 10000))
    local k4=$((RANDOM % 50000 + 10000))

    # 注意：下面的 heredoc 是未加引号的 <<EOF（需要 ${} 展开），
    # 所以 heredoc 内部绝对不能出现 # 注释行 —— 它们会被原样写进 JSON 文件，
    # 导致配置变成非法 JSON；load_config() 会判定损坏、删掉原文件并静默回退
    # DEFAULT_CONFIG（敲门端口退回 1/2/3/4、trusted_ip4 变成错的值）。
    # 需要解释的字段请写在这里（heredoc 之外）。
    #
    #   access_mode      只有 "lan"（LAN 全放行）和 "trusted"（LAN 默认丢包）两个合法值。
    #                     早前这里写的是 "knock"，一个从未实现的模式，会让模板走 trusted
    #                     分支，装完 LAN 默认全丢包，除白名单外谁都打不开面板。
    #   lan_allowed_ports 放行面板真实监听的 HTTPS 端口 5443。
    #                     v0.8.0 已删除后端的 5000 跳转器（它自 10-01 起就被
    #                     policy drop 拦住，从未可达），面板现在只有 5443 一个入口。
    #   trusted_ip4/6     用数组形式，与后端 _ip_set() 兼容。
    #   auth_api_port     认证网关（进程 B）监听 127.0.0.1 的端口。
    #                     **只有这一处来源**：面板写它，网关 init 脚本
    #                     （backend/nftables-web-auth.init 的 get_port()）
    #                     从这份配置读出来，作为 AUTH_API_PORT 传给网关进程。
    #                     改了它必须**重启网关进程**才生效 —— 端口是进程
    #                     启动时绑定的，不是每个请求现读配置。
    cat > "$CONFIG_FILE" <<EOF
{
    "wan_if": "${WAN_IFACE}",
    "wan_if_mode": "auto",
    "lan_if": "${LAN_IFACE}",
    "router_ip4": "${router_ip4}",
    "router_ip6": "",
    "auth_api_port": 8444,
    "knock1_port": ${k1},
    "knock2_port": ${k2},
    "knock3_port": ${k3},
    "knock4_port": ${k4},
    "whitelist_timeout": 3600,
    "manual_whitelist_timeout": 600,
    "forward_rules": [],
    "trusted_ip4": ["${trusted_ip4}"],
    "trusted_ip6": ["${trusted_ip6}"],
    "foreign_scan_log": false,
    "ipv6_wan_lan_log": false,
    "wan_drop_log": false,
    "lan_drop_log": false,
    "forward_log": false,
    "lan_subnet4": "${lan_subnet4}",
    "lan_broadcast4": "${broadcast4}",
    "ula_prefix6": "${ula_prefix6}",
    "wan_prefix6": "${wan_prefix6}",
    "access_mode": "lan",
    "lan_allowed_ports": [22, 5443],
    "china_ip_block": false,
    "reverse_proxy": {
        "rules": [],
        "certificates": [],
        "settings": {
            "http_redirect_enabled": true,
            "hsts_enabled": true,
            "tls_min_version": "TLSv1.2",
            "auto_reload_nginx": true
        }
    }
}
EOF

    # 0640 而不是 0600：网关（uid 1000 nftweb）是**独立进程**，要读这份
    # 配置（会话 TTL / LAN 豁免 / 令牌世代号都在里面）。它读不到时会
    # **静默回退到默认值**（auth_gateway.py 的 load_gateway_config 注释：
    # 读失败返回空 dict）—— 不报错，只是行为跟配置对不上，最难查。
    #
    # 属组此刻多半还没建（nftweb 由 init 脚本创建），所以 chgrp 失败不致命
    # —— 网关 init 脚本启动前会把这份文件再修一次（它也在组可读名单里）。
    #
    # 但「组已经存在却还是 chgrp 失败」是另一回事：那份文件会以
    # 0640 root:root 留在盘上，网关读不到（降权后的 nftweb 不在 root 组里），
    # 而网关读不到配置是**静默回退默认值** —— 不报错，只是行为跟配置对不上。
    # 这种失败不能默默咽掉。
    chmod 640 "$CONFIG_FILE"
    if ! chgrp nftweb "$CONFIG_FILE" 2>/dev/null; then
        if grep -q '^nftweb:' /etc/group 2>/dev/null; then
            warn "⚠️ 配置文件属组没能设成 nftweb（${CONFIG_FILE}），降权后的网关读不到它"
            warn "    网关 init 脚本启动时会修正这份文件的属组，但在此之前网关用的是默认配置"
        fi
        # 组还不存在 = 全新安装，属正常（init 脚本开机时建组并修正属组）
    fi
    ok "✅ 配置文件已生成: ${CONFIG_FILE}"
    echo -e "${YELLOW}  访问地址: https://${router_ip4}:5443  （HTTPS，自签证书需手动信任）${NC}"
    echo -e "${YELLOW}  注意: 面板仅局域网可达，公网入口尚未启用${NC}"
    echo -e "${YELLOW}  安全模式: 端口敲门（${k1}-${k2}-${k3}-${k4}）${NC}"
    echo -e "${YELLOW}  请登录后修改敲门端口！${NC}"
}

# ============================================================
# 7. init.d 服务
# ============================================================
ensure_ubus() {
    if ! ubus list >/dev/null 2>&1; then
        warn "ubus 不可用，尝试启动 ubusd..."
        ubusd 2>/dev/null
        sleep 1
        if ! ubus list >/dev/null 2>&1; then
            warn "ubus 仍不可用，init.d 服务可能无法正常工作"
        else
            ok "ubusd 已启动"
        fi
    fi
}

# ============================================================
setup_service() {
    info "========== 配置服务 =========="

    if [ -f "$INITD_SCRIPT" ]; then
        ok "服务脚本已存在: ${INITD_SCRIPT}"
    else
        local init_src="${INSTALL_DIR}/backend/nftables-web.init"
        if [ -f "$init_src" ]; then
            cp "$init_src" "$INITD_SCRIPT"
            chmod 755 "$INITD_SCRIPT"
            ok "服务脚本已创建: ${INITD_SCRIPT}"
        else
            warn "源脚本不存在: ${init_src}，跳过"
        fi
    fi

    # ── 认证服务（进程 B，v0.8.0+）────────────────────────────
    # 独立进程、独立 init、独立配置，只监听 127.0.0.1。
    # 没装起来不会影响面板，但网关会因此 502 —— 所以要显式提示。
    local auth_init="${INSTALL_DIR}/backend/nftables-web-auth.init"
    local auth_initd="$AUTH_INITD_SCRIPT"
    if [ -f "$auth_init" ]; then
        cp -f "$auth_init" "$auth_initd"
        chmod 755 "$auth_initd"
        /etc/init.d/nftables-web-auth enable 2>/dev/null
        if /etc/init.d/nftables-web-auth restart >/dev/null 2>&1; then
            ok "认证服务已启动（127.0.0.1，公网不可达）"
        else
            warn "❌ 认证服务启动失败 —— 网关将全部 502，请检查 /var/log/nftables-web-auth-gateway.log"
        fi
    else
        warn "未找到 auth.init，跳过认证服务安装"
    fi

    /etc/init.d/nftables-web enable 2>/dev/null && ok "开机自启已启用"
    /etc/init.d/nftables-web restart 2>/dev/null && ok "✅ 服务已启动" || warn "❌ 服务启动失败，请检查日志"
}

# ============================================================
# 遗留备份的归位
# ============================================================
#
# 为什么需要这一步：
#   2026-11-10 在 .232 真机上发现 /etc/init.d/ 里躺着一个
#   `nftables-web.bak.1793432750` —— 旧版 init 脚本的副本。
#   它是 10-31 一次手工升级留下的（**当前 setup.sh 并不生成它**），
#   但它躺在系统目录里，两个问题：
#     · /etc/init.d 是系统目录，项目把自己的备份放这儿是越界；
#     · 「装了什么服务」的判断会把它扫进去 ⇒ 面板的服务清单里
#       多出一个不存在的服务（本轮已在采集器里加了一道过滤，
#       但根子上的清理还是要做）。
#
# 挪到哪：${CONFIG_DIR}/backup/ —— 项目自己的目录。
# 为什么不是删：备份的价值在于「万一要回滚」；删了就找不回来了。
#
# ⚠️ 只动**普通文件**，不动目录与软链：
#   正常情况下 /etc/init.d 里可能有软链（某些发行版用它做开关），
#   乱动会直接把服务弄坏。
relocate_initd_backups() {
    local moved=0
    local f base
    if [ ! -d /etc/init.d ]; then
        return 0
    fi
    if ! mkdir -p "${CONFIG_DIR}/backup"; then
        warn "⚠️ 建不出 ${CONFIG_DIR}/backup，遗留备份保持原样"
        return 0
    fi
    chmod 700 "${CONFIG_DIR}/backup" 2>/dev/null || true
    for f in /etc/init.d/*.bak*; do
        if [ ! -e "$f" ]; then
            continue
        fi
        if [ ! -f "$f" ] || [ -L "$f" ]; then
            continue
        fi
        base="$(basename "$f")"
        if mv "$f" "${CONFIG_DIR}/backup/" 2>/dev/null; then
            moved=$((moved + 1))
            ok "遗留备份已归位: ${base} → ${CONFIG_DIR}/backup/"
        else
            warn "⚠️ 挪不动 ${base}，请手工处理"
        fi
    done
    if [ "$moved" -eq 0 ]; then
        ok "没有遗留的 init.d 备份"
    fi
    return 0
}

# ============================================================
# 8.5 接口名钉定（按 MAC 把网卡钉成固定名字）
# ============================================================
#
# 治的是「重启后 ethN 对应的物理口会漂」：
#   Linux 按**驱动上报顺序**给网卡编号，不是按 PCI 槽位也不是按 MAC。
#   .232 实测：第三张 vNIC 开机 5.9 天后才被内核 enable，于是拿到 eth2；
#   下次开机顺序变了，eth0/eth1/eth2 就重新洗牌。
#   而 /etc/config/network 里绑的是**名字** ⇒ 名字一漂，配置就指错口了。
#
# 做法：记一张「MAC → 固定名」表，开机时按 MAC 找回接口并改名。
#   固定名 = **首次见到时的名字**，也就是当前 /etc/config/network 里绑的那个 ——
#   这样不用改任何现有配置，只是把「名字」和「物理口」的绑定固定下来。
install_iface_pin() {
    info "========== 接口名钉定 =========="

    if [ ! -f "$IFACE_PIN_SCRIPT" ]; then
        warn "⚠ 找不到 ${IFACE_PIN_SCRIPT}，跳过接口名钉定"
        return 0
    fi
    if [ ! -f "$IFACE_PIN_MAPGEN" ]; then
        warn "⚠ 找不到 ${IFACE_PIN_MAPGEN}，跳过接口名钉定"
        return 0
    fi
    chmod 755 "$IFACE_PIN_SCRIPT" "$IFACE_PIN_MAPGEN" 2>/dev/null || true

    # ── 1. 生成/刷新映射表：MAC → 固定名 ──
    #
    # 固定名 = 每块卡**第一次被看到时**的名字。
    # 好处：现有 /etc/config/network 一个字都不用改 ——
    #       配置里绑的就是这些名字，钉住之后名字不再漂，配置就一直指对卡。
    #
    # ⚠ 刷新必须在「名字还正确」的时刻做（见 setup/iface-pin-map.sh 的注释）：
    #   漂移已经发生之后再刷新 ⇒ 会把错名字固化成"正确名字"，比不刷更糟。
    mkdir -p "$(dirname "$IFACE_PIN_MAP")" 2>/dev/null || true
    chmod 750 "$(dirname "$IFACE_PIN_MAP")" 2>/dev/null || true
    if ! "$IFACE_PIN_MAPGEN" "$IFACE_PIN_MAP"; then
        warn "⚠ 映射表生成失败，接口名钉定降级为不生效"
    fi

    # ── 2. 装 init 兜底（START=15，卡在 boot S10 与 network S20 之间）──
    #
    # 为什么必须 START=15：
    #   netifd 读 /etc/config/network 时，里面绑的 'eth0'/'eth1' 必须已经
    #   对应到正确的物理卡 ⇒ 钉名必须发生在 netifd 起来**之前**。
    #   boot(S10) 之后网卡已出现，network(S20) 之前 netifd 还没起
    #   ⇒ 那时系统里没有任何桥，改名绝对安全。
    #   运行期改名会拆桥 ⇒ 桥变空桥 ⇒ 桥上的 IP 掉 ⇒ 整机断网（.232 实测）。
    #
    # 为什么挂 procd 的 reload 触发器：
    #   用户在 LuCI 里往 br-lan 加/减成员口 ⇒ /etc/config/network 变了
    #   ⇒ 新加入的口必须立刻记进映射表，否则下次重启它照样漂。
    #   procd_add_reload_trigger "network" 就是为此挂的
    #   （/etc/init.d/network 自己也是这么用的）。
    #
    # ⚠ 为什么**不**用 hotplug 钩子（2026-11-15 实测后改的设计）：
    #   hotplug 的 add 事件是**逐个网卡**触发的 ⇒ 网卡还没全部出现时
    #   就开始改名 ⇒ 一半网卡在、一半不在，改名结果不确定。
    #   init 脚本在 S15 跑，那时所有网卡都已出现 ⇒ 结果确定。
    cat > "$IFACE_PIN_INITD" <<'INITD_EOF'
#!/bin/sh /etc/rc.common
# 接口名钉定 —— 开机时按 MAC 把网卡改名成固定名字。
#
# 必须在 network(S20) **之前**跑完：netifd 读 /etc/config/network 时，
# 里面绑的 'eth0'/'eth1' 必须已经对应到正确的物理卡。
#
# 用 START=15：晚于 boot(S10，网卡已出现)，早于 network(S20)。
# 那时 netifd 还没起 ⇒ 系统里没有任何桥 ⇒ 改名绝对安全。
# 运行期改名会拆桥 ⇒ 桥变空桥 ⇒ 桥上的 IP 掉 ⇒ 整机断网（.232 实测）。
USE_PROCD=1
START=15

start_service() {
    /opt/nftables-web-v2/setup/iface-pin.sh /etc/nftables/iface-pin.json
}

reload_service() {
    /opt/nftables-web-v2/setup/iface-pin-map.sh /etc/nftables/iface-pin.json
}

service_triggers() {
    # /etc/config/network 一变（用户改了 LAN 成员口）就刷新映射表。
    # ⚠ 只刷新映射表，**不**改名 —— 运行期改名会拆桥。
    procd_add_reload_trigger "network"
}
INITD_EOF
    chmod 755 "$IFACE_PIN_INITD" 2>/dev/null || true
    mkdir -p /etc/rc.d 2>/dev/null || true
    ln -sf "$IFACE_PIN_INITD" /etc/rc.d/S15nftables-iface-pin 2>/dev/null || true
    # procd 服务要先 enable，注册时才会挂上 reload 触发器
    /etc/init.d/nftables-iface-pin enable 2>/dev/null || true

    ok "接口名钉定已就位"
    ok "  映射表: ${IFACE_PIN_MAP}"
    ok "  钉名脚本: ${IFACE_PIN_SCRIPT}"
    ok "  init 兜底: ${IFACE_PIN_INITD} (S15)"
    return 0
}

# ============================================================
# 8. nftables 基础配置（自动检测接口）
# ============================================================
setup_nftables() {
    info "========== nftables 基础配置 =========="

    if [ -f "$NFTABLES_CONF" ]; then
        ok "nftables 配置已存在，跳过: ${NFTABLES_CONF}"
        return
    fi

    # 自动检测网络接口（与后端 wan_detect.py 一致的四级判定）
    LAN_IFACE="$(uci -q get network.lan.device 2>/dev/null || uci -q get network.lan.ifname 2>/dev/null || echo 'br-lan')"
    WAN_IFACE="$(detect_wan_iface "$LAN_IFACE")"
    if [ -z "$WAN_IFACE" ]; then
        warn "未检测到独立 WAN 口（当前物理网卡均在 LAN 桥内），WAN_IFACE 留空"
    fi

    info "检测到 WAN 接口: ${WAN_IFACE:-（无独立 WAN 口）}"
    info "检测到 LAN 接口: ${LAN_IFACE}"

    mkdir -p "$(dirname "$NFTABLES_CONF")"

    local wan_define_line wan_masq_line
    if [ -n "$WAN_IFACE" ]; then
        wan_define_line="define WAN_IFACE = ${WAN_IFACE}"
        wan_masq_line="        oifname \$WAN_IFACE masquerade"
    else
        wan_define_line="# 未检测到独立 WAN 口，不生成 WAN_IFACE 定义"
        wan_masq_line="        # 未检测到独立 WAN 口，跳过 WAN NAT 伪装"
    fi

    cat > "$NFTABLES_CONF" <<NFT
#!/usr/sbin/nft -f

# nftables-web-v2 引导配置
# 由 setup.sh 自动生成
#
# 这是一份「安装过渡期兜底」规则，不是最终防火墙：
# 装好之后由 /etc/nftables.d/99-custom-rules.nft（面板生成）接管整表。
#
# 两条硬约束，改动前务必理解：
# 1. 绝不能写 \`flush ruleset\` —— 会清空 fw4 正在生效的 table inet fw4，
#    造成装机瞬间路由器无防火墙。
# 2. 绝不能出现无 \`iifname\` 限制的 \`dport ... accept\` —— 那样等于把
#    SSH(22) 和管理面板对公网全开，与本项目「端口敲门才能放行」的设计矛盾。

define LAN_IFACE = ${LAN_IFACE}
${wan_define_line}

table inet filter {
    # 服务端口集合（仅供排查参考，input 链不按此放行 WAN 流量）
    set tcp_services {
        type inet_service
        elements = { 22, 5443 }
    }

    set udp_services {
        type inet_service
        elements = { 53, 67, 68 }
    }

    chain input {
        type filter hook input priority 0; policy drop;

        # 允许已建立的连接
        ct state established,related accept

        # 允许环回接口
        iif lo accept

        # 允许 ICMP
        ip protocol icmp accept
        ip6 nexthdr icmpv6 accept

        # 允许 LAN（含 LAN 侧的 SSH 22 / 面板 5443 / DHCP / DNS）
        iifname \$LAN_IFACE accept

        # 注意：这里刻意不写 \`tcp dport @tcp_services accept\`。
        # LAN 已由上一行全放行，这条规则唯一的作用就是把 22/5443 暴露到 WAN。
        # WAN 侧只保留 established/related，公网服务一律由面板的敲门规则处理。

        # 记录并丢弃其他
        log prefix "[nftables DROP] " drop
    }

    chain forward {
        type filter hook forward priority 0; policy drop;

        ct state established,related accept
        iifname \$LAN_IFACE accept
        log prefix "[nftables FWD DROP] " drop
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}

# NAT
table nat {
    chain prerouting {
        type nat hook prerouting priority dstnat;
    }

    chain postrouting {
        type nat hook postrouting priority srcnat;
${wan_masq_line}
    }
}
NFT

    chmod 644 "$NFTABLES_CONF"
    ok "nftables 引导配置已生成: ${NFTABLES_CONF}"

    # 尝试加载规则（用 -c 先预检语法，避免半截规则生效）
    if nft -c -f "$NFTABLES_CONF" 2>/dev/null; then
        if nft -f "$NFTABLES_CONF" 2>/dev/null; then
            ok "✅ nftables 引导规则已加载"
        else
            warn "❌ nftables 引导规则加载失败，fw4 仍在生效（未受影响）"
        fi
    else
        warn "❌ 引导规则语法错误，已跳过加载，fw4 仍正常生效"
    fi
}

# ============================================================
# 8b. 关闭 LuCI 的 80/443
#
# 80/443 属于 OpenWrt 自带的 LuCI（nginx._lan / nginx._redirect2ssl），
# 不是本项目的反代 —— 本项目在 8443。个人宽带用不上 LuCI，部署时直接关掉，
# 公网上就少两个监听口。之后仍可在面板里随时打开（配置项 luci_enabled）。
#
# 三个关键点（.224 真机踩出来的）：
#   1. 这个 uci-nginx 不认 section 里的 enabled 选项，只能整段摘掉
#   2. /etc/nginx/uci.conf 是软链到 /var/lib/nginx/uci.conf，
#      重新渲染要删**目标**，删软链会让 nginx_init 判假并静默回落到
#      /etc/nginx/nginx.conf
#   3. 本项目网关的 8443 走 conf.d/*.conf（模板里无条件 include），
#      与 LuCI 无关；关完必须确认 8443 还在听，否则立刻还原
# ============================================================
close_luci_ports() {
    local conf="/etc/config/nginx"
    local rendered="/var/lib/nginx/uci.conf"

    # ── uhttpd 版 LuCI（OpenWrt 24.10+ / 25.12）──────────────
    #
    # 2026-10-20 在 .166（OpenWrt 25.12.5）实测：LuCI **不再由 nginx 提供**，
    # 而是由 **uhttpd** 提供，80/443 全被 uhttpd 占着；
    # /etc/config/nginx 里**根本没有** _lan / _redirect2ssl 段。
    #
    # ⇒ 下面那段「grep 不到 _lan ⇒ 本来就未启用」在这台机器上是**假的成功**：
    # 它会打印「LuCI 80/443 本来就未启用」然后返回 0，
    # 而 uhttpd 正开着 80/443，LuCI 界面照常能访问。
    #
    # 开关点（实测自 /etc/init.d/uhttpd）：
    #     config_get_bool enabled "$cfg" 'enabled' 1
    #     [ $enabled -gt 0 ] || return
    # ⇒ enabled=0 + commit 之后 uhttpd 开机也不起；再 stop 掉当前实例。
    local uhconf="/etc/config/uhttpd"
    if [ -f "$uhconf" ] && grep -q "/cgi-bin/luci" "$uhconf" 2>/dev/null; then
        info "检测到 uhttpd 版 LuCI（$uhconf 里有 /cgi-bin/luci）"
        if uci set uhttpd.main.enabled=0 2>/dev/null && uci commit uhttpd 2>/dev/null; then
            /etc/init.d/uhttpd stop >/dev/null 2>&1
            sleep 1
            # 复核：端口还在就是没关掉，不能报成功
            if netstat -tln 2>/dev/null | grep -qE ':80[[:space:]]|:443[[:space:]]'; then
                warn "⚠️ uhttpd 已停但 80/443 仍在监听，LuCI 未真正关闭"
            else
                ok "✅ LuCI 80/443 已关闭（uhttpd 已停，且开机不再启动）"
            fi
        else
            warn "⚠️ 改 uhttpd.main.enabled 失败，LuCI 80/443 未关闭"
        fi
    fi

    if [ ! -f "$conf" ]; then
        warn "⚠️ 找不到 $conf，跳过关闭 LuCI 80/443"
        return 0
    fi
    if ! grep -q "config server '_lan'\|config server '_redirect2ssl'" "$conf" 2>/dev/null; then
        ok "LuCI 80/443 本来就未启用"
        return 0
    fi

    # 留一份原始配置，供面板上「重新打开 LuCI」时还原
    local snap="/etc/nftables/nginx-luci.snapshot"
    mkdir -p /etc/nftables
    [ -f "$snap" ] || cp "$conf" "$snap" && chmod 600 "$snap"

    # 摘掉两个 section 整块（config 行是块首，遇到下一个 config 行即结束）
    awk '
        /^[[:space:]]*config[[:space:]]/ {
            n=$3
            gsub(/'"'"'/, "", n)
            skip = (n == "_lan" || n == "_redirect2ssl")
        }
        !skip { print }
    ' "$conf" > "$conf.nftweb.tmp" || { warn "⚠️ 生成临时配置失败，LuCI 未改动"; return 0; }
    mv "$conf.nftweb.tmp" "$conf"

    # 重新渲染：删的是渲染产物的目标，不是软链本身
    [ -f "$rendered" ] && rm -f "$rendered"
    if command -v nginx-util >/dev/null 2>&1; then
        nginx-util init_lan >/dev/null 2>&1
    fi
    if nginx -t -c /etc/nginx/uci.conf -g "daemon off;" >/dev/null 2>&1; then
        /etc/init.d/nginx reload >/dev/null 2>&1
        sleep 1
        ok "✅ LuCI 80/443 已关闭（需要时可在面板里重新打开）"
    else
        warn "❌ nginx 配置校验失败，已保持原 LuCI 配置"
        [ -f "$snap" ] && cp "$snap" "$conf"
    fi

    # 兜底：网关端口是本项目唯一的公网入口，绝不能被一起带下去。
    #
    # **只在网关确实启用时才检查**。默认配置 gateway_enabled=false，
    # 此时 8443 本来就没人听，无条件检查会把自己刚关掉的 LuCI 又还原回去 ——
    # 等于「部署后自动关闭 80/443」这个功能在该路径上静默失效。
    #
    # 配置是 JSON 文件（CONFIG_FILE），不是 uci，所以用 python3 读。
    gw_enabled=no
    gw_port=8443
    if [ -f "$CONFIG_FILE" ] && command -v python3 >/dev/null 2>&1; then
        eval "$(python3 - "$CONFIG_FILE" <<'PYEOF'
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    c = {}
print('gw_enabled=%s' % ('yes' if c.get('gateway_enabled') else 'no'))
print('gw_port=%s' % (c.get('gateway_port') or 8443))
PYEOF
)" 2>/dev/null || gw_enabled=no
    fi

    if [ "$gw_enabled" = "yes" ] && [ -f /etc/nginx/conf.d/00-nftables-web-gateway.conf ]; then
        if ! netstat -lnt 2>/dev/null | grep -q ":$gw_port "; then
            warn "❌ 关闭 LuCI 后网关 $gw_port 不在监听 —— 正在自动还原 LuCI"
            cp "$snap" "$conf"
            [ -f "$rendered" ] && rm -f "$rendered"
            command -v nginx-util >/dev/null 2>&1 && nginx-util init_lan >/dev/null 2>&1
            /etc/init.d/nginx reload >/dev/null 2>&1
        fi
    fi
}

# ============================================================
# 9. 完成提示
# ============================================================
show_summary() {
    local ip
    ip="$(ip -4 addr show br-lan 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1)"
    [ -z "$ip" ] && ip="$(ip -4 addr show 2>/dev/null | awk '/inet / && !/127.0.0.1/{print $2}' | head -1 | cut -d/ -f1)"

    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  ${PROJECT_NAME} 安装完成！${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo -e "  访问地址: ${BLUE}https://${ip}:5443${NC}（自签证书需手动信任）"
    echo -e "  版本:     v${VERSION}"
    echo -e "  配置文件: ${CONFIG_FILE}"
    echo ""
    echo -e "${GREEN}========================================${NC}"
    info "安装日志: ${LOG_FILE}"
}

# ============================================================
# main
# ============================================================
main() {
    parse_args "$@"

    # 初始化日志
    mkdir -p "$(dirname "$LOG_FILE")"
    echo "--- setup.sh started $(date) ---" > "$LOG_FILE"

    echo -e "${BLUE}nftables-web-v2 安装脚本 v${VERSION}${NC}"
    echo ""

    # ── 阶段 1：环境检查 ──────────────────────────────
    # 环境检查本身是"检查"，没有产物可判 ⇒ 不走 run_stage，
    # 但要把 CURRENT_STAGE 设对，失败提示才知道卡在哪。
    CURRENT_STAGE="环境检查"
    check_env

    # ── 单文件远程执行自举 ──────────────────────────────
    # 触发条件：手上只有一个 setup.sh（脚本同级没有 backend/），
    #   也就是「curl 下来的单文件直接跑」这种用法。
    #   在仓库里直接跑（setup/ 的上一级有 backend/）不走这条路径。
    if [ -z "$ARG_LOCAL" ] && \
       [ ! -d "$(dirname "$0")/../backend" ] && \
       [ "${_NFTWEB_BOOTSTRAPPED:-0}" != "1" ]; then
        bootstrap_from_github "$@"
    fi

    # ── 阶段 2~9：每个阶段都带「已完成就跳过」的判据 ──
    #
    # 顺序有讲究：依赖 → 磁盘 → acme → nginx → 代码 → 配置 → 服务 →
    # 规则 → 关 LuCI。后面的阶段依赖前面的产物，顺序不能乱。
    run_stage "依赖安装"     stage_deps_done    install_deps

    # 部署前再次检查空间
    local deploy_avail
    deploy_avail="$(df -k / | awk 'NR==2{print $4}')"
    if [ "$deploy_avail" -lt 5120 ] 2>/dev/null; then
        die "磁盘空间不足，无法部署项目文件（可用: $((deploy_avail/1024))MB，至少需要 5MB）"
    fi

    run_stage "acme.sh 证书组件" stage_acme_done    install_acme
    run_stage "nginx 配置"      stage_nginx_done   setup_nginx
    run_stage "项目文件部署"     stage_deploy_done  deploy_project
    # ⚠ 这一步**不进 run_stage**：必须无条件执行。
    #   「部署阶段被跳过」（装好了再跑一次）时，设备上的 DDNS 脚本也得跟
    #   app.py 对齐 —— 放进 deploy_project 就覆盖不到这种情况。
    #   放在这里（而不是最后）还能保证：后续阶段失败中止时，脚本已经对齐。
    regen_ddns_script
    run_stage "配置初始化"       stage_config_done  init_config
    run_stage "ubus 服务"        stage_ubus_done    ensure_ubus
    # 接口名钉定：必须排在「项目文件部署」之后（脚本在位）、
    # 「服务注册」之前（不影响服务启动）。
    # 这一阶段**只做安装不改网络** —— 真正的改名发生在下次开机时
    # （init S15，卡在 netifd 起来之前），不会当场打断现有连接。
    run_stage "接口名钉定"       stage_iface_pin_done install_iface_pin
    run_stage "服务注册与启动"   stage_service_done setup_service
    # 遗留备份的归位**不进 run_stage**：
    #   它必须**每次都跑** —— 「已完成就跳过」对它没有意义，
    #   而跳过服务注册阶段的升级机器恰恰是最可能有遗留备份的。
    relocate_initd_backups
    run_stage "nftables 引导规则" stage_nftables_done setup_nftables
    run_stage "关闭 LuCI 80/443" stage_luci_done   close_luci_ports

    show_summary

    INSTALL_COMPLETED=1
    ok "✅ 全部完成！"
}

main "$@"
