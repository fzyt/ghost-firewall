# Ghost Firewall

> 跑在 OpenWrt 路由器与 Debian / Ubuntu 云主机上的 **nftables 防火墙 Web 管理面板**
> 规则管理 · 端口敲门 / SPA · **WireGuard VPN** · 端口转发 · DDNS · **带认证的反向代理网关**

[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](./LICENSE)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-24.10%20%7C%2025.x-00c875.svg)](https://openwrt.org/)
[![Python](https://img.shields.io/badge/python-3.x-3776ab.svg)](https://www.python.org/)
[![Frontend](https://img.shields.io/badge/frontend-Alpine.js%20%2B%20Tailwind-2b8a76.svg)](./nftables-publish-v0.7.9-nospa/frontend/assets/alpine.js)
[![Version](https://img.shields.io/badge/version-v0.20.0-orange.svg)](./nftables-publish-v0.7.9-nospa/VERSION)

Ghost Firewall（原内部代号 **nftables-web-v2**）是部署在 OpenWrt 路由器或 Debian / Ubuntu 云服务器上的轻量防火墙控制台。
它把 nftables 规则的日常操作搬到一个自签证书的 HTTPS 面板里，同时把「把内网服务暴露到公网」
这件事收敛成一个 **必须先认证的单端口网关**。

**一句话：给家用 / 家庭实验室路由器与 Debian / Ubuntu 云主机用的、零构建、默认不裸露公网的防火墙控制面板。**

- **零构建** —— 纯 Python 标准库后端 + 原生前端，`git clone` 下来就能跑，没有 npm / webpack / 依赖树
- **零 CDN** —— Alpine.js 与 Tailwind 全部随包分发，前端不连任何外部域名，因此 CSP 可以开得很死
- **默认不裸奔** —— v0.8.0 起管理面板 **只在局域网或回环地址可达**，公网入口只有一个需要认证的网关

---

## 三个入口，三种暴露面

| 入口 | 地址 | 暴露面 | 用途 |
|------|------|--------|------|
| **管理面板** | `https://<路由器IP>:5443` | **仅局域网** | nftables 规则、反代配置、DDNS、日志 |
| **认证网关** | `https://<域名或公网IP>:<自定义端口>/` | 可映射公网 | 单端口汇聚所有内网服务，公网访问需认证 |
| **认证服务** | `127.0.0.1:8444` | **本机专属** | 网关的认证后端，公网不可达 |

设计上刻意分成三个进程 / 三个暴露面：面板管规则，网关管对外，认证后端只在环回口上。
公网上能看到的东西只有一个 nginx 入口，它必须先过认证。

---

## 功能一览

| 模块 | 说明 |
|------|------|
| **认证网关** | 单端口汇聚所有服务，按路径前缀区分，公网访问需认证；支持禁止 IP / 未知域名直连（`default_server` + `ssl_reject_handshake on` + `server_tokens off` + `return 444`），TLS 握手期直接断开不下发证书，可绑定网关主域名并与子域名 `host` 分发共存 |
| **端口敲门与 SPA** | 三种互斥模式：固定 4 端口、TOTP 全动态 4 端口、iOS PortKnock（DrayTek TOTP，标准 RFC 6238，2 个前置固定端口 + 2 个动态端口，4 步 TCP 纯 SYN），支持 **TCP / UDP 协议自选**（TCP 仅匹配纯 SYN），敲对才把来源 IP 加进白名单；TOTP 支持离线 `otpauth://` 二维码与 Python 客户端脚本；**SPA 单包授权**与 **fwknop 2.6.11 原生兼容**：AES-256-CBC + HMAC-SHA256、逐源限速、`/tmp` 持久化防重放、三档源 IP 校验（`source_only` / `strict_match` 双向绑定防 MITM 截包 / `packet_ip`）与停机隐身（屏蔽发往 WAN 的端口不可达 ICMP），支持导出官方格式 `.fwknoprc`（顶部空 `[default]` 全局节 + `[ghost-firewall]` 具名节、`SPA_SERVER_PROTO udp`） |
| **WireGuard VPN** | 极简 WireGuard 管理：一键初始化与新增 / 删改设备，纯 Python 离线 SVG 二维码零外链；支持 `direct` 直放与 `knock_required` 敲门 / SPA 双重隐身两种模式，`direct` 模式支持停机隐身；支持面板访问授权；`setup.sh` / `setup-linux.sh` 内置 WireGuard 依赖且开机自动拉起接口 |
| **通知渠道** | 敲门成功与 SPA 授权支持 **SMTP 邮件 + Webhook** 独立开关；Webhook 支持钉钉 / 飞书 / 企微 / Bark / 通用 JSON，并可推送 **DDNS 更新通知**（可选隐藏公网 IP） |
| **多平台支持** | OpenWrt 24.10（opkg）/ 25.x（apk），以及 **Debian / Ubuntu 云主机模式**：独立 `table inet ghost_fw` 不清 Docker 等宿主机规则，面板仅绑定 `127.0.0.1:5443` 经 SSH 隧道访问，安装时可选择放行 SSH 端口 |
| **端口转发** | TCP / UDP 转发，IPv4 / IPv6 双栈 |
| **反代管理** | Nginx 反向代理，SSL 证书（手动上传 + ACME 自动申请），多 DNS 服务商；路径改写**新建时自动探测上游**，不用手填；独立反向代理（免认证网关登录）支持 `lan_only` / `knock_required` / `public_direct` 三种访问模式 |
| **WAN IPv6 与入站加固** | 修复 WAN 口 IPv6 地址与前缀获取：精准放行链路本地 RA / NS / MLD / DHCPv6 必需控制报文、收紧公网 ICMPv6 差错类型；`syn_flood` 仅 WAN 口跳转并按源地址分桶；forward 链丢弃 `ct state invalid`；移除按 WAN 前缀误杀 LAN 主机的规则 |
| **DDNS** | 通用 DDNS + 阿里云 DDNS，多 DNS 服务商，支持 IPv6 来源地址选择 |
| **访问控制** | LAN 模式 / 信任 IP 模式 |
| **名单管理** | IP 黑白名单 |
| **国外 IP 拦截** | 自动拦截境外 IP |
| **DNS 设置** | 上游 DNS 配置、本地域名解析管理、DHCP 下发 DNS（Option 6）、LAN DNS 防绕过（拦截 / 透明劫持）及连通性测试；证书基础域名自动写入 dnsmasq |
| **防火墙状态** | nftables 规则实时查看；首页默认状态页集成 WireGuard 在线设备总览与当前已建立连接（对端地址）列表 |
| **日志管理** | 各类日志开关 + 环形缓冲上限 + 远程日志转发（logd） |
| **系统日志** | 系统日志与认证审计合并为一条时间线，带设备指纹，可按级别 / 来源筛选，导出 CSV / JSON |
| **网络接口** | PPPoE 拨号、路由器网关 IP 管理；4 级 WAN 自动判定（自动识别 PPPoE / UCI WAN / 默认路由 / 非 LAN 物理口，兼容 DSA 硬路由、VLAN 子接口、USB 网卡、无线 WWAN，过滤虚拟干扰口与单网卡防误判），并与 PPPoE 开关自动联动；多 LAN 口时提示先排除二层环路 |

更细的说明、踩坑记录和真机验证结论见
**[项目本体 README](./nftables-publish-v0.7.9-nospa/README.md)**。

---

## 快速开始

### OpenWrt（24.10 的 opkg 或 25.x 的 apk 包管理器）

一条命令安装：

```bash
wget -O /tmp/setup.sh \
  https://raw.githubusercontent.com/fzyt/ghost-firewall/main/nftables-publish-v0.7.9-nospa/setup/setup.sh
sh /tmp/setup.sh
```

脚本会自动探测包管理器、装齐依赖（python3 / flask / nftables-json / nginx-full 等）、
生成自签证书、落地配置并注册开机自启。装完访问 `https://<路由器IP>:5443` 即可。
拉取发布归档时优先 `codeload.github.com`，并支持 `GH_PROXY` 代理前缀，主源失败会自动切换备用源。

覆盖安装（重跑一遍）加 `--force`：

```bash
sh /tmp/setup.sh --force
```

### Debian / Ubuntu 云服务器

支持 Debian 11 / 12 / 13、Ubuntu 22.04 / 24.04（systemd），一条命令安装：

```bash
curl -fsSL -o /tmp/setup-linux.sh https://raw.githubusercontent.com/fzyt/ghost-firewall/main/nftables-publish-v0.7.9-nospa/setup/setup-linux.sh && sudo bash /tmp/setup-linux.sh
```

云主机模式使用独立 `table inet ghost_fw`，不会清掉 Docker 等宿主机规则；安装脚本不写宿主机现有 nftables 配置。
面板只监听 `127.0.0.1:5443`，通过 SSH 隧道访问：

```bash
ssh -L 127.0.0.1:5443:127.0.0.1:5443 <user>@<服务器IP>
# 浏览器打开 https://127.0.0.1:5443
```

安装时可用 `--ssh-port <端口>` 直放 SSH，或 `--no-ssh-open` 不直放（仅靠敲门 / 白名单进入）。

### OpenWrt 装之前值得知道的三件事

1. **overlay 至少留 80~90MB。** 实测全新安装（OpenWrt 25.12.5 x86_64，overlay 共 86.4MB）
   装完依赖 + 项目代码后已用 56MB、剩 27MB。这条是靠 `apk add --no-cache`（不落包缓存）
   和「不装 python3-pip」（52MB，改为随包携带 blinker）换来的。
2. **nginx 必须是 `nginx-full`。** 认证网关依赖 `auth_request` 模块，
   OpenWrt 的 `nginx-ssl` 不含该模块 —— 装完不报错，一开网关整片 500。
3. **弱网下 apk 的报错会骗人。** 索引文件拉到一半断线时，apk 报的是
   `python3-flask (no such package)` —— 一个纯网络问题被伪装成「仓库里没这个包」。
   `setup.sh` 会自动 `apk update` 刷新索引后重试（最多 3 次）。

---

## 安全设计

这个项目处理的是「谁能进你家路由器」，所以安全相关的取舍写得很死：

- **面板口令**用 PBKDF2-HMAC-SHA256 / 200000 轮哈希（标准库 `hashlib` 实现，不引第三方依赖）
- **认证服务只监听 `127.0.0.1`**，公网侧只有 nginx 一个入口
- **禁止 IP / 未知域名直连**：开启后由独立 `default_server` 在 TLS 握手期用 `ssl_reject_handshake on` 拒绝直连 IP、无 SNI 与未知域名，不下发证书（配合 `server_tokens off` 隐藏版本、`return 444` 拒绝 Host 篡改），可绑定网关主域名且与子域名 `host` 分发共存
- **关键文件权限**：配置 `640 root:nftweb`、会话密钥 `600 root:root`，
  且网关进程的 **gid 必须等于配置文件的组 gid** —— 读不到配置时网关会**静默退回默认值而不报错**，
  部署自检会专门验这一条
- **令牌密钥不可变**：部署脚本在替换前后比对 md5，不一致会大声报错 ——
  密钥变了 = 所有设备的网关令牌全部作废 = 用户全部要重新登录
- **只覆盖，不删除**：升级部署不碰配置、口令、密钥、限流表；
  规则集与 nginx 网关配置由面板**运行时**生成，「换代码 ≠ 生效」
- **失败自动回滚**：部署分九个阶段，任一步失败自动回滚，不重启路由器
- **严格 CSP**：前端不连任何外部域名

---

## 仓库结构

> 项目本体放在 `nftables-publish-v0.7.9-nospa/` 子目录里 —— 那是发布打包时用的目录名，
> 历史上为兼容发布流程保留了下来。

```
.
├── README.md                     # 本文件（GitHub 主页展示）
├── LICENSE                       # GPL-3.0
├── nftables-publish-v0.7.9-nospa/ # 项目本体
│   ├── setup/
│   │   ├── setup.sh              # 一键安装脚本（OpenWrt，内置 WireGuard 依赖）
│   │   ├── setup-linux.sh        # 一键安装脚本（Debian / Ubuntu 云主机，内置 WireGuard 依赖）
│   │   ├── SETUP.md              # 装机细节与 OpenWrt 25.x 已知问题
│   │   ├── vendor/               # 随包分发的 acme.sh 等第三方组件
│   │   └── knock-*.sh|.py|.ps1   # 端口敲门客户端（LAN / WAN）
│   ├── backend/
│   │   ├── app.py                # 进程 A：管理面板（5443，仅 LAN）
│   │   ├── auth_gateway.py       # 进程 B：认证 API（127.0.0.1）
│   │   ├── template_engine.py    # 规则模板引擎
│   │   ├── wg_vpn.py             # WireGuard 配置、密钥与内核接口管理
│   │   ├── qr_svg.py             # 纯 Python 离线 SVG 二维码
│   │   ├── wan_detect.py         # 4 级 WAN 接口自动判定
│   │   └── nftables-web*.init    # 两个服务的 init 脚本
│   ├── frontend/
│   │   ├── index.html            # 面板前端（Alpine.js SPA）
│   │   ├── app.js                # 面板逻辑
│   │   ├── styles.css
│   │   └── assets/               # 本地化的 alpine.js / tailwind.js / 字体
│   ├── tools/
│   │   ├── deploy.sh             # 升级部署脚本（开发机执行，SSH 驱动设备）
│   │   └── verify-fixes.sh       # 真机复验
│   └── tests/                    # 93 个 Python 行为测试（test_*.py）+ 29 个前端测试（test_*.js）+ 77 个变异脚本（mutation_check_*.py）
├── 04-文档/                      # 常见问题解决指南
├── 报告/                         # 安全审查报告、问题清单、真机测试记录
└── *.md                          # 设计文档与历史审查 / 验收报告
```

---

## 文档

| 文档 | 内容 |
|------|------|
| [项目本体 README](./nftables-publish-v0.7.9-nospa/README.md) | 功能详解、装机、升级部署、已知限制、浏览器实测方法 |
| [装机细节 SETUP.md](./nftables-publish-v0.7.9-nospa/setup/SETUP.md) | 安装过程说明与 OpenWrt 25.x 的坑 |
| [常见问题解决指南](./04-文档/常见问题解决指南.md) | FAQ |
| [设计-统一认证门户](./设计-统一认证门户.md) | 认证网关的设计方案 |
| [审查报告](./审查报告-2026-10-01.md) / [审查与修复记录](./审查与修复记录-2026-10-01.md) | 代码审查结论与修复情况 |
| [真机测试报告](./真机测试报告-2026-10-01.md) / [真机验收报告](./真机验收报告-2026-10-06.md) | 真机验证结论 |
| [问题清单](./报告/问题清单-20261029.md) | 全部已知问题与处置状态 |
| [CHANGELOG](./nftables-publish-v0.7.9-nospa/CHANGELOG.md) | 逐版本变更 |

---

## 开发与测试

```bash
cd nftables-publish-v0.7.9-nospa

# 全量回归（93 个 Python 行为测试 + 29 个前端测试 + 77 个变异脚本，零外部依赖）
bash tests/run_all.sh

# 真浏览器 e2e（playwright-core + Chromium，装在仓库外）
bash tests/run-e2e.sh setup     # 装浏览器
bash tests/run-e2e.sh probe     # 14 页逐页枚举
bash tests/run-e2e.sh click     # 逐个点击，捕获 JS 异常与 4xx/5xx
bash tests/run-e2e.sh portal    # 认证门户全链路
```

点击权限分三档，**默认只点无副作用的按钮**：`--destructive` 才点删除 / 清空 / 应用规则；
`--allow-network` 才点重启网络 / 切 PPPoE。最后这档会直接把网络搞挂，
开之前务必确认有一条带外恢复通道。

---

## License

[GPL-3.0-or-later](./LICENSE)。源码中的 SPDX 标识为 `GPL-3.0-or-later`；
随包分发的第三方组件（acme.sh 等）各自遵循其原许可，详见
[`setup/vendor/README.md`](./nftables-publish-v0.7.9-nospa/setup/vendor/README.md)。

---

## English

**Ghost Firewall** is a lightweight web control panel for nftables that runs on OpenWrt routers and Debian / Ubuntu cloud servers.

- **Zero build step** — Python standard library backend + native frontend. No npm, no bundler, no dependency tree.
- **Zero CDN** — Alpine.js and Tailwind are vendored locally, so the Content-Security-Policy can be strict.
- **Not exposed by default** — since v0.8.0 the admin panel is LAN-only (loopback-only on cloud servers);
  the single public entry point is an authenticated reverse-proxy gateway.
- **Gateway direct-IP / unknown-domain protection** — optional mode using an nginx `default_server`
  with `ssl_reject_handshake on`, `server_tokens off` and `return 444` to reject direct-IP / unknown-SNI
  connections during the TLS handshake without sending a certificate; supports binding a dedicated gateway
  domain and coexists with subdomain `host` routing.
- **Features** — firewall rules; port knocking with selectable TCP/UDP protocol, TOTP dynamic
  4-port mode (RFC 6238, including iOS PortKnock DrayTek TOTP 4-step TCP SYN compatibility) and
  fwknop 2.6.11 compatible SPA (AES-256-CBC + HMAC-SHA256, per-source rate limiting, persistent
  replay protection, three source-IP modes including strict binding against MITM preemption, and
  stealth output rules; official `.fwknoprc` export with an empty `[default]` section and a named
  `[ghost-firewall]` stanza); standalone reverse proxy (`lan_only` / `knock_required` / `public_direct`);
  notifications via independent SMTP email and Webhook channels (DingTalk, Feishu, WeCom, Bark, generic
  JSON, including optional DDNS update notifications with optional IP redaction); port forwarding, DDNS,
  DNS settings (upstream resolvers, local domain records, DHCP-provided DNS and LAN DNS anti-bypass),
  Nginx reverse proxy with ACME-managed certificates, IP allow/deny lists, geo-blocking, log management
  and export.
  Reverse-proxy path rewriting is **auto-detected when a rule is created** — no manual
  prefix or toggle to fill in.
- **WAN IPv6 and inbound hardening** — precise link-local RA / NS / MLD / DHCPv6 control-message
  allowance for WAN IPv6 address and prefix acquisition, tightened public ICMPv6 error types,
  WAN-only per-source `syn_flood` rate limiting, and `ct state invalid` drop in the forward chain.
- **WireGuard VPN** — minimal WireGuard management: one-click initialization and device
  add/edit/delete, pure-Python offline SVG QR codes with no external links, two modes
  (`direct` and `knock_required` via knock/SPA dual stealth), outage stealth in `direct`
  mode, and panel access authorization; `setup.sh` / `setup-linux.sh` include WireGuard
  dependencies and start the interface automatically at boot.
- **Firewall status integration** — the default home status page includes a WireGuard
  online-device overview and a list of current established connections (peer addresses).
- **4-level WAN detection** — automatically detects PPPoE / UCI WAN / default route /
  non-LAN physical interface, compatible with DSA hardware routers, VLAN sub-interfaces,
  USB NICs and wireless WWAN, filters virtual interfaces and avoids single-NIC
  misdetection, and syncs automatically with the PPPoE switch.
- **Platforms** — OpenWrt (24.10 / opkg or 25.x / apk) and Debian / Ubuntu cloud servers
  (dedicated `table inet ghost_fw` that leaves Docker rules intact; panel binds only to
  `127.0.0.1:5443` and is reached through an SSH tunnel; optional SSH port allowance).
- **Install** — one command on OpenWrt (24.10 / opkg or 25.x / apk):

```bash
wget -O /tmp/setup.sh \
  https://raw.githubusercontent.com/fzyt/ghost-firewall/main/nftables-publish-v0.7.9-nospa/setup/setup.sh
sh /tmp/setup.sh
```

Or one command on Debian / Ubuntu, then open the panel through an SSH tunnel:

```bash
curl -fsSL -o /tmp/setup-linux.sh https://raw.githubusercontent.com/fzyt/ghost-firewall/main/nftables-publish-v0.7.9-nospa/setup/setup-linux.sh && sudo bash /tmp/setup-linux.sh
ssh -L 127.0.0.1:5443:127.0.0.1:5443 <user>@<server-ip>
```

License: GPL-3.0-or-later.
