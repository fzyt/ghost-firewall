#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
设备基本信息采集（路由器「系统信息」页的数据源）。

为什么单独一个模块
------------------
`app.py` 已经 13500 行，再往里塞系统信息采集会让它更难读。
这个模块只做一件事：**只读地**把设备事实采出来，采不到就如实说采不到。

采集原则（这几条是硬约束，不是风格偏好）
----------------------------------------
1. **只读**：只读 `/proc`、`/sys`、`/etc` 下的文件，不写任何东西、
   不执行任何会改状态的命令。
2. **不依赖 ubus / rpcd**：OpenWrt 的 ubus 走本地 socket，
   `POST /ubus` 会被 rpcd 的 ACL 挡（`/usr/share/rpcd/acl.d/` 里
   默认没有任何规则授权 `system.*`）。面板跑在 nginx 后面、
   权限也被降过 ⇒ 走 ubus 既不可靠也不安全。
   凡是 `/proc`、`/sys`、`/etc` 能读到的，一律直接读文件。
3. **读不到就返回 None，不猜**：宁可页面上显示「未知」，
   也不要显示一个编出来的数字。
   （这一条是本轮对账反复强调的：面板说谎比面板报错更危险。）
4. **不泄露敏感信息**：本模块采集的东西**全部**可以安全地显示在页面上。
   需要敏感值的地方（如 PPPoE 密码）根本不采集。

为什么不用 `os.uname()` 拿内核版本、而要读 `/etc/openwrt_release`
------------------------------------------------------------------------
`os.uname()` 给的是**内核**版本（Linux 5.10.x），
而用户想看的是**固件**版本（OpenWrt 25.12.5）—— 两者不是一回事，
混起来显示会误导（以为固件升了，其实只是内核不同）。
两个都采，分别标清楚。

OpenWrt 上的环境差异（真机上要重点验的）
-----------------------------------------
这个采集器是为 **OpenWrt / BusyBox** 写的，但开发机是 Debian，
两者在内核接口上有几处不一致。每一条都标了兜底：

  `/proc/net/fib_trie`   依赖内核 CONFIG_FIB_TRIES，OpenWrt 上不一定开
                        ⇒ 读不到时退到 `getifaddrs`（libc 标准函数，musl 也有）
  `/sys/class/net/*/ipv4` 较新的内核（5.15+）已经没有这个目录
                        ⇒ 不用它，IPv4 走 route+fib_trie / getifaddrs
  `/proc/net/if_inet6`  IPv6 关掉时不存在 ⇒ 采不到就是空列表，不是错
  `ubus` / `rpcd`       走本地 socket，`POST /ubus` 会被 ACL 挡
                        ⇒ **完全不用**，只用 /proc /sys /etc

所有采集路径在读不到时都返回 None / 空列表，**不会抛异常** ——
「这台设备上没这个文件」是常态，不是故障。
"""
import ipaddress
import os
import re
import subprocess
import time

# ── 单个文件读取的小工具 ────────────────────────────────────
#
# 全部吞掉异常并返回 None：设备上缺文件是常态
# （不是所有部署模式都有 /etc/openwrt_release —— linux_gateway 模式就没有），
# 缺了不该让整个页面 500。


def _read_text(path, limit=200000):
    """读文本文件，失败返回 None。"""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read(limit)
    except (OSError, IOError, UnicodeError):
        return None


def _read_first_line(path):
    txt = _read_text(path, 4096)
    if not txt:
        return None
    line = txt.splitlines()[0].strip() if txt.splitlines() else ''
    return line or None


def _read_int(path):
    """读一个整数值的文件；失败、空文件、不是整数一律返回 None。

    ⚠️ **空文件不等于 0**。
    sysfs 的 `carrier` 在链路断开时是**空文件**（实测 .232 的 eth1 就是），
    读成 0 会被理解成「链路正常但没载波」，跟事实相反。
    这里统一当成「读不到」，前端显示「未知」。
    """
    v = _read_first_line(path)
    if v is None:
        return None
    try:
        return int(v)
    except ValueError:
        return None


def _listdir(path):
    """列目录；目录不存在返回空列表。"""
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


# ── 网络接口的 sysfs 属性 ─────────────────────────────────────
#
# `/sys/class/net/<名字>/` 下能读到什么（2026-11-10 真机 .232 实测）：
#
#   mtu        1500（lo 是 65536）
#   address    MAC
#   type       1 = 以太网（ARPHRD_ETHER），772 = 回环（ARPHRD_LOOPBACK）
#   ifindex    内核里的接口号
#   carrier    1 = 链路有载波。**链路断开时这个文件是空的** ⇒ 空 ≠ 0
#   master     → 符号链接，指向所属的桥（../../virtual/net/br-lan）
#   speed      链路速率；虚拟网卡是 **-1**
#   duplex     full/half；虚拟网卡是 **unknown**
#   operstate  up/down/dormant/unknown
#
# 三个「看着像数其实不是」的坑：
#
#   1. `master` 是**指向目录的符号链接** —— `cat` 会报 "Is a directory"。
#      ⇒ 必须 os.readlink() 再取 basename。
#   2. `speed = -1` 与 `duplex = unknown` **不是读失败**，
#      而是「这个接口压根没有链路速率概念」（bridge / tun / veth / QEMU 网卡都是）。
#      ⇒ 统一归一成 None，前端显示「未知」——
#      绝不能把 -1 显示成「-1 Mbps」，更不能显示 0（0 会被读成「百兆网卡」）。
#   3. `carrier` 断开时是**空文件**，不是 "0"。


def _iface_master(name):
    """接口挂在哪个桥上；不是桥成员返回 None。"""
    try:
        target = os.readlink('/sys/class/net/%s/master' % name)
    except OSError:
        return None
    base = os.path.basename(target.rstrip('/'))
    return base or None


def _iface_sysfs(name):
    """接口的 sysfs 属性集合。读不到就是 None，不猜。"""
    base = '/sys/class/net/%s' % name

    speed = _read_int(base + '/speed')
    if speed is not None and speed < 0:
        # -1 = 这个接口没有链路速率概念（bridge / 虚拟网卡）
        speed = None

    duplex = _read_first_line(base + '/duplex')
    if duplex in (None, '', 'unknown'):
        duplex = None

    return {
        'mtu': _read_int(base + '/mtu'),
        'mac': _read_first_line(base + '/address'),
        'type': _read_int(base + '/type'),
        'ifindex': _read_int(base + '/ifindex'),
        'carrier': _read_int(base + '/carrier'),
        'master': _iface_master(name),
        'speed': speed,
        'duplex': duplex,
    }


def _iface_statistics(name):
    """sysfs `statistics/` 下的错误与丢包计数。

    这几个值和 `/proc/net/dev` 的 drop 列**不是一回事**：
      · `/proc/net/dev` 的 drop = 协议栈丢的包
      · `statistics/rx_dropped`  = 网卡驱动丢的包
    两者相加才是真正的丢包，页面要分开列。
    """
    base = '/sys/class/net/%s/statistics' % name
    out = {}
    for key in ('rx_dropped', 'rx_errors', 'tx_dropped', 'tx_errors'):
        out[key] = _read_int('%s/%s' % (base, key))
    return out


# ── 固件 / 系统版本 ──────────────────────────────────────────


def collect_os_release():
    """系统版本。

    返回 dict：
      pretty_name  「OpenWrt 25.12.5」这种给人看的
      version      版本号本身
      distro       发行版名
      kernel       内核版本（与固件版本**不是一回事**，分开显示）
    """
    out = {'pretty_name': None, 'version': None, 'distro': None, 'kernel': None}

    # ── OpenWrt 专有：/etc/openwrt_release ──
    txt = _read_text('/etc/openwrt_release', 8192)
    if txt:
        # 格式：DISTRIB_ID='OpenWrt'
        #       DISTRIB_RELEASE='25.12.5'
        #       DISTRIB_REVISION='r1'
        #       DISTRIB_TARGET='x86/64'
        vals = {}
        for line in txt.splitlines():
            m = re.match(r"^(\w+)='(.*)'\s*$", line.strip())
            if m:
                vals[m.group(1)] = m.group(2)
        distro = vals.get('DISTRIB_ID')
        release = vals.get('DISTRIB_RELEASE')
        revision = vals.get('DISTRIB_REVISION')
        target = vals.get('DISTRIB_TARGET')
        if distro:
            out['distro'] = distro
            pretty = distro
            if release:
                out['version'] = release
                pretty += ' ' + release
            if revision:
                pretty += ' ' + revision
            if target:
                pretty += ' (' + target + ')'
            out['pretty_name'] = pretty

    # ── 通用发行版：/etc/os-release ──
    if not out['pretty_name']:
        txt = _read_text('/etc/os-release', 8192)
        if txt:
            vals = {}
            for line in txt.splitlines():
                m = re.match(r"^(\w+)=(.*)$", line.strip())
                if m:
                    v = m.group(2).strip().strip('"').strip("'")
                    vals[m.group(1)] = v
            name = vals.get('PRETTY_NAME') or vals.get('NAME')
            if name:
                out['pretty_name'] = name
                out['distro'] = vals.get('NAME')
                out['version'] = vals.get('VERSION_ID')

    # ── 内核版本 ──
    try:
        un = os.uname()
        out['kernel'] = '%s %s' % (un.release, un.machine)
    except Exception:
        pass
    return out


# ── CPU ──────────────────────────────────────────────────────


def collect_cpu():
    """CPU 信息。

    model    型号（读不到就是 None，不编）
    cores    逻辑核数
    mhz      主频 MHz（读不到就是 None）
    arch     架构
    """
    out = {'model': None, 'cores': None, 'mhz': None, 'arch': None}

    # 型号：ARM 上在 /proc/cpuinfo，x86 上要靠别的办法。
    txt = _read_text('/proc/cpuinfo', 65536)
    if txt:
        m = re.search(r"^model name\s*:\s*(.+)$", txt, re.M)
        if m:
            out['model'] = m.group(1).strip()
        else:
            m = re.search(r"^Processor\s*:\s*(.+)$", txt, re.M)
            if m:
                out['model'] = m.group(1).strip()
            else:
                # ARM 常见：Hardware : BCM2835 之类
                m = re.search(r"^Hardware\s*:\s*(.+)$", txt, re.M)
                if m:
                    out['model'] = m.group(1).strip()
        m = re.search(r"^cpu MHz\s*:\s*([\d.]+)", txt, re.M)
        if m:
            try:
                out['mhz'] = round(float(m.group(1)), 1)
            except ValueError:
                pass
        # 逻辑核数：processor / cpu 条目数
        n = len(re.findall(r"^processor\s*:", txt, re.M))
        if n:
            out['cores'] = n

    # 逻辑核数也可以从 /sys 数（更准，cpuinfo 在容器里可能不准）
    try:
        n = len([d for d in os.listdir('/sys/devices/system/cpu')
                 if re.match(r'^cpu\d+$', d)])
        if n:
            out['cores'] = n
    except OSError:
        pass

    try:
        out['arch'] = os.uname().machine
    except Exception:
        pass
    return out


# ── 内存 ─────────────────────────────────────────────────────


def collect_memory():
    """内存。

    total_kb  总量
    free_kb   可用（含 reclaimable 的粗略值）
    used_kb   已用
    """
    out = {'total_kb': None, 'free_kb': None, 'used_kb': None}
    txt = _read_text('/proc/meminfo', 65536)
    if not txt:
        return out
    vals = {}
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(':'):
            try:
                vals[parts[0][:-1]] = int(parts[1])
            except ValueError:
                pass
    total = vals.get('MemTotal')
    if total is None:
        return out
    out['total_kb'] = total
    free = vals.get('MemAvailable')
    if free is None:
        free = vals.get('MemFree', 0)
        # 老内核没有 MemAvailable：把 cache/reclaimable 算成可用
        free += (vals.get('Cached', 0) + vals.get('SReclaimable', 0)
                 - vals.get('Shmem', 0))
        free = max(free, 0)
    out['free_kb'] = free
    out['used_kb'] = max(total - free, 0)
    return out


# ── 存储 ─────────────────────────────────────────────────────


def collect_storage():
    """根分区与挂载点占用。

    只报**真实占用**（按 statvfs 算），不读 df 的输出 ——
    BusyBox 的 df 输出格式各版本不一致，解析它反而脆。
    """
    out = {'total_kb': None, 'used_kb': None, 'free_kb': None, 'path': '/'}
    try:
        st = os.statvfs('/')
        # f_blocks 是块数，f_frsize 是每块字节数
        block = st.f_frsize if st.f_frsize else st.f_bsize
        out['total_kb'] = st.f_blocks * block // 1024
        out['free_kb'] = st.f_bavail * block // 1024
        used = (st.f_blocks - st.f_bfree) * block // 1024
        out['used_kb'] = max(used, 0)
    except (OSError, AttributeError, ValueError):
        pass
    return out


# ── 运行时间 ─────────────────────────────────────────────────


def collect_uptime():
    """开机时长。

    返回秒数；读不到就是 None。
    """
    txt = _read_first_line('/proc/uptime')
    if not txt:
        return None
    try:
        return int(float(txt.split()[0]))
    except (ValueError, IndexError):
        return None


# ── 网络接口 ─────────────────────────────────────────────────


# `/proc/net/dev` 每行的 16 个数字列（Linux `net/core/dev.c` 的 dev_stats 格式）：
#
#   收(rx)：bytes packets errs drop fifo frame compressed multicast
#   发(tx)：bytes packets errs drop fifo colls carrier compressed
#
# ⚠️ 收发两段 **fifo 之后的列名不一样**（收是 frame，发是 colls），
#    而且 tx 段还多一个 carrier ⇒ 只能**按下标**取，不能按名字。
#    现有代码取 fields[0] / fields[8] 正好是 rx_bytes / tx_bytes —— 对的。
#
# 另有 2 行表头（"Inter-|   Receive …" 和 " face |bytes packets …"），
# 数据从**第 3 行**开始。

_DEV_COLS = (
    'rx_bytes', 'rx_packets', 'rx_errs', 'rx_drop', 'rx_fifo',
    'rx_frame', 'rx_compressed', 'rx_multicast',
    'tx_bytes', 'tx_packets', 'tx_errs', 'tx_drop', 'tx_fifo',
    'tx_colls', 'tx_carrier', 'tx_compressed',
)


def _parse_net_dev(txt):
    """`/proc/net/dev` 全文 → {接口名: {列名: 数值}}。

    列不够 16 个的行直接跳过（格式不对，不是数据）。
    单个列不是数字的，置 None 而不是丢掉整个接口 ——
    丢掉整个接口会让「这个接口有地址但没流量」变成「这个接口不存在」。
    """
    out = {}
    if not txt:
        return out
    for line in txt.splitlines()[2:]:
        if ':' not in line:
            continue
        name, rest = line.split(':', 1)
        name = name.strip()
        if not name:
            continue
        fields = rest.split()
        if len(fields) < 16:
            continue
        row = {}
        for idx, col in enumerate(_DEV_COLS):
            try:
                row[col] = int(fields[idx])
            except ValueError:
                row[col] = None
        out[name] = row
    return out


# ── 速率：两次采样差值 ────────────────────────────────────────
#
# 为什么不用「累计字节 ÷ 开机时长」：
#   那是**开机以来的平均**，不是当前流量。
#   面板上要看到「现在跑多快」，就必须有两个时间点。
#
# 为什么不开后台采样线程：
#   前端轮询一次接口 = 天然产生一个采样点。
#   采集时顺手把上一次的 (时间戳, 各接口字节数) 存下来，
#   下一次采集时算差值 ÷ 时间差 —— 零后台线程、零额外进程、零额外文件。
#
# 代价与边界（都按「宁可显示未知，不显示错的」处理）：
#   · 第一次采集没有前值 ⇒ 速率是 None ⇒ 前端显示「采样中」
#   · 两次采样间隔太短时，除法结果噪声大（1 秒内几十字节的波动会被放大）
#     ⇒ 间隔不足 _RATE_MIN_INTERVAL 秒一律不给数
#   · 累计字节变小 = 计数器回绕或接口重启 ⇒ 差值为负 ⇒ 当作无数据
#
# 这是**进程内**状态：面板重启后第一次采样同样是「采样中」，
# 这是对的 —— 跨重启的字节差没有意义（计数器可能已回绕）。

_RATE_SNAPSHOT = {}
_RATE_MIN_INTERVAL = 1.0


def _apply_rates(ifaces):
    """给接口列表补上 rx_bps / tx_bps（字节/秒），就地修改。

    调一次 = 采一次样。本次累计值存进 _RATE_SNAPSHOT，
    下次采集时与上一次比。
    """
    now = time.time()
    alive = set()
    for it in ifaces:
        name = it['name']
        alive.add(name)
        rx = it.get('rx_bytes')
        tx = it.get('tx_bytes')
        prev = _RATE_SNAPSHOT.get(name)
        it['rx_bps'] = None
        it['tx_bps'] = None
        if prev:
            dt = now - prev['t']
            if dt >= _RATE_MIN_INTERVAL:
                # 字节数变小 = 计数器回绕或接口被重启 ⇒ 不是有效样本
                if rx is not None and prev['rx'] is not None and rx >= prev['rx']:
                    it['rx_bps'] = int((rx - prev['rx']) / dt)
                if tx is not None and prev['tx'] is not None and tx >= prev['tx']:
                    it['tx_bps'] = int((tx - prev['tx']) / dt)
        _RATE_SNAPSHOT[name] = {'t': now, 'rx': rx, 'tx': tx}
    # 接口在设备上被删掉/改名了 ⇒ 别让快照无限膨胀
    for key in list(_RATE_SNAPSHOT.keys()):
        if key not in alive:
            del _RATE_SNAPSHOT[key]


def collect_interfaces():
    """网络接口清单（含累计流量、速率、链路属性）。

    刻意**只读 /proc 和 /sys**：不调 `ip`、不跑 `ifconfig`、不用 netlink ——
    `ip`/`ifconfig` 在 BusyBox 上输出格式各异且要 fork 子进程；
    netlink 的 `recv` 在某些环境下会阻塞（实测本机就卡住），
    一个「显示系统信息」的页面不该有把面板请求挂住的风险。

    地址来源：
      · IPv6 → `/proc/net/if_inet6`（直接带接口名，最干净）
      · IPv4 → `/proc/net/route` 的网段 + `/proc/net/fib_trie` 的本地地址

    速率见 `_apply_rates` 的说明（两次采样差值）。
    """
    dev = _parse_net_dev(_read_text('/proc/net/dev', 65536))
    if not dev:
        return []

    v4 = _ipv4_by_iface()
    v6 = _ipv6_by_iface()

    out = []
    for name in sorted(dev):
        if name == 'lo':
            # 回环对用户没有信息量，跳过（不是「假装它不存在」——
            # 页面展示的是「对外的接口」）。
            continue
        row = dev[name]
        item = {
            'name': name,
            'rx_bytes': row.get('rx_bytes'),
            'tx_bytes': row.get('tx_bytes'),
            'rx_packets': row.get('rx_packets'),
            'tx_packets': row.get('tx_packets'),
            'rx_errs': row.get('rx_errs'),
            'tx_errs': row.get('tx_errs'),
            'rx_drop': row.get('rx_drop'),
            'tx_drop': row.get('tx_drop'),
            'state': _iface_state(name),
            'ipv4': v4.get(name),
            'ipv6': v6.get(name),
        }
        item.update(_iface_sysfs(name))
        item.update(_iface_statistics(name))
        out.append(item)

    _apply_rates(out)
    return out


def _ipv6_by_iface():
    """`/proc/net/if_inet6` → {接口名: [地址, ...]}。

    格式（Linux v6.12 `net/ipv6/addrconf.c` 的 `if6_seq_show`）：

        seq_printf(seq, "%pi6 %02x %02x %02x %02x %8s\\n",
                   &ifp->addr, ifindex, prefix_len, scope, flags, devname);

    ⇒ 六个列依次是：**地址 / ifindex / 前缀长度 / scope / flags / 接口名**。

    ⚠️ 2026-11-09 真机实测（.232）抓到的坑：**第 4 列是 scope，不是 flags**。
    原来取的是 parts[3]（scope）⇒ 链路本地地址的 scope=0x20（RT_SCOPE_LINK）
    命中「临时地址」判断 ⇒ **fe80:: 被整条丢弃** ⇒ 面板上 IPv6 一栏永远空。
    开发机上看不出来，是因为本机的地址都是全局地址（scope=0x00）。

    flags 的位定义（`include/uapi/linux/if_addr.h`）：

        0x01 IFA_F_TEMPORARY  临时/隐私地址（不展示）
        0x02 IFA_F_NODAD
        0x04 IFA_F_OPTIMISTIC
        0x08 IFA_F_DADFAILED
        0x10 IFA_F_HOMEADDRESS
        0x20 IFA_F_DEPRECATED  已弃用（**不是**临时地址）
        0x40 IFA_F_TENTATIVE   DAD 未完成
        0x80 IFA_F_PERMANENT   永久

    ⚠️ 临时地址的位是 **0x01**，不是 0x20（0x20 是「已弃用」）。
    原来用 0x20 判临时 ⇒ 已弃用的地址被丢弃、真正的隐私地址反而留着。

    ⚠️ 只跳过「临时/隐私」这一类：已弃用（0x20）和 DAD 未完成（0x40）的地址
    仍然是这个接口上真实存在的地址，展示出来比藏起来有用。
    """
    out = {}
    txt = _read_text('/proc/net/if_inet6', 65536)
    if not txt:
        return out
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        hex_addr, _ifindex, _prefix_len, _scope, flags, iface = parts[:6]
        # 0x01 = IFA_F_TEMPORARY（RFC 4941 隐私地址）—— 不展示
        try:
            if int(flags, 16) & 0x01:
                continue
        except ValueError:
            pass
        try:
            addr = socket_inet_ntop6(hex_addr)
        except Exception:
            continue
        out.setdefault(iface, []).append(addr)
    return out


def _ipv4_by_iface():
    """`/proc/net/route` + `/proc/net/fib_trie` + `getifaddrs()` → {接口名: [地址, ...]}。

    做法：
      1. `/proc/net/route` 给出「接口 → 该接口直连的网段」
      2. `/proc/net/fib_trie` 的 Main 表里，`host LOCAL` 的地址
         属于某个网段
      3. 两者按网段匹配 ⇒ 得到「这个地址配在哪个接口上」

    比 netlink 稳（纯文件），比解析 `ip addr` 稳（不 fork）。

    ⚠️ **`/proc/net/fib_trie` 依赖内核的 CONFIG_FIB_TRIES**，
    OpenWrt 上不一定开 ⇒ 采不到时必须退到 `getifaddrs`（libc 标准函数，
    musl 也有），不能就此显示「未知」。

    ⚠️ **两个来源要「合并」，不是「二选一」**（.1 实测 2026-11-24）：
    前面第 1~3 步靠「接口的直连网段」反查地址，而 **PPPoE 这类点到点接口
    在路由表里没有直连网段**（只有默认路由）⇒ 它的公网地址那条路永远采不到。
    .1 实测：fib_trie 只给出 `br-lan`，`getifaddrs` 才给出
    `pppoe-wan` 的公网 IPv4 ⇒ 原来的「fib_trie 成功就不用 getifaddrs」
    ⇒ **WAN 口的公网 IP 永远显示不出来**（页面上一片「—」）。
    ⇒ getifaddrs 永远也要跑一趟，两边结果去重合并。
    """
    out = {}
    nets_by_iface = _direct_nets_by_iface()
    if nets_by_iface:
        for iface, addrs in _ipv4_from_fib_trie(nets_by_iface).items():
            out.setdefault(iface, []).extend(addrs)
    # getifaddrs 补齐 fib_trie 采不到的接口（最典型就是 PPPoE 的 WAN 口）
    for iface, addrs in _ipv4_by_getifaddrs().items():
        cur = out.setdefault(iface, [])
        for addr in addrs:
            if addr not in cur:
                cur.append(addr)
    return out


def _direct_nets_by_iface():
    """`/proc/net/route` → {接口名: ['网段', ...]}（只取直连网段）。"""
    nets_by_iface = {}
    txt = _read_text('/proc/net/route', 65536)
    if not txt:
        return nets_by_iface
    for line in txt.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        iface = parts[0]
        dest = parts[1]
        mask = parts[7]
        if dest == '00000000' or mask == '00000000':
            # 默认路由或掩码为 0 ⇒ 不是直连网段
            continue
        try:
            net = _hex_to_ipv4_cidr(dest, mask)
        except Exception:
            continue
        nets_by_iface.setdefault(iface, []).append(net)
    return nets_by_iface


def _ipv4_from_fib_trie(nets_by_iface):
    """在给定的「接口 → 网段」映射下，从 fib_trie 里找出本地地址。

    ⚠️ 两个踩过的坑，都记在这里免得再犯：
    #
    # 1. `Main:` 是**文件的第一行**（不是某个中间的分节）——
    #    第一次实现时按「先找 Main: 再往下读」写，结果 in_main 永远是 False。
    #    教训：别假设分节标记在文件中间。
    #
    # 2. 地址行与 `/32 host LOCAL` 是**两行**，地址在上面那行：
    #        |-- 192.168.100.249
    #           /32 host LOCAL
    #    第一次实现时把「以 /32 host LOCAL 结尾的行」当地址行去 split('/')，
    #    结果 split 出的是 ['/32 host LOCAL'] ⇒ body 是空串 ⇒ 一个都匹配不上。
    #    ⇒ 正确做法：记住**上一行**的地址，等看到 host LOCAL 时用它。
    #
    # 也不需要区分 Main: / Local: 两张表 —— 两张表里都有
    # `host LOCAL` 的地址，重复采到同一个地址去重即可。
    """
    out = {}
    txt = _read_text('/proc/net/fib_trie', 262144)
    if not txt:
        return out
    prev_addr = None
    for line in txt.splitlines():
        stripped = line.strip()
        if stripped.endswith('/32 host LOCAL'):
            body = prev_addr
            prev_addr = None
            if not body:
                continue
            for iface, nets in nets_by_iface.items():
                for net in nets:
                    try:
                        if _ipv4_in_cidr(body, net):
                            if body not in out.setdefault(iface, []):
                                out[iface].append(body)
                            break
                    except Exception:
                        continue
            continue
        # 记住「可能是一个地址」的行：`|-- 192.168.100.249`
        # （`+-- 192.168.100.0/24` 是网段，不是地址，带 / 的一律排除）
        m = re.match(r'^[\s|+\-]*([\d.]+)\s*$', stripped)
        if m:
            prev_addr = m.group(1)
        else:
            prev_addr = None
    return out


def _ipv4_by_getifaddrs():
    """`getifaddrs()` → {接口名: [IPv4, ...]}。

    这是 fib_trie 不可用时的兜底（内核没开 CONFIG_FIB_TRIES 时）。

    为什么用 ctypes 而不是 `ip addr`：
      · `ip` 在 BusyBox 上的输出格式各版本不一致，解析它脆
      · `ip` 要 fork 子进程，而这是个**展示型**接口，不值得

    为什么不用 netlink：
      实测本机 netlink 的 `recv` 会**阻塞**（收不到响应）——
      一个「显示系统信息」的页面不该有把面板请求挂住的风险。
    """
    try:
        import ctypes
        import ctypes.util
        import socket as _socket
        import struct as _struct

        libc = ctypes.CDLL(ctypes.util.find_library('c') or 'libc.so.6',
                            use_errno=True)

        class _SockAddr(ctypes.Structure):
            _fields_ = [('sa_family', ctypes.c_uint16),
                        ('sa_data', ctypes.c_byte * 14)]

        class _IfAddrs(ctypes.Structure):
            pass
        _IfAddrs._fields_ = [
            ('ifa_next', ctypes.POINTER(_IfAddrs)),
            ('ifa_name', ctypes.c_char_p),
            ('ifa_flags', ctypes.c_uint),
            ('ifa_addr', ctypes.POINTER(_SockAddr)),
            ('ifa_netmask', ctypes.POINTER(_SockAddr)),
            ('ifa_ifu', ctypes.POINTER(_SockAddr)),
            ('ifa_data', ctypes.c_void_p),
        ]

        head = ctypes.POINTER(_IfAddrs)()
        if libc.getifaddrs(ctypes.byref(head)) != 0:
            return {}
        out = {}
        cur = head
        AF_INET = 2
        while cur:
            item = cur.contents
            if item.ifa_addr:
                sa = item.ifa_addr.contents
                if sa.sa_family == AF_INET:
                    raw = ctypes.string_at(
                        ctypes.addressof(sa.sa_data) + 2, 4)
                    # sockaddr_in: sa_family(2) + sin_port(2) + sin_addr(4)
                    addr = _socket.inet_ntop(_socket.AF_INET, raw)
                    name = item.ifa_name.decode('utf-8', 'replace')
                    out.setdefault(name, []).append(addr)
            cur = item.ifa_next
        try:
            libc.freeifaddrs(head)
        except Exception:
            pass
        return out
    except Exception:
        return {}


def _hex_to_ipv4_cidr(hex_dest, hex_mask):
    """`/proc/net/route` 里的十六进制 → 'a.b.c.d/len'。

    ⚠️ `/proc/net/route` 的地址是**小端**字节序（`0064A8C0` = 192.168.100.0），
    而 `/proc/net/fib_trie` 里的是点分十进制。两者不能共用同一个转换函数 ——
    第一次实现时按大端解析，得到的网段是 `0.100.168.192/24`，
    于是每个地址都匹配不上，IPv4 一个都取不到。
    """
    dest = socket_inet_ntoa(hex_dest, little=True)
    mask = socket_inet_ntoa(hex_mask, little=True)
    # 前缀长度 = 掩码里连续的 1 的个数。
    # 掩码已经是点分十进制（255.255.255.0），要按 8 位一组数，
    # 不能把它当二进制串去 int(..., 2) —— 那会拿到 '2552552550' 报错。
    #
    # 连续性检查：**整体**必须是「高位若干个 1 + 低位若干个 0」。
    # 逐组检查八位组本身合不合法是不够的 ——
    # 255.0.255.0 的每一组都合法，但整体不连续（前缀长度算出来是 16，
    # 而这个掩码根本不是任何合法前缀）。
    bits = 0
    for octet in mask.split('.'):
        b = int(octet)
        if b not in (0, 128, 192, 224, 240, 248, 252, 254, 255):
            raise ValueError('mask not contiguous: %r' % mask)
        n = 0
        while n < 8 and (b & (0x80 >> n)):
            n += 1
        bits += n
    # 掩码的二进制必须是 111...1100...0 这样的连续形态：
    # 把点分十进制还原成 32 位整数，检查「取反后 +1 是 2 的幂」这个经典判据。
    m = 0
    for octet in mask.split('.'):
        m = (m << 8) | int(octet)
    if m == 0:
        return '%s/0' % dest
    inv = (~m) & 0xFFFFFFFF
    if (inv & (inv + 1)) != 0:
        raise ValueError('mask not contiguous: %r' % mask)
    return '%s/%d' % (dest, bits)


def _ipv4_in_cidr(addr, cidr):
    """判断 addr 是否落在 cidr 内（纯字符串算，避免依赖 ipaddress）。"""
    import ipaddress
    return ipaddress.ip_address(addr) in ipaddress.ip_network(cidr, strict=False)


def _iface_state(name):
    """接口状态：up / down / unknown。"""
    # /sys/class/net/<name>/operstate：up / down / unknown / dormant
    v = _read_first_line('/sys/class/net/%s/operstate' % name)
    if v and v.strip() not in ('', 'unknown'):
        return v.strip()
    # ⚠️ PPPoE 接口的 operstate **恒为 'unknown'**（.1 实测 2026-11-24：
    # pppoe-wan 的 operstate=unknown，而 carrier=1、flags 里 IFF_UP 置位）。
    # ⇒ operstate 不可用时不能直接说「未知」——
    #   用户在状态页看到的就是「WAN 口状态未知」，像坏了。
    #   改看 carrier：PPP 链路建立 ⇒ carrier=1（以太网口则是「网线插着」，
    #   但对以太网口 operstate 本来就是 up，走不到这一支）。
    c = _read_first_line('/sys/class/net/%s/carrier' % name)
    if c:
        try:
            return 'up' if int(c.strip()) == 1 else 'down'
        except ValueError:
            pass
    # 容器里既没有 operstate 也没有 carrier，退回 flags 的 IFF_UP 位
    try:
        with open('/sys/class/net/%s/flags' % name) as f:
            flags = int(f.read().strip(), 16)
        return 'up' if flags & 0x1 else 'down'
    except (OSError, IOError, ValueError):
        return None


def socket_inet_ntoa(hex_addr, little=False):
    """十六进制 IPv4 → 点分十进制。

    little=True 时按**小端**字节序解释（`/proc/net/route` 用这个）。
    """
    if len(hex_addr) != 8:
        raise ValueError('bad hex addr')
    b = bytes.fromhex(hex_addr)
    if little:
        b = b[::-1]
    return '%d.%d.%d.%d' % (b[0], b[1], b[2], b[3])


def socket_inet_ntop6(hex_addr, word_swap=False):
    """把十六进制 IPv6 转成压缩写法。

    ⚠️ **两种字节序，不能混用**（.232 实测 2026-11-12）：

    | 来源 | 字节序 | 用法 |
    |---|---|---|
    | `/proc/net/if_inet6` | **网络序**（逐字节原样） | 默认 |
    | `/proc/net/tcp6` | **每 4 字节一组是主机序** | `word_swap=True` |

    `/proc/net/tcp6` 的内核代码是
    `seq_printf("%08X%08X%08X%08X", s6_addr32[0..3])` ——
    每个 `s6_addr32[i]` 是**主机序**的 32 位整数 ⇒ x86（小端）上
    每一组 4 字节都要**反转**才能还原成网络序的字节。

    .232 实测：dnsmasq 监听 `::1:53`，tcp6 里打印成
    `00000000000000000000000001000000` ⇒ 不反转会解析成 `::100:0`
    ⇒ 面板上显示一个根本不存在的地址。
    """
    if len(hex_addr) != 32:
        raise ValueError('bad hex addr')
    b = bytes.fromhex(hex_addr)
    if word_swap:
        # 每 4 字节一组反转（内核按主机序打印 s6_addr32[]）
        b = b''.join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    import socket
    return socket.inet_ntop(socket.AF_INET6, b)


# ── 设备型号 ─────────────────────────────────────────────────


def collect_device_model():
    """设备型号。

    OpenWrt 上有两条路：
      · /etc/openwrt_release 的 DISTRIB_TARGET（编译目标，如 x86/64）
      · /tmp/sysinfo/model（真实硬件型号，如 GL-MT6000）
    优先要真实型号。
    """
    model = _read_first_line('/tmp/sysinfo/model')
    if model:
        return model.strip()
    # 有些设备是 board_name
    bn = _read_first_line('/tmp/sysinfo/board_name')
    if bn:
        return bn.strip()
    return None


# ── 设备侧服务状态 ────────────────────────────────────────────
#
# 面板自己管的开关只能说明「面板想干什么」，
# 用户真正关心的是「这台设备上到底什么在跑」。
#
# 三个数据源（全是只读）：
#   /etc/init.d/    装了这个服务的 init 脚本 ⇒ installed
#   /etc/rc.d/S*    开机自启的符号链接 ⇒ enabled
#   /var/run/*.pid  pid 文件 ⇒ running（还要确认 pid 还活着）
#
# ⚠️ pid 文件名 **不等于** 服务名：
#   dropbear 的 pid 文件叫 `dropbear.main.pid`，不是 `dropbear.pid`；
#   udhcpc 的叫 `udhcpc-br-lan.pid`。⇒ 先精确匹配 `<服务名>.pid`，
#   再匹配 `<服务名>.<后缀>.pid`。
#
# ⚠️ 「enabled」只说明**会被拉起**，不说明**现在在跑** ——
#   uhttpd 就是活例子（2026-11-10 真机 .232 实测）：
#   /etc/rc.d/S50uhttpd 软链还在（enabled=true），
#   但 /etc/init.d/uhttpd 的 start_service 里
#       config_get_bool enabled "$cfg" 'enabled' 1
#       [ $enabled -gt 0 ] || return
#   读到 uhttpd.main.enabled=0 ⇒ 直接 return ⇒ 开机根本不启动。
#   （`/etc/init.d/uhttpd enabled` 这个命令会返回 true，但那是 rc.common
#     的默认实现只看 S 软链在不在，uhttpd 并**没有**自定义 enabled() 函数
#     —— 这个命令会骗人，别拿它当「开机自启」的判据。）
#   ⇒ **running 才是「现在真的在跑」的唯一可信依据**，enabled 只是参考。

_INITD_DIR = '/etc/init.d'
_RCD_DIR = '/etc/rc.d'
_PID_DIR = '/var/run'

# 本项目历史遗留：`/etc/init.d/nftables-web.bak.<时间戳>` 这种备份副本。
# 它是**旧版 init 脚本的拷贝**，不是服务（2026-11-10 真机实测到过一份，
# 10-31 那次手工升级留下的）。setup.sh 已加步骤把它们挪进
# /etc/nftables/backup/；这里再挡一道，免得老设备升级前就露出来。
_BACKUP_NAME_RE = re.compile(r'\.bak(\.\d+)?$')


def _read_pid_map():
    """{pid 文件名(去掉 .pid 后缀): pid 整数}。"""
    out = {}
    for fn in _listdir(_PID_DIR):
        if not fn.endswith('.pid'):
            continue
        txt = _read_first_line(os.path.join(_PID_DIR, fn))
        try:
            out[fn[:-4]] = int(txt)
        except (TypeError, ValueError):
            continue
    return out


def _service_pid(name, pid_map):
    """服务的 pid；找不到、或该 pid 已经不在了，返回 None。

    为什么要查 /proc/<pid> 在不在：
    pid 文件**可能残留** —— 进程崩了但文件没被清掉。
    照着文件报「运行中」就是在骗人。
    """
    pid = pid_map.get(name)
    if pid is None:
        for key, val in pid_map.items():
            if key.startswith(name + '.'):
                pid = val
                break
    if pid is None:
        return None
    return pid if os.path.isdir('/proc/%d' % pid) else None


def collect_services():
    """设备上的服务清单与状态。

    返回 [{name, installed, enabled, running, priority}, ...]，
    排序：先在跑的 → 再开机自启的 → 再按启动序号 → 最后按名字。

    installed  /etc/init.d/ 下有它的 init 脚本
    enabled    /etc/rc.d/ 下有 S* 软链（会被拉起，不代表一定起来）
    running    有 pid 文件且该 pid 还活着
    priority   rc.d 里的启动序号（S50uhttpd ⇒ 50）；没有则 None
    """
    initd = set()
    for name in _listdir(_INITD_DIR):
        p = os.path.join(_INITD_DIR, name)
        if _BACKUP_NAME_RE.search(name):
            continue
        # 只要**普通文件**；软链和目录不是服务
        if os.path.isfile(p) and not os.path.islink(p):
            initd.add(name)

    # rc.d 里的 S<序号><服务名> 软链 ⇒ 开机自启
    enabled = {}
    priority = {}
    for fn in _listdir(_RCD_DIR):
        if not fn.startswith('S'):
            continue
        rest = fn[1:]
        num = ''
        for ch in rest:
            if not ch.isdigit():
                break
            num += ch
        svc = rest[len(num):]
        if not svc:
            continue
        enabled[svc] = True
        if num:
            try:
                priority[svc] = int(num)
            except ValueError:
                pass

    pid_map = _read_pid_map()

    out = []
    for name in set(initd) | set(enabled):
        running = _service_pid(name, pid_map) is not None
        out.append({
            'name': name,
            'installed': name in initd,
            'enabled': name in enabled,
            'running': running,
            'priority': priority.get(name),
        })
    out.sort(key=lambda s: (not s['running'], not s['enabled'],
                             s['priority'] if s['priority'] is not None else 999,
                             s['name']))
    return out


# ── 软件包 ────────────────────────────────────────────────────
#
# OpenWrt 25.12 用 apk：/lib/apk/db/installed 是 ADB 格式，
# 每个包一段，以 `P:<包名>` 开头 ⇒ 数 P: 行就是包数
# （真机 .232 实测：257 个包）。
#
# 老版本用 opkg：/usr/lib/opkg/status 里每个包一段，以 `Package:` 开头。
#
# /etc/apk/world 是「用户显式要装」的清单（不含依赖），
# 部分条目带约束后缀（`busybox><Q16G4HcA94o24kSZjd7yZlEymYd4w=`、
# `base-files=1711~f5dae5ece4`）—— 那部分是 apk 的版本/来源约束，
# 不是包名 ⇒ 展示前要剥掉。


def collect_packages():
    """装了多少包、显式装了哪些。

    返回 {'total': 总数或 None, 'world': [显式安装的包名, ...]}
    """
    out = {'total': None, 'world': []}

    # ── apk ──
    txt = _read_text('/lib/apk/db/installed', 4 * 1024 * 1024)
    if txt:
        n = len([ln for ln in txt.splitlines() if ln.startswith('P:')])
        if n:
            out['total'] = n

    # ── opkg（老系统）──
    if out['total'] is None:
        txt = _read_text('/usr/lib/opkg/status', 4 * 1024 * 1024)
        if txt:
            n = len(re.findall(r'^Package:\s*\S+', txt, re.M))
            if n:
                out['total'] = n

    # ── world：显式安装的清单 ──
    txt = _read_text('/etc/apk/world', 65536)
    if txt:
        world = []
        for line in txt.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            # 先切 '<'（`pkg><hash` 形式），再切 '=' 和 '>'
            world.append(line.split('<')[0].split('=')[0].split('>')[0])
        out['world'] = world
    return out


# ── 局域网：连接 / 在线设备 / DHCP 静态绑定 ─────────────────────
#
# 2026-11-11 起加这三块，替掉原来的「设备服务清单」和「软件包」——
# 那两块是**诊断信息**（要排障时才看），而用户日常关心的是
# 「这台设备现在在跟谁通信」「局域网里有谁」「哪个 IP 绑给了哪个名字」。
#
# ⚠️ 仍然遵守本模块开头那几条硬约束：
#   · 只读 /proc、/etc，不 fork、不发外部请求（公网 IP 除外，见下）
#   · 不用 ubus/rpcd（ACL 会挡）
#   · 读不到就是 None / 空列表，不猜


def collect_hostname():
    """本机名（用户在 OpenWrt 里设的那个 hostname）。

    ⚠️ **不是** ubus 的 `system board` —— 那个走 rpcd 的 ACL，会被挡。
    `/proc/sys/kernel/hostname` 是内核直接给的，ubus 返回的 hostname
    其实就是它（.232 实测：两者都是 `OpenWrt`）。

    ⚠️ OpenWrt **默认所有设备都叫 `OpenWrt`** ⇒ 光看名字区分不了设备。
    页面上要和 IP、型号一起看才有意义。
    """
    name = _read_first_line('/proc/sys/kernel/hostname')
    if name:
        name = name.strip()
        if name:
            return name
    # 兜底：/etc/openwrt_release 里没有，但 /etc/hostname 有些发行版有
    name = _read_first_line('/etc/hostname')
    if name:
        name = name.strip()
        if name:
            return name
    return None


def collect_connections():
    """当前**已建立**的 TCP 连接的对端地址。

    只读 `/proc/net/tcp` 与 `/proc/net/tcp6`，不 fork、不调 ss/netstat。

    为什么只取「已建立」的：
      · LISTEN（状态 0A）没有对端，取了也是空的；
      · 面板自己监听的端口也不该出现在「连接 IP」里。

    返回 [{'ip': 对端IP, 'port': 对端端口, 'family': 'ipv4'|'ipv6'}, ...]，
    按 IP 去重（同一对端多个端口只留一条），端口取最小的那个。
    """
    out = {}
    for path, family in (('/proc/net/tcp', 'ipv4'),
                          ('/proc/net/tcp6', 'ipv6')):
        txt = _read_text(path, 512 * 1024)
        if not txt:
            continue
        for ln in txt.splitlines()[1:]:
            parts = ln.split()
            if len(parts) < 4:
                continue
            # st 是第 4 列（0 起）：01=ESTABLISHED，0A=LISTEN
            if parts[3] != '01':
                continue
            rem = parts[2]
            if ':' not in rem:
                continue
            hex_ip, hex_port = rem.rsplit(':', 1)
            try:
                port = int(hex_port, 16)
            except ValueError:
                continue
            try:
                if family == 'ipv4':
                    # ⚠️ /proc/net/tcp 的 IPv4 是**小端**字节序
                    ip = socket_inet_ntoa(hex_ip, little=True)
                else:
                    # ⚠️ tcp6 是**每 4 字节一组主机序** ⇒ 必须反转
                    #    （.232 实测：::1 打印成 ...01000000）
                    ip = socket_inet_ntop6(hex_ip, word_swap=True)
            except (ValueError, OSError):
                continue
            if not ip or ip.startswith('0.') or ip == '::':
                continue
            key = ip
            prev = out.get(key)
            if prev is None or port < prev['port']:
                out[key] = {'ip': ip, 'port': port, 'family': family}
    # ⚠️ 排序必须和 ARP 表用同一套（`_ip_sort_key`）——
    #    字符串排序会让 "10.0.0.9" 排在 "10.0.0.10" 前面，
    #    同一页里两张表的顺序对不上，看着像数据错乱。
    return sorted(out.values(), key=lambda r: _ip_sort_key(r['ip']))


def collect_neighbors():
    """局域网在线设备（ARP/邻居表）。

    数据源：`/proc/net/arp`（IPv4）。IPv6 邻居表在 `/proc/net/ip6_neigh`，
    格式完全不同且字段含义不一致 ⇒ 这里只做 IPv4（IPv4 ARP 表才是用户
    真正会看的「谁在线」）。

    ⚠️ **不是静态绑定表** —— 这是**运行时**的邻居表，会随设备上下线变化。
    静态绑定是另一件事，见 `collect_dhcp_hosts()`。

    返回 [{'ip', 'mac', 'iface', 'flags'}, ...]，
    flags 是 /proc/net/arp 的第 3 列（0x2 = 完整条目）。
    """
    txt = _read_text('/proc/net/arp', 256 * 1024)
    if not txt:
        return []
    out = []
    for ln in txt.splitlines()[1:]:
        parts = ln.split()
        if len(parts) < 6:
            continue
        ip, hw_type, flags, mac, _mask, iface = parts[:6]
        # 0x2 = ARP 条目有效；其它值（0x0 = 未完成）跳过
        if flags not in ('0x2', '0x1'):
            continue
        if hw_type != '0x1':
            continue
        if mac in ('00:00:00:00:00:00', ''):
            continue
        out.append({'ip': ip, 'mac': mac, 'iface': iface, 'flags': flags})
    out.sort(key=lambda r: _ip_sort_key(r['ip']))
    return out


def _ip_sort_key(ip):
    """把 IP 变成可排序的元组（IPv4 按数值，IPv6 按字符串）。

    ⚠️ 不能直接用字符串排序 —— "192.168.100.9" 会排在 "192.168.100.100"
    前面（因为 '9' > '1'）⇒ 列表顺序看着很怪。
    """
    parts = ip.split('.')
    if len(parts) == 4:
        try:
            return (0, tuple(int(p) for p in parts))
        except ValueError:
            pass
    return (1, ip)


def _uci_unquote(raw):
    """把 uci 配置文件里的值还原成原始字符串。

    uci 写文件时用**单引号**包住值，值里的单引号转义成 `'\\''`
    （.232 实测：`option name 'O'\\''Brien'` ⇒ 原值是 `O'Brien`）。

    ⚠️ 只在首尾确实是引号时才拆 —— 免得把没引号的值拆坏。
    ⚠️ 双引号风格只在**手写**配置里出现，uci 自己不这么写；
       但拆一下也没坏处（顺手把 `\"` 还原）。
    """
    s = str(raw).strip()
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        # uci 的转义序列是「闭合引号 + 反斜杠 + 引号 + 开引号」
        return s[1:-1].replace("'\\''", "'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('\\"', '"')
    return s


def collect_dhcp_hosts():
    """DHCP 静态绑定（`/etc/config/dhcp` 里的 `config host` 段）。

    这就是 OpenWrt 上「ARP 绑定」的官方等价物 ——
    OpenWrt **没有 arpd**（.232 实测：`which arpd` 无输出），
    用户能做的是在 dhcp 配置里写 `config host`，由 dnsmasq 负责
    把 IP ↔ MAC ↔ 主机名 绑定起来并应答主机名。

    返回 [{'section': 段名, 'name', 'mac', 'ip', 'leasetime'}, ...]

    ⚠️ `name` 是**显示名**（`option name`），`section` 是 uci 段名 ——
       两者不是一回事（段名只允许 ASCII，见 backend/dhcp_hosts.py）。
       段里没有 `option name` 时（手写配置常见）⇒ 回退用段名，
       免得面板上出现一列空白。

    ⚠️ 只读解析，**不调 uci** —— 采集阶段不该有副作用，
    也不该依赖 uci 在不在。
    """
    txt = _read_text('/etc/config/dhcp', 1024 * 1024)
    if not txt:
        return []
    out = []
    cur = None
    for ln in txt.splitlines():
        s = ln.strip()
        if not s or s.startswith('#'):
            continue
        if s.startswith('config '):
            # config host 'name'  /  config host
            parts = s.split()
            cur = None
            if len(parts) >= 2 and parts[1] == 'host':
                cur = {'section': '', 'name': '', 'mac': '', 'ip': '',
                       'leasetime': ''}
                if len(parts) >= 3:
                    cur['section'] = _uci_unquote(parts[2])
                out.append(cur)
            continue
        if cur is None:
            continue
        if s.startswith('option '):
            parts = s.split(None, 2)
            if len(parts) < 3:
                continue
            key = parts[1]
            val = _uci_unquote(parts[2])
            if key in cur:
                cur[key] = val
    # 没有 option name 的段 ⇒ 用段名顶上（手写配置很常见）
    for h in out:
        if not h['name']:
            h['name'] = h['section']
    return out


def _norm_mac(raw):
    """MAC 统一为小写 xx:xx:xx:xx:xx:xx；非法或全 0 返回空串。"""
    s = str(raw or '').strip().lower().replace('-', ':')
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', s):
        return ''
    if s == '00:00:00:00:00:00':
        return ''
    return s


def _run_ip_neigh(family):
    """只读执行 ip -4/-6 neigh show；失败返回空串。"""
    try:
        p = subprocess.run(['ip', '-' + family, 'neigh', 'show'],
                           capture_output=True, text=True, timeout=3)
        return (p.stdout or '') if p.returncode == 0 else ''
    except Exception:
        return ''


def _valid_ipv4(raw):
    s = str(raw if raw is not None else '').strip()
    if not s or any(ch.isspace() for ch in s):
        raise ValueError('invalid IPv4')
    try:
        addr = ipaddress.IPv4Address(s)
    except ValueError:
        raise ValueError('invalid IPv4')
    if addr.is_unspecified or addr.is_multicast:
        raise ValueError('invalid IPv4')
    return str(addr)


def _short_hostname(name):
    s = str(name or '').strip().lower()
    if not s or s == '*':
        return ''
    return s.split('.', 1)[0]


def _filter_ipv6(raw):
    try:
        addr = ipaddress.IPv6Address(str(raw or '').strip())
    except ValueError:
        return None
    if (addr.is_link_local or addr.is_loopback or addr.is_multicast
            or addr.is_unspecified or addr.ipv4_mapped is not None):
        return None
    return addr


def _parse_odhcpd(odhcpd_text):
    entries = []
    addr_set = set()
    for raw in (odhcpd_text or '').splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        toks = line.split()
        if len(toks) < 2:
            continue
        try:
            addr = ipaddress.IPv6Address(toks[0])
        except ValueError:
            continue
        norm = str(addr)
        entries.append((norm, toks[1:]))
        addr_set.add(norm)
    return entries, addr_set


def _parse_neigh6(neigh6_text, mac):
    out = []
    if not mac:
        return out
    states = {'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT',
              'NOARP', 'FAILED', 'INCOMPLETE'}
    for line in (neigh6_text or '').splitlines():
        toks = line.split()
        if len(toks) < 2:
            continue
        if 'lladdr' not in toks:
            continue
        i = toks.index('lladdr')
        if i + 1 >= len(toks):
            continue
        if _norm_mac(toks[i + 1]) != mac:
            continue
        upper = [t.upper() for t in toks[1:]]
        if 'FAILED' in upper or 'INCOMPLETE' in upper:
            continue
        state = ''
        for t in upper:
            if t in states:
                state = t
        addr = _filter_ipv6(toks[0])
        if addr is not None:
            out.append((addr, state))
    return out


def resolve_ipv6_for_ipv4(ip4, *, neigh4_text=None, arp_text=None,
                           dhcp_leases_text=None, neigh6_text=None,
                           odhcpd_text=None):
    """按 IPv4 反查设备 MAC/主机名，再收集并排序候选 IPv6（只读）。"""
    norm_ip4 = _valid_ipv4(ip4)

    if neigh4_text is None:
        neigh4_text = _run_ip_neigh('4')
    if arp_text is None:
        arp_text = _read_text('/proc/net/arp', 256 * 1024) or ''
    if dhcp_leases_text is None:
        dhcp_leases_text = _read_text('/tmp/dhcp.leases', 512 * 1024) or ''
    if neigh6_text is None:
        neigh6_text = _run_ip_neigh('6')
    if odhcpd_text is None:
        odhcpd_text = _read_text('/tmp/hosts/odhcpd', 512 * 1024) or ''

    mac = ''
    hostname = ''
    for line in (neigh4_text or '').splitlines():
        toks = line.split()
        if len(toks) < 2 or toks[0] != norm_ip4:
            continue
        if 'FAILED' in toks or 'INCOMPLETE' in toks:
            continue
        if 'lladdr' in toks:
            i = toks.index('lladdr')
            if i + 1 < len(toks):
                m = _norm_mac(toks[i + 1])
                if m and not mac:
                    mac = m
    for line in (arp_text or '').splitlines()[1:]:
        toks = line.split()
        if len(toks) < 4 or toks[0] != norm_ip4:
            continue
        if toks[2] == '0x0':
            continue
        m = _norm_mac(toks[3])
        if m and not mac:
            mac = m
    for line in (dhcp_leases_text or '').splitlines():
        toks = line.split()
        if len(toks) < 4:
            continue
        try:
            if str(ipaddress.IPv4Address(toks[2])) != norm_ip4:
                continue
        except ValueError:
            continue
        m = _norm_mac(toks[1])
        if m and not mac:
            mac = m
        h = toks[3].strip().strip('"')
        if h and h != '*' and not hostname:
            hostname = h

    odhcpd_entries, odhcpd_set = _parse_odhcpd(odhcpd_text)
    lease_short = _short_hostname(hostname)

    collected = {}

    def _add(addr, source, state='', from_dhcpv6=False):
        key = str(addr)
        item = collected.get(key)
        if item is None:
            item = {'state': state, 'sources': set(),
                    'from_dhcpv6': bool(from_dhcpv6)}
            collected[key] = item
        else:
            if not item['state'] and state:
                item['state'] = state
            item['from_dhcpv6'] = item['from_dhcpv6'] or bool(from_dhcpv6)
        item['sources'].add(source)
        return item

    for addr, state in _parse_neigh6(neigh6_text, mac):
        key = str(addr)
        in_dhcp6 = key in odhcpd_set
        item = _add(addr, 'neigh6', state, from_dhcpv6=in_dhcp6)
        if in_dhcp6:
            item['sources'].add('odhcpd')

    if lease_short:
        for norm, hosts in odhcpd_entries:
            if not any(_short_hostname(h) == lease_short for h in hosts):
                continue
            addr = _filter_ipv6(norm)
            if addr is None:
                continue
            _add(addr, 'odhcpd', '', from_dhcpv6=True)

    ula_net = ipaddress.IPv6Network('fc00::/7')
    ranked = []
    for key, item in collected.items():
        addr = ipaddress.IPv6Address(key)
        is_ula = addr in ula_net
        is_public = addr.is_global and not is_ula
        is_eui64 = addr.packed[11] == 0xff and addr.packed[12] == 0xfe
        from_dhcpv6 = item['from_dhcpv6']
        boost = bool(from_dhcpv6 or is_eui64)
        if is_public:
            scope = 'global'
            if boost:
                priority = 1
                if from_dhcpv6 and is_eui64:
                    label = '公网稳定'
                elif from_dhcpv6:
                    label = 'DHCPv6 公网'
                else:
                    label = '公网 EUI-64'
            else:
                priority = 2
                label = '公网 IPv6'
        elif is_ula:
            scope = 'ula'
            if boost:
                priority = 3
                label = 'ULA 稳定'
            else:
                priority = 4
                label = 'ULA 内网'
        else:
            scope = 'global'
            priority = 2
            label = '公网 IPv6'
        sources = item['sources']
        if 'neigh6' in sources and 'odhcpd' in sources:
            source = 'neigh6+odhcpd'
        elif 'odhcpd' in sources:
            source = 'odhcpd'
        else:
            source = 'neigh6'
        state_rank = {'REACHABLE': 0, 'STALE': 1}.get(item['state'], 2)
        ranked.append((priority, state_rank, key, {
            'address': key,
            'label': label,
            'scope': scope,
            'stable': priority in (1, 3),
            'source': source,
            'suffix': ':'.join(addr.exploded.split(':')[-4:]),
        }))

    ranked.sort(key=lambda t: (t[0], t[1], t[2]))
    candidates = [t[3] for t in ranked]
    return {
        'ip4': norm_ip4,
        'mac': mac or '',
        'hostname': hostname or '',
        'recommended': candidates[0]['address'] if candidates else '',
        'candidates': candidates,
    }


def collect_public_ip():
    """本机当前的公网 IPv4。

    ⚠️ **这是本模块唯一一个会发外部请求的采集器** ——
    其余全部只读 /proc、/etc。

    为什么要它：面板自己就在用公网 IP 做 DDNS（app.py 的 IPV4_SOURCES），
    而用户最常问的问题之一就是「我现在对外是什么 IP」。
    与 DDNS 用**同一批源** ⇒ 页面上显示的 IP 就是自动更新用的那个。

    ⚠️ 三个源都试；全部失败就返回 None（页面显示「未知」），
    绝不用编的数字。
    ⚠️ 超时压到 5 秒：页面不该因为它卡住。
    """
    try:
        import urllib.request
    except Exception:
        return None
    for url in ('https://ipv4.icanhazip.com',
                'https://api.ipify.org'):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'curl/8'})
            with urllib.request.urlopen(req, timeout=5) as r:
                txt = r.read(64).decode('ascii', 'replace').strip()
        except Exception:
            continue
        # 只接受看起来像 IPv4 的
        parts = txt.split('.')
        if len(parts) == 4:
            try:
                if all(0 <= int(p) <= 255 for p in parts):
                    return txt
            except ValueError:
                continue
    return None


# ── 汇总 ─────────────────────────────────────────────────────


def collect_all(with_public_ip=False):
    """采全部信息，返回一个 dict。

    **任何一项采不到都不会抛异常** —— 缺项就是 None，
    由前端显示「未知」。这比让整个接口 500 要好得多：
    用户要看到的是「这台设备长什么样」，不是「采集器崩了」。

    `with_public_ip=True` 才去问公网 IP —— 它是本模块唯一一个会
    **发外部请求**的采集器（最多 2 个源 × 5 秒超时），
    默认不采 ⇒ 页面首屏不会被它拖住。
    """
    try:
        os_info = collect_os_release()
    except Exception:
        os_info = {'pretty_name': None, 'version': None, 'distro': None, 'kernel': None}
    try:
        cpu = collect_cpu()
    except Exception:
        cpu = {'model': None, 'cores': None, 'mhz': None, 'arch': None}
    try:
        mem = collect_memory()
    except Exception:
        mem = {'total_kb': None, 'free_kb': None, 'used_kb': None}
    try:
        storage = collect_storage()
    except Exception:
        storage = {'total_kb': None, 'used_kb': None, 'free_kb': None, 'path': '/'}
    try:
        interfaces = collect_interfaces()
    except Exception:
        interfaces = []
    try:
        uptime = collect_uptime()
    except Exception:
        uptime = None
    try:
        model = collect_device_model()
    except Exception:
        model = None
    try:
        services = collect_services()
    except Exception:
        services = []
    try:
        packages = collect_packages()
    except Exception:
        packages = {'total': None, 'world': []}
    try:
        hostname = collect_hostname()
    except Exception:
        hostname = None
    try:
        connections = collect_connections()
    except Exception:
        connections = []
    try:
        neighbors = collect_neighbors()
    except Exception:
        neighbors = []
    try:
        dhcp_hosts = collect_dhcp_hosts()
    except Exception:
        dhcp_hosts = []
    public_ip = None
    if with_public_ip:
        try:
            public_ip = collect_public_ip()
        except Exception:
            public_ip = None

    return {
        'model': model,
        'hostname': hostname,
        'public_ip': public_ip,
        'os': os_info,
        'cpu': cpu,
        'memory': mem,
        'storage': storage,
        'uptime_seconds': uptime,
        'interfaces': interfaces,
        'services': services,
        'packages': packages,
        'connections': connections,
        'neighbors': neighbors,
        'dhcp_hosts': dhcp_hosts,
    }
