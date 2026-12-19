#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""独立反代（免认证网关登录）核心逻辑。

与 reverse_proxy / 认证网关完全分开：
  · 独立配置子树 config["standalone_proxy"]["rules"]
  · 独立 nginx 文件 conf.d/10-nftables-web-standalone-rp.conf
  · 独立 REST API /api/standalone-proxy/*
  · 不写 log_format nftgw，避免与 00-nftables-web-gateway.conf 冲突

防火墙侧只做两件事：
  · knock_required 端口并入 @tcp_services（敲门成功后放行）
  · public_direct 端口由 template_engine 在渲染阶段注入 input_wan / input
"""
import ipaddress
import re
import secrets

STANDALONE_CONF_NAME = "10-nftables-web-standalone-rp.conf"
STANDALONE_CONF_MARKER = "# managed-by: nftables-web-standalone-proxy"
ACCESS_MODES = ("lan_only", "knock_required", "public_direct")

DEFAULT_ACCESS_MODE = "knock_required"
DEFAULT_TARGET_PROTOCOL = "http"
DEFAULT_CLIENT_MAX_BODY_SIZE = "100m"
DEFAULT_LAN_CIDR = "192.168.0.0/16"
DEFAULT_GATEWAY_PORT = 8443
DEFAULT_AUTH_API_PORT = 8444

_SSL_ZONE = "SPSSL"
_SSL_ZONE_SIZE = "10m"

_ID_RE = re.compile(r"^sp_[0-9a-f]{8}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_TARGET_HOST_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
    r"(.[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*$"
)
_BODY_SIZE_RE = re.compile(r"^\d+[kKmMgG]?$")


class StandaloneProxyError(ValueError):
    """独立反代配置非法。"""


def _strict_port(v, field="listen_port"):
    """解析 1-65535 端口，严格拒绝 bool。"""
    if isinstance(v, bool):
        raise StandaloneProxyError(f"{field} 必须是 1-65535 的整数，不能是布尔值")
    if isinstance(v, int):
        n = v
    elif isinstance(v, str):
        s = v.strip()
        if not (s.isascii() and s.isdigit()) or len(s) > 5:
            raise StandaloneProxyError(f"{field} 非法: {v!r}（需为 1-65535 的整数）")
        n = int(s)
    else:
        raise StandaloneProxyError(f"{field} 必须是 1-65535 的整数，实际收到 {type(v).__name__}")
    if n < 1 or n > 65535:
        raise StandaloneProxyError(f"{field} 越界: {n}（需为 1-65535）")
    return n


def _strict_bool(v, field, default):
    if v is None:
        return default
    if not isinstance(v, bool):
        raise StandaloneProxyError(f"{field} 必须是布尔 true/false，实际收到 {type(v).__name__}")
    return v


def _sanitize_name(raw):
    if raw is None:
        raw = ""
    if not isinstance(raw, str):
        raise StandaloneProxyError(f"name 必须是字符串，实际收到 {type(raw).__name__}")
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", raw).replace("#", " ")
    s = s.strip()[:64]
    if not s:
        raise StandaloneProxyError("name 不能为空（1-64 字符）")
    return s


def _sanitize_domain(raw):
    """严格域名净化；空串合法（仅单规则且不开禁 IP 直连时允许）。"""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise StandaloneProxyError(f"domain 必须是字符串，实际收到 {type(raw).__name__}")
    h = raw.strip().lower()
    if h.endswith("."):
        h = h[:-1]
    if not h:
        return ""
    if len(h) > 253:
        raise StandaloneProxyError(f"域名过长（{len(h)} 字符 > 253）")
    if any(c in h for c in ("/", ":", " ", "\t", "\n", "\r", "*", "@", "?", "#", ";", "_", "[", "]")):
        raise StandaloneProxyError(f"无效域名格式: {raw}")
    if h == "localhost" or h.endswith(".localhost"):
        raise StandaloneProxyError(f"域名不能是保留名 localhost: {raw}")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        pass
    else:
        raise StandaloneProxyError(f"域名不能是 IP 地址: {raw}")
    if "." not in h:
        raise StandaloneProxyError(f"域名必须包含点号（如 app.example.com）: {raw}")
    labels = h.split(".")
    if any(not _HOST_LABEL_RE.match(lb) for lb in labels):
        raise StandaloneProxyError(f"无效域名格式: {raw}")
    if labels[-1].isdigit() or all(lb.isdigit() for lb in labels):
        raise StandaloneProxyError(f"域名末段不能为纯数字（疑似变形 IP）: {raw}")
    return h


def _sanitize_target_host(raw):
    """目标主机：合法 IPv4/IPv6 或合法主机名，拒绝注入字符与空格。"""
    if not isinstance(raw, str):
        raise StandaloneProxyError(f"target_host 必须是字符串，实际收到 {type(raw).__name__}")
    h = raw.strip()
    if not h:
        raise StandaloneProxyError("target_host 不能为空")
    if "%" in h:
        raise StandaloneProxyError(f"target_host 非法: {raw!r}")
    if h.startswith("[") and h.endswith("]"):
        inner = h[1:-1]
        try:
            return str(ipaddress.IPv6Address(inner))
        except ValueError:
            raise StandaloneProxyError(f"target_host 非法 IPv6: {raw!r}")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    h = h.rstrip(".").lower()
    if not h or len(h) > 253:
        raise StandaloneProxyError(f"target_host 非法: {raw!r}")
    if any(c in h for c in " \t\r\n/:@#?;&|$`'\"\\<>()[]{}*,;="):
        raise StandaloneProxyError(f"target_host 含非法字符: {raw!r}")
    if not _TARGET_HOST_RE.match(h):
        raise StandaloneProxyError(f"target_host 非法主机名: {raw!r}")
    return h


def _sanitize_body_size(raw):
    if raw is None:
        return DEFAULT_CLIENT_MAX_BODY_SIZE
    if not isinstance(raw, str):
        raise StandaloneProxyError(
            f"client_max_body_size 必须是字符串，实际收到 {type(raw).__name__}")
    v = raw.strip()
    if not v:
        return DEFAULT_CLIENT_MAX_BODY_SIZE
    if not _BODY_SIZE_RE.match(v):
        raise StandaloneProxyError(
            f"无效的 client_max_body_size: {v!r}（必须是数字，可选后缀 K/M/G，例如 100m、512M、1G）")
    return v


def new_rule_id(existing_ids=()):
    """生成不与现有规则冲突的 sp_<8位十六进制> ID。"""
    used = {str(i) for i in (existing_ids or []) if i}
    while True:
        rid = "sp_" + secrets.token_hex(4)
        if rid not in used:
            return rid


def normalize_rule(raw, *, rule_id=None, existing=None, validate_id=True):
    """校验并规范化单条独立反代规则，返回完整字段字典。"""
    if not isinstance(raw, dict):
        raise StandaloneProxyError("规则必须是对象")
    existing = existing if isinstance(existing, dict) else {}

    def pick(key, default=None):
        if key in raw and raw[key] is not None:
            return raw[key]
        if key in existing and existing[key] is not None:
            return existing[key]
        return default

    clean = {}

    if rule_id is not None:
        rid = str(rule_id)
        if validate_id and not _ID_RE.match(rid):
            raise StandaloneProxyError(f"id 非法: {rid!r}（需为 sp_<8位十六进制>）")
        clean["id"] = rid
    else:
        rid = pick("id", "")
        if validate_id:
            if not isinstance(rid, str) or not _ID_RE.match(rid):
                raise StandaloneProxyError(f"id 非法: {rid!r}（需为 sp_<8位十六进制>）")
        elif not isinstance(rid, str):
            rid = ""
        clean["id"] = rid

    clean["name"] = _sanitize_name(pick("name", ""))

    if "enabled" in raw or "enabled" in existing:
        clean["enabled"] = _strict_bool(
            raw["enabled"] if raw.get("enabled") is not None else existing.get("enabled"),
            "enabled", True)
    else:
        clean["enabled"] = True

    port_raw = pick("listen_port", None)
    if port_raw is None:
        raise StandaloneProxyError("listen_port 必填（1-65535）")
    clean["listen_port"] = _strict_port(port_raw, "listen_port")

    clean["domain"] = _sanitize_domain(pick("domain", ""))

    if "ssl_enabled" in raw or "ssl_enabled" in existing:
        clean["ssl_enabled"] = _strict_bool(
            raw["ssl_enabled"] if raw.get("ssl_enabled") is not None else existing.get("ssl_enabled"),
            "ssl_enabled", True)
    else:
        clean["ssl_enabled"] = True

    cert_id = pick("cert_id", "")
    if cert_id is None:
        cert_id = ""
    if not isinstance(cert_id, str):
        raise StandaloneProxyError("cert_id 必须是字符串")
    cert_id = cert_id.strip()
    if len(cert_id) > 128:
        raise StandaloneProxyError("cert_id 过长")
    clean["cert_id"] = cert_id

    if "reject_direct_ip" in raw or "reject_direct_ip" in existing:
        clean["reject_direct_ip"] = _strict_bool(
            raw["reject_direct_ip"] if raw.get("reject_direct_ip") is not None
            else existing.get("reject_direct_ip"),
            "reject_direct_ip", True)
    else:
        clean["reject_direct_ip"] = True

    mode = pick("access_mode", DEFAULT_ACCESS_MODE)
    if not isinstance(mode, str) or mode.strip() not in ACCESS_MODES:
        raise StandaloneProxyError(
            f"access_mode 非法: {mode!r}（只允许 {' / '.join(ACCESS_MODES)}）")
    clean["access_mode"] = mode.strip()

    proto = pick("target_protocol", DEFAULT_TARGET_PROTOCOL)
    if not isinstance(proto, str) or proto.strip().lower() not in ("http", "https"):
        raise StandaloneProxyError(f"target_protocol 非法: {proto!r}（只允许 http / https）")
    clean["target_protocol"] = proto.strip().lower()

    target_host_raw = pick("target_host", None)
    if target_host_raw is None:
        raise StandaloneProxyError("target_host 必填")
    clean["target_host"] = _sanitize_target_host(target_host_raw)

    target_port_raw = pick("target_port", None)
    if target_port_raw is None:
        raise StandaloneProxyError("target_port 必填（1-65535）")
    clean["target_port"] = _strict_port(target_port_raw, "target_port")

    if "websocket" in raw or "websocket" in existing:
        clean["websocket"] = _strict_bool(
            raw["websocket"] if raw.get("websocket") is not None else existing.get("websocket"),
            "websocket", True)
    else:
        clean["websocket"] = True

    clean["client_max_body_size"] = _sanitize_body_size(
        pick("client_max_body_size", DEFAULT_CLIENT_MAX_BODY_SIZE))

    comment = pick("comment", "")
    if comment is None:
        comment = ""
    if not isinstance(comment, str):
        raise StandaloneProxyError("comment 必须是字符串")
    clean["comment"] = comment.strip()[:200]

    if clean["reject_direct_ip"]:
        if not clean["ssl_enabled"]:
            raise StandaloneProxyError("reject_direct_ip=True 时必须启用 HTTPS（ssl_enabled=True）")
        if not clean["domain"]:
            raise StandaloneProxyError("reject_direct_ip=True 时必须填写合法域名")

    return clean


def _config_port(v, default):
    try:
        if isinstance(v, bool):
            return default
        return _strict_port(v)
    except StandaloneProxyError:
        return default


def _cert_ids(config):
    rp = config.get("reverse_proxy") if isinstance(config, dict) else None
    out = set()
    if isinstance(rp, dict) and isinstance(rp.get("certificates"), list):
        for c in rp["certificates"]:
            if isinstance(c, dict) and c.get("id"):
                out.add(str(c["id"]))
    return out


def validate_standalone_proxy(config, https_port=5443):
    """校验独立反代配置；非法抛 StandaloneProxyError（写路径转 400）。"""
    if not isinstance(config, dict):
        raise StandaloneProxyError("配置必须是对象")
    if "standalone_proxy" not in config:
        return
    raw = config.get("standalone_proxy")
    if not isinstance(raw, dict):
        raise StandaloneProxyError("standalone_proxy 必须是对象")
    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list):
        raise StandaloneProxyError("standalone_proxy.rules 必须是数组")

    cert_ids = _cert_ids(config)
    seen_ids = set()
    normalized = []
    for i, item in enumerate(rules_raw, 1):
        try:
            rule = normalize_rule(item)
        except StandaloneProxyError as e:
            raise StandaloneProxyError(f"rules[{i}]: {e}")
        if rule["id"] in seen_ids:
            raise StandaloneProxyError(f"rules[{i}].id {rule['id']!r} 重复")
        seen_ids.add(rule["id"])
        if rule["cert_id"] and rule["cert_id"] not in cert_ids:
            raise StandaloneProxyError(
                f"rules[{i}].cert_id {rule['cert_id']!r} 不存在于 reverse_proxy.certificates")
        normalized.append(rule)

    reserved = {_config_port(https_port, 5443),
                _config_port(config.get("gateway_port"), DEFAULT_GATEWAY_PORT),
                _config_port(config.get("auth_api_port"), DEFAULT_AUTH_API_PORT)}

    by_port = {}
    for i, rule in enumerate(normalized, 1):
        if not rule["enabled"]:
            continue
        port = rule["listen_port"]
        if port in reserved:
            raise StandaloneProxyError(
                f"rules[{i}].listen_port {port} 与面板/认证网关/认证服务端口冲突")
        by_port.setdefault(port, []).append((i, rule))

    for port in sorted(by_port):
        items = by_port[port]
        ssl_modes = {r["ssl_enabled"] for _, r in items}
        if len(ssl_modes) > 1:
            raise StandaloneProxyError(
                f"端口 {port} 同时存在 HTTPS 与 HTTP 规则；同一端口只能选择一种协议")
        if len(items) > 1:
            seen_domains = {}
            for idx, r in items:
                if not r["domain"]:
                    raise StandaloneProxyError(
                        f"端口 {port} 有多条启用规则时每条都必须填写域名（rules[{idx}] 为空）")
                if r["domain"] in seen_domains:
                    raise StandaloneProxyError(
                        f"端口 {port} 域名 {r['domain']!r} 重复（rules[{idx}]）")
                seen_domains[r["domain"]] = idx
        if any(r["reject_direct_ip"] for _, r in items):
            for idx, r in items:
                if not r["domain"]:
                    raise StandaloneProxyError(
                        f"端口 {port} 开启禁止 IP 直连时所有启用规则都必须填写域名"
                        f"（rules[{idx}] 为空）")


def _iter_enabled(config):
    if not isinstance(config, dict):
        return
    sp = config.get("standalone_proxy")
    if not isinstance(sp, dict) or not isinstance(sp.get("rules"), list):
        return
    for raw in sp["rules"]:
        if not isinstance(raw, dict):
            continue
        en = raw.get("enabled", True)
        if not isinstance(en, bool) or not en:
            continue
        if isinstance(raw.get("listen_port"), bool):
            continue
        try:
            port = _strict_port(raw.get("listen_port"), "listen_port")
        except StandaloneProxyError:
            continue
        mode = raw.get("access_mode", DEFAULT_ACCESS_MODE)
        if not isinstance(mode, str) or mode.strip() not in ACCESS_MODES:
            continue
        yield port, mode.strip()


def knock_tcp_ports(config):
    """已启用且 access_mode == knock_required 的监听端口集合。"""
    return {port for port, mode in _iter_enabled(config)
            if mode == "knock_required"}


def public_direct_tcp_ports(config):
    """已启用且 access_mode == public_direct 的排序去重端口列表。"""
    return sorted({port for port, mode in _iter_enabled(config)
                   if mode == "public_direct"})


def _safe_ssl_path(fn, raw):
    if not callable(fn):
        return ""
    try:
        return fn(raw) or ""
    except Exception:
        return ""


def _resolve_cert(rule, default_cert_id, certs, default_cert_path,
                  default_key_path, safe_ssl_path_fn):
    cid = rule.get("cert_id") or default_cert_id
    chosen = certs.get(cid) if cid else None
    if isinstance(chosen, dict):
        cp = _safe_ssl_path(safe_ssl_path_fn, chosen.get("cert_path", ""))
        kp = _safe_ssl_path(safe_ssl_path_fn, chosen.get("key_path", ""))
        if cp and kp:
            return cp, kp
    return default_cert_path, default_key_path


def _format_target_host(host):
    h = str(host or "")
    if ":" in h and not h.startswith("["):
        return "[" + h + "]"
    return h


def generate_standalone_nginx_conf(config, *, default_cert_path, default_key_path,
                                    safe_ssl_path_fn, safe_cidr_fn, tls_version_map):
    """生成独立反代 nginx 配置；没有任何已启用规则时返回 None。

    绝不输出 log_format nftgw（那是认证网关 00-nftables-web-gateway.conf
    的专属定义，重复定义会让 nginx -t 失败）。
    """
    if not isinstance(config, dict):
        return None
    sp = config.get("standalone_proxy")
    if not isinstance(sp, dict) or not isinstance(sp.get("rules"), list):
        return None

    rules = []
    for raw in sp["rules"]:
        try:
            rule = normalize_rule(raw, validate_id=False)
        except StandaloneProxyError as e:
            print(f"[WARN] 独立反代规则非法，已跳过（{e}）", flush=True)
            continue
        if rule["enabled"]:
            rules.append(rule)
    if not rules:
        return None

    rp = config.get("reverse_proxy")
    if not isinstance(rp, dict):
        rp = {}
    settings = rp.get("settings")
    if not isinstance(settings, dict):
        settings = {}
    certs = {}
    if isinstance(rp.get("certificates"), list):
        for c in rp["certificates"]:
            if isinstance(c, dict) and c.get("id"):
                certs[str(c["id"])] = c
    default_cert_id = str(settings.get("default_cert_id", "") or "")

    tls_min = str(settings.get("tls_min_version", "TLSv1.2") or "TLSv1.2")
    tls_map = tls_version_map if isinstance(tls_version_map, dict) else {}
    tls_protos = tls_map.get(tls_min, "TLSv1.2 TLSv1.3")

    try:
        lan_cidr = safe_cidr_fn(config.get("lan_subnet4"), DEFAULT_LAN_CIDR) if callable(safe_cidr_fn) else DEFAULT_LAN_CIDR
    except Exception:
        lan_cidr = DEFAULT_LAN_CIDR
    if not lan_cidr:
        lan_cidr = DEFAULT_LAN_CIDR

    groups = {}
    for rule in rules:
        groups.setdefault(rule["listen_port"], []).append(rule)

    L = [
        STANDALONE_CONF_MARKER,
        f"# 独立反代（免认证网关登录）：{len(rules)} 条规则",
        "# 请勿手动修改 —— 面板会在保存独立反代规则时重新生成本文件",
    ]

    if any(r["websocket"] for r in rules):
        L.append("")
        L.append("map $http_upgrade $sp_connection_upgrade {")
        L.append("    default upgrade;")
        L.append("    ''      close;")
        L.append("}")

    for port in sorted(groups):
        port_rules = groups[port]
        if any(r["reject_direct_ip"] and r["ssl_enabled"] for r in port_rules):
            L.append("")
            L.append(f"# ==== 端口 {port}：禁止 IP / 未知域名直连（TLS 握手级拒绝） ====")
            L.append("server {")
            L.append(f"    listen {port} ssl default_server;")
            L.append(f"    listen [::]:{port} ssl default_server;")
            L.append("    server_name _;")
            L.append("    server_tokens off;")
            L.append("    ssl_reject_handshake on;")
            L.append("    return 444;")
            L.append("}")

        for r in port_rules:
            L.append("")
            L.append(f"# ==== 独立反代：{r['name']}（端口 {port}） ====")
            L.append("server {")
            if r["ssl_enabled"]:
                L.append(f"    listen {port} ssl;")
                L.append(f"    listen [::]:{port} ssl;")
                L.append("    http2 on;")
            else:
                L.append(f"    listen {port};")
                L.append(f"    listen [::]:{port};")
            L.append("    server_tokens off;")
            if r["domain"]:
                L.append(f"    server_name {r['domain']};")

            if r["ssl_enabled"]:
                cert_path, key_path = _resolve_cert(
                    r, default_cert_id, certs,
                    default_cert_path, default_key_path, safe_ssl_path_fn)
                L.append("")
                L.append("    # SSL")
                L.append(f"    ssl_certificate {cert_path};")
                L.append(f"    ssl_certificate_key {key_path};")
                L.append(f"    ssl_protocols {tls_protos};")
                L.append(f"    ssl_session_cache shared:{_SSL_ZONE}:{_SSL_ZONE_SIZE};")
                L.append("    ssl_session_timeout 1d;")

            if r["access_mode"] == "lan_only":
                L.append("")
                L.append("    # 仅内网可达")
                L.append(f"    allow {lan_cidr};")
                L.append("    allow 127.0.0.1;")
                L.append("    allow ::1;")
                L.append("    deny all;")

            proto = r["target_protocol"]
            target = _format_target_host(r["target_host"])
            host_header = "$host" if port in (80, 443) else "$host:$server_port"
            L.append("")
            L.append("    location / {")
            L.append(f"        proxy_pass {proto}://{target}:{r['target_port']};")
            L.append("        proxy_http_version 1.1;")
            L.append(f"        proxy_set_header Host {host_header};")
            L.append("        proxy_set_header X-Real-IP $remote_addr;")
            L.append("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
            L.append("        proxy_set_header X-Forwarded-Proto $scheme;")
            L.append(f"        client_max_body_size {r['client_max_body_size']};")
            if proto == "https":
                L.append("        proxy_ssl_server_name on;")
            if r["websocket"]:
                L.append("        proxy_set_header Upgrade $http_upgrade;")
                L.append("        proxy_set_header Connection $sp_connection_upgrade;")
            L.append('        add_header X-Content-Type-Options "nosniff" always;')
            L.append("    }")
            L.append("}")

    return "\n".join(L)
