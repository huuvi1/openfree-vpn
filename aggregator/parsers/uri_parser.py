"""Parser for multi-protocol proxy URIs (VMess, VLESS, Trojan, Shadowsocks, Hysteria2, WireGuard)."""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from models import ServerNode, make_server_id, utc_now_iso

_SUPPORTED_SCHEMES = (
    "vmess://",
    "vless://",
    "trojan://",
    "ss://",
    "hy2://",
    "hysteria2://",
    "wireguard://",
    "wg://",
)

_COUNTRY_CODE_MAP = {
    "US": "United States",
    "SG": "Singapore",
    "JP": "Japan",
    "KR": "South Korea",
    "HK": "Hong Kong",
    "TW": "Taiwan",
    "VN": "Vietnam",
    "TH": "Thailand",
    "DE": "Germany",
    "NL": "Netherlands",
    "GB": "United Kingdom",
    "UK": "United Kingdom",
    "FR": "France",
    "CA": "Canada",
    "AU": "Australia",
    "IN": "India",
    "ID": "Indonesia",
    "MY": "Malaysia",
    "FI": "Finland",
    "SE": "Sweden",
    "CH": "Switzerland",
    "PL": "Poland",
    "TR": "Turkey",
    "RU": "Russia",
    "BR": "Brazil",
}

_FLAG_RE = re.compile(r"([\U0001F1E6-\U0001F1FF]{2})")
_CC_TOKEN_RE = re.compile(r"(?:^|[\s\[\(\-_|/])([A-Z]{2})(?:$|[\s\]\)\-_|/0-9])")


def _b64_decode(data: str) -> str:
    cleaned = data.strip().replace("-", "+").replace("_", "/")
    cleaned = "".join(cleaned.split())
    padding = (-len(cleaned)) % 4
    if padding:
        cleaned += "=" * padding
    return base64.b64decode(cleaned).decode("utf-8", errors="replace")


def _flag_to_cc(flag: str) -> str:
    if len(flag) != 2:
        return "ZZ"
    base = 0x1F1E6
    return chr(ord(flag[0]) - base + ord("A")) + chr(ord(flag[1]) - base + ord("A"))


def _infer_country(name: str) -> tuple[str, str]:
    flag_match = _FLAG_RE.search(name)
    if flag_match:
        cc = _flag_to_cc(flag_match.group(1))
        if cc == "UK":
            cc = "GB"
        return cc, _COUNTRY_CODE_MAP.get(cc, cc)

    upper = name.upper()
    for match in _CC_TOKEN_RE.finditer(upper):
        code = match.group(1)
        if code in _COUNTRY_CODE_MAP:
            normalized = "GB" if code == "UK" else code
            return normalized, _COUNTRY_CODE_MAP[normalized]

    for code, cname in _COUNTRY_CODE_MAP.items():
        if cname.upper() in upper:
            normalized = "GB" if code == "UK" else code
            return normalized, _COUNTRY_CODE_MAP[normalized]

    return "ZZ", "Global"


def _first_param(params: dict[str, list[str]], key: str, default: str = "") -> str:
    vals = params.get(key)
    if not vals:
        return default
    return vals[0].strip()


def _parse_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


def _valid_host_port(host: str, port: int) -> bool:
    if not host or " " in host or len(host) > 253:
        return False
    return 1 <= port <= 65535


def _build_transport(net_type: str, host_header: str, path: str, service_name: str) -> dict[str, Any] | None:
    nt = (net_type or "tcp").lower()
    if nt == "ws":
        transport: dict[str, Any] = {"type": "ws", "path": path or "/"}
        if host_header:
            transport["headers"] = {"Host": host_header}
        return transport
    if nt == "grpc":
        return {"type": "grpc", "service_name": service_name or path or ""}
    if nt in ("http", "h2"):
        transport = {"type": "http", "path": path or "/"}
        if host_header:
            transport["host"] = [h.strip() for h in host_header.split(",") if h.strip()]
        return transport
    if nt == "httpupgrade":
        transport = {"type": "httpupgrade", "path": path or "/"}
        if host_header:
            transport["host"] = host_header
        return transport
    return None


def _build_tls(
    security: str,
    sni: str,
    fp: str,
    alpn: str,
    pbk: str,
    sid: str,
    insecure: bool,
) -> dict[str, Any] | None:
    sec = (security or "").lower()
    if sec not in ("tls", "reality", "xtls"):
        return None

    tls: dict[str, Any] = {"enabled": True}
    if sni:
        tls["server_name"] = sni
    if insecure:
        tls["insecure"] = True
    if alpn:
        tls["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if sec == "reality" and pbk:
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid or ""}
    return tls


def _parse_vmess(uri: str, source_name: str) -> ServerNode | None:
    raw_b64 = uri[len("vmess://") :].split("#", 1)[0].strip()
    try:
        payload = json.loads(_b64_decode(raw_b64))
    except Exception:
        return None

    host = str(payload.get("add") or "").strip()
    port = _parse_int(payload.get("port"), 0)
    uuid = str(payload.get("id") or "").strip()
    if not uuid or not _valid_host_port(host, port):
        return None

    name = str(payload.get("ps") or f"VMess {host}:{port}").strip()
    net = str(payload.get("net") or "tcp").lower()
    tls_flag = str(payload.get("tls") or "").lower()
    sni = str(payload.get("sni") or payload.get("host") or host).strip()
    ws_host = str(payload.get("host") or "").strip()
    path = str(payload.get("path") or "/").strip()
    aid = _parse_int(payload.get("aid"), 0)
    scy = str(payload.get("scy") or "auto").strip() or "auto"
    fp = str(payload.get("fp") or "").strip()
    alpn = str(payload.get("alpn") or "").strip()

    outbound: dict[str, Any] = {
        "type": "vmess",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": scy,
        "alter_id": aid,
    }
    if tls_flag == "tls":
        tls_obj = _build_tls("tls", sni, fp, alpn, "", "", insecure=True)
        if tls_obj:
            outbound["tls"] = tls_obj
    transport = _build_transport(net, ws_host, path, path)
    if transport:
        outbound["transport"] = transport

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("vmess", host, port, uuid[:8]),
        name=name,
        protocol="vmess",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def _parse_vless(uri: str, source_name: str) -> ServerNode | None:
    parsed = urlparse(uri)
    uuid = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    if not uuid or not _valid_host_port(host, port):
        return None

    params = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"VLESS {host}:{port}"
    security = _first_param(params, "security", "none")
    net_type = _first_param(params, "type", "tcp")
    sni = _first_param(params, "sni", _first_param(params, "host", host))
    ws_host = _first_param(params, "host", "")
    path = unquote(_first_param(params, "path", "/"))
    service_name = unquote(_first_param(params, "serviceName", ""))
    fp = _first_param(params, "fp", "chrome")
    alpn = unquote(_first_param(params, "alpn", ""))
    pbk = _first_param(params, "pbk", "")
    sid = _first_param(params, "sid", "")
    flow = _first_param(params, "flow", "")
    insecure = _first_param(params, "allowInsecure", "0") in ("1", "true")

    outbound: dict[str, Any] = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": uuid,
    }
    if flow:
        outbound["flow"] = flow
    tls_obj = _build_tls(security, sni, fp, alpn, pbk, sid, insecure=insecure)
    if tls_obj:
        outbound["tls"] = tls_obj
    transport = _build_transport(net_type, ws_host, path, service_name)
    if transport:
        outbound["transport"] = transport

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("vless", host, port, uuid[:8]),
        name=name,
        protocol="vless",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def _parse_trojan(uri: str, source_name: str) -> ServerNode | None:
    parsed = urlparse(uri)
    password = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    if not password or not _valid_host_port(host, port):
        return None

    params = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"Trojan {host}:{port}"
    net_type = _first_param(params, "type", "tcp")
    sni = _first_param(params, "sni", _first_param(params, "peer", host))
    ws_host = _first_param(params, "host", "")
    path = unquote(_first_param(params, "path", "/"))
    service_name = unquote(_first_param(params, "serviceName", ""))
    fp = _first_param(params, "fp", "")
    alpn = unquote(_first_param(params, "alpn", ""))
    insecure = _first_param(params, "allowInsecure", "0") in ("1", "true")

    outbound: dict[str, Any] = {
        "type": "trojan",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": _build_tls("tls", sni, fp, alpn, "", "", insecure=insecure)
        or {"enabled": True, "server_name": sni},
    }
    transport = _build_transport(net_type, ws_host, path, service_name)
    if transport:
        outbound["transport"] = transport

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("trojan", host, port, password[:8]),
        name=name,
        protocol="trojan",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def _parse_shadowsocks(uri: str, source_name: str) -> ServerNode | None:
    body = uri[len("ss://") :].strip()
    fragment = ""
    if "#" in body:
        body, fragment = body.split("#", 1)
    name = unquote(fragment).strip()

    # Strip query string (plugin params not required for base outbound)
    if "?" in body:
        body, _ = body.split("?", 1)

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
        else:
            try:
                decoded_ui = _b64_decode(userinfo)
                if ":" not in decoded_ui:
                    return None
                method, password = decoded_ui.split(":", 1)
            except Exception:
                return None
    else:
        try:
            decoded = _b64_decode(body)
        except Exception:
            return None
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        method, password = userinfo.split(":", 1)

    parsed_hp = urlparse(f"ss://{hostport}")
    host = (parsed_hp.hostname or "").strip()
    port = parsed_hp.port or 0
    if not method or not password or not _valid_host_port(host, port):
        return None

    if not name:
        name = f"SS {host}:{port}"

    outbound: dict[str, Any] = {
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "method": method.strip(),
        "password": password,
    }

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("shadowsocks", host, port, method),
        name=name,
        protocol="shadowsocks",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def _parse_hysteria2(uri: str, source_name: str) -> ServerNode | None:
    normalized = uri.replace("hy2://", "hysteria2://", 1)
    parsed = urlparse(normalized)
    password = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    if not password or not _valid_host_port(host, port):
        return None

    params = parse_qs(parsed.query)
    name = unquote(parsed.fragment or "").strip() or f"Hysteria2 {host}:{port}"
    sni = _first_param(params, "sni", host)
    insecure = _first_param(params, "insecure", "0") in ("1", "true")
    obfs = _first_param(params, "obfs", "")
    obfs_password = _first_param(params, "obfs-password", "")

    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": _build_tls("tls", sni, "", "", "", "", insecure=insecure)
        or {"enabled": True, "server_name": sni},
    }
    if obfs and obfs != "none":
        outbound["obfs"] = {"type": obfs, "password": obfs_password}

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("hysteria2", host, port, password[:8]),
        name=name,
        protocol="hysteria2",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def _parse_wireguard(uri: str, source_name: str) -> ServerNode | None:
    normalized = uri.replace("wg://", "wireguard://", 1)
    parsed = urlparse(normalized)
    private_key = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 51820
    if not private_key or not _valid_host_port(host, port):
        return None

    params = parse_qs(parsed.query)
    public_key = unquote(_first_param(params, "publickey", _first_param(params, "publicKey", "")))
    if not public_key:
        return None

    name = unquote(parsed.fragment or "").strip() or f"WireGuard {host}:{port}"
    raw_address = unquote(_first_param(params, "address", "10.0.0.2/32"))
    addresses = [addr.strip() for addr in raw_address.split(",") if addr.strip()]
    mtu = _parse_int(_first_param(params, "mtu", "1420"), 1420)
    reserved_str = _first_param(params, "reserved", "")
    reserved: list[int] = []
    if reserved_str:
        try:
            reserved = [int(x.strip()) for x in reserved_str.split(",") if x.strip()]
        except ValueError:
            reserved = []

    outbound: dict[str, Any] = {
        "type": "wireguard",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "local_address": addresses,
        "private_key": private_key,
        "peer_public_key": public_key,
        "mtu": mtu,
    }
    if reserved:
        outbound["reserved"] = reserved

    cc, cname = _infer_country(name)
    return ServerNode(
        id=make_server_id("wireguard", host, port, public_key[:8]),
        name=name,
        protocol="wireguard",
        host=host,
        port=port,
        country_code=cc,
        country_name=cname,
        source=source_name,
        singbox_outbound=outbound,
        raw_config=uri,
        updated_at=utc_now_iso(),
    )


def decode_subscription_text(raw_text: str) -> str:
    """Decode base64-encoded subscription content if needed, otherwise return as-is."""
    stripped = raw_text.strip()
    if not stripped:
        return ""
    if any(scheme in stripped for scheme in _SUPPORTED_SCHEMES):
        return stripped
    # Try base64 decode
    try:
        decoded = _b64_decode(stripped)
        if any(scheme in decoded for scheme in _SUPPORTED_SCHEMES):
            return decoded
    except Exception:
        pass
    return stripped


def parse_uri(uri: str, source_name: str = "custom") -> ServerNode | None:
    """Parse a single proxy URI into a ServerNode."""
    line = uri.strip()
    if not line:
        return None
    lower = line.lower()
    try:
        if lower.startswith("vmess://"):
            return _parse_vmess(line, source_name)
        if lower.startswith("vless://"):
            return _parse_vless(line, source_name)
        if lower.startswith("trojan://"):
            return _parse_trojan(line, source_name)
        if lower.startswith("ss://"):
            return _parse_shadowsocks(line, source_name)
        if lower.startswith("hy2://") or lower.startswith("hysteria2://"):
            return _parse_hysteria2(line, source_name)
        if lower.startswith("wireguard://") or lower.startswith("wg://"):
            return _parse_wireguard(line, source_name)
    except Exception:
        return None
    return None


def parse_uri_subscription(raw_text: str, source_name: str = "subscription") -> list[ServerNode]:
    """Decode and parse a multi-line proxy URI subscription."""
    decoded = decode_subscription_text(raw_text)
    nodes: list[ServerNode] = []
    for raw_line in decoded.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        node = parse_uri(line, source_name=source_name)
        if node is not None:
            nodes.append(node)
    return nodes
