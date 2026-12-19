"""Parser for the official VPNGate CSV API (https://www.vpngate.net/api/iphone/)."""

from __future__ import annotations

import base64
import csv
import io
import re
from typing import Iterable

from models import ServerNode, make_server_id, utc_now_iso

_REMOTE_RE = re.compile(r"^\s*remote\s+([^\s]+)\s+(\d+)", re.MULTILINE | re.IGNORECASE)
_PROTO_RE = re.compile(r"^\s*proto\s+([a-z0-9]+)", re.MULTILINE | re.IGNORECASE)


def _decode_ovpn(b64_data: str) -> str:
    cleaned = b64_data.strip()
    padding = (-len(cleaned)) % 4
    if padding:
        cleaned += "=" * padding
    return base64.b64decode(cleaned).decode("utf-8", errors="replace")


def _safe_int(value: str | None, default: int = 0) -> int:
    try:
        return int(float((value or "").strip()))
    except (ValueError, TypeError):
        return default


def parse_vpngate_csv(csv_text: str, source_name: str = "vpngate_official") -> list[ServerNode]:
    """Parse VPNGate CSV payload into ServerNode entries."""
    lines: list[str] = []
    for raw_line in csv_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("*"):
            continue
        if line.startswith("#HostName"):
            lines.append(line.lstrip("#"))
            continue
        if line.startswith("#"):
            continue
        lines.append(raw_line)

    if len(lines) < 2:
        return []

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    nodes: list[ServerNode] = []
    now = utc_now_iso()

    for row in reader:
        b64_cfg = (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        if not b64_cfg:
            continue

        try:
            ovpn_text = _decode_ovpn(b64_cfg)
        except Exception:
            continue

        remote_match = _REMOTE_RE.search(ovpn_text)
        ip = (row.get("IP") or "").strip()
        if remote_match:
            host = remote_match.group(1).strip()
            port = _safe_int(remote_match.group(2), 1194)
        elif ip:
            host = ip
            port = 1194
        else:
            continue

        proto_match = _PROTO_RE.search(ovpn_text)
        transport = proto_match.group(1).lower() if proto_match else "udp"

        country_short = (row.get("CountryShort") or "ZZ").strip().upper()[:2] or "ZZ"
        country_long = (row.get("CountryLong") or "Unknown").strip()
        hostname = (row.get("HostName") or host).strip()
        ping_raw = _safe_int(row.get("Ping"), -1)
        speed_bps = _safe_int(row.get("Speed"), 0)
        speed_mbps = round(speed_bps / 1_000_000.0, 2) if speed_bps > 0 else None
        score = _safe_int(row.get("Score"), 0)

        server_id = make_server_id("openvpn", host, port, transport)
        display_name = f"{country_long} · {hostname} ({transport.upper()})"

        nodes.append(
            ServerNode(
                id=server_id,
                name=display_name,
                protocol="openvpn",
                host=host,
                port=port,
                country_code=country_short,
                country_name=country_long,
                latency_ms=ping_raw if ping_raw > 0 else None,
                speed_mbps=speed_mbps,
                score=score,
                source=source_name,
                singbox_outbound=None,
                raw_config=ovpn_text,
                updated_at=now,
            )
        )

    return nodes


def filter_best_vpngate(nodes: Iterable[ServerNode], limit: int = 80) -> list[ServerNode]:
    """Sort VPNGate nodes by score descending and speed descending."""
    ranked = sorted(
        nodes,
        key=lambda n: (n.score, n.speed_mbps or 0.0, -(n.latency_ms or 99999)),
        reverse=True,
    )
    return ranked[:limit]
