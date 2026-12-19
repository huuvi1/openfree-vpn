"""Data models for the OpenFreeVPN aggregator."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def make_server_id(protocol: str, host: str, port: int, extra: str = "") -> str:
    raw = f"{protocol.lower()}|{host.lower().strip()}|{port}|{extra}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class ServerNode:
    id: str
    name: str
    protocol: str  # vless, vmess, trojan, shadowsocks, hysteria2, wireguard, openvpn
    host: str
    port: int
    country_code: str = "ZZ"
    country_name: str = "Unknown"
    latency_ms: int | None = None
    speed_mbps: float | None = None
    score: int = 0
    source: str = ""
    singbox_outbound: dict[str, Any] | None = None
    raw_config: str = ""
    updated_at: str = field(default_factory=utc_now_iso)

    def dedupe_key(self) -> tuple[str, str, int]:
        return (self.protocol.lower(), self.host.lower().strip(), int(self.port))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
