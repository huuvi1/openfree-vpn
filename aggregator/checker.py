"""Async TCP/UDP reachability checker, DNS validation, deduplication, and server ranking."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import time
from collections import defaultdict
from typing import Iterable

from models import ServerNode

_PROTO_RE = re.compile(r"^\s*proto\s+([a-z0-9\-]+)", re.MULTILINE | re.IGNORECASE)


def deduplicate_servers(nodes: Iterable[ServerNode]) -> list[ServerNode]:
    """Deduplicate by (protocol, host, port), keeping the higher-scored / lower-latency entry."""
    best: dict[tuple[str, str, int], ServerNode] = {}
    for node in nodes:
        key = node.dedupe_key()
        existing = best.get(key)
        if existing is None:
            best[key] = node
            continue
        existing_rank = (existing.score, -(existing.latency_ms or 99999))
        candidate_rank = (node.score, -(node.latency_ms or 99999))
        if candidate_rank > existing_rank:
            best[key] = node
    return list(best.values())


def _is_openvpn_udp(node: ServerNode) -> bool:
    if node.protocol != "openvpn":
        return False
    m = _PROTO_RE.search(node.raw_config or "")
    if not m:
        return True
    return not m.group(1).lower().startswith("tcp")


def _probe_openvpn_udp_sync(host: str, port: int, timeout_sec: float) -> int | None:
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_sec)
    try:
        # Standard OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7 << 3 = 0x38)
        payload = b"\x38" + os.urandom(8) + b"\x00\x00\x00\x00\x00"
        start = time.perf_counter()
        sock.sendto(payload, (ip, port))
        sock.recvfrom(256)
        return max(1, int((time.perf_counter() - start) * 1000))
    except Exception:
        return None
    finally:
        sock.close()


async def _probe_tcp(node: ServerNode, timeout_sec: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        start = time.perf_counter()
        writer = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(node.host, node.port),
                timeout=timeout_sec,
            )
            elapsed_ms = max(1, int((time.perf_counter() - start) * 1000))
            node.latency_ms = elapsed_ms
            return True
        except Exception:
            return False
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass


async def _probe_openvpn_udp(node: ServerNode, timeout_sec: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        rtt = await asyncio.to_thread(_probe_openvpn_udp_sync, node.host, node.port, timeout_sec)
        if rtt is not None:
            node.latency_ms = rtt
            return True
        return False


async def _probe_udp_dns(node: ServerNode, timeout_sec: float, sem: asyncio.Semaphore) -> bool:
    """Validate DNS resolution for UDP-only protocols (Hysteria2, WireGuard)."""
    async with sem:
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.getaddrinfo(node.host, node.port), timeout=timeout_sec)
            return True
        except Exception:
            return False


async def check_servers_tcp(
    nodes: list[ServerNode],
    timeout_sec: float = 2.5,
    max_concurrency: int = 60,
) -> list[ServerNode]:
    """Keep servers that pass protocol-appropriate health checks (TCP / OpenVPN UDP / DNS)."""
    if not nodes:
        return []

    sem = asyncio.Semaphore(max(1, max_concurrency))
    tasks = []
    for node in nodes:
        if node.protocol in ("hysteria2", "wireguard"):
            tasks.append(_probe_udp_dns(node, timeout_sec, sem))
        elif _is_openvpn_udp(node):
            tasks.append(_probe_openvpn_udp(node, timeout_sec, sem))
        else:
            tasks.append(_probe_tcp(node, timeout_sec, sem))

    results = await asyncio.gather(*tasks, return_exceptions=False)
    return [node for node, ok in zip(nodes, results) if ok]


def rank_and_cap_servers(
    nodes: Iterable[ServerNode],
    max_total: int = 300,
    max_per_protocol: int = 80,
    max_per_country_per_protocol: int = 15,
) -> list[ServerNode]:
    """Sort servers by latency/score and enforce balanced protocol/country caps (round-robin across protocols)."""
    by_protocol: dict[str, list[ServerNode]] = defaultdict(list)
    for node in nodes:
        by_protocol[node.protocol].append(node)

    for proto_nodes in by_protocol.values():
        proto_nodes.sort(
            key=lambda n: (
                n.latency_ms is None,
                n.latency_ms if n.latency_ms is not None else 999999,
                -n.score,
                -(n.speed_mbps or 0.0),
            )
        )

    proto_counts: dict[str, int] = defaultdict(int)
    country_proto_counts: dict[tuple[str, str], int] = defaultdict(int)
    indices: dict[str, int] = {p: 0 for p in by_protocol}
    protocols = sorted(by_protocol.keys())
    selected: list[ServerNode] = []

    while len(selected) < max_total:
        progressed = False
        for proto in protocols:
            if len(selected) >= max_total:
                break
            if proto_counts[proto] >= max_per_protocol:
                continue
            plist = by_protocol[proto]
            idx = indices[proto]
            while idx < len(plist):
                candidate = plist[idx]
                idx += 1
                cp_key = (proto, candidate.country_code)
                if country_proto_counts[cp_key] >= max_per_country_per_protocol:
                    continue
                country_proto_counts[cp_key] += 1
                proto_counts[proto] += 1
                selected.append(candidate)
                progressed = True
                break
            indices[proto] = idx
        if not progressed:
            break

    selected.sort(
        key=lambda n: (
            n.latency_ms is None,
            n.latency_ms if n.latency_ms is not None else 999999,
            -n.score,
            -(n.speed_mbps or 0.0),
        )
    )
    return selected
