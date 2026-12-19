"""CLI entry point for aggregating public VPN servers into static JSON feeds."""

from __future__ import annotations

import argparse
import asyncio
import json
import ssl
import sys
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve when invoked directly as `python aggregator/main.py`
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from checker import check_servers_tcp, deduplicate_servers, rank_and_cap_servers
from models import ServerNode, utc_now_iso
from parsers.uri_parser import parse_uri_subscription
from parsers.vpngate import filter_best_vpngate, parse_vpngate_csv


def _fetch_url(url: str, timeout_sec: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "OpenFreeVPN-Aggregator/1.0 (+https://github.com)"},
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
        data = resp.read()
    return data.decode("utf-8", errors="replace")


def load_sources_config(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def build_feed_payload(servers: list[ServerNode], feed_name: str = "unified") -> dict[str, Any]:
    protocol_counts = dict(sorted(Counter(s.protocol for s in servers).items()))
    return {
        "version": 1,
        "feed": feed_name,
        "generated_at": utc_now_iso(),
        "total": len(servers),
        "protocols": protocol_counts,
        "servers": [s.to_dict() for s in servers],
    }


def _collect_from_sources(config: dict[str, Any], timeout_sec: int) -> list[ServerNode]:
    collected: list[ServerNode] = []
    sources = config.get("sources", [])

    for src in sources:
        if not src.get("enabled", False):
            continue
        name = str(src.get("name", "unknown"))
        src_type = str(src.get("type", ""))
        url = str(src.get("url", "")).strip()
        if not url:
            continue

        print(f"[fetch] {name} ({src_type}) -> {url}")
        try:
            body = _fetch_url(url, timeout_sec=timeout_sec)
        except Exception as exc:
            print(f"[warn]  failed to fetch {name}: {exc}", file=sys.stderr)
            continue

        if src_type == "vpngate_csv":
            parsed = filter_best_vpngate(parse_vpngate_csv(body, source_name=name), limit=120)
        elif src_type == "uri_subscription":
            parsed = parse_uri_subscription(body, source_name=name)
        else:
            print(f"[warn]  unsupported source type '{src_type}' for {name}", file=sys.stderr)
            parsed = []

        print(f"[parse] {name}: {len(parsed)} nodes")
        collected.extend(parsed)

    return collected


def write_outputs(servers: list[ServerNode], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    unified_path = output_dir / "servers.json"
    singbox_path = output_dir / "servers_singbox.json"
    vpngate_path = output_dir / "servers_vpngate.json"

    singbox_nodes = [s for s in servers if s.singbox_outbound is not None]
    vpngate_nodes = [s for s in servers if s.protocol == "openvpn"]

    unified_path.write_text(
        json.dumps(build_feed_payload(servers, "unified"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    singbox_path.write_text(
        json.dumps(build_feed_payload(singbox_nodes, "singbox"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    vpngate_path.write_text(
        json.dumps(build_feed_payload(vpngate_nodes, "vpngate"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print(
        f"[write] unified={len(servers)} singbox={len(singbox_nodes)} vpngate={len(vpngate_nodes)} -> {output_dir}"
    )


def run(args: argparse.Namespace) -> int:
    config = load_sources_config(Path(args.sources))
    settings = config.get("settings", {})

    request_timeout = int(args.request_timeout or settings.get("request_timeout_sec", 20))
    tcp_timeout = float(args.timeout or settings.get("tcp_check_timeout_sec", 2.5))
    max_concurrency = int(settings.get("max_concurrency", 60))
    max_total = int(args.max_servers or settings.get("max_servers_total", 300))
    max_per_proto = int(settings.get("max_per_protocol", 80))
    max_per_country = int(settings.get("max_per_country_per_protocol", 15))

    raw_nodes = _collect_from_sources(config, timeout_sec=request_timeout)
    deduped = deduplicate_servers(raw_nodes)
    print(f"[dedupe] {len(raw_nodes)} -> {len(deduped)} unique nodes")

    if args.skip_check:
        checked = deduped
        print("[check] skipped TCP reachability check")
    else:
        # Cap pre-check candidates so CI completes quickly even with huge feeds
        candidates = deduped[: max_total * 4]
        print(f"[check] TCP probing {len(candidates)} nodes (timeout={tcp_timeout}s)...")
        checked = asyncio.run(
            check_servers_tcp(
                candidates,
                timeout_sec=tcp_timeout,
                max_concurrency=max_concurrency,
            )
        )
        print(f"[check] alive/passthrough: {len(checked)}")

    final_servers = rank_and_cap_servers(
        checked,
        max_total=max_total,
        max_per_protocol=max_per_proto,
        max_per_country_per_protocol=max_per_country,
    )

    if args.dry_run:
        payload = build_feed_payload(final_servers, "unified")
        print(json.dumps({k: v for k, v in payload.items() if k != "servers"}, indent=2))
        print(f"[dry-run] would write {len(final_servers)} servers")
        return 0

    write_outputs(final_servers, Path(args.output_dir))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Aggregate public VPN configurations to JSON feeds.")
    parser.add_argument(
        "--sources",
        default=str(_ROOT / "sources.json"),
        help="Path to sources.json config file",
    )
    parser.add_argument(
        "--output-dir",
        default=str(_ROOT.parent / "public"),
        help="Directory where servers.json files are written",
    )
    parser.add_argument("--request-timeout", type=int, default=None, help="HTTP request timeout (sec)")
    parser.add_argument("--timeout", type=float, default=None, help="TCP check timeout (sec)")
    parser.add_argument("--max-servers", type=int, default=None, help="Maximum total servers in feed")
    parser.add_argument("--skip-check", action="store_true", help="Skip TCP reachability checks")
    parser.add_argument("--dry-run", action="store_true", help="Do not write output files")
    return parser


if __name__ == "__main__":
    raise SystemExit(run(build_arg_parser().parse_args()))
