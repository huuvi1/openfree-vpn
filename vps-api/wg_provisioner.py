#!/usr/bin/env python3
"""Hardened zero-dependency WireGuard peer provisioning API for OpenFreeVPN (Oracle Linux 9 / Python 3.9+).

Security & reliability properties:
- Keeps existing test peer (10.77.29.2/32) untouched; allocates exclusively from POOL_START..POOL_END (3..254).
- Never accepts or stores client private keys; validates 32-byte Base64 Curve25519 public keys only.
- Thread-safe sliding-window per-IP rate limiting (HTTP 429 + Retry-After).
- Background stale-peer reaper revokes inactive managed peers (> STALE_HANDSHAKE_DAYS or never handshaked > NEVER_HANDSHAKED_HOURS).
- Admin inspection endpoint GET /v1/admin/peers protected by X-Admin-Key.
- Serves over TLS 1.2+.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import json
import os
import re
import sqlite3
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

WG_IFACE = os.environ.get("WG_IFACE", "wg0")
WG_ENDPOINT = os.environ.get("WG_ENDPOINT", "129.221.129.210:51820")
WG_SERVER_PUBKEY = os.environ.get("WG_SERVER_PUBKEY", "PvonV4baZOBp+5f8wbP3elSnVvV/8WLgHtcfIjCraXg=")
POOL_PREFIX = os.environ.get("POOL_PREFIX", "10.77.29")
POOL_START = int(os.environ.get("POOL_START", "3"))
POOL_END = int(os.environ.get("POOL_END", "254"))
API_KEY = os.environ.get("API_KEY", "")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8443"))
TLS_CERT = os.environ.get("TLS_CERT", "/etc/openfreevpn/cert.pem")
TLS_KEY = os.environ.get("TLS_KEY", "/etc/openfreevpn/key.pem")
DB_PATH = os.environ.get("DB_PATH", "/var/lib/openfreevpn/peers.db")
RATE_LIMIT_PER_MIN = int(os.environ.get("RATE_LIMIT_PER_MIN", "10"))
STALE_HANDSHAKE_DAYS = int(os.environ.get("STALE_HANDSHAKE_DAYS", "7"))
NEVER_HANDSHAKED_HOURS = int(os.environ.get("NEVER_HANDSHAKED_HOURS", "24"))
REAP_INTERVAL_SEC = int(os.environ.get("REAP_INTERVAL_SEC", "3600"))
DNS_SERVERS = ["1.1.1.1", "1.0.0.1"]
CLIENT_MTU = 1380
KEEPALIVE = 25

_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_LOCK = threading.Lock()


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int = 10, window_sec: float = 60.0) -> None:
        self.max_requests = max(1, max_requests)
        self.window_sec = max(1.0, window_sec)
        self._hits: dict[str, collections.deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_sec
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                dq = collections.deque()
                self._hits[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                retry_after = max(1, int(dq[0] + self.window_sec - ts) + 1)
                return False, retry_after
            dq.append(ts)
            # Opportunistic cleanup to keep memory bounded
            if len(self._hits) > 4096:
                stale_keys = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for sk in stale_keys:
                    self._hits.pop(sk, None)
            return True, 0


_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=RATE_LIMIT_PER_MIN, window_sec=60.0)


def is_valid_wg_pubkey(value: str) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if len(cleaned) != 44 or not cleaned.endswith("="):
        return False
    try:
        raw = base64.b64decode(cleaned, validate=True)
        return len(raw) == 32
    except Exception:
        return False


def is_managed_ip(ip_str: str) -> bool:
    prefix = f"{POOL_PREFIX}."
    if not ip_str.startswith(prefix):
        return False
    tail = ip_str[len(prefix) :]
    try:
        octet = int(tail)
        return POOL_START <= octet <= POOL_END
    except ValueError:
        return False


def init_db(db_path: str | None = None) -> None:
    target = db_path or DB_PATH
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(target)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS peers (
                device_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL UNIQUE,
                assigned_ip TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def run_cmd(args: list[str]) -> None:
    subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def wg_apply_peer(pubkey: str, assigned_ip: str, old_pubkey: str | None = None) -> None:
    if old_pubkey and old_pubkey != pubkey:
        subprocess.run(["wg", "set", WG_IFACE, "peer", old_pubkey, "remove"], check=False)
    run_cmd(["wg", "set", WG_IFACE, "peer", pubkey, "allowed-ips", f"{assigned_ip}/32"])
    run_cmd(["wg-quick", "save", WG_IFACE])


def wg_remove_peer(pubkey: str) -> None:
    subprocess.run(["wg", "set", WG_IFACE, "peer", pubkey, "remove"], check=False)
    run_cmd(["wg-quick", "save", WG_IFACE])


def _ct_eq(a: str, b: str) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _get_live_used_ips() -> set[str]:
    used: set[str] = set()
    try:
        out = subprocess.check_output(["wg", "show", WG_IFACE, "allowed-ips"], text=True)
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            for cidr in parts[1].split(","):
                ip = cidr.split("/")[0].strip()
                if ip.startswith(f"{POOL_PREFIX}."):
                    used.add(ip)
    except Exception:
        pass
    return used


def _get_latest_handshakes() -> dict[str, int]:
    result: dict[str, int] = {}
    try:
        out = subprocess.check_output(["wg", "show", WG_IFACE, "latest-handshakes"], text=True)
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                try:
                    result[parts[0]] = int(parts[1])
                except ValueError:
                    pass
    except Exception:
        pass
    return result


def reap_stale_peers(now_ts: int | None = None) -> int:
    """Revoke managed peers (POOL_START..POOL_END) that have been inactive too long.
    Never touches unmanaged peers like 10.77.29.2/32.
    """
    ts = int(time.time()) if now_ts is None else now_ts
    stale_cutoff = ts - (STALE_HANDSHAKE_DAYS * 86400)
    never_cutoff = ts - (NEVER_HANDSHAKED_HOURS * 3600)
    handshakes = _get_latest_handshakes()
    reaped = 0

    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT device_id, public_key, assigned_ip, updated_at FROM peers WHERE status = 'active'"
        ).fetchall()
        for device_id, pubkey, assigned_ip, updated_at in rows:
            if not is_managed_ip(assigned_ip):
                continue
            last_hs = handshakes.get(pubkey, 0)
            is_stale = (last_hs > 0 and last_hs < stale_cutoff) or (
                last_hs == 0 and int(updated_at) < never_cutoff
            )
            if not is_stale:
                continue
            try:
                wg_remove_peer(pubkey)
                conn.execute(
                    "UPDATE peers SET status = 'revoked', updated_at = ? WHERE device_id = ?",
                    (ts, device_id),
                )
                conn.commit()
                reaped += 1
                print(
                    f"[reaper] revoked stale device={device_id[:12]} ip={assigned_ip}/32 last_hs={last_hs}",
                    flush=True,
                )
            except Exception as exc:
                print(f"[reaper] failed removing {assigned_ip}: {exc}", flush=True)

    return reaped


def _reaper_loop() -> None:
    while True:
        time.sleep(max(60, REAP_INTERVAL_SEC))
        try:
            count = reap_stale_peers()
            if count:
                print(f"[reaper] swept {count} stale peers", flush=True)
        except Exception as exc:
            print(f"[reaper] error: {exc}", flush=True)


def _allocate_ip(conn: sqlite3.Connection, live_ips: set[str] | None = None) -> str | None:
    db_ips = {
        row[0]
        for row in conn.execute("SELECT assigned_ip FROM peers WHERE status = 'active'").fetchall()
    }
    observed_live = _get_live_used_ips() if live_ips is None else live_ips
    used = db_ips | observed_live
    for octet in range(POOL_START, POOL_END + 1):
        candidate = f"{POOL_PREFIX}.{octet}"
        if candidate not in used:
            return candidate
    revoked_row = conn.execute(
        "SELECT assigned_ip FROM peers WHERE status = 'revoked' ORDER BY updated_at ASC LIMIT 1"
    ).fetchone()
    if revoked_row and revoked_row[0] not in observed_live:
        return str(revoked_row[0])
    return None


class ProvisionHandler(BaseHTTPRequestHandler):
    server_version = "OpenFreeVPN-Provisioner/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[api] {self.client_address[0]} - {format % args}", flush=True)

    def _send_json(
        self,
        code: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > 8192:
            return None
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return None

    def _check_rate_limit(self) -> bool:
        client_ip = self.client_address[0]
        allowed, retry_after = _RATE_LIMITER.allow(client_ip)
        if not allowed:
            self._send_json(
                429,
                {"error": "rate_limit_exceeded", "retry_after_sec": retry_after},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    def do_GET(self) -> None:
        if self.path == "/health":
            with _LOCK, sqlite3.connect(DB_PATH) as conn:
                used = conn.execute("SELECT COUNT(*) FROM peers WHERE status = 'active'").fetchone()[0]
            self._send_json(
                200,
                {
                    "status": "ok",
                    "interface": WG_IFACE,
                    "pool_used": int(used),
                    "pool_total": POOL_END - POOL_START + 1,
                    "rate_limit_per_min": RATE_LIMIT_PER_MIN,
                    "stale_days": STALE_HANDSHAKE_DAYS,
                },
            )
            return

        if self.path == "/v1/admin/peers":
            if not _ct_eq(self.headers.get("X-Admin-Key", ""), ADMIN_KEY):
                self._send_json(401, {"error": "unauthorized"})
                return
            handshakes = _get_latest_handshakes()
            with _LOCK, sqlite3.connect(DB_PATH) as conn:
                rows = conn.execute(
                    "SELECT device_id, public_key, assigned_ip, status, created_at, updated_at FROM peers ORDER BY assigned_ip ASC"
                ).fetchall()
            items = [
                {
                    "device_id": r[0],
                    "assigned_ip": f"{r[2]}/32",
                    "status": r[3],
                    "created_at": r[4],
                    "updated_at": r[5],
                    "latest_handshake": handshakes.get(r[1], 0),
                }
                for r in rows
            ]
            active_count = sum(1 for item in items if item["status"] == "active")
            self._send_json(
                200,
                {
                    "pool_used": active_count,
                    "pool_total": POOL_END - POOL_START + 1,
                    "peers": items,
                },
            )
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/v1/peers/register":
            if not self._check_rate_limit():
                return
            self._handle_register()
            return
        if self.path == "/v1/peers/revoke":
            if not self._check_rate_limit():
                return
            self._handle_revoke()
            return
        self._send_json(404, {"error": "not_found"})

    def _handle_register(self) -> None:
        if not _ct_eq(self.headers.get("X-Api-Key", ""), API_KEY):
            self._send_json(401, {"error": "unauthorized"})
            return

        body = self._read_json()
        if not body:
            self._send_json(400, {"error": "invalid_json"})
            return

        device_id = str(body.get("device_id", "")).strip()
        public_key = str(body.get("public_key", "")).strip()
        if not _DEVICE_ID_RE.match(device_id):
            self._send_json(400, {"error": "invalid_device_id"})
            return
        if not is_valid_wg_pubkey(public_key):
            self._send_json(400, {"error": "invalid_public_key"})
            return

        now = int(time.time())
        assigned_ip: str | None = None

        with _LOCK, sqlite3.connect(DB_PATH) as conn:
            row = conn.execute(
                "SELECT public_key, assigned_ip, status FROM peers WHERE device_id = ?",
                (device_id,),
            ).fetchone()

            if row:
                old_pubkey, assigned_ip, _ = row
                if old_pubkey != public_key:
                    conflict = conn.execute(
                        "SELECT device_id FROM peers WHERE public_key = ? AND device_id != ?",
                        (public_key, device_id),
                    ).fetchone()
                    if conflict:
                        self._send_json(409, {"error": "public_key_in_use"})
                        return
                try:
                    wg_apply_peer(public_key, assigned_ip, old_pubkey=old_pubkey)
                except Exception as exc:
                    print(f"[error] wg_apply_peer failed: {exc}", flush=True)
                    self._send_json(500, {"error": "wg_apply_failed"})
                    return
                conn.execute(
                    "UPDATE peers SET public_key = ?, status = 'active', updated_at = ? WHERE device_id = ?",
                    (public_key, now, device_id),
                )
                conn.commit()
            else:
                conflict = conn.execute(
                    "SELECT device_id FROM peers WHERE public_key = ?",
                    (public_key,),
                ).fetchone()
                if conflict:
                    self._send_json(409, {"error": "public_key_in_use"})
                    return
                assigned_ip = _allocate_ip(conn)

        # If pool was exhausted, run stale reaper outside lock and retry once
        if not assigned_ip:
            reap_stale_peers(now)
            with _LOCK, sqlite3.connect(DB_PATH) as conn:
                assigned_ip = _allocate_ip(conn)
                if not assigned_ip:
                    self._send_json(503, {"error": "ip_pool_exhausted"})
                    return
                try:
                    wg_apply_peer(public_key, assigned_ip)
                except Exception as exc:
                    print(f"[error] wg_apply_peer failed: {exc}", flush=True)
                    self._send_json(500, {"error": "wg_apply_failed"})
                    return
                conn.execute(
                    "DELETE FROM peers WHERE assigned_ip = ? AND status = 'revoked'",
                    (assigned_ip,),
                )
                conn.execute(
                    """
                    INSERT INTO peers (device_id, public_key, assigned_ip, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'active', ?, ?)
                    """,
                    (device_id, public_key, assigned_ip, now, now),
                )
                conn.commit()
        elif not row:
            with _LOCK, sqlite3.connect(DB_PATH) as conn:
                try:
                    wg_apply_peer(public_key, assigned_ip)
                except Exception as exc:
                    print(f"[error] wg_apply_peer failed: {exc}", flush=True)
                    self._send_json(500, {"error": "wg_apply_failed"})
                    return
                conn.execute(
                    "DELETE FROM peers WHERE assigned_ip = ? AND status = 'revoked'",
                    (assigned_ip,),
                )
                conn.execute(
                    """
                    INSERT INTO peers (device_id, public_key, assigned_ip, status, created_at, updated_at)
                    VALUES (?, ?, ?, 'active', ?, ?)
                    """,
                    (device_id, public_key, assigned_ip, now, now),
                )
                conn.commit()

        key_tag = hashlib.sha256(public_key.encode("utf-8")).hexdigest()[:8]
        print(f"[register] device={device_id[:12]} ip={assigned_ip}/32 key_sha={key_tag}", flush=True)
        self._send_json(
            200,
            {
                "endpoint": WG_ENDPOINT,
                "server_public_key": WG_SERVER_PUBKEY,
                "assigned_ip": f"{assigned_ip}/32",
                "dns": DNS_SERVERS,
                "mtu": CLIENT_MTU,
                "keepalive": KEEPALIVE,
                "allowed_ips": ["0.0.0.0/0", "::/0"],
            },
        )

    def _handle_revoke(self) -> None:
        is_admin = _ct_eq(self.headers.get("X-Admin-Key", ""), ADMIN_KEY)
        is_api = _ct_eq(self.headers.get("X-Api-Key", ""), API_KEY)
        if not (is_admin or is_api):
            self._send_json(401, {"error": "unauthorized"})
            return

        body = self._read_json()
        if not body:
            self._send_json(400, {"error": "invalid_json"})
            return

        device_id = str(body.get("device_id", "")).strip()
        public_key = str(body.get("public_key", "")).strip()
        if not device_id and not public_key:
            self._send_json(400, {"error": "missing_identifier"})
            return

        now = int(time.time())
        with _LOCK, sqlite3.connect(DB_PATH) as conn:
            if is_admin and device_id:
                row = conn.execute(
                    "SELECT device_id, public_key, assigned_ip FROM peers WHERE device_id = ? AND status = 'active'",
                    (device_id,),
                ).fetchone()
            elif is_admin and public_key:
                row = conn.execute(
                    "SELECT device_id, public_key, assigned_ip FROM peers WHERE public_key = ? AND status = 'active'",
                    (public_key,),
                ).fetchone()
            else:
                if not (_DEVICE_ID_RE.match(device_id) and is_valid_wg_pubkey(public_key)):
                    self._send_json(400, {"error": "invalid_credentials_for_revoke"})
                    return
                row = conn.execute(
                    "SELECT device_id, public_key, assigned_ip FROM peers WHERE device_id = ? AND public_key = ? AND status = 'active'",
                    (device_id, public_key),
                ).fetchone()

            if not row:
                self._send_json(404, {"error": "peer_not_found"})
                return

            found_device, found_pubkey, found_ip = row
            try:
                wg_remove_peer(found_pubkey)
            except Exception as exc:
                print(f"[error] wg_remove_peer failed: {exc}", flush=True)
                self._send_json(500, {"error": "wg_remove_failed"})
                return

            conn.execute(
                "UPDATE peers SET status = 'revoked', updated_at = ? WHERE device_id = ?",
                (now, found_device),
            )
            conn.commit()

        print(f"[revoke] device={found_device[:12]} ip={found_ip}/32", flush=True)
        self._send_json(200, {"status": "revoked", "device_id": found_device, "ip": f"{found_ip}/32"})


def main() -> None:
    if not API_KEY or not ADMIN_KEY:
        raise SystemExit("API_KEY and ADMIN_KEY environment variables must be set.")
    init_db()
    reaper = threading.Thread(target=_reaper_loop, name="wg-stale-reaper", daemon=True)
    reaper.start()

    httpd = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), ProvisionHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(
        f"[start] OpenFreeVPN provisioner listening on https://{LISTEN_HOST}:{LISTEN_PORT} "
        f"(iface={WG_IFACE}, rate={RATE_LIMIT_PER_MIN}/min, stale={STALE_HANDSHAKE_DAYS}d)",
        flush=True,
    )
    httpd.serve_forever()


if __name__ == "__main__":
    main()
