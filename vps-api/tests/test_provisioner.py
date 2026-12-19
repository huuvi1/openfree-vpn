"""Unit tests for the Oracle Singapore WireGuard peer provisioning API."""

from __future__ import annotations

import base64
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

VPS_DIR = Path(__file__).resolve().parents[1]
if str(VPS_DIR) not in sys.path:
    sys.path.insert(0, str(VPS_DIR))

import wg_provisioner as prov


class TestProvisioner(unittest.TestCase):
    def test_valid_wg_pubkey(self) -> None:
        valid = base64.b64encode(bytes(range(32))).decode("ascii")
        self.assertTrue(prov.is_valid_wg_pubkey(valid))
        self.assertTrue(prov.is_valid_wg_pubkey("PvonV4baZOBp+5f8wbP3elSnVvV/8WLgHtcfIjCraXg="))
        self.assertFalse(prov.is_valid_wg_pubkey("too-short"))
        self.assertFalse(prov.is_valid_wg_pubkey("PvonV4baZOBp 5f8wbP3elSnVvV/8WLgHtcfIjCraXg="))
        self.assertFalse(prov.is_valid_wg_pubkey(base64.b64encode(b"16bytesonly12345").decode("ascii")))

    def test_is_managed_ip(self) -> None:
        self.assertFalse(prov.is_managed_ip("10.77.29.2"))
        self.assertFalse(prov.is_managed_ip("10.77.29.1"))
        self.assertTrue(prov.is_managed_ip("10.77.29.3"))
        self.assertTrue(prov.is_managed_ip("10.77.29.254"))
        self.assertFalse(prov.is_managed_ip("10.77.29.255"))

    def test_rate_limiter_sliding_window(self) -> None:
        rl = prov.SlidingWindowRateLimiter(max_requests=3, window_sec=60.0)
        self.assertEqual(rl.allow("1.2.3.4", now=100.0)[0], True)
        self.assertEqual(rl.allow("1.2.3.4", now=110.0)[0], True)
        self.assertEqual(rl.allow("1.2.3.4", now=120.0)[0], True)
        allowed, retry = rl.allow("1.2.3.4", now=125.0)
        self.assertFalse(allowed)
        self.assertGreater(retry, 0)
        # Other IP unaffected
        self.assertTrue(rl.allow("5.6.7.8", now=125.0)[0])
        # Window slides past first hit
        self.assertTrue(rl.allow("1.2.3.4", now=161.0)[0])

    def test_allocate_ip_skips_live_and_recycles_revoked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "peers.db")
            prov.init_db(db_path)
            conn = sqlite3.connect(db_path)
            try:
                # 10.77.29.2 is test peer, 10.77.29.3 is active
                conn.execute(
                    "INSERT INTO peers VALUES ('dev1', 'pub1', '10.77.29.3', 'active', 1, 1)"
                )
                ip1 = prov._allocate_ip(conn, live_ips={"10.77.29.2", "10.77.29.3"})
                self.assertEqual(ip1, "10.77.29.4")

                # Fill up pool and leave 10.77.29.5 revoked
                for o in range(4, 255):
                    status = "revoked" if o == 5 else "active"
                    conn.execute(
                        "INSERT INTO peers VALUES (?, ?, ?, ?, 1, 1)",
                        (f"d{o}", f"p{o}", f"10.77.29.{o}", status),
                    )
                conn.commit()
                recycled = prov._allocate_ip(conn, live_ips={"10.77.29.2"})
                self.assertEqual(recycled, "10.77.29.5")
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
