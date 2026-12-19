"""Unit tests for the OpenFreeVPN Python aggregator."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

AGG_DIR = Path(__file__).resolve().parents[1]
if str(AGG_DIR) not in sys.path:
    sys.path.insert(0, str(AGG_DIR))

from checker import deduplicate_servers, rank_and_cap_servers
from main import build_feed_payload, write_outputs
from models import ServerNode
from parsers.uri_parser import decode_subscription_text, parse_uri, parse_uri_subscription
from parsers.vpngate import parse_vpngate_csv


class TestVpnGateParser(unittest.TestCase):
    def test_parse_vpngate_csv(self) -> None:
        ovpn = "client\ndev tun\nproto udp\nremote 203.0.113.10 1195\n"
        ovpn_b64 = base64.b64encode(ovpn.encode("utf-8")).decode("ascii")
        csv_text = (
            "*vpn_servers\n"
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
            f"vpn123,203.0.113.10,950000,42,150000000,Japan,JP,10,1000,100,999,2weeks,op,msg,{ovpn_b64}\n"
            "*\n"
        )

        nodes = parse_vpngate_csv(csv_text)
        self.assertEqual(len(nodes), 1)
        node = nodes[0]
        self.assertEqual(node.protocol, "openvpn")
        self.assertEqual(node.host, "203.0.113.10")
        self.assertEqual(node.port, 1195)
        self.assertEqual(node.country_code, "JP")
        self.assertEqual(node.latency_ms, 42)
        self.assertEqual(node.speed_mbps, 150.0)
        self.assertEqual(node.score, 950000)
        self.assertIn("remote 203.0.113.10 1195", node.raw_config)


class TestUriParsers(unittest.TestCase):
    def test_parse_vmess(self) -> None:
        payload = {
            "v": "2",
            "ps": "🇸🇬 Singapore Fast",
            "add": "sg.example.com",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "cdn.example.com",
            "path": "/ws",
            "tls": "tls",
            "sni": "cdn.example.com",
        }
        uri = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "vmess")
        self.assertEqual(node.country_code, "SG")
        self.assertEqual(node.singbox_outbound["type"], "vmess")
        self.assertEqual(node.singbox_outbound["transport"]["type"], "ws")
        self.assertTrue(node.singbox_outbound["tls"]["enabled"])

    def test_parse_vless_reality(self) -> None:
        uri = (
            "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@us.example.com:443"
            "?encryption=none&security=reality&sni=www.microsoft.com"
            "&fp=chrome&pbk=PUBKEY123&sid=abcd&flow=xtls-rprx-vision&type=tcp#US-Reality"
        )
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "vless")
        self.assertEqual(node.country_code, "US")
        self.assertEqual(node.singbox_outbound["flow"], "xtls-rprx-vision")
        self.assertEqual(node.singbox_outbound["tls"]["reality"]["public_key"], "PUBKEY123")

    def test_parse_trojan(self) -> None:
        uri = "trojan://secretpass@jp.example.com:8443?sni=jp.example.com&type=grpc&serviceName=tun#Japan%20gRPC"
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "trojan")
        self.assertEqual(node.country_code, "JP")
        self.assertEqual(node.singbox_outbound["transport"]["service_name"], "tun")

    def test_parse_shadowsocks_sip002_and_legacy(self) -> None:
        ui = base64.b64encode(b"aes-256-gcm:mypw").decode()
        sip002 = f"ss://{ui}@de.example.com:8388#DE-Node"
        n1 = parse_uri(sip002)
        self.assertIsNotNone(n1)
        assert n1 is not None
        self.assertEqual(n1.protocol, "shadowsocks")
        self.assertEqual(n1.country_code, "DE")
        self.assertEqual(n1.singbox_outbound["method"], "aes-256-gcm")

        legacy_body = base64.b64encode(b"chacha20-ietf-poly1305:pw2@fr.example.com:9000").decode()
        legacy = f"ss://{legacy_body}#FR-Node"
        n2 = parse_uri(legacy)
        self.assertIsNotNone(n2)
        assert n2 is not None
        self.assertEqual(n2.host, "fr.example.com")
        self.assertEqual(n2.port, 9000)

    def test_parse_hysteria2(self) -> None:
        uri = "hy2://mypass@kr.example.com:443?sni=kr.example.com&insecure=1&obfs=salamander&obfs-password=obfpw#KR-HY2"
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "hysteria2")
        self.assertEqual(node.country_code, "KR")
        self.assertEqual(node.singbox_outbound["obfs"]["type"], "salamander")

    def test_parse_wireguard(self) -> None:
        uri = "wireguard://PRIVKEY@nl.example.com:51820?publickey=PUBKEY&address=10.0.0.2/32&mtu=1280#NL-WG"
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node.protocol, "wireguard")
        self.assertEqual(node.country_code, "NL")
        self.assertEqual(node.singbox_outbound["peer_public_key"], "PUBKEY")
        self.assertEqual(node.singbox_outbound["mtu"], 1280)

    def test_base64_subscription_decoding(self) -> None:
        raw_sub = (
            "trojan://pw@sg.example.com:443#SG-1\n"
            "vless://uuid@us.example.com:443?security=tls#US-1\n"
        )
        encoded = base64.b64encode(raw_sub.encode()).decode()
        decoded = decode_subscription_text(encoded)
        self.assertIn("trojan://", decoded)
        nodes = parse_uri_subscription(encoded, source_name="test_sub")
        self.assertEqual(len(nodes), 2)
        self.assertEqual({n.source for n in nodes}, {"test_sub"})


class TestCheckerAndOutput(unittest.TestCase):
    def test_deduplicate_and_cap(self) -> None:
        nodes = [
            ServerNode(id="1", name="a", protocol="vless", host="1.1.1.1", port=443, country_code="US", latency_ms=120),
            ServerNode(id="2", name="b", protocol="vless", host="1.1.1.1", port=443, country_code="US", latency_ms=50),
            ServerNode(id="3", name="c", protocol="trojan", host="2.2.2.2", port=443, country_code="SG", latency_ms=30),
        ]
        deduped = deduplicate_servers(nodes)
        self.assertEqual(len(deduped), 2)
        vless = next(n for n in deduped if n.protocol == "vless")
        self.assertEqual(vless.latency_ms, 50)

        ranked = rank_and_cap_servers(deduped, max_total=10, max_per_protocol=10)
        self.assertEqual(ranked[0].protocol, "trojan")

    def test_write_outputs_schema(self) -> None:
        nodes = [
            ServerNode(
                id="a1",
                name="SG VLESS",
                protocol="vless",
                host="sg.example.com",
                port=443,
                country_code="SG",
                country_name="Singapore",
                latency_ms=40,
                singbox_outbound={"type": "vless", "tag": "proxy", "server": "sg.example.com", "server_port": 443, "uuid": "x"},
            ),
            ServerNode(
                id="b1",
                name="JP OpenVPN",
                protocol="openvpn",
                host="jp.example.com",
                port=1194,
                country_code="JP",
                country_name="Japan",
                latency_ms=80,
                raw_config="remote jp.example.com 1194",
            ),
        ]
        payload = build_feed_payload(nodes)
        self.assertEqual(payload["total"], 2)
        self.assertEqual(payload["protocols"], {"openvpn": 1, "vless": 1})

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            write_outputs(nodes, out_dir)
            unified = json.loads((out_dir / "servers.json").read_text(encoding="utf-8"))
            singbox = json.loads((out_dir / "servers_singbox.json").read_text(encoding="utf-8"))
            vpngate = json.loads((out_dir / "servers_vpngate.json").read_text(encoding="utf-8"))
            self.assertEqual(unified["total"], 2)
            self.assertEqual(singbox["total"], 1)
            self.assertEqual(vpngate["total"], 1)


if __name__ == "__main__":
    unittest.main()
