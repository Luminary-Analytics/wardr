"""Unit tests for Wardr's outbound packet, egress, hosts-file, and proxy guard."""

import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wardr import egress


class OutboundEgressTests(unittest.TestCase):
    def test_parse_mac_outbound_tcp_extracts_established_and_owner(self):
        sample = (
            "Active Internet connections (including servers)\n"
            "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    process:pid\n"
            "tcp4       0      0  192.168.1.50.54321     93.184.216.34.443      ESTABLISHED 131072 131072    curl:1234\n"
            "tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN      131072 131072    python3:999\n"
            "tcp4       0      0  192.168.1.50.54322     203.0.113.10.4444      ESTABLISHED 131072 131072    bash:4321\n"
        )
        rows, ok = egress._parse_mac_outbound(sample, "tcp")
        self.assertTrue(ok)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["remote_address"], "93.184.216.34")
        self.assertEqual(rows[0]["remote_port"], 4444 if rows[0]["process"] == "bash" else 443)
        self.assertEqual(rows[1]["process"], "bash")
        self.assertEqual(rows[1]["pid"], 4321)

    def test_parse_linux_outbound_tcp(self):
        # 192.168.1.10 -> 0A01A8C0 (little-endian), 93.184.216.34 -> 22D8B85D
        import socket
        import struct
        local_hex = f"{struct.unpack('=I', socket.inet_aton('192.168.1.10'))[0]:08X}:C350"
        remote_hex = f"{struct.unpack('=I', socket.inet_aton('93.184.216.34'))[0]:08X}:01BB"
        stream = io.StringIO(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: {local_hex} {remote_hex} 01 00000000:00000000 00:00000000 00000000  1000        0 55555\n"
            f"   1: {local_hex} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55556\n"
        )
        rows, ok = egress._parse_linux_outbound(stream, "tcp", "ipv4", {"55555": (777, "bash")})
        self.assertTrue(ok)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["remote_address"], "93.184.216.34")
        self.assertEqual(rows[0]["remote_port"], 443)
        self.assertEqual(rows[0]["process"], "bash")
        self.assertEqual(rows[0]["pid"], 777)

    def test_evaluate_connections_flags_shell_egress_and_suspicious_ports_and_fanout(self):
        conns = [
            egress._make_connection("tcp", "192.168.1.5", 50001, "93.184.216.34", 4444, pid=111, process="bash"),
            egress._make_connection("tcp", "192.168.1.5", 50002, "93.184.216.35", 14444, pid=222, process="worker"),
            # Normal browser fan-out should not alert
            *[
                egress._make_connection("tcp", "192.168.1.5", 51000 + i, f"93.184.216.{i + 40}", 443, pid=333, process="Google Chrome")
                for i in range(45)
            ],
            # Non-allowlisted binary connecting to 45 public IPs should alert
            *[
                egress._make_connection("tcp", "192.168.1.5", 52000 + i, f"93.184.217.{i + 40}", 8443, pid=444, process="mysterybin")
                for i in range(45)
            ],
        ]
        alerts, apps = egress._evaluate_connections([c for c in conns if c is not None])
        kinds = {a["kind"] for a in alerts}
        self.assertIn("shell_outbound", kinds)
        self.assertIn("suspicious_port", kinds)
        self.assertIn("high_fanout", kinds)
        self.assertFalse(any(a["kind"] == "high_fanout" and a["process"] == "Google Chrome" for a in alerts))
        self.assertEqual(apps[0]["risk"], "high")

    def test_hosts_file_audit_detects_security_domain_hijack_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts_file = Path(tmp) / "hosts"
            hosts_file.write_text(
                "127.0.0.1 localhost\n"
                "127.0.0.1 myapp.local\n"
                "127.0.0.1 ocsp.apple.com\n"
                "0.0.0.0 update.microsoft.com\n",
                encoding="utf-8",
            )
            audit = egress._read_hosts_file(hosts_path=hosts_file)
            self.assertTrue(audit["readable"])
            domains = {r["domain"] for r in audit["suspicious_redirects"]}
            self.assertEqual(domains, {"ocsp.apple.com", "update.microsoft.com"})

    def test_proxy_check_redacts_credentials_and_egress_checks_fail_cleanly(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://alice:supersecret@proxy.example:8080"}, clear=False):
            proxy = egress._check_proxies()
            self.assertTrue(proxy["active"])
            self.assertTrue(any("<redacted>" in p["value"] and "supersecret" not in p["value"] for p in proxy["env_proxies"]))

        fake_snap = {
            "coverage": [{"id": "t", "label": "t", "available": True, "detail": "ok"}],
            "summary": {"total_connections": 2, "public_connections": 2, "active_apps_count": 1, "suspicious_count": 1, "high_risk_count": 1},
            "alerts": [{"title": "Shell 'bash' is sending data to 198.51.100.7:4444", "severity": "critical"}],
            "hosts": {"readable": True, "suspicious_redirects": [{"domain": "getwardr.com", "target": "127.0.0.1"}]},
            "proxy": {"active": False, "os_proxies": [], "env_proxies": [], "pac_urls": []},
            "dns_servers": ["1.1.1.1"],
        }
        chk_list = egress.egress_checks(fake_snap)
        by_id = {c["id"]: c for c in chk_list}
        self.assertEqual(by_id["outbound-connections"]["status"], "fail")
        self.assertEqual(by_id["outbound-connections"]["severity"], "high")
        self.assertEqual(by_id["network-egress-integrity"]["status"], "fail")
        self.assertEqual(by_id["network-egress-integrity"]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
