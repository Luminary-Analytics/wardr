"""Regression tests for fixes discovered across the 150-iteration human-usage pass."""

from __future__ import annotations

import io
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from wardr import account, ai_tiers, cli, egress, guardian, hunting, pentest, report, watermarks
from wardr.state import WardrState


def _tag_encode(ascii_text: str) -> str:
    return "".join(chr(0xE0000 + ord(ch)) for ch in ascii_text)


class WatermarkRegressionTests(unittest.TestCase):
    def test_standard_emojis_and_subdivision_flags_are_not_flagged(self):
        sample = "Status: \u2139\ufe0f \u00a9\ufe0f 1\ufe0f\u20e3 \u2764\ufe0f\u200d\U0001f525 \U0001f3f3\ufe0f\u200d\U0001f308 \U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f\n"
        res = watermarks.inspect_text(sample)
        self.assertTrue(res["clean"], f"Unexpected findings: {res['findings']}")

    def test_bilingual_greek_math_is_clean_while_mixed_token_spoof_flags(self):
        bilingual = "# Physics constants: \u03b1 = 1/137, \u03b2 = 0.5\n"
        self.assertTrue(watermarks.inspect_text(bilingual)["clean"])

        spoof = "const \u0430dmin = true;\n"
        res = watermarks.inspect_text(spoof)
        self.assertFalse(res["clean"])
        self.assertTrue(any(f["kind"] == "homoglyph_spoof" for f in res["findings"]))

    def test_single_soft_hyphen_keeps_clean_and_removed_count_consistent(self):
        res = watermarks.inspect_text("co\u00adoperate")
        self.assertTrue(res["clean"])
        self.assertEqual(res["removed_invisible_chars"], 0)

    def test_benign_pdf_openaction_page_fit_is_clean_while_js_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            benign = Path(tmp) / "benign.pdf"
            benign.write_bytes(b"%PDF-1.7\n1 0 obj << /OpenAction [3 0 R /Fit] >>\n%%EOF\n")
            self.assertTrue(watermarks.inspect_file(benign)["clean"])

            evil = Path(tmp) / "evil.pdf"
            evil.write_bytes(b"%PDF-1.7\n1 0 obj << /OpenAction << /S /URI /URI (https://evil.example) >> >>\n%%EOF\n")
            res = watermarks.inspect_file(evil)
            self.assertFalse(res["clean"])
            self.assertTrue(any(f["kind"] == "pdf_active_script" for f in res["findings"]))

    def test_png_width_android_metadata_not_falsely_flagged_as_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            chunk_data = b"AndroidWidth\x001024"
            chunk = struct.pack(">I", len(chunk_data)) + b"tEXt" + chunk_data + b"\x00\x00\x00\x00"
            iend = struct.pack(">I", 0) + b"IEND" + b"\xae\x42\x60\x82"
            png = Path(tmp) / "ok.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk + iend)
            self.assertTrue(watermarks.inspect_file(png)["clean"])

    def test_inspect_path_surfaces_decoded_tags_and_text_formatter(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "prompt.txt"
            f.write_text("Hello" + _tag_encode("HIDDEN-TAG") + "\n", encoding="utf-8")
            res = watermarks.inspect_path(f)
            self.assertEqual(res["decoded_hidden_tags"], "HIDDEN-TAG")
            self.assertGreater(res["removed_invisible_chars"], 0)
            formatted = watermarks.format_watermarks_text(res)
            self.assertIn("HIDDEN-TAG", formatted)
            self.assertIn("Wardr Watermark Inspector", formatted)


class GuardianAndEgressRegressionTests(unittest.TestCase):
    def test_remote_tool_matching_handles_windows_exe_and_avoids_repo_path_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            procs = [
                {"pid": 100, "ppid": 1, "user": "alice", "comm": "Code", "args": "/Applications/VSCode/Code /Users/alice/Repos/ngrok-docs"},
                {"pid": 101, "ppid": 1, "user": "alice", "comm": "AnyDesk.exe", "args": r"C:\Program Files\AnyDesk\AnyDesk.exe"},
            ]
            res = guardian.audit_intruders(
                processes=procs,
                sessions=[{"user": "alice", "tty": "console", "started": "", "remote_host": "", "is_remote": False}],
                home=Path(tmp),
                passwd_path=Path(tmp) / "missing_passwd",
            )
            names = {t["name"] for t in res["remote_tools"]}
            self.assertIn("AnyDesk Remote Desktop", names)
            self.assertNotIn("ngrok Reverse Tunnel", names)

    def test_egress_alert_ids_unique_per_ip_and_telemetry_hosts_allowed(self):
        conns = [
            egress._make_connection("tcp", "192.168.1.5", 50001, "93.184.216.34", 4444, pid=1, process="bash"),
            egress._make_connection("tcp", "192.168.1.5", 50002, "93.184.216.35", 4444, pid=1, process="bash"),
            # Unreadable non-root bucket 'unknown' should not trigger high-fanout alert
            *[
                egress._make_connection("tcp", "192.168.1.5", 51000 + i, f"93.184.218.{i + 1}", 443, pid=None, process=None)
                for i in range(45)
            ],
        ]
        alerts, _ = egress._evaluate_connections([c for c in conns if c is not None])
        ids = [a["id"] for a in alerts]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertFalse(any(a["kind"] == "high_fanout" and a["process"] == "unknown" for a in alerts))

        with tempfile.TemporaryDirectory() as tmp:
            hosts_file = Path(tmp) / "hosts"
            hosts_file.write_text(
                "0.0.0.0 metrics.apple.com\n"
                "0.0.0.0 vortex.data.microsoft.com\n"
                "127.0.0.1 ocsp.apple.com\n",
                encoding="utf-8",
            )
            audit = egress._read_hosts_file(hosts_path=hosts_file)
            self.assertEqual([r["domain"] for r in audit["suspicious_redirects"]], ["ocsp.apple.com"])

    def test_proxy_deduplicates_case_variants_and_formats_text(self):
        with patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.local:8080", "http_proxy": "http://proxy.local:8080"}, clear=False):
            proxy = egress._check_proxies()
            http_entries = [p for p in proxy["env_proxies"] if p["source"].lower() == "env:http_proxy"]
            self.assertEqual(len(http_entries), 1)

        text = egress.format_egress_text({
            "collected_at": "2026-12-10T00:00:00Z",
            "platform": "macOS",
            "verdict": "green",
            "summary": {"active_apps_count": 1, "public_connections": 2, "lan_connections": 0, "suspicious_count": 0},
            "hosts": {"readable": True, "suspicious_redirects": []},
            "proxy": {"active": False},
            "dns_servers": ["1.1.1.1"],
            "alerts": [],
            "apps": [{"process": "Safari", "public_count": 2, "lan_count": 0, "risk": "normal", "sample_destinations": ["1.1.1.1:443"]}],
        })
        self.assertIn("Wardr Outbound Traffic Guard", text)
        self.assertIn("Safari", text)


class CoreEngineAndCliRegressionTests(unittest.TestCase):
    def test_ai_tiers_accepts_canonical_public_ipv4_and_rejects_shorthand(self):
        host, port, path = ai_tiers._validate_cloud_endpoint("https://93.184.216.34/v1/chat/completions")
        self.assertEqual(host, "93.184.216.34")
        self.assertEqual(port, 443)
        self.assertEqual(path, "/v1/chat/completions")
        with self.assertRaises(ValueError):
            ai_tiers._validate_cloud_endpoint("https://127.1/v1/chat/completions")

    def test_account_telemetry_reads_top_level_supply_chain_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = account.AccountManager(Path(tmp), offline=True)
            preview = mgr.build_telemetry_preview(
                host={"os": "macOS", "arch": "arm64"},
                scan=None,
                posture={},
                threats={"count": 0, "alerts": []},
                pentest_result=None,
                supply_chain={
                    "status": "clean",
                    "repos_detected": 4,
                    "manifests_scanned": 7,
                    "packages_checked": 120,
                    "findings": [],
                },
                exposure_result=None,
            )
            sc = preview["payload"]["threat_intelligence"]["supply_chain_summary"]
            self.assertEqual(sc["repos_detected"], 4)
            self.assertEqual(sc["manifests_scanned"], 7)
            self.assertEqual(sc["packages_checked"], 120)

    def test_report_keeps_pending_restarts_and_acknowledged_gaps_visible(self):
        scan = {
            "scanned_at": "2026-12-10T00:00:00+00:00",
            "checks": [
                {
                    "id": "macos-pending-updates",
                    "title": "Operating system updates",
                    "category": "Updates",
                    "severity": "high",
                    "status": "fail",
                    "evidence": "Update pending",
                    "risk": "Risk",
                    "remediation": "Install",
                    "disposition": {"kind": "queued"},
                },
                {
                    "id": "manual-check",
                    "title": "Manual check",
                    "category": "System",
                    "severity": "medium",
                    "status": "unknown",
                    "evidence": "Unknown",
                    "risk": "Risk",
                    "remediation": "Verify",
                    "disposition": {"kind": "acknowledged"},
                },
            ],
        }
        data = report.report_data({"name": "test-host", "os": "macOS", "version": "15.0"}, scan)
        self.assertEqual(data["summary"]["action_needed"], 0)
        self.assertEqual(data["summary"]["queued"], 1)
        self.assertEqual(data["summary"]["unverified"], 1)
        txt = report.text_report(data)
        self.assertIn("[PENDING RESTART] Operating system updates (macos-pending-updates)", txt)
        self.assertIn("[UNVERIFIED] Manual check (manual-check)", txt)
        html = report.html_report(data)
        self.assertIn("Needs attention (0)", html)
        self.assertIn("Pending restart (1)", html)
        self.assertIn("Unable to verify (1)", html)

    def test_state_rejects_whitespace_watermarks_and_syncs_guard_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = WardrState(Path(tmp), offline=True)
            with self.assertRaises(ValueError):
                st.inspect_watermarks(text="    \n\t  ")
            st._scan = {
                "scanned_at": "2026-12-10T00:00:00+00:00",
                "checks": [{"id": "active-remote-sessions", "status": "fail", "title": "Old"}],
            }
            st._merge_guard_checks_into_scan([{"id": "active-remote-sessions", "status": "pass", "title": "Fresh"}])
            self.assertEqual(st._scan["checks"][0]["status"], "pass")

    def test_pentest_unknown_firewall_reports_warning_and_matrix_includes_kube(self):
        res = pentest._run_firewall_lan(
            {"checks": [{"id": "linux-firewall", "title": "Host firewall", "status": "unknown", "remediation": "Verify"}]},
            {"listeners": []},
        )
        self.assertEqual(res["outcome"], "warning")
        matrix = pentest.build_defense_matrix(
            scan={"checks": [{"id": "kube-config-permissions", "title": "Kube config", "status": "fail", "severity": "high"}]},
            exposure_result=None, monitoring=None, threats=None, software_result=None, advisories=None, pentest_result=None,
        )
        cred_domain = next(d for d in matrix["domains"] if d["id"] == "credential-theft")
        self.assertEqual(cred_domain["level"], "red")

    def test_hunting_ignores_malformed_feed_rules(self):
        analyzed = hunting.analyze(
            {"last_poll": "2026-12-10T00:00:00+00:00", "coverage": [], "events": [
                {"id": "e1", "at": "2026-12-10T00:00:00+00:00", "source": "test", "title": "x", "detail": "y"},
            ]},
            feed_rules=[{"match": {"kind": "event", "source_contains": "test"}}],  # missing id/title/severity/summary
        )
        self.assertEqual(analyzed["alerts"], [])

    def test_cli_version_and_text_formatters(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("wardr", buf.getvalue().lower())

        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(buf):
            rc = cli.main(["--state-dir", tmp, "watermarks", "--text", "Hi\u200bThere"])
        self.assertEqual(rc, 0)
        self.assertIn("Wardr Watermark Inspector", buf.getvalue())
        self.assertIn("Zero-width", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
