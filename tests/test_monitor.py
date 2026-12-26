"""Regression tests for continuous protection, sensor failures and retained evidence."""

from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wardr import egress, guardian, hunting, monitor
from wardr.report import assess_posture
from wardr.state import WardrState


REMOTE = {"is_remote": True, "user": "admin", "tty": "pts/1", "remote_host": "192.0.2.2"}
ALERT = {"id": "connection", "remote": "192.0.2.1:1234", "severity": "high", "title": "Review connection"}
FULL = [{"available": True, "label": "TCP"}]
PARTIAL = [*FULL, {"available": False, "label": "UDP"}]


class MonitorTests(unittest.TestCase):
    def test_sensitive_listener_survives_evidence_limit_and_restart(self):
        self.watch.poll()
        endpoints = {("0.0.0.0", port) for port in range(10000, 10030)} | {("::", 11434)}
        with patch.object(self.watch, "_capture", return_value=(endpoints, {}, [], [])):
            self.watch.poll()
        restarted = monitor.Monitor(state_dir=self.directory)
        alerts = hunting.analyze(restarted.status())["alerts"]
        matching = [a for a in alerts if a["rule_id"] == "sensitive-listener-11434"]
        self.assertEqual(len(matching), 1)
        self.assertIn("Ollama", matching[0]["title"])
        self.assertEqual(matching[0]["severity"], "high")
        self.assertEqual(self.posture()["level"], "red")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.state = WardrState(self.directory, offline=True)
        self.watch = self.state.monitor
        # Sample the same two guard sources independently of the host running the tests.
        self.watch._system = "Darwin"
        self.enterContext(patch.object(self.watch._files, "sample", return_value=(True, "ok", [])))
        self.enterContext(patch.object(monitor, "_mac_listeners", return_value=set()))
        self.enterContext(patch.object(monitor, "_mac_launch_items", return_value={}))
        self.sockets = self.enterContext(patch.object(egress, "collect_egress", return_value={"coverage": FULL}))
        self.sessions = self.enterContext(patch.object(guardian, "_collect_sessions_with_status", return_value=([], True)))

    def posture(self):
        sample = {**self.watch.poll(), "running": True}
        scan = {"scanned_at": sample["last_poll"], "checks": [{"id": "test", "status": "pass"}]}
        return assess_posture(scan, monitoring=sample, threats=self.state.active_threats(sample))

    def test_partial_socket_or_unreadable_login_table_prevents_green_until_recovery(self):
        self.assertEqual(self.posture()["level"], "green")
        self.sessions.return_value = ([], False)
        self.assertEqual(self.posture()["label"], "Limited coverage")
        by_id = {c["id"]: c["available"] for c in self.watch.status()["coverage"]}
        self.assertFalse(by_id["intruder-guard"])
        self.assertTrue(by_id["egress-guard"])
        self.sessions.return_value = ([], True)
        self.sockets.return_value = {"coverage": PARTIAL}
        self.assertEqual(self.posture()["label"], "Limited coverage")
        self.sockets.return_value = {"coverage": FULL}
        self.assertEqual(self.posture()["level"], "green")

    def test_socket_exception_does_not_hide_remote_login(self):
        self.sockets.side_effect = OSError("unavailable")
        self.sessions.return_value = ([REMOTE], True)
        posture = self.posture()
        self.assertTrue(posture["coverage_limited"])
        self.assertEqual(posture["level"], "red")
        self.assertEqual(self.state.active_threats()["alerts"][0]["rule_id"], "remote-intruder-session")

    def test_session_exception_does_not_hide_outbound_activity(self):
        self.sessions.side_effect = OSError("unavailable")
        self.sockets.return_value = {"coverage": FULL, "alerts": [ALERT]}
        self.assertEqual(self.posture()["level"], "red")
        by_id = {c["id"]: c["available"] for c in self.watch.status()["coverage"]}
        self.assertTrue(by_id["egress-guard"])
        self.assertFalse(by_id["intruder-guard"])
        self.assertEqual(self.state.active_threats()["alerts"][0]["rule_id"], "suspicious-outbound-egress")

    def test_first_listener_and_launch_item_after_empty_baseline_survive_restart(self):
        self.assertFalse(self.watch.poll()["events"])
        restarted = monitor.Monitor(state_dir=self.directory)
        sample = ({("0.0.0.0", 443)}, {("User LaunchAgents", "example.plist"): (1, 2, 3, 4)}, [], [])
        with patch.object(restarted, "_capture", return_value=sample):
            events = restarted.poll()["events"]
            self.assertEqual(restarted.poll()["events"], events)
        alerts = hunting.analyze(restarted.status())["alerts"]
        self.assertEqual({a["rule_id"] for a in alerts}, {"baseline-drift-listener", "baseline-drift-launch"})
        self.assertTrue(all(a["severity"] == "high" for a in alerts))

    def test_unreadable_first_sample_does_not_establish_empty_baselines(self):
        with patch.object(self.watch, "_capture", return_value=(None, None, [], [])):
            self.watch.poll()
        sample = ({("0.0.0.0", 443)}, {("User LaunchAgents", "example.plist"): (1, 2, 3, 4)}, [], [])
        with patch.object(self.watch, "_capture", return_value=sample):
            self.assertFalse(self.watch.poll()["events"])
        restarted = monitor.Monitor(state_dir=self.directory)
        with patch.object(restarted, "_capture", return_value=sample):
            self.assertFalse(restarted.poll()["events"])

    def test_latest_sighting_survives_restart_without_duplicates_or_indefinite_alerts(self):
        self.sockets.return_value = {"coverage": FULL, "alerts": [ALERT]}
        self.sessions.return_value = ([REMOTE], True)
        now = datetime.now(timezone.utc)
        with patch.object(monitor, "_utc", return_value=monitor._utc(now - timedelta(hours=25))):
            old = self.watch.poll()["events"]
        self.assertEqual(len(old), 2)
        self.assertFalse(hunting.analyze({"events": old}, now=now)["alerts"])
        self.assertEqual(self.posture()["level"], "red")
        latest = self.watch.poll()["events"]
        self.assertEqual(len(latest), 2)
        self.assertEqual({r["id"] for r in latest}, {r["id"] for r in old})
        # A replay or delayed writer must not move timestamps backwards.
        with patch.object(self.watch, "_capture", return_value=(None, None, old, [])):
            self.assertEqual(self.watch.poll()["events"], latest)
        self.watch._save_history(old)
        restarted = monitor.Monitor(state_dir=self.directory)
        self.assertEqual(restarted.status()["events"], latest)
        self.assertEqual(len(hunting.analyze(restarted.status())["alerts"]), 2)
        with patch.object(restarted, "_capture", return_value=(None, None, [], [])):
            after = restarted.poll()
        self.assertEqual(after["events"], latest)
        self.assertFalse(hunting.analyze(after, now=now + timedelta(hours=25))["alerts"])


class GuardCoverageTests(unittest.TestCase):
    def test_remote_origins_are_not_hidden_by_local_display_prefixes(self):
        hosts = [":0.0", "seat0", "::1", "::ffff:127.0.0.1", "::ffff:192.0.2.3", "seat01.example", "tmux.example"]
        output = "".join(f"admin pts/1 Jan 01 10:00 ({host})\n" for host in hosts)
        remote = [s["remote_host"] for s in guardian._parse_who_output(output) if s["is_remote"]]
        self.assertEqual(remote, hosts[4:])

    def test_unparseable_session_rows_limit_coverage_but_keep_remote_evidence(self):
        for os_name, output in (
            ("Windows", "USERNAME SESSIONNAME ID STATE\n admin rdp-tcp#1 2 Active\ntruncated"),
            ("Linux", "admin pts/1 Jan 01 10:00 (192.0.2.5)\ntruncated"),
        ):
            with self.subTest(os_name=os_name), patch.object(guardian.platform, "system", return_value=os_name), patch.object(
                guardian, "_run_cmd", return_value=output
            ):
                sessions, available = guardian._collect_sessions_with_status()
                self.assertFalse(available)
                self.assertTrue(sessions[0]["is_remote"])

    def test_windows_distinguishes_empty_table_failure_and_truncation(self):
        item = {"local_address": "192.0.2.1", "local_port": 1234, "remote_address": "192.0.2.2", "remote_port": 443}
        for payload, expected_ok, count in (
            ({"connections": [], "available": True}, True, 0),
            ({"connections": [], "available": False}, False, 0),
            ({"connections": []}, False, 0),
            ({"available": True}, False, 0),
            ({"available": True, "connections": [item]}, True, 1),
            ({"available": True, "connections": [item, item]}, False, 1),
        ):
            with self.subTest(payload=payload), patch.object(egress, "_ROW_LIMIT", 1), patch.object(
                egress, "_command_output", return_value=json.dumps(payload)
            ):
                rows, coverage, _ = egress._windows_outbound_snapshot()
                self.assertEqual(len(rows), count)
                self.assertIs(coverage[0]["available"], expected_ok)

    def test_invalid_native_output_does_not_look_empty_and_healthy(self):
        self.assertEqual(egress._parse_mac_outbound("unexpected output", "tcp"), ([], False))
        stream = io.StringIO("sl local_address rem_address\ntruncated\n")
        self.assertEqual(egress._parse_linux_outbound(stream, "tcp", "ipv4", {}), ([], False))

    def test_partial_egress_never_passes_and_keeps_findings(self):
        snapshot = {"summary": {"total_connections": 2}, "coverage": PARTIAL}
        self.assertEqual(egress.egress_checks(snapshot)[0]["status"], "unknown")
        snapshot["summary"].update(suspicious_count=1, high_risk_count=1)
        snapshot["alerts"] = [ALERT]
        check = egress.egress_checks(snapshot)[0]
        self.assertEqual((check["status"], check["severity"]), ("fail", "high"))

    def test_unavailable_sources_show_amber_machine_guard_and_unknown_checks(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(guardian, "_collect_sessions_with_status", return_value=([], False)),
            patch.object(guardian, "_list_processes", return_value=([], [])),
            patch.object(guardian, "_audit_uid_zero_accounts", return_value=[]),
            patch.object(egress.platform, "system", return_value="Linux"),
            patch.object(egress, "_linux_outbound_snapshot", return_value=([], PARTIAL)),
            patch.object(egress, "_check_proxies", return_value={"active": False}),
            patch.object(egress, "_read_hosts_file", return_value={"readable": True, "suspicious_redirects": []}),
            patch.object(egress, "_check_dns_servers", return_value=[]),
        ):
            report = guardian.run_machine_guard(home=Path(tmp), include_git_hooks=False)
        checks = {row["id"]: row["status"] for row in report["checks"]}
        self.assertEqual(report["intruders"]["verdict"], "amber")
        self.assertEqual(report["egress"]["verdict"], "amber")
        self.assertEqual(checks["active-remote-sessions"], "unknown")
        self.assertEqual(checks["outbound-connections"], "unknown")
        self.assertIn("Limited coverage", egress.format_egress_text(report["egress"]))


if __name__ == "__main__":
    unittest.main()
