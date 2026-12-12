"""Tests for Red / Amber / Green posture assessment, active threats, and visual reports."""

import json
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from wardr.report import assess_posture, html_report, report_data, text_report
from wardr.state import WardrState, save_local_json


HOST = {"name": "workstation-1", "os": "macOS", "version": "15.2"}
NOW = datetime(2026, 11, 22, 8, 0, tzinfo=timezone.utc)


def _live_evidence(now):
    return {
        "monitoring": {"running": True, "interval": 30, "last_poll": now.isoformat(), "poll_count": 4},
        "threats": {"status": "clear", "count": 0, "coverage_state": "available"},
    }


def _check(check_id, title, status, severity="medium", can_fix=False):
    return {
        "id": check_id,
        "title": title,
        "category": "System",
        "severity": severity,
        "status": status,
        "can_fix": can_fix,
        "risk": "Sample risk.",
        "evidence": "Observed state.",
        "remediation": "Apply control.",
    }


class PostureAndVisualReportTests(unittest.TestCase):
    def test_green_when_all_securable_checks_pass_and_no_threats(self):
        scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [
                _check("fw", "Firewall", "pass", "high"),
                _check("fv", "FileVault", "pass", "high"),
                _check("na", "Windows Defender", "not_applicable", "high"),
            ],
        }
        posture = assess_posture(scan, now=NOW, **_live_evidence(NOW))
        self.assertEqual(posture["level"], "green")
        self.assertTrue(posture["as_safe_as_possible"])
        self.assertFalse(posture["coverage_limited"])
        self.assertEqual(posture["secured"], 2)
        self.assertEqual(posture["securable_total"], 2)
        self.assertEqual(posture["coverage_pct"], 100)

    def test_missing_and_stale_check_results_limit_coverage(self):
        firewall = _check("fw", "Firewall", "pass", "high")
        scan = {"scanned_at": NOW.isoformat(), "checks": [firewall]}
        stale_scan_time = (NOW - timedelta(hours=2, seconds=1)).isoformat()
        cases = {
            "missing scan": None,
            "missing timestamp": {"checks": [firewall]},
            "invalid timestamp": {**scan, "scanned_at": "unknown"},
            "timezone missing": {**scan, "scanned_at": NOW.replace(tzinfo=None).isoformat()},
            "future timestamp": {**scan, "scanned_at": (NOW + timedelta(hours=1)).isoformat()},
            "missing checks": {**scan, "checks": []},
            "missing platform checks": {
                **scan,
                "platform": "macOS",
                "checks": [{**firewall, "id": "macos-firewall"}],
            },
            "no applicable checks": {**scan, "checks": [{**firewall, "status": "not_applicable"}]},
            "stale scan with recent item recheck": {
                **scan,
                "scanned_at": stale_scan_time,
                "updated_at": NOW.isoformat(),
                "checks": [{**firewall, "verified_at": NOW.isoformat()}],
            },
            "stale individual result in a recent scan": {
                **scan,
                "checks": [{**firewall, "verified_at": stale_scan_time}],
            },
            "unverified item": {
                **scan,
                "checks": [firewall, _check("updates", "Security updates", "unknown")],
            },
        }
        for name, candidate in cases.items():
            with self.subTest(name=name):
                posture = assess_posture(candidate, now=NOW, **_live_evidence(NOW))
                self.assertEqual(posture["level"], "amber")
                self.assertEqual(posture["label"], "Limited coverage")
                self.assertTrue(posture["coverage_limited"])
                self.assertTrue(posture["coverage_reasons"])
                self.assertFalse(posture["as_safe_as_possible"])

    def test_missing_and_stale_monitoring_limit_coverage_even_with_no_alerts(self):
        scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [_check("fw", "Firewall", "pass", "high")],
        }
        live = _live_evidence(NOW)
        monitoring = live["monitoring"]
        threats = live["threats"]
        cases = {
            "no monitor": {**live, "monitoring": None},
            "monitor paused": {**live, "monitoring": {**monitoring, "running": False}},
            "missing poll": {**live, "monitoring": {**monitoring, "last_poll": None}},
            "stale poll": {
                **live,
                "monitoring": {**monitoring, "last_poll": (NOW - timedelta(seconds=91)).isoformat()},
            },
            "no sensor status": {**live, "threats": None},
            "waiting for telemetry": {**live, "threats": {**threats, "coverage_state": "waiting"}},
            "partial telemetry": {**live, "threats": {**threats, "coverage_state": "partial"}},
            "unavailable telemetry": {**live, "threats": {**threats, "coverage_state": "unavailable"}},
        }
        for name, evidence in cases.items():
            with self.subTest(name=name):
                posture = assess_posture(scan, now=NOW, **evidence)
                self.assertEqual(posture["level"], "amber")
                self.assertEqual(posture["label"], "Limited coverage")
                self.assertTrue(posture["coverage_limited"])
                self.assertTrue(posture["coverage_reasons"])
                self.assertFalse(posture["as_safe_as_possible"])

        slow_monitor = {**monitoring, "interval": 120, "last_poll": (NOW - timedelta(minutes=5)).isoformat()}
        posture = assess_posture(scan, monitoring=slow_monitor, threats=threats, now=NOW)
        self.assertEqual(posture["level"], "green")

    def test_light_scan_preserves_the_age_of_cached_guard_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = WardrState(Path(tmp), offline=True)
            checked_at = datetime.now(timezone.utc) - timedelta(hours=3)
            state._guard = {
                "checked_at": checked_at.isoformat(),
                "checks": [_check("guard-check", "Machine Guard", "pass")],
            }

            def scan(*, include_guard, guard_report):
                self.assertTrue(include_guard)
                return {
                    "host": state.host["name"],
                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                    "checks": [_check("fw", "Firewall", "pass"), *guard_report["checks"]],
                }

            with patch("wardr.state.checks.scan", scan), patch("wardr.state._REAL_CHECKS_SCAN", scan):
                state._run_scan("light")

            snapshot = state.enriched_scan_snapshot()
            posture = assess_posture(snapshot, **_live_evidence(datetime.now(timezone.utc)))
            self.assertEqual(posture["label"], "Limited coverage")
            self.assertEqual(posture["unverified"], 1)
            self.assertEqual(snapshot["checks"][1]["verified_at"], checked_at.isoformat())
            self.assertEqual(snapshot["checks"][1]["status"], "unknown")

    def test_amber_when_medium_finding_or_unverified_exists(self):
        scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [
                _check("fw", "Firewall", "pass", "high"),
                _check("ssh", "SSH key permissions", "fail", "medium", can_fix=True),
            ],
        }
        posture = assess_posture(scan, now=NOW, **_live_evidence(NOW))
        self.assertEqual(posture["level"], "amber")
        self.assertFalse(posture["as_safe_as_possible"])
        self.assertEqual(posture["fixable"], 1)
        self.assertEqual(posture["coverage_pct"], 50)

        unverified_scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [
                _check("fw", "Firewall", "pass", "high"),
                _check("upd", "OS updates", "unknown", "high"),
            ],
        }
        posture_unknown = assess_posture(unverified_scan, now=NOW, **_live_evidence(NOW))
        self.assertEqual(posture_unknown["level"], "amber")
        self.assertFalse(posture_unknown["as_safe_as_possible"])

    def test_red_when_high_finding_or_active_threat(self):
        scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [
                _check("fw", "Firewall", "fail", "high"),
                _check("fv", "FileVault", "pass", "high"),
            ],
        }
        posture = assess_posture(scan, now=NOW)
        self.assertEqual(posture["level"], "red")
        self.assertTrue(posture["coverage_limited"])

        clean_scan = {
            "scanned_at": NOW.isoformat(),
            "checks": [_check("fw", "Firewall", "pass", "high")],
        }
        threat_posture = assess_posture(
            clean_scan,
            monitoring={"running": True},
            threats={"status": "threat", "count": 2, "coverage_state": "partial"},
            now=NOW,
        )
        self.assertEqual(threat_posture["level"], "red")
        self.assertEqual(threat_posture["label"], "Active threat")
        self.assertTrue(threat_posture["coverage_limited"])

    def test_html_report_renders_rag_shield_checklist_and_respects_csp(self):
        now = datetime.now(timezone.utc)
        scan = {
            "scanned_at": now.isoformat(),
            "checks": [
                _check("fw", "Application Firewall", "pass", "high"),
                _check("ssh", "SSH Permissions", "fail", "medium", can_fix=True),
            ],
        }
        data = report_data(HOST, scan, **_live_evidence(now))
        self.assertEqual(data["posture"]["level"], "amber")
        markup = html_report(data)
        self.assertIn("rag-amber", markup)
        self.assertIn("<svg viewBox=\"0 0 100 112\"", markup)
        self.assertIn("No active threats detected", markup)
        self.assertIn("Secured checks (1)", markup)
        self.assertIn("Needs attention (1)", markup)
        # Strict CSP prohibits inline style="..." attributes.
        self.assertIsNone(re.search(r'\sstyle\s*=', markup, re.I))

    def test_html_report_marks_incomplete_telemetry_as_limited(self):
        now = datetime.now(timezone.utc)
        scan = {
            "scanned_at": now.isoformat(),
            "checks": [_check("fw", "Firewall", "pass", "high")],
        }
        evidence = _live_evidence(now)
        evidence["threats"]["coverage_state"] = "unavailable"
        markup = html_report(report_data(HOST, scan, **evidence))
        self.assertIn("rag-amber", markup)
        self.assertIn("Limited coverage", markup)
        self.assertNotIn("No active threats detected", markup)

    def test_state_status_includes_posture_threats_and_poll_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = WardrState(Path(tmp))
            payload = state.status()
            self.assertIn("posture", payload)
            self.assertIn("threats", payload)
            self.assertEqual(payload["posture"]["label"], "Limited coverage")
            self.assertEqual(payload["threats"]["status"], "clear")
            self.assertIn("poll_count", payload["monitoring"])

            state._scan_running = True
            self.assertEqual(state.status()["posture"]["level"], "pending")

    def test_static_assets_have_no_inline_styles_for_strict_csp(self):
        static_dir = Path(__file__).resolve().parent.parent / "wardr" / "static"
        index_html = (static_dir / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r'\sstyle\s*=', index_html, re.I))
        wardr_js = (static_dir / "wardr.js").read_text(encoding="utf-8")
        self.assertNotIn(".style.", wardr_js)
        self.assertNotIn('setAttribute("style"', wardr_js)

    def test_queued_restart_stays_amber_and_visible_in_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = WardrState(Path(tmp))
            now = datetime.now(timezone.utc)
            upd = _check("macos-pending-updates", "macOS security updates", "fail", "high")
            upd["category"] = "Updates"
            upd["evidence"] = "macOS 26.7.3 update is available."
            fw = _check("macos-firewall", "Application Firewall", "pass", "high")
            state._scan = {
                "host": state.host["name"],
                "scanned_at": now.isoformat(),
                "checks": [fw, upd],
            }
            before = state.status()
            self.assertEqual(before["posture"]["level"], "red")
            self.assertEqual(before["posture"]["failed"], 1)

            res = state.set_check_disposition("macos-pending-updates", "queued", note="Restarting tonight")
            self.assertTrue(res["ok"])
            self.assertEqual(res["disposition"]["kind"], "queued")
            self.assertTrue(state.dispositions_path.exists())

            snap = state.enriched_scan_snapshot()
            rdata = report_data(HOST, snap, **_live_evidence(now))
            posture = rdata["posture"]
            self.assertEqual(posture["level"], "amber")
            self.assertEqual(posture["label"], "Pending restart")
            self.assertFalse(posture["as_safe_as_possible"])
            self.assertEqual(posture["secured"], 1)
            self.assertEqual(posture["queued"], 1)
            self.assertEqual(posture["addressed"], 1)
            self.assertEqual(posture["failed"], 0)
            self.assertEqual(posture["coverage_pct"], 50)

            self.assertEqual(rdata["summary"]["action_needed"], 0)
            markup = html_report(rdata)
            self.assertIn("rag-amber", markup)
            self.assertIn("Pending restart", markup)
            self.assertIn("macOS security updates", markup)
            self.assertIsNone(re.search(r'\sstyle\s*=', markup, re.I))
            plain = text_report(rdata)
            self.assertIn("Pending restart", plain)
            self.assertIn("macos-pending-updates", plain)

            state.set_check_disposition("macos-pending-updates", "clear")
            restored = state.enriched_scan_snapshot()
            restored_upd = next(c for c in restored["checks"] if c["id"] == "macos-pending-updates")
            self.assertNotIn("disposition", restored_upd)

    def test_queued_restart_survives_reload_and_only_clears_after_rescan_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            state = WardrState(directory, offline=True)
            now = datetime.now(timezone.utc)
            check_id = "macos-pending-updates"
            firewall = _check("macos-firewall", "Application Firewall", "pass", "high")
            update = _check(check_id, "macOS security updates", "fail", "high")
            initial_scan = {
                "host": state.host["name"],
                "scanned_at": now.isoformat(),
                "checks": [firewall, update],
            }
            state._scan = initial_scan
            state.set_check_disposition(check_id, "queued")

            # Older Wardr releases saved a seven-day expiry on pending restarts.
            stored = json.loads(state.dispositions_path.read_text(encoding="utf-8"))
            stored["items"][check_id]["expires_at"] = (now - timedelta(days=1)).isoformat()
            save_local_json(state.dispositions_path, stored)
            cached_pass = {**update, "status": "pass", "verified_at": datetime.now(timezone.utc).isoformat()}
            save_local_json(state.scan_path, {**initial_scan, "checks": [firewall, cached_pass]})

            reloaded = WardrState(directory, offline=True)
            cached_posture = reloaded.status()["posture"]
            self.assertEqual(cached_posture["queued"], 1)
            self.assertEqual(cached_posture["secured"], 1)

            snapshots = {
                "check disappeared": ([], "amber"),
                "check could not run": ([{**update, "status": "unknown", "evidence": "Update service timed out."}], "amber"),
                "check not applicable": ([{**update, "status": "not_applicable"}], "amber"),
                "OS says restart is required": (
                    [{**update, "restart_required": True, "evidence": "The OS requires a restart to finish the update."}],
                    "amber",
                ),
                "new failing evidence": ([{**update, "evidence": "A second security update is available."}], "red"),
            }
            for name, (updates, level) in snapshots.items():
                with self.subTest(name=name):
                    scan = {
                        **initial_scan,
                        "scanned_at": datetime.now(timezone.utc).isoformat(),
                        "checks": [firewall, *updates],
                    }
                    with patch("wardr.state.checks.scan", return_value=scan):
                        reloaded._run_scan("light")
                    status = reloaded.status()
                    self.assertEqual(status["posture"]["level"], level)
                    self.assertEqual(status["posture"]["queued"], 1)
                    self.assertFalse(status["posture"]["as_safe_as_possible"])
                    pending = next(check for check in status["scan"]["checks"] if check["id"] == check_id)
                    self.assertEqual(pending["disposition"]["kind"], "queued")

            def passed_scan():
                return {
                    **initial_scan,
                    "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "checks": [firewall, {**update, "status": "pass", "evidence": "Security updates are current."}],
                }

            stale_pass = {**passed_scan(), "scanned_at": (now - timedelta(hours=3)).isoformat()}
            booted_after_queue = datetime.now(timezone.utc)
            with (
                patch("wardr.state.checks.scan", return_value=stale_pass),
                patch("wardr.state.checks.system_booted_at", return_value=booted_after_queue),
            ):
                reloaded._run_scan("light")
            self.assertEqual(reloaded.status()["posture"]["queued"], 1)

            for boot_time in (None, now - timedelta(hours=1), now + timedelta(hours=1)):
                with (
                    self.subTest(boot_time=boot_time),
                    patch("wardr.state.checks.scan", side_effect=passed_scan),
                    patch("wardr.state.checks.system_booted_at", return_value=boot_time),
                ):
                    reloaded._run_scan("light")
                    status = reloaded.status()
                    self.assertEqual(status["posture"]["queued"], 1)
                    self.assertFalse(status["posture"]["as_safe_as_possible"])

            def restart_still_required():
                scan = passed_scan()
                scan["checks"][-1]["restart_required"] = True
                return scan

            with (
                patch("wardr.state.checks.scan", side_effect=restart_still_required),
                patch("wardr.state.checks.system_booted_at", return_value=booted_after_queue),
            ):
                reloaded._run_scan("light")
            self.assertEqual(reloaded.status()["posture"]["queued"], 1)

            with (
                patch("wardr.state.checks.scan", side_effect=passed_scan),
                patch("wardr.state.checks.system_booted_at", return_value=booted_after_queue),
            ):
                reloaded._run_scan("light")

            restarted = WardrState(directory, offline=True)
            posture = assess_posture(restarted.enriched_scan_snapshot(), **_live_evidence(datetime.now(timezone.utc)))
            self.assertEqual(posture["queued"], 0)
            self.assertEqual(posture["secured"], 2)
            self.assertEqual(posture["level"], "green")

    def test_scan_already_in_progress_cannot_clear_a_new_pending_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = WardrState(Path(tmp), offline=True)
            check_id = "macos-pending-updates"
            update = _check(check_id, "macOS security updates", "fail", "high")
            state._scan = {
                "host": state.host["name"],
                "scanned_at": datetime.now(timezone.utc).isoformat(),
                "checks": [update],
            }

            def finish_scan():
                state.set_check_disposition(check_id, "queued")
                return {
                    **state._scan,
                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                    "checks": [{**update, "status": "pass"}],
                }

            with patch("wardr.state.checks.scan", side_effect=finish_scan):
                state._run_scan("light")
            self.assertEqual(state.status()["posture"]["queued"], 1)

    def test_acknowledging_failing_security_controls_cannot_fake_green_shield(self):
        from wardr import actions, inventory, pentest
        import os
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            state = WardrState(Path(tmp), offline=True)
            now = datetime.now(timezone.utc)
            fw_fail = _check("macos-firewall", "Application firewall", "fail", "high")
            fw_fail["evidence"] = "The macOS application firewall is disabled."
            gpg_fail = _check("gnupg-directory-permissions", "GnuPG directory permissions", "fail", "medium", can_fix=True)
            gpg_fail["evidence"] = "The current account's ~/.gnupg directory has POSIX mode 0755."
            sip_pass = _check("macos-sip", "System Integrity Protection", "pass", "high")
            state._scan = {
                "host": state.host["name"],
                "scanned_at": now.isoformat(),
                "checks": [sip_pass, fw_fail, gpg_fail],
            }

            # 1. Auto-fixable failing checks cannot be acknowledged instead of fixed.
            with self.assertRaises(ValueError):
                state.set_check_disposition("gnupg-directory-permissions", "acknowledged")
            with self.assertRaises(ValueError):
                state.set_check_dispositions_batch(["gnupg-directory-permissions"], "acknowledged")

            # 2. Non-update checks cannot use 'queued' disposition.
            with self.assertRaises(ValueError):
                state.set_check_disposition("macos-firewall", "queued")

            # 3. Acknowledging a failing non-update OS control keeps posture Amber (never Green).
            state._scan["checks"] = [sip_pass, fw_fail]
            state.set_check_disposition("macos-firewall", "acknowledged", note="Lab exception")
            snap = state.enriched_scan_snapshot()
            posture = assess_posture(snap, now=now, **_live_evidence(now))
            self.assertEqual(posture["level"], "amber")
            self.assertEqual(posture["label"], "Risk accepted")
            self.assertFalse(posture["as_safe_as_possible"])
            self.assertEqual(posture["accepted_risks"], 1)
            self.assertEqual(posture["coverage_pct"], 50)
            self.assertIn("accepted risk", posture["summary"].lower())

            # Defense matrix also refuses to mark network-intrusion green when firewall is still failing.
            matrix = pentest.build_defense_matrix(
                scan=snap,
                monitoring={"running": True, "poll_count": 1},
                threats={"status": "clear", "count": 0},
                exposure_result={"listeners": []},
                software_result=None,
                advisories=None,
                pentest_result=None,
            )
            net_domain = next(d for d in matrix["domains"] if d["id"] == "network-intrusion")
            self.assertNotEqual(net_domain["level"], "green")

            # HTML report labels it honestly as Accepted risk (still failing) in amber hero.
            markup = html_report(report_data(HOST, snap, **_live_evidence(now)))
            self.assertIn("rag-amber", markup)
            self.assertIn("Accepted risk (still failing)", markup)

            # 4. Gatekeeper macOS script uses --global-enable with --master-enable fallback.
            gk = actions.action_guide_for("macos-gatekeeper", system="Darwin")
            self.assertIsNotNone(gk)
            self.assertIn("--global-enable", gk["script_preview"])

            # 5. Inventory cache is written with private 0600 permissions on POSIX.
            inventory.collect_inventory(Path(tmp), include_python=False, force=True)
            cache_file = Path(tmp) / "inventory-cache.json"
            self.assertTrue(cache_file.exists())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
