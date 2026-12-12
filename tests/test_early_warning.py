"""Exercise real temporary file metadata, defensive scan transitions and cached KEV refresh."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from wardr import assessment, file_activity, fim, hunting, intel, monitor, plan
from wardr.state import WardrState, save_device_scan, save_local_json


class LocalTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        self.data = self.root / "private-data"
        self.data.mkdir()
        self.store = self.root / "state"
        self.enterContext(patch.dict(os.environ, {"WARDR_WATCH_DIRS": str(self.data)}))


class FileWarningTests(LocalTest):
    def files(self, count):
        paths = [self.data / f"sensitive-{i}.txt" for i in range(count)]
        for path in paths:
            path.write_text("temporary fixture", encoding="utf-8")
        return paths

    def test_rename_burst_across_polls_reaches_shield_plan_and_saved_history(self):
        paths = self.files(5)
        state = WardrState(self.store, offline=True)
        watch = state.monitor
        watch._system = "Darwin"
        with (
            patch.object(monitor, "_mac_listeners", return_value=set()),
            patch.object(monitor, "_mac_launch_items", return_value={}),
            patch("wardr.guardian._collect_sessions_with_status", return_value=([], True)),
            patch("wardr.egress.collect_egress", return_value={"coverage": [{"available": True}]}),
        ):
            self.assertEqual(watch.poll()["events"], [])
            for path in paths[:3]:
                path.rename(path.with_suffix(".txt.changed"))
            self.assertEqual(watch.poll()["events"], [])
            for path in paths[3:]:
                path.rename(path.with_suffix(".txt.changed"))
            sample = watch.poll()
            self.assertEqual(watch.poll()["events"], sample["events"])
        self.assertEqual(state.status()["posture"]["level"], "red")
        history = monitor.Monitor(state_dir=self.store).status()
        detection = hunting.analyze(history)
        alert, = detection["alerts"]
        self.assertEqual(alert["rule_id"], "ransomware-early-warning")
        self.assertNotIn("sensitive-", json.dumps(history))
        self.assertNotIn("private-data", json.dumps(history))
        task, = plan.build_plan({}, None, None, detection, None)["tasks"]
        self.assertEqual(task["priority"], "urgent")
        self.assertEqual(task["event_ids"], alert["event_ids"])

    def test_rewrites_require_distinct_files_and_recovery_note_strengthens_warning(self):
        paths = self.files(20)
        watch = file_activity.FileActivity()
        watch.sample()
        for _ in range(22):
            with paths[0].open("a") as stream:
                stream.write("x")
            self.assertFalse(watch.sample()[2])
        for path in paths[1:]:
            path.write_text("changed")
        self.assertEqual(watch.sample()[2][0][0], "medium")
        for path in paths[:3]:
            path.write_text("second edit")
        (self.data / "HOW_TO_RECOVER.txt").touch()
        self.assertEqual(watch.sample()[2][0][0], "high")

    def test_bulk_additions_deletions_and_long_gaps_do_not_trigger(self):
        watch = file_activity.FileActivity()
        watch.sample()
        paths = self.files(25)
        self.assertFalse(watch.sample()[2])
        for path in paths:
            path.unlink()
        self.assertFalse(watch.sample()[2])
        paths = self.files(6)
        watch.sample()
        for path in paths:
            path.rename(path.with_suffix(".txt.changed"))
        watch.last -= 121
        ok, _, signals = watch.sample()
        self.assertFalse(ok)
        self.assertFalse(signals)

    def test_missing_capped_and_linked_directories_are_not_full_coverage(self):
        self.files(3)
        watch = file_activity.FileActivity()
        with patch.object(file_activity, "_MAX_ENTRIES", 2):
            self.assertFalse(watch.sample()[0])
        watch.roots = [self.root / "missing"]
        self.assertFalse(watch.sample()[0])
        if os.name == "posix":
            link = self.root / "link"
            link.symlink_to(self.data, target_is_directory=True)
            watch.roots = [link]
            self.assertFalse(watch.sample()[0])
            self.assertFalse(watch.previous[1][0])


class ControlTests(LocalTest):
    @staticmethod
    def scan(key, status):
        return {"host": "test", "scanned_at": datetime.now(timezone.utc).isoformat(), "platform": key.split("-")[0],
                "checks": [{"id": key, "title": "Example protection", "category": "Security", "status": status,
                            "severity": "medium", "evidence": "private-evidence", "remediation": "Review policy"}]}

    def test_pass_unknown_restart_then_fail_on_each_platform(self):
        for key in ("linux-firewall", "windows-defender", "macos-gatekeeper"):
            with self.subTest(key=key):
                folder = self.store / key
                for status in ("pass", "unknown", "fail", "fail"):
                    save_device_scan(folder, self.scan(key, status))
                result = hunting.analyze(monitor.Monitor(state_dir=folder).status())
                alert, = result["alerts"]
                self.assertEqual(alert["rule_id"], "security-control-regression")
                self.assertIn(key, alert["summary"])
                self.assertNotIn("private-evidence", json.dumps(result))

    def test_dashboard_regression_escalates_medium_check_to_red(self):
        state = WardrState(self.store, offline=True)
        with patch("wardr.state.checks.scan", side_effect=[self.scan("linux-aslr", s) for s in ("pass", "fail")]):
            state._run_scan("light")
            self.assertFalse(state.active_threats()["alerts"])
            state._run_scan("light")
        self.assertEqual(state.status()["posture"]["level"], "red")
        self.assertEqual(state.active_threats()["alerts"][0]["rule_id"], "security-control-regression")

    def test_initial_failure_unrelated_checks_and_other_hosts_are_not_regressions(self):
        watch = monitor.Monitor()
        watch.record_control_changes(None, self.scan("linux-firewall", "fail"))
        watch.record_control_changes(self.scan("linux-pending-updates", "pass"), self.scan("linux-pending-updates", "fail"))
        watch.record_control_changes(self.scan("linux-firewall", "pass"), dict(self.scan("linux-firewall", "fail"), host="other"))
        self.assertFalse(watch.status()["events"])

    def test_corrupt_integrity_baseline_is_not_silently_replaced(self):
        self.store.mkdir()
        baseline = self.store / "fim-baseline.json"
        baseline.write_bytes(b"{broken")
        result = fim.check_integrity(self.store, targets=[])
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(baseline.read_bytes(), b"{broken")
        watch = monitor.Monitor(state_dir=self.store)
        watch.record_integrity(result)
        self.assertEqual(hunting.analyze(watch.status())["alerts"][0]["severity"], "high")

    def test_changed_ssh_policy_alerts_without_exposing_contents(self):
        config = self.data / "policy"
        targets = [("/etc/ssh/sshd_config", config)]
        config.write_text("original")
        fim.init_baseline(self.store, targets=targets)
        config.write_text("private-value")
        watch = monitor.Monitor(state_dir=self.store)
        for _ in range(2):
            watch.record_integrity(fim.check_integrity(self.store, targets=targets))
        alert, = hunting.analyze(watch.status())["alerts"]
        self.assertEqual(alert["rule_id"], "security-config-drift")
        self.assertNotIn("private-value", json.dumps(alert))


class PriorityTests(LocalTest):
    def test_catalog_refresh_reorders_version_matches_and_remediation_plan(self):
        entries = [{"cveID": f"CVE-2026-{1000+i}", "dateAdded": f"2026-01-{i+1:02d}",
                    "vulnerabilityName": "Example", "vendorProject": "Test", "product": "Package",
                    "requiredAction": "Update", "knownRansomwareCampaignUse": "Known" if i == 0 else "Unknown"}
                   for i in range(26)]
        catalog = {"dateReleased": "2026-01-27T00:00:00Z", "catalogVersion": "example", "count": 26,
                   "vulnerabilities": entries}
        with patch.object(intel, "_download", return_value=json.dumps(catalog).encode()):
            intel.refresh_advisories(self.store)
        saved = intel.advisory_status(self.store)
        self.assertNotIn("ransomware_ids", intel.public_status(saved))
        self.assertNotIn("CVE-2026-1000", [r["id"] for r in saved["advisories"]])
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"purl": "pkg:npm/demo@1.0.0"}]}
        records = [{"id": name, "modified": "2026-01-27T01:00:00Z", "aliases": aliases,
                    "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": [version]}]}
                   for name, aliases, version in (
                       ("A-unlisted", [], "1.0.0"), ("B-listed", ["CVE-2026-1001"], "1.0.0"),
                       ("Z-ransom", [f"AAA-{i}" for i in range(25)] + ["cve-2026-1000"], "1.0.0"),
                       ("CVE-2026-1002", [], "2.0.0"))]
        raw = assessment.assess_documents(sbom, records)
        raw["findings"][0]["severity"] = "critical"
        result = plan.prioritize_software(raw, saved)
        self.assertEqual([f["advisory_id"] for f in result["findings"]], ["Z-ransom", "B-listed", "A-unlisted"])
        self.assertEqual(result["summary"]["known_exploited_findings"], 2)
        self.assertEqual(result["summary"]["ransomware_findings"], 1)
        self.assertEqual(raw["summary"]["known_exploited_findings"], 0)
        tasks = plan.build_plan({}, None, None, {}, result)["tasks"]
        self.assertTrue(tasks[0]["ransomware_use"])
        self.assertIn("CVE-2026-1000", tasks[0]["rationale"])
        self.assertTrue(tasks[1]["known_exploited"])
        self.assertEqual([task["priority"] for task in tasks], ["urgent"] * 3)
        save_local_json(self.store / "software-assessment.json", raw)
        dashboard = WardrState(self.store, offline=True).defense_status()
        self.assertEqual(dashboard["software"]["result"]["findings"], result["findings"])
        self.assertEqual(dashboard["plan"]["tasks"], tasks)
        self.assertIn("CVE-2026-1000", plan.html_plan(dashboard["plan"]))
        self.assertIn("CVE-2026-1000", plan.text_plan(dashboard["plan"]))
        domain = next(d for d in dashboard["defense_matrix"]["domains"] if d["id"] == "zero-days-cves")
        self.assertEqual(domain["level"], "red")

    def test_stale_or_partial_catalog_warns_without_silently_downgrading(self):
        raw = {"findings": [{"id": "1", "advisory_id": "CVE-2026-1000", "known_exploited": True,
                              "package": "sample", "version": "1"}], "summary": {}}
        old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        result = plan.prioritize_software(raw, {"exploited_ids": ["CVE-2026-1000"], "refreshed_at": old})
        self.assertTrue(result["kev"]["stale"])
        self.assertTrue(result["findings"][0]["known_exploited"])
        result = plan.prioritize_software(raw, {"available": True, "advisories": []})
        self.assertTrue(result["findings"][0]["previous_kev_match"])
        self.assertEqual(plan.build_plan({}, None, None, {}, result)["tasks"][0]["priority"], "urgent")
        self.assertFalse(plan.prioritize_software(raw, {"exploited_ids": []})["findings"][0]["known_exploited"])


if __name__ == "__main__":
    unittest.main()
