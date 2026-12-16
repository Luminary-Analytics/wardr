"""Exercise offline advisory updates with local fixture documents only."""

from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from wardr import assessment, cli, feeds, fleet_agent, intel, inventory, plan, report, supply_chain
from wardr.state import WardrState


class LocalTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Path(directory.name).resolve()


class CatalogTests(LocalTest):
    def test_offline_bootstrap_and_corrupt_cache_fallback(self):
        with patch.object(intel, "_download", side_effect=AssertionError("unexpected request")):
            for invalid in (None, b"not JSON", b'{"count": 0}'):
                if invalid:
                    (self.store / intel._CACHE_FILE).write_bytes(invalid)
                status = intel.advisory_status(self.store)
                ids, mode = intel.exploited_index(status)
                self.assertTrue(status["bundled"])
                self.assertEqual(mode, "full")
                self.assertEqual(len(ids), status["count"])
                self.assertGreaterEqual(len(ids), 1828)
                self.assertTrue({"CVE-2026-140097", "CVE-2026-142119", "CVE-2026-123903"} <= ids)
                self.assertTrue(status["ransomware_ids"])
                self.assertTrue(set(status["ransomware_ids"]) <= ids)
                public = intel.public_status(status)
                self.assertNotIn("exploited_ids", public)
                self.assertNotIn("ransomware_ids", public)
                self.assertEqual(len(public["advisories"]), 25)
            with self.assertRaisesRegex(ValueError, "offline"):
                WardrState(self.store, offline=True).start_advisory_refresh()

    def test_newer_cached_release_survives_invalid_empty_or_older_refresh(self):
        release = intel.advisory_status(self.store)["released_at"]
        newer = intel._timestamp(release) + timedelta(days=1)
        doc = {"catalogVersion": "fixture", "count": 1, "dateReleased": newer.isoformat(),
               "vulnerabilities": [{"cveID": "CVE-2099-1111", "dateAdded": "2026-01-01",
                                    "vulnerabilityName": "Test", "vendorProject": "Test", "product": "Test",
                                    "requiredAction": "Update", "knownRansomwareCampaignUse": "Unknown"}]}
        with patch.object(intel, "_download", return_value=json.dumps(doc).encode()):
            intel.refresh_advisories(self.store)
        path = self.store / intel._CACHE_FILE
        saved = path.read_bytes()
        self.assertFalse(intel.advisory_status(self.store)["bundled"])
        changed = {**doc, "vulnerabilities": [{**doc["vulnerabilities"][0], "cveID": "CVE-2099-1112"}]}
        for bad in (changed, {**doc, "dateReleased": release}, {**doc, "count": 0, "vulnerabilities": []},
                    {**doc, "dateReleased": "2026-01-01"}, {**doc, "count": 2}):
            with patch.object(intel, "_download", return_value=json.dumps(bad).encode()):
                with self.assertRaises(intel.AdvisoryError):
                    intel.refresh_advisories(self.store)
            self.assertEqual(saved, path.read_bytes())
        for change in ({"released_at": "2020-01-01T00:00:00Z"}, {"exploited_ids": []}):
            path.write_text(json.dumps({**json.loads(saved), **change}))
            self.assertTrue(intel.advisory_status(self.store)["bundled"])

    def test_stale_catalog_still_prioritizes_known_exploitation(self):
        catalog = intel.advisory_status(self.store)
        catalog["refreshed_at"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        result = plan.prioritize_software({"summary": {}, "findings": [
            {"id": "sample", "advisory_id": "CVE-2026-140097"}]}, catalog)
        self.assertTrue(result["kev"]["stale"])
        self.assertTrue(result["findings"][0]["known_exploited"])


class ProjectTests(LocalTest):
    def test_vendor_boundaries_and_ambiguous_versions(self):
        for package, low, high, fixed in (
            ("vite", "4.0.0", "6.4.5", "6.4.6"), ("vite", "7.0.0", "7.3.7", "7.3.8"),
            ("vite", "8.0.0", "8.1.6", "8.1.7"), ("vite", "8.2.0", "8.2.4", "8.2.5"),
            ("vite", "8.3.0", "8.3.6", "8.3.7"), ("vite-plus", "0.0.0", "1.5.0", "1.5.1"),
        ):
            for version in (low, high, "v" + high, high + "+build.1"):
                with self.subTest(package=package, version=version):
                    rows, seen = [], set()
                    for _ in range(2):
                        supply_chain._evaluate_npm_package(package, version, "fixture", rows, seen)
                    row, = rows
                    self.assertIn(fixed, row["remediation"])
                    self.assertEqual(row["cve"], "CVE-2026-140097")
            for version in (fixed, "^" + high, "~" + high, high + "-rc.1", ">=4.0.0", "latest",
                            "3.9.9", "8.4.0", "9999999999999.0.0", "8.2.3 || 8.2.5"):
                rows = []
                supply_chain._evaluate_npm_package(package, version, "fixture", rows, set())
                self.assertFalse(rows, (package, version))

    def test_offline_project_patch_and_restart(self):
        root = self.store / "fixture"
        root.mkdir()
        lock = root / "npm-shrinkwrap.json"

        def write_lock(version):
            packages = {"": {"name": "vite", "version": "5.0.0"}, "node_modules/vite": {"version": version}}
            lock.write_text(json.dumps({"packages": packages, "dependencies": {"vite": {"version": version}}}))

        write_lock("8.3.6")
        (root / "package.json").write_text(json.dumps({"devDependencies": {"vite": "^8.3.6"}}))
        other = self.store / "other"
        other.mkdir()
        state = WardrState(self.store, offline=True)
        self.assertEqual(state.active_threats()["kev_matches"], 0)
        with patch.object(supply_chain, "_scan_php_runtime", return_value={}), \
                patch.object(Path, "iterdir", return_value=iter(())):
            state.run_supply_chain_scan(str(root))
            for _ in range(2):
                posture = report.assess_posture(None, threats=state.active_threats())
                self.assertEqual(posture["level"], "red")
                self.assertEqual(posture["kev_matches"], 1)
                task, = [t for t in state.defense_status()["plan"]["tasks"] if t["id"].startswith("project/")]
                self.assertTrue(task["known_exploited"])
                self.assertEqual(task["priority"], "urgent")
                self.assertIn("8.3.7", task["steps"][0])
                state = WardrState(self.store, offline=True)
            self.assertTrue(state.run_supply_chain_scan(str(other))["findings"][0]["retained"])
            lock.write_text("{")
            state.run_supply_chain_scan(str(root))
            self.assertEqual(state.active_threats()["kev_matches"], 1)
            write_lock("^8.3.7")
            state.run_supply_chain_scan(str(root))
            self.assertEqual(state.active_threats()["kev_matches"], 1)
            write_lock("8.3.7")
            state.run_supply_chain_scan(str(root))
            self.assertEqual(state.active_threats()["kev_matches"], 0)
            self.assertEqual(WardrState(self.store, offline=True).active_threats()["kev_matches"], 0)


class CoverageTests(LocalTest):
    def test_absent_feed_cannot_replace_saved_warning(self):
        state = WardrState(self.store, offline=True)
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"purl": "pkg:npm/fixture@1.0.0"}]}
        records = [{"id": "TEST-FIXTURE", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2026-140097"],
                    "affected": [{"package": {"ecosystem": "npm", "name": "fixture"}, "versions": ["1.0.0"]}]}]
        state.assess_software(sbom, records)
        previous = state.software_path.read_bytes()
        collected = {"sbom": sbom, "component_count": 1, "collected_at": "2026-12-15T00:00:00Z",
                     "cached": False, "sources": ["fixture"]}
        with patch.object(inventory, "collect_inventory", return_value=collected), \
                patch.object(feeds, "load_feed_advisories", return_value=[]):
            response = state.auto_assess_software()
            self.assertIsNone(response["assessment"])
            self.assertIn("No OSV/feed", response["warning"])
            errors = io.StringIO()
            with redirect_stderr(errors):
                self.assertNotEqual(cli.main(["--state-dir", str(self.store), "assess", "--auto"]), 0)
            self.assertIn("No OSV/feed", errors.getvalue())
            ok, message = fleet_agent._execute_allowlisted_command(self.store, {"action": "inventory"})
            self.assertFalse(ok)
            self.assertIn("No OSV/feed", message["message"])
        for components in ([], [{"purl": "pkg:npm/unrelated@1.0.0"}]):
            with self.assertRaises(assessment.AssessmentError):
                state.assess_software({**sbom, "components": components}, records)
        incomplete = {**records[0], "affected": [{"package": {"ecosystem": "npm", "name": "fixture"}}]}
        with self.assertRaisesRegex(assessment.AssessmentError, "could not be compared"):
            state.assess_software(sbom, [incomplete])
        self.assertEqual(previous, state.software_path.read_bytes())
        self.assertEqual(state.active_threats()["kev_matches"], 1)
        self.assertEqual(WardrState(self.store, offline=True).active_threats()["kev_matches"], 1)
        state.assess_software({**sbom, "components": [{"purl": "pkg:npm/fixture@1.0.1"}]}, records)
        self.assertEqual(state.active_threats()["kev_matches"], 0)
