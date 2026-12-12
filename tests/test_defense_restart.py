"""Exercise Wardr's dashboard in three separate processes with one temporary state directory."""

from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from wardr import checks, fim, intel
from wardr.server import DashboardServer
from wardr.state import WardrState, host_info, save_device_scan, save_local_json


def inventory(version):
    # Fictional package and offline catalog. Never install vulnerable software.
    return {
        "sbom": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"purl": f"pkg:npm/wardr-fixture@{version}"}]},
        "advisories": [{
            "id": "TEST-ALERT", "modified": "2026-01-02T00:00:00Z", "aliases": ["CVE-2099-9999"],
            "affected": [{"package": {"ecosystem": "npm", "name": "wardr-fixture"}, "versions": ["1.0.0"]}],
        }],
    }


def seed(store):
    catalog = {"count": 1, "dateReleased": "2026-01-02T00:00:00Z", "catalogVersion": "fixture",
               "vulnerabilities": [{"cveID": "CVE-2099-9999", "dateAdded": "2026-01-01",
                                    "vulnerabilityName": "Test", "vendorProject": "Test", "product": "Test",
                                    "requiredAction": "Update", "knownRansomwareCampaignUse": "Known"}]}
    save_local_json(store / "cisa-kev.json", intel._decode_catalog(json.dumps(catalog).encode()))
    if sys.platform == "win32":
        # Read actual control state. Never disable an OS protection to trigger the test.
        readings = checks._windows_checks(checks._powershell(checks._WINDOWS_POSTURE, timeout=45))
        control = next(row for row in readings if row["status"] == "pass"
                       and row["id"] != "windows-defender-signatures")
        print("Verified native Windows control:", control["id"], flush=True)
    else:
        control = checks._windows_checks({"uac": 1})
        control = next(row for row in control if row["id"] == "windows-uac")
    assert control["status"] == "pass"
    host = host_info()
    save_device_scan(store, {"host": host["name"], "platform": host["os"], "checks": [control],
                             "scanned_at": datetime.now(timezone.utc).isoformat()})


@contextmanager
def dashboard(state):
    with DashboardServer(0, state) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()

        def request(path, body=None):
            headers = {"X-Wardr-Token": server.token, "Origin": server.url, "Content-Type": "application/json"}
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
            try:
                connection.request("POST" if body else "GET", path, json.dumps(body) if body else None, headers)
                response = connection.getresponse()
                assert response.status == 200, (path, response.status)
                return json.load(response)
            finally:
                connection.close()

        try:
            yield request
        finally:
            state.monitor.stop()
            server.shutdown()
            worker.join(5)


def verify_inventory(request):
    for path in ("/api/status", "/report.json"):
        posture = request(path)["posture"]
        assert posture["level"] == "red" and posture["kev_matches"] == 1, path
    defense = request("/api/defense")
    assert defense["software"]["result"]["summary"]["ransomware_findings"] == 1
    task, = [row for row in defense["plan"]["tasks"] if row.get("known_exploited")]
    assert task["priority"] == "urgent" and task["ransomware_use"]


def wait_for_poll(state, minimum):
    deadline = time.monotonic() + 100
    while state.monitor.status()["poll_count"] < minimum:
        if time.monotonic() > deadline:
            raise TimeoutError("No completed native monitor poll")
        time.sleep(0.1)


def exercise(state, request, root):
    # Exercise the live background monitor and filesystem using only new temporary files.
    docs = root / "watched"
    files = [docs / f"private-fixture-{index}.txt" for index in range(6)]
    for path in files:
        path.write_text("benign test data")
    state.monitor.start()
    wait_for_poll(state, 1)
    for path in files:
        path.rename(path.with_suffix(".txt.changed"))
    wait_for_poll(state, 2)
    events = request("/api/defense")["hunting"]["alerts"]
    assert any(row["rule_id"] == "ransomware-early-warning" for row in events)
    assert "private-fixture" not in json.dumps(events)
    assert request("/api/status")["posture"]["label"] == "Active threat"

    # Change a temporary policy file and replay a failed reading against the verified control.
    policy = root / "hosts-copy"
    policy.write_text("127.0.0.1 localhost\n")
    targets = [("Windows hosts file", policy)]
    fim.init_baseline(state.directory, targets=targets)
    policy.write_text("127.0.0.1 localhost\n# test change\n")
    state.monitor.record_integrity(fim.check_integrity(state.directory, targets=targets))
    previous = state.scan_snapshot()
    state.monitor.record_control_changes(previous, {**previous, "checks": [
        {**previous["checks"][0], "status": "fail", "evidence": "Simulated regression"}
    ]})


def verify_alerts(request):
    verify_inventory(request)
    expected = {"ransomware-early-warning", "security-control-regression", "security-config-drift"}
    defense = request("/api/defense")
    alerts = [a for a in defense["hunting"]["alerts"] if a["rule_id"] in expected]
    assert {a["rule_id"] for a in alerts} == expected and len(alerts) == 3
    assert all(a["severity"] == "high" for a in alerts)
    ids = {a["id"] for a in alerts}
    urgent = {row["id"] for row in defense["plan"]["tasks"] if row["priority"] == "urgent"}
    assert {"alert/" + key for key in ids} <= urgent
    for path in ("/api/status", "/report.json"):
        data = request(path)
        assert data["posture"]["label"] == "Active threat"
        assert ids <= {row["id"] for row in data["threats"]["alerts"]}
    return sorted(ids)


def phase(root, step):
    store = root / "state"
    if step == "prepare":
        seed(store)
    state = WardrState(store, interval=2, offline=True)
    with dashboard(state) as request:
        if step == "prepare":
            assert request("/api/status")["posture"]["kev_matches"] == 0
            request("/api/software/assess", inventory("1.0.0"))
            verify_inventory(request)
            assert request("/api/status")["posture"]["label"] == "Inventory risk"
        elif step == "trigger":
            verify_inventory(request)
            assert request("/api/status")["posture"]["label"] == "Inventory risk"
            request("/api/software/assess", inventory("1.0.1"))
            assert request("/api/status")["posture"]["level"] != "red"
            exercise(state, request, root)
            request("/api/software/assess", inventory("1.0.0"))
            (root / "ids.json").write_text(json.dumps(verify_alerts(request)))
        else:
            ids = json.loads((root / "ids.json").read_text())
            assert verify_alerts(request) == ids
            state.monitor.start()
            wait_for_poll(state, 1)
            assert verify_alerts(request) == ids
    print(platform.system(), platform.release(), step, "passed", flush=True)


class DefenseRestartTest(unittest.TestCase):
    def test_dashboard_and_alerts_survive_two_process_restarts(self):
        with tempfile.TemporaryDirectory() as tmp:
            watched = Path(tmp) / "watched"
            watched.mkdir()
            for step in ("prepare", "trigger", "reload"):
                subprocess.run(
                    [sys.executable, str(Path(__file__).resolve()), tmp, step], check=True, timeout=240,
                    env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                         "WARDR_WATCH_DIRS": str(watched), "PYTHONOPTIMIZE": "0"},
                )


if __name__ == "__main__":
    phase(Path(sys.argv[1]), sys.argv[2])
