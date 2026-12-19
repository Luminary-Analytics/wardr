"""Check the installed client against getwardr.com, then restart it offline."""

from datetime import datetime, timezone
from hashlib import sha256
import http.client
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import time

from wardr import feeds
from wardr.server import DashboardServer
from wardr.state import WardrState


# Synthetic event metadata and package identifiers only. No host settings change.
SIGNALS = (
    ("windows-account-creation-burst", "Windows Security log", "Windows account created", "", 3),
    ("macos-system-daemon-additions", "macOS launch items", "macOS launch item changed",
     "Added sample.plist in System LaunchDaemons.", 2),
    ("linux-ssh-high-volume-failures", "Linux SSH journal", "SSH authentication failed", "", 30),
)
PACKAGES = ("npm/vite@8.3.6", "npm/vite-plus@1.5.0", "pypi/langflow@1.2.9",
            "pypi/langflow-base@0.2.9", "pypi/litellm@1.82.8", "npm/next@14.2.24")


def request(server, path, payload=None, expected=200):
    client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=50)
    headers = {"X-Wardr-Token": server.token, "Origin": server.url, "Content-Type": "application/json"}
    try:
        client.request("GET" if payload is None else "POST", path,
                       None if payload is None else json.dumps(payload), headers)
        response = client.getresponse()
        body = response.read()
        assert response.status == expected, (path, response.status, body[:240])
        return json.loads(body) if path.startswith("/api/") else body
    finally:
        client.close()


def exercise(store, offline):
    state = WardrState(store, offline=offline)
    if not offline:
        assert not state.feed_status()["available"]
        now = datetime.now(timezone.utc).isoformat()
        state.monitor._record_scan_events([
            {"id": f"{rule}-{i}", "source": source, "title": title, "detail": detail,
             "severity": "medium", "at": now}
            for rule, source, title, detail, count in SIGNALS for i in range(count)
        ])
        assert not any(a["rule_id"].startswith("feed/") for a in state.active_threats()["alerts"])
    with DashboardServer(0, state) as server, state.defense_updates:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            assert b'id="feed-button"' in request(server, "/")
            script = request(server, "/static/wardr.js")
            assert b'element("feed-button").addEventListener("click", refreshFeed)' in script
            assert b'await request("/api/feed/refresh", {})' in script
            if not offline:
                # No POST or button click. The normal background worker must fetch and activate the feed.
                deadline = time.monotonic() + 45
                while True:
                    refreshed = request(server, "/api/feed")
                    assert refreshed["automatic"] and not refreshed["error"], refreshed
                    if refreshed["available"] and not refreshed["running"]:
                        break
                    assert time.monotonic() < deadline, "Background update did not complete"
                    time.sleep(0.1)
                assert refreshed["next_check_at"] and refreshed["project_zero_count"] > 0
                assert refreshed["available"] and refreshed["rule_count"] >= len(SIGNALS)
                assert refreshed["advisory_count"] >= 3
                result = request(server, "/api/software/assess", {
                    "sbom": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                             "components": [{"purl": "pkg:" + pkg} for pkg in PACKAGES]},
                    "advisories": feeds.load_feed_advisories(store),
                })
                matches = {item["purl"] for item in result["findings"]}
                assert all("pkg:" + name in matches for name in PACKAGES)
                assert any("CVE-2025-29927" in item["aliases"] and item["known_exploited"]
                           for item in result["findings"]), "CISA listing did not reach package assessment"
            else:
                error = request(server, "/api/feed/refresh", {}, expected=400)
                assert "offline" in error["error"]
            status = request(server, "/api/status")
            assert status["offline"] == offline
            assert status["posture"]["level"] == "red"
            assert status["posture"]["kev_matches"] >= 4
            alerts = {a["rule_id"]: a["id"] for a in status["threats"]["alerts"]}
            assert all("feed/" + row[0] in alerts for row in SIGNALS), sorted(alerts)
            feed = request(server, "/api/feed")
            assert feed["available"] and status["feed"]["version"] == feed["version"]
            assert feed["automatic"] == (not offline)
            persisted = {k: feed[k] for k in ("version", "verified_at", "rule_count", "advisory_count")}
            return {"feed": persisted, "alerts": alerts, "matches": status["posture"]["kev_matches"],
                    "cache": sha256((store / feeds._CACHE_FILE).read_bytes()).hexdigest()}
        finally:
            state.monitor.stop()
            server.shutdown()
            worker.join(timeout=5)


def main():
    assert __debug__, "Assertions must be enabled"
    assert version("wardr") == sys.argv[1]
    if len(sys.argv) == 3:
        print(json.dumps(exercise(Path(sys.argv[2]), True)))
        return
    with tempfile.TemporaryDirectory() as folder:
        store = Path(folder)
        live = exercise(store, False)
        output = subprocess.check_output([sys.executable, "-I", str(Path(__file__).resolve()),
                                          sys.argv[1], folder], timeout=90)
        assert json.loads(output) == live, "Feed, alerts or matches changed across restart"
        print(f"{platform.system()} {platform.machine()} Wardr {sys.argv[1]} automatically verified signed getwardr.com "
              f"feed {live['feed']['version']}, all three feed alerts, six package records and red shield "
              "across an offline process restart.")


if __name__ == "__main__":
    main()
