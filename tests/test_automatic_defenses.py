"""Exercise signed updates without a network, including the real scheduler thread."""

import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from wardr import cli, defense_updates, feeds, server
from wardr.defense_updates import DefenseUpdates
from wardr.state import WardrState


def signed(private, revision):
    body = json.dumps({
        "schema_version": 1, "channel": "community", "version": str(revision),
        "published_at": f"2026-01-{revision:02d}T00:00:00Z",
        "rules": [{"id": f"fixture-{revision}", "title": "Test", "severity": "medium",
                   "summary": "Test rule", "actions": ["Review"],
                   "match": {"kind": "event", "source": "Fixture"}}],
        "advisories": [],
    }).encode()
    return body, private.sign(body)


class AutomaticDefenses(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.private = Ed25519PrivateKey.generate()
        key = self.root / "fixture.pem"
        key.write_bytes(self.private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.enterContext(patch.object(feeds, "_PUBLIC_KEY", key))
        self.enterContext(patch.dict(os.environ, WARDR_AUTO_DEFENSES="1"))
        self.download = self.enterContext(patch.object(feeds, "_https_get"))
        self.cache = self.root / feeds._CACHE_FILE

    def wait_for(self, condition):
        deadline = time.monotonic() + 4
        while not condition():
            if time.monotonic() >= deadline:
                self.fail("Timed out waiting for background feed worker")
            time.sleep(0.01)

    def test_startup_then_periodic_new_rule_and_restart(self):
        self.download.side_effect = [*signed(self.private, 1), *signed(self.private, 2)]
        state = WardrState(self.root)
        evidence = {"events": [{"id": "sample", "source": "Fixture", "title": "sample", "detail": "",
                                "at": datetime.now(timezone.utc).isoformat()}]}
        self.assertFalse(state.active_threats(evidence)["alerts"])
        with state.defense_updates as worker:
            self.wait_for(lambda: worker.status()["version"] == "1" and not worker.status()["running"])
            first = worker.status()
            self.assertEqual(state.active_threats(evidence)["alerts"][0]["rule_id"], "feed/fixture-1")
            due = datetime.fromisoformat(first["next_check_at"])
            self.assertEqual(due - datetime.fromisoformat(first["verified_at"]), timedelta(hours=1))
            # Advance the scheduler to the next scheduled check, without a manual refresh.
            real_now = datetime.now(timezone.utc)
            with patch.object(defense_updates, "_now", return_value=due):
                with patch.object(feeds, "datetime", wraps=datetime) as dates:
                    dates.now.return_value = due
                    worker._wake.set()
                    self.wait_for(lambda: worker.status()["version"] == "2" and not worker.status()["running"])
                    self.assertEqual(state.active_threats(evidence)["alerts"][0]["rule_id"], "feed/fixture-2")
                    self.assertEqual(self.download.call_count, 4)
            self.assertLessEqual(real_now, due)
        self.assertFalse(worker._worker.is_alive())
        with patch.object(defense_updates, "_now", return_value=due + timedelta(minutes=10)):
            with DefenseUpdates(self.root) as restarted:
                self.assertEqual(restarted.status()["next_check_at"], (due + timedelta(hours=1)).isoformat())
                restarted.refresh(automatic=True)
                self.assertEqual(self.download.call_count, 4)

    def test_invalid_signature_retry_backoff_and_recovery(self):
        original = signed(self.private, 1)
        self.download.side_effect = original
        feeds.refresh_feed(self.root)
        previous = self.cache.read_bytes()
        new_body, new_signature = signed(self.private, 2)
        self.download.side_effect = [new_body, original[1], feeds.FeedError("Unavailable"), new_body, new_signature]
        start = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=2)
        with patch.object(defense_updates, "_now", return_value=start) as clock, \
                patch.object(feeds, "datetime", wraps=datetime) as dates, DefenseUpdates(self.root) as worker:
            dates.now.return_value = start
            for seconds, message in ((300, "signature"), (600, "Unavailable")):
                self.wait_for(lambda: message in (worker.status()["error"] or "") and not worker.status()["running"])
                self.assertEqual(previous, self.cache.read_bytes())
                self.assertEqual(worker.status()["version"], "1")
                clock.return_value += timedelta(seconds=seconds)
                dates.now.return_value = clock.return_value
                self.assertEqual(worker.status()["next_check_at"], clock.return_value.isoformat())
                worker._wake.set()
            self.wait_for(lambda: worker.status()["version"] == "2" and not worker.status()["running"])
            self.assertIsNone(worker.status()["error"])
            self.assertEqual(self.download.call_count, 7)

    def test_oversized_cache_does_not_replace_existing_rules(self):
        self.download.side_effect = [*signed(self.private, 1), *signed(self.private, 2)]
        feeds.refresh_feed(self.root)
        previous = self.cache.read_bytes()
        with patch.object(feeds, "_MAX_CACHE_BYTES", len(previous) - 1):
            with self.assertRaisesRegex(feeds.FeedError, "cache size"):
                feeds.refresh_feed(self.root)
        self.assertEqual(self.cache.read_bytes(), previous)

    def test_offline_and_opt_out_do_not_schedule(self):
        with DefenseUpdates(self.root, offline=True) as offline:
            self.assertFalse(offline.status()["automatic"])
            with self.assertRaisesRegex(ValueError, "offline"):
                offline.refresh()
        with patch.dict(os.environ, WARDR_AUTO_DEFENSES="0"), DefenseUpdates(self.root) as manual:
            self.assertFalse(manual.status()["automatic"])
            self.download.assert_not_called()
            self.download.side_effect = signed(self.private, 1)
            self.assertEqual(manual.refresh()["version"], "1")

    def test_custom_signing_key_is_kept(self):
        private = Ed25519PrivateKey.generate()
        key = self.root / "custom.pem"
        key.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        bundle, signature = self.root / "bundle", self.root / "signature"
        raw, sig = signed(private, 1)
        bundle.write_bytes(raw)
        signature.write_bytes(sig)
        feeds.import_feed(self.root, bundle, signature, key)
        with DefenseUpdates(self.root) as worker:
            self.assertFalse(worker.status()["automatic"])
            self.assertTrue(worker.status()["custom_key"])
            worker.refresh(automatic=True)
        self.download.assert_not_called()

    def test_shared_cache_lock_and_manual_override(self):
        with feeds._feed_lock(self.root):
            with self.assertRaises(feeds.FeedError):
                feeds.refresh_feed(self.root)
        self.download.assert_not_called()
        self.download.side_effect = [*signed(self.private, 1), *signed(self.private, 2)]
        feeds.refresh_feed(self.root)
        with DefenseUpdates(self.root) as worker:
            worker.refresh()
            self.assertEqual(worker.status()["version"], "2")
        self.assertEqual(self.download.call_count, 4)

    def test_dashboard_lifecycle_starts_and_stops_worker(self):
        state = WardrState(self.root)
        self.download.side_effect = signed(self.private, 1)
        def serve_once():
            self.wait_for(lambda: state.feed_status()["available"])
            self.assertTrue(state.feed_status()["automatic"])

        with (patch.object(server.DashboardServer, "serve_forever", side_effect=serve_once),
              patch.object(state.monitor, "start"), patch.object(state, "start_scan"),
              patch.object(state, "start_exposure"), patch.object(state.accounts, "refresh_broker_providers_async"),
              patch.dict(os.environ, WARDR_DESKTOP_SHELL="0"), contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(server.serve(state, 0, False, False), 0)
        self.assertFalse(state.feed_status()["automatic"])
        self.assertTrue(self.cache.is_file())

    def test_continuous_commands_use_the_same_worker(self):
        self.download.side_effect = [*signed(self.private, 1), *signed(self.private, 2)]
        for command, target in ((["watch"], cli), (["fleet", "agent"], cli.fleet_agent)):
            self.cache.unlink(missing_ok=True)
            with patch.object(target, "_watch" if target is cli else "run_agent",
                              side_effect=lambda *_a, **_kw: self.wait_for(self.cache.is_file)):
                self.assertEqual(cli.main(["--state-dir", str(self.root), *command]), 0)
        with patch.object(cli, "_watch"):
            self.assertEqual(cli.main(["--state-dir", str(self.root), "watch", "--offline"]), 0)
        self.assertEqual(self.download.call_count, 4)
