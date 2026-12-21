"""Signed, synthetic catalogs only. No remote requests."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from wardr import feeds, intel
from wardr.state import WardrState


class SignedIntelligence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.key = Ed25519PrivateKey.generate()
        pin = self.root / "public.pem"
        pin.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.enterContext(patch.object(feeds, "_PUBLIC_KEY", pin))
        self.start = datetime.now(timezone.utc) + timedelta(days=1)
        self.stamp = self.start.isoformat()
        doc = {"catalogVersion": "new", "count": 1, "dateReleased": self.stamp, "vulnerabilities": [{
            "cveID": "CVE-2026-99999", "vulnerabilityName": "Test", "vendorProject": "Sample",
            "product": "A", "requiredAction": "Update", "dateAdded": "2026-01-01",
            "knownRansomwareCampaignUse": "Known"}]}
        self.snapshot = intel._decode_catalog(json.dumps(doc).encode())
        self.feed = {"schema_version": 1, "channel": "community", "version": "1",
                     "published_at": self.stamp, "rules": [{"id": "test", "summary": "Sample",
                     "title": "Test", "severity": "medium", "actions": ["Review"],
                     "match": {"kind": "event", "source": "Fixture"}}], "advisories": [],
                     "intelligence": {"kev": self.snapshot, "project_zero": ["CVE-2026-12345"]}}

    def install(self):
        body = json.dumps(self.feed).encode()
        with patch.object(feeds, "_https_get", side_effect=[body, self.key.sign(body)]):
            return feeds.refresh_feed(self.root)

    def test_running_dashboard_and_offline_reload(self):
        state = WardrState(self.root)
        self.assertNotEqual(state._advisories["catalog_version"], "new")
        self.assertEqual(self.install()["project_zero_count"], 1)
        for app in (state, WardrState(self.root, offline=True)):
            catalog = app._advisories
            self.assertTrue(catalog["signed_feed"])
            self.assertEqual(intel.exploited_index(catalog), ({"CVE-2026-99999"}, "full"))
            self.assertEqual(catalog["ransomware_ids"], ["CVE-2026-99999"])
            self.assertNotIn("exploited_ids", intel.public_status(catalog))

    def test_newer_direct_catalog_wins_and_custom_key_cannot_supply_cisa(self):
        self.install()
        local = self.root / intel._CACHE_FILE
        local.write_text(json.dumps({**self.snapshot, "catalog_version": "newest",
                                    "released_at": (self.start + timedelta(hours=1)).isoformat()}))
        self.assertEqual(intel.advisory_status(self.root)["catalog_version"], "newest")
        local.unlink()
        feeds._atomic_save(self.root, {**self.feed, "custom_key": True})
        self.assertNotEqual(intel.advisory_status(self.root)["catalog_version"], "new")
        self.assertEqual(feeds.feed_status(self.root)["project_zero_count"], 0)

    def test_bad_or_replayed_index_cannot_displace_valid_signed_cache(self):
        self.install()
        path = self.root / feeds._CACHE_FILE
        previous = path.read_bytes()
        self.feed["published_at"] = (self.start + timedelta(hours=2)).isoformat()
        for changes in ({"count": 2}, {"ransomware_ids": ["CVE-2026-11111"]}, {"exploited_ids": []},
                        {"released_at": (self.start - timedelta(days=2)).isoformat()},
                        {"released_at": (self.start + timedelta(days=2)).isoformat()},
                        {"ransomware_ids": []}):
            self.feed["intelligence"]["kev"] = {**self.snapshot, **changes}
            with self.assertRaises(feeds.FeedError):
                self.install()
            self.assertEqual(path.read_bytes(), previous)
        self.feed["intelligence"] = {"kev": self.snapshot, "project_zero": ["malformed"]}
        with self.assertRaises(feeds.FeedError):
            self.install()
        del self.feed["intelligence"]
        with self.assertRaises(feeds.FeedError):
            self.install()
        self.assertEqual(path.read_bytes(), previous)
