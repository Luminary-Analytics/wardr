"""Regression tests for trust boundaries in posture checks and remediation."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch
import os
import platform
import plistlib
import stat
import subprocess

from wardr import checks


@skipUnless(os.name == "posix" and os.getuid() != 0, "requires an unprivileged POSIX account")
class SSHRepairTests(TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory()) if hasattr(self, "enterContext") else None
        if directory is None:
            temporary = TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            directory = temporary.name
        self.home = Path(directory)
        passwd = patch("pwd.getpwuid", return_value=SimpleNamespace(pw_dir=directory))
        passwd.start()
        self.addCleanup(passwd.stop)

    def _fixture_file(self, name, mode, content="synthetic fixture"):
        ssh = self.home / ".ssh"
        ssh.mkdir(mode=0o700, exist_ok=True)
        path = ssh / name
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    def test_only_removes_group_and_other_mode_bits(self):
        ssh = self.home / ".ssh"
        ssh.mkdir()
        ssh.chmod(0o755)
        finding = checks._ssh_check()
        self.assertEqual(finding["status"], "fail")
        self.assertTrue(finding["can_fix"])

        result = checks.apply_fix("ssh-directory-permissions")
        self.assertTrue(result["ok"])
        self.assertEqual(result["check"]["status"], "pass")
        self.assertEqual(stat.S_IMODE(ssh.stat().st_mode), 0o700)

        repeat = checks.apply_fix("ssh-directory-permissions")
        self.assertTrue(repeat["ok"])
        self.assertIn("already", repeat["message"])

    def test_rejects_symlinks_and_unlisted_actions(self):
        target = self.home / "other"
        target.mkdir()
        target.chmod(0o755)
        (self.home / ".ssh").symlink_to(target, target_is_directory=True)

        self.assertEqual(checks._ssh_check()["status"], "unknown")
        self.assertFalse(checks.apply_fix("macos-firewall")["ok"])
        self.assertFalse(checks.apply_fix("ssh-directory-permissions")["ok"])
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_identity_repair_only_touches_standard_identity_modes(self):
        key = self._fixture_file("id_ed25519", 0o644)
        owner_read_only = self._fixture_file("id_rsa", 0o444)
        public = self._fixture_file("id_ed25519.pub", 0o644)
        custom = self._fixture_file("my-custom-key", 0o644)
        identifier = "ssh-identity-permissions"

        finding = checks._ssh_file_check(identifier)
        self.assertEqual(finding["status"], "fail")
        self.assertTrue(finding["can_fix"])
        self.assertNotIn("synthetic fixture", str(finding))
        result = checks.apply_fix(identifier)
        self.assertTrue(result["ok"])
        self.assertEqual(result["check"]["status"], "pass")
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(owner_read_only.stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(public.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(custom.stat().st_mode), 0o644)
        self.assertEqual(key.read_text(encoding="utf-8"), "synthetic fixture")
        self.assertTrue(checks.apply_fix(identifier)["ok"])

    def test_authorized_keys_repair_preserves_read_permissions(self):
        path = self._fixture_file("authorized_keys", 0o666)
        legacy = self._fixture_file("authorized_keys2", 0o640)
        key = self._fixture_file("id_ed25519", 0o644)
        identifier = "ssh-authorized-keys-permissions"

        self.assertTrue(checks._ssh_file_check(identifier)["can_fix"])
        result = checks.apply_fix(identifier)
        self.assertTrue(result["ok"])
        self.assertEqual(result["check"]["status"], "pass")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(legacy.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o644)

    def test_linked_or_special_files_block_the_batch(self):
        ordinary = self._fixture_file("id_ed25519", 0o644)
        elsewhere = self.home / "another-link"
        linked = self._fixture_file("id_rsa", 0o644)
        os.link(linked, elsewhere)
        (linked.parent / "id_dsa").symlink_to(ordinary)
        os.mkfifo(linked.parent / "id_ecdsa")
        identifier = "ssh-identity-permissions"

        finding = checks._ssh_file_check(identifier)
        self.assertEqual(finding["status"], "fail")
        self.assertFalse(finding["can_fix"])
        self.assertFalse(checks.apply_fix(identifier)["ok"])
        self.assertEqual(stat.S_IMODE(ordinary.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(elsewhere.stat().st_mode), 0o644)

    def test_untrusted_directory_mode_blocks_file_repair(self):
        path = self._fixture_file("authorized_keys", 0o666)
        path.parent.chmod(0o777)
        identifier = "ssh-authorized-keys-permissions"

        self.assertFalse(checks._ssh_file_check(identifier)["can_fix"])
        self.assertFalse(checks.apply_fix(identifier)["ok"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o666)

    @skipUnless(platform.system() == "Darwin", "exercises native macOS ACLs")
    def test_extended_acl_disables_automatic_repair(self):
        key = self._fixture_file("id_ed25519", 0o644)
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(key)], check=True)
        identifier = "ssh-identity-permissions"

        self.assertFalse(checks._ssh_file_check(identifier)["can_fix"])
        self.assertFalse(checks.apply_fix(identifier)["ok"])
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o644)
        self.assertIn(b"everyone allow read", subprocess.check_output(["/bin/ls", "-le", str(key)]))

    @skipUnless(platform.system() == "Darwin", "exercises native macOS ACLs")
    def test_directory_with_extended_acl_requires_manual_review(self):
        ssh = self.home / ".ssh"
        ssh.mkdir(mode=0o700)
        subprocess.run(["/bin/chmod", "+a", "everyone allow list", str(ssh)], check=True)
        self.assertEqual(checks._ssh_check()["status"], "unknown")

        ssh.chmod(0o755)
        self.assertEqual(checks._ssh_check()["status"], "fail")
        self.assertFalse(checks._ssh_check()["can_fix"])
        self.assertFalse(checks.apply_fix("ssh-directory-permissions")["ok"])
        self.assertEqual(stat.S_IMODE(ssh.stat().st_mode), 0o755)
        self.assertIn(b"everyone allow list", subprocess.check_output(["/bin/ls", "-led", str(ssh)]))


class SystemBootTimeTests(TestCase):
    def test_macos_reads_boot_seconds_and_microseconds(self):
        fixture = "{ sec = 1713600000, usec = 48296 } Sat Apr 20 10:40:00 2024\n"
        with (
            patch.object(checks.platform, "system", return_value="Darwin"),
            patch.object(checks, "_run", return_value=fixture) as run,
        ):
            result = checks.system_booted_at()
        self.assertEqual(result, datetime.fromtimestamp(1713600000, timezone.utc).replace(microsecond=48296))
        self.assertIs(result.tzinfo, timezone.utc)
        run.assert_called_once_with("/usr/sbin/sysctl", "-n", "kern.boottime")

    def test_macos_invalid_or_missing_boot_time_is_unavailable(self):
        fixtures = (
            None,
            "unexpected output",
            "{ sec = 1713600000, usec = 1000000 }",
            "{ sec = 9999999999999999999999999, usec = 0 }",
        )
        with patch.object(checks.platform, "system", return_value="Darwin"):
            for fixture in fixtures:
                with self.subTest(fixture=fixture), patch.object(checks, "_run", return_value=fixture):
                    self.assertIsNone(checks.system_booted_at())

    def test_linux_reads_boot_time_from_proc(self):
        fixture = "cpu   123 0 45\nintr 68\nbtime 1713600000\nprocesses 1471\n"
        with (
            patch.object(checks.platform, "system", return_value="Linux"),
            patch.object(checks.Path, "read_text", return_value=fixture, autospec=True) as read,
        ):
            result = checks.system_booted_at()
        self.assertEqual(result, datetime.fromtimestamp(1713600000, timezone.utc))
        read.assert_called_once_with(Path("/proc/stat"), encoding="ascii")

    def test_linux_invalid_or_unreadable_boot_time_is_unavailable(self):
        with patch.object(checks.platform, "system", return_value="Linux"):
            for fixture in ("", "btime invalid\n", "btime 0\n", "btime 9999999999999999999999999\n"):
                with self.subTest(fixture=fixture), patch.object(checks.Path, "read_text", return_value=fixture):
                    self.assertIsNone(checks.system_booted_at())
            with patch.object(checks.Path, "read_text", side_effect=PermissionError):
                self.assertIsNone(checks.system_booted_at())

    def test_windows_reads_utc_boot_time_from_cim(self):
        with (
            patch.object(checks.platform, "system", return_value="Windows"),
            patch.object(checks, "_powershell", return_value={"bootedAt": "2024-04-20T10:40:00.1234567Z"}) as powershell,
        ):
            result = checks.system_booted_at()
        self.assertEqual(result, datetime(2024, 4, 20, 10, 40, 0, 123456, tzinfo=timezone.utc))
        self.assertIs(result.tzinfo, timezone.utc)
        self.assertIn("Get-CimInstance -ClassName Win32_OperatingSystem", powershell.call_args.args[0])
        self.assertIn("LastBootUpTime", powershell.call_args.args[0])
        self.assertIn("ToUniversalTime()", powershell.call_args.args[0])

    def test_windows_invalid_or_missing_boot_time_is_unavailable(self):
        fixtures = (
            {},
            {"bootedAt": 1713600000},
            {"bootedAt": "invalid"},
            {"bootedAt": "2024-04-20T10:40:00"},
            {"bootedAt": "0001-01-01T00:00:00+01:00"},
            {"bootedAt": "9999-12-31T00:00:00Z"},
        )
        with patch.object(checks.platform, "system", return_value="Windows"):
            for fixture in fixtures:
                with self.subTest(fixture=fixture), patch.object(checks, "_powershell", return_value=fixture):
                    self.assertIsNone(checks.system_booted_at())

    def test_unknown_platform_has_no_boot_evidence(self):
        with patch.object(checks.platform, "system", return_value="Unknown"):
            self.assertIsNone(checks.system_booted_at())


class PatchStatusTests(TestCase):
    def test_macos_current_track_matches_and_stale_candidates_are_unknown(self):
        version = {"Display Version": "26.7", "Identifier": "MSU_UPDATE_CURRENT"}
        major_upgrade = {"Display Version": "27.1", "Identifier": "MSU_UPDATE_MAJOR"}
        current = datetime.now(timezone.utc).replace(tzinfo=None)
        fixtures = (
            (current, [version, major_upgrade], "fail"),
            (current, [major_upgrade], "pass"),
            (current - timedelta(days=15), [version], "unknown"),
        )
        for stamp, recommendations, expected in fixtures:
            with self.subTest(expected=expected):
                raw = plistlib.dumps({
                    "LastSuccessfulDate": stamp,
                    "RecommendedUpdates": recommendations,
                }).decode()
                with patch.object(checks, "_run", return_value=raw):
                    with patch.object(checks.platform, "mac_ver", return_value=("26.6", (), "")):
                        pending, background = checks._macos_patches()
                self.assertEqual(pending["status"], expected)
                self.assertEqual(background["status"], "unknown")
                self.assertNotIn("27.1", pending["evidence"])

    def test_windows_cache_without_a_date_cannot_produce_a_pass(self):
        with patch.object(checks, "_powershell", return_value={"count": 0}):
            self.assertEqual(checks._windows_patches()["status"], "unknown")

        fresh = datetime.now(timezone.utc).isoformat()
        with patch.object(checks, "_powershell", return_value={"count": 1, "date": fresh}):
            self.assertEqual(checks._windows_patches()["status"], "fail")

    def test_windows_requires_a_clear_restart_signal_before_passing(self):
        fresh = datetime.now(timezone.utc).isoformat()
        cases = (
            ({"count": 0, "date": fresh}, "unknown", False),
            ({"count": 0, "date": fresh, "restartRequired": 0}, "unknown", False),
            ({"count": 0, "date": fresh, "restartRequired": False}, "pass", False),
            ({"count": 0, "date": fresh, "restartRequired": True}, "fail", True),
            ({"count": 1, "date": fresh, "restartRequired": True}, "fail", False),
            ({"restartRequired": True}, "fail", True),
        )
        for result, status, restart_only in cases:
            with (
                self.subTest(result=result),
                patch.object(checks, "_powershell", return_value=result) as powershell,
            ):
                finding = checks._windows_patches()
                self.assertEqual(finding["status"], status)
                self.assertEqual(finding.get("restart_required", False), restart_only)
                if result.get("restartRequired") is True:
                    self.assertIn("must restart", finding["evidence"])
                self.assertIn("Microsoft.Update.SystemInfo).RebootRequired", powershell.call_args.args[0])

    def test_linux_apt_uses_local_security_candidates(self):
        output = (
            "Inst security-package [1] (2 Debian-Security:12/stable-security [amd64])\n"
            "Inst ordinary-package [1] (2 Debian:12/stable [amd64])\n"
        )
        with (
            patch.object(checks.Path, "is_file", return_value=True),
            patch.object(checks.Path, "stat", side_effect=FileNotFoundError),
            patch.object(checks, "_apt_security_cache_date", return_value=datetime.now(timezone.utc)),
            patch.object(checks, "_run", return_value=output) as run,
        ):
            result = checks._linux_patches()
        self.assertEqual(result["status"], "fail")
        self.assertIn("security-package", result["evidence"])
        self.assertNotIn("ordinary-package", result["evidence"])
        self.assertIn("--simulate", run.call_args.args)
        self.assertNotIn("--no-download", run.call_args.args)

    def test_linux_apt_observes_the_package_restart_marker(self):
        cases = (
            ("", True, "fail", True),
            ("", False, "pass", False),
            ("Inst security-package [1] (2 Debian-Security:12/stable-security [amd64])\n", True, "fail", False),
        )
        for output, marker_exists, status, restart_only in cases:
            with (
                self.subTest(marker_exists=marker_exists, output=output),
                patch.object(checks.Path, "is_file", return_value=True),
                patch.object(checks.Path, "stat", side_effect=None if marker_exists else FileNotFoundError, autospec=True) as read_marker,
                patch.object(checks, "_apt_security_cache_date", return_value=datetime.now(timezone.utc)),
                patch.object(checks, "_run", return_value=output),
            ):
                finding = checks._linux_patches()
                self.assertEqual(finding["status"], status)
                self.assertEqual(finding.get("restart_required", False), restart_only)
                if marker_exists:
                    self.assertIn("requires a system restart", finding["evidence"])
                read_marker.assert_called_once_with(Path("/run/reboot-required"))

    def test_linux_apt_cannot_pass_if_the_package_restart_marker_is_unreadable(self):
        with (
            patch.object(checks.Path, "is_file", return_value=True),
            patch.object(checks.Path, "stat", side_effect=PermissionError),
            patch.object(checks, "_apt_security_cache_date", return_value=datetime.now(timezone.utc)),
            patch.object(checks, "_run", return_value=""),
        ):
            finding = checks._linux_patches()
        self.assertEqual(finding["status"], "unknown")
        self.assertIn("could not read", finding["evidence"])
