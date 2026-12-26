"""Credential provisioning must work without putting secrets in logs."""

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from wardr import cli, fleet


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.secret = secrets.token_urlsafe(24)

    def invoke(self, *argv, stream="", tty=False):
        output = io.StringIO()
        source = io.StringIO(stream)
        with redirect_stdout(output), redirect_stderr(output), patch("sys.stdin", source), \
                patch.object(source, "isatty", return_value=tty), patch.object(fleet, "FleetServer"):
            rc = cli.main(["--state-dir", str(self.root), "fleet", "server", *argv])
        self.assertNotIn(self.secret, output.getvalue())
        return rc

    def test_pipe_and_restart(self):
        self.assertEqual(self.invoke("--admin-password-stdin", stream=self.secret + "\n"), 0)
        self.assertEqual(self.invoke(), 0)
        store = fleet.FleetStore(self.root / "fleet")
        self.assertTrue(store.authenticate_operator("admin", self.secret))

    def test_prompt(self):
        with patch("getpass.getpass", side_effect=[self.secret, self.secret]):
            self.assertEqual(self.invoke(tty=True), 0)
        self.assertTrue(fleet.FleetStore(self.root / "fleet").authenticate_operator("admin", self.secret))

    def test_no_insecure_fallback(self):
        self.assertEqual(self.invoke(), 1)
        self.assertEqual(self.invoke("--admin-password-stdin"), 1)
        with patch("getpass.getpass", side_effect=[self.secret, "different"]):
            self.assertEqual(self.invoke(tty=True), 1)
        self.assertFalse(fleet.FleetStore(self.root / "fleet").list_operators())

    def test_deprecated_arguments_are_never_echoed(self):
        for arg in ("--admin-password", "--admin-token"):
            output = io.StringIO()
            with redirect_stderr(output), self.assertRaises(SystemExit):
                cli.main(["fleet", "server", arg, self.secret])
            self.assertNotIn(self.secret, output.getvalue())

    def test_threat_network_does_not_log_generated_or_supplied_tokens(self):
        for token in ("", self.secret):
            output = io.StringIO()
            with patch.dict("os.environ", WARDR_ADMIN_TOKEN=token), \
                    patch.object(cli.threat_network, "ThreatNetworkServer") as server, \
                    redirect_stdout(output), redirect_stderr(output):
                server.return_value.__enter__.return_value.admin_token = self.secret
                self.assertEqual(cli.main(["--state-dir", str(self.root), "threat-network"]), 0)
            self.assertNotIn(self.secret, output.getvalue())

    def test_custom_token_environment_and_retired_inline_options(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            with patch.dict("os.environ", WARDR_TEST_OPERATOR=self.secret), \
                    patch.object(cli.threat_network, "ThreatNetworkServer") as server:
                self.assertEqual(cli.main(["--state-dir", str(self.root), "threat-network",
                                           "--admin-token-env", "WARDR_TEST_OPERATOR"]), 0)
                self.assertEqual(server.call_args.kwargs["admin_token"], self.secret)
            for prefix, option in ((["fleet", "server"], "--admin-password"), (["threat-network"], "--admin-token")):
                with self.assertRaises(SystemExit):
                    cli.main([*prefix, f"{option}={self.secret}"])
        self.assertNotIn(self.secret, output.getvalue())
