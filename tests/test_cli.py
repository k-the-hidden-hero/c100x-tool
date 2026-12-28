# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""CLI tests covering subcommands, dependency checks, dry-run/offline modes, JSON envelope, and hygiene."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from c100x import cli, config, deps
from tests import REPO_ROOT, VALID_TEST_KEY


class TestCli(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_setup_ssh_offline_dry_run_json(self) -> None:
        code, out, err = self._run_cli(
            [
                "setup-ssh",
                "--pubkey",
                VALID_TEST_KEY,
                "--dry-run",
                "--offline",
                "--json",
            ]
        )
        self.assertEqual(code, config.EXIT_OK, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])
        self.assertTrue(data["offline"])
        self.assertTrue(data["pubkey_fingerprint"].startswith("SHA256:"))

    def test_offline_without_dry_run_is_rejected(self) -> None:
        code, out, _err = self._run_cli(
            ["setup-ssh", "--pubkey", VALID_TEST_KEY, "--offline", "--json"]
        )
        self.assertEqual(code, config.EXIT_USAGE)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertIn("--dry-run", data["error"])

    def test_argparse_error_honors_json_flag(self) -> None:
        code, out, err = self._run_cli(["setup-ssh", "--json"])
        self.assertEqual(code, config.EXIT_USAGE)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], config.EXIT_USAGE)

    def test_global_json_flag_before_subcommand(self) -> None:
        code, out, err = self._run_cli(["--json", "deploy", "--dry-run", "--skip-verify"])
        self.assertEqual(code, config.EXIT_OK, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])

    def test_cleanup_and_alias_offline_dry_run_json(self) -> None:
        for cmd_name in ("cleanup", "cleanup-payload"):
            code, out, err = self._run_cli([cmd_name, "--dry-run", "--offline", "--json"])
            self.assertEqual(code, config.EXIT_OK, err)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertTrue(data["offline"])
            self.assertEqual(data["target_dir"], "/home/bticino/cfg/extra/usbkey_dir/lib")

    def test_provision_offline_dry_run_json(self) -> None:
        code, out, err = self._run_cli(
            [
                "provision",
                "--pubkey",
                VALID_TEST_KEY,
                "--dry-run",
                "--offline",
                "--json",
            ]
        )
        self.assertEqual(code, config.EXIT_OK, err)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertTrue(data["dry_run"])
        self.assertEqual(len(data["steps"]), 4)

    def test_invalid_pubkey_returns_exit_usage(self) -> None:
        code, _out, err = self._run_cli(
            ["setup-ssh", "--pubkey", "not-a-valid-key", "--dry-run", "--offline"]
        )
        self.assertEqual(code, config.EXIT_USAGE)
        self.assertIn("Invalid SSH public key", err)

    def test_check_deps_reports_missing_with_install_hints(self) -> None:
        with mock.patch.object(deps.shutil, "which", return_value=None):
            code, out, _err = self._run_cli(["check-deps", "--for", "build"])
        self.assertEqual(code, config.EXIT_MISSING_DEPS)
        self.assertIn("docker", out)

    def test_check_deps_linux_deploy_reports_missing_tools(self) -> None:
        report = deps.check_dependencies(
            "deploy", platform_name="linux", which=lambda _t: None
        )
        self.assertFalse(report.ok)
        text = deps.format_dependency_report(report)
        self.assertIn("fsck.vfat", text)
        self.assertIn("dosfstools", text)
        self.assertIn("lsblk", text)
        self.assertIn("util-linux", text)
        self.assertNotIn("brew", text)

    def test_setup_ssh_keygen_missing_returns_exit_missing_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = str(Path(tmp) / "id_ed25519")
            with mock.patch.object(deps.shutil, "which", return_value=None), mock.patch(
                "c100x.device.shutil.which", return_value=None
            ):
                code, _out, err = self._run_cli(["setup-ssh", "--generate-key", key_path])
        self.assertEqual(code, config.EXIT_MISSING_DEPS)
        self.assertIn("ssh-keygen", err)

    def test_spdx_headers_and_no_personal_hardcoded_data(self) -> None:
        """Ensure SPDX MIT headers exist and no personal keys or LAN IPs are hardcoded."""
        files = (
            [REPO_ROOT / "c100x.py"]
            + sorted((REPO_ROOT / "c100x").rglob("*.py"))
            + sorted((REPO_ROOT / "c100x" / "scripts").glob("*.sh"))
            + sorted((REPO_ROOT / "payload_src").iterdir())
            + sorted((REPO_ROOT / "tests").glob("*.py"))
        )
        forbidden = [
            "192.168." + "1.",
            "192.168." + "0.",
            "fede-" + "mac",
            "id_ed25519_" + "bticino",
            "100x." + "key",
        ]
        for path in files:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MIT", text, f"Missing SPDX in {path}")
            for token in forbidden:
                self.assertNotIn(token, text, f"Forbidden personal token {token!r} in {path}")


if __name__ == "__main__":
    unittest.main()
