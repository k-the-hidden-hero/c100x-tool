# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Syntax, shellcheck, and real POSIX sh execution tests for c100x/scripts/*.sh."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from c100x.config import BT_DAEMON_ANCHOR_REGEX, HOOK_MARKER, SCRIPTS_DIR
from c100x.device import (
    build_cleanup_payload_script,
    build_diagnose_script,
    build_probe_script,
    build_setup_ssh_script,
)
from tests import VALID_TEST_KEY


class TestExternalShellScripts(unittest.TestCase):
    def test_all_script_assets_pass_posix_sh_syntax_check(self) -> None:
        scripts = sorted(SCRIPTS_DIR.glob("*.sh"))
        self.assertEqual(
            [p.name for p in scripts],
            ["cleanup.sh", "diagnose.sh", "probe.sh", "setup_ssh.sh"],
        )
        for path in scripts:
            with self.subTest(script=path.name):
                proc = subprocess.run(
                    ["/bin/sh", "-n", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_all_rendered_scripts_pass_posix_sh_syntax_check(self) -> None:
        rendered = {
            "probe": build_probe_script(),
            "diagnose": build_diagnose_script(),
            "setup_ssh": build_setup_ssh_script(pubkey=VALID_TEST_KEY),
            "setup_ssh_append": build_setup_ssh_script(pubkey=VALID_TEST_KEY, append_key=True),
            "cleanup": build_cleanup_payload_script(),
            "cleanup_dry": build_cleanup_payload_script(dry_run=True),
        }
        for name, content in rendered.items():
            with self.subTest(rendered=name):
                proc = subprocess.run(
                    ["/bin/sh", "-n"],
                    input=content,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_shellcheck_if_installed(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if not shellcheck:
            self.skipTest("shellcheck not installed on host")
        for path in sorted(SCRIPTS_DIR.glob("*.sh")):
            with self.subTest(script=path.name):
                proc = subprocess.run(
                    [shellcheck, "-s", "sh", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_cleanup_script_removes_regular_and_dotfiles_and_respects_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            extra = Path(tmp) / "extra"
            lib = extra / "usbkey_dir" / "lib"
            lib.mkdir(parents=True)
            (lib / "libapplogger.so.1").write_text("w", encoding="utf-8")
            (lib / "libapplogger_real.so.1").write_text("r", encoding="utf-8")
            (lib / ".hidden").write_text("h", encoding="utf-8")
            (lib / "..double").write_text("d", encoding="utf-8")
            (lib / "subdir").mkdir()
            (lib / "subdir" / "nested").write_text("n", encoding="utf-8")

            # Dry-run lists entries without deleting them.
            dry_script = build_cleanup_payload_script(
                extra_dir=str(extra), dry_run=True, stop_diag_daemon=False
            )
            dry_proc = subprocess.run(
                ["/bin/sh", "-s"],
                input=dry_script,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dry_proc.returncode, 0, dry_proc.stderr)
            self.assertIn("libapplogger.so.1", dry_proc.stdout)
            self.assertIn(".hidden", dry_proc.stdout)
            self.assertEqual(len(list(lib.iterdir())), 5)

            # Live run removes everything including dotfiles and nested dirs.
            live_script = build_cleanup_payload_script(
                extra_dir=str(extra), dry_run=False, stop_diag_daemon=False
            )
            live_proc = subprocess.run(
                ["/bin/sh", "-s"],
                input=live_script,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(live_proc.returncode, 0, live_proc.stderr)
            self.assertEqual(list(lib.iterdir()), [])
            self.assertIn("BEFORE_BEGIN", live_proc.stdout)
            self.assertIn("AFTER_END", live_proc.stdout)

    def test_cleanup_script_refuses_root_directory(self) -> None:
        proc = subprocess.run(
            ["/bin/sh", str(SCRIPTS_DIR / "cleanup.sh")],
            env={"LIB_DIR": "/", "DRY_RUN": "0", "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Refusing to clean root directory", proc.stderr)

    def test_setup_ssh_hook_is_idempotent_and_cleans_legacy_lines(self) -> None:
        """Execute the real awk transform from setup_ssh.sh twice on a stock bt_daemon-apps.sh."""
        setup_text = (SCRIPTS_DIR / "setup_ssh.sh").read_text(encoding="utf-8")
        # Extract the clean awk program block directly from setup_ssh.sh.
        start = setup_text.index("awk -v marker=")
        end = setup_text.index('"${BT_APPS}" > "${TMP_APPS}"') + len(
            '"${BT_APPS}" > "${TMP_APPS}"'
        )
        awk_snippet = setup_text[start:end]

        sample_bt_apps = (
            "#!/bin/sh\n"
            "start() {\n"
            "\t/usr/local/bin/dropbear_watchdog.sh &\n"
            "\t/etc/init.d/dropbear start &\n"
            "\tbin/bt_daemon &\n"
            "\techo done\n"
            "}\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            bt_apps = Path(tmp) / "bt_daemon-apps.sh"
            out1 = Path(tmp) / "out1.sh"
            out2 = Path(tmp) / "out2.sh"
            bt_apps.write_text(sample_bt_apps, encoding="utf-8")

            for src, dst in ((bt_apps, out1), (out1, out2)):
                runner = (
                    f"HOOK_MARKER='{HOOK_MARKER}'\n"
                    f"BT_DAEMON_ANCHOR_REGEX='{BT_DAEMON_ANCHOR_REGEX}'\n"
                    "DROPBEAR_INIT='/etc/init.d/dropbear'\n"
                    f"BT_APPS='{src}'\n"
                    f"TMP_APPS='{dst}'\n"
                    f"{awk_snippet}\n"
                )
                proc = subprocess.run(
                    ["/bin/sh", "-eu"],
                    input=runner,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

            first = out1.read_text(encoding="utf-8")
            second = out2.read_text(encoding="utf-8")
            self.assertEqual(first, second)
            self.assertEqual(first.count(f"# BEGIN {HOOK_MARKER}"), 1)
            self.assertEqual(first.count(f"# END {HOOK_MARKER}"), 1)
            self.assertNotIn("dropbear_watchdog.sh", first)
            self.assertNotIn("/etc/init.d/dropbear start &", first)

            chk = subprocess.run(
                ["/bin/sh", "-n", str(out2)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, chk.stderr)


if __name__ == "__main__":
    unittest.main()
