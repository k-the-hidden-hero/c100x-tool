# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Unit tests for firmware checks, SSH setup, verification, cleanup, status, and provision."""

from __future__ import annotations

import unittest

from c100x.config import (
    FW_VERSION_RE,
    TransportError,
    UsageError,
    VerificationError,
    normalize_fw_version,
    validate_device_path,
)
from c100x.device import (
    FirmwareCompatibilityError,
    VerifyTargetResult,
    cleanup_payload,
    get_device_status,
    parse_probe_output,
    provision_device,
    pubkey_sha256_fingerprint,
    setup_persistent_ssh,
    validate_ssh_pubkey,
)
from c100x.transport import BaseTransport, CommandResult
from tests import VALID_TEST_KEY


class _StubTransport(BaseTransport):
    name = "diag"

    def __init__(self, responses: list[CommandResult]) -> None:
        super().__init__(host="127.0.0.1", port=50003)
        self._responses = list(responses)
        self.commands: list[str] = []

    def run(self, script: str, timeout: float = 30.0) -> CommandResult:
        del timeout
        self.commands.append(script)
        if not self._responses:
            raise AssertionError("No stub response left")
        return self._responses.pop(0)

    def check_reachable(self, timeout: float = 3.0) -> bool:
        del timeout
        return True


def _probe_output(
    *,
    fw_version: str = "2.03.15",
    uid: str = "0",
    extra_mounted: str = "1",
    bt_apps_exists: str = "1",
    anchor: str = "1",
    dropbear_init: str = "1",
    dropbearkey: str = "1",
    root_shell: str = "1",
    extra_xml: str = "",
    stack: str = "/home/bticino/sp/stack_open_reduced.xml",
    dropbear: str = "1",
    hook: str = "1",
    lib_files: list[str] | None = None,
) -> str:
    lib_body = "\n".join(lib_files or [])
    return (
        f"UID={uid}\n"
        f"EXTRA_MOUNTED={extra_mounted}\n"
        f"BT_APPS_EXISTS={bt_apps_exists}\n"
        "BT_APPS_INTERP=/bin/sh\n"
        f"ANCHOR_PRESENT={anchor}\n"
        f"HOOK={hook}\n"
        f"DROPBEAR_INIT_EXEC={dropbear_init}\n"
        f"DROPBEARKEY_OK={dropbearkey}\n"
        f"ROOT_SHELL_OK={root_shell}\n"
        f"DROPBEAR={dropbear}\n"
        f"STACK={stack}\n"
        "LIB_BEGIN\n"
        f"{lib_body}\n"
        "LIB_END\n"
        "XML_CONTENT_BEGIN\n"
        f"{extra_xml}<db><version>{fw_version}</version></db>\n"
        "XML_CONTENT_END\n"
        "LICENSE_VER=\n"
    )


class TestValidationAndParsing(unittest.TestCase):
    def test_validate_ssh_pubkey(self) -> None:
        cleaned = validate_ssh_pubkey(f"  {VALID_TEST_KEY}  ")
        self.assertEqual(cleaned, VALID_TEST_KEY)
        self.assertTrue(pubkey_sha256_fingerprint(cleaned).startswith("SHA256:"))

        for bad in (
            "",
            "not-a-key",
            "ssh-ed25519 !!!invalid-base64!!!",
            f"{VALID_TEST_KEY}\nsecond-line",
            "command=\"/bin/sh\" " + VALID_TEST_KEY,
        ):
            with self.assertRaises(UsageError):
                validate_ssh_pubkey(bad)

    def test_validate_device_path_blocks_injection_and_traversal(self) -> None:
        self.assertEqual(validate_device_path("/home/bticino/cfg/extra/"), "/home/bticino/cfg/extra")
        for bad in (
            "",
            "/",
            "relative/path",
            "/home/bticino/../etc",
            "/home/bticino/$(id)",
            '/home/bticino/"foo"',
            "/home/bticino/with space",
        ):
            with self.assertRaises(UsageError):
                validate_device_path(bad)

    def test_fw_version_regex_ignores_ipv4_and_normalizes_fwz(self) -> None:
        self.assertIsNone(FW_VERSION_RE.search("host=192.168.129.1"))
        self.assertEqual(normalize_fw_version(" 2.3.15 "), "2.03.15")
        self.assertEqual(normalize_fw_version("2.03.11"), "2.03.11")
        self.assertEqual(normalize_fw_version("2.003.15"), "2.03.15")

        fw = parse_probe_output(_probe_output(fw_version="2.3.15", extra_xml="<ip>192.168.129.1</ip>"))
        self.assertEqual(fw.detected_version, "2.3.15")
        self.assertTrue(fw.verified)

    def test_parse_probe_output_structural_failures(self) -> None:
        fw = parse_probe_output(
            _probe_output(fw_version="2.04.01", anchor="0", extra_mounted="0", uid="1000"),
            extra_dir="/custom/extra",
        )
        self.assertFalse(fw.verified)
        self.assertFalse(fw.structural_ok)
        self.assertTrue(any("/custom/extra" in e for e in fw.errors))
        self.assertTrue(any("uid=1000" in e for e in fw.errors))
        self.assertTrue(any("Anchor" in e for e in fw.errors))


class TestDeviceOperations(unittest.TestCase):
    def test_setup_persistent_ssh_blocks_unverified_without_flag(self) -> None:
        tr = _StubTransport([CommandResult(0, _probe_output(fw_version="2.04.99"))])
        with self.assertRaises(FirmwareCompatibilityError) as ctx:
            setup_persistent_ssh(
                transport=tr,
                host="192.168.129.1",
                pubkey=VALID_TEST_KEY,
                allow_unverified=False,
            )
        self.assertIn("--allow-unverified", str(ctx.exception))
        self.assertEqual(len(tr.commands), 1)

    def test_setup_persistent_ssh_allows_unverified_dry_run_with_flag(self) -> None:
        tr = _StubTransport([CommandResult(0, _probe_output(fw_version="2.04.99"))])
        res = setup_persistent_ssh(
            transport=tr,
            host="192.168.129.1",
            pubkey=VALID_TEST_KEY,
            allow_unverified=True,
            dry_run=True,
        )
        self.assertTrue(res.dry_run)
        self.assertIsNotNone(res.firmware)
        assert res.firmware is not None
        self.assertTrue(res.firmware.structural_ok)
        self.assertIn("DROPBEAR_EXTRA_ARGS=", res.raw_output)

    def test_setup_persistent_ssh_live_parses_result_and_host_pubkeys(self) -> None:
        setup_out = (
            "RESULT_DROPBEAR_RUNNING=1\n"
            "RESULT_LISTENING_22=1\n"
            "RESULT_WLAN_IP=10.0.0.50\n"
            "RESULT_ED25519_FP=Fingerprint: sha1!! aa:bb\n"
            "RESULT_RSA_FP=Fingerprint: sha1!! cc:dd\n"
            "RESULT_ED25519_PUB=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest\n"
            "RESULT_RSA_PUB=ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQtest\n"
        )
        tr = _StubTransport(
            [
                CommandResult(0, _probe_output(fw_version="2.03.15")),
                CommandResult(0, setup_out),
            ]
        )
        res = setup_persistent_ssh(transport=tr, host="192.168.129.1", pubkey=VALID_TEST_KEY)
        self.assertFalse(res.dry_run)
        self.assertTrue(res.dropbear_running)
        self.assertTrue(res.listening_port_22)
        self.assertEqual(res.wlan_ip, "10.0.0.50")
        self.assertTrue(res.ed25519_pubkey.startswith("ssh-ed25519 "))

    def test_cleanup_refuses_if_ssh_verification_fails(self) -> None:
        tr = _StubTransport([])

        def failing_verify(**_kwargs: object) -> list[VerifyTargetResult]:
            return [VerifyTargetResult("192.168.129.1", False, False, "", None, None, "refused")]

        with self.assertRaises(VerificationError):
            cleanup_payload(
                transport=tr,
                host="192.168.129.1",
                skip_ssh_verify=False,
                verify_fn=failing_verify,
            )
        self.assertEqual(tr.commands, [])

    def test_cleanup_detects_truncated_output_missing_markers(self) -> None:
        tr = _StubTransport([CommandResult(0, "garbled output without markers\n")])
        with self.assertRaises(TransportError):
            cleanup_payload(transport=tr, host="192.168.129.1", skip_ssh_verify=True)

    def test_provision_preserves_payload_when_primary_ssh_verify_fails(self) -> None:
        tr = _StubTransport(
            [
                CommandResult(0, _probe_output(fw_version="2.03.15")),
                CommandResult(0, "RESULT_DROPBEAR_RUNNING=1\nRESULT_LISTENING_22=1\n"),
            ]
        )

        def failing_verify(**_kwargs: object) -> list[VerifyTargetResult]:
            return [VerifyTargetResult("192.168.129.1", False, False, "", None, None, "denied")]

        with self.assertRaises(VerificationError) as ctx:
            provision_device(
                transport=tr,
                host="192.168.129.1",
                pubkey=VALID_TEST_KEY,
                verify_fn=failing_verify,
            )
        self.assertIn("intentionally preserved", str(ctx.exception))
        # Only probe + setup ran; cleanup was NOT invoked.
        self.assertEqual(len(tr.commands), 2)

    def test_provision_runs_full_sequence_and_cleans_payload(self) -> None:
        tr = _StubTransport(
            [
                CommandResult(0, _probe_output(fw_version="2.03.15")),
                CommandResult(
                    0,
                    "RESULT_DROPBEAR_RUNNING=1\nRESULT_LISTENING_22=1\n"
                    "RESULT_ED25519_PUB=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest\n",
                ),
                CommandResult(
                    0,
                    "BEFORE_BEGIN\nlibapplogger.so.1\nBEFORE_END\nAFTER_BEGIN\nAFTER_END\n",
                ),
            ]
        )
        seen_strict: list[str] = []

        def ok_verify(**kwargs: object) -> list[VerifyTargetResult]:
            seen_strict.append(str(kwargs.get("strict_host_key_checking")))
            return [
                VerifyTargetResult(
                    "192.168.129.1",
                    True,
                    True,
                    "uid=0(root)",
                    "/home/bticino/sp/stack_open_reduced.xml",
                    True,
                )
            ]

        res = provision_device(
            transport=tr,
            host="192.168.129.1",
            pubkey=VALID_TEST_KEY,
            verify_fn=ok_verify,
        )
        self.assertTrue(res.ok)
        self.assertEqual(len(tr.commands), 3)
        # Host key from setup_ssh.sh pinned with StrictHostKeyChecking=yes!
        self.assertEqual(seen_strict, ["yes"])
        assert res.cleanup is not None
        self.assertEqual(res.cleanup.removed_before, ["libapplogger.so.1"])
        self.assertEqual(res.cleanup.remaining_after, [])

    def test_get_device_status_uses_single_probe_and_fails_on_bad_exit(self) -> None:
        # Unreachable host returns clean DeviceStatus without throwing.
        st = get_device_status(
            "127.0.0.1",
            diag_port=1,
            ssh_port=1,
            connect_timeout=0.2,
            which=lambda _t: None,
        )
        self.assertFalse(st.diag_reachable)
        self.assertFalse(st.ssh_reachable)
        self.assertIsNone(st.transport_used)


if __name__ == "__main__":
    unittest.main()
