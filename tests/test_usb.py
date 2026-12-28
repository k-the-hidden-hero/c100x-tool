# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Unit tests for cross-platform USB volume discovery, safety guardrails, and safe FAT deploy."""

from __future__ import annotations

import json
import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from c100x.config import REAL_LIB_SONAME, UsbError, WRAPPER_SONAME
from c100x.deps import DependencyError, check_dependencies
from c100x.usb import deploy_payload, parse_diskutil_list_plist, parse_lsblk_json


class TestUsbDiscoveryAndDeploy(unittest.TestCase):
    def test_parse_lsblk_json_finds_nested_partition_and_rejects_duplicates(self) -> None:
        sample = json.dumps(
            {
                "blockdevices": [
                    {
                        "name": "sda",
                        "path": "/dev/sda",
                        "label": None,
                        "mountpoint": None,
                        "children": [
                            {
                                "name": "sda1",
                                "path": "/dev/sda1",
                                "label": "ROOT",
                                "mountpoint": "/",
                            }
                        ],
                    },
                    {
                        "name": "sdb",
                        "path": "/dev/sdb",
                        "label": None,
                        "children": [
                            {
                                "name": "sdb1",
                                "path": "/dev/sdb1",
                                "label": "c100x",
                                "fstype": "vfat",
                                "size": 20 * 1024 * 1024,
                                "mountpoint": "/run/media/user/C100X",
                            }
                        ],
                    },
                ]
            }
        )
        vol = parse_lsblk_json(sample, label="C100X")
        self.assertIsNotNone(vol)
        assert vol is not None
        self.assertEqual(vol.device, "/dev/sdb1")
        self.assertEqual(vol.mountpoint, "/run/media/user/C100X")
        self.assertEqual(vol.fstype, "vfat")
        self.assertEqual(vol.size_bytes, 20 * 1024 * 1024)
        self.assertEqual(vol.platform, "linux")
        self.assertIsNone(parse_lsblk_json(sample, label="OTHER"))

        dup = json.dumps(
            {
                "blockdevices": [
                    {"path": "/dev/sdb1", "label": "C100X"},
                    {"path": "/dev/sdc1", "label": "C100X"},
                ]
            }
        )
        with self.assertRaises(UsbError):
            parse_lsblk_json(dup, label="C100X")

    def test_parse_diskutil_list_plist_finds_macos_volume_with_rdisk_backup_path(self) -> None:
        sample = plistlib.dumps(
            {
                "AllDisksAndPartitions": [
                    {
                        "DeviceIdentifier": "disk4",
                        "Partitions": [
                            {
                                "DeviceIdentifier": "disk4s1",
                                "VolumeName": "C100X",
                                "Content": "DOS_FAT_16",
                                "Size": 20 * 1024 * 1024,
                                "MountPoint": "/Volumes/C100X",
                            }
                        ],
                    }
                ]
            }
        )
        vol = parse_diskutil_list_plist(sample, label="C100X")
        self.assertIsNotNone(vol)
        assert vol is not None
        self.assertEqual(vol.device, "/dev/disk4s1")
        self.assertEqual(vol.backup_device, "/dev/rdisk4s1")
        self.assertEqual(vol.mountpoint, "/Volumes/C100X")
        self.assertEqual(vol.platform, "darwin")

    def test_deploy_dry_run_includes_fsck_n_on_both_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for os_name, expected_fsck in (
                ("linux", "fsck.vfat -n"),
                ("darwin", "fsck_msdos -n"),
            ):
                with self.subTest(os=os_name):
                    res = deploy_payload(
                        payload_dir=Path(tmp) / "payload",
                        backup_dir=Path(tmp) / "backups",
                        dry_run=True,
                        skip_verify=True,
                        platform_name=os_name,
                    )
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["dry_run"])
                    self.assertTrue(
                        any(expected_fsck in s for s in res["planned_steps"]),
                        res["planned_steps"],
                    )

    def test_linux_deps_mark_blockdev_and_eject_optional(self) -> None:
        required_only = {"dd", "lsblk", "mount", "umount", "sync", "fsck.vfat"}
        report = check_dependencies(
            "deploy",
            platform_name="linux",
            which=lambda t: f"/usr/sbin/{t}" if t in required_only else None,
        )
        self.assertTrue(report.ok)

        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            pdir.mkdir()
            (pdir / WRAPPER_SONAME).write_bytes(b"w")
            (pdir / REAL_LIB_SONAME).write_bytes(b"r")
            with self.assertRaises(DependencyError):
                deploy_payload(
                    payload_dir=pdir,
                    backup_dir=Path(tmp) / "backups",
                    skip_verify=True,
                    platform_name="linux",
                    which=lambda _t: None,
                    geteuid=lambda: 0,
                )

    def test_linux_deploy_unmounts_before_dd_and_accepts_fsck_repaired_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            pdir.mkdir()
            (pdir / WRAPPER_SONAME).write_bytes(b"wrapper-bytes")
            (pdir / REAL_LIB_SONAME).write_bytes(b"real-bytes")
            bdir = Path(tmp) / "backups"
            ran: list[list[str]] = []

            lsblk_out = json.dumps(
                {
                    "blockdevices": [
                        {
                            "path": "/dev/sdz",
                            "label": "C100X",
                            "fstype": "vfat",
                            "size": 20 * 1024 * 1024,
                            "mountpoint": "/run/media/user/C100X",
                        }
                    ]
                }
            )

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                ran.append(list(cmd))
                if cmd[0] == "lsblk":
                    return subprocess.CompletedProcess(cmd, 0, lsblk_out, "")
                if cmd[0] == "dd":
                    of_arg = next(a for a in cmd if a.startswith("of="))
                    Path(of_arg[3:]).write_bytes(b"raw-fat16-image")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["fsck.vfat", "-a"]:
                    return subprocess.CompletedProcess(cmd, 1, "Dirty bit cleared\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            res = deploy_payload(
                payload_dir=pdir,
                backup_dir=bdir,
                wait_seconds=0,
                skip_verify=True,
                platform_name="linux",
                runner=fake_run,
                which=lambda t: f"/usr/sbin/{t}",
                geteuid=lambda: 0,
                sleep_fn=lambda _s: None,
            )

            self.assertTrue(res["ok"])
            # Unmount MUST happen before raw dd backup!
            umount_idx = next(i for i, c in enumerate(ran) if c == ["umount", "/run/media/user/C100X"])
            dd_idx = next(i for i, c in enumerate(ran) if c[0] == "dd")
            self.assertLess(umount_idx, dd_idx)
            self.assertIn(["fsck.vfat", "-a", "/dev/sdz"], ran)
            self.assertIn(["fsck.vfat", "-n", "/dev/sdz"], ran)
            self.assertIn(["blockdev", "--flushbufs", "/dev/sdz"], ran)
            self.assertIn(["eject", "/dev/sdz"], ran)

    def test_linux_deploy_fails_if_fsck_verify_still_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            pdir.mkdir()
            (pdir / WRAPPER_SONAME).write_bytes(b"w")
            (pdir / REAL_LIB_SONAME).write_bytes(b"r")

            lsblk_out = json.dumps(
                {
                    "blockdevices": [
                        {
                            "path": "/dev/sdz",
                            "label": "C100X",
                            "fstype": "vfat",
                            "size": 20 * 1024 * 1024,
                            "mountpoint": None,
                        }
                    ]
                }
            )

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "lsblk":
                    return subprocess.CompletedProcess(cmd, 0, lsblk_out, "")
                if cmd[0] == "dd":
                    of_arg = next(a for a in cmd if a.startswith("of="))
                    Path(of_arg[3:]).write_bytes(b"img")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["fsck.vfat", "-n"]:
                    return subprocess.CompletedProcess(cmd, 1, "Dirty bit still set\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with self.assertRaises(UsbError) as ctx:
                deploy_payload(
                    payload_dir=pdir,
                    backup_dir=Path(tmp) / "backups",
                    wait_seconds=0,
                    skip_verify=True,
                    platform_name="linux",
                    runner=fake_run,
                    which=lambda t: f"/usr/sbin/{t}",
                    geteuid=lambda: 0,
                    sleep_fn=lambda _s: None,
                )
            self.assertIn("Restore raw backup", str(ctx.exception).replace("restore raw backup", "Restore raw backup"))

    def test_macos_deploy_uses_rdisk_for_dd_and_runs_both_fsck_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            pdir.mkdir()
            (pdir / WRAPPER_SONAME).write_bytes(b"w")
            (pdir / REAL_LIB_SONAME).write_bytes(b"r")
            fake_mnt = Path(tmp) / "Volumes_C100X"
            fake_mnt.mkdir()
            ran: list[list[str]] = []

            list_plist = plistlib.dumps(
                {
                    "AllDisksAndPartitions": [
                        {
                            "DeviceIdentifier": "disk4",
                            "Partitions": [
                                {
                                    "DeviceIdentifier": "disk4s1",
                                    "VolumeName": "C100X",
                                    "Content": "DOS_FAT_16",
                                    "Size": 20 * 1024 * 1024,
                                    "MountPoint": str(fake_mnt),
                                }
                            ],
                        }
                    ]
                }
            )
            info_plist = plistlib.dumps({"MountPoint": str(fake_mnt)})

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[object]:
                ran.append(list(cmd))
                if cmd[:3] == ["diskutil", "list", "-plist"]:
                    return subprocess.CompletedProcess(cmd, 0, list_plist, b"")
                if cmd[:3] == ["diskutil", "info", "-plist"]:
                    return subprocess.CompletedProcess(cmd, 0, info_plist, b"")
                if cmd[0] == "dd":
                    self.assertIn("if=/dev/rdisk4s1", cmd)
                    of_arg = next(a for a in cmd if a.startswith("of="))
                    Path(of_arg[3:]).write_bytes(b"raw-macos-img")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            res = deploy_payload(
                payload_dir=pdir,
                backup_dir=Path(tmp) / "backups",
                wait_seconds=0,
                skip_verify=True,
                platform_name="darwin",
                runner=fake_run,
                which=lambda t: f"/usr/sbin/{t}",
                geteuid=lambda: 0,
                sleep_fn=lambda _s: None,
            )
            self.assertTrue(res["ok"])
            self.assertIn(["fsck_msdos", "-y", "/dev/disk4s1"], ran)
            self.assertIn(["fsck_msdos", "-n", "/dev/disk4s1"], ran)
            self.assertIn(["diskutil", "eject", "/dev/disk4s1"], ran)
            self.assertTrue((fake_mnt / "lib" / WRAPPER_SONAME).is_file())

    def test_oversized_volume_is_refused(self) -> None:
        huge_lsblk = json.dumps(
            {
                "blockdevices": [
                    {
                        "path": "/dev/sda1",
                        "label": "C100X",
                        "fstype": "vfat",
                        "size": 500 * 1024 * 1024 * 1024,
                    }
                ]
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            pdir.mkdir()
            (pdir / WRAPPER_SONAME).write_bytes(b"w")
            (pdir / REAL_LIB_SONAME).write_bytes(b"r")
            with self.assertRaises(UsbError) as ctx:
                deploy_payload(
                    payload_dir=pdir,
                    backup_dir=Path(tmp) / "backups",
                    skip_verify=True,
                    platform_name="linux",
                    runner=lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, huge_lsblk, ""),
                    which=lambda t: f"/usr/sbin/{t}",
                    geteuid=lambda: 0,
                )
            self.assertIn("safety limit", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
