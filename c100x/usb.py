# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Cross-platform USB FAT16 gadget discovery, atomic raw backup, and safe FAT deploy."""

from __future__ import annotations

import json
import os
import platform
import plistlib
import shutil
import stat
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from c100x.config import (
    CommandRunner,
    DEFAULT_VOLUME_LABEL,
    DEFAULT_WRITEBACK_WAIT,
    JsonModel,
    REAL_LIB_SONAME,
    UsageError,
    UsbError,
    WRAPPER_SONAME,
    run_cmd,
)
from c100x.deps import WhichFn, require_dependencies
from c100x.payload import sha256_file, verify_payload_dir

# Classe 100X FAT16 gadget volume is ~20 MiB; refuse devices > 64 MiB as a safety guard.
MAX_GADGET_VOLUME_BYTES = 64 * 1024 * 1024
MAX_BACKUP_MIB = 64


@dataclass(frozen=True)
class UsbVolume(JsonModel):
    """Discovered host block device representing the C100X FAT16 gadget volume."""

    device: str
    label: str
    mountpoint: str | None
    platform: str
    raw_device: str | None = None
    fstype: str | None = None
    size_bytes: int | None = None

    @property
    def backup_device(self) -> str:
        return self.raw_device or self.device


@dataclass(frozen=True)
class DeployStep:
    """One step in the USB deployment pipeline (shared by live run and --dry-run)."""

    description: str
    action: Callable[[], None]


# =============================================================================
# Discovery Parsers
# =============================================================================


def parse_lsblk_json(raw_json: str, label: str = DEFAULT_VOLUME_LABEL) -> UsbVolume | None:
    """Parse ``lsblk -J`` output for a unique volume matching ``label``."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise UsbError(f"Failed to parse lsblk JSON output: {exc}") from exc

    target = label.upper()
    matches: list[UsbVolume] = []

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            node_label = (node.get("label") or "").strip()
            if node_label.upper() == target:
                raw_path = str(node.get("path") or node.get("name") or "").strip()
                if raw_path:
                    dev = raw_path if raw_path.startswith("/dev/") else f"/dev/{raw_path}"
                    mnt = node.get("mountpoint")
                    if not mnt and isinstance(node.get("mountpoints"), list):
                        mnt = next((m for m in node["mountpoints"] if m), None)
                    size = node.get("size")
                    size_int = int(size) if isinstance(size, int) else (
                        int(size) if isinstance(size, str) and size.isdigit() else None
                    )
                    matches.append(
                        UsbVolume(
                            device=dev,
                            raw_device=dev,
                            label=node_label,
                            mountpoint=mnt or None,
                            platform="linux",
                            fstype=(node.get("fstype") or None),
                            size_bytes=size_int,
                        )
                    )
            children = node.get("children")
            if isinstance(children, list):
                walk(children)

    walk(data.get("blockdevices", []))
    if len(matches) > 1:
        devs = ", ".join(m.device for m in matches)
        raise UsbError(
            f"Multiple block devices match label {label!r} ({devs}); pass --device explicitly."
        )
    return matches[0] if matches else None


def parse_diskutil_list_plist(
    raw_plist: bytes, label: str = DEFAULT_VOLUME_LABEL
) -> UsbVolume | None:
    """Parse ``diskutil list -plist`` output on macOS for a unique volume matching ``label``."""
    try:
        data = plistlib.loads(raw_plist)
    except Exception as exc:
        raise UsbError(f"Failed to parse diskutil plist output: {exc}") from exc

    target = label.upper()
    matches: list[UsbVolume] = []
    for disk in data.get("AllDisksAndPartitions", []):
        entries = [disk] + list(disk.get("Partitions", []))
        for entry in entries:
            vol_name = (entry.get("VolumeName") or "").strip()
            if vol_name.upper() == target:
                disk_id = str(entry.get("DeviceIdentifier") or "").strip()
                if disk_id:
                    size = entry.get("Size")
                    matches.append(
                        UsbVolume(
                            device=f"/dev/{disk_id}",
                            raw_device=f"/dev/r{disk_id}",
                            label=vol_name,
                            mountpoint=entry.get("MountPoint") or None,
                            platform="darwin",
                            fstype=(entry.get("Content") or None),
                            size_bytes=int(size) if isinstance(size, int) else None,
                        )
                    )

    if len(matches) > 1:
        devs = ", ".join(m.device for m in matches)
        raise UsbError(
            f"Multiple volumes match label {label!r} ({devs}); pass --device explicitly."
        )
    return matches[0] if matches else None


def _validate_volume_guardrails(vol: UsbVolume) -> None:
    """Reject oversized or non-FAT volumes to avoid damaging host disks."""
    if vol.size_bytes is not None and vol.size_bytes > MAX_GADGET_VOLUME_BYTES:
        mib = vol.size_bytes / (1024 * 1024)
        raise UsbError(
            f"Refusing to operate on {vol.device}: size {mib:.1f} MiB exceeds "
            f"{MAX_BACKUP_MIB} MiB Classe 100X FAT16 safety limit."
        )
    if vol.fstype:
        ft = vol.fstype.lower()
        allowed = ("vfat", "fat", "msdos", "ms-dos", "dos_fat")
        if not any(tok in ft for tok in allowed):
            raise UsbError(
                f"Refusing to operate on {vol.device}: filesystem type {vol.fstype!r} is not FAT/vfat."
            )


# =============================================================================
# OS Adapter Seam (Linux / macOS)
# =============================================================================


class UsbAdapter(ABC):
    """OS-specific USB block-device mechanics behind one unified deployment pipeline."""

    name: str
    dd_block_size: str

    def __init__(
        self,
        *,
        runner: CommandRunner = subprocess.run,
        which: WhichFn = shutil.which,
    ) -> None:
        self.runner = runner
        self.which = which

    @abstractmethod
    def discover(self, label: str) -> UsbVolume:
        """Auto-discover the C100X gadget volume by label."""

    @abstractmethod
    def inspect_explicit(self, device: str, label: str) -> UsbVolume:
        """Normalize and inspect an explicit ``--device`` path."""

    @abstractmethod
    def unmount(self, vol: UsbVolume) -> None:
        """Unmount ``vol`` if mounted."""

    @abstractmethod
    @contextmanager
    def mount_rw(self, vol: UsbVolume, mount_point: Path | None) -> Iterator[Path]:
        """Mount ``vol`` read-write, yielding the mount directory, and always unmount cleanly."""

    @abstractmethod
    def fsck_repair_and_verify(self, vol: UsbVolume, backup_file: str) -> None:
        """Clear FAT dirty bit and confirm filesystem is clean."""

    @abstractmethod
    def flush_and_eject(self, vol: UsbVolume) -> None:
        """Flush host buffers and eject ``vol``."""

    @abstractmethod
    def describe_mount_steps(self, device: str, mount_point: Path | None) -> tuple[str, str, str]:
        """Return (unmount_desc, mount_desc, fsck_and_eject_desc) for dry-run parity."""


class LinuxUsbAdapter(UsbAdapter):
    name = "linux"
    dd_block_size = "1M"

    def discover(self, label: str) -> UsbVolume:
        proc = run_cmd(
            ["lsblk", "-p", "-J", "-b", "-o", "PATH,LABEL,FSTYPE,MOUNTPOINT,SIZE"],
            "lsblk failed",
            error_cls=UsbError,
            timeout=15.0,
            runner=self.runner,
        )
        vol = parse_lsblk_json(proc.stdout, label=label)
        if not vol:
            raise UsbError(
                f"USB FAT16 volume with label {label!r} not found. "
                "Is the Classe 100X powered on and connected via its rear mini-USB port?"
            )
        _validate_volume_guardrails(vol)
        return vol

    def inspect_explicit(self, device: str, label: str) -> UsbVolume:
        dev = device.strip()
        if not dev.startswith("/dev/"):
            raise UsageError(f"Explicit Linux --device must start with /dev/ (got {device!r})")
        if self.which("lsblk"):
            proc = run_cmd(
                ["lsblk", "-p", "-J", "-b", "-o", "PATH,LABEL,FSTYPE,MOUNTPOINT,SIZE", dev],
                f"lsblk failed for {dev}",
                error_cls=UsbError,
                timeout=15.0,
                runner=self.runner,
            )
            try:
                nodes = json.loads(proc.stdout).get("blockdevices", [])
            except json.JSONDecodeError as exc:
                raise UsbError(f"Failed to parse lsblk output for {dev}: {exc}") from exc
            if nodes:
                node = nodes[0]
                size = node.get("size")
                vol = UsbVolume(
                    device=str(node.get("path") or dev),
                    raw_device=str(node.get("path") or dev),
                    label=(node.get("label") or label).strip(),
                    mountpoint=node.get("mountpoint") or None,
                    platform="linux",
                    fstype=(node.get("fstype") or None),
                    size_bytes=int(size) if isinstance(size, int) else None,
                )
                _validate_volume_guardrails(vol)
                return vol
        return UsbVolume(
            device=dev,
            raw_device=dev,
            label=label,
            mountpoint=None,
            platform="linux",
        )

    def unmount(self, vol: UsbVolume) -> None:
        if vol.mountpoint:
            run_cmd(
                ["umount", vol.mountpoint],
                f"Failed to unmount {vol.mountpoint}",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )

    @contextmanager
    def mount_rw(self, vol: UsbVolume, mount_point: Path | None) -> Iterator[Path]:
        created_tmp = mount_point is None
        if created_tmp:
            mnt = Path(tempfile.mkdtemp(prefix="c100x-mnt-"))
        else:
            assert mount_point is not None
            if mount_point.is_symlink():
                raise UsageError(f"Refusing symlink mount point: {mount_point}")
            mount_point.mkdir(parents=True, exist_ok=True)
            if any(mount_point.iterdir()):
                raise UsageError(f"Mount point is not empty: {mount_point}")
            mnt = mount_point

        mounted = False
        try:
            run_cmd(
                [
                    "mount",
                    "-t",
                    "vfat",
                    "-o",
                    "rw,nosuid,nodev,noexec,umask=0077",
                    vol.device,
                    str(mnt),
                ],
                f"mount {vol.device} failed",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )
            mounted = True
            yield mnt
            run_cmd(["sync"], "sync failed", error_cls=UsbError, timeout=60.0, runner=self.runner)
            run_cmd(
                ["umount", str(mnt)],
                f"umount {mnt} failed",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )
            mounted = False
        finally:
            cleanup_err: Exception | None = None
            if mounted:
                self.runner(["sync"], capture_output=True, text=True, check=False)
                umount_proc = self.runner(
                    ["umount", str(mnt)], capture_output=True, text=True, check=False
                )
                if umount_proc.returncode != 0:
                    cleanup_err = UsbError(
                        f"Failed to unmount {mnt} during cleanup: "
                        f"{(umount_proc.stderr or umount_proc.stdout).strip()}"
                    )
            if created_tmp and not mounted:
                try:
                    mnt.rmdir()
                except OSError:
                    pass
            if cleanup_err is not None:
                raise cleanup_err

    def fsck_repair_and_verify(self, vol: UsbVolume, backup_file: str) -> None:
        # fsck.vfat -a exits 0 (clean) or 1 (dirty bit/errors repaired); >=2 is fatal.
        run_cmd(
            ["fsck.vfat", "-a", vol.device],
            f"fsck.vfat -a failed (restore raw backup from {backup_file})",
            error_cls=UsbError,
            ok_codes=(0, 1),
            timeout=60.0,
            runner=self.runner,
        )
        run_cmd(
            ["fsck.vfat", "-n", vol.device],
            f"fsck.vfat -n still reports errors after repair (restore raw backup from {backup_file})",
            error_cls=UsbError,
            ok_codes=(0,),
            timeout=60.0,
            runner=self.runner,
        )

    def flush_and_eject(self, vol: UsbVolume) -> None:
        run_cmd(["sync"], "sync failed", error_cls=UsbError, timeout=60.0, runner=self.runner)
        if self.which("blockdev"):
            run_cmd(
                ["blockdev", "--flushbufs", vol.device],
                f"blockdev --flushbufs {vol.device} failed",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )
        if self.which("eject"):
            run_cmd(
                ["eject", vol.device],
                f"eject {vol.device} failed",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )

    def describe_mount_steps(self, device: str, mount_point: Path | None) -> tuple[str, str, str]:
        mnt = str(mount_point) if mount_point else "<temp-mount-dir>"
        return (
            f"umount <automount> (if host automounted {device})",
            f"mount -t vfat -o rw,nosuid,nodev,noexec,umask=0077 {device} {mnt}",
            f"fsck.vfat -a {device} && fsck.vfat -n {device} && sync && blockdev --flushbufs {device} && eject {device}",
        )


class MacosUsbAdapter(UsbAdapter):
    name = "darwin"
    dd_block_size = "1m"

    def discover(self, label: str) -> UsbVolume:
        proc = run_cmd(
            ["diskutil", "list", "-plist"],
            "diskutil list failed",
            error_cls=UsbError,
            text=False,
            timeout=15.0,
            runner=self.runner,
        )
        vol = parse_diskutil_list_plist(proc.stdout, label=label)
        if not vol:
            raise UsbError(
                f"USB FAT16 volume with label {label!r} not found. "
                "Is the Classe 100X powered on and connected via its rear mini-USB port?"
            )
        _validate_volume_guardrails(vol)
        return vol

    def inspect_explicit(self, device: str, label: str) -> UsbVolume:
        dev = device.strip()
        if not dev.startswith("/dev/"):
            raise UsageError(f"Explicit macOS --device must start with /dev/ (got {device!r})")
        disk_name = Path(dev).name
        if disk_name.startswith("rdisk"):
            disk_name = disk_name[1:]
        norm_dev = f"/dev/{disk_name}"
        raw_dev = f"/dev/r{disk_name}"
        if self.which("diskutil"):
            proc = run_cmd(
                ["diskutil", "info", "-plist", norm_dev],
                f"diskutil info failed for {norm_dev}",
                error_cls=UsbError,
                text=False,
                timeout=15.0,
                runner=self.runner,
            )
            info = plistlib.loads(proc.stdout)
            size = info.get("TotalSize") or info.get("Size")
            vol = UsbVolume(
                device=norm_dev,
                raw_device=raw_dev,
                label=(info.get("VolumeName") or label).strip(),
                mountpoint=info.get("MountPoint") or None,
                platform="darwin",
                fstype=(info.get("FilesystemType") or info.get("Content") or None),
                size_bytes=int(size) if isinstance(size, int) else None,
            )
            _validate_volume_guardrails(vol)
            return vol
        return UsbVolume(
            device=norm_dev,
            raw_device=raw_dev,
            label=label,
            mountpoint=None,
            platform="darwin",
        )

    def unmount(self, vol: UsbVolume) -> None:
        if vol.mountpoint:
            run_cmd(
                ["diskutil", "unmount", vol.device],
                f"Failed to unmount {vol.device}",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )

    @contextmanager
    def mount_rw(self, vol: UsbVolume, mount_point: Path | None) -> Iterator[Path]:
        del mount_point  # macOS diskutil manages /Volumes/<label> automatically
        run_cmd(
            ["diskutil", "mount", vol.device],
            f"diskutil mount {vol.device} failed",
            error_cls=UsbError,
            timeout=30.0,
            runner=self.runner,
        )
        mounted = True
        try:
            info_proc = run_cmd(
                ["diskutil", "info", "-plist", vol.device],
                f"diskutil info failed for {vol.device}",
                error_cls=UsbError,
                text=False,
                timeout=15.0,
                runner=self.runner,
            )
            info = plistlib.loads(info_proc.stdout)
            mnt_str = info.get("MountPoint")
            if not mnt_str:
                raise UsbError(f"Volume {vol.device} mounted but MountPoint is empty")
            yield Path(mnt_str)
            run_cmd(["sync"], "sync failed", error_cls=UsbError, timeout=60.0, runner=self.runner)
            run_cmd(
                ["diskutil", "unmount", vol.device],
                f"diskutil unmount {vol.device} failed",
                error_cls=UsbError,
                timeout=30.0,
                runner=self.runner,
            )
            mounted = False
        finally:
            if mounted:
                self.runner(["sync"], capture_output=True, text=True, check=False)
                umount_proc = self.runner(
                    ["diskutil", "unmount", vol.device],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if umount_proc.returncode != 0:
                    raise UsbError(
                        f"Failed to unmount {vol.device} during cleanup: "
                        f"{(umount_proc.stderr or umount_proc.stdout).strip()}"
                    )

    def fsck_repair_and_verify(self, vol: UsbVolume, backup_file: str) -> None:
        run_cmd(
            ["fsck_msdos", "-y", vol.device],
            f"fsck_msdos -y failed (restore raw backup from {backup_file})",
            error_cls=UsbError,
            ok_codes=(0,),
            timeout=60.0,
            runner=self.runner,
        )
        run_cmd(
            ["fsck_msdos", "-n", vol.device],
            f"fsck_msdos -n verification failed after repair (restore raw backup from {backup_file})",
            error_cls=UsbError,
            ok_codes=(0,),
            timeout=60.0,
            runner=self.runner,
        )

    def flush_and_eject(self, vol: UsbVolume) -> None:
        run_cmd(["sync"], "sync failed", error_cls=UsbError, timeout=60.0, runner=self.runner)
        run_cmd(
            ["diskutil", "eject", vol.device],
            f"diskutil eject {vol.device} failed",
            error_cls=UsbError,
            timeout=30.0,
            runner=self.runner,
        )

    def describe_mount_steps(self, device: str, mount_point: Path | None) -> tuple[str, str, str]:
        del mount_point
        return (
            f"diskutil unmount {device} (if mounted)",
            f"diskutil mount {device}",
            f"fsck_msdos -y {device} && fsck_msdos -n {device} && sync && diskutil eject {device}",
        )


def get_usb_adapter(
    platform_name: str | None = None,
    *,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> UsbAdapter:
    sys_name = (platform_name or platform.system()).lower()
    if sys_name == "linux":
        return LinuxUsbAdapter(runner=runner, which=which)
    if sys_name == "darwin":
        return MacosUsbAdapter(runner=runner, which=which)
    raise UsbError(
        f"Unsupported host OS {sys_name!r} for USB deploy. Supported hosts: Linux and macOS."
    )


# =============================================================================
# Public Operations
# =============================================================================


def discover_volume(
    label: str = DEFAULT_VOLUME_LABEL,
    explicit_device: str | None = None,
    *,
    platform_name: str | None = None,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> UsbVolume:
    """Locate or inspect the C100X FAT16 gadget volume on Linux or macOS."""
    adapter = get_usb_adapter(platform_name, runner=runner, which=which)
    if explicit_device:
        return adapter.inspect_explicit(explicit_device, label=label)
    return adapter.discover(label=label)


def backup_volume_raw(
    vol: UsbVolume,
    backup_dir: Path,
    *,
    dd_block_size: str | None = None,
    runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Save an atomic, 0600-protected raw image backup (<= 64 MiB) of ``vol``."""
    bs = dd_block_size or ("1m" if vol.platform == "darwin" else "1M")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_file = backup_dir / f"c100x-usbkey-{stamp}.img"
    tmp_file = backup_dir / f".c100x-usbkey-{stamp}.{os.getpid()}.tmp"

    # Pre-create temp file with 0600 and O_EXCL | O_NOFOLLOW to avoid symlink clobbering.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_file, flags, 0o600)
    os.close(fd)

    cmd = [
        "dd",
        f"if={vol.backup_device}",
        f"of={tmp_file}",
        f"bs={bs}",
        f"count={MAX_BACKUP_MIB}",
    ]
    try:
        run_cmd(
            cmd,
            f"Raw backup of {vol.backup_device} failed (try running with sudo)",
            error_cls=UsbError,
            timeout=180.0,
            runner=runner,
        )
        size = tmp_file.stat().st_size
        if size <= 0:
            raise UsbError(f"Raw backup of {vol.backup_device} produced an empty image")
        os.chmod(tmp_file, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp_file, backup_file)
    except Exception:
        try:
            tmp_file.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "device": vol.backup_device,
        "backup_file": str(backup_file),
        "size_bytes": size,
        "sha256": sha256_file(backup_file),
    }


def _copy_payload_files(payload_dir: Path, mount_root: Path) -> None:
    lib_dir = mount_root / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    for fname in (WRAPPER_SONAME, REAL_LIB_SONAME):
        src = payload_dir / fname
        dst = lib_dir / fname
        # copyfile avoids copystat/chmod EPERM on Linux vfat mounts.
        shutil.copyfile(src, dst)
        if dst.stat().st_size != src.stat().st_size:
            raise UsbError(f"Size mismatch after copying {fname} to {dst}")


def deploy_payload(
    payload_dir: Path,
    backup_dir: Path,
    *,
    volume_label: str = DEFAULT_VOLUME_LABEL,
    explicit_device: str | None = None,
    mount_point: Path | None = None,
    wait_seconds: int = DEFAULT_WRITEBACK_WAIT,
    backup_only: bool = False,
    dry_run: bool = False,
    skip_verify: bool = False,
    platform_name: str | None = None,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
    geteuid: Callable[[], int] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Deploy the diagnostic payload to the C100X FAT16 volume using one unified pipeline.

    Safe FAT sequence (prevents dirty-bit mount refusal and host-cache loss):
      unmount automount -> raw backup -> mount rw -> copy to lib/ -> sync ->
      unmount -> fsck repair + clean verify -> sync -> flush/eject ->
      wait ~40s for eMMC writeback -> user performs hard power-cycle.
    """
    verified_elfs: dict[str, Any] = {}
    if not backup_only:
        if not skip_verify:
            wrapper_info, real_info = verify_payload_dir(payload_dir)
            verified_elfs = {
                "wrapper": wrapper_info.to_dict(),
                "real_lib": real_info.to_dict(),
            }
        elif not dry_run:
            for fname in (WRAPPER_SONAME, REAL_LIB_SONAME):
                if not (payload_dir / fname).is_file():
                    raise UsbError(f"Missing payload file: {payload_dir / fname}")

    adapter = get_usb_adapter(platform_name, runner=runner, which=which)

    if dry_run:
        sample_dev = explicit_device or (
            "/dev/diskXsY" if adapter.name == "darwin" else "/dev/sdX"
        )
        raw_sample = (
            sample_dev.replace("/dev/disk", "/dev/rdisk", 1)
            if adapter.name == "darwin" and sample_dev.startswith("/dev/disk")
            else sample_dev
        )
        unmount_desc, mount_desc, fsck_desc = adapter.describe_mount_steps(sample_dev, mount_point)
        steps = [
            unmount_desc,
            (
                f"Raw backup: dd if={raw_sample} of={backup_dir}/c100x-usbkey-<timestamp>.img "
                f"bs={adapter.dd_block_size} count={MAX_BACKUP_MIB}"
            ),
        ]
        if not backup_only:
            steps.extend(
                [
                    mount_desc,
                    f"Copy {payload_dir / WRAPPER_SONAME} and {payload_dir / REAL_LIB_SONAME} to <MountPoint>/lib/",
                    "sync && unmount",
                    fsck_desc,
                    f"Wait {wait_seconds}s for device eMMC writeback before hard power-cycle",
                ]
            )
        return {
            "ok": True,
            "dry_run": True,
            "volume_label": volume_label,
            "device": sample_dev,
            "backup_only": backup_only,
            "verified_payload": verified_elfs,
            "planned_steps": steps,
        }

    require_dependencies(
        "deploy",
        platform_name=adapter.name,
        backup_only=backup_only,
        explicit_device=explicit_device,
        which=which,
    )

    uid_fn = geteuid if geteuid is not None else getattr(os, "geteuid", None)
    if uid_fn is not None and uid_fn() != 0:
        raise UsbError(
            f"{adapter.name} USB deploy requires root privileges (dd/mount/fsck). Re-run with sudo."
        )

    vol = discover_volume(
        label=volume_label,
        explicit_device=explicit_device,
        platform_name=adapter.name,
        runner=runner,
        which=which,
    )

    # Always unmount BEFORE raw dd backup on both Linux and macOS.
    if vol.mountpoint:
        adapter.unmount(vol)
        vol = UsbVolume(
            device=vol.device,
            raw_device=vol.raw_device,
            label=vol.label,
            mountpoint=None,
            platform=vol.platform,
            fstype=vol.fstype,
            size_bytes=vol.size_bytes,
        )

    backup_info = backup_volume_raw(
        vol,
        backup_dir=backup_dir,
        dd_block_size=adapter.dd_block_size,
        runner=runner,
    )
    if backup_only:
        return {
            "ok": True,
            "dry_run": False,
            "backup_only": True,
            "volume": vol.to_dict(),
            "backup": backup_info,
        }

    with adapter.mount_rw(vol, mount_point) as mnt_root:
        _copy_payload_files(payload_dir, mnt_root)

    adapter.fsck_repair_and_verify(vol, backup_file=backup_info["backup_file"])
    adapter.flush_and_eject(vol)

    if wait_seconds > 0:
        sleep_fn(wait_seconds)

    return {
        "ok": True,
        "dry_run": False,
        "backup_only": False,
        "volume": vol.to_dict(),
        "backup": backup_info,
        "verified_payload": verified_elfs,
        "wait_seconds": wait_seconds,
        "next_steps": [
            "Unplug the Classe 100X power supply (hard power-cycle, NOT a clean reboot), wait 3 seconds, and reconnect power.",
            "Wait ~2 minutes for full boot (including wait_m0_fwr_update).",
            "Confirm USB RNDIS interface has an IP in 192.168.129.0/24 (device is 192.168.129.1).",
            "Run: python3 c100x.py diagnose   (read-only inspection over port 50003)",
            "Run: python3 c100x.py provision --generate-key ~/.ssh/c100x_ed25519",
        ],
    }
