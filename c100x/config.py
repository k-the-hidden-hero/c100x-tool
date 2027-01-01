# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Shared constants, validation helpers, base errors, JSON serialization, and subprocess runner."""

from __future__ import annotations

import dataclasses
import re
import subprocess
from pathlib import Path
from typing import Any, Callable, Sequence

VERSION = "2.0.0"

# Network & USB defaults (all overridable via CLI flags)
DEFAULT_HOST = "192.168.129.1"
DEFAULT_DIAG_PORT = 50003
DEFAULT_SSH_PORT = 22
DEFAULT_SSH_USER = "root"
DEFAULT_VOLUME_LABEL = "C100X"
DEFAULT_WRITEBACK_WAIT = 40
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_CMD_TIMEOUT = 45.0

# Device paths (Yocto rootfs + persistent mmcblk1p8 ext4 partition)
DEFAULT_EXTRA_DIR = "/home/bticino/cfg/extra"
USBKEY_DIR_REL = "usbkey_dir"
USBKEY_LIB_REL = "usbkey_dir/lib"
DROPBEAR_PERSIST_REL = "dropbear"
BT_APPS_PATH = "/etc/init.d/bt_daemon-apps.sh"
DROPBEAR_DEFAULT_PATH = "/etc/default/dropbear"
DROPBEAR_INIT_PATH = "/etc/init.d/dropbear"
DROPBEAR_PIDFILE_PATH = "/var/run/dropbear.pid"
DIAG_PIDFILE_PATH = "/var/run/c100x-diag.pid"
STACK_OPEN_LINK = "/var/tmp/stack_open.xml"
DBFILES_XML_PATH = "/home/bticino/sp/dbfiles_ws.xml"

# Hook & payload identifiers
HOOK_MARKER = "c100x-persistent-ssh"
BT_DAEMON_ANCHOR_REGEX = r"^[[:space:]]*bin/bt_daemon[[:space:]]*&[[:space:]]*$"
WRAPPER_SONAME = "libapplogger.so.1"
REAL_LIB_SONAME = "libapplogger_real.so.1"

# Empirically verified firmware versions (identical bt_daemon-apps.sh,
# libapplogger.so.1.0.0, dropbear, fstab, and fac.sh)
VERIFIED_FIRMWARE_VERSIONS: tuple[str, ...] = ("2.03.11", "2.03.15")
KNOWN_APPLOGGER_SHA256_PREFIX = "d83ce75f"

# glibc ceiling of the target device. Firmware 2.03.11/2.03.15 ship glibc 2.33
# (the stock libapplogger_real.so.1 itself imports at most GLIBC_2.33). A wrapper
# that imports a newer versioned symbol fails to load: bt_daemon never starts, the
# watchdog is never serviced, and the unit soft-bricks into a ~20-30s boot loop.
# The classic trigger is building on a rolling-release host (recent glibc + a GCC
# defaulting to a C2x/C23 standard), where atoi/strtol bind to __isoc23_*@GLIBC_2.38.
DEVICE_GLIBC_MAX: tuple[int, int] = (2, 33)

# Consistent CLI exit codes
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_CONNECTION = 3
EXIT_UNVERIFIED_FW = 4
EXIT_VERIFICATION = 5
EXIT_USB = 6
EXIT_MISSING_DEPS = 7
EXIT_INTERRUPTED = 130

# Validation regexes
SSH_PUBKEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+"
    r"([A-Za-z0-9+/]+={0,3})(?:\s+([^\r\n]+))?$"
)
# Lookaround prevents matching 3 octets of an IPv4 address like 192.168.129.1.
FW_VERSION_RE = re.compile(r"(?<![\d.])(\d+\.\d{1,3}\.\d+)(?![\d.])")
DEVICE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
# Versioned-symbol requirement token as stored in .dynstr (e.g. "GLIBC_2.38").
GLIBC_VERSION_RE = re.compile(r"^GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$")
DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")
SAFE_HOST_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@%-]*$")

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent / "scripts"
DEFAULT_PAYLOAD_SRC_DIR = REPO_ROOT / "payload_src"


# =============================================================================
# Exception Hierarchy
# =============================================================================


class C100xError(RuntimeError):
    """Base domain error carrying a CLI exit code and optional JSON metadata."""

    exit_code: int = EXIT_ERROR

    def extra_json(self) -> dict[str, Any]:
        return {}


class UsageError(C100xError):
    """Invalid user input, path, port, or CLI flag combination."""

    exit_code = EXIT_USAGE


class PayloadError(C100xError):
    """Raised when building or verifying the diagnostic payload fails."""

    exit_code = EXIT_VERIFICATION


class UsbError(C100xError):
    """Raised when USB gadget discovery, backup, mount, or FAT flush fails."""

    exit_code = EXIT_USB


class TransportError(C100xError):
    """Raised when a device transport cannot connect or protocol framing fails."""

    exit_code = EXIT_CONNECTION


class VerificationError(C100xError):
    """Raised when SSH verification or payload cleanup verification fails."""

    exit_code = EXIT_VERIFICATION


class DeviceOperationError(C100xError):
    """Raised when an expected remote device operation fails."""

    exit_code = EXIT_ERROR


# =============================================================================
# Serialization & Validation Helpers
# =============================================================================


def to_jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses and Paths to JSON-serializable primitives."""
    if isinstance(obj, Path):
        return str(obj)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        data = {
            f.name: to_jsonable(getattr(obj, f.name))
            for f in dataclasses.fields(obj)
        }
        extra_fn = getattr(obj, "_json_extra", None)
        if callable(extra_fn):
            data.update(extra_fn())
        return data
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    return obj


class JsonModel:
    """Mixin giving dataclasses a consistent ``to_dict()`` method without boilerplate."""

    def to_dict(self) -> dict[str, Any]:
        return to_jsonable(self)


def normalize_fw_version(version: str) -> str:
    """Map fwz-style versions (``2.3.15``) to device-style (``2.03.15``)."""
    cleaned = version.strip()
    parts = cleaned.split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        if len(parts[1]) == 1:
            return f"{parts[0]}.0{parts[1]}.{parts[2]}"
        if len(parts[1]) > 2 and parts[1].startswith("0"):
            return f"{parts[0]}.{int(parts[1]):02d}.{parts[2]}"
    return cleaned


def parse_glibc_version(token: str) -> tuple[int, int] | None:
    """Parse a ``GLIBC_x.y[.z]`` symbol-version token into a ``(major, minor)`` tuple.

    Returns ``None`` for anything that is not a GLIBC version token, so callers can
    filter a dynamic string table without pre-classifying its entries.
    """
    match = GLIBC_VERSION_RE.match(token.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def format_glibc_version(version: tuple[int, int]) -> str:
    """Render a ``(major, minor)`` glibc version as ``GLIBC_x.y`` for messages."""
    return f"GLIBC_{version[0]}.{version[1]}"


def validate_device_path(path: str, name: str = "extra_dir") -> str:
    """Validate and normalize a POSIX device path (prevents shell injection & traversal)."""
    cleaned = path.strip()
    if not cleaned:
        raise UsageError(f"{name} must not be empty")
    if not DEVICE_PATH_RE.fullmatch(cleaned):
        raise UsageError(
            f"Invalid {name} {path!r}: must be an absolute path containing only [A-Za-z0-9._/-]"
        )
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise UsageError(f"Invalid {name} {path!r}: must not be '/' or contain '..' segments")
    return "/" + "/".join(parts)


def validate_port(port: int, name: str = "port") -> int:
    """Validate a TCP port is within 1..65535."""
    try:
        num = int(port)
    except (TypeError, ValueError) as exc:
        raise UsageError(f"Invalid {name}: {port!r}") from exc
    if not (1 <= num <= 65535):
        raise UsageError(f"{name} must be between 1 and 65535 (got {num})")
    return num


def validate_host_or_user(value: str, name: str) -> str:
    """Reject leading '-', whitespace, or control chars that could inject SSH flags."""
    cleaned = value.strip()
    if not cleaned or cleaned.startswith("-") or not SAFE_HOST_USER_RE.fullmatch(cleaned):
        raise UsageError(
            f"Invalid {name} {value!r}: must not start with '-' or contain whitespace/control characters"
        )
    return cleaned


def validate_docker_image(image: str) -> str:
    """Validate a container image tag so it cannot be interpreted as a CLI flag."""
    cleaned = image.strip()
    if not cleaned or not DOCKER_IMAGE_RE.fullmatch(cleaned):
        raise UsageError(f"Invalid container image tag: {image!r}")
    return cleaned


# =============================================================================
# Shared Subprocess Runner
# =============================================================================

CommandRunner = Callable[..., subprocess.CompletedProcess[Any]]


def run_cmd(
    cmd: Sequence[str],
    error_prefix: str,
    *,
    error_cls: type[C100xError] = C100xError,
    ok_codes: tuple[int, ...] = (0,),
    text: bool = True,
    timeout: float | None = 120.0,
    runner: CommandRunner = subprocess.run,
) -> subprocess.CompletedProcess[Any]:
    """Run an external host command with consistent timeout, error, and stderr handling."""
    cmd_list = list(cmd)
    try:
        proc = runner(
            cmd_list,
            capture_output=True,
            text=text,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise error_cls(f"{error_prefix} (timed out after {timeout}s)") from exc
    except OSError as exc:
        raise error_cls(f"{error_prefix}: {exc}") from exc

    if proc.returncode not in ok_codes:
        raw_err = proc.stderr if text else (proc.stderr or b"").decode("utf-8", errors="replace")
        raw_out = proc.stdout if text else (proc.stdout or b"").decode("utf-8", errors="replace")
        detail = raw_err.strip() or raw_out.strip()
        raise error_cls(f"{error_prefix} (exit {proc.returncode}): {detail}")
    return proc
