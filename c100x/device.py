# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Remote device operations using external POSIX sh scripts in c100x/scripts/."""

from __future__ import annotations

import base64
import hashlib
import os
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from c100x.config import (
    BT_APPS_PATH,
    BT_DAEMON_ANCHOR_REGEX,
    C100xError,
    CommandRunner,
    DBFILES_XML_PATH,
    DEFAULT_DIAG_PORT,
    DEFAULT_EXTRA_DIR,
    DEFAULT_SSH_PORT,
    DEFAULT_SSH_USER,
    DIAG_PIDFILE_PATH,
    DROPBEAR_DEFAULT_PATH,
    DROPBEAR_INIT_PATH,
    DROPBEAR_PERSIST_REL,
    DROPBEAR_PIDFILE_PATH,
    DeviceOperationError,
    EXIT_UNVERIFIED_FW,
    FW_VERSION_RE,
    HOOK_MARKER,
    JsonModel,
    SCRIPTS_DIR,
    SSH_PUBKEY_RE,
    STACK_OPEN_LINK,
    TransportError,
    USBKEY_DIR_REL,
    USBKEY_LIB_REL,
    UsageError,
    VERIFIED_FIRMWARE_VERSIONS,
    VerificationError,
    normalize_fw_version,
    validate_device_path,
)
from c100x.deps import WhichFn, require_dependencies
from c100x.transport import (
    BaseTransport,
    DiagShellTransport,
    SshTransport,
    is_host_key_mismatch,
)


# =============================================================================
# Device Data Models & Errors
# =============================================================================


@dataclass
class FirmwareCheck(JsonModel):
    """Result of probing firmware version and structural invariants on the device."""

    detected_version: str | None
    verified: bool
    source: str
    root_uid: int | None
    extra_mounted: bool
    bt_apps_exists: bool
    anchor_present: bool
    dropbear_init_executable: bool
    dropbearkey_available: bool
    root_shell_allowed: bool
    bt_apps_interp: str = "/bin/sh"
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def structural_ok(self) -> bool:
        return (
            self.root_uid == 0
            and self.extra_mounted
            and self.bt_apps_exists
            and self.anchor_present
            and self.dropbear_init_executable
            and self.dropbearkey_available
            and self.root_shell_allowed
            and not self.errors
        )

    def _json_extra(self) -> dict[str, Any]:
        return {"structural_ok": self.structural_ok}


class FirmwareCompatibilityError(C100xError):
    """Raised when firmware or structural preconditions are not satisfied."""

    exit_code = EXIT_UNVERIFIED_FW

    def __init__(self, message: str, check: FirmwareCheck) -> None:
        super().__init__(message)
        self.check = check

    def extra_json(self) -> dict[str, Any]:
        return {"firmware": self.check.to_dict()}


@dataclass
class DiagnosticReport(JsonModel):
    """Read-only diagnostic snapshot collected from the intercom."""

    host: str
    transport: str
    firmware: FirmwareCheck
    reduced_ops: bool | None
    stack_open_target: str | None
    usbkey_lib_files: list[str] = field(default_factory=list)
    dropbear_running: bool = False
    sections: dict[str, str] = field(default_factory=dict)


@dataclass
class DeviceStatus(JsonModel):
    """Concise live health/mode summary of the device."""

    host: str
    diag_reachable: bool
    ssh_reachable: bool
    transport_used: str | None
    firmware_version: str | None
    firmware_verified: bool
    reduced_ops: bool | None
    stack_open_target: str | None
    dropbear_running: bool | None
    usbkey_lib_empty: bool | None
    usbkey_lib_files: list[str] = field(default_factory=list)
    hook_installed: bool | None = None


@dataclass
class SetupResult(JsonModel):
    """Result of configuring persistent key-only Dropbear SSH on the device."""

    host: str
    transport: str
    dry_run: bool
    firmware: FirmwareCheck | None
    pubkey_fingerprint: str
    rsa_host_key: str
    ed25519_host_key: str
    dropbear_running: bool
    listening_port_22: bool
    wlan_ip: str | None
    raw_output: str = ""
    offline: bool = False
    extra_dir: str = DEFAULT_EXTRA_DIR
    append_key: bool = False
    ed25519_pubkey: str = ""
    rsa_pubkey: str = ""


@dataclass
class VerifyTargetResult(JsonModel):
    """Result of verifying SSH connectivity to one target IP/host."""

    host: str
    ok: bool
    uid_zero: bool
    id_output: str
    stack_open_target: str | None
    reduced_ops: bool | None
    error: str = ""


@dataclass
class CleanupResult(JsonModel):
    """Result of cleaning temporary payload files from usbkey_dir/lib."""

    host: str
    transport: str
    dry_run: bool
    ssh_verified: bool
    removed_before: list[str]
    remaining_after: list[str]
    ok: bool
    offline: bool = False
    target_dir: str = ""
    script: str = ""


@dataclass
class ProvisionResult(JsonModel):
    """Result of the guided provision workflow (setup-ssh -> verify -> cleanup)."""

    ok: bool
    dry_run: bool
    offline: bool
    host: str
    pubkey_fingerprint: str
    steps: list[str] = field(default_factory=list)
    setup: SetupResult | None = None
    verify: list[VerifyTargetResult] = field(default_factory=list)
    cleanup: CleanupResult | None = None


# =============================================================================
# External POSIX Script Loader (Zero Templating / Zero Escaping)
# =============================================================================


def render_script(name: str, env: dict[str, str]) -> str:
    """Load ``c100x/scripts/<name>.sh`` and prepend ``shlex.quote`` env assignments."""
    script_path = SCRIPTS_DIR / f"{name}.sh"
    if not script_path.is_file():
        raise DeviceOperationError(f"Missing device script asset: {script_path}")

    body = script_path.read_text(encoding="utf-8")
    lines = body.splitlines()
    # Strip shebang so env assignments appear cleanly before executable statements.
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    header = [f"{k}={shlex.quote(v)}" for k, v in env.items()]
    return "\n".join(header + [""] + lines) + "\n"


def build_probe_script(extra_dir: str = DEFAULT_EXTRA_DIR) -> str:
    """Render ``probe.sh`` with validated device paths."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    return render_script(
        "probe",
        {
            "EXTRA_DIR": clean_extra,
            "BT_APPS": BT_APPS_PATH,
            "DROPBEAR_INIT": DROPBEAR_INIT_PATH,
            "DBFILES_XML": DBFILES_XML_PATH,
            "BT_DAEMON_ANCHOR_REGEX": BT_DAEMON_ANCHOR_REGEX,
            "STACK_OPEN_LINK": STACK_OPEN_LINK,
            "HOOK_MARKER": HOOK_MARKER,
            "LIB_DIR": f"{clean_extra}/{USBKEY_LIB_REL}",
        },
    )


def build_diagnose_script(extra_dir: str = DEFAULT_EXTRA_DIR) -> str:
    """Render ``diagnose.sh`` with validated device paths."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    usbkey_dir = f"{clean_extra}/{USBKEY_DIR_REL}"
    return render_script(
        "diagnose",
        {
            "EXTRA_DIR": clean_extra,
            "USBKEY_DIR": usbkey_dir,
            "LIB_DIR": f"{clean_extra}/{USBKEY_LIB_REL}",
            "DBFILES_XML": DBFILES_XML_PATH,
            "STACK_OPEN_LINK": STACK_OPEN_LINK,
            "DROPBEAR_DEFAULT": DROPBEAR_DEFAULT_PATH,
            "BT_APPS": BT_APPS_PATH,
        },
    )


def build_setup_ssh_script(
    pubkey: str,
    extra_dir: str = DEFAULT_EXTRA_DIR,
    append_key: bool = False,
) -> str:
    """Render ``setup_ssh.sh`` with validated SSH key and device paths."""
    clean_key = validate_ssh_pubkey(pubkey)
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    return render_script(
        "setup_ssh",
        {
            "SSH_PUBKEY": clean_key,
            "APPEND_KEY": "1" if append_key else "0",
            "EXTRA_DIR": clean_extra,
            "DROPBEAR_PERSIST_REL": DROPBEAR_PERSIST_REL,
            "BT_APPS": BT_APPS_PATH,
            "DROPBEAR_DEFAULT": DROPBEAR_DEFAULT_PATH,
            "HOOK_MARKER": HOOK_MARKER,
            "DROPBEAR_PIDFILE": DROPBEAR_PIDFILE_PATH,
            "DROPBEAR_INIT": DROPBEAR_INIT_PATH,
            "BT_DAEMON_ANCHOR_REGEX": BT_DAEMON_ANCHOR_REGEX,
        },
    )


def build_cleanup_payload_script(
    extra_dir: str = DEFAULT_EXTRA_DIR,
    *,
    dry_run: bool = False,
    stop_diag_daemon: bool = True,
) -> str:
    """Render ``cleanup.sh`` with validated device paths."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    return render_script(
        "cleanup",
        {
            "LIB_DIR": f"{clean_extra}/{USBKEY_LIB_REL}",
            "DRY_RUN": "1" if dry_run else "0",
            "STOP_DIAG_DAEMON": "1" if stop_diag_daemon else "0",
            "DIAG_PIDFILE": DIAG_PIDFILE_PATH,
        },
    )


# =============================================================================
# SSH Key Validation & Generation
# =============================================================================


def validate_ssh_pubkey(pubkey: str) -> str:
    """Validate and normalize a single OpenSSH public key line."""
    line = pubkey.strip()
    if not line or "\n" in line or "\r" in line:
        raise UsageError("SSH public key must be a single non-empty line.")
    match = SSH_PUBKEY_RE.match(line)
    if not match:
        raise UsageError(
            "Invalid SSH public key format. Expected e.g. 'ssh-ed25519 AAAA... comment'."
        )
    key_b64 = match.group(2)
    try:
        raw = base64.b64decode(key_b64, validate=True)
    except Exception as exc:
        raise UsageError(f"Invalid base64 payload in SSH public key: {exc}") from exc
    if len(raw) < 16:
        raise UsageError("SSH public key payload is unexpectedly short.")
    return line


def pubkey_sha256_fingerprint(pubkey: str) -> str:
    """Compute OpenSSH-style SHA256 fingerprint for a validated public key."""
    clean = validate_ssh_pubkey(pubkey)
    b64_part = clean.split()[1]
    raw = base64.b64decode(b64_part)
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
    return f"SHA256:{digest}"


def generate_ssh_keypair(
    private_key_path: Path,
    *,
    dry_run: bool = False,
    runner: CommandRunner | None = None,
    which: WhichFn | None = None,
) -> tuple[Path, str]:
    """Generate a new Ed25519 keypair via host ``ssh-keygen`` (idempotent if exists)."""
    pub_path = Path(f"{private_key_path}.pub")
    if private_key_path.exists() and pub_path.exists():
        return private_key_path, validate_ssh_pubkey(pub_path.read_text(encoding="utf-8"))
    if private_key_path.exists() and not pub_path.exists():
        raise UsageError(
            f"Private key {private_key_path} exists without matching {pub_path}; "
            "refusing to overwrite."
        )

    if dry_run:
        placeholder = (
            "ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
            "c100x-dry-run"
        )
        return private_key_path, placeholder

    which_fn = which or shutil.which
    run_fn = runner or subprocess.run
    keygen = which_fn("ssh-keygen")
    if not keygen:
        require_dependencies("keygen", which=which_fn)
        raise DeviceOperationError("ssh-keygen not found in PATH")

    if not private_key_path.parent.exists():
        private_key_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(private_key_path.parent, 0o700)

    try:
        proc = run_fn(
            [
                keygen,
                "-t",
                "ed25519",
                "-f",
                str(private_key_path),
                "-N",
                "",
                "-C",
                "c100x-root",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DeviceOperationError("ssh-keygen timed out after 30s") from exc
    except OSError as exc:
        raise DeviceOperationError(f"Failed to invoke ssh-keygen: {exc}") from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise DeviceOperationError(f"ssh-keygen failed: {detail}")
    return private_key_path, validate_ssh_pubkey(pub_path.read_text(encoding="utf-8"))


# =============================================================================
# Parsers & Remote Operations
# =============================================================================


def _extract_block(text: str, begin_marker: str, end_marker: str) -> list[str] | None:
    """Extract non-empty lines between markers, or ``None`` if markers are missing."""
    out: list[str] = []
    saw_begin = False
    saw_end = False
    inside = False
    for line in text.splitlines():
        if line == begin_marker:
            saw_begin = True
            inside = True
            continue
        if line == end_marker:
            if inside:
                saw_end = True
                inside = False
            continue
        if inside:
            s = line.strip()
            if s:
                out.append(s)
    if not (saw_begin and saw_end):
        return None
    return out


def parse_probe_output(
    stdout: str, *, extra_dir: str = DEFAULT_EXTRA_DIR
) -> FirmwareCheck:
    """Parse key-value output from ``probe.sh`` into ``FirmwareCheck``."""
    kv: dict[str, str] = {}
    in_xml = False
    in_lib = False
    xml_lines: list[str] = []

    for line in stdout.splitlines():
        if line == "XML_CONTENT_BEGIN":
            in_xml = True
            continue
        if line == "XML_CONTENT_END":
            in_xml = False
            continue
        if line == "LIB_BEGIN":
            in_lib = True
            continue
        if line == "LIB_END":
            in_lib = False
            continue
        if in_xml:
            xml_lines.append(line)
            continue
        if in_lib:
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    xml_text = "\n".join(xml_lines)
    lic_text = kv.get("LICENSE_VER", "")

    detected_version: str | None = None
    source = "none"
    m_xml = FW_VERSION_RE.search(xml_text)
    if m_xml:
        detected_version = m_xml.group(1)
        source = DBFILES_XML_PATH
    else:
        m_lic = FW_VERSION_RE.search(lic_text)
        if m_lic:
            detected_version = m_lic.group(1)
            source = ".license_ver"

    normalized_version = (
        normalize_fw_version(detected_version) if detected_version else None
    )
    verified = normalized_version in VERIFIED_FIRMWARE_VERSIONS
    root_uid = int(kv["UID"]) if kv.get("UID", "").isdigit() else None
    extra_mounted = kv.get("EXTRA_MOUNTED") == "1"
    bt_apps_exists = kv.get("BT_APPS_EXISTS") == "1"
    anchor_present = kv.get("ANCHOR_PRESENT") == "1"
    dropbear_init_exec = kv.get("DROPBEAR_INIT_EXEC") == "1"
    dropbearkey_ok = kv.get("DROPBEARKEY_OK") == "1"
    root_shell_ok = kv.get("ROOT_SHELL_OK") == "1"
    bt_apps_interp = kv.get("BT_APPS_INTERP") or "/bin/sh"

    warnings: list[str] = []
    errors: list[str] = []

    if detected_version is None:
        warnings.append(
            "Could not detect firmware version from dbfiles_ws.xml or .license_ver."
        )
    elif not verified:
        warnings.append(
            f"Firmware version {detected_version} (normalized: {normalized_version}) "
            f"is not in the verified set ({', '.join(VERIFIED_FIRMWARE_VERSIONS)})."
        )

    if root_uid != 0:
        errors.append(f"Expected uid=0 (root), got uid={root_uid}.")
    if not extra_mounted:
        errors.append(f"Persistent partition {extra_dir} is not mounted.")
    if not bt_apps_exists:
        errors.append(f"Missing init script {BT_APPS_PATH}.")
    elif not anchor_present:
        errors.append(
            f"Anchor 'bin/bt_daemon &' not found in {BT_APPS_PATH} "
            "(firmware boot script layout may have changed)."
        )
    if not dropbear_init_exec:
        errors.append(f"{DROPBEAR_INIT_PATH} is missing or not executable.")
    if not dropbearkey_ok:
        errors.append("'dropbearkey' command not found on device.")
    if not root_shell_ok:
        errors.append("Root login shell is not listed in /etc/shells (Dropbear would reject login).")

    return FirmwareCheck(
        detected_version=detected_version,
        verified=verified,
        source=source,
        root_uid=root_uid,
        extra_mounted=extra_mounted,
        bt_apps_exists=bt_apps_exists,
        anchor_present=anchor_present,
        dropbear_init_executable=dropbear_init_exec,
        dropbearkey_available=dropbearkey_ok,
        root_shell_allowed=root_shell_ok,
        bt_apps_interp=bt_apps_interp,
        warnings=warnings,
        errors=errors,
    )


def probe_firmware(
    transport: BaseTransport, extra_dir: str = DEFAULT_EXTRA_DIR
) -> FirmwareCheck:
    """Run the read-only firmware & structural compatibility probe."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    res = transport.run(build_probe_script(extra_dir=clean_extra))
    if not res.ok:
        raise TransportError(
            f"Compatibility probe failed (exit {res.returncode}): {res.combined.strip()}"
        )
    return parse_probe_output(res.stdout, extra_dir=clean_extra)


def diagnose_device(
    transport: BaseTransport,
    host: str,
    extra_dir: str = DEFAULT_EXTRA_DIR,
) -> DiagnosticReport:
    """Run read-only firmware probe + full diagnostic snapshot on the device."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    fw = probe_firmware(transport, extra_dir=clean_extra)
    res = transport.run(build_diagnose_script(extra_dir=clean_extra))
    if not res.ok:
        raise TransportError(
            f"Diagnostic script returned exit {res.returncode}: {res.combined.strip()}"
        )

    sections: dict[str, str] = {}
    current_name: str | None = None
    current_lines: list[str] = []
    stack_target: str | None = None
    dropbear_running = False
    lib_files: list[str] = []
    in_lib_names = False

    for line in res.stdout.splitlines():
        if line.startswith("===SECTION:") and line.endswith("==="):
            if current_name is not None:
                sections[current_name] = "\n".join(current_lines).strip()
            current_name = line[len("===SECTION:") : -3]
            current_lines = []
            continue
        if line == "USBKEY_LIB_NAMES_BEGIN":
            in_lib_names = True
            continue
        if line == "USBKEY_LIB_NAMES_END":
            in_lib_names = False
            continue
        if in_lib_names:
            stripped = line.strip()
            if stripped:
                lib_files.append(stripped)
            continue
        if line.startswith("STACK_OPEN_TARGET="):
            val = line.split("=", 1)[1].strip()
            stack_target = val or None
        elif line == "DROPBEAR_RUNNING=1":
            dropbear_running = True
        elif line == "DROPBEAR_RUNNING=0":
            dropbear_running = False
        current_lines.append(line)

    if current_name is not None:
        sections[current_name] = "\n".join(current_lines).strip()

    reduced_ops = ("reduced" in stack_target.lower()) if stack_target is not None else None
    return DiagnosticReport(
        host=host,
        transport=transport.name,
        firmware=fw,
        reduced_ops=reduced_ops,
        stack_open_target=stack_target,
        usbkey_lib_files=lib_files,
        dropbear_running=dropbear_running,
        sections=sections,
    )


def setup_persistent_ssh(
    transport: BaseTransport | None,
    host: str,
    pubkey: str,
    *,
    extra_dir: str = DEFAULT_EXTRA_DIR,
    allow_unverified: bool = False,
    append_key: bool = False,
    dry_run: bool = False,
    offline: bool = False,
) -> SetupResult:
    """Configure persistent key-only Dropbear SSH on the device (idempotent)."""
    clean_key = validate_ssh_pubkey(pubkey)
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    fp = pubkey_sha256_fingerprint(clean_key)
    script = build_setup_ssh_script(
        pubkey=clean_key, extra_dir=clean_extra, append_key=append_key
    )

    if offline:
        if not dry_run:
            raise UsageError("--offline requires --dry-run")
        return SetupResult(
            host=host,
            transport="offline",
            dry_run=True,
            offline=True,
            firmware=None,
            pubkey_fingerprint=fp,
            rsa_host_key="(offline)",
            ed25519_host_key="(offline)",
            dropbear_running=False,
            listening_port_22=False,
            wlan_ip=None,
            raw_output=script,
            extra_dir=clean_extra,
            append_key=append_key,
        )

    if transport is None:
        raise UsageError("A live transport is required when offline=False")

    fw = probe_firmware(transport, extra_dir=clean_extra)
    if not fw.structural_ok:
        raise FirmwareCompatibilityError(
            "Device failed mandatory structural preconditions:\n  - "
            + "\n  - ".join(fw.errors),
            check=fw,
        )
    if not fw.verified and not allow_unverified:
        ver_label = fw.detected_version or "unknown"
        raise FirmwareCompatibilityError(
            f"Unverified firmware detected ({ver_label}). Verified versions: "
            f"{', '.join(VERIFIED_FIRMWARE_VERSIONS)}. Structural checks passed; "
            "re-run with --allow-unverified to proceed explicitly.",
            check=fw,
        )

    if dry_run:
        return SetupResult(
            host=host,
            transport=transport.name,
            dry_run=True,
            offline=False,
            firmware=fw,
            pubkey_fingerprint=fp,
            rsa_host_key="(dry-run)",
            ed25519_host_key="(dry-run)",
            dropbear_running=False,
            listening_port_22=False,
            wlan_ip=None,
            raw_output=script,
            extra_dir=clean_extra,
            append_key=append_key,
        )

    res = transport.run(script, timeout=60.0)
    if not res.ok:
        raise DeviceOperationError(
            f"setup-ssh failed on device (exit {res.returncode}):\n{res.combined.strip()}"
        )

    kv: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if line.startswith("RESULT_") and "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v.strip()

    return SetupResult(
        host=host,
        transport=transport.name,
        dry_run=False,
        offline=False,
        firmware=fw,
        pubkey_fingerprint=fp,
        rsa_host_key=kv.get("RESULT_RSA_FP", ""),
        ed25519_host_key=kv.get("RESULT_ED25519_FP", ""),
        dropbear_running=kv.get("RESULT_DROPBEAR_RUNNING") == "1",
        listening_port_22=kv.get("RESULT_LISTENING_22") == "1",
        wlan_ip=kv.get("RESULT_WLAN_IP") or None,
        raw_output=res.stdout,
        extra_dir=clean_extra,
        append_key=append_key,
        ed25519_pubkey=kv.get("RESULT_ED25519_PUB", ""),
        rsa_pubkey=kv.get("RESULT_RSA_PUB", ""),
    )


def verify_ssh_access(
    hosts: list[str],
    *,
    ssh_port: int = DEFAULT_SSH_PORT,
    ssh_user: str = DEFAULT_SSH_USER,
    identity_file: str | Path | None = None,
    connect_timeout: float = 10.0,
    known_hosts_file: str | Path | None = None,
    strict_host_key_checking: str = "accept-new",
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> list[VerifyTargetResult]:
    """Verify key-only SSH login (BatchMode=yes) on one or more host IPs."""
    require_dependencies("verify", which=which)
    results: list[VerifyTargetResult] = []
    check_script = (
        "printf 'UID=%s\\n' \"$(id -u)\"\n"
        "printf 'ID=%s\\n' \"$(id)\"\n"
        f"printf 'STACK=%s\\n' \"$(readlink {shlex.quote(STACK_OPEN_LINK)} 2>/dev/null || true)\"\n"
    )
    for target_host in hosts:
        ssh = SshTransport(
            host=target_host,
            port=ssh_port,
            user=ssh_user,
            identity_file=identity_file,
            connect_timeout=connect_timeout,
            strict_host_key_checking=strict_host_key_checking,
            known_hosts_file=known_hosts_file,
            runner=runner,
            which=which,
        )
        try:
            res = ssh.run(check_script, timeout=connect_timeout + 10.0)
        except TransportError as exc:
            results.append(
                VerifyTargetResult(
                    host=target_host,
                    ok=False,
                    uid_zero=False,
                    id_output="",
                    stack_open_target=None,
                    reduced_ops=None,
                    error=str(exc),
                )
            )
            continue

        uid_str = ""
        id_out = ""
        stack_target: str | None = None
        for line in res.stdout.splitlines():
            if line.startswith("UID="):
                uid_str = line[4:].strip()
            elif line.startswith("ID="):
                id_out = line[3:].strip()
            elif line.startswith("STACK="):
                val = line[6:].strip()
                stack_target = val or None

        uid_zero = uid_str == "0" or "uid=0(" in id_out
        reduced = ("reduced" in stack_target.lower()) if stack_target else None
        ok = res.ok and (uid_zero if ssh_user == "root" else True)
        results.append(
            VerifyTargetResult(
                host=target_host,
                ok=ok,
                uid_zero=uid_zero,
                id_output=id_out,
                stack_open_target=stack_target,
                reduced_ops=reduced,
                error="" if ok else (res.stderr.strip() or f"Unexpected id: {id_out!r}"),
            )
        )
    return results


VerifyFn = Callable[..., list[VerifyTargetResult]]


def cleanup_payload(
    transport: BaseTransport | None,
    host: str,
    *,
    extra_dir: str = DEFAULT_EXTRA_DIR,
    ssh_port: int = DEFAULT_SSH_PORT,
    ssh_user: str = DEFAULT_SSH_USER,
    identity_file: str | Path | None = None,
    known_hosts_file: str | Path | None = None,
    strict_host_key_checking: str = "accept-new",
    skip_ssh_verify: bool = False,
    dry_run: bool = False,
    offline: bool = False,
    verify_fn: VerifyFn = verify_ssh_access,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> CleanupResult:
    """Remove temporary diagnostic payload from ``usbkey_dir/lib`` after SSH verification."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    lib_dir = f"{clean_extra}/{USBKEY_LIB_REL}"
    script = build_cleanup_payload_script(extra_dir=clean_extra, dry_run=dry_run)

    if offline:
        if not dry_run:
            raise UsageError("--offline requires --dry-run")
        return CleanupResult(
            host=host,
            transport="offline",
            dry_run=True,
            offline=True,
            ssh_verified=False,
            removed_before=[],
            remaining_after=[],
            ok=True,
            target_dir=lib_dir,
            script=script,
        )

    if transport is None:
        raise UsageError("A live transport is required when offline=False")

    ssh_verified = False
    if not skip_ssh_verify:
        checks = verify_fn(
            hosts=[host],
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            identity_file=identity_file,
            known_hosts_file=known_hosts_file,
            strict_host_key_checking=strict_host_key_checking,
            runner=runner,
            which=which,
        )
        if not checks or not checks[0].ok:
            reason = checks[0].error if checks else "unknown error"
            raise VerificationError(
                f"Refusing to remove payload from {lib_dir} because "
                f"SSH verification to {ssh_user}@{host}:{ssh_port} failed ({reason}). "
                "Fix SSH access first or pass --skip-ssh-verify to override."
            )
        ssh_verified = True

    res = transport.run(script)
    if not res.ok:
        raise DeviceOperationError(
            f"Payload cleanup failed (exit {res.returncode}): {res.combined.strip()}"
        )

    before = _extract_block(res.stdout, "BEFORE_BEGIN", "BEFORE_END")
    after = _extract_block(res.stdout, "AFTER_BEGIN", "AFTER_END")
    if before is None or after is None:
        raise TransportError(
            "Cleanup script output was truncated (missing BEFORE/AFTER markers)"
        )

    if not dry_run and after:
        raise VerificationError(
            f"{lib_dir} is not empty after cleanup! Remaining entries: {', '.join(after)}"
        )

    return CleanupResult(
        host=host,
        transport=transport.name,
        dry_run=dry_run,
        offline=False,
        ssh_verified=ssh_verified,
        removed_before=before,
        remaining_after=after,
        ok=True,
        target_dir=lib_dir,
    )


def _pinned_known_hosts_entries(hosts: list[str], ssh_port: int, setup_res: SetupResult) -> list[str]:
    pubkeys = [k for k in (setup_res.ed25519_pubkey, setup_res.rsa_pubkey) if k.startswith("ssh-")]
    if not pubkeys:
        return []
    entries: list[str] = []
    for h in hosts:
        host_token = f"[{h}]:{ssh_port}" if ssh_port != 22 else h
        for pk in pubkeys:
            entries.append(f"{host_token} {pk}")
    return entries


def provision_device(
    transport: BaseTransport | None,
    host: str,
    pubkey: str,
    *,
    extra_dir: str = DEFAULT_EXTRA_DIR,
    ssh_port: int = DEFAULT_SSH_PORT,
    ssh_user: str = DEFAULT_SSH_USER,
    wifi_host: str | None = None,
    identity_file: str | Path | None = None,
    connect_timeout: float = 10.0,
    known_hosts_file: str | Path | None = None,
    strict_host_key_checking: str = "accept-new",
    allow_unverified: bool = False,
    append_key: bool = False,
    dry_run: bool = False,
    offline: bool = False,
    verify_fn: VerifyFn = verify_ssh_access,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> ProvisionResult:
    """Guided post-power-cycle workflow: setup-ssh -> verify -> cleanup."""
    clean_key = validate_ssh_pubkey(pubkey)
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    fp = pubkey_sha256_fingerprint(clean_key)

    if offline:
        if not dry_run:
            raise UsageError("--offline requires --dry-run")
        steps = [
            f"1. Probe firmware & structural invariants on {host}",
            "2. Configure persistent Dropbear RSA+Ed25519 keys, StrictModes, key-only auth, and boot hook",
            f"3. Verify key-only SSH login to {ssh_user}@{host}:{ssh_port}",
            f"4. Remove temporary payload from {clean_extra}/{USBKEY_LIB_REL} (only if step 3 passes)",
        ]
        return ProvisionResult(
            ok=True,
            dry_run=True,
            offline=True,
            host=host,
            pubkey_fingerprint=fp,
            steps=steps,
        )

    setup_res = setup_persistent_ssh(
        transport=transport,
        host=host,
        pubkey=clean_key,
        extra_dir=clean_extra,
        allow_unverified=allow_unverified,
        append_key=append_key,
        dry_run=dry_run,
        offline=False,
    )
    if dry_run:
        return ProvisionResult(
            ok=True,
            dry_run=True,
            offline=False,
            host=host,
            pubkey_fingerprint=fp,
            steps=["verify", "cleanup"],
            setup=setup_res,
        )

    verify_hosts = [host]
    if wifi_host and wifi_host not in verify_hosts:
        verify_hosts.append(wifi_host)

    # Pin the exact host keys emitted by setup_ssh.sh when user did not pass a custom known_hosts.
    pinned_lines = (
        _pinned_known_hosts_entries(verify_hosts, ssh_port, setup_res)
        if known_hosts_file is None
        else []
    )
    if pinned_lines:
        with tempfile.TemporaryDirectory(prefix="c100x-kh-") as kh_dir:
            kh_path = Path(kh_dir) / "known_hosts"
            kh_path.write_text("\n".join(pinned_lines) + "\n", encoding="utf-8")
            os.chmod(kh_path, 0o600)
            verify_results = verify_fn(
                hosts=verify_hosts,
                ssh_port=ssh_port,
                ssh_user=ssh_user,
                identity_file=identity_file,
                connect_timeout=connect_timeout,
                known_hosts_file=kh_path,
                strict_host_key_checking="yes",
                runner=runner,
                which=which,
            )
    else:
        verify_results = verify_fn(
            hosts=verify_hosts,
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            identity_file=identity_file,
            connect_timeout=connect_timeout,
            known_hosts_file=known_hosts_file,
            strict_host_key_checking=strict_host_key_checking,
            runner=runner,
            which=which,
        )

    if not verify_results or not verify_results[0].ok:
        reason = verify_results[0].error if verify_results else "unknown error"
        raise VerificationError(
            f"SSH verification failed on primary host {host}: {reason}. "
            "Payload in usbkey_dir/lib was intentionally preserved so diagnostic access stays open."
        )

    cleanup_res = cleanup_payload(
        transport=transport,
        host=host,
        extra_dir=clean_extra,
        ssh_port=ssh_port,
        ssh_user=ssh_user,
        identity_file=identity_file,
        known_hosts_file=known_hosts_file,
        skip_ssh_verify=True,  # already verified immediately above
        dry_run=False,
        verify_fn=verify_fn,
        runner=runner,
        which=which,
    )

    return ProvisionResult(
        ok=True,
        dry_run=False,
        offline=False,
        host=host,
        pubkey_fingerprint=fp,
        setup=setup_res,
        verify=verify_results,
        cleanup=cleanup_res,
    )


def get_device_status(
    host: str,
    *,
    diag_port: int = DEFAULT_DIAG_PORT,
    ssh_port: int = DEFAULT_SSH_PORT,
    ssh_user: str = DEFAULT_SSH_USER,
    identity_file: str | Path | None = None,
    known_hosts_file: str | Path | None = None,
    strict_host_key_checking: str = "accept-new",
    extra_dir: str = DEFAULT_EXTRA_DIR,
    connect_timeout: float = 5.0,
    transport_mode: str = "auto",
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> DeviceStatus:
    """Collect a quick non-destructive reachability and mode summary in one probe round-trip."""
    clean_extra = validate_device_path(extra_dir, "extra_dir")
    diag = DiagShellTransport(host=host, port=diag_port, connect_timeout=connect_timeout)
    ssh = SshTransport(
        host=host,
        port=ssh_port,
        user=ssh_user,
        identity_file=identity_file,
        connect_timeout=connect_timeout,
        strict_host_key_checking=strict_host_key_checking,
        known_hosts_file=known_hosts_file,
        runner=runner,
        which=which,
    )

    diag_up = diag.check_reachable(timeout=min(3.0, connect_timeout))
    ssh_port_up = ssh.check_reachable(timeout=min(3.0, connect_timeout))

    transport: BaseTransport | None = None
    ssh_auth_ok = False
    if transport_mode in ("auto", "ssh") and ssh_port_up and which("ssh"):
        try:
            r = ssh.run("id -u", timeout=min(8.0, connect_timeout + 3.0))
            if r.ok and (ssh_user != "root" or r.stdout.strip() == "0"):
                ssh_auth_ok = True
                transport = ssh
        except TransportError as exc:
            if is_host_key_mismatch(str(exc)):
                raise
    if transport is None and transport_mode in ("auto", "diag") and diag_up:
        transport = diag

    if transport is None:
        return DeviceStatus(
            host=host,
            diag_reachable=diag_up,
            ssh_reachable=ssh_auth_ok,
            transport_used=None,
            firmware_version=None,
            firmware_verified=False,
            reduced_ops=None,
            stack_open_target=None,
            dropbear_running=None,
            usbkey_lib_empty=None,
        )

    # probe.sh emits both firmware preconditions AND live status fields in 1 round-trip.
    res = transport.run(build_probe_script(extra_dir=clean_extra))
    if not res.ok:
        raise TransportError(
            f"Status probe failed (exit {res.returncode}): {res.combined.strip()}"
        )

    fw = parse_probe_output(res.stdout, extra_dir=clean_extra)
    stack_target: str | None = None
    dropbear_running = False
    hook_installed = False
    for line in res.stdout.splitlines():
        if line.startswith("STACK="):
            val = line[6:].strip()
            stack_target = val or None
        elif line == "DROPBEAR=1":
            dropbear_running = True
        elif line == "HOOK=1":
            hook_installed = True

    lib_files = _extract_block(res.stdout, "LIB_BEGIN", "LIB_END")
    if lib_files is None:
        raise TransportError("Status probe output was truncated (missing LIB markers)")

    reduced = ("reduced" in stack_target.lower()) if stack_target else None
    return DeviceStatus(
        host=host,
        diag_reachable=diag_up,
        ssh_reachable=ssh_auth_ok,
        transport_used=transport.name,
        firmware_version=fw.detected_version,
        firmware_verified=fw.verified,
        reduced_ops=reduced,
        stack_open_target=stack_target,
        dropbear_running=dropbear_running,
        usbkey_lib_empty=(len(lib_files) == 0),
        usbkey_lib_files=lib_files,
        hook_installed=hook_installed,
    )
