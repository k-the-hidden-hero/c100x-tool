# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""External host tool registry and dependency checks (OS-aware, zero third-party deps)."""

from __future__ import annotations

import platform
import shutil
from dataclasses import dataclass, field
from typing import Any, Callable

from c100x.config import C100xError, EXIT_MISSING_DEPS, JsonModel, UsageError

WhichFn = Callable[[str], str | None]

VALID_SCOPES: tuple[str, ...] = (
    "all",
    "build",
    "build-payload",
    "deploy",
    "diagnose",
    "setup-ssh",
    "verify",
    "verify-ssh",
    "cleanup",
    "cleanup-payload",
    "provision",
    "status",
    "keygen",
)

# Concise package-manager install hints (only OS-relevant package managers listed).
TOOL_HINTS: dict[str, dict[str, str]] = {
    "aarch64-linux-gnu-gcc": {
        "apt": "sudo apt-get install gcc-aarch64-linux-gnu libc6-dev-arm64-cross",
        "brew": "brew install aarch64-elf-gcc  # or use Docker/Podman",
        "pacman": "sudo pacman -S aarch64-linux-gnu-gcc",
    },
    "patchelf": {
        "apt": "sudo apt-get install patchelf",
        "brew": "brew install patchelf",
        "pacman": "sudo pacman -S patchelf",
    },
    "docker": {
        "apt": "sudo apt-get install docker.io",
        "brew": "brew install --cask docker  # or: brew install colima docker",
        "pacman": "sudo pacman -S docker",
    },
    "podman": {
        "apt": "sudo apt-get install podman",
        "brew": "brew install podman",
        "pacman": "sudo pacman -S podman",
    },
    "lsblk": {"apt": "sudo apt-get install util-linux", "pacman": "sudo pacman -S util-linux"},
    "mount": {"apt": "sudo apt-get install mount", "pacman": "sudo pacman -S util-linux"},
    "umount": {"apt": "sudo apt-get install mount", "pacman": "sudo pacman -S util-linux"},
    "fsck.vfat": {"apt": "sudo apt-get install dosfstools", "pacman": "sudo pacman -S dosfstools"},
    "blockdev": {"apt": "sudo apt-get install util-linux", "pacman": "sudo pacman -S util-linux"},
    "eject": {"apt": "sudo apt-get install eject", "pacman": "sudo pacman -S util-linux"},
    "dd": {"apt": "sudo apt-get install coreutils", "pacman": "sudo pacman -S coreutils"},
    "sync": {"apt": "sudo apt-get install coreutils", "pacman": "sudo pacman -S coreutils"},
    "diskutil": {"brew": "Built into macOS (/usr/sbin/diskutil)"},
    "fsck_msdos": {"brew": "Built into macOS (/sbin/fsck_msdos)"},
    "ssh": {
        "apt": "sudo apt-get install openssh-client",
        "brew": "Built into macOS (or: brew install openssh)",
        "pacman": "sudo pacman -S openssh",
    },
    "ssh-keygen": {
        "apt": "sudo apt-get install openssh-client",
        "brew": "Built into macOS (or: brew install openssh)",
        "pacman": "sudo pacman -S openssh",
    },
}


@dataclass
class DependencyCheckItem(JsonModel):
    """Status of one logical dependency requirement (single tool or alternative group)."""

    name: str
    required: bool
    satisfied: bool
    found: dict[str, str] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    note: str = ""
    install_hints: dict[str, dict[str, str]] = field(default_factory=dict)


@dataclass
class DependencyReport(JsonModel):
    """Aggregated dependency check results for a subcommand or full environment."""

    scope: str
    platform: str
    items: list[DependencyCheckItem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(item.satisfied for item in self.items if item.required)

    @property
    def missing_required(self) -> list[DependencyCheckItem]:
        return [item for item in self.items if item.required and not item.satisfied]

    def _json_extra(self) -> dict[str, Any]:
        return {"ok": self.ok}


class DependencyError(C100xError):
    """Raised when one or more required external host dependencies are missing."""

    exit_code = EXIT_MISSING_DEPS

    def __init__(self, report: DependencyReport, message: str | None = None) -> None:
        self.report = report
        super().__init__(message or format_dependency_report(report))

    def extra_json(self) -> dict[str, Any]:
        return {"dependencies": self.report.to_dict()}


def _os_hints(tool: str, sys_name: str) -> dict[str, str]:
    hints = TOOL_HINTS.get(tool, {})
    if sys_name == "darwin":
        return {k: v for k, v in hints.items() if k == "brew"} or hints
    if sys_name == "linux":
        return {k: v for k, v in hints.items() if k in ("apt", "pacman")} or hints
    return dict(hints)


def _check_tool(
    tool: str,
    *,
    required: bool,
    sys_name: str,
    which: WhichFn,
    note: str = "",
) -> DependencyCheckItem:
    path = which(tool)
    return DependencyCheckItem(
        name=tool,
        required=required,
        satisfied=path is not None,
        found={tool: path} if path else {},
        missing=[] if path else [tool],
        note=note,
        install_hints={} if path else {tool: _os_hints(tool, sys_name)},
    )


def _check_build_toolchain(
    builder: str,
    *,
    sys_name: str,
    which: WhichFn,
) -> DependencyCheckItem:
    gcc = which("aarch64-linux-gnu-gcc")
    patchelf = which("patchelf")
    docker = which("docker")
    podman = which("podman")

    if builder == "cross":
        found = {k: v for k, v in (("aarch64-linux-gnu-gcc", gcc), ("patchelf", patchelf)) if v}
        missing = [t for t in ("aarch64-linux-gnu-gcc", "patchelf") if t not in found]
        return DependencyCheckItem(
            name="build-toolchain (cross)",
            required=True,
            satisfied=not missing,
            found=found,
            missing=missing,
            note="Native cross-compiler + patchelf",
            install_hints={t: _os_hints(t, sys_name) for t in missing},
        )

    if builder in ("docker", "podman"):
        path = docker if builder == "docker" else podman
        return DependencyCheckItem(
            name=f"build-toolchain ({builder})",
            required=True,
            satisfied=path is not None,
            found={builder: path} if path else {},
            missing=[] if path else [builder],
            note=f"Containerized AArch64 build via {builder}",
            install_hints={} if path else {builder: _os_hints(builder, sys_name)},
        )

    # auto prefers a container build (pinned, device-compatible glibc) over the host
    # cross-compiler, whose glibc on a rolling-release distro can be too new for the
    # device. Order: docker -> podman -> native cross. Mirrors payload.detect_builder.
    if docker:
        return DependencyCheckItem(
            name="build-toolchain",
            required=True,
            satisfied=True,
            found={"docker": docker},
            note="Using Docker container build (pinned glibc)",
        )
    if podman:
        return DependencyCheckItem(
            name="build-toolchain",
            required=True,
            satisfied=True,
            found={"podman": podman},
            note="Using Podman container build (pinned glibc)",
        )
    if gcc and patchelf:
        return DependencyCheckItem(
            name="build-toolchain",
            required=True,
            satisfied=True,
            found={"aarch64-linux-gnu-gcc": gcc, "patchelf": patchelf},
            note="Using native aarch64 cross-compiler + patchelf",
        )

    missing = ["docker", "podman", "aarch64-linux-gnu-gcc", "patchelf"]
    return DependencyCheckItem(
        name="build-toolchain",
        required=True,
        satisfied=False,
        missing=missing,
        note="Install EITHER docker/podman OR (aarch64-linux-gnu-gcc + patchelf)",
        install_hints={t: _os_hints(t, sys_name) for t in missing},
    )


def check_dependencies(
    scope: str = "all",
    *,
    platform_name: str | None = None,
    builder: str = "auto",
    backup_only: bool = False,
    explicit_device: str | None = None,
    transport_mode: str = "auto",
    needs_keygen: bool = True,
    which: WhichFn | None = None,
) -> DependencyReport:
    """Check external host dependencies for a subcommand or full environment."""
    if scope not in VALID_SCOPES:
        raise UsageError(f"Unknown dependency check scope: {scope!r}")

    which_fn = which or shutil.which
    sys_name = (platform_name or platform.system()).lower()
    items: list[DependencyCheckItem] = []

    if scope in ("all", "build", "build-payload"):
        items.append(_check_build_toolchain(builder, sys_name=sys_name, which=which_fn))

    if scope in ("all", "deploy"):
        if sys_name == "darwin":
            tools: list[tuple[str, bool]] = [("dd", True)]
            if not explicit_device or not backup_only:
                tools.append(("diskutil", True))
            if not backup_only:
                tools.extend([("sync", True), ("fsck_msdos", True)])
            for tool, req in tools:
                items.append(_check_tool(tool, required=req, sys_name=sys_name, which=which_fn))
        elif sys_name == "linux":
            tools = [("dd", True)]
            if not explicit_device:
                tools.append(("lsblk", True))
            if not backup_only:
                tools.extend(
                    [
                        ("mount", True),
                        ("umount", True),
                        ("sync", True),
                        ("fsck.vfat", True),
                        # Optional in _deploy_linux: checked & warned if absent.
                        ("blockdev", False),
                        ("eject", False),
                    ]
                )
            for tool, req in tools:
                items.append(_check_tool(tool, required=req, sys_name=sys_name, which=which_fn))
        else:
            items.append(
                DependencyCheckItem(
                    name="usb-host-os",
                    required=True,
                    satisfied=False,
                    missing=[sys_name],
                    note=f"Unsupported host OS {sys_name!r} for USB deploy (Linux or macOS required)",
                )
            )

    ssh_scopes = (
        "all",
        "verify",
        "verify-ssh",
        "cleanup",
        "cleanup-payload",
        "provision",
        "status",
    )
    need_ssh = scope in ssh_scopes or (
        scope in ("diagnose", "setup-ssh") and transport_mode == "ssh"
    )
    if need_ssh:
        items.append(
            _check_tool(
                "ssh",
                required=(scope != "status"),
                sys_name=sys_name,
                which=which_fn,
            )
        )

    if scope in ("all", "keygen") or (scope in ("setup-ssh", "provision") and needs_keygen):
        items.append(_check_tool("ssh-keygen", required=True, sys_name=sys_name, which=which_fn))

    return DependencyReport(scope=scope, platform=sys_name, items=items)


def format_dependency_report(report: DependencyReport) -> str:
    """Format a human-readable dependency report with OS-appropriate install commands."""
    lines = [
        f"c100x dependency check (scope={report.scope}, platform={report.platform}):"
    ]
    for item in report.items:
        if item.satisfied:
            found_str = ", ".join(f"{k}={v}" for k, v in item.found.items())
            lines.append(f"  [OK]   {item.name}: {found_str}")
        else:
            tag = "[OPT] " if not item.required else "[MISS]"
            note_suffix = f" ({item.note})" if item.note else ""
            lines.append(f"  {tag} {item.name}: missing {', '.join(item.missing)}{note_suffix}")
            for tool, mgrs in item.install_hints.items():
                for mgr, cmd in mgrs.items():
                    lines.append(f"           {tool} ({mgr}): {cmd}")

    if report.ok:
        lines.append("\nAll required dependencies are satisfied.")
    else:
        missing_names = ", ".join(i.name for i in report.missing_required)
        lines.append(f"\nMissing required dependencies: {missing_names}")
    return "\n".join(lines)


def require_dependencies(
    scope: str,
    *,
    platform_name: str | None = None,
    builder: str = "auto",
    backup_only: bool = False,
    explicit_device: str | None = None,
    transport_mode: str = "auto",
    needs_keygen: bool = True,
    which: WhichFn | None = None,
) -> DependencyReport:
    """Verify required external tools for ``scope`` or raise ``DependencyError``."""
    report = check_dependencies(
        scope=scope,
        platform_name=platform_name,
        builder=builder,
        backup_only=backup_only,
        explicit_device=explicit_device,
        transport_mode=transport_mode,
        needs_keygen=needs_keygen,
        which=which,
    )
    if not report.ok:
        raise DependencyError(report)
    return report
