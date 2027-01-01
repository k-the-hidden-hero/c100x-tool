# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Diagnostic AArch64 shared-library payload verification and cross-compilation."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from c100x.config import (
    CommandRunner,
    DEFAULT_DIAG_PORT,
    DEFAULT_PAYLOAD_SRC_DIR,
    DEVICE_GLIBC_MAX,
    KNOWN_APPLOGGER_SHA256_PREFIX,
    PayloadError,
    REAL_LIB_SONAME,
    UsageError,
    WRAPPER_SONAME,
    format_glibc_version,
    run_cmd,
    validate_docker_image,
    validate_port,
)
from c100x.deps import WhichFn, require_dependencies
from c100x.elf import ElfInfo, inspect_elf64

PAYLOAD_C_NAME = "libapplogger_diag.c"
PAYLOAD_DOCKERFILE_NAME = "Dockerfile"
PAYLOAD_MAKEFILE_NAME = "Makefile"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_payload_sources(
    src_dir: Path | None = None,
    *,
    need_c: bool = True,
    need_dockerfile: bool = True,
) -> tuple[Path, Path]:
    """Locate the payload C source and Dockerfile inside ``payload_src/``."""
    base = Path(src_dir).resolve() if src_dir is not None else DEFAULT_PAYLOAD_SRC_DIR
    c_path = base / PAYLOAD_C_NAME
    dockerfile_path = base / PAYLOAD_DOCKERFILE_NAME

    if need_c and not c_path.is_file():
        raise PayloadError(
            f"Payload C source not found at {c_path}. "
            "Keep payload_src/ in the repository root or pass --src-dir / --source-c."
        )
    if need_dockerfile and not dockerfile_path.is_file():
        raise PayloadError(
            f"Payload Dockerfile not found at {dockerfile_path}. "
            "Keep payload_src/ in the repository root or pass --src-dir."
        )
    return c_path, dockerfile_path


def verify_payload_dir(payload_dir: Path) -> tuple[ElfInfo, ElfInfo]:
    """Verify both payload shared libraries exist, are AArch64, and link correctly."""
    wrapper = payload_dir / WRAPPER_SONAME
    real_lib = payload_dir / REAL_LIB_SONAME

    if not wrapper.is_file():
        raise PayloadError(f"Missing diagnostic wrapper library: {wrapper}")
    if not real_lib.is_file():
        raise PayloadError(f"Missing SONAME-patched original library: {real_lib}")

    wrapper_info = inspect_elf64(wrapper)
    real_info = inspect_elf64(real_lib)

    for label, info in ((wrapper, wrapper_info), (real_lib, real_info)):
        if not info.is_aarch64_shared:
            raise PayloadError(
                f"{label} is not an AArch64 ELF64 shared library "
                f"(class={info.ei_class}, data={info.ei_data}, "
                f"machine={info.machine}, type={info.elf_type}, pie={info.is_pie})"
            )

    if wrapper_info.soname != WRAPPER_SONAME:
        raise PayloadError(
            f"{wrapper} has unexpected DT_SONAME={wrapper_info.soname!r} "
            f"(expected {WRAPPER_SONAME!r})"
        )
    if REAL_LIB_SONAME not in wrapper_info.needed:
        raise PayloadError(
            f"{wrapper} is missing DT_NEEDED={REAL_LIB_SONAME!r} "
            "(rebuild with -Wl,--no-as-needed so BIND_NOW binaries resolve logger symbols)"
        )
    if real_info.soname != REAL_LIB_SONAME:
        raise PayloadError(
            f"{real_lib} has DT_SONAME={real_info.soname!r} "
            f"(expected {REAL_LIB_SONAME!r}; patch with patchelf --set-soname)"
        )

    # The wrapper is the only artifact we compile, so it is the only one that can
    # acquire a too-new glibc requirement from the build host. Reject it before it
    # ever reaches the device: a GLIBC_2.38 import stops bt_daemon from starting and
    # soft-bricks the unit into a boot loop.
    max_glibc = wrapper_info.max_glibc
    if max_glibc is not None and max_glibc > DEVICE_GLIBC_MAX:
        raise PayloadError(
            f"{wrapper} requires {format_glibc_version(max_glibc)} but the device "
            f"firmware ships {format_glibc_version(DEVICE_GLIBC_MAX)}. Loading it would "
            "stop bt_daemon from starting and soft-brick the unit into a boot loop. "
            "Rebuild with the pinned container image ('--builder docker'), or pass "
            "-std=gnu11 so atoi/strtol do not bind to __isoc23_*@GLIBC_2.38."
        )
    return wrapper_info, real_info


def detect_builder(preferred: str = "auto", *, which: WhichFn = shutil.which) -> str:
    """Detect available payload build backend ('cross', 'docker', or 'podman').

    In ``auto`` mode a container builder is preferred over the host cross-compiler:
    the pinned Debian image has a known, device-compatible glibc, whereas a host
    toolchain on a rolling-release distro can silently inject a too-new glibc
    requirement. An explicit ``--builder cross`` still uses the host toolchain.
    """
    if preferred not in ("auto", "cross", "docker", "podman"):
        raise UsageError(f"Unsupported builder: {preferred!r}")

    if preferred in ("auto", "docker") and which("docker"):
        return "docker"
    if preferred in ("auto", "podman") and which("podman"):
        return "podman"
    if preferred in ("auto", "cross") and which("aarch64-linux-gnu-gcc") and which("patchelf"):
        return "cross"

    require_dependencies("build", builder=preferred, which=which)
    raise PayloadError("No payload builder available.")


def _cross_commands(
    c_file: Path,
    work_dir: Path,
    diag_port: int,
) -> tuple[list[str], list[str]]:
    real_path = work_dir / REAL_LIB_SONAME
    wrapper_path = work_dir / WRAPPER_SONAME
    patchelf_cmd = ["patchelf", "--set-soname", REAL_LIB_SONAME, str(real_path)]
    gcc_cmd = [
        "aarch64-linux-gnu-gcc",
        "-shared",
        "-fPIC",
        "-O2",
        # Pin the C standard: a GCC defaulting to C2x/C23 rebinds atoi/strtol to
        # __isoc23_*@GLIBC_2.38, which the device's glibc 2.33 cannot resolve.
        "-std=gnu11",
        "-Wall",
        "-Wextra",
        f"-DDIAG_PORT={diag_port}",
        "-o",
        str(wrapper_path),
        str(c_file),
        f"-L{work_dir}",
        "-Wl,--no-as-needed",
        f"-l:{REAL_LIB_SONAME}",
        f"-Wl,-soname,{WRAPPER_SONAME}",
    ]
    return patchelf_cmd, gcc_cmd


def _container_build_cmd(
    container_bin: str,
    diag_port: int,
    docker_image: str,
    context_dir: Path | str,
) -> list[str]:
    return [
        container_bin,
        "build",
        "--build-arg",
        f"DIAG_PORT={diag_port}",
        "-t",
        docker_image,
        str(context_dir),
    ]


def build_payload(
    original_lib: Path,
    output_dir: Path,
    *,
    source_c: Path | None = None,
    src_dir: Path | None = None,
    diag_port: int = DEFAULT_DIAG_PORT,
    builder: str = "auto",
    docker_image: str = "c100x-builder:local",
    dry_run: bool = False,
    runner: CommandRunner = subprocess.run,
    which: WhichFn = shutil.which,
) -> dict[str, Any]:
    """Build ``libapplogger.so.1`` and ``libapplogger_real.so.1`` for aarch64."""
    port = validate_port(diag_port, name="diag_port")
    image = validate_docker_image(docker_image)

    if source_c is not None and not source_c.is_file():
        raise UsageError(f"Wrapper C source not found: {source_c}")
    if not original_lib.is_file():
        raise UsageError(f"Stock libapplogger binary not found: {original_lib}")

    if dry_run:
        chosen = builder if builder != "auto" else "cross-or-container"
    else:
        chosen = detect_builder(builder, which=which)

    need_dockerfile = chosen in ("docker", "podman")
    resolved_c, resolved_dockerfile = resolve_payload_sources(
        src_dir,
        need_c=(source_c is None),
        need_dockerfile=need_dockerfile,
    )
    c_source = source_c if source_c is not None else resolved_c

    orig_info = inspect_elf64(original_lib)
    if not orig_info.is_aarch64_shared:
        raise PayloadError(
            f"Stock library {original_lib} is not an AArch64 ELF64 shared library"
        )

    warnings: list[str] = []
    if not orig_info.sha256.startswith(KNOWN_APPLOGGER_SHA256_PREFIX):
        warnings.append(
            f"Stock library SHA-256 ({orig_info.sha256[:16]}...) does not match verified "
            f"firmware 2.03.11/2.03.15 prefix ({KNOWN_APPLOGGER_SHA256_PREFIX}...). "
            "Proceeding, but verify symbol compatibility carefully before flashing."
        )

    if dry_run:
        if chosen in ("docker", "podman"):
            commands = [
                _container_build_cmd(chosen, port, image, "<temp-build-context>"),
                [chosen, "create", "--", image],
                [chosen, "cp", f"<cid>:/work/{WRAPPER_SONAME}", str(output_dir / WRAPPER_SONAME)],
                [chosen, "cp", f"<cid>:/work/{REAL_LIB_SONAME}", str(output_dir / REAL_LIB_SONAME)],
            ]
        else:
            patchelf_cmd, gcc_cmd = _cross_commands(c_source, output_dir, port)
            commands = [
                ["cp", str(original_lib), str(output_dir / REAL_LIB_SONAME)],
                patchelf_cmd,
                gcc_cmd,
            ]
        return {
            "ok": True,
            "dry_run": True,
            "builder": chosen,
            "source_c": str(c_source),
            "source_from_payload_src": source_c is None,
            "original_lib": orig_info.to_dict(),
            "output_dir": str(output_dir),
            "commands": commands,
            "warnings": warnings,
        }

    output_dir.mkdir(parents=True, exist_ok=True)
    for soname in (WRAPPER_SONAME, REAL_LIB_SONAME):
        dst = output_dir / soname
        if dst.is_symlink():
            raise PayloadError(f"Refusing to overwrite symlink in output_dir: {dst}")

    with tempfile.TemporaryDirectory(prefix="c100x-build-") as tmp_str:
        tmpdir = Path(tmp_str)
        stage_dir = tmpdir / "out"
        stage_dir.mkdir()
        c_file = tmpdir / PAYLOAD_C_NAME
        shutil.copy2(c_source, c_file)

        if chosen == "cross":
            staged_real = stage_dir / REAL_LIB_SONAME
            shutil.copy2(original_lib, staged_real)
            staged_real.chmod(0o755)
            patchelf_cmd, gcc_cmd = _cross_commands(c_file, stage_dir, port)
            run_cmd(
                patchelf_cmd,
                "patchelf failed while setting DT_SONAME",
                error_cls=PayloadError,
                runner=runner,
            )
            run_cmd(
                gcc_cmd,
                "aarch64-linux-gnu-gcc failed while compiling wrapper",
                error_cls=PayloadError,
                runner=runner,
            )
        else:
            container_bin = chosen
            shutil.copy2(resolved_dockerfile, tmpdir / PAYLOAD_DOCKERFILE_NAME)
            makefile_src = resolved_dockerfile.parent / PAYLOAD_MAKEFILE_NAME
            if makefile_src.is_file():
                shutil.copy2(makefile_src, tmpdir / PAYLOAD_MAKEFILE_NAME)
            shutil.copy2(original_lib, tmpdir / REAL_LIB_SONAME)

            run_cmd(
                _container_build_cmd(container_bin, port, image, tmpdir),
                f"{container_bin} build failed",
                error_cls=PayloadError,
                timeout=600.0,
                runner=runner,
            )
            created = run_cmd(
                [container_bin, "create", "--", image],
                f"{container_bin} create failed",
                error_cls=PayloadError,
                runner=runner,
            )
            lines = [ln.strip() for ln in created.stdout.splitlines() if ln.strip()]
            if not lines:
                raise PayloadError(f"{container_bin} create returned empty container ID")
            cid = lines[-1]
            try:
                for soname in (WRAPPER_SONAME, REAL_LIB_SONAME):
                    run_cmd(
                        [container_bin, "cp", f"{cid}:/work/{soname}", str(stage_dir / soname)],
                        f"{container_bin} cp failed for {soname}",
                        error_cls=PayloadError,
                        runner=runner,
                    )
            finally:
                runner(
                    [container_bin, "rm", cid],
                    capture_output=True,
                    text=True,
                    check=False,
                )

        # Verify staged artifacts before publishing to output_dir.
        verify_payload_dir(stage_dir)
        for soname in (WRAPPER_SONAME, REAL_LIB_SONAME):
            shutil.copy2(stage_dir / soname, output_dir / soname)

    wrapper_info, real_info = verify_payload_dir(output_dir)
    return {
        "ok": True,
        "dry_run": False,
        "builder": chosen,
        "source_c": str(c_source),
        "source_from_payload_src": source_c is None,
        "output_dir": str(output_dir),
        "wrapper": wrapper_info.to_dict(),
        "real_lib": real_info.to_dict(),
        "warnings": warnings,
    }
