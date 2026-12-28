# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Unit tests for pure-Python ELF64 inspection and payload cross-compilation."""

from __future__ import annotations

import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from c100x.config import (
    PayloadError,
    REAL_LIB_SONAME,
    UsageError,
    WRAPPER_SONAME,
    normalize_fw_version,
)
from c100x.deps import DependencyError
from c100x.elf import (
    DF_1_PIE,
    DT_FLAGS_1,
    DT_NEEDED,
    DT_NULL,
    DT_SONAME,
    DT_STRSZ,
    DT_STRTAB,
    EM_AARCH64,
    ET_DYN,
    PT_DYNAMIC,
    PT_INTERP,
    PT_LOAD,
    inspect_elf64,
)
from c100x.payload import (
    build_payload,
    detect_builder,
    resolve_payload_sources,
    verify_payload_dir,
)


def _make_minimal_elf64(
    *,
    machine: int = EM_AARCH64,
    elf_type: int = ET_DYN,
    soname: str | None = None,
    needed: list[str] | None = None,
    vaddr_base: int = 0,
    is_pie_flag: bool = False,
    with_pt_interp: bool = False,
) -> bytes:
    """Construct a valid minimal ELF64 LE binary with PT_LOAD + PT_DYNAMIC."""
    strtab = bytearray(b"\x00")
    soname_off: int | None = None
    needed_offs: list[int] = []

    if soname is not None:
        soname_off = len(strtab)
        strtab.extend(soname.encode("ascii") + b"\x00")
    for lib in needed or []:
        needed_offs.append(len(strtab))
        strtab.extend(lib.encode("ascii") + b"\x00")

    ehdr_size = 64
    phdr_size = 56
    phnum = 3 if with_pt_interp else 2
    strtab_off = ehdr_size + phdr_size * phnum
    dyn_off = (strtab_off + len(strtab) + 7) & ~7

    dyn_entries: list[tuple[int, int]] = [
        (DT_STRTAB, vaddr_base + strtab_off),
        (DT_STRSZ, len(strtab)),
    ]
    if soname_off is not None:
        dyn_entries.append((DT_SONAME, soname_off))
    for off in needed_offs:
        dyn_entries.append((DT_NEEDED, off))
    if is_pie_flag:
        dyn_entries.append((DT_FLAGS_1, DF_1_PIE))
    dyn_entries.append((DT_NULL, 0))

    dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)
    total_size = dyn_off + len(dyn_bytes)

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        ehdr,
        16,
        elf_type,
        machine,
        1,
        0,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phdr_size,
        phnum,
        0,
        0,
        0,
    )

    ph_load = struct.pack(
        "<IIQQQQQQ", PT_LOAD, 5, 0, vaddr_base, vaddr_base, total_size, total_size, 0x1000
    )
    ph_dyn = struct.pack(
        "<IIQQQQQQ",
        PT_DYNAMIC,
        6,
        dyn_off,
        vaddr_base + dyn_off,
        vaddr_base + dyn_off,
        len(dyn_bytes),
        len(dyn_bytes),
        8,
    )
    phdrs = ph_load + ph_dyn
    if with_pt_interp:
        phdrs += struct.pack("<IIQQQQQQ", PT_INTERP, 4, 0, 0, 0, 0, 0, 1)

    buf = bytearray(ehdr) + phdrs + strtab
    buf.extend(b"\x00" * (dyn_off - len(buf)))
    buf.extend(dyn_bytes)
    return bytes(buf)


class TestFirmwareVersionNormalization(unittest.TestCase):
    def test_normalize_fw_version_maps_fwz_to_device_style(self) -> None:
        self.assertEqual(normalize_fw_version("2.3.15"), "2.03.15")
        self.assertEqual(normalize_fw_version("2.3.11"), "2.03.11")
        self.assertEqual(normalize_fw_version("2.03.15"), "2.03.15")
        self.assertEqual(normalize_fw_version("2.12.1"), "2.12.1")
        self.assertEqual(normalize_fw_version("3.1.2"), "3.01.2")


class TestElf64Inspector(unittest.TestCase):
    def test_inspect_elf64_translates_nonzero_vaddr_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp) / WRAPPER_SONAME
            lib.write_bytes(
                _make_minimal_elf64(
                    soname=WRAPPER_SONAME,
                    needed=[REAL_LIB_SONAME, "libc.so.6"],
                    vaddr_base=0x400000,
                )
            )
            info = inspect_elf64(lib)
            self.assertTrue(info.is_aarch64_shared)
            self.assertEqual(info.soname, WRAPPER_SONAME)
            self.assertEqual(info.needed, [REAL_LIB_SONAME, "libc.so.6"])

    def test_inspect_elf64_rejects_pie_executables_as_shared_libs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pie1 = Path(tmp) / "pie_flag"
            pie1.write_bytes(_make_minimal_elf64(soname=WRAPPER_SONAME, is_pie_flag=True))
            self.assertFalse(inspect_elf64(pie1).is_aarch64_shared)

            pie2 = Path(tmp) / "pie_interp"
            pie2.write_bytes(_make_minimal_elf64(soname=WRAPPER_SONAME, with_pt_interp=True))
            self.assertFalse(inspect_elf64(pie2).is_aarch64_shared)

    def test_inspect_elf64_rejects_non_elf_and_corrupt_phdr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "not_elf.bin"
            bad.write_bytes(b"not an elf binary at all")
            with self.assertRaises(PayloadError):
                inspect_elf64(bad)

            corrupt = bytearray(_make_minimal_elf64(soname=WRAPPER_SONAME))
            struct.pack_into("<H", corrupt, 54, 0)  # e_phentsize = 0 with e_phnum = 2
            bad_ph = Path(tmp) / "corrupt.so"
            bad_ph.write_bytes(bytes(corrupt))
            with self.assertRaises(PayloadError):
                inspect_elf64(bad_ph)


class TestPayloadVerificationAndBuild(unittest.TestCase):
    def test_payload_src_files_present_with_spdx(self) -> None:
        c_path, df_path = resolve_payload_sources()
        self.assertTrue(c_path.is_file())
        self.assertTrue(df_path.is_file())
        c_text = c_path.read_text(encoding="utf-8")
        df_text = df_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", c_text)
        self.assertIn("SO_BINDTODEVICE", c_text)
        self.assertIn("SPDX-License-Identifier: MIT", df_text)
        self.assertIn("gcc-aarch64-linux-gnu", df_text)

    def test_verify_payload_dir_accepts_valid_and_rejects_broken(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp)
            (pdir / WRAPPER_SONAME).write_bytes(
                _make_minimal_elf64(soname=WRAPPER_SONAME, needed=[REAL_LIB_SONAME, "libc.so.6"])
            )
            (pdir / REAL_LIB_SONAME).write_bytes(_make_minimal_elf64(soname=REAL_LIB_SONAME))

            wrapper_info, real_info = verify_payload_dir(pdir)
            self.assertEqual(wrapper_info.soname, WRAPPER_SONAME)
            self.assertEqual(real_info.soname, REAL_LIB_SONAME)

            # Missing DT_NEEDED
            (pdir / WRAPPER_SONAME).write_bytes(
                _make_minimal_elf64(soname=WRAPPER_SONAME, needed=["libc.so.6"])
            )
            with self.assertRaises(PayloadError) as ctx:
                verify_payload_dir(pdir)
            self.assertIn("DT_NEEDED", str(ctx.exception))

            # Wrong arch (x86_64)
            (pdir / WRAPPER_SONAME).write_bytes(
                _make_minimal_elf64(machine=62, soname=WRAPPER_SONAME, needed=[REAL_LIB_SONAME])
            )
            with self.assertRaises(PayloadError):
                verify_payload_dir(pdir)

    def test_build_payload_dry_run_reflects_chosen_builder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            orig = Path(tmp) / "libapplogger.so.1.0.0"
            orig.write_bytes(_make_minimal_elf64(soname=WRAPPER_SONAME))

            res_docker = build_payload(
                original_lib=orig,
                output_dir=Path(tmp) / "out",
                builder="docker",
                dry_run=True,
            )
            self.assertEqual(res_docker["builder"], "docker")
            self.assertEqual(res_docker["commands"][0][0], "docker")

            # Cross dry-run does NOT require a Dockerfile in src_dir.
            custom_src = Path(tmp) / "src_only_c"
            custom_src.mkdir()
            (custom_src / "libapplogger_diag.c").write_text("/* c */", encoding="utf-8")
            res_cross = build_payload(
                original_lib=orig,
                output_dir=Path(tmp) / "out",
                src_dir=custom_src,
                builder="cross",
                dry_run=True,
            )
            self.assertEqual(res_cross["builder"], "cross")
            self.assertTrue(any("patchelf" in c[0] for c in res_cross["commands"]))

    def test_build_payload_validates_port_and_docker_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            orig = Path(tmp) / "libapplogger.so.1.0.0"
            orig.write_bytes(_make_minimal_elf64(soname=WRAPPER_SONAME))
            with self.assertRaises(UsageError):
                build_payload(orig, Path(tmp) / "out", diag_port=70000, dry_run=True)
            with self.assertRaises(UsageError):
                build_payload(orig, Path(tmp) / "out", docker_image="--privileged", dry_run=True)

    def test_build_payload_docker_uses_self_contained_context_and_cleans_container(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            orig = Path(tmp) / "libapplogger.so.1.0.0"
            orig.write_bytes(_make_minimal_elf64(soname=WRAPPER_SONAME))
            out_dir = Path(tmp) / "out"
            valid_wrapper = _make_minimal_elf64(soname=WRAPPER_SONAME, needed=[REAL_LIB_SONAME])
            valid_real = _make_minimal_elf64(soname=REAL_LIB_SONAME)

            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                if cmd[:2] == ["docker", "build"]:
                    ctx_dir = Path(cmd[-1])
                    self.assertTrue((ctx_dir / "Dockerfile").is_file())
                    self.assertTrue((ctx_dir / "Makefile").is_file())
                    self.assertTrue((ctx_dir / "libapplogger_diag.c").is_file())
                    return subprocess.CompletedProcess(cmd, 0, "built\n", "")
                if cmd[:2] == ["docker", "create"]:
                    self.assertIn("--", cmd)
                    return subprocess.CompletedProcess(cmd, 0, "deadbeef1234\n", "")
                if cmd[:2] == ["docker", "cp"]:
                    target = Path(cmd[3])
                    target.write_bytes(
                        valid_wrapper if cmd[2].endswith(WRAPPER_SONAME) else valid_real
                    )
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:2] == ["docker", "rm"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise AssertionError(f"Unexpected docker command: {cmd}")

            res = build_payload(
                original_lib=orig,
                output_dir=out_dir,
                builder="docker",
                runner=fake_run,
                which=lambda t: "/usr/bin/docker" if t == "docker" else None,
            )

            self.assertTrue(res["ok"])
            self.assertEqual(res["builder"], "docker")
            self.assertTrue((out_dir / WRAPPER_SONAME).is_file())
            self.assertTrue((out_dir / REAL_LIB_SONAME).is_file())
            self.assertIn(["docker", "rm", "deadbeef1234"], calls)

    def test_detect_builder_missing_raises_dependency_error(self) -> None:
        with self.assertRaises(DependencyError):
            detect_builder("auto", which=lambda _t: None)


if __name__ == "__main__":
    unittest.main()
