# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Pure-Python ELF64 little-endian inspector (header, DT_SONAME, DT_NEEDED, PIE guard)."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from c100x.config import JsonModel, PayloadError, parse_glibc_version

# ELF64 constants
EM_AARCH64 = 183
ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
SHT_DYNAMIC = 6
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_FLAGS_1 = 0x6FFFFFFB
DF_1_PIE = 0x08000000

MAX_ELF_BYTES = 64 * 1024 * 1024  # 64 MiB guard against reading huge files into RAM


@dataclass
class ElfInfo(JsonModel):
    """Minimal ELF64 metadata extracted directly in pure Python."""

    path: str
    sha256: str
    is_elf64_le: bool
    machine: int
    elf_type: int
    soname: str | None = None
    needed: list[str] = field(default_factory=list)
    is_pie: bool = False
    ei_class: int = 2
    ei_data: int = 1
    glibc_versions: list[str] = field(default_factory=list)

    @property
    def is_aarch64_shared(self) -> bool:
        return (
            self.is_elf64_le
            and self.machine == EM_AARCH64
            and self.elf_type == ET_DYN
            and not self.is_pie
        )

    @property
    def max_glibc(self) -> tuple[int, int] | None:
        """Highest ``GLIBC_x.y`` symbol version this binary requires, or ``None``."""
        parsed = [v for v in (parse_glibc_version(t) for t in self.glibc_versions) if v]
        return max(parsed) if parsed else None

    def _json_extra(self) -> dict[str, Any]:
        return {
            "is_aarch64_shared": self.is_aarch64_shared,
            "max_glibc": list(self.max_glibc) if self.max_glibc else None,
        }


def _scan_glibc_versions(data: bytes, strtab_off: int | None, strsz: int) -> list[str]:
    """Collect unique ``GLIBC_x.y`` version tokens present in the dynamic string table.

    Versioned-symbol requirements (from ``.gnu.version_r``) store their version names
    in ``.dynstr``, which is the same table ``DT_STRTAB`` points to. Scanning its
    NUL-delimited entries avoids a full verneed walk while still catching every
    ``GLIBC_*`` a binary needs -- e.g. the ``GLIBC_2.38`` pulled in by ``__isoc23_*``
    bindings when built against a recent glibc. Order is preserved, duplicates dropped.
    """
    if strtab_off is None or strtab_off < 0 or strtab_off >= len(data):
        return []
    end = min(len(data), strtab_off + strsz) if strsz else len(data)
    seen: dict[str, None] = {}
    for raw in data[strtab_off:end].split(b"\x00"):
        if not raw.startswith(b"GLIBC_"):
            continue
        token = raw.decode("ascii", errors="replace")
        if parse_glibc_version(token) is not None:
            seen.setdefault(token, None)
    return list(seen)


def _parse_dynamic_entries(data: bytes, offset: int, size: int) -> list[tuple[int, int]]:
    entries: list[tuple[int, int]] = []
    pos = offset
    end = min(len(data), offset + size)
    while pos + 16 <= end:
        d_tag, d_val = struct.unpack_from("<qQ", data, pos)
        pos += 16
        if d_tag == DT_NULL:
            break
        entries.append((d_tag, d_val))
    return entries


def inspect_elf64(path: Path) -> ElfInfo:
    """Parse ELF64 little-endian header, DT_SONAME, and DT_NEEDED without binutils."""
    try:
        st = path.stat()
    except OSError as exc:
        raise PayloadError(f"Cannot read ELF binary {path}: {exc}") from exc
    if st.st_size > MAX_ELF_BYTES:
        raise PayloadError(f"ELF binary exceeds {MAX_ELF_BYTES} byte limit: {path}")

    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()

    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise PayloadError(f"Not an ELF binary: {path}")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 2 or ei_data != 1:
        return ElfInfo(
            path=str(path),
            sha256=digest,
            is_elf64_le=False,
            machine=0,
            elf_type=0,
            ei_class=ei_class,
            ei_data=ei_data,
        )

    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)

    pt_loads: list[tuple[int, int, int]] = []
    dyn_off: int | None = None
    dyn_filesz = 0
    has_interp = False

    if e_phnum > 0:
        if e_phentsize < 56 or e_phoff < 64 or e_phoff + e_phnum * e_phentsize > len(data):
            raise PayloadError(f"Corrupt ELF64 program header table in {path}")
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz = (
                struct.unpack_from("<IIQQQQQ", data, off)
            )
            if p_type == PT_LOAD:
                pt_loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_DYNAMIC:
                dyn_off = p_offset
                dyn_filesz = p_filesz
            elif p_type == PT_INTERP:
                has_interp = True

    def vaddr_to_offset(vaddr: int) -> int | None:
        for seg_vaddr, seg_off, seg_filesz in pt_loads:
            if seg_vaddr <= vaddr < seg_vaddr + seg_filesz:
                return seg_off + (vaddr - seg_vaddr)
        return None

    dyn_entries: list[tuple[int, int]] = []
    strtab_off_from_shdr: int | None = None
    strtab_size_from_shdr = 0

    if dyn_off is not None and dyn_filesz > 0:
        if dyn_off > len(data):
            raise PayloadError(f"Out-of-bounds PT_DYNAMIC offset in {path}")
        dyn_entries = _parse_dynamic_entries(data, dyn_off, dyn_filesz)
    elif e_shoff and e_shnum:
        if e_shentsize < 64 or e_shoff + e_shnum * e_shentsize > len(data):
            raise PayloadError(f"Corrupt ELF64 section header table in {path}")
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            if sh_type == SHT_DYNAMIC:
                sh_offset, sh_size, sh_link = struct.unpack_from("<QQI", data, off + 24)
                dyn_entries = _parse_dynamic_entries(data, sh_offset, sh_size)
                if 0 < sh_link < e_shnum:
                    link_off = e_shoff + sh_link * e_shentsize
                    strtab_off_from_shdr, strtab_size_from_shdr = struct.unpack_from(
                        "<QQ", data, link_off + 24
                    )
                break

    strtab_vaddr: int | None = None
    strsz = 0
    needed_offsets: list[int] = []
    soname_offset: int | None = None
    is_pie = has_interp

    for tag, val in dyn_entries:
        if tag == DT_STRTAB:
            strtab_vaddr = val
        elif tag == DT_STRSZ:
            strsz = val
        elif tag == DT_NEEDED:
            needed_offsets.append(val)
        elif tag == DT_SONAME:
            soname_offset = val
        elif tag == DT_FLAGS_1 and (val & DF_1_PIE):
            is_pie = True

    strtab_off: int | None = None
    if strtab_off_from_shdr is not None:
        strtab_off = strtab_off_from_shdr
        if not strsz:
            strsz = strtab_size_from_shdr
    elif strtab_vaddr is not None:
        strtab_off = vaddr_to_offset(strtab_vaddr)

    def read_cstr(offset: int) -> str:
        if strtab_off is None:
            raise PayloadError(f"Cannot resolve DT_STRTAB in {path}")
        start = strtab_off + offset
        limit = min(len(data), strtab_off + strsz) if strsz else len(data)
        if start >= limit or start < 0:
            raise PayloadError(f"Out-of-bounds dynamic string offset {offset} in {path}")
        nul = data.find(b"\x00", start, limit)
        if nul == -1:
            nul = limit
        return data[start:nul].decode("utf-8", errors="replace")

    soname = read_cstr(soname_offset) if soname_offset is not None else None
    needed = [read_cstr(off) for off in needed_offsets]
    glibc_versions = _scan_glibc_versions(data, strtab_off, strsz)

    return ElfInfo(
        path=str(path),
        sha256=digest,
        is_elf64_le=True,
        machine=e_machine,
        elf_type=e_type,
        soname=soname,
        needed=needed,
        is_pie=is_pie,
        ei_class=ei_class,
        ei_data=ei_data,
        glibc_versions=glibc_versions,
    )
