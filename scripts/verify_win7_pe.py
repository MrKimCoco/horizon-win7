#!/usr/bin/env python3
"""
Automated Windows 7 SP1 x64 PE Import & Delay-Import Verifier.

Parses the PE32 / PE32+ headers, Import Directory, and Delay-Load Import
Directory using Python stdlib only (zero external dependencies) and exits
non-zero if ANY Windows 8+/10+-only DLL, UCRT dynamic import, or forbidden
API function appears in the binary.

Usage:
    python scripts/verify_win7_pe.py <path-to-exe> [--verbose] [--json]
    python scripts/verify_win7_pe.py --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# DLLs that do NOT exist on stock Windows 7 SP1 x64 (or break unpatched Win7 SP1).
FORBIDDEN_DLL_EXACT = {
    "combase.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "api-ms-win-core-winrt-error-l1-1-0.dll",
    "api-ms-win-core-winrt-l1-1-0.dll",
    "api-ms-win-core-winrt-string-l1-1-0.dll",
    "api-ms-win-core-path-l1-1-0.dll",
    "api-ms-win-shcore-scaling-l1-1-1.dll",
    "shcore.dll",
    "ucrtbase.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
}

FORBIDDEN_DLL_PREFIXES = (
    "api-ms-win-",
    "ext-ms-win-",
)

# API functions introduced in Windows 8 / 8.1 / 10 (absent on stock Win7 SP1 x64).
FORBIDDEN_FUNCTIONS = {
    "getsystemtimepreciseasfiletime",
    "waitonaddress",
    "wakebyaddressall",
    "wakebyaddresssingle",
    "processprng",
    "rooriginateerrorw",
    "rooriginateerror",
    "rogetactivationfactory",
    "rogetagilereference",
    "roinitialize",
    "rouninitialize",
    "coincrementmtausage",
    "eventsetinformation",
    "setprocessdpiawarenesscontext",
    "setprocessdpiawareness",
    "getdpiforwindow",
    "getdpiforsystem",
    "getsystemmetricsfordpi",
    "adjustwindowrectexfordpi",
    "getthreadselectedcpusetmasks",
    "setthreaddescription",
    "getthreaddescription",
    "virtualalloc2",
    "prefetchvirtualmemory",
    "discardvirtualmemory",
    "copyfile2",
    "createfile2",
    "getcurrentthreadstacklimits",
    "adddlldirectory",
    "setdefaultdlldirectories",
    "compareobjecthandles",
}


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int


@dataclass
class PeAuditResult:
    path: str
    size_bytes: int
    pe_format: str
    machine: int
    os_version: Tuple[int, int]
    subsystem: int
    subsystem_version: Tuple[int, int]
    imports: Dict[str, List[str]]
    delay_imports: Dict[str, List[str]]
    violations: List[str]

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0


def _rva_to_offset(rva: int, sections: List[Section]) -> Optional[int]:
    if rva == 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            delta = rva - sec.virtual_address
            if delta < sec.raw_size:
                return sec.raw_offset + delta
            return None
    return None


def _read_cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = min(len(data), offset + 512)
    return data[offset:end].decode("ascii", errors="replace")


def _parse_thunk_table(
    data: bytes,
    table_rva: int,
    sections: List[Section],
    is_pe64: bool,
    image_base: int = 0,
    is_va: bool = False,
) -> List[str]:
    funcs: List[str] = []
    if table_rva == 0:
        return funcs
    rva = table_rva - image_base if is_va else table_rva
    off = _rva_to_offset(rva, sections)
    if off is None:
        return funcs

    entry_size = 8 if is_pe64 else 4
    ordinal_flag = (1 << 63) if is_pe64 else (1 << 31)
    fmt = "<Q" if is_pe64 else "<I"

    pos = off
    limit = len(data) - entry_size
    while pos <= limit:
        (val,) = struct.unpack_from(fmt, data, pos)
        pos += entry_size
        if val == 0:
            break
        if val & ordinal_flag:
            funcs.append(f"Ordinal#{val & 0xFFFF}")
        else:
            name_rva = (val - image_base) if is_va else val
            name_off = _rva_to_offset(int(name_rva), sections)
            if name_off is not None and name_off + 2 < len(data):
                # IMAGE_IMPORT_BY_NAME: 2-byte Hint + null-terminated ASCII Name
                funcs.append(_read_cstr(data, name_off + 2))
            else:
                funcs.append(f"<unmapped:0x{val:x}>")
    return funcs


def parse_pe_imports(data: bytes, path: str = "<memory>") -> PeAuditResult:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path}: Not a valid DOS/PE executable (missing MZ header)")

    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"{path}: Missing PE signature at offset 0x{pe_off:x}")

    (
        machine,
        num_sections,
        _ts,
        _sym_ptr,
        _num_syms,
        opt_size,
        _chars,
    ) = struct.unpack_from("<HHIIIHH", data, pe_off + 4)

    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 96:
        raise ValueError(f"{path}: Truncated PE optional header")

    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic == 0x20B:
        if opt_size < 112:
            raise ValueError(f"{path}: Truncated PE32+ optional header ({opt_size} < 112)")
        is_pe64 = True
        pe_format = "PE32+"
        (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
        major_os, minor_os = struct.unpack_from("<HH", data, opt_off + 40)
        major_sub, minor_sub = struct.unpack_from("<HH", data, opt_off + 48)
        (subsystem,) = struct.unpack_from("<H", data, opt_off + 68)
        (num_rvas,) = struct.unpack_from("<I", data, opt_off + 108)
        dd_off = opt_off + 112
    elif magic == 0x10B:
        is_pe64 = False
        pe_format = "PE32"
        (image_base,) = struct.unpack_from("<I", data, opt_off + 28)
        major_os, minor_os = struct.unpack_from("<HH", data, opt_off + 40)
        major_sub, minor_sub = struct.unpack_from("<HH", data, opt_off + 48)
        (subsystem,) = struct.unpack_from("<H", data, opt_off + 68)
        (num_rvas,) = struct.unpack_from("<I", data, opt_off + 92)
        dd_off = opt_off + 96
    else:
        raise ValueError(f"{path}: Unknown PE OptionalHeader magic 0x{magic:x}")

    sec_off = opt_off + opt_size
    sections: List[Section] = []
    for i in range(num_sections):
        base = sec_off + i * 40
        if base + 40 > len(data):
            break
        raw_name = data[base : base + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, base + 8)
        sections.append(Section(raw_name, vsize, vaddr, rsize, roff))

    def get_dd(index: int) -> Tuple[int, int]:
        if index >= num_rvas:
            return (0, 0)
        off = dd_off + index * 8
        if off + 8 > len(data):
            return (0, 0)
        return struct.unpack_from("<II", data, off)

    # 1. Standard Import Directory (DataDirectory[1])
    imports: Dict[str, List[str]] = {}
    parse_violations: List[str] = []
    imp_rva, _imp_size = get_dd(1)
    if imp_rva:
        imp_off = _rva_to_offset(imp_rva, sections)
        if imp_off is None:
            parse_violations.append(
                f"[IMPORT] Unmapped Import Directory RVA 0x{imp_rva:x} (cannot verify imports)"
            )
        else:
            pos = imp_off
            while pos + 20 <= len(data):
                orig_ft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
                pos += 20
                if orig_ft == 0 and ts == 0 and fwd == 0 and name_rva == 0 and ft == 0:
                    break
                name_off = _rva_to_offset(name_rva, sections)
                dll = _read_cstr(data, name_off) if name_off is not None else f"<rva:0x{name_rva:x}>"
                thunk_rva = orig_ft if orig_ft != 0 else ft
                funcs = _parse_thunk_table(data, thunk_rva, sections, is_pe64)
                imports.setdefault(dll, []).extend(funcs)

    # 2. Delay-Load Import Directory (DataDirectory[13])
    delay_imports: Dict[str, List[str]] = {}
    dimp_rva, _dimp_size = get_dd(13)
    if dimp_rva:
        dimp_off = _rva_to_offset(dimp_rva, sections)
        if dimp_off is None:
            parse_violations.append(
                f"[DELAY-IMPORT] Unmapped Delay-Load Import Directory RVA 0x{dimp_rva:x} (cannot verify delay imports)"
            )
        else:
            pos = dimp_off
            while pos + 32 <= len(data):
                attrs, name_ptr, _hmod, _iat, int_ptr, _biat, _uiat, _ts = struct.unpack_from(
                    "<IIIIIIII", data, pos
                )
                pos += 32
                if name_ptr == 0 and int_ptr == 0:
                    break
                is_rva = (attrs & 1) != 0
                name_rva = name_ptr if is_rva else (name_ptr - image_base)
                name_off = _rva_to_offset(int(name_rva), sections)
                dll = _read_cstr(data, name_off) if name_off is not None else f"<rva:0x{name_rva:x}>"
                funcs = _parse_thunk_table(
                    data, int_ptr, sections, is_pe64, image_base=image_base, is_va=not is_rva
                )
                delay_imports.setdefault(dll, []).extend(funcs)

    violations = parse_violations + evaluate_win7_compatibility(
        os_version=(major_os, minor_os),
        subsystem_version=(major_sub, minor_sub),
        imports=imports,
        delay_imports=delay_imports,
    )

    return PeAuditResult(
        path=path,
        size_bytes=len(data),
        pe_format=pe_format,
        machine=machine,
        os_version=(major_os, minor_os),
        subsystem=subsystem,
        subsystem_version=(major_sub, minor_sub),
        imports=imports,
        delay_imports=delay_imports,
        violations=violations,
    )


def _is_forbidden_dll(dll_name: str) -> bool:
    low = dll_name.strip().lower()
    if low in FORBIDDEN_DLL_EXACT:
        return True
    return any(low.startswith(pref) for pref in FORBIDDEN_DLL_PREFIXES)


def evaluate_win7_compatibility(
    os_version: Tuple[int, int],
    subsystem_version: Tuple[int, int],
    imports: Dict[str, List[str]],
    delay_imports: Dict[str, List[str]],
) -> List[str]:
    violations: List[str] = []

    if subsystem_version > (6, 1):
        violations.append(
            f"[HEADER] Subsystem version {subsystem_version[0]}.{subsystem_version[1]} > 6.1 (Windows 7 SP1 refuses to load PE images requiring > 6.1)"
        )
    if os_version > (6, 1):
        violations.append(
            f"[HEADER] OS version {os_version[0]}.{os_version[1]} > 6.1 (Windows 7 SP1 maximum is 6.1)"
        )

    for kind, table in (("IMPORT", imports), ("DELAY-IMPORT", delay_imports)):
        for dll, funcs in sorted(table.items(), key=lambda kv: kv[0].lower()):
            if _is_forbidden_dll(dll):
                violations.append(
                    f"[{kind}] Forbidden Win8+/10+/UCRT DLL: {dll} ({len(funcs)} imports)"
                )
            for fn in funcs:
                if fn.lower() in FORBIDDEN_FUNCTIONS:
                    violations.append(f"[{kind}] Forbidden Win8+/10+ API: {dll}!{fn}")

    return violations


def audit_pe_file(exe_path: Path) -> PeAuditResult:
    data = exe_path.read_bytes()
    return parse_pe_imports(data, path=str(exe_path))


def _build_synthetic_pe64(
    dll_imports: Dict[str, List[str]],
    subsystem_version: Tuple[int, int] = (6, 0),
) -> bytes:
    """Builds a minimal valid PE32+ image in memory for unit self-testing."""
    sec_va = 0x1000
    sec_raw = 0x200
    buf = bytearray()

    # Lay out import descriptors + INTs + strings inside .rdata at RVA 0x1000
    num_dlls = len(dll_imports)
    desc_table_len = (num_dlls + 1) * 20
    cursor = desc_table_len
    dll_items = list(dll_imports.items())

    # Reserve space for descriptors
    buf.extend(b"\x00" * desc_table_len)

    descs = []
    for dll_name, funcs in dll_items:
        # Align to 8 bytes for INT
        while len(buf) % 8 != 0:
            buf.append(0)
        int_rva = sec_va + len(buf)
        int_off = len(buf)
        buf.extend(b"\x00" * ((len(funcs) + 1) * 8))

        name_rva = sec_va + len(buf)
        buf.extend(dll_name.encode("ascii") + b"\x00")

        for idx, fn in enumerate(funcs):
            if len(buf) % 2 != 0:
                buf.append(0)
            ibn_rva = sec_va + len(buf)
            buf.extend(struct.pack("<H", 0) + fn.encode("ascii") + b"\x00")
            struct.pack_into("<Q", buf, int_off + idx * 8, ibn_rva)

        descs.append((int_rva, name_rva, int_rva))

    for i, (oft, nrva, ft) in enumerate(descs):
        struct.pack_into("<IIIII", buf, i * 20, oft, 0, 0, nrva, ft)

    rdata = bytes(buf)
    rdata_aligned = rdata.ljust(((len(rdata) + 0x1FF) // 0x200) * 0x200, b"\x00")

    # Assemble DOS + PE headers in first 0x200 bytes
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", hdr, 0x3C, pe_off)
    hdr[pe_off : pe_off + 4] = b"PE\x00\x00"
    opt_size = 240
    struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    opt_off = pe_off + 24
    struct.pack_into("<H", hdr, opt_off, 0x20B)  # PE32+
    struct.pack_into("<Q", hdr, opt_off + 24, 0x140000000)
    struct.pack_into("<HH", hdr, opt_off + 40, subsystem_version[0], subsystem_version[1])
    struct.pack_into("<HH", hdr, opt_off + 48, subsystem_version[0], subsystem_version[1])
    struct.pack_into("<H", hdr, opt_off + 68, 2)  # WINDOWS_GUI
    struct.pack_into("<I", hdr, opt_off + 108, 16)
    # DataDirectory[1] = Import Directory
    struct.pack_into("<II", hdr, opt_off + 112 + 8, sec_va, desc_table_len)

    sec_off = opt_off + opt_size
    hdr[sec_off : sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", hdr, sec_off + 8, len(rdata), sec_va, len(rdata_aligned), sec_raw)

    return bytes(hdr) + rdata_aligned


def run_self_test() -> int:
    clean_pe = _build_synthetic_pe64(
        {
            "KERNEL32.dll": ["GetSystemTimeAsFileTime", "CreateFileW", "CloseHandle"],
            "ole32.dll": ["CoTaskMemAlloc", "CoTaskMemFree", "CoCreateFreeThreadedMarshaler"],
            "USER32.dll": ["MessageBoxW", "CreateWindowExW"],
            "ADVAPI32.dll": ["RegOpenKeyExW", "SystemFunction036"],
        },
        subsystem_version=(6, 0),
    )
    res_clean = parse_pe_imports(clean_pe, "<clean-win7-pe>")
    assert res_clean.ok, f"Expected clean PE to pass, got: {res_clean.violations}"
    assert len(res_clean.imports) == 4

    bad_pe = _build_synthetic_pe64(
        {
            "KERNEL32.dll": ["GetSystemTimePreciseAsFileTime"],
            "api-ms-win-core-synch-l1-2-0.dll": ["WaitOnAddress", "WakeByAddressAll"],
            "combase.dll": ["CoTaskMemFree"],
            "api-ms-win-core-winrt-error-l1-1-0.dll": ["RoOriginateErrorW"],
            "bcryptprimitives.dll": ["ProcessPrng"],
            "ADVAPI32.dll": ["EventSetInformation"],
            "api-ms-win-crt-runtime-l1-1-0.dll": ["_initterm"],
        },
        subsystem_version=(6, 0),
    )
    res_bad = parse_pe_imports(bad_pe, "<win10-pe>")
    assert not res_bad.ok, "Expected Win10 PE to fail verification"
    joined = "\n".join(res_bad.violations)
    for expected in (
        "GetSystemTimePreciseAsFileTime",
        "api-ms-win-core-synch-l1-2-0.dll",
        "WaitOnAddress",
        "combase.dll",
        "RoOriginateErrorW",
        "ProcessPrng",
        "EventSetInformation",
        "api-ms-win-crt-runtime-l1-1-0.dll",
    ):
        assert expected in joined, f"Missing expected violation for {expected}: {joined}"

    bad_sub = _build_synthetic_pe64({"KERNEL32.dll": ["ExitProcess"]}, subsystem_version=(6, 2))
    res_sub = parse_pe_imports(bad_sub, "<win8-subsystem-pe>")
    assert not res_sub.ok, "Expected Subsystem 6.2 PE to fail Win7 verification"

    print("verify_win7_pe.py self-test PASSED (3/3 synthetic PE checks OK)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Windows PE binary has zero Win8+/10+ imports.")
    parser.add_argument("exe", nargs="?", help="Path to Windows .exe / .dll to inspect")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print all imported DLLs and counts")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in synthetic PE verifier tests")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if not args.exe:
        parser.error("Provide path to a Windows PE executable or pass --self-test")

    exe_path = Path(args.exe)
    if not exe_path.is_file():
        print(f"ERROR: File not found: {exe_path}", file=sys.stderr)
        return 2

    res = audit_pe_file(exe_path)
    total_regular = sum(len(v) for v in res.imports.values())
    total_delay = sum(len(v) for v in res.delay_imports.values())

    if args.as_json:
        payload = {
            "ok": res.ok,
            "path": res.path,
            "size_bytes": res.size_bytes,
            "pe_format": res.pe_format,
            "os_version": f"{res.os_version[0]}.{res.os_version[1]}",
            "subsystem": res.subsystem,
            "subsystem_version": f"{res.subsystem_version[0]}.{res.subsystem_version[1]}",
            "regular_dll_count": len(res.imports),
            "regular_import_count": total_regular,
            "delay_dll_count": len(res.delay_imports),
            "delay_import_count": total_delay,
            "dlls": {k: len(v) for k, v in sorted(res.imports.items(), key=lambda kv: kv[0].lower())},
            "delay_dlls": {k: len(v) for k, v in sorted(res.delay_imports.items(), key=lambda kv: kv[0].lower())},
            "violations": res.violations,
        }
        print(json.dumps(payload, indent=2))
        return 0 if res.ok else 1

    print(
        f"PE Audit: {exe_path.name} ({res.size_bytes / (1024 * 1024):.2f} MiB, {res.pe_format}, "
        f"OS {res.os_version[0]}.{res.os_version[1]}, Subsystem {res.subsystem_version[0]}.{res.subsystem_version[1]})"
    )
    print(
        f"Imports:  {total_regular} functions across {len(res.imports)} DLLs "
        f"(delay-load: {total_delay} functions across {len(res.delay_imports)} DLLs)"
    )

    if args.verbose:
        print("Regular Import DLLs:")
        for dll, funcs in sorted(res.imports.items(), key=lambda kv: kv[0].lower()):
            print(f"  - {dll} ({len(funcs)})")
        if res.delay_imports:
            print("Delay-Load Import DLLs:")
            for dll, funcs in sorted(res.delay_imports.items(), key=lambda kv: kv[0].lower()):
                print(f"  - {dll} ({len(funcs)})")

    if res.ok:
        print("RESULT: PASS — ZERO forbidden Windows 8+/10+/UCRT imports found (Windows 7 SP1 x64 clean).")
        return 0

    print(f"RESULT: FAIL — Found {len(res.violations)} Windows 7 compatibility violation(s):", file=sys.stderr)
    for v in res.violations:
        print(f"  * {v}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
