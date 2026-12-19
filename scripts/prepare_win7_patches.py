#!/usr/bin/env python3
"""
Stages minimal Windows 7 SP1 compatibility patches for Horizon Rust builds
(`windows-link`, optional `windows-result` 0.1.x, optional `static_vcruntime` 3.x)
and generates `cargo-win7.toml` with YY-Thunks v1.2.3 (`YY_Thunks_for_Win7.obj`).
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
from pathlib import Path
from typing import List, Optional


def find_cargo_home() -> Path:
    env_home = os.environ.get("CARGO_HOME")
    if env_home:
        return Path(env_home)
    return Path.home() / ".cargo"


def find_locked_versions(lock_text: str, crate_name: str, major_minor_prefix: str) -> List[str]:
    pattern = re.compile(
        r'name = "' + re.escape(crate_name) + r'"\s*\nversion = "([^"]+)"'
    )
    return [m.group(1) for m in pattern.finditer(lock_text) if m.group(1).startswith(major_minor_prefix)]


def locate_registry_crate(cargo_home: Path, crate_name: str, version: str) -> Path:
    reg_src = cargo_home / "registry" / "src"
    if not reg_src.is_dir():
        raise FileNotFoundError(
            f"Cargo registry source cache not found at {reg_src}. Run `cargo fetch --locked` first."
        )
    target_dirname = f"{crate_name}-{version}"
    for index_dir in sorted(reg_src.iterdir()):
        candidate = index_dir / target_dirname
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        f"Crate {target_dirname} not found in {reg_src}. Run `cargo fetch --locked` first."
    )


def copy_clean_tree(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    ok_marker = dst / ".cargo-ok"
    if ok_marker.exists():
        ok_marker.unlink()


def ensure_staged_tree(src: Path, dst: Path, stamp: str, patch_fn) -> bool:
    marker = dst / ".win7-patch-stamp"
    if dst.is_dir() and marker.is_file() and marker.read_text(encoding="utf-8").strip() == stamp:
        return False
    copy_clean_tree(src, dst)
    patch_fn(dst)
    marker.write_text(stamp + "\n", encoding="utf-8")
    return True


def patch_windows_link(crate_dir: Path) -> None:
    lib_rs = crate_dir / "src" / "lib.rs"
    text = lib_rs.read_text(encoding="utf-8")
    rewrite_arms = (
        "    (\"combase.dll\" $abi:literal fn CoTaskMemAlloc $($rest:tt)*) => (\n"
        "        $crate::link!(\"ole32.dll\" $abi fn CoTaskMemAlloc $($rest)*);\n"
        "    );\n"
        "    (\"combase.dll\" $abi:literal fn CoTaskMemFree $($rest:tt)*) => (\n"
        "        $crate::link!(\"ole32.dll\" $abi fn CoTaskMemFree $($rest)*);\n"
        "    );\n"
        "    (\"combase.dll\" $abi:literal fn CoCreateFreeThreadedMarshaler $($rest:tt)*) => (\n"
        "        $crate::link!(\"ole32.dll\" $abi fn CoCreateFreeThreadedMarshaler $($rest)*);\n"
        "    );\n"
    )
    anchor = "macro_rules! link {\n"
    if anchor not in text:
        raise RuntimeError(f"Expected `macro_rules! link!` not found in {lib_rs}")
    out_parts: List[str] = []
    pos = 0
    patched = 0
    while True:
        idx = text.find(anchor, pos)
        if idx == -1:
            out_parts.append(text[pos:])
            break
        prefix_window = text[max(0, idx - 120) : idx]
        out_parts.append(text[pos : idx + len(anchor)])
        if "cfg(not(windows))" not in prefix_window:
            out_parts.append(rewrite_arms)
            patched += 1
        pos = idx + len(anchor)
    if patched == 0:
        raise RuntimeError(f"Did not patch any Windows `macro_rules! link!` arm in {lib_rs}")
    lib_rs.write_text("".join(out_parts), encoding="utf-8")


def patch_windows_result_01(crate_dir: Path) -> None:
    error_rs = crate_dir / "src" / "error.rs"
    text = error_rs.read_text(encoding="utf-8")
    old_call = "                RoOriginateErrorW(code.0, message.len() as u32, message.as_ptr());"
    if old_call not in text:
        return
    new_call = (
        "                #[cfg(not(windows_slim_errors))]\n"
        "                RoOriginateErrorW(code.0, message.len() as u32, message.as_ptr());\n"
        "                #[cfg(windows_slim_errors)]\n"
        "                let _ = &message;"
    )
    error_rs.write_text(text.replace(old_call, new_call, 1), encoding="utf-8")


def patch_static_vcruntime_3(crate_dir: Path) -> None:
    lib_rs = crate_dir / "src" / "lib.rs"
    text = lib_rs.read_text(encoding="utf-8")
    old_block = (
        '\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:libucrt.lib");\n'
        '\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:libucrtd.lib");\n'
        '\t// Set the libraries we want.\n'
        '\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libcmt.lib");\n'
        '\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libvcruntime.lib");\n'
        '\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:ucrt.lib");'
    )
    if old_block not in text:
        return
    new_block = (
        '\tlet is_win7 = env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("win7");\n'
        '\tif is_win7 {\n'
        '\t\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:ucrt.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:ucrtd.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:libucrtd.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libcmt.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libvcruntime.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libucrt.lib");\n'
        '\t} else {\n'
        '\t\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:libucrt.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/NODEFAULTLIB:libucrtd.lib");\n'
        '\t\t// Set the libraries we want.\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libcmt.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:libvcruntime.lib");\n'
        '\t\tprintln!("cargo:rustc-link-arg=/DEFAULTLIB:ucrt.lib");\n'
        '\t}'
    )
    lib_rs.write_text(text.replace(old_block, new_block, 1), encoding="utf-8")


def toml_escape_path(p: Path) -> str:
    return str(p.resolve()).replace("\\", "/")


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage Win7 crate patches for Horizon Rust.")
    parser.add_argument("--manifest-dir", required=True)
    parser.add_argument("--yy-thunks-obj", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    manifest_dir = Path(args.manifest_dir).resolve()
    lock_path = manifest_dir / "Cargo.lock"
    if not lock_path.is_file():
        raise FileNotFoundError(f"Cargo.lock not found at {lock_path}")

    yy_obj = Path(args.yy_thunks_obj).resolve()
    if not yy_obj.is_file():
        raise FileNotFoundError(f"YY_Thunks_for_Win7.obj not found at {yy_obj}")

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    lock_text = lock_path.read_text(encoding="utf-8")
    cargo_home = find_cargo_home()

    wl_entries: List[tuple[str, Path]] = []
    for wl_ver in sorted(set(find_locked_versions(lock_text, "windows-link", ""))):
        wl_src = locate_registry_crate(cargo_home, "windows-link", wl_ver)
        wl_dst = out_dir / f"windows-link-{wl_ver}"
        changed = ensure_staged_tree(wl_src, wl_dst, f"windows-link-{wl_ver}-v1", patch_windows_link)
        print(f"{'Patched' if changed else 'Reusing'} windows-link {wl_ver} -> {wl_dst}")
        wl_entries.append(("windows-link-" + wl_ver.replace(".", "-"), wl_dst))

    wr_dst: Optional[Path] = None
    wr_versions = find_locked_versions(lock_text, "windows-result", "0.1.")
    if wr_versions:
        wr_ver = wr_versions[0]
        wr_src = locate_registry_crate(cargo_home, "windows-result", wr_ver)
        wr_dst = out_dir / f"windows-result-{wr_ver}"
        ensure_staged_tree(wr_src, wr_dst, f"windows-result-{wr_ver}-v1", patch_windows_result_01)
        print(f"Staged windows-result {wr_ver} -> {wr_dst}")

    sv_dst: Optional[Path] = None
    sv_versions = find_locked_versions(lock_text, "static_vcruntime", "3.")
    if sv_versions:
        sv_ver = sv_versions[0]
        sv_src = locate_registry_crate(cargo_home, "static_vcruntime", sv_ver)
        sv_dst = out_dir / f"static_vcruntime-{sv_ver}"
        ensure_staged_tree(sv_src, sv_dst, f"static_vcruntime-{sv_ver}-v1", patch_static_vcruntime_3)
        print(f"Staged static_vcruntime {sv_ver} -> {sv_dst}")

    config_lines = [
        "# Auto-generated by scripts/prepare_win7_patches.py",
        "[target.x86_64-win7-windows-msvc]",
        "rustflags = [",
        '  "--cfg=windows_slim_errors",',
        '  "-C", "target-feature=+crt-static",',
        f'  "-C", "link-arg={toml_escape_path(yy_obj)}",',
        "]",
    ]
    if wl_entries or wr_dst is not None or sv_dst is not None:
        config_lines.append("")
        config_lines.append("[patch.crates-io]")
        for key, wl_dst in wl_entries:
            config_lines.append(f'{key} = {{ package = "windows-link", path = "{toml_escape_path(wl_dst)}" }}')
        if wr_dst is not None:
            config_lines.append(f'windows-result = {{ path = "{toml_escape_path(wr_dst)}" }}')
        if sv_dst is not None:
            config_lines.append(f'static_vcruntime = {{ path = "{toml_escape_path(sv_dst)}" }}')

    cfg_path = out_dir / "cargo-win7.toml"
    cfg_path.write_text("\n".join(config_lines) + "\n", encoding="utf-8")
    print(f"Wrote Win7 Cargo config -> {cfg_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
