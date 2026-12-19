# horizon-win7

Automated Windows 7 SP1 x64 compatibility builds of [horizon-rust/horizon](https://github.com/horizon-rust/horizon).

## Attribution & License

This repository does **not** fork or copy Horizon source code. Each CI run downloads the official `horizon-source.tar.gz` and `horizon-windows-x64.zip` from `horizon-rust/horizon` Releases, applies minimal staging-time Windows 7 compatibility patches (`windows-link` `combase.dll` -> `ole32.dll`, optional `windows-result` `windows_slim_errors`, and [YY-Thunks](https://github.com/Chuyu-Team/YY-Thunks) v1.2.3), builds `horizon-prepare.exe` and `horizon-client.exe` (with `--no-default-features --features audio,horizon-extras` to drop WinRT controller imports) against `x86_64-win7-windows-msvc` + `nightly-2026-12-17`, and verifies zero Win8+/10+/UCRT imports using `scripts/verify_win7_pe.py`.

All upstream Horizon binaries remain licensed under **LGPL-3.0-or-later** (see [LICENSE](LICENSE)).

## Runtime Notes for Windows 7 SP1

- Rendering requires a GPU driver supporting **Vulkan** or **OpenGL** (DirectX 12 is unavailable on Windows 7).
- Resource preparation runs Java 25 with `-XX:+UseG1GC` (HotSpot ZGC requires Windows 10 1803+).
- Asset archive metadata (`research-lock.json` and bundled files) is preserved from the matching upstream `horizon-windows-x64.zip`.
