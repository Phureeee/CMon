# CMon

[![CI](https://github.com/Phureeee/CMon/actions/workflows/ci.yml/badge.svg)](https://github.com/Phureeee/CMon/actions/workflows/ci.yml)
[![License: Non-Commercial](https://img.shields.io/badge/License-Non--Commercial-crimson.svg)](LICENSE)
[![Platform: Linux x64](https://img.shields.io/badge/Platform-Linux%20x64-blue.svg)](#requirements)

> **Note from the author (Phuree):**
> Hey, this is the owner of this project, Phuree. I originally kept this project private for personal use, but today I thought things over — I don't care anymore about what money it could make or anything like that. This tool can catch multiple C2 executables, malware, and even cheat programs. Have fun with my project! I might update it whenever I feel like it, though I'm feeling pretty down right now so we'll see.

**CMon** is a Linux desktop debugger, API call tracer, and dynamic analysis workbench for Windows executables. It runs targets inside an isolated **Bubblewrap (`bwrap`)** sandbox under **GE-Proton** with custom Wine DLL overlays and records structured Win32/NT API calls in JSONL format.

## Key Features

- **Live API Tracing & Inspector** — Real-time JSONL trace viewer with search, DLL/process filters, call-argument decoding, return values, `GetLastError`, and value-flow tracking across handles and pointers.
- **Sandbox & Privacy Hardening** — Isolated `bwrap` PID/IPC/UTS namespaces, synthetic hostname, `/etc/machine-id`, DMI/SMBIOS spoofing, volume serial & MAC spoofing, screenshot capture replacement (black or custom image), and Wine/VM/debugger environment controls.
- **PC Profiler (Persistent Prefixes & HWID)** — Create named persistent Wine prefixes with randomized HWID/registry profiles so downloaded files, self-updates, and `AppData` persist across runs.
- **Dump & Bump + IDAPython Export** — Automatically dumps manually-mapped/unpacked PEs from memory (with re-dump once `.text` decrypts), dumps the live target image from `/proc/<pid>/mem` with section/IAT fixups and OEP detection, and exports `*_ida_fix.py` scripts to rename traced packer/VMProtect call stubs in IDA.
- **Dynamic Keys & Key Lab** — Scans API traces, binaries, memory dumps, and live process memory for cryptographic keys, S-boxes, and ChaCha20/AES/Ed25519/Curve25519 states, with an interactive Key Lab for hashing, symmetric encryption/decryption, XOR, and X.509/ASN.1 inspection.
- **ProcMod** — Dedicated view for target registry modifications (`SET`/`ADD`/`DEL`/`READ`/`OPEN`/`ENUM`) and PowerShell/CMD/process launches.
- **Traffic Inspection (`mitmweb`)** — Built-in `mitmweb` integration with automatic TLS certificate capture/sync and `cmon_proxify.so` support for HTTP/HTTPS and raw TCP sockets.
- **Built-in MCP Server** — Exposes trace querying, summaries, value flows, dumps, and certificate inspection over stdio (`cmon mcp`) and loopback HTTP (`http://127.0.0.1:47321/mcp`) for AI coding agents.

## Quick Start

### 1. Build & Open the Bundled Sample Trace

No Proton or Windows binary is needed to build CMon and explore a saved trace:

```sh
cargo build --release --locked
./target/release/cmon gui tests/sample_trace.jsonl
```

CLI commands for terminal inspection:

```sh
./target/release/cmon view tests/sample_trace.jsonl --limit 10
./target/release/cmon stats tests/sample_trace.jsonl
```

### 2. Live Tracing Requirements

For running Windows `.exe` / `.dll` targets live on Linux:

- **Bubblewrap** (`bwrap`)
- **GE-Proton 11-19** (default lookup: `~/.local/share/Steam/compatibilitytools.d/GE-Proton11-19-x86_64/files`, or override via `CMON_PROTON_DIR=/path/to/GE-Proton/files`)
- Optional: `mitmweb` (for HTTP/HTTPS/TCP traffic inspection), `openssl` (for Key Lab & cert sync)

Launch the desktop app:

```sh
./target/release/cmon gui
```

Drop a `.exe` or `.dll` onto the window or click **Open .exe** to start tracing.

## Proton and Wine Overlays

| Component | Purpose |
| --- | --- |
| [Valve Proton](https://github.com/ValveSoftware/Proton) | Upstream compatibility project on which GE-Proton is based |
| [GE-Proton 11-19](https://github.com/GloriousEggroll/proton-ge-custom/releases/tag/GE-Proton11-19) | Runtime expected by the Linux launcher |
| [Valve Wine at `7f082c6`](https://github.com/ValveSoftware/wine/tree/7f082c6bc0fefc57c20b6081f65046a22ee8441e) | Base source for the local Wine patches, pinned in [proton-wine-src](proton-wine-src) |

Prebuilt runtime overlays live in [overlay/](overlay/), so the Wine submodule is **optional** for building the Rust binary and running CMon.

To inspect or verify the Wine source patches on a fresh clone:

```sh
git submodule update --init --depth 1 proton-wine-src
git -C proton-wine-src apply --check ../patches/current-wine.patch
```

## Project Structure

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Full technical architecture, module map, overlay reference, environment variables, MCP server API, and build commands.
- [src/](src/) — Rust GUI (`src/gui/`), CLI (`src/main.rs`), sandbox runner (`src/runner/`), trace engine (`src/trace.rs`), and MCP server (`src/mcp.rs`).
- [overlay/](overlay/) — Custom Wine DLL/EXE overlays and `cmon_proxify.so`.
- [patches/](patches/) — Combined Wine source patch (`current-wine.patch`).
- [assets/](assets/) — App icon and Windows API signature definitions.
- [tests/](tests/) — Sample trace files and test fixtures.
- [scripts/](scripts/) — Helper scripts for sandboxing and rebuilding `overlay/ntdll.dll`.

## Testing

```sh
cargo test --release --locked
```

## License

CMon is released under the [CMon Non-Commercial License](LICENSE) — free for personal, educational, and research use; **commercial use and resale are prohibited**. Wine patches in [patches/](patches/) remain licensed under **LGPL-2.1-or-later** per upstream Wine.
