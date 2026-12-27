# CMon

CMon is a Linux debugger and trace viewer for Windows programs. It runs a program under GE-Proton in a Bubblewrap sandbox and records Windows API calls in a JSONL file. The desktop app and command-line tools can also open saved traces.

## Open a sample trace

From the project root, use a Rust toolchain with Cargo and a Linux desktop environment. The bundled sample lets you try CMon without installing Proton or launching a Windows program.

```sh
cargo build --release --locked
target/release/cmon gui tests/sample_trace.jsonl
```

In **Trace**, select a call to inspect its arguments, return value, and last error. **Summary** lists hosts and request paths found in the trace. A path can appear before a request is sent. The WinHTTP counts show which API calls succeeded or failed.

For terminal use, these commands print the first ten calls and the trace statistics.

```sh
target/release/cmon view tests/sample_trace.jsonl --limit 10
target/release/cmon stats tests/sample_trace.jsonl
```

## Proton and Wine

| Component | CMon uses it for |
| --- | --- |
| [Valve Proton](https://github.com/ValveSoftware/Proton) | Upstream compatibility project on which GE-Proton is based |
| [GE-Proton 11-19](https://github.com/GloriousEggroll/proton-ge-custom/releases/tag/GE-Proton11-19) | Runtime expected by the Linux launcher |
| [Valve Wine at `7f082c6`](https://github.com/ValveSoftware/wine/tree/7f082c6bc0fefc57c20b6081f65046a22ee8441e) | Base source for the local Wine changes, pinned in [proton-wine-src](proton-wine-src) |

For live runs, CMon needs Bubblewrap (`bwrap`) and the GE-Proton runtime. The default path is `~/.local/share/Steam/compatibilitytools.d/GE-Proton11-19-x86_64/files`. If you installed it elsewhere, set `CMON_PROTON_DIR` to the directory containing `bin/wine`. Run `target/release/cmon gui` to open the desktop app.

The repository includes the runtime files in [overlay/](overlay/). The Wine submodule is optional for building the Rust app and opening traces.

## Inspect the Wine changes

In a fresh clone, fetch the pinned source and check that the current patch applies.

```sh
git submodule update --init --depth 1 proton-wine-src
git -C proton-wine-src apply --check ../patches/current-wine.patch
```

[current-wine.patch](patches/current-wine.patch) contains the combined Wine source changes against the pinned revision. The numbered patches are earlier snapshots that overlap with it. Applying the combined patch leaves local changes in the submodule. Git will show `proton-wine-src` as modified.

## Project files

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) contains the full technical architecture, module map, overlay reference, environment variables, MCP server API, and build commands.
- [src/](src/) contains the Rust GUI, CLI, sandbox launcher, and trace analysis code.
- [assets/](assets/) contains the app icon and Windows API signature data.
- [tests/](tests/) includes example traces and a Windows file I/O test program.
- [scripts/](scripts/) contains the sandbox launcher script and an ntdll build helper that expects a configured local Wine build tree.

Run `cargo test --release --locked` to check trace ingestion, filtering, and summary behavior.
