# CMon Pro — Technical Architecture & Reference

CMon Pro is a standalone Linux dynamic-analysis debugger, API call tracer, and reverse-engineering workbench for Windows executables. It executes targets under **GE-Proton** inside an isolated **Bubblewrap (`bwrap`)** sandbox with custom patched Wine DLL overlays, capturing structured JSONL API traces, network/TLS metadata, dropped files, and unpacked in-memory PEs.

---

## 1. High-Level Architecture

```mermaid
flowchart LR
    GUI["CMon GUI / CLI / MCP<br/>(Rust, eframe/egui)"] --> Runner["runner/<br/>(bwrap builder & prefix seeder)"]
    Runner --> Bwrap["Isolated bwrap Sandbox<br/>(--tmpfs /, --unshare-pid/ipc/uts)"]
    Bwrap --> Wine["GE-Proton + Overlays<br/>(ntdll, winhttp, wininet, crypt32, conhost)"]
    Wine --> Trace["trace.jsonl + snapshots/ + discord_ipc.log"]
    Trace --> GUI
    GUI --> Analysis["summary.rs / trace.rs / dynamic_keys.rs / key_lab.rs"]
    GUI --> MCP["mcp.rs<br/>(stdio & HTTP :47321/mcp)"]
```

- **Host Isolation**: The root filesystem inside `bwrap` is a `--tmpfs /` with only read-only system libraries (`/usr`, `/etc/alternatives`, `/etc/ld.so.cache`, `/etc/fonts`, GPU/Vulkan configs). `/home/<user>` is never mounted.
- **Target Mount**: The target executable's directory is bind-mounted at `/target` (read/write allowed next to the `.exe` only).
- **Trace & Snapshot Output**: A per-run directory under `~/.cache/cmon/live-<pid>/` is mounted at `/cmon_out` (`Z:\cmon_out\`).
- **Prefix Seeding**: Each run creates a fresh temporary Wine prefix (`pfx-<pid>-<ns>`) cloned from GE-Proton's `share/default_pfx` (via Btrfs `cp -a --reflink=auto` when available), rewrites relative `lib/wine/...` symlinks to `/proton/lib/wine/...`, links versioned ICU runtime DLLs, links bundled Windows fonts, and installs the sandbox PowerShell shim.

---

## 2. Repository & Module Layout

Total source size in `src/`: **11,729 lines** (17 Rust files, 4 C helper files).

### Rust Core & CLI
| File | Lines | Responsibility |
| --- | ---: | --- |
| `src/main.rs` | 535 | `clap` CLI (`run`, `view`, `flows`, `stats`, `cert`, `gui`, `mcp`) |
| `src/trace.rs` | 332 | JSONL event deserialization, call/return pairing (`PairedCall`), hex-to-ASCII preview, handle/pointer flow tracking (`ValueFlow`, `FlowUse`) |
| `src/summary.rs` | 519 | Static PE direct-syscall scanner (`0F 05` / `0F 34`), library/SDK detection, dynamic HTTP/internet/crypto/graphics classification, hosts/endpoints, injection/anti-debug/HWID fingerprinting |
| `src/api_sigs.rs` | 161 | Embedded Windows API parameter direction/type metadata, return-value hints, and `GetLastError` name lookup |
| `src/mcp.rs` | 830 | Zero-dependency MCP (Model Context Protocol, `2024-11-05`) JSON-RPC 2.0 server supporting both **stdio** (`cmon mcp`) and **loopback HTTP** (`http://127.0.0.1:47321/mcp`) |

### Sandbox Runner (`src/runner/`)
| File | Lines | Responsibility |
| --- | ---: | --- |
| `src/runner/mod.rs` | 1,117 | `RunConfig`, `PreparedRun`, `TerminalLog`, `prepare_bwrap_command()` (mounts, env sanitization, `--hostname`, fake `/etc/machine-id`, fake `/sys/devices/virtual/dmi/id`, proxy/`mitmweb`, decoys, Fake Discord, screenshot conversion, registry import with `wineserver -w`) |
| `src/runner/prefix.rs` | 300 | `seed_default_pfx`, `rewrite_pfx_symlinks`, `copy_dlls`, `link_icu_dlls`, `install_powershell_shim`, `install_windows_fonts`, `is_console_subsystem` |
| `src/runner/cert.rs` | 131 | `fetch_real_cert()` — fetches and inspects real TLS certificates via `openssl s_client` with strict system CA verification |

### Desktop GUI (`src/gui/`)
| File | Lines | Responsibility |
| --- | ---: | --- |
| `src/gui/mod.rs` | 946 | Core types (`CenterTab`, `SidebarTab`, `RightTab`, `RegProfile`), `CMonApp` state, `eframe::App::update`, `Drop` (kills active target process tree, stops MCP & `mitmweb`), `run_gui()`, unit tests |
| `src/gui/settings.rs` | 480 | Persistence for `~/.config/cmon/settings.json`, `proxies.txt`, `reg_profiles.json`; MCP HTTP server start/stop; proxy exit-IP tester; `.reg` profile generator/randomizer |
| `src/gui/runner_ctrl.rs` | 1,164 | `mitmweb` lifecycle (random ports, upstream proxy chaining), `clear_session_state()`, file open/drop, optional IDA-style Load Executable modal, live trace tailer & event pairing, loopback-aware deduplicated cert tailer |
| `src/gui/trace_ui.rs` | 1,339 | Top toolbar, left sidebar (APIs, Callers, DLLs, TIDs), right panel (Inspector with copy buttons, Flow, Hex), virtualized trace table with `Process only` filter, bottom Console, Flows, Stats |
| `src/gui/dropped.rs` | 291 | Explorer for files created inside `drive_c` and preserved `snapshots/` (`[MEMDUMP]`, `[DELETED]`, `[OVERWRITTEN]`) |
| `src/gui/tools.rs` | 1,091 | Collapsible Tools tab: **Startup & Protection**, **Network & TLS Diagnosis**, **Honeypots & Decoys**, **Sandbox Registry Profile** |
| `src/gui/summary_about.rs` | 315 | **Summary** tab and **About** tab |
| `src/gui/dynamic_keys.rs` | 710 | Background scanner for 19 crypto/hash/key types across selectable sources (`API Trace`, `Target .exe`, `Memory Dumps`) |
| `src/gui/key_lab.rs` | 675 | Interactive tester (`Hash Check`, `HMAC`, `Encrypt`, `Decrypt`, `XOR`, `Key / Cert Inspect`, `Base64`, `Hex`) powered by `openssl` + pure Rust, linked directly from **Dynamic Keys** |

### C Helpers & Overlays (`src/*.c` → `overlay/`)
| Source / Binary | Purpose |
| --- | --- |
| `overlay/ntdll.dll` (`proton-wine-src/dlls/ntdll/`) | API relay JSONL tracer, bounded-spinlock writer, `CMON_HIDE_WINE_EXPORTS`, `CMON_FAKE_DEBUGGER`, `CMON_HIDE_WINE_REG`, `CMON_PROTECT_SYS_PROCS`, `CMON_BACKUP_WRITES`, `CMON_DUMP_MEM_DLL` + `CMON_CLEAN_MEM_DLL`, `CMON_VOLUME_SERIAL`, `CMON_MAC_ADDR`, `CMON_BLOCK_SCREENSHOT` + `CMON_SCREEN_IMG` |
| `overlay/winhttp.dll` | WinHTTP certificate metadata reporting (`CMON_CERT_REPORT_LOG`), `WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY` env var handling |
| `overlay/wininet.dll` | WinINet overlay hook support |
| `overlay/crypt32.dll` | ECDSA `CertGetPublicKeyLength()` support (P-256/P-384/P-521) |
| `overlay/conhost.exe` | Raw UTF-8/VT100 passthrough and tty input thread for interactive console targets |
| `src/cmon_fake_discord.c` → `overlay/cmon_fake_discord.exe` | Runs at `AppData\Local\Discord\app-1.0.9168\Discord.exe` (`Chrome_WidgetWin_1`, `"Discord"`), serves `\\.\pipe\discord-ipc-0..9` (`READY`, `GET_USER`, `GET_GUILDS`, `GET_GUILD`, `GET_CHANNELS`, `GET_CHANNEL`, `SET_ACTIVITY`, `SUBSCRIBE`, `UNSUBSCRIBE`, `PING`→`PONG`, `CLOSE`) |
| `src/cmon_decoy.c` → `overlay/cmon_decoy.exe` | Lightweight injectable decoy processes launched at realistic Windows install paths (no `cmon_decoys` path leak) |
| `src/cmon_powershell.c` → `overlay/cmon_powershell.exe` | Installed at `WindowsPowerShell\v1.0\powershell.exe` (`system32` + `syswow64`) to answer `Get-CimInstance` / `Get-WmiObject` queries (`Win32_BaseBoard`, `Win32_BIOS`, `Win32_ComputerSystemProduct`, `Win32_DiskDrive`, `Win32_Processor`, `Win32_ComputerSystem`) using the active profile |
| `src/cmon_proxify.c` → `overlay/cmon_proxify.so` | `LD_PRELOAD` socket proxy redirector (used when `mitmweb` CA mode is not active) |

---

## 3. Sandbox Isolation & Identity Controls

All identity controls apply strictly inside the ephemeral `bwrap` sandbox and never modify the host OS or Steam's GE-Proton installation:

| Layer | Control | Mechanism |
| --- | --- | --- |
| **Registry** | `MachineGuid`, `ProductId`, `ComputerName`, `BIOS*`, `SystemInformation`, `BaseBoard*`, `Disk\Enum`, `Scsi` | Written to `drive_c/cmon_profile.reg`, imported via `wine regedit /s` followed by **`wineserver -w`** inside the same PID namespace so `system.reg` flushes before `bwrap` exits |
| **Hostname** | `GetComputerNameA/W`, `gethostname`, `LOGONSERVER`, `USERDOMAIN` | `bwrap --unshare-uts --hostname <ComputerName>` |
| **Machine ID** | `/etc/machine-id` | Bind-mounts synthetic `prefix_dir/etc_machine_id` derived from `MachineGuid` |
| **DMI / SMBIOS** | `/sys/class/dmi/id/*`, `GetSystemFirmwareTable('RSMB')` | Bind-mounts synthetic `prefix_dir/fake_dmi/` over `/sys/devices/virtual/dmi/id` |
| **Environment** | Host env vars (`USER`, `LOGNAME`, `HOSTNAME`, `PWD`, `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_*`) | Explicitly unset via `--unsetenv`; `USER`, `LOGNAME`, `USERNAME` pinned to `steamuser` |
| **Volume Serial** | `GetVolumeInformationA/W` | Wrapped in `ntdll/relay.c` using `CMON_VOLUME_SERIAL` (derived from `MachineGuid`) |
| **MAC Address** | `GetAdaptersInfo`, `GetAdaptersAddresses` | Wrapped in `ntdll/relay.c` using `CMON_MAC_ADDR` (verified x64 offsets: `404/408` and `88/80`) |
| **WMI / PowerShell** | `Get-CimInstance`, `Get-WmiObject` | Answered by `overlay/cmon_powershell.exe` from `CMON_*` env vars |
| **Wine Exports** | `wine_get_version`, `wine_get_build_id`, `wine_get_host_version`, `wine_get_unix_file_name` | Hidden from the target `.exe` only when `CMON_HIDE_WINE_EXPORTS=1` |

---

## 4. Environment Variables (Runner → Overlays)

| Variable | Effect |
| --- | --- |
| `CMON_TRACE=1` | Enables JSONL API tracing |
| `CMON_LOG` | NT path for output JSONL (`\??\Z:\cmon_out\trace.jsonl`) |
| `CMON_TARGET` | Restricts tracing to one executable name (omitted when **Trace Children** / `--trace-all` is enabled) |
| `CMON_FILTER` / `CMON_EXCLUDE` | Comma-separated DLL allowlist / blocklist |
| `CMON_INCLUDE_NTDLL=1` | Includes `ntdll` exports in trace |
| `CMON_EXCLUDE_NOISY=1` | Suppresses high-volume allocation/time/query APIs |
| `CMON_BACKUP_WRITES=1` | Snapshots files before `DeleteFileW` / overwriting `CreateFileW` |
| `CMON_DUMP_MEM_DLL=1` | Dumps large `MEM_PRIVATE` executable allocations (`VirtualProtect` ≥ 16 KB) and unbacked callers (`LoadLibrary*`, `GetProcAddress`, `WinHttpOpen`, `InternetOpen*`, `WSAStartup`, `RegOpenKeyExW`) |
| `CMON_CLEAN_MEM_DLL=1` | Realigns section offsets to `VirtualAddress`, updates `ImageBase`, resets IAT (`FirstThunk ← OriginalFirstThunk`), and picks `.dll` vs `.exe` via `IMAGE_FILE_DLL` |
| `CMON_BLOCK_SCREENSHOT=1` | Replaces `BitBlt`/`StretchBlt`/`PrintWindow` with black or `CMON_SCREEN_IMG`, blocks `CF_BITMAP`/`CF_DIB`/`CF_DIBV5` clipboard reads, drops `VK_SNAPSHOT`, disables Magnifier callback |
| `CMON_SCREEN_IMG` | NT path to top-down 32-bit BGRA raw bitmap (`[u32 w][u32 h][BGRA...]`) |
| `CMON_HIDE_WINE_EXPORTS=1` | Hides `wine_get_*` exports from target `.exe` |
| `CMON_HIDE_WINE_REG=1` | Hides Wine registry subkeys and filters `winedevice.exe` from `Process32*` |
| `CMON_FAKE_DEBUGGER=1` | Sets `PEB->BeingDebugged = 1` and returns `TRUE` from `IsDebuggerPresent` |
| `CMON_PROTECT_SYS_PROCS=1` | Denies `OpenProcess(PROCESS_DUP_HANDLE)` against low system PIDs (`<= 0x100`) |
| `CMON_VOLUME_SERIAL` / `CMON_MAC_ADDR` | Synthetic volume serial hex and MAC address |
| `CMON_DISCORD_*` | Fake Discord user, ID, avatar, log path, `GUILDS` (`name:id;...`), and `CHANNELS` (`name:id:guild_id;...`) |

---

## 5. MCP Server (`src/mcp.rs`)

CMon exposes the same JSON-RPC 2.0 MCP interface (`protocolVersion: "2024-11-05"`) over two transports:
- **Stdio**: `target/release/cmon mcp`
- **HTTP** *(enabled by default inside GUI)*: `http://127.0.0.1:47321/mcp` (`GET /health` for liveness). Toggleable and port-configurable under **Tools → Startup Options**.

### Exposed Tools
| Tool | Purpose |
| --- | --- |
| `cmon_list_traces` | Lists recent `~/.cache/cmon/live-*` runs with sizes and snapshot counts |
| `cmon_run` | Launches a Windows `.exe` in the sandbox with configurable tracing/dump/decoy flags and timeout |
| `cmon_summary` | Returns structured `TargetSummary` JSON (syscalls, libs, hosts, endpoints, HWID, injection, anti-debug, file activity) |
| `cmon_query_calls` | Filters paired calls (`fn`, `dll`, `caller`, `follow`, `search`, `tid`, `process_only`, `errors_only`, `has_buf_only`, `offset`, `limit`) |
| `cmon_get_call` | Fetches full call record plus decoded `buf_in_ascii` and `buf_out_ascii` |
| `cmon_flows` | Tracks returned handles/pointers across downstream calls |
| `cmon_list_dumps` | Lists `[MEMDUMP]`, `[DELETED]`, and `[OVERWRITTEN]` files in `snapshots/` |
| `cmon_cert_inspect` | Fetches and reports the real TLS certificate using strict CA verification |

### MCP Client Configuration (stdio)
```json
{
  "mcpServers": {
    "cmon": {
      "command": "/home/phuree/Documents/Projects/CMon/target/release/cmon",
      "args": ["mcp"]
    }
  }
}
```

---

## 6. Dynamic Keys & Key Lab

- **`Dynamic Keys`** (`src/gui/dynamic_keys.rs`): background-threaded scanner covering 19 algorithm/key types (Ed25519, X25519, RSA, ECDSA/ECDH, DSA, DH, AES, ChaCha20, Salsa20, DES/3DES, RC4, Blowfish/Twofish/Serpent, SHA-2, SHA-1/MD5, BLAKE2/3, HMAC/KDF, PEM/DER, DPAPI, Hex/Base64 candidates) across selectable sources (`API Trace`, `Target .exe`, `Memory Dumps`). Stores exact raw bytes in `key_hex`, suppresses `CryptAcquireContext*` provider-name noise, and sorts real key blobs first.
- **`Key Lab`** (`src/gui/key_lab.rs`): interactive tester supporting 10 hash/HMAC algorithms, 20 symmetric cipher modes (automatic `-provider legacy` for `DES`/`RC4`/`Blowfish`), repeating-key XOR, Base64/Hex encode/decode, and `Key / Cert Inspect` (`openssl x509` / `pkey` / `asn1parse`). One-click **`→ Key Lab`** auto-detects the algorithm and loads `key_hex`.

---

## 7. CLI Reference

```sh
# Desktop GUI (optionally load an existing trace)
target/release/cmon gui [trace.jsonl]

# Headless sandbox run
target/release/cmon run target.exe --net --filter kernel32,winhttp,ws2_32 --log out.jsonl --summary --print --limit 50

# Inspect saved traces
target/release/cmon view out.jsonl --dll winhttp --errors-only --limit 50
target/release/cmon flows out.jsonl --min-uses 2
target/release/cmon stats out.jsonl

# Strict TLS certificate inspection
target/release/cmon cert example.com:443

# MCP stdio server
target/release/cmon mcp
```

---

## 8. Configuration Files & Build Commands

### User Data Paths
- `~/.config/cmon/settings.json` — startup options, MCP enable/port, Fake Discord (user/ID/token/avatar/guilds/channels), PC Trust app selection, enabled decoys, screenshot replacement mode/path, default registry profile
- `~/.config/cmon/proxies.txt` — saved proxy URLs
- `~/.config/cmon/reg_profiles.json` — backed-up Sandbox Registry Profiles
- `~/.cache/cmon/` — trace sessions (`live-*`), temporary prefixes (`pfx-*`), and auto-fetched real certs (`fetched-*.pem`)

### Build & Test
```sh
# Rust unit tests & release build
cargo test
cargo build --release

# Rebuild C sandbox helpers (requires x86_64-w64-mingw32-gcc)
x86_64-w64-mingw32-gcc -O2 -Wall -s -mwindows -o overlay/cmon_fake_discord.exe src/cmon_fake_discord.c
x86_64-w64-mingw32-gcc -O2 -Wall -s -o overlay/cmon_powershell.exe src/cmon_powershell.c

# Rebuild ntdll.dll overlay (requires configured proton-wine-build/)
cd proton-wine-build && make -j$(nproc) dlls/ntdll/x86_64-windows/ntdll.dll
cp dlls/ntdll/x86_64-windows/ntdll.dll ../overlay/ntdll.dll
```
