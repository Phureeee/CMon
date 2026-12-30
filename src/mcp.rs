use crate::runner;
use crate::summary;
use crate::trace::{build_value_flows, hex_to_ascii_preview, load_paired_calls, normalize_hex};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROTOCOL_VERSION: &str = "2024-11-05";

fn cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("cmon")
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn err_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn tool_text(val: &Value) -> Value {
    let text = serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_error(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

fn tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "cmon_list_traces",
                "description": "List recent CMon live trace runs in ~/.cache/cmon/ with sizes, executable hints, and snapshot/memdump counts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "description": "Maximum traces to return (default 20)" }
                    }
                }
            },
            {
                "name": "cmon_run",
                "description": "Launch a Windows .exe inside CMon's isolated GE-Proton bwrap sandbox, capture its API trace JSONL, and return trace path, exit code, and dumped snapshots.",
                "inputSchema": {
                    "type": "object",
                    "required": ["exe"],
                    "properties": {
                        "exe": { "type": "string", "description": "Path to the Windows .exe to run" },
                        "args": { "type": "array", "items": { "type": "string" }, "description": "Optional arguments passed to the .exe" },
                        "filter": { "type": "string", "description": "Comma-separated DLL allowlist (e.g. kernel32,advapi32,winhttp,ws2_32,user32,gdi32)" },
                        "exclude": { "type": "string", "description": "Comma-separated DLL blocklist" },
                        "log": { "type": "string", "description": "Output trace.jsonl path (defaults to ~/.cache/cmon/live-mcp-<ts>/trace.jsonl)" },
                        "net": { "type": "boolean", "description": "Allow network access inside sandbox (default false)" },
                        "proxy": { "type": "string", "description": "Optional HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)" },
                        "trace_all": { "type": "boolean", "description": "Trace child processes with different .exe names (default false)" },
                        "dump_mem_dll": { "type": "boolean", "description": "Auto-dump mapped PE (.dll/.exe) allocations (default true)" },
                        "clean_mem_dll": { "type": "boolean", "description": "Realign sections, update ImageBase, and reset IAT on dumped PEs (default true)" },
                        "block_screenshot": { "type": "boolean", "description": "Replace screen captures with black/custom image (default true)" },
                        "fake_debugger": { "type": "boolean", "description": "Return TRUE from IsDebuggerPresent (default false)" },
                        "fake_discord": { "type": "boolean", "description": "Enable Fake Discord RPC pipe and LevelDB canaries (default false)" },
                        "pc_trust": { "type": "boolean", "description": "Enable PC Trust decoy apps/profiles (default false)" },
                        "hide_wine_exports": { "type": "boolean", "description": "Hide ntdll wine_get_* exports from target .exe (default true)" },
                        "xvfb": { "type": "boolean", "description": "Run under virtual X11 display (default true)" },
                        "timeout_secs": { "type": "integer", "description": "Optional timeout in seconds before terminating the sandboxed run (default 60)" }
                    }
                }
            },
            {
                "name": "cmon_summary",
                "description": "Analyze a CMon JSONL trace and return a structured summary: direct syscalls, detected libraries, HTTP/network/crypto modules, hosts, endpoints, injection/anti-debug APIs, HWID/fingerprint methods, and file activity.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trace"],
                    "properties": {
                        "trace": { "type": "string", "description": "Path to trace.jsonl" },
                        "exe": { "type": "string", "description": "Optional path to the target .exe for static PE scanning (syscalls, etc.)" }
                    }
                }
            },
            {
                "name": "cmon_query_calls",
                "description": "Filter and list paired API calls from a CMon JSONL trace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trace"],
                    "properties": {
                        "trace": { "type": "string", "description": "Path to trace.jsonl" },
                        "fn": { "type": "string", "description": "Function name substring (case-insensitive)" },
                        "dll": { "type": "string", "description": "DLL name substring (case-insensitive)" },
                        "caller": { "type": "string", "description": "Caller module+offset substring (case-insensitive)" },
                        "follow": { "type": "string", "description": "Follow a specific hex handle/pointer across args and returns" },
                        "search": { "type": "string", "description": "Search substring in api name, args, or decoded buffers" },
                        "tid": { "type": "integer", "description": "Only return calls from this thread ID" },
                        "process_only": { "type": "boolean", "description": "Hide calls originating from .dll modules (show only target .exe callers)" },
                        "errors_only": { "type": "boolean", "description": "Only return calls with non-zero LastError (gle != 0)" },
                        "has_buf_only": { "type": "boolean", "description": "Only return calls that captured buf_in or buf_out" },
                        "offset": { "type": "integer", "description": "Skip this many matching calls (default 0)" },
                        "limit": { "type": "integer", "description": "Maximum matching calls to return (default 50, max 500)" }
                    }
                }
            },
            {
                "name": "cmon_get_call",
                "description": "Fetch full details of a single paired API call by call ID, including decoded buf_in and buf_out ASCII previews.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trace", "id"],
                    "properties": {
                        "trace": { "type": "string", "description": "Path to trace.jsonl" },
                        "id": { "type": "integer", "description": "Call ID" }
                    }
                }
            },
            {
                "name": "cmon_flows",
                "description": "Track handle, pointer, and buffer value flows across API calls in a CMon JSONL trace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trace"],
                    "properties": {
                        "trace": { "type": "string", "description": "Path to trace.jsonl" },
                        "min_uses": { "type": "integer", "description": "Minimum number of downstream uses (default 1)" },
                        "fn": { "type": "string", "description": "Producer function substring" },
                        "value": { "type": "string", "description": "Hex handle/pointer filter" },
                        "limit": { "type": "integer", "description": "Max flows to return (default 30)" }
                    }
                }
            },
            {
                "name": "cmon_list_dumps",
                "description": "List captured snapshots and memory-dumped PEs ([MEMDUMP], [DELETED], [OVERWRITTEN]) for a trace run.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trace"],
                    "properties": {
                        "trace": { "type": "string", "description": "Path to trace.jsonl" }
                    }
                }
            },
            {
                "name": "cmon_cert_inspect",
                "description": "Inspect the real TLS certificate presented by a host[:port] using strict CA verification.",
                "inputSchema": {
                    "type": "object",
                    "required": ["target"],
                    "properties": {
                        "target": { "type": "string", "description": "Hostname or host:port (e.g. example.com or example.com:443)" }
                    }
                }
            }
        ]
    })
}

fn str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn bool_arg(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn list_snapshots(trace_path: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(parent) = trace_path.parent() else {
        return out;
    };
    let snap_dir = parent.join("snapshots");
    let Ok(entries) = std::fs::read_dir(&snap_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let kind = if name.contains("_mem_") {
                    "memdump"
                } else if name.contains("_del_") {
                    "deleted"
                } else if name.contains("_ovr_") {
                    "overwritten"
                } else {
                    "snapshot"
                };
                out.push(json!({
                    "name": name,
                    "kind": kind,
                    "size": meta.len(),
                    "path": p.display().to_string()
                }));
            }
        }
    }
    out.sort_by(|a, b| {
        a.get("name")
            .and_then(|v| v.as_str())
            .cmp(&b.get("name").and_then(|v| v.as_str()))
    });
    out
}

fn call_tool(name: &str, args: &Value) -> Value {
    match name {
        "cmon_list_traces" => {
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let dir = cache_dir();
            let mut items: Vec<(SystemTime, Value)> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if !fname.starts_with("live-") || !p.is_dir() {
                        continue;
                    }
                    let trace = p.join("trace.jsonl");
                    if !trace.is_file() {
                        continue;
                    }
                    let meta = match trace.metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                    let mtime_secs = mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let snaps = list_snapshots(&trace);
                    items.push((
                        mtime,
                        json!({
                            "run": fname,
                            "trace_path": trace.display().to_string(),
                            "size_bytes": meta.len(),
                            "modified_unix": mtime_secs,
                            "snapshot_count": snaps.len()
                        }),
                    ));
                }
            }
            items.sort_by(|a, b| b.0.cmp(&a.0));
            let traces: Vec<Value> = items.into_iter().take(limit).map(|(_, v)| v).collect();
            tool_text(&json!({ "traces": traces }))
        }
        "cmon_run" => {
            let Some(exe_str) = str_arg(args, "exe") else {
                return tool_error("Missing required argument: exe");
            };
            let exe = PathBuf::from(&exe_str);
            if !exe.is_file() {
                return tool_error(format!("Target executable not found: {}", exe.display()));
            }
            let log_path = if let Some(l) = str_arg(args, "log") {
                PathBuf::from(l)
            } else {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let run_dir = cache_dir().join(format!("live-mcp-{}", ts));
                let _ = std::fs::create_dir_all(run_dir.join("snapshots"));
                run_dir.join("trace.jsonl")
            };
            let extra_args: Vec<String> = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let xvfb = bool_arg(args, "xvfb", true);
            let timeout_secs = args.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(60);

            let cfg = runner::RunConfig {
                exe,
                args: extra_args,
                log_path: log_path.clone(),
                proton_dir: None,
                prefix_dir: None,
                filter: str_arg(args, "filter"),
                exclude: str_arg(args, "exclude"),
                include_ntdll: false,
                trace_all: bool_arg(args, "trace_all", false),
                use_dxvk: true,
                allow_net: bool_arg(args, "net", false),
                show_display: !xvfb,
                capture_terminal_stderr: false,
                use_xvfb: xvfb,
                proxy_url: str_arg(args, "proxy"),
                reg_file: None,
                fake_debugger: bool_arg(args, "fake_debugger", false),
                insecure_tls: false,
                block_screenshot: bool_arg(args, "block_screenshot", true),
                screenshot_image: None,
                fake_processes: Vec::new(),
                fake_discord: bool_arg(args, "fake_discord", false),
                fake_discord_user: "cmon_user".into(),
                fake_discord_id: "123456789012345678".into(),
                fake_discord_token: "CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN123456".into(),
                fake_discord_avatar: "0".into(),
                fake_discord_guild_id: "111111111111111111".into(),
                fake_discord_guild_name: "CMon Server".into(),
                fake_discord_channel_id: "222222222222222222".into(),
                fake_discord_channel_name: "general".into(),
                fake_discord_guilds: Vec::new(),
                fake_discord_channels: Vec::new(),
                dump_mem_dll: bool_arg(args, "dump_mem_dll", true),
                clean_mem_dll: bool_arg(args, "clean_mem_dll", true),
                pc_trust: bool_arg(args, "pc_trust", false),
                pc_trust_apps: Vec::new(),
                mitm_ca_cert: None,
                mock_cert: None,
                mock_certs: Vec::new(),
                mock_cert_sync: false,
                hide_wine_exports: bool_arg(args, "hide_wine_exports", true),
                launch_via_explorer: bool_arg(args, "launch_via_explorer", false),
            };

            let mut prep = match runner::prepare_bwrap_command(&cfg) {
                Ok(p) => p,
                Err(e) => return tool_error(format!("Failed to prepare run: {}", e)),
            };
            if let Some(mut rcmd) = prep.reg_import_cmd.take() {
                let _ = rcmd.status();
            }
            prep.cmd.stdout(Stdio::null()).stderr(Stdio::null());
            let mut child = match prep.cmd.spawn() {
                Ok(c) => c,
                Err(e) => return tool_error(format!("Failed to spawn bwrap: {}", e)),
            };
            let start = Instant::now();
            let mut timed_out = false;
            let exit_code = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status.code(),
                    Ok(None) => {
                        if start.elapsed() >= Duration::from_secs(timeout_secs) {
                            timed_out = true;
                            let _ = child.kill();
                            let _ = child.wait();
                            break None;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => break None,
                }
            };
            let call_count = if log_path.is_file() {
                load_paired_calls(&log_path)
                    .map(|(calls, _)| calls.len())
                    .unwrap_or(0)
            } else {
                0
            };
            let snapshots = list_snapshots(&log_path);
            tool_text(&json!({
                "trace_path": log_path.display().to_string(),
                "prefix_dir": prep.prefix_dir.display().to_string(),
                "exit_code": exit_code,
                "timed_out": timed_out,
                "elapsed_ms": start.elapsed().as_millis(),
                "call_count": call_count,
                "snapshots": snapshots
            }))
        }
        "cmon_summary" => {
            let Some(trace_str) = str_arg(args, "trace") else {
                return tool_error("Missing required argument: trace");
            };
            let trace_path = PathBuf::from(&trace_str);
            let exe = str_arg(args, "exe").unwrap_or_default();
            match load_paired_calls(&trace_path) {
                Ok((calls, skipped)) => {
                    let s = summary::build_summary(&exe, calls.iter());
                    tool_text(&json!({
                        "trace_path": trace_str,
                        "total_calls": calls.len(),
                        "skipped_lines": skipped,
                        "summary": s
                    }))
                }
                Err(e) => tool_error(e),
            }
        }
        "cmon_query_calls" => {
            let Some(trace_str) = str_arg(args, "trace") else {
                return tool_error("Missing required argument: trace");
            };
            let trace_path = PathBuf::from(&trace_str);
            let fn_f = str_arg(args, "fn").map(|s| s.to_lowercase());
            let dll_f = str_arg(args, "dll").map(|s| s.to_lowercase());
            let caller_f = str_arg(args, "caller").map(|s| s.to_lowercase());
            let follow_f = str_arg(args, "follow").map(|s| normalize_hex(&s));
            let search_f = str_arg(args, "search").map(|s| s.to_lowercase());
            let tid_f = args.get("tid").and_then(|v| v.as_u64()).map(|v| v as u32);
            let process_only = bool_arg(args, "process_only", false);
            let errors_only = bool_arg(args, "errors_only", false);
            let has_buf_only = bool_arg(args, "has_buf_only", false);
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let limit = (args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize).min(500);

            match load_paired_calls(&trace_path) {
                Ok((calls, _)) => {
                    let mut matched = Vec::new();
                    let mut total_matched = 0usize;
                    for c in &calls {
                        if errors_only && c.gle.unwrap_or(0) == 0 {
                            continue;
                        }
                        if has_buf_only && c.buf_in.is_none() && c.buf_out.is_none() {
                            continue;
                        }
                        if process_only {
                            let m = c
                                .caller_mod
                                .split('+')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_lowercase();
                            if m.is_empty() || m.ends_with(".dll") {
                                continue;
                            }
                        }
                        if let Some(tid) = tid_f {
                            if c.tid != tid {
                                continue;
                            }
                        }
                        if let Some(ref f) = fn_f {
                            if !c.func.to_lowercase().contains(f)
                                && !c.full_name().to_lowercase().contains(f)
                            {
                                continue;
                            }
                        }
                        if let Some(ref d) = dll_f {
                            if !c.dll.to_lowercase().contains(d) {
                                continue;
                            }
                        }
                        if let Some(ref cm) = caller_f {
                            if !c.caller_mod.to_lowercase().contains(cm)
                                && !c.caller.to_lowercase().contains(cm)
                            {
                                continue;
                            }
                        }
                        if let Some(ref fv) = follow_f {
                            let in_ret = c
                                .ret
                                .as_deref()
                                .map(|r| normalize_hex(r) == *fv)
                                .unwrap_or(false);
                            let in_args = c.args.iter().any(|a| normalize_hex(&a.v) == *fv);
                            if !in_ret && !in_args {
                                continue;
                            }
                        }
                        if let Some(ref q) = search_f {
                            let hit_name = c.full_name().to_lowercase().contains(q);
                            let hit_args = c.args.iter().any(|a| {
                                a.v.to_lowercase().contains(q)
                                    || a.s
                                        .as_deref()
                                        .map(|s| s.to_lowercase().contains(q))
                                        .unwrap_or(false)
                            });
                            let hit_buf = c
                                .buf_in
                                .as_deref()
                                .map(|b| hex_to_ascii_preview(b).to_lowercase().contains(q))
                                .unwrap_or(false)
                                || c.buf_out
                                    .as_deref()
                                    .map(|b| hex_to_ascii_preview(b).to_lowercase().contains(q))
                                    .unwrap_or(false);
                            if !hit_name && !hit_args && !hit_buf {
                                continue;
                            }
                        }
                        if total_matched >= offset && matched.len() < limit {
                            matched.push(json!({
                                "id": c.id,
                                "pid": c.pid,
                                "tid": c.tid,
                                "dll": c.dll,
                                "fn": c.func,
                                "caller": c.caller,
                                "caller_mod": c.caller_mod,
                                "args": c.format_args(),
                                "ret": c.ret,
                                "gle": c.gle,
                                "dur_us": c.dur_us,
                                "buf_in_preview": c.buf_in.as_deref().map(|b| {
                                    let p = hex_to_ascii_preview(b);
                                    if p.len() > 240 { format!("{}...", &p[..240]) } else { p }
                                }),
                                "buf_out_preview": c.buf_out.as_deref().map(|b| {
                                    let p = hex_to_ascii_preview(b);
                                    if p.len() > 240 { format!("{}...", &p[..240]) } else { p }
                                })
                            }));
                        }
                        total_matched += 1;
                    }
                    tool_text(&json!({
                        "total_matched": total_matched,
                        "returned": matched.len(),
                        "offset": offset,
                        "calls": matched
                    }))
                }
                Err(e) => tool_error(e),
            }
        }
        "cmon_get_call" => {
            let Some(trace_str) = str_arg(args, "trace") else {
                return tool_error("Missing required argument: trace");
            };
            let Some(target_id) = args.get("id").and_then(|v| v.as_u64()) else {
                return tool_error("Missing required argument: id");
            };
            match load_paired_calls(&PathBuf::from(&trace_str)) {
                Ok((calls, _)) => match calls.iter().find(|c| c.id == target_id) {
                    Some(c) => tool_text(&json!({
                        "call": c,
                        "buf_in_ascii": c.buf_in.as_deref().map(hex_to_ascii_preview),
                        "buf_out_ascii": c.buf_out.as_deref().map(hex_to_ascii_preview)
                    })),
                    None => tool_error(format!("Call id {} not found", target_id)),
                },
                Err(e) => tool_error(e),
            }
        }
        "cmon_flows" => {
            let Some(trace_str) = str_arg(args, "trace") else {
                return tool_error("Missing required argument: trace");
            };
            let min_uses = args.get("min_uses").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
            let fn_f = str_arg(args, "fn").map(|s| s.to_lowercase());
            let val_f = str_arg(args, "value").map(|s| normalize_hex(&s));
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30) as usize;
            match load_paired_calls(&PathBuf::from(&trace_str)) {
                Ok((calls, _)) => {
                    let flows = build_value_flows(&calls);
                    let mut out = Vec::new();
                    for f in flows {
                        if f.uses.len() < min_uses {
                            continue;
                        }
                        if let Some(ref ff) = fn_f {
                            if !f.producer_fn.to_lowercase().contains(ff) {
                                continue;
                            }
                        }
                        if let Some(ref vf) = val_f {
                            if normalize_hex(&f.value) != *vf {
                                continue;
                            }
                        }
                        out.push(f);
                        if out.len() >= limit {
                            break;
                        }
                    }
                    tool_text(&json!({ "flows": out }))
                }
                Err(e) => tool_error(e),
            }
        }
        "cmon_list_dumps" => {
            let Some(trace_str) = str_arg(args, "trace") else {
                return tool_error("Missing required argument: trace");
            };
            let dumps = list_snapshots(&PathBuf::from(&trace_str));
            tool_text(&json!({ "dumps": dumps }))
        }
        "cmon_cert_inspect" => {
            let Some(target) = str_arg(args, "target") else {
                return tool_error("Missing required argument: target");
            };
            match runner::fetch_real_cert(&target) {
                Ok((report, _pem)) => tool_text(&json!({
                    "target": target,
                    "report": report
                })),
                Err(e) => tool_error(e),
            }
        }
        other => tool_error(format!("Unknown tool: {}", other)),
    }
}

fn handle_message(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    let resp = match method {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "cmon",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => ok_response(id, json!({})),
        "tools/list" => ok_response(id, tools_schema()),
        "tools/call" => {
            let tname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let targs = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            ok_response(id, call_tool(tname, &targs))
        }
        _ => err_response(id, -32601, format!("Method not found: {}", method)),
    };
    Some(resp)
}

pub struct McpServerHandle {
    stop: Arc<AtomicBool>,
    pub port: u16,
}

impl McpServerHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_http_conn(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if buf.len() >= end + content_len || buf.len() > 8 * 1024 * 1024 {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let Some(end) = header_end else {
        return;
    };
    let hdr = String::from_utf8_lossy(&buf[..end]);
    let first_line = hdr.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    if method == "OPTIONS" {
        write_http_response(&mut stream, "204 No Content", "text/plain", "");
        return;
    }
    if method == "GET" && (path == "/health" || path == "/") {
        let body = json!({
            "ok": true,
            "server": "cmon",
            "protocolVersion": PROTOCOL_VERSION,
            "endpoint": "/mcp"
        })
        .to_string();
        write_http_response(&mut stream, "200 OK", "application/json", &body);
        return;
    }
    if method != "POST" || (path != "/mcp" && path != "/") {
        write_http_response(&mut stream, "404 Not Found", "application/json", r#"{"error":"not found"}"#);
        return;
    }

    let body_bytes = &buf[end..buf.len().min(end + content_len)];
    let msg: Value = match serde_json::from_slice(body_bytes) {
        Ok(v) => v,
        Err(e) => {
            let err = err_response(Value::Null, -32700, format!("Parse error: {}", e)).to_string();
            write_http_response(&mut stream, "400 Bad Request", "application/json", &err);
            return;
        }
    };

    match handle_message(&msg) {
        Some(resp) => {
            let body = resp.to_string();
            write_http_response(&mut stream, "200 OK", "application/json", &body);
        }
        None => {
            write_http_response(&mut stream, "202 Accepted", "application/json", "");
        }
    }
}

pub fn start_http_server(port: u16) -> Result<McpServerHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("Failed to bind MCP server on 127.0.0.1:{}: {}", port, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to configure MCP socket: {}", e))?;
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();

    std::thread::spawn(move || {
        while !stop_thread.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    std::thread::spawn(move || handle_http_conn(stream));
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(80));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        }
    });

    Ok(McpServerHandle {
        stop,
        port: actual_port,
    })
}

pub fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("MCP stdin error: {}", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let resp = err_response(Value::Null, -32700, format!("Parse error: {}", e));
                writeln!(stdout, "{}", resp).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };

        if let Some(resp) = handle_message(&msg) {
            writeln!(stdout, "{}", resp).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
