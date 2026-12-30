mod api_sigs;
mod gui;
mod mcp;
mod runner;
mod summary;
mod trace;

use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use trace::{build_value_flows, load_paired_calls, normalize_hex, print_stats};

#[derive(Parser)]
#[command(
    name = "cmon",
    version,
    about = "Isolated GE-Proton API call debugger and trace analyzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch a Windows executable inside the isolated GE-Proton bwrap sandbox
    Run {
        /// Path to the Windows .exe to run
        exe: PathBuf,

        /// Comma-separated DLL allowlist (e.g. kernel32,ws2_32,winhttp,d3d11)
        #[arg(long)]
        filter: Option<String>,

        /// Comma-separated DLL blocklist
        #[arg(long)]
        exclude: Option<String>,

        /// Output JSONL trace path
        #[arg(long, default_value = "cmon_trace.jsonl")]
        log: PathBuf,

        /// Path to GE-Proton files/ directory
        #[arg(long)]
        proton: Option<PathBuf>,

        /// Reuse a persistent sandbox prefix directory
        #[arg(long)]
        prefix: Option<PathBuf>,

        /// Also trace ntdll exports
        #[arg(long)]
        include_ntdll: bool,

        /// Trace all processes in the sandbox (not just the target exe)
        #[arg(long)]
        trace_all: bool,

        /// Disable DXVK/VKD3D-Proton/NVAPI overrides
        #[arg(long)]
        no_dxvk: bool,

        /// Allow network access inside the sandbox (disabled by default)
        #[arg(long)]
        net: bool,

        /// Set HTTP/HTTPS proxy inside the sandbox (e.g. http://127.0.0.1:8080)
        #[arg(long)]
        proxy: Option<String>,

        /// Accept untrusted/incomplete server certificate chains (WinHTTP 12045) inside the sandbox
        #[arg(long)]
        insecure_tls: bool,

        /// Spawn decoy process(es) inside the sandbox (e.g. --decoy cs2.exe --decoy FiveM.exe)
        #[arg(long = "decoy")]
        decoys: Vec<String>,

        /// Path to a mock certificate (PEM/DER) for WinHTTP certificate reporting only (does not alter TLS verification)
        #[arg(long)]
        mock_cert: Option<PathBuf>,

        /// Per-host mock certificate mapping (repeatable), e.g. --mock-cert-map tt.tt.com=a.pem --mock-cert-map dd.dd.com=b.pem
        #[arg(long = "mock-cert-map")]
        mock_cert_maps: Vec<String>,

        /// Run under an isolated virtual X11 display (xvfb-run)
        #[arg(long)]
        xvfb: bool,

        /// Print a summary after the program exits
        #[arg(long)]
        summary: bool,

        /// Print captured calls after exit (up to --limit)
        #[arg(long)]
        print: bool,

        /// Maximum calls to print when --print is set
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Arguments passed through to the Windows executable
        #[arg(last = true)]
        args: Vec<String>,
    },

    /// Inspect paired API calls from a CMon JSONL trace
    View {
        /// Path to JSONL trace file
        trace: PathBuf,

        /// Filter by function name substring (case-insensitive)
        #[arg(long = "fn")]
        func: Option<String>,

        /// Filter by DLL name (case-insensitive)
        #[arg(long)]
        dll: Option<String>,

        /// Filter by caller module+offset substring (case-insensitive)
        #[arg(long)]
        caller: Option<String>,

        /// Follow calls returning or receiving this handle/pointer (e.g. 0x48)
        #[arg(long)]
        follow: Option<String>,

        /// Show only calls returning non-zero GetLastError
        #[arg(long)]
        errors_only: bool,

        /// Maximum number of calls to display (0 = unlimited)
        #[arg(long, default_value_t = 200)]
        limit: usize,

        /// Emit paired calls as JSONL
        #[arg(long)]
        json: bool,
    },

    /// Track where returned handles and pointers get passed across API calls
    Flows {
        /// Path to JSONL trace file
        trace: PathBuf,

        /// Minimum number of downstream uses to show
        #[arg(long, default_value_t = 1)]
        min_uses: usize,

        /// Filter by producer or consumer function substring (case-insensitive)
        #[arg(long = "fn")]
        func: Option<String>,

        /// Show flow for a specific handle/pointer hex value (e.g. 0x48)
        #[arg(long)]
        value: Option<String>,

        /// Maximum number of flows to print (0 = unlimited)
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },

    /// Show summary statistics for a CMon JSONL trace
    Stats {
        /// Path to JSONL trace file
        trace: PathBuf,
    },

    /// Fetch and report the real TLS certificate presented by a host (diagnostic only, full TLS verification)
    Cert {
        /// Target hostname or host:port (e.g. google.com or google.com:443)
        target: String,

        /// Save the retrieved server certificate (PEM) to a file
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Launch the CMon desktop GUI (eframe/egui)
    Gui {
        /// Optional trace JSONL file to load on startup
        trace: Option<PathBuf>,
    },

    /// Start CMon as an MCP (Model Context Protocol) JSON-RPC stdio server
    Mcp,
}

fn print_calls(calls: &[trace::PairedCall], limit: usize) {
    let max = if limit == 0 { calls.len() } else { limit.min(calls.len()) };
    for c in calls.iter().take(max) {
        let ret = c.ret.as_deref().unwrap_or("?");
        let gle = c.gle.unwrap_or(0);
        let dur = c
            .dur_us
            .map(|d| format!("{}us", d))
            .unwrap_or_else(|| "?".into());

        let gle_str = if gle != 0 {
            format!("\x1b[31mgle={}\x1b[0m", gle)
        } else {
            "gle=0".into()
        };

        println!(
            "\x1b[90m#{:<5}\x1b[0m \x1b[36m{}\x1b[0m(\x1b[37m{}\x1b[0m)\n       \x1b[90mfrom\x1b[0m \x1b[33m{}\x1b[0m ({})  \x1b[90mpid:tid\x1b[0m {}:{}  \x1b[90m->\x1b[0m \x1b[32m{}\x1b[0m  {}  \x1b[90m({})\x1b[0m",
            c.id,
            c.full_name(),
            c.format_args(),
            c.caller_mod,
            c.caller,
            c.pid,
            c.tid,
            ret,
            gle_str,
            dur
        );
        if let Some(ref hex) = c.buf_in {
            let len = c.buf_in_len.unwrap_or((hex.len() / 2) as u32);
            println!(
                "       \x1b[90min  [{}B]:\x1b[0m \"{}\"",
                len,
                trace::hex_to_ascii_preview(hex)
            );
        }
        if let Some(ref hex) = c.buf_out {
            let len = c.buf_out_len.unwrap_or((hex.len() / 2) as u32);
            println!(
                "       \x1b[90mout [{}B]:\x1b[0m \"{}\"",
                len,
                trace::hex_to_ascii_preview(hex)
            );
        }
    }
    if limit != 0 && calls.len() > limit {
        println!(
            "\n... showing {} of {} calls (use --limit 0 to show all)",
            limit,
            calls.len()
        );
    }
}

fn cmd_view(
    trace_path: &Path,
    func: Option<String>,
    dll: Option<String>,
    caller: Option<String>,
    follow: Option<String>,
    errors_only: bool,
    limit: usize,
    json: bool,
) -> Result<(), String> {
    let (calls, skipped) = load_paired_calls(trace_path)?;
    let fn_q = func.map(|s| s.to_lowercase());
    let dll_q = dll.map(|s| s.to_lowercase());
    let caller_q = caller.map(|s| s.to_lowercase());
    let follow_q = follow.map(|s| normalize_hex(&s));

    let filtered: Vec<_> = calls
        .into_iter()
        .filter(|c| {
            if errors_only && c.gle.unwrap_or(0) == 0 {
                return false;
            }
            if let Some(ref q) = dll_q {
                if !c.dll.to_lowercase().contains(q) {
                    return false;
                }
            }
            if let Some(ref q) = fn_q {
                if !c.full_name().to_lowercase().contains(q) {
                    return false;
                }
            }
            if let Some(ref q) = caller_q {
                if !c.caller_mod.to_lowercase().contains(q)
                    && !c.caller.to_lowercase().contains(q)
                {
                    return false;
                }
            }
            if let Some(ref q) = follow_q {
                let in_ret = c
                    .ret
                    .as_deref()
                    .map(|r| normalize_hex(r) == *q)
                    .unwrap_or(false);
                let in_args = c.args.iter().any(|a| normalize_hex(&a.v) == *q);
                if !in_ret && !in_args {
                    return false;
                }
            }
            true
        })
        .collect();

    if json {
        let max = if limit == 0 {
            filtered.len()
        } else {
            limit.min(filtered.len())
        };
        for c in filtered.iter().take(max) {
            println!(
                "{}",
                serde_json::to_string(c).map_err(|e| e.to_string())?
            );
        }
    } else {
        print_calls(&filtered, limit);
        if skipped > 0 {
            eprintln!("(skipped {} malformed lines)", skipped);
        }
    }
    Ok(())
}

fn cmd_flows(
    trace_path: &Path,
    min_uses: usize,
    func: Option<String>,
    value: Option<String>,
    limit: usize,
) -> Result<(), String> {
    let (calls, _) = load_paired_calls(trace_path)?;
    let flows = build_value_flows(&calls);
    let fn_q = func.map(|s| s.to_lowercase());
    let val_q = value.map(|s| normalize_hex(&s));

    let matched: Vec<_> = flows
        .into_iter()
        .filter(|f| {
            if f.uses.len() < min_uses {
                return false;
            }
            if let Some(ref q) = val_q {
                if f.value != *q {
                    return false;
                }
            }
            if let Some(ref q) = fn_q {
                let in_prod = f.producer_fn.to_lowercase().contains(q);
                let in_use = f.uses.iter().any(|u| u.full_name.to_lowercase().contains(q));
                if !in_prod && !in_use {
                    return false;
                }
            }
            true
        })
        .collect();

    let max = if limit == 0 {
        matched.len()
    } else {
        limit.min(matched.len())
    };
    for f in matched.iter().take(max) {
        println!(
            "\x1b[32m{}\x1b[0m  created by \x1b[36m{}\x1b[0m (#{}, \x1b[33m{}\x1b[0m)",
            f.value, f.producer_fn, f.producer_id, f.producer_caller
        );
        for (i, u) in f.uses.iter().enumerate() {
            let branch = if i + 1 == f.uses.len() { "└─▶" } else { "├─▶" };
            let gle_str = if u.gle != 0 {
                format!("\x1b[31mgle={}\x1b[0m", u.gle)
            } else {
                "gle=0".into()
            };
            println!(
                "  {} \x1b[36m{:<26}\x1b[0m (arg[{}], #{}, \x1b[33m{}\x1b[0m) -> {} ({})",
                branch, u.full_name, u.arg_idx, u.call_id, u.caller_mod, u.ret, gle_str
            );
        }
        println!();
    }

    if matched.is_empty() {
        println!("No matching handle/pointer flows found.");
    } else if limit != 0 && matched.len() > limit {
        println!(
            "... showing {} of {} flows (use --limit 0 to show all)",
            limit,
            matched.len()
        );
    }
    Ok(())
}

fn cmd_cert(target: &str, out: Option<&Path>) -> Result<(), String> {
    let (report, pem) = runner::fetch_real_cert(target)?;
    print!("{}", report);
    if let Some(out_path) = out {
        std::fs::write(out_path, &pem)
            .map_err(|e| format!("Failed to write {}: {}", out_path.display(), e))?;
        println!("Saved PEM: {}", out_path.display());
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res: Result<i32, String> = match cli.command {
        Commands::Run {
            exe,
            filter,
            exclude,
            log,
            proton,
            prefix,
            include_ntdll,
            trace_all,
            no_dxvk,
            net,
            proxy,
            insecure_tls,
            decoys,
            mock_cert,
            mock_cert_maps,
            xvfb,
            summary,
            print,
            limit,
            args,
        } => {
            let cfg = runner::RunConfig {
                exe,
                args,
                log_path: log.clone(),
                proton_dir: proton,
                prefix_dir: prefix,
                filter,
                exclude,
                include_ntdll,
                trace_all,
                use_dxvk: !no_dxvk,
                allow_net: net,
                show_display: !xvfb,
                capture_terminal_stderr: false,
                use_xvfb: xvfb,
                proxy_url: proxy,
                reg_file: None,
                fake_debugger: false,
                insecure_tls,
                block_screenshot: false,
                screenshot_image: None,
                fake_processes: decoys,
                fake_discord: false,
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
                dump_mem_dll: true,
                clean_mem_dll: true,
                pc_trust: false,
                pc_trust_apps: Vec::new(),
                mitm_ca_cert: None,
                mock_cert,
                mock_certs: mock_cert_maps
                    .into_iter()
                    .filter_map(|m| {
                        let (h, p) = m.split_once('=')?;
                        let h = h.trim().to_string();
                        let p = PathBuf::from(p.trim());
                        if h.is_empty() { None } else { Some((h, p)) }
                    })
                    .collect(),
                mock_cert_sync: false,
                hide_wine_exports: true,
                launch_via_explorer: false,
            };
            runner::prepare_bwrap_command(&cfg).and_then(|mut prep| {
                if let Some(mut rcmd) = prep.reg_import_cmd.take() {
                    let _ = rcmd.status();
                }
                let status = prep
                    .cmd
                    .status()
                    .map_err(|e| format!("Failed to launch bwrap: {}", e))?;
                if let Some(tmp) = prep.temp_prefix {
                    let _ = std::fs::remove_dir_all(tmp);
                }
                if (summary || print) && log.is_file() {
                    let (calls, skipped) = load_paired_calls(&log)?;
                    if print {
                        print_calls(&calls, limit);
                    }
                    if summary {
                        println!();
                        print_stats(&calls, skipped);
                    }
                }
                Ok(status.code().unwrap_or(1))
            })
        }
        Commands::View {
            trace,
            func,
            dll,
            caller,
            follow,
            errors_only,
            limit,
            json,
        } => cmd_view(&trace, func, dll, caller, follow, errors_only, limit, json).map(|_| 0),
        Commands::Flows {
            trace,
            min_uses,
            func,
            value,
            limit,
        } => cmd_flows(&trace, min_uses, func, value, limit).map(|_| 0),
        Commands::Stats { trace } => load_paired_calls(&trace).map(|(calls, skipped)| {
            print_stats(&calls, skipped);
            0
        }),
        Commands::Cert { target, out } => cmd_cert(&target, out.as_deref()).map(|_| 0),
        Commands::Gui { trace } => gui::run_gui(trace).map(|_| 0),
        Commands::Mcp => mcp::run_mcp_stdio().map(|_| 0),
    };

    match res {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("cmon error: {}", e);
            ExitCode::FAILURE
        }
    }
}
