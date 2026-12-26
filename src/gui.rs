use crate::trace::{build_value_flows, load_paired_calls, normalize_hex, PairedCall, RawEvent, ValueFlow};
use eframe::egui::{self, Color32, RichText, ScrollArea, Stroke, TextEdit};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(PartialEq, Eq)]
enum CenterTab {
    Summary,
    Trace,
    Flows,
    Stats,
    DroppedFiles,
    Tools,
    About,
}

#[derive(Clone)]
struct DroppedEntry {
    win_path: String,
    host_path: PathBuf,
    size: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct RegProfile {
    name: String,
    machine_guid: String,
    product_id: String,
    computer_name: String,
    bios_vendor: String,
    sys_manufacturer: String,
    sys_product: String,
    board_product: String,
    #[serde(default)]
    board_serial: String,
    bios_version: String,
}

#[derive(PartialEq, Eq)]
enum SidebarTab {
    Apis,
    Callers,
    Dlls,
    Threads,
}

#[derive(PartialEq, Eq)]
enum RightTab {
    Inspector,
    Flow,
    Hex,
}

enum RunEvent {
    Started { pid: u32, prefix_dir: PathBuf },
    Log(String),
    Events(Vec<RawEvent>),
    Finished {
        exit_code: Option<i32>,
        error: Option<String>,
    },
}

const PRESETS: &[(&str, &str)] = &[
    ("All DLLs", ""),
    ("Common", "kernel32,kernelbase,advapi32,ws2_32,winhttp,wininet"),
    ("File / IO", "kernel32,kernelbase"),
    ("Network", "ws2_32,winhttp,wininet,dnsapi,secur32"),
    ("Registry / Sys", "advapi32,kernel32,user32"),
    ("Graphics", "d3d11,d3d12,dxgi,d3d9,opengl32,vulkan-1"),
];

// x64dbg / IDA dark palette
const BG_PANEL: Color32 = Color32::from_rgb(24, 26, 31);
const BG_HEADER: Color32 = Color32::from_rgb(31, 34, 41);
const BG_SELECTED: Color32 = Color32::from_rgb(41, 78, 122);
const BG_ALT_ROW: Color32 = Color32::from_rgb(28, 30, 36);
const COL_API: Color32 = Color32::from_rgb(97, 210, 255);
const COL_CALLER: Color32 = Color32::from_rgb(235, 195, 105);
const COL_RET: Color32 = Color32::from_rgb(132, 224, 142);
const COL_ERR: Color32 = Color32::from_rgb(255, 105, 105);
const COL_DIM: Color32 = Color32::from_rgb(140, 145, 158);
const COL_ACCENT: Color32 = Color32::from_rgb(76, 156, 240);

const ICON_RGBA: &[u8] = include_bytes!("../assets/cmon-icon.rgba");
const ICON_SIZE: u32 = 128;

fn log_stderr(tx: &mpsc::SyncSender<RunEvent>, line: &str) -> std::io::Result<()> {
    if line.contains("wrong ELF class: ELFCLASS64") || line.contains("openvrpaths.vrpath") {
        return Ok(());
    }
    let level = if line.starts_with("wineserver: using ") || line.contains(":fixme:") {
        "info"
    } else {
        "err"
    };
    tx.send(RunEvent::Log(format!("[{level}] {line}")))
        .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
}

fn wait_with_terminal_log(
    child: &mut Child,
    log: crate::runner::TerminalLog,
    tx: &mpsc::SyncSender<RunEvent>,
) -> std::io::Result<std::process::ExitStatus> {
    let mut reader = BufReader::new(&log.reader);
    let mut pending = Vec::new();
    loop {
        let status = child.try_wait()?;
        // A FIFO may have no writer during terminal startup. Only the terminal
        // process exiting signals completion. Drain once more before Finished.
        loop {
            match reader.read_until(b'\n', &mut pending) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    let _ = tx.send(RunEvent::Log(format!("[err] Console read: {err}")));
                    return child.wait();
                }
            }
            if pending.ends_with(b"\n") || pending.len() >= 65536 {
                let line = String::from_utf8_lossy(&pending);
                let _ = log_stderr(tx, line.trim_end_matches(['\r', '\n']));
                pending.clear();
            }
        }
        if let Some(status) = status {
            if !pending.is_empty() {
                let _ = log_stderr(tx, &String::from_utf8_lossy(&pending));
            }
            return Ok(status);
        }
        thread::sleep(Duration::from_millis(30));
    }
}

fn read_trace_batch(
    reader: &mut impl BufRead,
    pending: &mut Vec<u8>,
    tx: &mpsc::SyncSender<RunEvent>,
) -> std::io::Result<()> {
    const BATCH_SIZE: usize = 1024;
    let mut batch = Vec::new();
    while reader.read_until(b'\n', pending)? != 0 {
        if !pending.ends_with(b"\n") {
            // A writer may still be appending a record, including a split UTF-8 character.
            break;
        }
        if let Ok(event) = serde_json::from_slice(pending) {
            batch.push(event);
        }
        pending.clear();
        if batch.len() == BATCH_SIZE {
            tx.send(RunEvent::Events(batch))
                .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            batch = Vec::new();
        }
    }
    if !batch.is_empty() && tx.send(RunEvent::Events(batch)).is_err() {
        return Err(std::io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}

fn finished_job<T>(job: &mut Option<thread::JoinHandle<T>>) -> Option<thread::Result<T>> {
    if job.as_ref()?.is_finished() {
        return job.take().map(thread::JoinHandle::join);
    }
    None
}

pub struct CMonApp {
    icon_tex: Option<egui::TextureHandle>,
    // Loaded data
    trace_path: String,
    // Workers share completed rows. A late return only copies its own pending row.
    calls: Vec<Arc<PairedCall>>,
    summary_job: Option<thread::JoinHandle<crate::summary::TargetSummary>>,
    flow_job: Option<thread::JoinHandle<Vec<ValueFlow>>>,
    selected_index: Option<usize>,
    flows: Vec<ValueFlow>,
    skipped: usize,

    // Target & runner state
    exe_path: String,
    dll_filter: String,
    preset_idx: usize,
    allow_net: bool,
    proxy_url: String,
    saved_proxies: Vec<String>,
    proxy_test_status: String,
    proxy_testing: bool,
    proxy_rx: Option<Receiver<String>>,
    fake_debugger: bool,
    insecure_tls: bool,
    block_screenshot: bool,
    screenshot_custom_enabled: bool,
    screenshot_image_path: String,
    trace_children: bool,
    running: bool,
    run_exit_code: Option<i32>,
    run_rx: Option<Receiver<RunEvent>>,
    child_pid: Option<u32>,
    console_lines: Vec<String>,
    status_msg: String,

    // Layout state
    center_tab: CenterTab,
    sidebar_tab: SidebarTab,
    right_tab: RightTab,
    auto_scroll: bool,

    // Filters
    search: String,
    caller_filter: String,
    dll_col_filter: String,
    api_filter: String,
    tid_filter: Option<u32>,
    follow_filter: String,
    errors_only: bool,
    has_buf_only: bool,
    hide_dll_callers: bool,
    hidden_apis: HashSet<String>,
    hidden_callers: HashSet<String>,
    hidden_dlls: HashSet<String>,
    hidden_tids: HashSet<u32>,
    highlighted_apis: HashSet<String>,
    selected_call_id: Option<u64>,

    // Flows filters
    flow_value_filter: String,
    flow_fn_filter: String,
    flow_min_uses: usize,

    // Live incremental state
    open_calls: HashMap<(u32, u64), usize>,
    total_seen_calls: u64,
    dropped_old_calls: u64,
    dirty_stats: bool,
    dirty_flows: bool,
    last_stats_update: Instant,
    last_flow_update: Instant,
    last_summary_update: Instant,

    // Incremental count maps (O(1) per incoming event)
    api_counts: BTreeMap<String, usize>,
    caller_counts: BTreeMap<String, usize>,
    dll_counts: BTreeMap<String, usize>,
    tid_counts: BTreeMap<u32, usize>,
    gle_counts: BTreeMap<u32, usize>,

    // Cached filtered row indices (rebuilt only when filters change; appended incrementally live)
    cached_indices: Vec<usize>,
    cached_filter_key: String,
    cached_calls_len: usize,

    // Sandbox registry profile (Tools tab)
    apply_reg_profile: bool,
    reg_machine_guid: String,
    reg_product_id: String,
    reg_computer_name: String,
    reg_bios_vendor: String,
    reg_sys_manufacturer: String,
    reg_sys_product: String,
    reg_board_product: String,
    reg_board_serial: String,
    reg_bios_version: String,
    reg_profiles: Vec<RegProfile>,
    reg_profile_name_input: String,
    default_reg_profile: Option<String>,

    // Fake decoy processes (Tools tab)
    decoy_presets: Vec<(String, bool)>,
    decoy_custom_input: String,

    // Summary tab cache
    cached_summary: crate::summary::TargetSummary,
    dirty_summary: bool,

    // Startup options (persisted to ~/.config/cmon/settings.json)
    use_default_proxy: bool,
    random_hwid_on_startup: bool,
    enable_mitm_on_startup: bool,
    mcp_enabled: bool,
    mcp_port: String,
    mcp_handle: Option<crate::mcp::McpServerHandle>,
    mcp_status: String,
    pending_load_exe: Option<PathBuf>,
    show_load_popup: bool,
    hide_wine_exports: bool,
    fake_vm: bool,
    fake_wine: bool,

    // Fake Discord (Tools tab) — spawns Discord.exe serving \\.\pipe\discord-ipc-0/1
    fake_discord: bool,
    fake_discord_user: String,
    fake_discord_id: String,
    fake_discord_token: String,
    dump_mem_dll: bool,
    clean_mem_dll: bool,
    discord_log_path: Option<PathBuf>,
    discord_log_offset: u64,
    discord_call_count: usize,
    discord_last_msg: String,

    // PC Trust honeypot (Tools tab) — decoy Chrome/Edge profiles & personal-PC processes
    pc_trust: bool,
    pc_trust_presets: Vec<(String, bool)>,
    pc_trust_hits: usize,
    pc_trust_last_msg: String,

    // Plugins (Tools tab) — mitmweb with optional upstream proxy chaining
    mitm_enabled: bool,
    mitm_port: String,
    mitm_web_port: String,
    mitm_child: Option<Child>,
    mitm_status: String,
    mitm_upstream_note: String,

    // Mock certificate reporting (reporting-only; TLS verification unchanged)
    mock_cert_enabled: bool,
    mock_cert_sync: bool,
    mock_cert_path: String,
    mock_cert_maps: Vec<(String, String)>,
    mock_cert_new_host: String,
    mock_cert_new_path: String,
    synced_cert_hosts: std::collections::HashSet<String>,
    sync_cert_tx: mpsc::Sender<(String, Result<(String, String), String>)>,
    sync_cert_rx: Receiver<(String, Result<(String, String), String>)>,

    // Real TLS certificate diagnostic fetcher + auto-capture from target
    cert_probe_target: String,
    cert_probe_report: String,
    cert_probe_pem: String,
    cert_probe_busy: bool,
    cert_probe_rx: Option<Receiver<Result<(String, String), String>>>,
    cert_log_path: Option<PathBuf>,
    cert_log_offset: u64,
    captured_certs: Vec<serde_json::Value>,

    // Dropped files explorer (isolated sandbox drive_c)
    active_prefix_dir: Option<PathBuf>,
    dropped_files: Vec<DroppedEntry>,
    dropped_show_windows: bool,
    dropped_search: String,
    dropped_preview: String,
    dropped_preview_title: String,

    // Cached indexes
    top_apis: Vec<(String, usize)>,
    top_callers: Vec<(String, usize)>,
    top_dlls: Vec<(String, usize)>,
    top_tids: Vec<(u32, usize)>,
    top_gle: Vec<(u32, usize)>,
    error_count: usize,
}

impl CMonApp {
    pub fn new(initial_trace: Option<PathBuf>) -> Self {
        let session_log = std::env::temp_dir()
            .join(format!("cmon-session-{}.jsonl", std::process::id()))
            .display()
            .to_string();

        let (sync_cert_tx, sync_cert_rx) = mpsc::channel();
        let mut app = Self {
            icon_tex: None,
            trace_path: initial_trace
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or(session_log),
            calls: Vec::new(),
            summary_job: None,
            flow_job: None,
            selected_index: None,
            flows: Vec::new(),
            skipped: 0,
            exe_path: String::new(),
            dll_filter: PRESETS[0].1.to_string(),
            preset_idx: 0,
            allow_net: true,
            proxy_url: String::new(),
            saved_proxies: Self::load_saved_proxies(),
            proxy_test_status: String::new(),
            proxy_testing: false,
            proxy_rx: None,
            fake_debugger: false,
            insecure_tls: true,
            block_screenshot: true,
            screenshot_custom_enabled: false,
            screenshot_image_path: String::new(),
            trace_children: false,
            running: false,
            run_exit_code: None,
            run_rx: None,
            child_pid: None,
            console_lines: vec![
                "CMon Debugger ready — drop a .exe onto this window or click Open .exe to run & trace it.".into(),
            ],
            status_msg: "IDLE".into(),
            center_tab: CenterTab::Trace,
            sidebar_tab: SidebarTab::Apis,
            right_tab: RightTab::Inspector,
            auto_scroll: false,
            search: String::new(),
            caller_filter: String::new(),
            dll_col_filter: String::new(),
            api_filter: String::new(),
            tid_filter: None,
            follow_filter: String::new(),
            errors_only: false,
            has_buf_only: false,
            hide_dll_callers: false,
            hidden_apis: HashSet::new(),
            hidden_callers: HashSet::new(),
            hidden_dlls: HashSet::new(),
            hidden_tids: HashSet::new(),
            highlighted_apis: HashSet::new(),
            selected_call_id: None,
            flow_value_filter: String::new(),
            flow_fn_filter: String::new(),
            flow_min_uses: 1,
            open_calls: HashMap::new(),
            total_seen_calls: 0,
            dropped_old_calls: 0,
            dirty_stats: false,
            dirty_flows: false,
            last_stats_update: Instant::now(),
            last_flow_update: Instant::now(),
            last_summary_update: Instant::now(),
            api_counts: BTreeMap::new(),
            caller_counts: BTreeMap::new(),
            dll_counts: BTreeMap::new(),
            tid_counts: BTreeMap::new(),
            gle_counts: BTreeMap::new(),
            cached_indices: Vec::new(),
            cached_filter_key: String::new(),
            cached_calls_len: usize::MAX,
            apply_reg_profile: false,
            reg_machine_guid: "00000000-0000-4000-8000-000000000001".into(),
            reg_product_id: "00330-80000-00000-AA123".into(),
            reg_computer_name: "CMON-SANDBOX".into(),
            reg_bios_vendor: "American Megatrends Inc.".into(),
            reg_sys_manufacturer: "ASUS".into(),
            reg_sys_product: "System Product Name".into(),
            reg_board_product: "PRIME B660M-A".into(),
            reg_board_serial: "220198475601234".into(),
            reg_bios_version: "2403".into(),
            reg_profiles: Vec::new(),
            reg_profile_name_input: String::new(),
            default_reg_profile: None,
            decoy_presets: vec![
                ("cs2.exe".into(), false),
                ("FiveM.exe".into(), false),
                ("VALORANT-Win64-Shipping.exe".into(), false),
                ("GTA5.exe".into(), false),
                ("RobloxPlayerBeta.exe".into(), false),
                ("Discord.exe".into(), false),
                ("x64dbg.exe".into(), false),
                ("ida64.exe".into(), false),
                ("ProcessHacker.exe".into(), false),
                ("Wireshark.exe".into(), false),
                ("HTTPDebuggerUI.exe".into(), false),
                ("CheatEngine.exe".into(), false),
            ],
            decoy_custom_input: String::new(),
            cached_summary: crate::summary::TargetSummary::default(),
            dirty_summary: true,
            use_default_proxy: false,
            random_hwid_on_startup: false,
            enable_mitm_on_startup: false,
            mcp_enabled: true,
            mcp_port: "47321".into(),
            mcp_handle: None,
            mcp_status: "Stopped".into(),
            pending_load_exe: None,
            show_load_popup: false,
            hide_wine_exports: true,
            fake_vm: false,
            fake_wine: false,
            fake_discord: false,
            fake_discord_user: "cmon_user".into(),
            fake_discord_id: "123456789012345678".into(),
            fake_discord_token: "CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN123456".into(),
            dump_mem_dll: true,
            clean_mem_dll: true,
            discord_log_path: None,
            discord_log_offset: 0,
            discord_call_count: 0,
            discord_last_msg: String::new(),
            pc_trust: false,
            pc_trust_presets: vec![
                ("chrome.exe".into(), true),
                ("msedge.exe".into(), true),
                ("OneDrive.exe".into(), true),
                ("Spotify.exe".into(), true),
                ("Steam.exe".into(), true),
                ("Telegram.exe".into(), true),
            ],
            pc_trust_hits: 0,
            pc_trust_last_msg: String::new(),
            mitm_enabled: false,
            mitm_port: "8080".into(),
            mitm_web_port: "8081".into(),
            mitm_child: None,
            mitm_status: "Stopped".into(),
            mitm_upstream_note: String::new(),
            mock_cert_enabled: true,
            mock_cert_sync: true,
            mock_cert_path: String::new(),
            mock_cert_maps: Vec::new(),
            mock_cert_new_host: String::new(),
            mock_cert_new_path: String::new(),
            synced_cert_hosts: std::collections::HashSet::new(),
            sync_cert_tx,
            sync_cert_rx,
            cert_probe_target: "google.com".into(),
            cert_probe_report: String::new(),
            cert_probe_pem: String::new(),
            cert_probe_busy: false,
            cert_probe_rx: None,
            cert_log_path: None,
            cert_log_offset: 0,
            captured_certs: Vec::new(),
            active_prefix_dir: None,
            dropped_files: Vec::new(),
            dropped_show_windows: false,
            dropped_search: String::new(),
            dropped_preview: String::new(),
            dropped_preview_title: String::new(),
            top_apis: Vec::new(),
            top_callers: Vec::new(),
            top_dlls: Vec::new(),
            top_tids: Vec::new(),
            top_gle: Vec::new(),
            error_count: 0,
        };

        app.load_startup_settings();
        app.reg_profiles = Self::load_reg_profiles();
        if app.use_default_proxy {
            if let Some(first) = app.saved_proxies.first() {
                app.proxy_url = first.clone();
            }
        }
        if app.random_hwid_on_startup {
            app.randomize_reg_profile();
            app.apply_reg_profile = true;
        } else if let Some(def_name) = app.default_reg_profile.clone() {
            if let Some(prof) = app.reg_profiles.iter().find(|p| p.name == def_name).cloned() {
                app.apply_reg_profile_struct(&prof);
                app.apply_reg_profile = true;
            }
        }
        if app.enable_mitm_on_startup {
            app.mitm_enabled = true;
            app.start_mitmweb();
        }
        if app.mcp_enabled {
            app.start_mcp_server();
        }

        if let Some(p) = initial_trace {
            if p.is_file() {
                app.load_trace();
            }
        }
        app
    }

    fn settings_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/settings.json"))
    }

    fn load_startup_settings(&mut self) {
        let Some(p) = Self::settings_file() else {
            return;
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return;
        };
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
            if let Some(b) = v.get("use_default_proxy").and_then(|x| x.as_bool()) {
                self.use_default_proxy = b;
            }
            if let Some(b) = v.get("random_hwid_on_startup").and_then(|x| x.as_bool()) {
                self.random_hwid_on_startup = b;
            }
            if let Some(b) = v.get("enable_mitm_on_startup").and_then(|x| x.as_bool()) {
                self.enable_mitm_on_startup = b;
            }
            if let Some(b) = v.get("mcp_enabled").and_then(|x| x.as_bool()) {
                self.mcp_enabled = b;
            }
            if let Some(s) = v.get("mcp_port").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.mcp_port = s.trim().to_string();
                }
            }
            if let Some(b) = v.get("show_load_popup").and_then(|x| x.as_bool()) {
                self.show_load_popup = b;
            }
            if let Some(b) = v.get("insecure_tls").and_then(|x| x.as_bool()) {
                self.insecure_tls = b;
            }
            if let Some(b) = v.get("mock_cert_enabled").and_then(|x| x.as_bool()) {
                self.mock_cert_enabled = b;
            }
            if let Some(b) = v.get("mock_cert_sync").and_then(|x| x.as_bool()) {
                self.mock_cert_sync = b;
            }
            if let Some(b) = v.get("hide_wine_exports").and_then(|x| x.as_bool()) {
                self.hide_wine_exports = b;
            }
            if let Some(b) = v.get("fake_vm").and_then(|x| x.as_bool()) {
                self.fake_vm = b;
            }
            if let Some(b) = v.get("fake_wine").and_then(|x| x.as_bool()) {
                self.fake_wine = b;
            }
            if let Some(b) = v.get("fake_discord").and_then(|x| x.as_bool()) {
                self.fake_discord = b;
            }
            if let Some(s) = v.get("fake_discord_user").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_user = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_id").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_id = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_token").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_token = s.trim().to_string();
                }
            }
            if let Some(b) = v.get("dump_mem_dll").and_then(|x| x.as_bool()) {
                self.dump_mem_dll = b;
            }
            if let Some(b) = v.get("clean_mem_dll").and_then(|x| x.as_bool()) {
                self.clean_mem_dll = b;
            }
            if let Some(b) = v.get("pc_trust").and_then(|x| x.as_bool()) {
                self.pc_trust = b;
            }
            if let Some(arr) = v.get("pc_trust_apps").and_then(|x| x.as_array()) {
                let chosen: HashSet<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_lowercase()))
                    .collect();
                for (name, on) in &mut self.pc_trust_presets {
                    *on = chosen.contains(&name.to_lowercase());
                }
            }
            if let Some(arr) = v.get("enabled_decoys").and_then(|x| x.as_array()) {
                let chosen: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
                for (_, on) in &mut self.decoy_presets {
                    *on = false;
                }
                for name in chosen {
                    if let Some((_, on)) = self
                        .decoy_presets
                        .iter_mut()
                        .find(|(existing, _)| existing.eq_ignore_ascii_case(&name))
                    {
                        *on = true;
                    } else {
                        self.decoy_presets.push((name, true));
                    }
                }
            }
            if let Some(b) = v.get("trace_children").and_then(|x| x.as_bool()) {
                self.trace_children = b;
            }
            if let Some(b) = v.get("block_screenshot").and_then(|x| x.as_bool()) {
                self.block_screenshot = b;
            }
            if let Some(b) = v.get("screenshot_custom_enabled").and_then(|x| x.as_bool()) {
                self.screenshot_custom_enabled = b;
            }
            if let Some(s) = v.get("screenshot_image_path").and_then(|x| x.as_str()) {
                self.screenshot_image_path = s.to_string();
            }
            if let Some(s) = v.get("default_reg_profile").and_then(|x| x.as_str()) {
                let t = s.trim();
                self.default_reg_profile = if t.is_empty() { None } else { Some(t.to_string()) };
            }
        }
    }

    fn start_mcp_server(&mut self) {
        self.stop_mcp_server();
        let port = self.mcp_port.trim().parse::<u16>().unwrap_or(47321);
        match crate::mcp::start_http_server(port) {
            Ok(handle) => {
                let url = format!("http://127.0.0.1:{}/mcp", handle.port);
                self.mcp_status = format!("Running: {}", url);
                self.log_console(format!("[mcp] Started HTTP server on {}", url));
                self.mcp_handle = Some(handle);
            }
            Err(e) => {
                self.mcp_status = format!("Error: {}", e);
                self.log_console(format!("[mcp] {}", e));
            }
        }
    }

    fn stop_mcp_server(&mut self) {
        if let Some(handle) = self.mcp_handle.take() {
            handle.stop();
            self.log_console("[mcp] Stopped HTTP server");
        }
        self.mcp_status = "Disabled".into();
    }

    fn save_startup_settings(&self) {
        if let Some(p) = Self::settings_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let obj = serde_json::json!({
                "use_default_proxy": self.use_default_proxy,
                "random_hwid_on_startup": self.random_hwid_on_startup,
                "enable_mitm_on_startup": self.enable_mitm_on_startup,
                "mcp_enabled": self.mcp_enabled,
                "mcp_port": self.mcp_port,
                "show_load_popup": self.show_load_popup,
                "insecure_tls": self.insecure_tls,
                "mock_cert_enabled": self.mock_cert_enabled,
                "mock_cert_sync": self.mock_cert_sync,
                "hide_wine_exports": self.hide_wine_exports,
                "fake_vm": self.fake_vm,
                "fake_wine": self.fake_wine,
                "fake_discord": self.fake_discord,
                "fake_discord_user": self.fake_discord_user,
                "fake_discord_id": self.fake_discord_id,
                "fake_discord_token": self.fake_discord_token,
                "dump_mem_dll": self.dump_mem_dll,
                "clean_mem_dll": self.clean_mem_dll,
                "pc_trust": self.pc_trust,
                "pc_trust_apps": self.pc_trust_presets.iter().filter(|(_, on)| *on).map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                "enabled_decoys": self.decoy_presets.iter().filter(|(_, on)| *on).map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                "trace_children": self.trace_children,
                "block_screenshot": self.block_screenshot,
                "screenshot_custom_enabled": self.screenshot_custom_enabled,
                "screenshot_image_path": self.screenshot_image_path,
                "default_reg_profile": self.default_reg_profile,
            });
            let _ = std::fs::write(p, serde_json::to_string_pretty(&obj).unwrap_or_default());
        }
    }

    fn proxies_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/proxies.txt"))
    }

    fn reg_profiles_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/reg_profiles.json"))
    }

    fn load_reg_profiles() -> Vec<RegProfile> {
        let Some(p) = Self::reg_profiles_file() else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<RegProfile>>(&content).unwrap_or_default()
    }

    fn save_reg_profiles(&self) {
        if let Some(p) = Self::reg_profiles_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&self.reg_profiles) {
                let _ = std::fs::write(p, json);
            }
        }
    }

    fn snapshot_reg_profile(&self, name: String) -> RegProfile {
        RegProfile {
            name,
            machine_guid: self.reg_machine_guid.clone(),
            product_id: self.reg_product_id.clone(),
            computer_name: self.reg_computer_name.clone(),
            bios_vendor: self.reg_bios_vendor.clone(),
            sys_manufacturer: self.reg_sys_manufacturer.clone(),
            sys_product: self.reg_sys_product.clone(),
            board_product: self.reg_board_product.clone(),
            board_serial: self.reg_board_serial.clone(),
            bios_version: self.reg_bios_version.clone(),
        }
    }

    fn apply_reg_profile_struct(&mut self, p: &RegProfile) {
        self.reg_machine_guid = p.machine_guid.clone();
        self.reg_product_id = p.product_id.clone();
        self.reg_computer_name = p.computer_name.clone();
        self.reg_bios_vendor = p.bios_vendor.clone();
        self.reg_sys_manufacturer = p.sys_manufacturer.clone();
        self.reg_sys_product = p.sys_product.clone();
        self.reg_board_product = p.board_product.clone();
        if !p.board_serial.is_empty() {
            self.reg_board_serial = p.board_serial.clone();
        }
        self.reg_bios_version = p.bios_version.clone();
    }

    fn load_saved_proxies() -> Vec<String> {
        let Some(p) = Self::proxies_file() else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn save_proxies_to_disk(&self) {
        if let Some(p) = Self::proxies_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, self.saved_proxies.join("\n"));
        }
    }

    fn start_proxy_test(&mut self) {
        if self.proxy_testing {
            return;
        }
        let proxy = self.proxy_url.trim().to_string();
        let (tx, rx) = mpsc::channel();
        self.proxy_testing = true;
        self.proxy_rx = Some(rx);
        self.proxy_test_status = "Testing...".into();

        thread::spawn(move || {
            let t0 = Instant::now();
            let mut cmd = Command::new("curl");
            cmd.arg("-sS").arg("--max-time").arg("8");
            if !proxy.is_empty() {
                cmd.arg("-x").arg(&proxy);
            }
            cmd.arg("https://api.ipify.org");
            let msg = match cmd.output() {
                Ok(out) if out.status.success() => {
                    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    format!("Exit IP: {} ({}ms)", ip, t0.elapsed().as_millis())
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if err.is_empty() {
                        format!("Failed (exit {:?})", out.status.code())
                    } else {
                        format!("Error: {}", err)
                    }
                }
                Err(e) => format!("curl error: {}", e),
            };
            let _ = tx.send(msg);
        });
    }

    fn log_console(&mut self, line: impl Into<String>) {
        self.console_lines.push(line.into());
        if self.console_lines.len() > 2000 {
            let drain = self.console_lines.len() - 2000;
            self.console_lines.drain(0..drain);
        }
    }

    fn open_exe_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Windows Executable", &["exe", "EXE"])
            .add_filter("All Files", &["*"])
            .pick_file()
        {
            if !self.running {
                if self.show_load_popup {
                    self.pending_load_exe = Some(path);
                } else {
                    self.run_target_exe(path);
                }
            }
        }
    }

    fn find_mitmweb() -> Option<PathBuf> {
        if let Some(home) = std::env::var_os("HOME") {
            let local = PathBuf::from(home).join(".local/bin/mitmweb");
            if local.is_file() {
                return Some(local);
            }
        }
        let out = Command::new("which").arg("mitmweb").output().ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }

    /// Splits `scheme://user:pass@host:port` into `(scheme://host:port, Some("user:pass"))`.
    fn split_proxy_auth(raw: &str) -> (String, Option<String>) {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(idx) = trimmed.find("://") {
            (&trimmed[..idx + 3], &trimmed[idx + 3..])
        } else {
            ("http://", trimmed)
        };
        if let Some(at) = rest.rfind('@') {
            let auth = &rest[..at];
            let host = &rest[at + 1..];
            if !auth.is_empty() && !host.is_empty() {
                return (format!("{}{}", scheme, host), Some(auth.to_string()));
            }
        }
        (format!("{}{}", scheme, rest), None)
    }

    fn stop_mitmweb(&mut self) {
        if let Some(mut child) = self.mitm_child.take() {
            let _ = child.kill();
            let _ = child.wait();
            self.log_console("[mitmweb] Stopped");
        }
        self.mitm_status = "Stopped".into();
        self.mitm_upstream_note.clear();
    }

    fn pick_free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(8080)
    }

    fn start_mitmweb(&mut self) {
        self.stop_mitmweb();
        let Some(bin) = Self::find_mitmweb() else {
            self.mitm_status = "Error: mitmweb not found".into();
            self.log_console("[mitmweb] Not found (expected in PATH or ~/.local/bin/mitmweb)");
            return;
        };
        let port = Self::pick_free_port();
        let mut web_port = Self::pick_free_port();
        if web_port == port {
            web_port = port.saturating_add(1);
        }
        self.mitm_port = port.to_string();
        self.mitm_web_port = web_port.to_string();
        let upstream_raw = self.proxy_url.trim().to_string();

        let mut cmd = Command::new(&bin);
        cmd.args([
            "--listen-host",
            "127.0.0.1",
            "--web-host",
            "127.0.0.1",
            "--web-port",
            &web_port.to_string(),
            "--set",
            "web_password=cmon",
            "--no-web-open-browser",
        ]);
        let note = if !upstream_raw.is_empty() {
            let (clean, auth) = Self::split_proxy_auth(&upstream_raw);
            cmd.args(["--mode", &format!("upstream:{}@{}", clean, port)]);
            if let Some(a) = auth {
                cmd.args(["--upstream-auth", &a]);
            }
            clean
        } else {
            cmd.args(["--listen-port", &port.to_string()]);
            "direct".into()
        };
        cmd.stdout(Stdio::null()).stderr(Stdio::inherit());

        match cmd.spawn() {
            Ok(mut child) => {
                // Wait briefly for mitmweb to finish binding its proxy port before launching the target.
                let addr = format!("127.0.0.1:{}", port);
                let deadline = Instant::now() + Duration::from_millis(1500);
                loop {
                    if let Ok(Some(status)) = child.try_wait() {
                        self.mitm_status = format!("Exited: {status}");
                        self.log_console(format!("[error] mitmweb exited during startup: {status}. Check terminal stderr."));
                        return;
                    }
                    if std::net::TcpStream::connect(&addr).is_ok() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        self.mitm_child = Some(child);
                        self.mitm_status = "Startup unconfirmed".into();
                        self.log_console("[error] mitmweb did not accept a TCP connection within 1.5 s. Check terminal stderr.");
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                self.mitm_child = Some(child);
                self.mitm_upstream_note = note.clone();
                self.mitm_status = format!(
                    "Running — 127.0.0.1:{} → {} (UI: http://127.0.0.1:{}  password: cmon)",
                    port, note, web_port
                );
                self.log_console(format!(
                    "[mitmweb] Started on 127.0.0.1:{} → {} (Web UI: http://127.0.0.1:{}/?token=cmon  password: cmon)",
                    port, note, web_port
                ));
            }
            Err(e) => {
                self.mitm_status = format!("Failed: {}", e);
                self.log_console(format!("[mitmweb] Failed to start: {}", e));
            }
        }
    }

    fn clear_session_state(&mut self) {
        self.reset_views();
        self.console_lines.clear();
        self.calls.clear();
        self.flows.clear();
        self.open_calls.clear();
        self.total_seen_calls = 0;
        self.dropped_old_calls = 0;
        self.api_counts.clear();
        self.caller_counts.clear();
        self.dll_counts.clear();
        self.tid_counts.clear();
        self.gle_counts.clear();
        self.top_apis.clear();
        self.top_callers.clear();
        self.top_dlls.clear();
        self.top_tids.clear();
        self.top_gle.clear();
        self.error_count = 0;
        self.selected_call_id = None;
        self.cached_indices.clear();
        self.cached_calls_len = usize::MAX;
        self.cached_summary = crate::summary::TargetSummary::default();
        self.dirty_summary = true;
        self.dropped_files.clear();
        self.dropped_preview.clear();
        self.dropped_preview_title.clear();
        self.active_prefix_dir = None;
        self.captured_certs.clear();
        self.synced_cert_hosts.clear();
        self.discord_call_count = 0;
        self.discord_last_msg.clear();
        self.pc_trust_hits = 0;
        self.pc_trust_last_msg.clear();
    }

    fn run_target_exe(&mut self, path: PathBuf) {
        if self.running {
            return;
        }
        self.exe_path = path.display().to_string();
        let session_dir = crate::runner::cmon_cache_dir().join(format!("live-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&session_dir);
        let log_file = session_dir.join("trace.jsonl");
        self.trace_path = log_file.display().to_string();
        self.clear_session_state();
        self.start_run();
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            if let Some(path) = file.path {
                if !self.running {
                    if self.show_load_popup {
                        self.pending_load_exe = Some(path);
                    } else {
                        self.run_target_exe(path);
                    }
                }
                break;
            }
        }
    }

    fn render_load_popup(&mut self, ctx: &egui::Context) {
        let Some(pending_path) = self.pending_load_exe.clone() else {
            return;
        };
        let fname = pending_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| pending_path.display().to_string());

        let mut do_run = false;
        let mut do_cancel = false;

        // Dim backdrop behind modal
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("load_popup_backdrop"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                ui.painter().rect_filled(
                    screen,
                    0.0,
                    Color32::from_rgba_unmultiplied(10, 11, 14, 175),
                );
                let _ = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            });

        egui::Window::new(format!("Load Executable — {}", fname))
            .id(egui::Id::new("load_executable_modal"))
            .order(egui::Order::Tooltip)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .fixed_size(egui::vec2(560.0, 0.0))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(pending_path.display().to_string())
                        .monospace()
                        .small()
                        .color(COL_DIM),
                );
                ui.separator();

                // Quick DLL preset + filter
                ui.horizontal(|ui| {
                    ui.label("Preset:");
                    let prev = self.preset_idx;
                    egui::ComboBox::from_id_salt("popup_dll_preset")
                        .selected_text(PRESETS[self.preset_idx].0)
                        .width(120.0)
                        .show_ui(ui, |ui| {
                            for (i, (label, _)) in PRESETS.iter().enumerate() {
                                ui.selectable_value(&mut self.preset_idx, i, *label);
                            }
                        });
                    if self.preset_idx != prev {
                        self.dll_filter = PRESETS[self.preset_idx].1.to_string();
                    }
                    ui.label("DLLs:");
                    ui.add(TextEdit::singleline(&mut self.dll_filter).desired_width(240.0));
                });

                ui.add_space(6.0);
                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("Network & Sandbox").strong().color(COL_CALLER));
                    cols[0].checkbox(&mut self.allow_net, "Allow Network");
                    cols[0].checkbox(&mut self.mitm_enabled, "Use mitmweb Proxy");
                    cols[0].checkbox(&mut self.insecure_tls, "Insecure TLS")
                        .on_hover_text("Accept untrusted/incomplete server certificate chains (WinHTTP 12045)");
                    cols[0].checkbox(&mut self.mock_cert_enabled, "Mock Cert");
                    cols[0].checkbox(&mut self.hide_wine_exports, "Hide ntdll Wine exports");
                    cols[0].checkbox(&mut self.apply_reg_profile, "Apply Sandbox Registry Profile");
                    cols[0].checkbox(&mut self.trace_children, "Trace Children (all processes)");

                    cols[1].label(RichText::new("Dump, Privacy & Decoys").strong().color(COL_CALLER));
                    cols[1].checkbox(&mut self.block_screenshot, "Replace Screenshot / Capture");
                    cols[1].checkbox(&mut self.dump_mem_dll, "Dump PE (DLL / EXE) from memory");
                    cols[1].checkbox(&mut self.clean_mem_dll, "Clean dumped PE (fix IAT / base)");
                    cols[1].checkbox(&mut self.fake_discord, "Fake Discord");
                    cols[1].checkbox(&mut self.pc_trust, "Create PC Trust");
                    cols[1].checkbox(&mut self.fake_debugger, "Fake Debugger");
                    cols[1].checkbox(&mut self.fake_vm, "Fake VM");
                    cols[1].checkbox(&mut self.fake_wine, "Fake Wine");
                });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    let run_btn = egui::Button::new(
                        RichText::new("  ▶ Load & Run  ").strong().color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(38, 128, 72))
                    .min_size(egui::vec2(128.0, 28.0));
                    if ui.add(run_btn).clicked() {
                        do_run = true;
                    }
                    if ui
                        .add(egui::Button::new("  Cancel  ").min_size(egui::vec2(88.0, 28.0)))
                        .clicked()
                    {
                        do_cancel = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.mitm_enabled && !self.proxy_url.trim().is_empty() {
                            ui.label(
                                RichText::new(format!("Proxy: {}", self.proxy_url.trim()))
                                    .monospace()
                                    .small()
                                    .color(COL_RET),
                            );
                        }
                    });
                });
            });

        if do_run {
            self.pending_load_exe = None;
            self.save_startup_settings();
            self.run_target_exe(pending_path);
        } else if do_cancel {
            self.pending_load_exe = None;
        }
    }

    fn reset_views(&mut self) {
        // A result from a different trace must never replace this trace's views.
        self.summary_job = None;
        self.flow_job = None;
        self.selected_index = None;
        self.cached_summary = Default::default();
        self.dirty_summary = true;
        self.dirty_flows = false;
    }

    fn load_trace(&mut self) {
        let path = PathBuf::from(self.trace_path.trim());
        match load_paired_calls(&path) {
            Ok((calls, skipped)) => {
                self.reset_views();
                self.flows = build_value_flows(&calls);
                self.recompute_stats(&calls);
                let total = calls.len();
                let active_flows = self.flows.iter().filter(|f| !f.uses.is_empty()).count();
                self.selected_call_id = calls.first().map(|c| c.id);
                self.cached_calls_len = usize::MAX;
                self.calls = calls.into_iter().map(Arc::new).collect();
                self.skipped = skipped;
                self.status_msg = format!("{} calls | {} flows", total, active_flows);
                self.log_console(format!(
                    "[trace] Loaded {} calls ({} flows) from {}",
                    total,
                    active_flows,
                    path.display()
                ));
            }
            Err(e) => {
                self.status_msg = "LOAD ERROR".into();
                self.log_console(format!("[error] {}", e));
            }
        }
    }

    fn recompute_stats(&mut self, calls: &[PairedCall]) {
        self.api_counts.clear();
        self.dll_counts.clear();
        self.caller_counts.clear();
        self.tid_counts.clear();
        self.gle_counts.clear();
        let mut errors = 0usize;

        for c in calls {
            *self.api_counts.entry(c.full_name()).or_default() += 1;
            *self.dll_counts.entry(c.dll.clone()).or_default() += 1;
            *self.caller_counts.entry(c.caller_mod.clone()).or_default() += 1;
            *self.tid_counts.entry(c.tid).or_default() += 1;
            if let Some(g) = c.gle {
                if g != 0 {
                    errors += 1;
                    *self.gle_counts.entry(g).or_default() += 1;
                }
            }
        }

        self.error_count = errors;
        self.sort_top_lists();
    }

    fn sort_top_lists(&mut self) {
        let mut apis: Vec<_> = self.api_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        apis.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_apis = apis;

        let mut callers: Vec<_> = self.caller_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        callers.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_callers = callers;

        let mut dlls: Vec<_> = self.dll_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        dlls.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_dlls = dlls;

        let mut tids: Vec<_> = self.tid_counts.iter().map(|(k, v)| (*k, *v)).collect();
        tids.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_tids = tids;

        let mut gles: Vec<_> = self.gle_counts.iter().map(|(k, v)| (*k, *v)).collect();
        gles.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_gle = gles;
    }

    fn rand_u64() -> u64 {
        let mut buf = [0u8; 8];
        if let Ok(mut f) = File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
            u64::from_le_bytes(buf)
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x1234_5678_9abc_def0)
        }
    }

    fn randomize_reg_profile(&mut self) {
        let a = Self::rand_u64();
        let b = Self::rand_u64();
        self.reg_machine_guid = format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            ((a >> 16) & 0xffff) as u16,
            (a & 0x0fff) as u16,
            (0x8000 | ((b >> 48) & 0x3fff)) as u16,
            b & 0xffff_ffff_ffff
        );
        self.reg_product_id = format!(
            "{:05}-{:05}-{:05}-AA{:03}",
            (a % 89999) + 10000,
            ((a >> 12) % 89999) + 10000,
            (b % 89999) + 10000,
            (b >> 20) % 999
        );
        self.reg_computer_name = format!("DESKTOP-{:07X}", a & 0x0fff_ffff);
        let vendors = ["American Megatrends Inc.", "Award Software", "Phoenix Technologies", "Insyde Corp."];
        let makers = ["ASUS", "MSI", "Gigabyte Technology Co., Ltd.", "ASRock", "Dell Inc.", "Lenovo"];
        let boards = ["PRIME B660M-A", "MAG B650 TOMAHAWK", "B760 GAMING X", "Z790 Steel Legend", "OptiPlex 7010"];
        self.reg_bios_vendor = vendors[(a as usize) % vendors.len()].into();
        self.reg_sys_manufacturer = makers[(b as usize) % makers.len()].into();
        self.reg_sys_product = format!("Model-{:04X}", (a >> 8) & 0xffff);
        self.reg_board_product = boards[((a ^ b) as usize) % boards.len()].into();
        self.reg_board_serial = format!("{:015}", (a ^ b.rotate_left(13)) % 900_000_000_000_000 + 100_000_000_000_000);
        self.reg_bios_version = format!("{}.{}", (a % 9) + 1, (b % 90) + 10);
    }

    fn build_reg_text(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\").replace('"', "\\\"")
        }
        let mut txt = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography]\r\n\
\"MachineGuid\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion]\r\n\
\"ProductId\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName]\r\n\
\"ComputerName\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName]\r\n\
\"ComputerName\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS]\r\n\
\"BIOSVendor\"=\"{}\"\r\n\
\"SystemManufacturer\"=\"{}\"\r\n\
\"SystemProductName\"=\"{}\"\r\n\
\"BaseBoardProduct\"=\"{}\"\r\n\
\"BaseBoardSerialNumber\"=\"{}\"\r\n\
\"BIOSVersion\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation]\r\n\
\"SystemManufacturer\"=\"{}\"\r\n\
\"SystemProductName\"=\"{}\"\r\n\
\"BIOSVendor\"=\"{}\"\r\n\
\"BIOSVersion\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum]\r\n\
\"0\"=\"SCSI\\\\Disk&Ven_NVMe&Prod_{}\\\\4&1a2b3c4d&0&000000\"\r\n\
\"Count\"=dword:00000001\r\n\
\"NextInstance\"=dword:00000001\r\n\r\n\
[HKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0]\r\n\
\"Identifier\"=\"{}\"\r\n",
            esc(&self.reg_machine_guid),
            esc(&self.reg_product_id),
            esc(&self.reg_computer_name),
            esc(&self.reg_computer_name),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_bios_vendor }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_sys_manufacturer }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_sys_product }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_board_product }),
            esc(if self.fake_vm { "0" } else { &self.reg_board_serial }),
            esc(if self.fake_vm { "VBOX   - 1" } else { &self.reg_bios_version }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_sys_manufacturer }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_sys_product }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_bios_vendor }),
            esc(if self.fake_vm { "VBOX   - 1" } else { &self.reg_bios_version }),
            esc(if self.fake_vm { "VBOX_HARDDISK" } else { "Samsung_SSD_980" }),
            esc(if self.fake_vm { "VBOX HARDDISK" } else { "Samsung SSD 980 PRO" }),
        );
        if self.fake_vm {
            txt.push_str(
                "\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vioserial]\r\n\
\"DisplayName\"=\"VirtIO Serial Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vioscsi]\r\n\
\"DisplayName\"=\"VirtIO SCSI Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxGuest]\r\n\
\"DisplayName\"=\"VirtualBox Guest Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vmtools]\r\n\
\"DisplayName\"=\"VMware Tools\"\r\n"
            );
        }
        txt
    }

    fn start_run(&mut self) {
        if self.running {
            return;
        }
        let exe = self.exe_path.trim().to_string();
        if exe.is_empty() {
            self.open_exe_dialog();
            return;
        }
        if !PathBuf::from(&exe).is_file() {
            self.log_console(format!("[error] Target not found: {}", exe));
            self.status_msg = "TARGET NOT FOUND".into();
            return;
        }

        let log_path = if self.trace_path.trim().is_empty() {
            let session_dir = crate::runner::cmon_cache_dir().join(format!("live-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&session_dir);
            let p = session_dir.join("trace.jsonl");
            self.trace_path = p.display().to_string();
            p
        } else {
            let p = PathBuf::from(self.trace_path.trim());
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            p
        };

        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&log_path)
        {
            Ok(file) => file,
            Err(err) => {
                self.log_console(format!("[error] Cannot open trace {}: {err}", log_path.display()));
                self.status_msg = "TRACE ERROR".into();
                return;
            }
        };

        // Clear stale state & sidecar files from any previous run in the same session folder.
        self.clear_session_state();
        let _ = std::fs::remove_file(format!("{}.certs.jsonl", log_path.display()));
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::remove_file(parent.join("discord_ipc.log"));
            let snap_dir = parent.join("snapshots");
            if snap_dir.is_dir() {
                let _ = std::fs::remove_dir_all(&snap_dir);
            }
            let _ = std::fs::create_dir_all(&snap_dir);
        }

        let filter = self.dll_filter.trim().to_string();
        let allow_net = self.allow_net;
        let proxy_url = if self.mitm_enabled {
            let mitm_alive = self
                .mitm_child
                .as_mut()
                .and_then(|c| c.try_wait().ok())
                .map(|st| st.is_none())
                .unwrap_or(false);
            if !mitm_alive {
                self.start_mitmweb();
            }
            if self.mitm_child.is_none() {
                self.status_msg = "PLUGIN STARTUP FAILED".into();
                return;
            }
            let port = self.mitm_port.trim().parse::<u16>().unwrap_or(8080);
            format!("http://127.0.0.1:{}", port)
        } else {
            self.proxy_url.trim().to_string()
        };
        let fake_debugger = self.fake_debugger;
        let insecure_tls = self.insecure_tls;
        let block_screenshot = self.block_screenshot;
        let reg_path = if self.apply_reg_profile || self.fake_vm {
            let p = std::env::temp_dir().join(format!("cmon-reg-{}.reg", std::process::id()));
            let _ = std::fs::write(&p, self.build_reg_text());
            Some(p)
        } else {
            None
        };
        let fake_processes: Vec<String> = self
            .decoy_presets
            .iter()
            .filter(|(_, on)| *on)
            .map(|(name, _)| name.clone())
            .collect();
        let mitm_ca_cert = if self.mitm_enabled {
            std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".mitmproxy/mitmproxy-ca-cert.pem"))
                .filter(|p| p.is_file())
        } else {
            None
        };
        let cfg = crate::runner::RunConfig {
            exe: PathBuf::from(&exe),
            args: Vec::new(),
            log_path: log_path.clone(),
            proton_dir: None,
            prefix_dir: None,
            filter: if filter.is_empty() { None } else { Some(filter) },
            exclude: None,
            include_ntdll: false,
            trace_all: self.trace_children,
            use_dxvk: true,
            allow_net,
            show_display: true,
            capture_terminal_stderr: true,
            use_xvfb: false,
            proxy_url: if proxy_url.is_empty() { None } else { Some(proxy_url) },
            reg_file: reg_path,
            fake_debugger,
            insecure_tls,
            block_screenshot,
            screenshot_image: if self.screenshot_custom_enabled
                && !self.screenshot_image_path.trim().is_empty()
            {
                let p = PathBuf::from(self.screenshot_image_path.trim());
                if p.is_file() { Some(p) } else { None }
            } else {
                None
            },
            fake_processes,
            fake_discord: self.fake_discord,
            fake_discord_user: self.fake_discord_user.clone(),
            fake_discord_id: self.fake_discord_id.clone(),
            fake_discord_token: self.fake_discord_token.clone(),
            dump_mem_dll: self.dump_mem_dll,
            clean_mem_dll: self.clean_mem_dll,
            pc_trust: self.pc_trust,
            pc_trust_apps: self
                .pc_trust_presets
                .iter()
                .filter(|(_, on)| *on)
                .map(|(n, _)| n.clone())
                .collect(),
            mitm_ca_cert,
            mock_cert: if self.mock_cert_enabled && !self.mock_cert_path.trim().is_empty() {
                let p = PathBuf::from(self.mock_cert_path.trim());
                if p.is_file() { Some(p) } else { None }
            } else {
                None
            },
            mock_certs: if self.mock_cert_enabled || self.mock_cert_sync {
                self.mock_cert_maps
                    .iter()
                    .filter_map(|(h, p)| {
                        let h = h.trim();
                        let pb = PathBuf::from(p.trim());
                        if !h.is_empty() && pb.is_file() {
                            Some((h.to_string(), pb))
                        } else {
                            None
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            },
            mock_cert_sync: self.mock_cert_sync,
            hide_wine_exports: self.hide_wine_exports && !self.fake_wine,
        };

        let (tx, rx) = mpsc::sync_channel(32);
        let (done_tx, done_rx) = mpsc::channel();
        self.running = true;
        self.run_exit_code = None;
        self.cert_log_path = Some(PathBuf::from(format!("{}.certs.jsonl", log_path.display())));
        self.cert_log_offset = 0;
        self.discord_log_path = log_path.parent().map(|p| p.join("discord_ipc.log"));
        self.discord_log_offset = 0;
        self.discord_call_count = 0;
        self.discord_last_msg.clear();
        self.pc_trust_hits = 0;
        self.pc_trust_last_msg.clear();
        self.captured_certs.clear();
        self.synced_cert_hosts.clear();
        self.last_summary_update = Instant::now() - Duration::from_secs(1);
        self.last_flow_update = self.last_summary_update;
        self.run_rx = Some(rx);
        self.center_tab = CenterTab::Trace;
        self.status_msg = "TRACING LIVE".into();
        self.log_console(format!(
            "[run] Live tracing {} directly via GE-Proton11-19 + bwrap...",
            exe
        ));

        // Deliver completion after the last read, even for runs shorter than one poll.
        let tx_tail = tx.clone();
        thread::spawn(move || {
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut pending = Vec::new();
            loop {
                let finished = match done_rx.recv_timeout(Duration::from_millis(60)) {
                    Ok(event) => Some(event),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                };
                let finished = match read_trace_batch(&mut reader, &mut pending, &tx_tail) {
                    Ok(()) => finished,
                    Err(err) => {
                        let msg = RunEvent::Log(format!("[error] Trace read: {err}"));
                        if tx_tail.send(msg).is_err() {
                            return;
                        }
                        finished.or_else(|| done_rx.recv().ok())
                    }
                };
                if let Some(event) = finished {
                    let _ = tx_tail.send(event);
                    return;
                }
            }
        });

        thread::spawn(move || {
            let mut prep = match crate::runner::prepare_bwrap_command(&cfg) {
                Ok(p) => p,
                Err(e) => {
                    let _ = done_tx.send(RunEvent::Finished {
                        exit_code: None,
                        error: Some(e),
                    });
                    return;
                }
            };
            if let Some(mut rcmd) = prep.reg_import_cmd.take() {
                let _ = rcmd.status();
            }
            prep.cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let prefix_dir = prep.prefix_dir.clone();
            let mut child: Child = match prep.cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    if let Some(tmp) = prep.temp_prefix {
                        let _ = std::fs::remove_dir_all(tmp);
                    }
                    let _ = done_tx.send(RunEvent::Finished {
                        exit_code: None,
                        error: Some(format!("Failed to launch bwrap: {}", e)),
                    });
                    return;
                }
            };

            let _ = tx.send(RunEvent::Started {
                pid: child.id(),
                prefix_dir,
            });

            if let Some(stdout) = child.stdout.take() {
                let tx_out = tx.clone();
                thread::spawn(move || {
                    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                        let _ = tx_out.send(RunEvent::Log(line));
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx_err = tx.clone();
                thread::spawn(move || {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if log_stderr(&tx_err, &line).is_err() {
                            break;
                        }
                    }
                });
            }

            let status = if let Some(log) = prep.terminal_log {
                wait_with_terminal_log(&mut child, log, &tx)
            } else {
                child.wait()
            };
            // Keep temp_prefix alive so the user can inspect/dump dropped files
            // until the next run or CMon Pro restart (cleanup_stale_prefixes removes it).
            let _ = prep.temp_prefix;
            let exit_code = status.ok().and_then(|s| s.code());
            let _ = done_tx.send(RunEvent::Finished {
                exit_code,
                error: None,
            });
        });
    }

    fn apply_raw_events(&mut self, events: Vec<RawEvent>) {
        const MAX_KEEP: usize = 1_000_000;
        for ev in events {
            if ev.ev == "call" {
                self.total_seen_calls += 1;
                if self.calls.len() >= MAX_KEEP {
                    if self.auto_scroll {
                        let drain = (MAX_KEEP / 10).max(1);
                        self.calls.drain(0..drain);
                        self.selected_index = None;
                        self.dropped_old_calls += drain as u64;
                        self.cached_calls_len = usize::MAX;
                        self.open_calls.retain(|_, idx| {
                            if *idx < drain { return false; }
                            *idx -= drain;
                            true
                        });
                    } else {
                        // Keep existing rows completely still so the user's scroll position never jumps.
                        self.dropped_old_calls += 1;
                        continue;
                    }
                }
                let idx = self.calls.len();
                self.open_calls.insert((ev.pid, ev.id), idx);
                let full_name = format!("{}.{}", ev.dll, ev.func);
                *self.api_counts.entry(full_name).or_default() += 1;
                *self.dll_counts.entry(ev.dll.clone()).or_default() += 1;
                *self.caller_counts.entry(ev.caller_mod.clone()).or_default() += 1;
                *self.tid_counts.entry(ev.tid).or_default() += 1;
                let pc = PairedCall {
                    id: ev.id,
                    pid: ev.pid,
                    tid: ev.tid,
                    ts_call: ev.ts,
                    ts_ret: None,
                    dur_us: None,
                    dll: ev.dll,
                    func: ev.func,
                    caller: ev.caller,
                    caller_mod: ev.caller_mod,
                    args: ev.args,
                    ret: None,
                    ret_i: None,
                    gle: None,
                    buf_in: ev.buf,
                    buf_in_len: ev.buf_len,
                    buf_out: None,
                    buf_out_len: None,
                };
                // Detect Discord file/pipe lookups from trace events (not just discord_ipc.log)
                let fn_l = pc.func.to_lowercase();
                if fn_l.starts_with("createfile")
                    || fn_l.starts_with("findfirstfile")
                    || fn_l.starts_with("getfileattributes")
                {
                    if let Some(s) = pc.args.first().and_then(|a| a.s.as_deref()) {
                        let sl = s.to_lowercase();
                        if sl.contains("discord-ipc-")
                            || sl.contains("\\discord\\")
                            || sl.contains("\\discordptb\\")
                            || sl.contains("\\discordcanary\\")
                        {
                            self.discord_call_count += 1;
                            self.discord_last_msg = format!("{} {}", pc.func, s);
                        }
                        if sl.contains("\\google\\chrome\\")
                            || sl.contains("\\microsoft\\edge\\")
                            || sl.ends_with("\\cookies")
                            || sl.ends_with("\\login data")
                            || sl.ends_with("\\local state")
                        {
                            self.pc_trust_hits += 1;
                            self.pc_trust_last_msg = format!("{} {}", pc.func, s);
                            self.log_console(format!(
                                "[ALERT][pc-trust] Target accessed {} ({})",
                                s, pc.func
                            ));
                        }
                    }
                }
                self.calls.push(Arc::new(pc));
            } else if ev.ev == "ret" {
                if let Some(idx) = self.open_calls.remove(&(ev.pid, ev.id)) {
                    if let Some(c) = self.calls.get_mut(idx) {
                        let c = Arc::make_mut(c);
                        c.ts_ret = Some(ev.ts);
                        c.dur_us = ev.ts.checked_sub(c.ts_call);
                        c.ret = ev.ret;
                        c.ret_i = ev.ret_i;
                        c.gle = ev.gle;
                        c.buf_out = ev.buf;
                        c.buf_out_len = ev.buf_len;
                        if let Some(g) = ev.gle {
                            if g != 0 {
                                self.error_count += 1;
                                *self.gle_counts.entry(g).or_default() += 1;
                            }
                        }
                    }
                    // Returns can arrive after the corresponding call was already drawn.
                    let depends_on_return = self.errors_only
                        || self.has_buf_only
                        || !self.follow_filter.is_empty()
                        || !self.search.is_empty();
                    if depends_on_return
                        && idx < self.cached_calls_len.min(self.calls.len())
                        && self.matches_current_filter(&self.calls[idx])
                    {
                        if let Err(pos) = self.cached_indices.binary_search(&idx) {
                            self.cached_indices.insert(pos, idx);
                        }
                    }
                }
            }
        }
        self.dirty_stats = true;
        self.dirty_flows = true;
        self.dirty_summary = true;
    }

    fn stop_run(&mut self) {
        let Some(pid) = self.child_pid else {
            self.log_console("[run] Waiting for the process to start or the final events to arrive.");
            return;
        };
        let result = Command::new("kill").arg("-TERM").arg(pid.to_string()).status();
        if !matches!(result, Ok(status) if status.success()) {
            self.log_console("[error] Failed to stop the process.");
            return;
        }
        self.child_pid = None;
        self.status_msg = "STOPPING".into();
        self.log_console("[run] Stop requested.");
    }

    fn poll_run(&mut self) -> bool {
        if let Some(ref rx) = self.proxy_rx {
            if let Ok(msg) = rx.try_recv() {
                self.proxy_testing = false;
                self.proxy_rx = None;
                self.proxy_test_status = msg.clone();
                self.log_console(format!("[proxy] {}", msg));
            }
        }
        let mut cert_probe_done = false;
        if let Some(ref rx) = self.cert_probe_rx {
            if let Ok(res) = rx.try_recv() {
                cert_probe_done = true;
                self.cert_probe_busy = false;
                match res {
                    Ok((report, pem)) => {
                        self.cert_probe_report = report;
                        self.cert_probe_pem = pem;
                    }
                    Err(e) => {
                        self.cert_probe_report = format!("Error: {}", e);
                        self.cert_probe_pem.clear();
                    }
                }
            }
        }
        if cert_probe_done {
            self.cert_probe_rx = None;
        }
        // Auto-tail Fake Discord named-pipe IPC events (discord_ipc.log) into Console.
        if let Some(ref dp) = self.discord_log_path.clone() {
            if dp.is_file() {
                if let Ok(mut f) = std::fs::File::open(dp) {
                    use std::io::{Read, Seek, SeekFrom};
                    if let Ok(meta) = f.metadata() {
                        if meta.len() > self.discord_log_offset {
                            let _ = f.seek(SeekFrom::Start(self.discord_log_offset));
                            let mut chunk = String::new();
                            if f.read_to_string(&mut chunk).is_ok() {
                                if let Some(last_nl) = chunk.rfind('\n') {
                                    let complete = &chunk[..=last_nl];
                                    self.discord_log_offset += complete.len() as u64;
                                    for line in complete.lines() {
                                        let trimmed = line.trim();
                                        if !trimmed.is_empty() {
                                            if trimmed.contains("CONNECT")
                                                || trimmed.contains("HANDSHAKE")
                                                || trimmed.contains("CMD:")
                                                || trimmed.contains("PING")
                                            {
                                                self.discord_call_count += 1;
                                                self.discord_last_msg = trimmed.to_string();
                                            }
                                            self.log_console(format!("[discord] {}", trimmed));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Auto-tail real server certificates logged passively by winhttp.dll (CMON_CERT_REPORT_LOG).
        if let Some(ref cp) = self.cert_log_path.clone() {
            if cp.is_file() {
                if let Ok(mut f) = std::fs::File::open(cp) {
                    use std::io::{Read, Seek, SeekFrom};
                    if let Ok(meta) = f.metadata() {
                        if meta.len() > self.cert_log_offset {
                            let _ = f.seek(SeekFrom::Start(self.cert_log_offset));
                            let mut chunk = String::new();
                            if f.read_to_string(&mut chunk).is_ok() {
                                if let Some(last_nl) = chunk.rfind('\n') {
                                    let complete = &chunk[..=last_nl];
                                    self.cert_log_offset += complete.len() as u64;
                                    for line in complete.lines() {
                                        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line) {
                                            let raw_host = val.get("host").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                                            let proto = val.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                            let subj = val.get("subject").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                            let is_loopback = |h: &str| -> bool {
                                                let bare = h
                                                    .split(':')
                                                    .next()
                                                    .unwrap_or(h)
                                                    .trim()
                                                    .trim_matches(['[', ']'])
                                                    .to_lowercase();
                                                bare.is_empty()
                                                    || bare == "localhost"
                                                    || bare == "127.0.0.1"
                                                    || bare == "::1"
                                                    || bare == "0.0.0.0"
                                            };
                                            let resolved_host = if is_loopback(&raw_host) {
                                                subj.split([',', ';', '/'])
                                                    .find_map(|part| {
                                                        let p = part.trim();
                                                        p.strip_prefix("CN=").or_else(|| p.strip_prefix("cn="))
                                                    })
                                                    .map(|s| s.trim().to_string())
                                                    .filter(|s| !s.is_empty() && !s.starts_with("*.") && !is_loopback(s))
                                                    .unwrap_or_default()
                                            } else {
                                                raw_host.clone()
                                            };
                                            if resolved_host.is_empty() {
                                                continue;
                                            }
                                            if resolved_host != raw_host {
                                                val["host"] = serde_json::Value::String(resolved_host.clone());
                                            }
                                            self.log_console(format!("[cert] {} ({}) {}", resolved_host, proto, subj));
                                            if self.mock_cert_sync {
                                                let h_low = resolved_host.to_lowercase();
                                                if self.synced_cert_hosts.insert(h_low) {
                                                    let tx = self.sync_cert_tx.clone();
                                                    let h_fetch = resolved_host.clone();
                                                    thread::spawn(move || {
                                                        let res = crate::runner::fetch_real_cert(&h_fetch);
                                                        let _ = tx.send((h_fetch, res));
                                                    });
                                                }
                                            }
                                            self.captured_certs.push(val);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Drain background auto-synced real certificates into Mock Cert mappings (+ live cfg reload).
        while let Ok((host, res)) = self.sync_cert_rx.try_recv() {
            match res {
                Ok((_report, pem)) => {
                    let safe_host = host.trim().replace([':', '/', '\\'], "_");
                    let path = crate::runner::cmon_cache_dir()
                        .join(format!("fetched-{}.pem", if safe_host.is_empty() { "server" } else { &safe_host }));
                    if std::fs::write(&path, &pem).is_ok() {
                        let p_str = path.display().to_string();
                        if let Some(existing) = self
                            .mock_cert_maps
                            .iter_mut()
                            .find(|(eh, _)| eh.eq_ignore_ascii_case(&host))
                        {
                            existing.1 = p_str.clone();
                        } else {
                            self.mock_cert_maps.push((host.clone(), p_str.clone()));
                        }
                        self.mock_cert_enabled = true;
                        self.log_console(format!("[cert-sync] {} -> {}", host, p_str));
                        if let Some(ref pfx) = self.active_prefix_dir {
                            let mut cfg_text = String::new();
                            for (idx, (h, p)) in self.mock_cert_maps.iter().enumerate() {
                                let pb = PathBuf::from(p.trim());
                                if !h.trim().is_empty() && pb.is_file() {
                                    let name = format!("cmon-mock-cert-{}.crt", idx);
                                    if std::fs::copy(&pb, pfx.join(&name)).is_ok() {
                                        cfg_text.push_str(&format!("{}=Z:\\sandbox\\{}\n", h.trim(), name));
                                    }
                                }
                            }
                            if !self.mock_cert_path.trim().is_empty() {
                                let pb = PathBuf::from(self.mock_cert_path.trim());
                                if pb.is_file() {
                                    let name = "cmon-mock-cert-default.crt";
                                    if std::fs::copy(&pb, pfx.join(name)).is_ok() {
                                        cfg_text.push_str(&format!("*=Z:\\sandbox\\{}\n", name));
                                    }
                                }
                            }
                            let _ = std::fs::write(pfx.join("cmon-mock-certs.cfg"), cfg_text);
                        }
                    }
                }
                Err(e) => {
                    self.log_console(format!("[cert-sync] {} failed: {}", host, e));
                }
            }
        }
        let mut finished = false;
        let started = Instant::now();
        let mut backlog = false;
        while let Some(Ok(ev)) = self.run_rx.as_ref().map(Receiver::try_recv) {
            match ev {
                RunEvent::Started { pid, prefix_dir } => {
                    self.child_pid = Some(pid);
                    self.active_prefix_dir = Some(prefix_dir);
                    self.dropped_files.clear();
                    self.dropped_preview.clear();
                    self.dropped_preview_title.clear();
                }
                RunEvent::Log(line) => self.log_console(line),
                RunEvent::Events(batch) => {
                    self.apply_raw_events(batch);
                    if self.dropped_old_calls > 0 {
                        self.status_msg = format!(
                            "LIVE: {} (total {})",
                            self.calls.len(),
                            self.total_seen_calls
                        );
                    } else {
                        self.status_msg = format!("LIVE: {} calls", self.calls.len());
                    }
                }
                RunEvent::Finished { exit_code, error } => {
                    finished = true;
                    self.running = false;
                    self.run_rx = None;
                    self.child_pid = None;
                    self.run_exit_code = exit_code;
                    if let Some(err) = error {
                        self.log_console(format!("[error] {}", err));
                        self.status_msg = "RUN ERROR".into();
                    } else {
                        self.log_console(format!("[run] Exited with code {:?}", exit_code));
                        self.refresh_dropped_files();
                        self.status_msg = format!(
                            "DONE ({:?}) | {} calls (total {})",
                            exit_code,
                            self.calls.len(),
                            self.total_seen_calls
                        );
                    }
                }
            }
            if started.elapsed() >= Duration::from_millis(3) && self.running {
                backlog = true;
                break;
            }
        }

        if self.dirty_stats
            && (finished || self.last_stats_update.elapsed() >= Duration::from_millis(1200))
        {
            self.dirty_stats = false;
            self.last_stats_update = Instant::now();
            self.sort_top_lists();
            if !finished && self.center_tab == CenterTab::DroppedFiles {
                self.refresh_dropped_files();
            }
        } else if self.running
            && self.center_tab == CenterTab::DroppedFiles
            && self.last_stats_update.elapsed() >= Duration::from_millis(1200)
        {
            self.last_stats_update = Instant::now();
            self.refresh_dropped_files();
        }
        if let Some(result) = finished_job(&mut self.summary_job) {
            match result {
                Ok(summary) => self.cached_summary = summary,
                Err(_) => self.log_console("[error] Summary worker failed"),
            }
        }
        if let Some(result) = finished_job(&mut self.flow_job) {
            match result {
                Ok(flows) => self.flows = flows,
                Err(_) => self.log_console("[error] Flow worker failed"),
            }
        }
        // Only compute handle/pointer flows when a Flow view is actually visible!
        if self.dirty_flows
            && self.flow_job.is_none()
            && (!self.running || self.last_flow_update.elapsed() >= Duration::from_secs(1))
            && (self.center_tab == CenterTab::Flows || self.right_tab == RightTab::Flow)
        {
            self.dirty_flows = false;
            let start = self.calls.len().saturating_sub(100_000);
            let calls = self.calls[start..].to_vec();
            self.flow_job = Some(thread::spawn(move || {
                build_value_flows(calls.iter().map(Arc::as_ref))
            }));
            self.last_flow_update = Instant::now();
        }
        backlog
    }

    fn selected_call(&mut self) -> Option<Arc<PairedCall>> {
        let id = self.selected_call_id?;
        let idx = self.selected_index
            .filter(|&i| self.calls.get(i).is_some_and(|c| c.id == id))
            .or_else(|| self.calls.iter().position(|c| c.id == id));
        self.selected_index = idx;
        idx.map(|i| Arc::clone(&self.calls[i]))
    }

    fn ensure_icon_tex(&mut self, ctx: &egui::Context) -> egui::TextureId {
        if let Some(ref tex) = self.icon_tex {
            return tex.id();
        }
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [ICON_SIZE as usize, ICON_SIZE as usize],
            ICON_RGBA,
        );
        let tex = ctx.load_texture("cmon_icon", img, egui::TextureOptions::LINEAR);
        let id = tex.id();
        self.icon_tex = Some(tex);
        id
    }

    fn render_toolbar(&mut self, ui: &mut egui::Ui) {
        let icon_id = self.ensure_icon_tex(ui.ctx());
        ui.horizontal(|ui| {
            ui.image((icon_id, egui::vec2(22.0, 22.0)));
            ui.label(
                RichText::new("CMon Pro")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();

            if ui.button("Open .exe").clicked() {
                self.open_exe_dialog();
            }
            ui.separator();

            if !self.running {
                let run_btn = egui::Button::new(
                    RichText::new("▶ Run")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(38, 128, 72));
                if ui.add(run_btn).clicked() {
                    self.start_run();
                }
            } else {
                let stop_btn = egui::Button::new(
                    RichText::new("■ Stop").strong().color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(168, 48, 48));
                if ui.add(stop_btn).clicked() {
                    self.stop_run();
                }
            }

            ui.separator();
            ui.label("Preset:");
            let prev = self.preset_idx;
            egui::ComboBox::from_id_salt("dll_preset")
                .selected_text(PRESETS[self.preset_idx].0)
                .width(105.0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in PRESETS.iter().enumerate() {
                        ui.selectable_value(&mut self.preset_idx, i, *label);
                    }
                });
            if self.preset_idx != prev {
                self.dll_filter = PRESETS[self.preset_idx].1.to_string();
            }

            ui.label("DLLs:");
            ui.add(TextEdit::singleline(&mut self.dll_filter).desired_width(170.0));
            ui.checkbox(&mut self.allow_net, "Net");
            if ui
                .checkbox(&mut self.trace_children, "Trace Children")
                .on_hover_text("Also trace child processes spawned with a different .exe name (disables CMON_TARGET filter)")
                .changed()
            {
                self.save_startup_settings();
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let badge_col = if self.running {
                    Color32::from_rgb(245, 190, 60)
                } else {
                    COL_RET
                };
                ui.label(
                    RichText::new(&self.status_msg)
                        .monospace()
                        .strong()
                        .color(badge_col),
                );
            });
        });

        ui.horizontal(|ui| {
            ui.label(RichText::new("Target:").color(COL_DIM).small());
            ui.add(
                TextEdit::singleline(&mut self.exe_path)
                    .hint_text("Drop any Windows .exe anywhere on this window to run & trace it")
                    .desired_width(360.0),
            );
            ui.separator();
            ui.label(RichText::new("Proxy:").color(COL_DIM).small());
            ui.add(
                TextEdit::singleline(&mut self.proxy_url)
                    .hint_text("http://127.0.0.1:8080")
                    .desired_width(180.0),
            );
            if !self.proxy_url.is_empty() && ui.small_button("×").clicked() {
                self.proxy_url.clear();
            }
            if !self.saved_proxies.is_empty() {
                let mut picked: Option<String> = None;
                let mut del_idx: Option<usize> = None;
                egui::ComboBox::from_id_salt("saved_proxies")
                    .selected_text("Saved")
                    .width(70.0)
                    .show_ui(ui, |ui| {
                        for (i, p) in self.saved_proxies.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if ui.selectable_label(self.proxy_url == *p, p).clicked() {
                                    picked = Some(p.clone());
                                }
                                if ui.small_button("✕").clicked() {
                                    del_idx = Some(i);
                                }
                            });
                        }
                    });
                if let Some(p) = picked {
                    self.proxy_url = p;
                }
                if let Some(i) = del_idx {
                    self.saved_proxies.remove(i);
                    self.save_proxies_to_disk();
                }
            }
            if ui.small_button("Save").clicked() {
                let trimmed = self.proxy_url.trim().to_string();
                if !trimmed.is_empty() && !self.saved_proxies.contains(&trimmed) {
                    self.saved_proxies.push(trimmed.clone());
                    self.save_proxies_to_disk();
                    self.log_console(format!("[proxy] Saved {}", trimmed));
                }
            }
            let test_btn = ui.add_enabled(
                !self.proxy_testing,
                egui::Button::new(if self.proxy_testing { "Testing..." } else { "Test IP" }).small(),
            );
            if test_btn.clicked() {
                self.start_proxy_test();
            }
            if !self.proxy_test_status.is_empty() {
                let col = if self.proxy_test_status.starts_with("Exit IP:") {
                    COL_RET
                } else if self.proxy_test_status == "Testing..." {
                    COL_CALLER
                } else {
                    COL_ERR
                };
                ui.label(RichText::new(&self.proxy_test_status).monospace().small().color(col));
            }
        });
    }

    fn render_left_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Apis, "APIs");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Callers, "Callers");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Dlls, "DLLs");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Threads, "TIDs");
        });
        ui.separator();

        if !self.api_filter.is_empty()
            || !self.caller_filter.is_empty()
            || !self.dll_col_filter.is_empty()
            || self.tid_filter.is_some()
            || !self.hidden_dlls.is_empty()
            || !self.hidden_tids.is_empty()
        {
            if ui.small_button("Clear sidebar filter").clicked() {
                self.api_filter.clear();
                self.caller_filter.clear();
                self.dll_col_filter.clear();
                self.tid_filter = None;
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
            }
        }

        let count = match self.sidebar_tab {
            SidebarTab::Apis => self.top_apis.len(),
            SidebarTab::Callers => self.top_callers.len(),
            SidebarTab::Dlls => self.top_dlls.len(),
            SidebarTab::Threads => self.top_tids.len(),
        };
        let height = ui.spacing().interact_size.y;
        ScrollArea::vertical()
            .id_salt(("sidebar_scroll", std::mem::discriminant(&self.sidebar_tab)))
            .show_rows(ui, height, count, |ui, rows| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                match self.sidebar_tab {
                    SidebarTab::Apis => {
                        for (name, count) in &self.top_apis[rows] {
                            let active = self.api_filter.eq_ignore_ascii_case(name);
                            let text = format!("{:>4}  {}", count, name);
                            if ui
                                .selectable_label(
                                    active,
                                    RichText::new(text).monospace().size(12.0).color(COL_API),
                                )
                                .clicked()
                            {
                                if active {
                                    self.api_filter.clear();
                                } else {
                                    self.api_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                        }
                    }
                    SidebarTab::Callers => {
                        for (name, count) in &self.top_callers[rows] {
                            let active = self.caller_filter.eq_ignore_ascii_case(name);
                            let text = format!("{:>4}  {}", count, name);
                            if ui
                                .selectable_label(
                                    active,
                                    RichText::new(text).monospace().size(12.0).color(COL_CALLER),
                                )
                                .clicked()
                            {
                                if active {
                                    self.caller_filter.clear();
                                } else {
                                    self.caller_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                        }
                    }
                    SidebarTab::Dlls => {
                        let mut hide_dll: Option<String> = None;
                        let mut only_dll: Option<String> = None;
                        for (name, count) in &self.top_dlls[rows] {
                            let key = name.to_lowercase();
                            let active = self.dll_col_filter.eq_ignore_ascii_case(name);
                            let hidden = self.hidden_dlls.contains(&key);
                            let prefix = if hidden { "✕ " } else { "" };
                            let text = format!("{}{:>4}  {}", prefix, count, name);
                            let col = if hidden { COL_DIM } else { Color32::LIGHT_GRAY };
                            let resp = ui.selectable_label(
                                active,
                                RichText::new(text).monospace().size(12.0).color(col),
                            );
                            if resp.clicked() {
                                if active {
                                    self.dll_col_filter.clear();
                                } else {
                                    self.dll_col_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                            resp.context_menu(|ui| {
                                if ui.button(format!("Only show module {}", name)).clicked() {
                                    only_dll = Some(name.clone());
                                    ui.close_menu();
                                }
                                let label = if hidden {
                                    format!("Unhide module {}", name)
                                } else {
                                    format!("Hide module {}", name)
                                };
                                if ui.button(label).clicked() {
                                    hide_dll = Some(key);
                                    ui.close_menu();
                                }
                            });
                        }
                        if let Some(d) = only_dll {
                            self.dll_col_filter = d;
                            self.center_tab = CenterTab::Trace;
                        }
                        if let Some(k) = hide_dll {
                            if !self.hidden_dlls.remove(&k) {
                                self.hidden_dlls.insert(k);
                            }
                        }
                    }
                    SidebarTab::Threads => {
                        let mut hide_tid: Option<u32> = None;
                        let mut only_tid: Option<u32> = None;
                        for &(tid, count) in &self.top_tids[rows] {
                            let active = self.tid_filter == Some(tid);
                            let hidden = self.hidden_tids.contains(&tid);
                            let prefix = if hidden { "✕ " } else { "" };
                            let text = format!("{}{:>5}  TID {}", prefix, count, tid);
                            let col = if hidden { COL_DIM } else { Color32::from_rgb(160, 180, 210) };
                            let resp = ui.selectable_label(
                                active,
                                RichText::new(text).monospace().size(12.0).color(col),
                            );
                            if resp.clicked() {
                                if active {
                                    self.tid_filter = None;
                                } else {
                                    self.tid_filter = Some(tid);
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                            resp.context_menu(|ui| {
                                if ui.button(format!("Only show TID {}", tid)).clicked() {
                                    only_tid = Some(tid);
                                    ui.close_menu();
                                }
                                let label = if hidden {
                                    format!("Unhide TID {}", tid)
                                } else {
                                    format!("Hide TID {}", tid)
                                };
                                if ui.button(label).clicked() {
                                    hide_tid = Some(tid);
                                    ui.close_menu();
                                }
                            });
                        }
                        if let Some(t) = only_tid {
                            self.tid_filter = Some(t);
                            self.center_tab = CenterTab::Trace;
                        }
                        if let Some(t) = hide_tid {
                            if !self.hidden_tids.remove(&t) {
                                self.hidden_tids.insert(t);
                            }
                        }
                    }
                }
            });
    }

    fn render_right_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.right_tab, RightTab::Inspector, "Inspector");
            ui.selectable_value(&mut self.right_tab, RightTab::Flow, "Flow");
            ui.selectable_value(&mut self.right_tab, RightTab::Hex, "Hex");
        });
        ui.separator();

        let Some(c) = self.selected_call() else {
            ui.label(RichText::new("Select a call to inspect.").color(COL_DIM));
            return;
        };

        match self.right_tab {
            RightTab::Inspector => {
                ScrollArea::vertical().id_salt("right_inspector_scroll").show(ui, |ui| {
                    let ret = c.ret.as_deref().unwrap_or("?");
                    let gle = c.gle.unwrap_or(0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("#{}  {}", c.id, c.full_name()))
                                .monospace()
                                .strong()
                                .color(COL_API),
                        );
                        if ui.small_button("Copy Fn").clicked() {
                            ui.ctx().copy_text(c.full_name());
                        }
                        if ui.small_button("Copy All").clicked() {
                            let mut txt = format!(
                                "#{} {}({}) from {} ({}) -> {} gle={} {}us",
                                c.id,
                                c.full_name(),
                                c.format_args(),
                                c.caller_mod,
                                c.caller,
                                ret,
                                gle,
                                c.dur_us.unwrap_or(0)
                            );
                            if let Some(ref b) = c.buf_in {
                                txt.push_str(&format!(
                                    "\nin: \"{}\"",
                                    crate::trace::hex_to_ascii_preview(b)
                                ));
                            }
                            if let Some(ref b) = c.buf_out {
                                txt.push_str(&format!(
                                    "\nout: \"{}\"",
                                    crate::trace::hex_to_ascii_preview(b)
                                ));
                            }
                            ui.ctx().copy_text(txt);
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Caller: {}", c.caller_mod))
                                .monospace()
                                .color(COL_CALLER),
                        );
                        if ui.small_button("Copy Module").clicked() {
                            ui.ctx().copy_text(c.caller_mod.clone());
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Addr:   {}  (pid:tid {}:{})", c.caller, c.pid, c.tid))
                                .monospace()
                                .size(11.5)
                                .color(COL_DIM),
                        );
                        if ui.small_button("Copy Addr").clicked() {
                            ui.ctx().copy_text(c.caller.clone());
                        }
                    });
                    let gle_col = if gle != 0 { COL_ERR } else { COL_DIM };
                    let ret_hint = crate::api_sigs::format_ret_hint(&c.func, ret);
                    let ret_display = if ret_hint.is_empty() {
                        format!("Return: {}", ret)
                    } else {
                        format!("Return: {} ({})", ret, ret_hint)
                    };
                    let gle_display = match crate::api_sigs::gle_name(gle) {
                        Some(name) => format!("gle={} ({})", gle, name),
                        None => format!("gle={}", gle),
                    };
                    ui.label(RichText::new(ret_display).monospace().color(COL_RET));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(gle_display).monospace().size(11.5).color(gle_col));
                        ui.label(RichText::new(format!("{}us", c.dur_us.unwrap_or(0))).monospace().size(11.5).color(COL_DIM));
                    });
                    ui.horizontal(|ui| {
                        if let Some(ref r) = c.ret {
                            if ui.small_button("Copy Return").clicked() {
                                ui.ctx().copy_text(r.clone());
                            }
                            if ui.small_button(format!("Follow {}", r)).clicked() {
                                self.follow_filter = normalize_hex(r);
                            }
                        }
                    });

                    ui.add_space(6.0);
                    ui.label(RichText::new("Arguments").strong().size(12.0));
                    ui.separator();
                    let arg_descs = crate::api_sigs::lookup_args(&c.func);
                    for (i, a) in c.args.iter().enumerate() {
                        let desc = arg_descs.and_then(|s| s.get(i));
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                if let Some(d) = desc {
                                    ui.label(
                                        RichText::new(format!("[{}] {} ({})", d.dir, d.name, d.typ))
                                            .monospace()
                                            .strong()
                                            .size(11.5)
                                            .color(COL_API),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(format!("arg[{}] ({})", i, a.t))
                                            .monospace()
                                            .size(11.5)
                                            .color(COL_DIM),
                                    );
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&a.v).monospace().size(11.5));
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(a.v.clone());
                                }
                                if ui.small_button("Follow").clicked() {
                                    self.follow_filter = normalize_hex(&a.v);
                                }
                            });
                            if let Some(ref s) = a.s {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("\"{}\"", s))
                                            .monospace()
                                            .size(11.5)
                                            .color(COL_CALLER),
                                    );
                                    if ui.small_button("Copy str").clicked() {
                                        ui.ctx().copy_text(s.clone());
                                    }
                                });
                            }
                        });
                    }
                });
            }
            RightTab::Flow => {
                let mut keys: Vec<String> = Vec::new();
                if let Some(ref r) = c.ret {
                    let norm = normalize_hex(r);
                    if norm != "0x0" && norm != "0x1" {
                        keys.push(norm);
                    }
                }
                for a in &c.args {
                    let norm = normalize_hex(&a.v);
                    if norm != "0x0" && norm != "0x1" && !keys.contains(&norm) {
                        keys.push(norm);
                    }
                }

                ScrollArea::vertical().id_salt("right_flow_scroll").show(ui, |ui| {
                    let mut found = false;
                    for key in &keys {
                        for f in self.flows.iter().filter(|f| &f.value == key && !f.uses.is_empty()) {
                            found = true;
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&f.value).monospace().strong().color(COL_RET));
                                    if ui.small_button("Filter").clicked() {
                                        self.follow_filter = f.value.clone();
                                        self.center_tab = CenterTab::Trace;
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "from {} (#{}, {})",
                                        f.producer_fn, f.producer_id, f.producer_caller
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(COL_CALLER),
                                );
                                ui.add_space(2.0);
                                for u in f.uses.iter().take(25) {
                                    let label = format!(
                                        "-> {} [arg{}] #{}",
                                        u.full_name, u.arg_idx, u.call_id
                                    );
                                    if ui
                                        .link(RichText::new(label).monospace().size(11.0).color(COL_API))
                                        .clicked()
                                    {
                                        self.selected_call_id = Some(u.call_id);
                                        self.center_tab = CenterTab::Trace;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                        }
                    }
                    if !found {
                        ui.label(
                            RichText::new("No tracked downstream handle flows for this call.")
                                .color(COL_DIM)
                                .size(12.0),
                        );
                    }
                });
            }
            RightTab::Hex => {
                ScrollArea::vertical().id_salt("right_hex_scroll").show(ui, |ui| {
                    let mut any = false;
                    if let Some(ref hex) = c.buf_in {
                        any = true;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "INPUT BUFFER ({}B)",
                                    c.buf_in_len.unwrap_or((hex.len() / 2) as u32)
                                ))
                                .monospace()
                                .strong()
                                .color(COL_API),
                            );
                            if ui.small_button("Copy Hex").clicked() {
                                ui.ctx().copy_text(hex.clone());
                            }
                            if ui.small_button("Copy ASCII").clicked() {
                                ui.ctx().copy_text(crate::trace::hex_to_ascii_preview(hex));
                            }
                        });
                        ui.label(RichText::new(format_hexdump(hex)).monospace().size(11.5));
                    }
                    if let Some(ref hex) = c.buf_out {
                        any = true;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "OUTPUT BUFFER ({}B)",
                                    c.buf_out_len.unwrap_or((hex.len() / 2) as u32)
                                ))
                                .monospace()
                                .strong()
                                .color(COL_RET),
                            );
                            if ui.small_button("Copy Hex").clicked() {
                                ui.ctx().copy_text(hex.clone());
                            }
                            if ui.small_button("Copy ASCII").clicked() {
                                ui.ctx().copy_text(crate::trace::hex_to_ascii_preview(hex));
                            }
                        });
                        ui.label(RichText::new(format_hexdump(hex)).monospace().size(11.5));
                    }
                    if !any {
                        ui.label(RichText::new("No captured buffer for this call.").color(COL_DIM));
                    }
                });
            }
        }
    }

    fn matches_current_filter(&self, c: &PairedCall) -> bool {
        if self.errors_only && c.gle.unwrap_or(0) == 0 {
            return false;
        }
        if self.has_buf_only && c.buf_in.is_none() && c.buf_out.is_none() {
            return false;
        }
        if self.hide_dll_callers {
            let caller_mod_name = c
                .caller_mod
                .split('+')
                .next()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if caller_mod_name.is_empty() || caller_mod_name.ends_with(".dll") {
                return false;
            }
        }
        if !self.hidden_apis.is_empty() && self.hidden_apis.contains(&c.full_name().to_lowercase()) {
            return false;
        }
        if !self.hidden_dlls.is_empty() && self.hidden_dlls.contains(&c.dll.to_lowercase()) {
            return false;
        }
        if !self.hidden_callers.is_empty()
            && self.hidden_callers.contains(&c.caller_mod.to_lowercase())
        {
            return false;
        }
        if let Some(tf) = self.tid_filter {
            if c.tid != tf {
                return false;
            }
        }
        if !self.hidden_tids.is_empty() && self.hidden_tids.contains(&c.tid) {
            return false;
        }
        let dq = self.dll_col_filter.trim().to_lowercase();
        if !dq.is_empty() {
            let dll_l = c.dll.to_lowercase();
            let matched = dq
                .split(',')
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .any(|p| dll_l.contains(p));
            if !matched {
                return false;
            }
        }
        let aq = self.api_filter.trim().to_lowercase();
        if !aq.is_empty() && c.full_name().to_lowercase() != aq {
            return false;
        }
        let cq = self.caller_filter.trim().to_lowercase();
        if !cq.is_empty()
            && !c.caller_mod.to_lowercase().contains(&cq)
            && !c.caller.to_lowercase().contains(&cq)
        {
            return false;
        }
        let fq_raw = self.follow_filter.trim();
        if !fq_raw.is_empty() {
            let f = normalize_hex(fq_raw);
            let in_ret = c.ret.as_deref().map(|r| normalize_hex(r) == f).unwrap_or(false);
            let in_args = c.args.iter().any(|a| normalize_hex(&a.v) == f);
            if !in_ret && !in_args {
                return false;
            }
        }
        let q = self.search.trim().to_lowercase();
        if !q.is_empty() {
            let hit_name = c.full_name().to_lowercase().contains(&q);
            let hit_args = c.args.iter().any(|a| {
                a.v.to_lowercase().contains(&q)
                    || a.s.as_deref().map(|s| s.to_lowercase().contains(&q)).unwrap_or(false)
            });
            let hit_buf = c
                .buf_in
                .as_deref()
                .map(|h| crate::trace::hex_to_ascii_preview(h).to_lowercase().contains(&q))
                .unwrap_or(false)
                || c.buf_out
                    .as_deref()
                    .map(|h| crate::trace::hex_to_ascii_preview(h).to_lowercase().contains(&q))
                    .unwrap_or(false);
            if !hit_name && !hit_args && !hit_buf {
                return false;
            }
        }
        true
    }

    fn refresh_filtered_cache(&mut self) {
        let mut hidden_a: Vec<&str> = self.hidden_apis.iter().map(|s| s.as_str()).collect();
        hidden_a.sort_unstable();
        let mut hidden_c: Vec<&str> = self.hidden_callers.iter().map(|s| s.as_str()).collect();
        hidden_c.sort_unstable();
        let mut hidden_d: Vec<&str> = self.hidden_dlls.iter().map(|s| s.as_str()).collect();
        hidden_d.sort_unstable();
        let mut hidden_t: Vec<u32> = self.hidden_tids.iter().copied().collect();
        hidden_t.sort_unstable();
        let key = format!(
            "{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}",
            self.search,
            self.caller_filter,
            self.dll_col_filter,
            self.api_filter,
            self.follow_filter,
            self.tid_filter,
            self.errors_only,
            self.has_buf_only,
            self.hide_dll_callers,
            hidden_a,
            hidden_c,
            hidden_d,
            hidden_t
        );
        if self.cached_filter_key != key || self.cached_calls_len > self.calls.len() {
            self.cached_indices.clear();
            self.cached_filter_key = key;
            self.cached_calls_len = 0;
        }
        // Keep scrolling and typing responsive while filtering a large trace.
        if self.search.is_empty() && self.caller_filter.is_empty()
            && self.dll_col_filter.is_empty() && self.api_filter.is_empty()
            && self.follow_filter.is_empty() && self.tid_filter.is_none()
            && !self.errors_only && !self.has_buf_only && !self.hide_dll_callers
            && hidden_a.is_empty() && hidden_c.is_empty()
            && hidden_d.is_empty() && hidden_t.is_empty()
        {
            self.cached_indices.extend(self.cached_calls_len..self.calls.len());
            self.cached_calls_len = self.calls.len();
            return;
        }
        let started = Instant::now();
        while self.cached_calls_len < self.calls.len() {
            let end = (self.cached_calls_len + 256).min(self.calls.len());
            for idx in self.cached_calls_len..end {
                if self.matches_current_filter(&self.calls[idx]) {
                    self.cached_indices.push(idx);
                }
            }
            self.cached_calls_len = end;
            if started.elapsed() >= Duration::from_millis(3) {
                break;
            }
        }
    }

    fn render_trace_table(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Modules:");
            ui.add(
                TextEdit::singleline(&mut self.dll_col_filter)
                    .hint_text("winhttp,ws2_32,crypt32")
                    .desired_width(160.0),
            );
            if ui.small_button("All").clicked() {
                self.dll_col_filter.clear();
            }
            if ui.small_button("WinHTTP").clicked() {
                self.dll_col_filter = "winhttp".into();
            }
            if ui.small_button("Network").clicked() {
                self.dll_col_filter = "winhttp,ws2_32,wininet,dnsapi,secur32,crypt32".into();
            }
            if ui.small_button("File").clicked() {
                self.dll_col_filter = "kernel32,kernelbase".into();
            }
            if ui.small_button("Reg").clicked() {
                self.dll_col_filter = "advapi32".into();
            }
        });
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                TextEdit::singleline(&mut self.search)
                    .hint_text("API, string, buffer...")
                    .desired_width(180.0),
            );
            ui.label("Follow:");
            ui.add(
                TextEdit::singleline(&mut self.follow_filter)
                    .hint_text("0x48")
                    .desired_width(80.0),
            );
            ui.checkbox(&mut self.errors_only, "Errors");
            ui.checkbox(&mut self.has_buf_only, "Buffers");
            ui.checkbox(&mut self.hide_dll_callers, "Process only")
                .on_hover_text("Hide calls made by DLLs (e.g. WINHTTP.dll+0x...) and show only calls from the target executable itself");
            ui.checkbox(&mut self.auto_scroll, "Auto-scroll");
            let rule_count = self.hidden_apis.len()
                + self.hidden_callers.len()
                + self.hidden_dlls.len()
                + self.hidden_tids.len()
                + self.highlighted_apis.len();
            if rule_count > 0 && ui.small_button(format!("Clear rules ({})", rule_count)).clicked() {
                self.hidden_apis.clear();
                self.hidden_callers.clear();
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
                self.highlighted_apis.clear();
            }
            if ui.small_button("Reset").clicked() {
                self.search.clear();
                self.caller_filter.clear();
                self.dll_col_filter.clear();
                self.api_filter.clear();
                self.tid_filter = None;
                self.follow_filter.clear();
                self.errors_only = false;
                self.has_buf_only = false;
                self.hide_dll_callers = false;
                self.hidden_apis.clear();
                self.hidden_callers.clear();
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
                self.highlighted_apis.clear();
            }
        });

        self.refresh_filtered_cache();
        if self.cached_calls_len < self.calls.len() {
            ui.ctx().request_repaint();
        }
        if self.calls.is_empty() && !self.running {
            let icon_id = self.ensure_icon_tex(ui.ctx());
            ui.vertical_centered(|ui| {
                ui.add_space(90.0);
                ui.image((icon_id, egui::vec2(72.0, 72.0)));
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Drop a Windows .exe file here to run & trace it")
                        .size(20.0)
                        .color(COL_DIM),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Run it, Debug It, Crack It")
                        .size(14.0)
                        .strong()
                        .color(COL_ACCENT),
                );
                ui.add_space(16.0);
                if ui.button(RichText::new("Open .exe").size(15.0)).clicked() {
                    self.open_exe_dialog();
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            if self.cached_calls_len < self.calls.len() {
                ui.spinner();
            }
            ui.label(
                RichText::new(format!("{} / {} calls", self.cached_indices.len(), self.calls.len()))
                    .monospace()
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.separator();

        // Column header
        egui::Frame::new().fill(BG_HEADER).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new("#").monospace().strong().size(12.0)));
                ui.add_sized([48.0, 18.0], egui::Label::new(RichText::new("TID").monospace().strong().size(12.0)));
                ui.add_sized([200.0, 18.0], egui::Label::new(RichText::new("API").monospace().strong().size(12.0)));
                ui.add_sized([150.0, 18.0], egui::Label::new(RichText::new("Caller").monospace().strong().size(12.0)));
                ui.add_sized([140.0, 18.0], egui::Label::new(RichText::new("Return").monospace().strong().size(12.0)));
                ui.add_sized([110.0, 18.0], egui::Label::new(RichText::new("GLE").monospace().strong().size(12.0)));
                ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new("Time").monospace().strong().size(12.0)));
                ui.label(RichText::new("Arguments / Buffer Preview").monospace().strong().size(12.0));
            });
        });

        ScrollArea::vertical()
            .id_salt("trace_rows")
            .auto_shrink([false, false])
            .stick_to_bottom(self.auto_scroll)
            .show_rows(ui, 19.0, self.cached_indices.len(), |ui, row_range| {
                let mut hide_api: Option<String> = None;
                let mut only_api: Option<String> = None;
                let mut toggle_hl_api: Option<String> = None;
                let mut hide_dll: Option<String> = None;
                let mut only_dll: Option<String> = None;
                let mut hide_caller: Option<String> = None;
                let mut only_caller: Option<String> = None;
                let mut hide_tid: Option<u32> = None;
                let mut only_tid: Option<u32> = None;
                let mut follow_val: Option<String> = None;
                let mut copy_text: Option<String> = None;

                for row in row_range {
                    let c = &self.calls[self.cached_indices[row]];
                    let full_name = c.full_name();
                    let fn_key = full_name.to_lowercase();
                    let dll_name = c.dll.clone();
                    let func_name = c.func.clone();
                    let dll_key = dll_name.to_lowercase();
                    let caller_mod = c.caller_mod.clone();
                    let caller_key = caller_mod.to_lowercase();
                    let row_tid = c.tid;
                    let is_hl = self.highlighted_apis.contains(&fn_key);
                    let selected = self.selected_call_id == Some(c.id);
                    let ret = c.ret.as_deref().unwrap_or("?").to_string();
                    let gle = c.gle.unwrap_or(0);
                    let dur = c.dur_us.map(|d| format!("{}us", d)).unwrap_or_else(|| "?".into());

                    let preview = if let Some(ref b) = c.buf_in {
                        format!(
                            "[IN {}B] \"{}\"",
                            c.buf_in_len.unwrap_or((b.len() / 2) as u32),
                            crate::trace::hex_to_ascii_preview(&b[..b.len().min(160)])
                        )
                    } else if let Some(ref b) = c.buf_out {
                        format!(
                            "[OUT {}B] \"{}\"",
                            c.buf_out_len.unwrap_or((b.len() / 2) as u32),
                            crate::trace::hex_to_ascii_preview(&b[..b.len().min(160)])
                        )
                    } else {
                        c.format_args()
                    };

                    let bg = if selected {
                        BG_SELECTED
                    } else if is_hl {
                        Color32::from_rgb(74, 62, 26)
                    } else if row % 2 == 1 {
                        BG_ALT_ROW
                    } else {
                        Color32::TRANSPARENT
                    };

                    let row_resp = ui.horizontal(|ui| {
                        let rect = ui.available_rect_before_wrap();
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 18.5)),
                            0.0,
                            bg,
                        );
                        let sense = egui::Sense::click();
                        let ret_hint = crate::api_sigs::format_ret_hint(&c.func, &ret);
                        let ret_cell = if ret_hint.is_empty() {
                            ret.clone()
                        } else {
                            let short = ret_hint.split(" / ").next().unwrap_or(&ret_hint);
                            format!("{} ({})", ret, short)
                        };
                        let fn_l = c.func.to_lowercase();
                        let uses_return_status = fn_l.starts_with("reg")
                            || fn_l.starts_with("nt")
                            || fn_l.starts_with("rtl");
                        let gle_cell = if uses_return_status {
                            "— (see ret)".to_string()
                        } else if gle == 0 {
                            "0 (OK)".to_string()
                        } else if let Some(name) = crate::api_sigs::gle_name(gle) {
                            let short = name.strip_prefix("ERROR_").unwrap_or(name);
                            format!("{} ({})", gle, short)
                        } else {
                            gle.to_string()
                        };
                        let a = ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new(format!("#{}", c.id)).monospace().size(12.0).color(COL_DIM)).sense(sense));
                        let t = ui.add_sized([48.0, 18.0], egui::Label::new(RichText::new(format!("{}", c.tid)).monospace().size(12.0).color(Color32::from_rgb(160, 180, 210))).sense(sense));
                        let b = ui.add_sized([200.0, 18.0], egui::Label::new(RichText::new(&full_name).monospace().size(12.0).color(if is_hl { Color32::from_rgb(255, 226, 120) } else { COL_API })).truncate().sense(sense));
                        let d = ui.add_sized([150.0, 18.0], egui::Label::new(RichText::new(&caller_mod).monospace().size(12.0).color(COL_CALLER)).truncate().sense(sense));
                        let e = ui.add_sized([140.0, 18.0], egui::Label::new(RichText::new(ret_cell).monospace().size(12.0).color(COL_RET)).truncate().sense(sense));
                        let gcol = if gle != 0 && !uses_return_status { COL_ERR } else { COL_DIM };
                        let f = ui.add_sized([110.0, 18.0], egui::Label::new(RichText::new(gle_cell).monospace().size(12.0).color(gcol)).truncate().sense(sense));
                        if !uses_return_status && gle != 0 && f.hovered() {
                            if let Some(name) = crate::api_sigs::gle_name(gle) {
                                f.clone().on_hover_text(format!("{gle} ({name})"));
                            }
                        }
                        let g = ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new(dur).monospace().size(12.0).color(COL_DIM)).sense(sense));
                        let h = ui.add(egui::Label::new(RichText::new(&preview).monospace().size(12.0)).truncate().sense(sense));

                        if a.clicked() || t.clicked() || b.clicked() || d.clicked() || e.clicked() || f.clicked() || g.clicked() || h.clicked() {
                            self.selected_call_id = Some(c.id);
                            self.selected_index = Some(self.cached_indices[row]);
                        }
                        a.union(t).union(b).union(d).union(e).union(f).union(g).union(h)
                    }).inner;

                    row_resp.context_menu(|ui| {
                        ui.label(RichText::new(&full_name).strong().monospace().color(COL_API));
                        ui.separator();
                        if ui.button(format!("Only show {}", full_name)).clicked() {
                            only_api = Some(full_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide {}", full_name)).clicked() {
                            hide_api = Some(fn_key.clone());
                            ui.close_menu();
                        }
                        let hl_label = if is_hl {
                            format!("Remove highlight from {}", full_name)
                        } else {
                            format!("Highlight {}", full_name)
                        };
                        if ui.button(hl_label).clicked() {
                            toggle_hl_api = Some(fn_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show module {}", dll_name)).clicked() {
                            only_dll = Some(dll_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide module {}", dll_name)).clicked() {
                            hide_dll = Some(dll_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show caller {}", caller_mod)).clicked() {
                            only_caller = Some(caller_mod.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide caller {}", caller_mod)).clicked() {
                            hide_caller = Some(caller_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show TID {}", row_tid)).clicked() {
                            only_tid = Some(row_tid);
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide TID {}", row_tid)).clicked() {
                            hide_tid = Some(row_tid);
                            ui.close_menu();
                        }
                        if ret != "?" && ret != "0x0" {
                            ui.separator();
                            if ui.button(format!("Follow return {}", ret)).clicked() {
                                follow_val = Some(normalize_hex(&ret));
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.button(format!("Copy module ({})", dll_name)).clicked() {
                            copy_text = Some(dll_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Copy function ({})", func_name)).clicked() {
                            copy_text = Some(func_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Copy combined ({})", full_name)).clicked() {
                            copy_text = Some(full_name.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy API + Caller").clicked() {
                            copy_text = Some(format!("{} from {} -> {} ({})", full_name, caller_mod, ret, preview));
                            ui.close_menu();
                        }
                    });
                }

                if let Some(k) = hide_api {
                    self.hidden_apis.insert(k);
                }
                if let Some(name) = only_api {
                    self.api_filter = name;
                }
                if let Some(k) = toggle_hl_api {
                    if !self.highlighted_apis.remove(&k) {
                        self.highlighted_apis.insert(k);
                    }
                }
                if let Some(k) = hide_caller {
                    self.hidden_callers.insert(k);
                }
                if let Some(d) = only_dll {
                    self.dll_col_filter = d;
                }
                if let Some(k) = hide_dll {
                    self.hidden_dlls.insert(k);
                }
                if let Some(name) = only_caller {
                    self.caller_filter = name;
                }
                if let Some(tid) = only_tid {
                    self.tid_filter = Some(tid);
                }
                if let Some(tid) = hide_tid {
                    self.hidden_tids.insert(tid);
                }
                if let Some(v) = follow_val {
                    self.follow_filter = v;
                }
                if let Some(txt) = copy_text {
                    ui.ctx().copy_text(txt);
                }
            });
    }

    fn render_bottom_console(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("CONSOLE ({})", self.console_lines.len()))
                    .strong()
                    .size(11.5)
                    .color(COL_DIM),
            );
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(self.console_lines.join("\n"));
            }
            if ui.small_button("Export").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("cmon_console.log")
                    .add_filter("Log File", &["log", "txt"])
                    .save_file()
                {
                    let _ = std::fs::write(&path, self.console_lines.join("\n"));
                }
            }
            if ui.small_button("Clear").clicked() {
                self.console_lines.clear();
            }
        });
        ui.separator();
        ScrollArea::both()
            .id_salt("console_scroll")
            .stick_to_bottom(self.auto_scroll)
            .show_rows(ui, 14.0, self.console_lines.len(), |ui, rows| {
                for line in &self.console_lines[rows] {
                    let col = if line.starts_with("[error]") || line.starts_with("[err]") {
                        COL_ERR
                    } else if line.starts_with("[run]") || line.starts_with("[trace]") {
                        COL_API
                    } else {
                        Color32::LIGHT_GRAY
                    };
                    let text = RichText::new(line).monospace().size(12.0).color(col);
                    ui.add(egui::Label::new(text).extend());
                }
            });
    }

    fn render_flows_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Value:");
            ui.add(TextEdit::singleline(&mut self.flow_value_filter).desired_width(110.0));
            ui.label("Function:");
            ui.add(TextEdit::singleline(&mut self.flow_fn_filter).desired_width(160.0));
            ui.label("Min uses:");
            ui.add(egui::DragValue::new(&mut self.flow_min_uses).range(0..=100));
            if ui.small_button("Reset").clicked() {
                self.flow_value_filter.clear();
                self.flow_fn_filter.clear();
                self.flow_min_uses = 1;
            }
        });
        ui.separator();

        let vq = if self.flow_value_filter.trim().is_empty() {
            None
        } else {
            Some(normalize_hex(self.flow_value_filter.trim()))
        };
        let fq = self.flow_fn_filter.trim().to_lowercase();

        let matched: Vec<_> = self
            .flows
            .iter()
            .filter(|f| {
                if f.uses.len() < self.flow_min_uses {
                    return false;
                }
                if let Some(ref q) = vq {
                    if f.value != *q {
                        return false;
                    }
                }
                if !fq.is_empty() {
                    let in_p = f.producer_fn.to_lowercase().contains(&fq);
                    let in_u = f.uses.iter().any(|u| u.full_name.to_lowercase().contains(&fq));
                    if !in_p && !in_u {
                        return false;
                    }
                }
                true
            })
            .take(250)
            .collect();

        // Store one offset per producer. Even a single expanded flow can have
        // thousands of uses, so only lay out the links inside the viewport.
        let mut row_count = 0;
        let headers: Vec<_> = ui.data(|data| {
            matched.iter().map(|f| {
                let id = egui::Id::new(("flow_open", f.producer_id, &f.value));
                let open = data.get_temp::<bool>(id).unwrap_or(matched.len() <= 5);
                let first = row_count;
                row_count += 1;
                if open {
                    row_count += f.uses.len();
                }
                (first, id, open)
            }).collect()
        });
        ScrollArea::vertical()
            .id_salt("flow_rows")
            .show_rows(ui, ui.spacing().interact_size.y, row_count, |ui, rows| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                for row in rows {
                    let idx = headers.partition_point(|(first, _, _)| *first <= row) - 1;
                    let (first, id, open) = headers[idx];
                    let flow = matched[idx];
                    if row == first {
                        let arrow = if open { "▾" } else { "▸" };
                        let header = format!(
                            "{arrow} {}  <-  {} (#{}, {})  [{} uses]",
                            flow.value, flow.producer_fn, flow.producer_id,
                            flow.producer_caller, flow.uses.len()
                        );
                        let label = RichText::new(header).monospace().color(COL_RET);
                        if ui.selectable_label(false, label).clicked() {
                            ui.data_mut(|data| data.insert_temp(id, !open));
                        }
                    } else {
                        let u = &flow.uses[row - first - 1];
                        let label = format!(
                            "  -> {:<28} arg[{}]  #{:<5}  {:<24}  -> {} (gle={})",
                            u.full_name, u.arg_idx, u.call_id, u.caller_mod, u.ret, u.gle
                        );
                        if ui.link(RichText::new(label).monospace().color(COL_API)).clicked() {
                            self.selected_call_id = Some(u.call_id);
                            self.center_tab = CenterTab::Trace;
                        }
                    }
                }
            });
    }

    fn render_stats_tab(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Calls: {}", self.calls.len())).strong());
            ui.separator();
            ui.label(RichText::new(format!("DLLs: {}", self.top_dlls.len())).strong());
            ui.separator();
            ui.label(RichText::new(format!("APIs: {}", self.top_apis.len())).strong());
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Flows: {}",
                    self.flows.iter().filter(|f| !f.uses.is_empty()).count()
                ))
                .strong(),
            );
            ui.separator();
            ui.label(
                RichText::new(format!("Errors: {}", self.error_count))
                    .strong()
                    .color(COL_ERR),
            );
        });
        ui.separator();

        ui.columns(3, |cols| {
            cols[0].label(RichText::new("Top APIs").strong());
            ScrollArea::vertical().id_salt("st_apis").show(&mut cols[0], |ui| {
                for (name, count) in self.top_apis.iter().take(50) {
                    ui.label(RichText::new(format!("{:>6}  {}", count, name)).monospace());
                }
            });
            cols[1].label(RichText::new("Top Callers").strong());
            ScrollArea::vertical().id_salt("st_callers").show(&mut cols[1], |ui| {
                for (name, count) in self.top_callers.iter().take(50) {
                    ui.label(RichText::new(format!("{:>6}  {}", count, name)).monospace());
                }
            });
            cols[2].label(RichText::new("Non-Zero LastError").strong());
            ScrollArea::vertical().id_salt("st_gle").show(&mut cols[2], |ui| {
                for (code, count) in self.top_gle.iter().take(50) {
                    ui.label(
                        RichText::new(format!("{:>6}  gle={}", count, code))
                            .monospace()
                            .color(COL_ERR),
                    );
                }
            });
        });
    }

    fn resolve_win_path_to_host(drive_c: &std::path::Path, win_path: &str) -> Option<PathBuf> {
        let p = win_path
            .strip_prefix("\\\\?\\")
            .or_else(|| win_path.strip_prefix("\\??\\"))
            .unwrap_or(win_path);
        let rest = if p.len() >= 3
            && (p.as_bytes()[0] == b'c' || p.as_bytes()[0] == b'C')
            && p.as_bytes()[1] == b':'
            && (p.as_bytes()[2] == b'\\' || p.as_bytes()[2] == b'/')
        {
            &p[3..]
        } else {
            return None;
        };
        let mut out = drive_c.to_path_buf();
        for seg in rest.split(|c| c == '\\' || c == '/') {
            if !seg.is_empty() {
                out.push(seg);
            }
        }
        Some(out)
    }

    fn refresh_dropped_files(&mut self) {
        self.dropped_files.clear();
        let mut seen: HashSet<String> = HashSet::new();

        // 1. Always include preserved deleted/overwritten snapshots (captured strictly from target .exe)
        if let Some(log_parent) = PathBuf::from(self.trace_path.trim()).parent() {
            let snap_dir = log_parent.join("snapshots");
            if let Ok(entries) = std::fs::read_dir(&snap_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(meta) = entry.metadata() {
                        if meta.is_file() {
                            let fname = entry.file_name().to_string_lossy().to_string();
                            let tag = if fname.contains("_del_") {
                                "[DELETED] "
                            } else if fname.contains("_ovr_") {
                                "[OVERWRITTEN] "
                            } else if fname.contains("_mem_") {
                                "[MEMDUMP] "
                            } else {
                                "[SNAP] "
                            };
                            let label = format!("{}{}", tag, fname);
                            seen.insert(label.to_lowercase());
                            self.dropped_files.push(DroppedEntry {
                                win_path: label,
                                host_path: p,
                                size: meta.len(),
                            });
                        }
                    }
                }
            }
        }
        let Some(ref pfx) = self.active_prefix_dir else {
            return;
        };
        let drive_c = pfx.join("drive_c");
        if !drive_c.is_dir() {
            return;
        }

        if !self.dropped_show_windows {
            // Default: show ONLY files that the target .exe itself created/wrote/deleted
            // (zero Wine/Proton/DXVK noise — even if dropped inside C:\windows\ or Program Files\).
            for c in &self.calls {
                let fn_l = c.func.to_lowercase();
                let is_create_write = (fn_l == "createfilew" || fn_l == "createfilea")
                    && c.args.len() >= 5
                    && {
                        let access = u64::from_str_radix(
                            c.args[1].v.trim_start_matches("0x").trim_start_matches("0X"),
                            16,
                        )
                        .unwrap_or(0);
                        let disp = u64::from_str_radix(
                            c.args[4].v.trim_start_matches("0x").trim_start_matches("0X"),
                            16,
                        )
                        .unwrap_or(0);
                        // GENERIC_WRITE (0x40000000) / FILE_WRITE_DATA (0x2) / CREATE_NEW(1)/CREATE_ALWAYS(2)/OPEN_ALWAYS(4)/TRUNCATE(5)
                        (access & 0x4000_0002) != 0 || matches!(disp, 1 | 2 | 4 | 5)
                    };
                let is_delete = fn_l == "deletefilew" || fn_l == "deletefilea";
                if !is_create_write && !is_delete {
                    continue;
                }
                let Some(win_path) = c.args.first().and_then(|a| a.s.as_deref()) else {
                    continue;
                };
                if win_path.contains("cmon_out") || win_path.contains("cmon_profile.reg") {
                    continue;
                }
                let key = win_path.to_lowercase();
                if seen.contains(&key) {
                    continue;
                }
                if let Some(host_path) = Self::resolve_win_path_to_host(&drive_c, win_path) {
                    if let Ok(meta) = host_path.metadata() {
                        if meta.is_file() {
                            seen.insert(key);
                            self.dropped_files.push(DroppedEntry {
                                win_path: win_path.to_string(),
                                host_path,
                                size: meta.len(),
                            });
                        }
                    }
                }
            }
            self.dropped_files.sort_by(|a, b| a.win_path.cmp(&b.win_path));
            return;
        }

        // Full C:\ scan mode (when "Scan entire C:\" is checked)
        let mut stack = vec![drive_c.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_symlink() {
                    continue;
                }
                if let Ok(rel) = p.strip_prefix(&drive_c) {
                    let rel_s = rel.to_string_lossy();
                    let rel_l = rel_s.to_lowercase();
                    if rel_l.starts_with("cmon_out/") || rel_l == "cmon_profile.reg" {
                        continue;
                    }
                    if meta.is_dir() {
                        stack.push(p);
                    } else if meta.is_file() {
                        let win_path = format!("C:\\{}", rel_s.replace('/', "\\"));
                        self.dropped_files.push(DroppedEntry {
                            win_path,
                            host_path: p,
                            size: meta.len(),
                        });
                    }
                }
            }
        }
        self.dropped_files.sort_by(|a, b| a.win_path.cmp(&b.win_path));
    }

    fn render_dropped_files_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Dropped Files (Sandbox C:\\)")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();
            if ui.button("Refresh").clicked() {
                self.refresh_dropped_files();
            }
            if let Some(ref pfx) = self.active_prefix_dir {
                let drive_c = pfx.join("drive_c");
                if ui.button("Open Folder").clicked() {
                    let _ = Command::new("xdg-open").arg(&drive_c).spawn();
                }
            }
            ui.checkbox(&mut self.dropped_show_windows, "Scan entire C:\\");
            ui.label("Search:");
            ui.add(TextEdit::singleline(&mut self.dropped_search).desired_width(160.0));
        });
        ui.separator();

        if self.active_prefix_dir.is_none() {
            ui.label(
                RichText::new("Run a Windows .exe first to explore files it creates or drops inside C:\\.")
                    .color(COL_DIM),
            );
            return;
        }

        let q = self.dropped_search.trim().to_lowercase();
        let list: Vec<DroppedEntry> = self
            .dropped_files
            .iter()
            .filter(|e| q.is_empty() || e.win_path.to_lowercase().contains(&q))
            .cloned()
            .collect();

        ui.label(
            RichText::new(format!("{} files found", list.len()))
                .small()
                .monospace()
                .color(COL_DIM),
        );

        let avail = ui.available_height();
        let list_h = if self.dropped_preview.is_empty() {
            avail - 10.0
        } else {
            (avail * 0.55).max(140.0)
        };

        ScrollArea::vertical()
            .id_salt("dropped_list")
            .max_height(list_h)
            .show(ui, |ui| {
                for e in &list {
                    ui.horizontal(|ui| {
                        let size_s = if e.size >= 1024 * 1024 {
                            format!("{:.2} MB", e.size as f64 / (1024.0 * 1024.0))
                        } else if e.size >= 1024 {
                            format!("{:.1} KB", e.size as f64 / 1024.0)
                        } else {
                            format!("{} B", e.size)
                        };
                        ui.add_sized(
                            [460.0, 18.0],
                            egui::Label::new(RichText::new(&e.win_path).monospace().color(COL_API))
                                .truncate(),
                        );
                        ui.add_sized(
                            [90.0, 18.0],
                            egui::Label::new(RichText::new(size_s).monospace().color(COL_DIM)),
                        );
                        if ui.small_button("Preview").clicked() {
                            if let Ok(bytes) = std::fs::read(&e.host_path) {
                                let slice = &bytes[..bytes.len().min(2048)];
                                let hex: String = slice.iter().map(|b| format!("{:02x}", b)).collect();
                                self.dropped_preview_title = format!(
                                    "{} ({} bytes, showing first {}B)",
                                    e.win_path,
                                    bytes.len(),
                                    slice.len()
                                );
                                self.dropped_preview = format_hexdump(&hex);
                            }
                        }
                        if ui.small_button("Save As").clicked() {
                            let default_name = e
                                .host_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("dumped.bin");
                            if let Some(dst) = rfd::FileDialog::new()
                                .set_file_name(default_name)
                                .save_file()
                            {
                                let _ = std::fs::copy(&e.host_path, &dst);
                                self.log_console(format!(
                                    "[dump] Saved {} -> {}",
                                    e.win_path,
                                    dst.display()
                                ));
                            }
                        }
                        if ui.small_button("Copy Path").clicked() {
                            ui.ctx().copy_text(e.win_path.clone());
                        }
                    });
                }
            });

        if !self.dropped_preview.is_empty() {
            ui.separator();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(&self.dropped_preview_title)
                        .monospace()
                        .strong()
                        .color(COL_RET),
                );
                if ui.small_button("Close").clicked() {
                    self.dropped_preview.clear();
                    self.dropped_preview_title.clear();
                }
            });
            ScrollArea::vertical().id_salt("dropped_preview_scroll").show(ui, |ui| {
                ui.label(RichText::new(&self.dropped_preview).monospace().size(11.5));
            });
        }
    }

    fn render_tools_tab(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical()
            .id_salt("tools_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
        egui::CollapsingHeader::new(
            RichText::new("Startup & Protection").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {
        ui.label(
            RichText::new("Startup Options")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut changed = false;
            if ui
                .checkbox(
                    &mut self.use_default_proxy,
                    "Use Proxy Default when starting (first saved proxy)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.random_hwid_on_startup,
                    "Random Hardware ID when start up (enables Apply on Run)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.enable_mitm_on_startup,
                    "Enable mitmweb on start (auto-starts mitmweb chained to default proxy)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.show_load_popup,
                    "Show Load Executable popup when opening / dropping .exe",
                )
                .changed()
            {
                changed = true;
            }
            ui.horizontal(|ui| {
                let mut mcp_toggled = false;
                if ui
                    .checkbox(&mut self.mcp_enabled, "Enable MCP Server (HTTP)")
                    .on_hover_text("Exposes CMon's MCP JSON-RPC 2.0 API at http://127.0.0.1:<port>/mcp while the GUI is running")
                    .changed()
                {
                    changed = true;
                    mcp_toggled = true;
                }
                ui.label("Port:");
                if ui
                    .add(TextEdit::singleline(&mut self.mcp_port).desired_width(60.0))
                    .changed()
                {
                    changed = true;
                }
                if mcp_toggled {
                    if self.mcp_enabled {
                        self.start_mcp_server();
                    } else {
                        self.stop_mcp_server();
                    }
                }
                if self.mcp_enabled {
                    let url = format!("http://127.0.0.1:{}/mcp", self.mcp_port.trim());
                    if ui.small_button("Restart").clicked() {
                        self.start_mcp_server();
                    }
                    if ui.small_button("Copy URL").clicked() {
                        ui.ctx().copy_text(url);
                    }
                }
                let st_col = if self.mcp_handle.is_some() { COL_RET } else { COL_DIM };
                ui.label(RichText::new(&self.mcp_status).small().monospace().color(st_col));
            });
            if ui
                .checkbox(
                    &mut self.hide_wine_exports,
                    "Hide ntdll.dll Wine exports (only target .exe)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.block_screenshot,
                    "Replace Screenshot / Capture (BitBlt, StretchBlt, PrintWindow, Clipboard, Magnifier)",
                )
                .changed()
            {
                changed = true;
            }
            if self.block_screenshot {
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    if ui
                        .radio_value(&mut self.screenshot_custom_enabled, false, "Black")
                        .changed()
                    {
                        changed = true;
                    }
                    if ui
                        .radio_value(&mut self.screenshot_custom_enabled, true, "Custom Image:")
                        .changed()
                    {
                        changed = true;
                    }
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.screenshot_image_path)
                                .hint_text("/path/to/image.png")
                                .desired_width(220.0),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    if ui.small_button("Browse...").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Images", &["png", "jpg", "jpeg", "bmp", "webp"])
                            .pick_file()
                        {
                            self.screenshot_image_path = p.display().to_string();
                            self.screenshot_custom_enabled = true;
                            changed = true;
                        }
                    }
                });
            }
            if changed {
                self.save_startup_settings();
            }
            ui.label(
                RichText::new("Saved automatically to ~/.config/cmon/settings.json")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Dropped Files / Memory Dump")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut df_changed = false;
            if ui
                .checkbox(
                    &mut self.dump_mem_dll,
                    "Dump PE (DLL / EXE) from VirtualAlloc / VirtualProtect memory",
                )
                .on_hover_text("Automatically dump large executable private allocations and unbacked LoadLibrary callers into Dropped Files ([MEMDUMP])")
                .changed()
            {
                df_changed = true;
            }
            if ui
                .checkbox(
                    &mut self.clean_mem_dll,
                    "Clean dumped PE (DLL / EXE) (fix sections, ImageBase & IAT)",
                )
                .on_hover_text("Realign section raw offsets to VirtualAddress, update ImageBase to allocation base, and reset IAT FirstThunk <- OriginalFirstThunk")
                .changed()
            {
                df_changed = true;
            }
            if df_changed {
                self.save_startup_settings();
            }
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Trigger Detection")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut trig_changed = false;
            if ui
                .checkbox(
                    &mut self.fake_vm,
                    "Fake VM (inject VirtualBox / VMware / vioserial registry flags)",
                )
                .changed()
            {
                trig_changed = true;
            }
            if ui
                .checkbox(
                    &mut self.fake_wine,
                    "Fake Wine (expose 100% Wine exports/flags to target)",
                )
                .changed()
            {
                trig_changed = true;
            }
            ui.checkbox(
                &mut self.fake_debugger,
                "Fake Debugger (return TRUE from IsDebuggerPresent to trigger anti-debug)",
            );
            if trig_changed {
                self.save_startup_settings();
            }
            ui.label(
                RichText::new("Intentionally exposes analysis flags to test how the target reacts.")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Network & TLS Diagnosis").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(false)
        .show(ui, |ui| {

        // Plugins section (mitmweb)
        let mitm_running = self
            .mitm_child
            .as_mut()
            .and_then(|c| c.try_wait().ok())
            .map(|st| st.is_none())
            .unwrap_or(false);
        if !mitm_running && self.mitm_child.is_some() {
            self.mitm_child = None;
            self.mitm_status = "Stopped".into();
            self.mitm_upstream_note.clear();
        }
        ui.label(
            RichText::new("Plugins")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("mitmweb").strong().monospace().color(COL_CALLER));
                ui.separator();
                ui.checkbox(
                    &mut self.mitm_enabled,
                    "Enable on Run (app → mitmweb → proxy)",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Proxy Port:");
                ui.add(TextEdit::singleline(&mut self.mitm_port).desired_width(64.0));
                ui.label("Web UI Port:");
                ui.add(TextEdit::singleline(&mut self.mitm_web_port).desired_width(64.0));
                if mitm_running {
                    if ui.button("Stop mitmweb").clicked() {
                        self.stop_mitmweb();
                    }
                } else if ui.button("Start mitmweb").clicked() {
                    self.start_mitmweb();
                }
                if ui.button("Open Web UI").clicked() {
                    let wp = self.mitm_web_port.trim().parse::<u16>().unwrap_or(8081);
                    let url = format!("http://127.0.0.1:{}/?token=cmon", wp);
                    let _ = Command::new("xdg-open").arg(&url).spawn();
                }
            });
            let upstream_preview = if self.proxy_url.trim().is_empty() {
                "direct".to_string()
            } else {
                Self::split_proxy_auth(self.proxy_url.trim()).0
            };
            let port_disp = self.mitm_port.trim().parse::<u16>().unwrap_or(8080);
            ui.label(
                RichText::new(format!(
                    "Chain: Target App → 127.0.0.1:{} → {}",
                    port_disp, upstream_preview
                ))
                .monospace()
                .small()
                .color(COL_API),
            );
            let st_col = if mitm_running { COL_RET } else { COL_DIM };
            ui.label(
                RichText::new(format!("Status: {}", self.mitm_status))
                    .monospace()
                    .small()
                    .color(st_col),
            );
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Mock Certificate")
                        .strong()
                        .monospace()
                        .color(COL_CALLER),
                );
                ui.separator();
                ui.checkbox(
                    &mut self.mock_cert_enabled,
                    "Enable reporting-only override (CMON_MOCK_CERT)",
                );
                ui.checkbox(
                    &mut self.mock_cert_sync,
                    "Sync every cert with request",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Default (*):");
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_path)
                        .hint_text("/path/to/default-mock.pem (optional)")
                        .desired_width(280.0),
                );
                if ui.button("Browse...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Certificates", &["pem", "crt", "cer", "der"])
                        .pick_file()
                    {
                        self.mock_cert_path = p.display().to_string();
                        self.mock_cert_enabled = true;
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Per-Host Mappings (exact or *.domain wildcard):")
                    .small()
                    .color(COL_API),
            );
            let mut remove_idx: Option<usize> = None;
            for (idx, (host, path)) in self.mock_cert_maps.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}  →  {}", host, path))
                            .monospace()
                            .small()
                            .color(COL_RET),
                    );
                    if ui.small_button("×").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                self.mock_cert_maps.remove(idx);
            }
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_new_host)
                        .hint_text("tt.tt.com")
                        .desired_width(140.0),
                );
                ui.label("→");
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_new_path)
                        .hint_text("/path/to/a.pem")
                        .desired_width(210.0),
                );
                if ui.button("Browse").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Certificates", &["pem", "crt", "cer", "der"])
                        .pick_file()
                    {
                        self.mock_cert_new_path = p.display().to_string();
                    }
                }
                if ui.button("Add").clicked() {
                    let h = self.mock_cert_new_host.trim().to_string();
                    let p = self.mock_cert_new_path.trim().to_string();
                    if !h.is_empty() && !p.is_empty() {
                        if let Some(existing) = self
                            .mock_cert_maps
                            .iter_mut()
                            .find(|(eh, _)| eh.eq_ignore_ascii_case(&h))
                        {
                            existing.1 = p;
                        } else {
                            self.mock_cert_maps.push((h, p));
                        }
                        self.mock_cert_new_host.clear();
                        self.mock_cert_new_path.clear();
                        self.mock_cert_enabled = true;
                    }
                }
            });
            ui.label(
                RichText::new("Overrides WINHTTP_OPTION_SERVER_CERT_CONTEXT / WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT for testing only. Real TLS verification is NOT modified.")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Real TLS Certificate Inspector")
                        .strong()
                        .monospace()
                        .color(COL_CALLER),
                );
                ui.separator();
                ui.label(
                    RichText::new("diagnostic only · strict CA verification")
                        .small()
                        .color(COL_DIM),
                );
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.insecure_tls, "Insecure TLS").on_hover_text(
                    "Accept untrusted/incomplete server certificate chains (WinHTTP 12045)",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Host[:port]:");
                ui.add(
                    TextEdit::singleline(&mut self.cert_probe_target)
                        .hint_text("google.com")
                        .desired_width(200.0),
                );
                let fetch_btn = ui.add_enabled(
                    !self.cert_probe_busy,
                    egui::Button::new(if self.cert_probe_busy {
                        "Fetching..."
                    } else {
                        "Fetch & Report"
                    }),
                );
                if fetch_btn.clicked() {
                    let target = self.cert_probe_target.trim().to_string();
                    let (tx, rx) = mpsc::channel();
                    self.cert_probe_busy = true;
                    self.cert_probe_report = format!("Fetching certificate from {}...", target);
                    self.cert_probe_pem.clear();
                    self.cert_probe_rx = Some(rx);
                    thread::spawn(move || {
                        let _ = tx.send(crate::runner::fetch_real_cert(&target));
                    });
                }
                if ui
                    .add_enabled(!self.cert_probe_pem.is_empty(), egui::Button::new("Save PEM..."))
                    .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_file_name("server-cert.pem")
                        .add_filter("PEM Certificate", &["pem", "crt"])
                        .save_file()
                    {
                        match std::fs::write(&p, &self.cert_probe_pem) {
                            Ok(()) => self.log_console(format!("[cert] Saved PEM to {}", p.display())),
                            Err(e) => self.log_console(format!("[cert] Failed to save PEM: {}", e)),
                        }
                    }
                }
                if ui
                    .add_enabled(!self.cert_probe_pem.is_empty(), egui::Button::new("Use as Mock"))
                    .clicked()
                {
                    let safe_host = self
                        .cert_probe_target
                        .trim()
                        .replace([':', '/', '\\'], "_");
                    let path = crate::runner::cmon_cache_dir()
                        .join(format!("fetched-{}.pem", if safe_host.is_empty() { "server" } else { &safe_host }));
                    if std::fs::write(&path, &self.cert_probe_pem).is_ok() {
                        let host = self.cert_probe_target.trim();
                        let host_only = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
                        let p_str = path.display().to_string();
                        if !host_only.is_empty() {
                            if let Some(existing) = self
                                .mock_cert_maps
                                .iter_mut()
                                .find(|(eh, _)| eh.eq_ignore_ascii_case(host_only))
                            {
                                existing.1 = p_str.clone();
                            } else {
                                self.mock_cert_maps.push((host_only.to_string(), p_str.clone()));
                            }
                            self.log_console(format!("[cert] Mapped {} -> {}", host_only, p_str));
                        } else {
                            self.mock_cert_path = p_str;
                        }
                        self.mock_cert_enabled = true;
                    }
                }
            });
            if !self.cert_probe_report.is_empty() {
                egui::ScrollArea::vertical()
                    .id_salt("cert_probe_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut self.cert_probe_report.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(8),
                        );
                    });
            }
            if !self.captured_certs.is_empty() {
                ui.add_space(6.0);
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Auto-captured from Target ({}):",
                        self.captured_certs.len()
                    ))
                    .strong()
                    .small()
                    .color(COL_API),
                );
                let mut fetch_host: Option<String> = None;
                egui::ScrollArea::vertical()
                    .id_salt("captured_certs_scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for val in self.captured_certs.iter().rev() {
                            let host = val.get("host").and_then(|v| v.as_str()).unwrap_or("?");
                            let subj = val.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                            let iss = val.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
                            let proto = val.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
                            let cipher = val.get("cipher").and_then(|v| v.as_str()).unwrap_or("");
                            let bits = val.get("key_size").and_then(|v| v.as_u64()).unwrap_or(0);
                            let not_after = val.get("not_after").and_then(|v| v.as_str()).unwrap_or("");
                            let sha1 = val.get("sha1").and_then(|v| v.as_str()).unwrap_or("");
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{}  [{} {} {}b]", host, proto, cipher, bits))
                                        .monospace()
                                        .small()
                                        .color(COL_RET),
                                );
                                if !host.is_empty() && host != "?" && ui.small_button("Fetch PEM").clicked() {
                                    fetch_host = Some(host.to_string());
                                }
                            });
                            ui.label(
                                RichText::new(format!("  Subj: {} | Iss: {} | Exp: {} | SHA1: {}", subj, iss, not_after, sha1))
                                    .monospace()
                                    .small()
                                    .color(COL_DIM),
                            );
                        }
                    });
                if let Some(target) = fetch_host {
                    self.cert_probe_target = target.clone();
                    let (tx, rx) = mpsc::channel();
                    self.cert_probe_busy = true;
                    self.cert_probe_report = format!("Fetching certificate from {}...", target);
                    self.cert_probe_pem.clear();
                    self.cert_probe_rx = Some(rx);
                    thread::spawn(move || {
                        let _ = tx.send(crate::runner::fetch_real_cert(&target));
                    });
                }
            }
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Honeypots & Decoys").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(false)
        .show(ui, |ui| {

        ui.label(
            RichText::new("Create PC Trust (Honeypot)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Populates decoy personal-PC processes (chrome.exe, msedge.exe, OneDrive.exe, Spotify.exe, Steam.exe, Telegram.exe) and fake Chrome/Edge canary profiles (Cookies, Login Data, History, Local State) inside the sandbox to catch credential/cookie stealers.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            if ui
                .checkbox(
                    &mut self.pc_trust,
                    "Enable Create PC Trust (Chrome/Edge canary profiles + selected apps)",
                )
                .changed()
            {
                self.save_startup_settings();
            }
            let mut pc_changed = false;
            ui.horizontal_wrapped(|ui| {
                for (name, enabled) in &mut self.pc_trust_presets {
                    if ui
                        .checkbox(enabled, RichText::new(name.as_str()).monospace())
                        .changed()
                    {
                        pc_changed = true;
                    }
                }
            });
            if pc_changed {
                self.save_startup_settings();
            }
            if self.pc_trust {
                let armed_apps: Vec<&str> = self
                    .pc_trust_presets
                    .iter()
                    .filter(|(_, on)| *on)
                    .map(|(n, _)| n.as_str())
                    .collect();
                ui.label(
                    RichText::new(format!(
                        "Armed: {} + Chrome/Edge Cookies, Login Data, History, Local State",
                        if armed_apps.is_empty() {
                            "profiles only".into()
                        } else {
                            armed_apps.join(", ")
                        }
                    ))
                        .monospace()
                        .small()
                        .color(COL_RET),
                );
                let hit_col = if self.pc_trust_hits > 0 { COL_ERR } else { COL_DIM };
                let hit_txt = if self.pc_trust_hits > 0 {
                    format!(
                        "Stealer / Profile Access Detected: YES ({} events) | Last: {}",
                        self.pc_trust_hits, self.pc_trust_last_msg
                    )
                } else {
                    "Stealer / Profile Access Detected: none yet".into()
                };
                ui.label(RichText::new(hit_txt).monospace().small().color(hit_col));
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        ui.label(
            RichText::new("Fake Discord (RPC Pipe)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Spawns a fake Discord.exe inside the sandbox with a Chrome_WidgetWin_1 \"Discord\" window and named pipes \\\\.\\pipe\\discord-ipc-0 / discord-ipc-1. Logs all RPC frames live to the Console tab.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            let mut d_changed = false;
            if ui
                .checkbox(
                    &mut self.fake_discord,
                    "Enable Fake Discord (Discord.exe + \\\\.\\pipe\\discord-ipc-0 / 1)",
                )
                .changed()
            {
                d_changed = true;
            }
            ui.horizontal(|ui| {
                ui.label("Username:");
                if ui
                    .add(TextEdit::singleline(&mut self.fake_discord_user).desired_width(150.0))
                    .changed()
                {
                    d_changed = true;
                }
                ui.label("User ID:");
                if ui
                    .add(TextEdit::singleline(&mut self.fake_discord_id).desired_width(180.0))
                    .changed()
                {
                    d_changed = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Fake Token:");
                if ui
                    .add(
                        TextEdit::singleline(&mut self.fake_discord_token)
                            .hint_text("CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN")
                            .desired_width(360.0),
                    )
                    .changed()
                {
                    d_changed = true;
                }
            });
            if d_changed {
                self.save_startup_settings();
            }
            if self.fake_discord {
                ui.label(
                    RichText::new(format!(
                        "Armed: Discord.exe (user=\"{}\", id={}) + LevelDB token/email/phone canaries → \\\\.\\pipe\\discord-ipc-0..9",
                        self.fake_discord_user, self.fake_discord_id
                    ))
                    .monospace()
                    .small()
                    .color(COL_RET),
                );
                let hit_col = if self.discord_call_count > 0 { COL_RET } else { COL_DIM };
                let hit_txt = if self.discord_call_count > 0 {
                    format!(
                        "App called Fake Discord: YES ({} events) | Last: {}",
                        self.discord_call_count,
                        self.discord_last_msg
                    )
                } else {
                    "App called Fake Discord: no calls yet".into()
                };
                ui.label(RichText::new(hit_txt).monospace().small().color(hit_col));
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        ui.label(
            RichText::new("Fake Processes (Injectable Decoys)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Spawns harmless decoy .exe processes inside the isolated sandbox so any OpenProcess / VirtualAllocEx / WriteProcessMemory / CreateRemoteThread calls targeting them are recorded live.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            let mut decoy_changed = false;
            ui.horizontal_wrapped(|ui| {
                for (name, enabled) in &mut self.decoy_presets {
                    if ui
                        .checkbox(enabled, RichText::new(name.as_str()).monospace())
                        .changed()
                    {
                        decoy_changed = true;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Custom .exe:");
                ui.add(
                    TextEdit::singleline(&mut self.decoy_custom_input)
                        .hint_text("e.g. game.exe")
                        .desired_width(180.0),
                );
                if ui.button("Summon / Add").clicked() {
                    let mut n = self.decoy_custom_input.trim().to_string();
                    if !n.is_empty() {
                        if !n.to_lowercase().ends_with(".exe") {
                            n.push_str(".exe");
                        }
                        if let Some((_, on)) = self
                            .decoy_presets
                            .iter_mut()
                            .find(|(existing, _)| existing.eq_ignore_ascii_case(&n))
                        {
                            *on = true;
                        } else {
                            self.decoy_presets.push((n, true));
                        }
                        self.decoy_custom_input.clear();
                        decoy_changed = true;
                    }
                }
                if ui.small_button("Disable All").clicked() {
                    for (_, on) in &mut self.decoy_presets {
                        *on = false;
                    }
                    decoy_changed = true;
                }
            });
            if decoy_changed {
                self.save_startup_settings();
            }
            let active_decoys: Vec<&str> = self
                .decoy_presets
                .iter()
                .filter(|(_, on)| *on)
                .map(|(n, _)| n.as_str())
                .collect();
            if !active_decoys.is_empty() {
                ui.label(
                    RichText::new(format!("Armed for next run: {}", active_decoys.join(", ")))
                        .monospace()
                        .small()
                        .color(COL_RET),
                );
            }
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Sandbox Registry Profile").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {

        ui.horizontal(|ui| {
            ui.checkbox(&mut self.apply_reg_profile, "Apply on Run");
            if ui.button("Randomize All").clicked() {
                self.randomize_reg_profile();
            }
            if ui.button("Export .reg").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("sandbox_profile.reg")
                    .add_filter("Windows Registry", &["reg"])
                    .save_file()
                {
                    let _ = std::fs::write(&path, self.build_reg_text());
                    self.log_console(format!("[tools] Exported registry file to {}", path.display()));
                }
            }
            if ui.button("Copy .reg").clicked() {
                ui.ctx().copy_text(self.build_reg_text());
            }
        });
        ui.label(
            RichText::new("Applied strictly inside the isolated bwrap Wine prefix before the target .exe launches.")
                .small()
                .color(COL_DIM),
        );
        ui.separator();

        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Default / Backup Profiles").strong().color(COL_CALLER));
                if let Some(ref def) = self.default_reg_profile {
                    ui.label(
                        RichText::new(format!("(Default: {})", def))
                            .small()
                            .monospace()
                            .color(COL_RET),
                    );
                } else {
                    ui.label(RichText::new("(No default set)").small().color(COL_DIM));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(
                    TextEdit::singleline(&mut self.reg_profile_name_input)
                        .hint_text("e.g. pc-backup-1")
                        .desired_width(180.0),
                );
                if ui.button("Backup / Save").clicked() {
                    let name = self.reg_profile_name_input.trim().to_string();
                    if !name.is_empty() {
                        let snap = self.snapshot_reg_profile(name.clone());
                        if let Some(existing) = self.reg_profiles.iter_mut().find(|p| p.name == name) {
                            *existing = snap;
                        } else {
                            self.reg_profiles.push(snap);
                        }
                        self.save_reg_profiles();
                        self.log_console(format!("[tools] Saved registry profile '{}'", name));
                    }
                }
            });
            if !self.reg_profiles.is_empty() {
                ui.add_space(4.0);
                let mut load_prof: Option<RegProfile> = None;
                let mut set_def: Option<String> = None;
                let mut clear_def = false;
                let mut del_name: Option<String> = None;
                for prof in &self.reg_profiles {
                    let is_def = self.default_reg_profile.as_deref() == Some(prof.name.as_str());
                    ui.horizontal(|ui| {
                        let label = if is_def {
                            format!("★ {}", prof.name)
                        } else {
                            prof.name.clone()
                        };
                        ui.label(
                            RichText::new(label)
                                .monospace()
                                .strong()
                                .color(if is_def { COL_RET } else { COL_API }),
                        );
                        ui.label(
                            RichText::new(format!("{} | {}", prof.computer_name, prof.machine_guid))
                                .small()
                                .monospace()
                                .color(COL_DIM),
                        );
                        if ui.small_button("Load").clicked() {
                            load_prof = Some(prof.clone());
                        }
                        if is_def {
                            if ui.small_button("Unset Default").clicked() {
                                clear_def = true;
                            }
                        } else if ui.small_button("Set Default").clicked() {
                            set_def = Some(prof.name.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            del_name = Some(prof.name.clone());
                        }
                    });
                }
                if let Some(p) = load_prof {
                    self.apply_reg_profile_struct(&p);
                    self.reg_profile_name_input = p.name.clone();
                    self.apply_reg_profile = true;
                    self.log_console(format!("[tools] Loaded registry profile '{}'", p.name));
                }
                if let Some(name) = set_def {
                    self.default_reg_profile = Some(name.clone());
                    self.save_startup_settings();
                    self.log_console(format!("[tools] Default registry profile set to '{}'", name));
                }
                if clear_def {
                    self.default_reg_profile = None;
                    self.save_startup_settings();
                    self.log_console("[tools] Cleared default registry profile");
                }
                if let Some(name) = del_name {
                    self.reg_profiles.retain(|p| p.name != name);
                    self.save_reg_profiles();
                    if self.default_reg_profile.as_deref() == Some(name.as_str()) {
                        self.default_reg_profile = None;
                        self.save_startup_settings();
                    }
                    self.log_console(format!("[tools] Deleted registry profile '{}'", name));
                }
            }
        });

        ui.add_space(6.0);
        // Hardware Registry Profile fields (inside outer tools_scroll)
        {
            ui.group(|ui| {
                ui.label(RichText::new("SOFTWARE\\Microsoft\\Cryptography").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("MachineGuid:"));
                    ui.add(TextEdit::singleline(&mut self.reg_machine_guid).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("ProductId:"));
                    ui.add(TextEdit::singleline(&mut self.reg_product_id).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("SYSTEM\\CurrentControlSet\\Control\\ComputerName").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("ComputerName:"));
                    ui.add(TextEdit::singleline(&mut self.reg_computer_name).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("HARDWARE\\DESCRIPTION\\System\\BIOS").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BIOSVendor:"));
                    ui.add(TextEdit::singleline(&mut self.reg_bios_vendor).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("SystemManufacturer:"));
                    ui.add(TextEdit::singleline(&mut self.reg_sys_manufacturer).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("SystemProductName:"));
                    ui.add(TextEdit::singleline(&mut self.reg_sys_product).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BaseBoardProduct:"));
                    ui.add(TextEdit::singleline(&mut self.reg_board_product).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BaseBoardSerialNumber:"));
                    ui.add(TextEdit::singleline(&mut self.reg_board_serial).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BIOSVersion:"));
                    ui.add(TextEdit::singleline(&mut self.reg_bios_version).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            egui::CollapsingHeader::new(RichText::new("Preview (.reg)").strong().size(12.0))
                .default_open(false)
                .show(ui, |ui| {
                    ui.label(RichText::new(self.build_reg_text()).monospace().size(11.5).color(COL_DIM));
                });
        }
        });
        });
    }

    fn start_summary_job(&mut self) {
        self.dirty_summary = false;
        let calls = self.calls.clone();
        let path = self.exe_path.clone();
        self.summary_job = Some(thread::spawn(move || {
            crate::summary::build_summary(&path, calls.iter().map(Arc::as_ref))
        }));
        self.last_summary_update = Instant::now();
    }

    fn render_summary_tab(&mut self, ui: &mut egui::Ui) {
        if self.dirty_summary
            && self.summary_job.is_none()
            && (!self.running || self.last_summary_update.elapsed() >= Duration::from_secs(1))
        {
            self.start_summary_job();
            ui.ctx().request_repaint_after(Duration::from_millis(30));
        }
        let s = &self.cached_summary;
        let mut outcomes = Vec::new();
        for (name, results) in [
            ("WinHttpSendRequest", &s.winhttp_sends),
            ("WinHttpReceiveResponse", &s.winhttp_responses),
        ] {
            if results.total() > 0 {
                outcomes.push(format!(
                    "{name}    {} succeeded    {} failed    {} pending or unknown",
                    results.succeeded, results.failed, results.unresolved
                ));
            } else if s.winhttp_sends.total() > 0 {
                outcomes.push(format!("{name}    No calls recorded"));
            }
        }

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Target Summary")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();
            if ui.small_button("Refresh").clicked() {
                self.dirty_summary = true;
                self.last_summary_update = Instant::now() - Duration::from_secs(1);
                ui.ctx().request_repaint();
            }
            if self.summary_job.is_some() {
                ui.spinner();
            }
            if ui
                .add_enabled(self.summary_job.is_none(), egui::Button::new("Copy Summary").small())
                .clicked()
            {
                let txt = format!(
                    "Target: {}\nSyscall: {}\nLibraries/Frameworks: {}\nHTTP Modules: {}\nInternet Modules: {}\nCrypto Modules: {}\nGraphics Modules: {}\nHosts seen in trace: {}\nRequest paths and URLs seen in trace: {}\n{}HWID Methods: {}\nFile Reads: {}\nFile Writes: {}\nFile Deletes: {}\n",
                    self.exe_path,
                    if s.has_direct_syscall {
                        format!("yes ({} opcodes)", s.syscall_count)
                    } else {
                        "no".into()
                    },
                    if s.detected_libs.is_empty() { "none".into() } else { s.detected_libs.join(", ") },
                    if s.http_modules.is_empty() { "none".into() } else { s.http_modules.join(", ") },
                    if s.internet_modules.is_empty() { "none".into() } else { s.internet_modules.join(", ") },
                    if s.crypto_modules.is_empty() { "none".into() } else { s.crypto_modules.join(", ") },
                    if s.graphics_modules.is_empty() { "none".into() } else { s.graphics_modules.join(", ") },
                    if s.hosts.is_empty() { "none".into() } else { s.hosts.join(", ") },
                    if s.endpoints.is_empty() { "none".into() } else { s.endpoints.join(", ") },
                    if outcomes.is_empty() { String::new() } else { format!("{}\n", outcomes.join("\n")) },
                    if s.hwid_methods.is_empty() { "none".into() } else { s.hwid_methods.join(", ") },
                    s.file_reads,
                    s.file_writes,
                    s.file_deletes,
                );
                ui.ctx().copy_text(txt);
            }
        });
        ui.separator();

        ScrollArea::vertical().id_salt("summary_scroll").show(ui, |ui| {
            // Network & Modules card
            ui.group(|ui| {
                ui.label(RichText::new("Network & Modules").strong().color(COL_CALLER));
                let row = |ui: &mut egui::Ui, label: &str, val: String, highlight: bool| {
                    ui.horizontal(|ui| {
                        ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new(label).monospace().color(COL_DIM)));
                        ui.label(RichText::new(val).monospace().strong().color(if highlight { COL_RET } else { Color32::LIGHT_GRAY }));
                    });
                };
                row(
                    ui,
                    "HTTP Modules:",
                    if s.http_modules.is_empty() { "none detected yet".into() } else { s.http_modules.join(", ") },
                    !s.http_modules.is_empty(),
                );
                row(
                    ui,
                    "Internet Modules:",
                    if s.internet_modules.is_empty() { "none detected yet".into() } else { s.internet_modules.join(", ") },
                    !s.internet_modules.is_empty(),
                );
                row(
                    ui,
                    "Crypto / TLS:",
                    if s.crypto_modules.is_empty() { "none detected yet".into() } else { s.crypto_modules.join(", ") },
                    !s.crypto_modules.is_empty(),
                );
                row(
                    ui,
                    "Graphics:",
                    if s.graphics_modules.is_empty() { "none detected yet".into() } else { s.graphics_modules.join(", ") },
                    !s.graphics_modules.is_empty(),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new("Libraries / SDKs:").monospace().color(COL_DIM)));
                    let lib_txt = if s.detected_libs.is_empty() {
                        "none detected".into()
                    } else {
                        s.detected_libs.join(", ")
                    };
                    ui.label(
                        RichText::new(lib_txt)
                            .monospace()
                            .strong()
                            .color(if s.detected_libs.is_empty() { COL_DIM } else { COL_API }),
                    );
                });
                ui.horizontal(|ui| {
                    ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new("Syscall:").monospace().color(COL_DIM)));
                    let label = if s.has_direct_syscall {
                        format!("Yes ({} opcodes)", s.syscall_count)
                    } else {
                        "no".into()
                    };
                    ui.label(
                        RichText::new(label)
                            .monospace()
                            .strong()
                            .color(if s.has_direct_syscall { COL_ERR } else { COL_DIM }),
                    );
                });
            });
            ui.add_space(6.0);

            // Hosts & Endpoints
            ui.group(|ui| {
                ui.label(RichText::new("Hosts and request paths seen in the trace").strong().color(COL_CALLER));
                ui.label(RichText::new("CMon can read these strings before a request is sent.").small().color(COL_DIM));
                for line in &outcomes {
                    ui.label(RichText::new(line).monospace());
                }
                if s.hosts.is_empty() && s.endpoints.is_empty() {
                    ui.label(RichText::new("No host or path strings found.").color(COL_DIM));
                } else {
                    for h in &s.hosts {
                        ui.label(RichText::new(format!("  HOST: {}", h)).monospace().color(COL_API));
                    }
                    for ep in &s.endpoints {
                        ui.label(RichText::new(format!("  PATH: {}", ep)).monospace().color(COL_RET));
                    }
                }
            });
            ui.add_space(6.0);

            // Cross-process / Anti-debug / HWID / Files
            ui.columns(2, |cols| {
                cols[0].group(|ui| {
                    ui.label(RichText::new("Process / Injection Calls").strong().color(COL_CALLER));
                    if s.injection_calls.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for (name, cnt) in &s.injection_calls {
                            ui.label(RichText::new(format!("  {:>5}  {}", cnt, name)).monospace().color(COL_ERR));
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("File Activity").strong().color(COL_CALLER));
                    ui.label(RichText::new(format!("  Read files:         {}", s.file_reads)).monospace());
                    ui.label(RichText::new(format!("  Write/Create calls: {}", s.file_writes)).monospace());
                    ui.label(RichText::new(format!("  Delete calls:       {}", s.file_deletes)).monospace());
                });

                cols[1].group(|ui| {
                    ui.label(RichText::new("Anti-Debug / Recon Calls").strong().color(COL_CALLER));
                    if s.antidebug_calls.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for (name, cnt) in &s.antidebug_calls {
                            ui.label(RichText::new(format!("  {:>5}  {}", cnt, name)).monospace().color(COL_API));
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("HWID / Fingerprint Methods").strong().color(COL_CALLER));
                    if s.hwid_methods.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for k in &s.hwid_methods {
                            ui.label(RichText::new(format!("  {}", k)).monospace().size(11.5).color(COL_CALLER));
                        }
                    }
                });
            });
        });
    }

    fn render_about_tab(&mut self, ui: &mut egui::Ui) {
        let icon_id = self.ensure_icon_tex(ui.ctx());
        ui.vertical_centered(|ui| {
            ui.add_space(44.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(38, 39, 43))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(62, 64, 70)))
                .corner_radius(6.0)
                .inner_margin(egui::Margin::same(18))
                .show(ui, |ui| {
                    ui.set_max_width(540.0);
                    ui.horizontal(|ui| {
                        // Left square icon card (red background, no bottom strip)
                        let card_size = egui::vec2(170.0, 178.0);
                        let (rect, _) = ui.allocate_exact_size(card_size, egui::Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(rect, 6.0, Color32::from_rgb(132, 48, 52));
                        let img_rect = egui::Rect::from_center_size(
                            rect.center(),
                            egui::vec2(128.0, 128.0),
                        );
                        painter.image(
                            icon_id,
                            img_rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );

                        ui.add_space(22.0);

                        // Right metadata column
                        ui.vertical(|ui| {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("CMon Pro")
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Version 91.23441.658383 (beta) Linux (x64)")
                                    .size(13.0)
                                    .color(Color32::from_rgb(205, 208, 214)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("License: CM-BETA-*****-*****, 1 users CMONPRO, Teamed")
                                    .size(12.5)
                                    .color(Color32::from_rgb(190, 194, 200)),
                            );
                            ui.label(
                                RichText::new("License expires on Null")
                                    .size(12.5)
                                    .color(Color32::from_rgb(190, 194, 200)),
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("CMon, Dev")
                                    .size(12.5)
                                    .color(Color32::from_rgb(185, 189, 196)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("beta.cmon.pro")
                                    .size(13.5)
                                    .strong()
                                    .underline()
                                    .color(Color32::from_rgb(76, 194, 96)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("© 2026 CMon PBC")
                                    .size(12.5)
                                    .color(Color32::from_rgb(175, 179, 186)),
                            );
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                let contact_btn = egui::Button::new(
                                    RichText::new("  Contact  ").size(13.0).strong(),
                                )
                                .fill(Color32::from_rgb(56, 58, 64))
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(80, 82, 88)))
                                .min_size(egui::vec2(96.0, 28.0));
                                if ui.add(contact_btn).clicked() {
                                    ui.ctx().copy_text("beta.cmon.pro".into());
                                    self.log_console("[about] Copied beta.cmon.pro to clipboard");
                                }
                                ui.add_space(6.0);
                                let details_btn = egui::Button::new(
                                    RichText::new("  Details  ").size(13.0).strong(),
                                )
                                .fill(Color32::from_rgb(54, 46, 48))
                                .stroke(Stroke::new(1.5_f32, Color32::from_rgb(148, 66, 70)))
                                .min_size(egui::vec2(96.0, 28.0));
                                if ui.add(details_btn).clicked() {
                                    self.center_tab = CenterTab::Summary;
                                }
                            });
                        });
                    });
                });
        });
    }

    fn render_drop_overlay(&self, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering {
            return;
        }
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("drop_overlay"),
        ));
        let screen = ctx.screen_rect();
        painter.rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(20, 40, 70, 200));
        painter.rect_stroke(
            screen.shrink(24.0),
            12.0,
            Stroke::new(3.0_f32, COL_ACCENT),
            egui::StrokeKind::Inside,
        );
        painter.text(
            screen.center(),
            egui::Align2::CENTER_CENTER,
            "Drop .exe to run & trace",
            egui::FontId::proportional(26.0),
            Color32::WHITE,
        );
    }
}

impl eframe::App for CMonApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.poll_run() {
            ctx.request_repaint();
        }
        self.handle_dropped_files(ctx);
        if self.running || self.proxy_testing || self.summary_job.is_some() || self.flow_job.is_some()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        egui::TopBottomPanel::top("toolbar")
            .frame(egui::Frame::new().fill(BG_HEADER).inner_margin(6.0))
            .show(ctx, |ui| self.render_toolbar(ui));

        egui::SidePanel::left("left_sidebar")
            .default_width(240.0)
            .resizable(true)
            .frame(egui::Frame::new().fill(BG_PANEL).inner_margin(6.0))
            .show(ctx, |ui| self.render_left_sidebar(ui));

        egui::SidePanel::right("right_panel")
            .default_width(340.0)
            .resizable(true)
            .frame(egui::Frame::new().fill(BG_PANEL).inner_margin(6.0))
            .show(ctx, |ui| self.render_right_panel(ui));

        egui::TopBottomPanel::bottom("bottom_panel")
            .default_height(130.0)
            .resizable(true)
            .frame(egui::Frame::new().fill(BG_PANEL).inner_margin(6.0))
            .show(ctx, |ui| self.render_bottom_console(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(Color32::from_rgb(20, 22, 26)).inner_margin(6.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.center_tab, CenterTab::Summary, "Summary");
                    ui.selectable_value(&mut self.center_tab, CenterTab::Trace, "Trace");
                    ui.selectable_value(&mut self.center_tab, CenterTab::Flows, "Flows");
                    ui.selectable_value(&mut self.center_tab, CenterTab::Stats, "Stats");
                    ui.selectable_value(
                        &mut self.center_tab,
                        CenterTab::DroppedFiles,
                        format!("Dropped Files ({})", self.dropped_files.len()),
                    );
                    let active_decoys = self.decoy_presets.iter().filter(|(_, on)| *on).count();
                    let tools_label = if active_decoys > 0 {
                        format!("Tools ({} decoys)", active_decoys)
                    } else {
                        "Tools".into()
                    };
                    ui.selectable_value(&mut self.center_tab, CenterTab::Tools, tools_label);
                    ui.selectable_value(&mut self.center_tab, CenterTab::About, "About");
                });
                ui.separator();
                match self.center_tab {
                    CenterTab::Summary => self.render_summary_tab(ui),
                    CenterTab::Trace => self.render_trace_table(ui),
                    CenterTab::Flows => self.render_flows_tab(ui),
                    CenterTab::Stats => self.render_stats_tab(ui),
                    CenterTab::DroppedFiles => self.render_dropped_files_tab(ui),
                    CenterTab::Tools => self.render_tools_tab(ui),
                    CenterTab::About => self.render_about_tab(ui),
                }
            });

        self.render_drop_overlay(ctx);
        self.render_load_popup(ctx);
    }
}

fn format_hexdump(hex: &str) -> String {
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i + 1 < raw.len() {
        if let Ok(pair) = std::str::from_utf8(&raw[i..i + 2]) {
            if let Ok(b) = u8::from_str_radix(pair, 16) {
                bytes.push(b);
            }
        }
        i += 2;
    }

    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", row * 16));
        for j in 0..16 {
            if j < chunk.len() {
                out.push_str(&format!("{:02x} ", chunk[j]));
            } else {
                out.push_str("   ");
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7e).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    out
}

impl Drop for CMonApp {
    fn drop(&mut self) {
        self.stop_mitmweb();
    }
}

pub fn run_gui(trace: Option<PathBuf>) -> Result<(), String> {
    // Parsing the embedded signatures on the first inspector click costs a frame.
    thread::spawn(|| {
        let _ = crate::api_sigs::lookup_args("");
    });
    crate::runner::cleanup_stale_prefixes();
    // winit 0.30 ignores WINIT_UNIX_BACKEND and lacks native Wayland file drag-and-drop.
    // Removing WAYLAND_DISPLAY when DISPLAY is available forces XWayland (X11), where
    // XDND drag-and-drop from Dolphin/file managers works reliably.
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && std::env::var_os("DISPLAY").is_some()
    {
        std::env::remove_var("WAYLAND_DISPLAY");
        std::env::set_var("XDG_SESSION_TYPE", "x11");
    }

    let icon = egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: ICON_SIZE,
        height: ICON_SIZE,
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CMon Pro")
            .with_app_id("cmon-pro")
            .with_inner_size([1440.0, 880.0])
            .with_icon(icon)
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "CMon Pro",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(CMonApp::new(trace)))
        }),
    )
    .map_err(|e| format!("GUI error: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: &str = r#"{"ev":"call","ts":1,"pid":2,"tid":3,"id":4,"dll":"demo","fn":"Read","caller":"0","caller_mod":"é"}"#;

    #[test]
    fn request_path_does_not_imply_a_successful_send() {
        let mut app = CMonApp::new(None);
        let mut call: RawEvent = serde_json::from_str(CALL).unwrap();
        call.dll = "winhttp".into();
        call.func = "WinHttpOpenRequest".into();
        call.args = serde_json::from_str(
            r#"[{"t":"n","v":"0"},{"t":"s","v":"0","s":"POST"},{"t":"s","v":"0","s":"/demo"}]"#,
        )
        .unwrap();
        app.apply_raw_events(vec![call.clone()]);
        call.func = "WinHttpSendRequest".into();
        call.args.clear();
        for (id, result, error) in [(5, 0, 12157), (6, 0, 997), (7, 1, 12018)] {
            call.id = id;
            let mut ret = call.clone();
            ret.ev = "ret".into();
            ret.ret_i = Some(result);
            ret.gle = Some(error);
            app.apply_raw_events(vec![call.clone(), ret]);
        }
        call.id = 8;
        app.apply_raw_events(vec![call]);
        let summary = crate::summary::build_summary("", app.calls.iter().map(Arc::as_ref));
        assert_eq!(summary.endpoints, ["POST /demo"]);
        assert_eq!(summary.winhttp_sends.failed, 1);
        assert_eq!(summary.winhttp_sends.succeeded, 1);
        assert_eq!(summary.winhttp_sends.unresolved, 2);
        assert_eq!(summary.winhttp_responses.total(), 0);
    }

    #[test]
    fn tail_preserves_large_bursts_and_split_records() {
        let (tx, rx) = mpsc::sync_channel(8);
        let mut pending = Vec::new();
        let mut input = format!("{CALL}\n").repeat(6000);
        let split = CALL.find('é').unwrap() + 1;
        input.push_str(CALL);
        let (mut first, second) = input.as_bytes().split_at(input.len() - CALL.len() + split);
        read_trace_batch(&mut first, &mut pending, &tx).unwrap();
        assert_eq!(pending, &CALL.as_bytes()[..split]);
        let mut rest = second.to_vec();
        rest.push(b'\n');
        read_trace_batch(&mut rest.as_slice(), &mut pending, &tx).unwrap();
        assert!(pending.is_empty());
        let mut count = 0;
        for event in rx.try_iter() {
            let RunEvent::Events(batch) = event else {
                panic!("expected trace batch");
            };
            assert!(batch.len() <= 1024);
            count += batch.len();
        }
        assert_eq!(count, 6001);
    }

    #[test]
    fn late_return_updates_visible_errors() {
        let mut app = CMonApp::new(None);
        app.errors_only = true;
        let mut event: RawEvent = serde_json::from_str(CALL).unwrap();
        app.apply_raw_events(vec![event.clone()]);
        app.refresh_filtered_cache();
        assert!(app.cached_indices.is_empty());
        let snapshot = app.calls.clone();
        event.ev = "ret".into();
        event.gle = Some(5);
        app.apply_raw_events(vec![event]);
        app.refresh_filtered_cache();
        assert_eq!(app.cached_indices, [0]);
        assert_eq!(snapshot[0].gle, None);
        assert_eq!(app.calls[0].gle, Some(5));
    }

    #[test]
    fn changed_search_discards_partial_matches_and_keeps_order() {
        let mut app = CMonApp::new(None);
        let event: RawEvent = serde_json::from_str(CALL).unwrap();
        app.apply_raw_events(vec![event; 4096]);
        app.search = "Read".into();
        app.refresh_filtered_cache();
        // Simulate having yielded halfway through the previous query.
        app.cached_calls_len = 2048;
        app.cached_indices.truncate(2048);
        app.search = "absent".into();
        while app.cached_calls_len < app.calls.len() {
            app.refresh_filtered_cache();
        }
        assert!(app.cached_indices.is_empty());
        app.search.clear();
        app.refresh_filtered_cache();
        assert!(app.cached_indices.iter().copied().eq(0..4096));
    }

    #[test]
    fn new_trace_discards_outstanding_view_results() {
        let mut app = CMonApp::new(None);
        app.start_summary_job();
        app.center_tab = CenterTab::Flows;
        app.dirty_flows = true;
        app.poll_run();
        assert!(app.flow_job.is_some());
        app.reset_views();
        assert!(app.summary_job.is_none());
        assert!(app.flow_job.is_none());
        assert!(app.dirty_summary);
    }
}
