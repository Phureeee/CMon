mod dropped;
mod dynamic_keys;
mod key_lab;
mod proc_mod;
mod runner_ctrl;
mod settings;
mod summary_about;
mod tools;
mod trace_ui;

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
    DynamicKeys,
    KeyLab,
    ProcMod,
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

const ICON_RGBA: &[u8] = include_bytes!("../../assets/cmon-icon.rgba");
const ICON_SIZE: u32 = 128;

fn log_stderr(tx: &mpsc::SyncSender<RunEvent>, line: &str) -> std::io::Result<()> {
    if line.contains("wrong ELF class: ELFCLASS64")
        || line.contains("openvrpaths.vrpath")
        || line.trim_start().starts_with("{\"ev\":\"")
    {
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
    launch_via_explorer: bool,
    proc_mod_reg_search: String,
    proc_mod_reg_filter: String,
    proc_mod_cmd_search: String,
    proc_mod_target_only: bool,
    proc_mod_shell_only: bool,
    active_pc_profile: Option<String>,
    pc_profile_new_name: String,
    fake_vm: bool,
    fake_wine: bool,

    // Fake Discord (Tools tab) — spawns Discord.exe serving \\.\pipe\discord-ipc-0/1
    fake_discord: bool,
    fake_discord_user: String,
    fake_discord_id: String,
    fake_discord_token: String,
    fake_discord_avatar: String,
    fake_discord_guild_id: String,
    fake_discord_guild_name: String,
    fake_discord_channel_id: String,
    fake_discord_channel_name: String,
    fake_discord_guilds: Vec<(String, String)>,
    fake_discord_channels: Vec<(String, String)>,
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

    // Dynamic Keys scanner tab
    dk_selected: [bool; dynamic_keys::KEY_ALGO_COUNT],
    dk_scan_trace: bool,
    dk_scan_exe: bool,
    dk_scan_mem: bool,
    dk_scan_live_mem: bool,
    dk_findings: Vec<dynamic_keys::DynamicKeyFinding>,
    dk_job: Option<thread::JoinHandle<Vec<dynamic_keys::DynamicKeyFinding>>>,
    dk_progress: Arc<std::sync::atomic::AtomicU32>,
    dk_stage: Arc<std::sync::Mutex<String>>,
    dk_status: String,
    dk_search: String,

    // Key Lab tester tab
    lab_mode: key_lab::LabMode,
    lab_hash_idx: usize,
    lab_cipher_idx: usize,
    lab_no_padding: bool,
    lab_input_fmt: key_lab::InputFmt,
    lab_key_fmt: key_lab::InputFmt,
    lab_iv_fmt: key_lab::InputFmt,
    lab_input: String,
    lab_key: String,
    lab_iv: String,
    lab_expected: String,
    lab_out_hex: String,
    lab_out_b64: String,
    lab_out_text: String,
    lab_error: String,
    lab_match: Option<bool>,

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
            launch_via_explorer: false,
            proc_mod_reg_search: String::new(),
            proc_mod_reg_filter: "ALL".into(),
            proc_mod_cmd_search: String::new(),
            proc_mod_target_only: true,
            proc_mod_shell_only: false,
            active_pc_profile: None,
            pc_profile_new_name: String::new(),
            fake_vm: false,
            fake_wine: false,
            fake_discord: false,
            fake_discord_user: "cmon_user".into(),
            fake_discord_id: "123456789012345678".into(),
            fake_discord_token: "CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN123456".into(),
            fake_discord_avatar: "0".into(),
            fake_discord_guild_id: "111111111111111111".into(),
            fake_discord_guild_name: "CMon Server".into(),
            fake_discord_channel_id: "222222222222222222".into(),
            fake_discord_channel_name: "general".into(),
            fake_discord_guilds: vec![("CMon Server".into(), "111111111111111111".into())],
            fake_discord_channels: vec![("general".into(), "222222222222222222".into())],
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
            dk_selected: [true; dynamic_keys::KEY_ALGO_COUNT],
            dk_scan_trace: true,
            dk_scan_exe: true,
            dk_scan_mem: true,
            dk_scan_live_mem: true,
            dk_findings: Vec::new(),
            dk_job: None,
            dk_progress: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            dk_stage: Arc::new(std::sync::Mutex::new(String::new())),
            dk_status: "Ready".into(),
            dk_search: String::new(),
            lab_mode: key_lab::LabMode::Hash,
            lab_hash_idx: 0,
            lab_cipher_idx: 0,
            lab_no_padding: false,
            lab_input_fmt: key_lab::InputFmt::Text,
            lab_key_fmt: key_lab::InputFmt::Hex,
            lab_iv_fmt: key_lab::InputFmt::Hex,
            lab_input: String::new(),
            lab_key: String::new(),
            lab_iv: String::new(),
            lab_expected: String::new(),
            lab_out_hex: String::new(),
            lab_out_b64: String::new(),
            lab_out_text: String::new(),
            lab_error: String::new(),
            lab_match: None,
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
                    let dk_label = if self.dk_findings.is_empty() {
                        "Dynamic Keys".to_string()
                    } else {
                        format!("Dynamic Keys ({})", self.dk_findings.len())
                    };
                    ui.selectable_value(&mut self.center_tab, CenterTab::DynamicKeys, dk_label);
                    ui.selectable_value(&mut self.center_tab, CenterTab::KeyLab, "Key Lab");
                    ui.selectable_value(&mut self.center_tab, CenterTab::ProcMod, "ProcMod");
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
                    CenterTab::DynamicKeys => self.render_dynamic_keys_tab(ui),
                    CenterTab::KeyLab => self.render_key_lab_tab(ui),
                    CenterTab::ProcMod => self.render_proc_mod_tab(ui),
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
        if let Some(pid) = self.child_pid.take() {
            let pid_s = pid.to_string();
            let _ = Command::new("pkill").args(["-KILL", "-P", &pid_s]).status();
            let _ = Command::new("kill").args(["-KILL", &pid_s]).status();
        }
        self.stop_mcp_server();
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
