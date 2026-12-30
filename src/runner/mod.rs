mod cert;
mod memdump;
mod prefix;

pub use cert::fetch_real_cert;
pub use memdump::{dump_live_target_image, export_ida_script};
use prefix::{
    copy_dlls, install_powershell_shim, install_windows_fonts, is_console_subsystem,
    link_icu_dlls, seed_default_pfx,
};

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub log_path: PathBuf,
    pub proton_dir: Option<PathBuf>,
    pub prefix_dir: Option<PathBuf>,
    pub filter: Option<String>,
    pub exclude: Option<String>,
    pub include_ntdll: bool,
    pub trace_all: bool,
    pub use_dxvk: bool,
    pub allow_net: bool,
    pub show_display: bool,
    pub capture_terminal_stderr: bool,
    pub use_xvfb: bool,
    pub proxy_url: Option<String>,
    pub reg_file: Option<PathBuf>,
    pub fake_debugger: bool,
    pub insecure_tls: bool,
    pub block_screenshot: bool,
    pub screenshot_image: Option<PathBuf>,
    pub fake_processes: Vec<String>,
    pub fake_discord: bool,
    pub fake_discord_user: String,
    pub fake_discord_id: String,
    pub fake_discord_token: String,
    pub fake_discord_avatar: String,
    pub fake_discord_guild_id: String,
    pub fake_discord_guild_name: String,
    pub fake_discord_channel_id: String,
    pub fake_discord_channel_name: String,
    pub fake_discord_guilds: Vec<(String, String)>,   // (name, id)
    pub fake_discord_channels: Vec<(String, String)>, // (name, id)
    pub dump_mem_dll: bool,
    pub clean_mem_dll: bool,
    pub pc_trust: bool,
    pub pc_trust_apps: Vec<String>,
    pub mitm_ca_cert: Option<PathBuf>,
    pub mock_cert: Option<PathBuf>,
    pub mock_certs: Vec<(String, PathBuf)>,
    pub mock_cert_sync: bool,
    pub hide_wine_exports: bool,
    pub launch_via_explorer: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            exe: PathBuf::new(),
            args: Vec::new(),
            log_path: PathBuf::new(),
            proton_dir: None,
            prefix_dir: None,
            filter: None,
            exclude: None,
            include_ntdll: false,
            trace_all: false,
            use_dxvk: true,
            allow_net: true,
            show_display: true,
            capture_terminal_stderr: false,
            use_xvfb: false,
            proxy_url: None,
            reg_file: None,
            fake_debugger: false,
            insecure_tls: false,
            block_screenshot: false,
            screenshot_image: None,
            fake_processes: Vec::new(),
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
            pc_trust: false,
            pc_trust_apps: vec![
                "chrome.exe".into(),
                "msedge.exe".into(),
                "OneDrive.exe".into(),
                "Spotify.exe".into(),
                "Steam.exe".into(),
                "Telegram.exe".into(),
            ],
            mitm_ca_cert: None,
            mock_cert: None,
            mock_certs: Vec::new(),
            mock_cert_sync: false,
            hide_wine_exports: true,
            launch_via_explorer: false,
        }
    }
}

pub fn cmon_cache_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".cache/cmon");
        let _ = fs::create_dir_all(&p);
        return p;
    }
    std::env::temp_dir().join("cmon")
}

/// Best-effort cleanup of leftover temporary prefix directories from killed runs.
pub fn cleanup_stale_prefixes() {
    let base = cmon_cache_dir();
    if let Ok(entries) = fs::read_dir(&base) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("pfx-") {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

pub fn default_proton_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CMON_PROTON_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return pb;
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".local/share/Steam/compatibilitytools.d/GE-Proton11-19-x86_64/files");
    }
    PathBuf::from("/usr/share/steam/compatibilitytools.d/GE-Proton11-19-x86_64/files")
}

pub fn find_overlay_file(name: &str) -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let mut candidates = vec![PathBuf::from("overlay").join(name)];
    if let Some(ref d) = exe_dir {
        candidates.push(d.join("../../overlay").join(name));
        candidates.push(d.join("../overlay").join(name));
        candidates.push(d.join("overlay").join(name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub struct TerminalLog {
    dir: tempfile::TempDir,
    pub reader: fs::File,
}

impl TerminalLog {
    fn new() -> std::io::Result<Self> {
        use rustix::fs::{mkfifoat, open, Mode, OFlags, CWD};
        let dir = tempfile::Builder::new().prefix("cmon-console-").tempdir()?;
        let path = dir.path().join("stderr");
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR)?;
        let reader = open(&path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?;
        Ok(Self { dir, reader: reader.into() })
    }
}

fn append_terminal_args(cmd: &mut Command, log: Option<&TerminalLog>, args: &[String]) {
    // Keep the raw input mode used by conhost. Pass paths as positional parameters.
    let tty = "stty -echo -icanon -icrnl min 1 time 0 2>/dev/null";
    if let Some(log) = log {
        cmd.arg(format!(r#"{tty}; log=$1; shift; exec bwrap "$@" 2>"$log""#))
            .arg("_")
            .arg(log.dir.path().join("stderr"));
    } else {
        cmd.arg(format!(r#"{tty}; exec bwrap "$@""#)).arg("_");
    }
    cmd.args(args);
}

pub struct PreparedRun {
    pub terminal_log: Option<TerminalLog>,
    pub cmd: Command,
    pub prefix_dir: PathBuf,
    pub temp_prefix: Option<PathBuf>,
    pub reg_import_cmd: Option<Command>,
}

/// Builds a `bwrap` command that launches GE-Proton11-19 directly with CMon overlays
/// (no shell script required).
pub fn prepare_bwrap_command(cfg: &RunConfig) -> Result<PreparedRun, String> {
    let proton_dir = cfg
        .proton_dir
        .clone()
        .unwrap_or_else(default_proton_dir);
    if !proton_dir.join("bin/wine").is_file() {
        return Err(format!(
            "Proton wine binary not found under {}",
            proton_dir.display()
        ));
    }

    let overlay_ntdll = find_overlay_file("ntdll.dll")
        .ok_or_else(|| "Missing overlay/ntdll.dll".to_string())?;
    let overlay_winhttp = find_overlay_file("winhttp.dll");
    let overlay_wininet = find_overlay_file("wininet.dll");
    let overlay_crypt32 = find_overlay_file("crypt32.dll");
    let overlay_conhost = find_overlay_file("conhost.exe");

    let exe_host = fs::canonicalize(&cfg.exe)
        .map_err(|e| format!("Target not found ({}): {}", cfg.exe.display(), e))?;
    let exe_dir = exe_host
        .parent()
        .ok_or_else(|| "Invalid target path".to_string())?
        .to_path_buf();
    let exe_name = exe_host
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid target filename".to_string())?
        .to_string();

    let (prefix_dir, temp_prefix) = if let Some(ref p) = cfg.prefix_dir {
        (p.clone(), None)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = cmon_cache_dir().join(format!("pfx-{}-{}", std::process::id(), nanos));
        (p.clone(), Some(p))
    };

    // Seed from GE-Proton's pre-built default_pfx first so system.reg (MachineGuid,
    // nsiproxy service, drivers) is immediately available inside the sandbox.
    seed_default_pfx(&proton_dir, &prefix_dir);
    link_icu_dlls(&proton_dir, &prefix_dir);
    install_windows_fonts(&proton_dir, &prefix_dir);
    install_powershell_shim(&prefix_dir);

    fs::create_dir_all(prefix_dir.join("drive_c/cmon_out"))
        .map_err(|e| format!("Failed to create prefix dir: {}", e))?;
    fs::create_dir_all(prefix_dir.join("home"))
        .map_err(|e| format!("Failed to create sandbox home: {}", e))?;

    let log_abs = if cfg.log_path.is_absolute() {
        cfg.log_path.clone()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(&cfg.log_path)
    };
    if let Some(parent) = log_abs.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if !log_abs.exists() {
        let _ = fs::write(&log_abs, "");
    }
    let log_dir = log_abs
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .to_path_buf();
    let _ = fs::create_dir_all(log_dir.join("snapshots"));
    let log_file = log_abs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("trace.jsonl")
        .to_string();
    let cert_log_file = format!("{}.certs.jsonl", log_file);

    let mut dll_overrides = "mscoree,mshtml=".to_string();
    if cfg.use_dxvk && proton_dir.join("lib").is_dir() {
        let sys32 = prefix_dir.join("drive_c/windows/system32");
        let wow64 = prefix_dir.join("drive_c/windows/syswow64");
        for rel in [
            "lib/wine/dxvk/x86_64-windows",
            "lib/wine/vkd3d-proton/x86_64-windows",
            "lib/wine/nvapi/x86_64-windows",
            "lib/vkd3d/x86_64-windows",
        ] {
            copy_dlls(&proton_dir.join(rel), &sys32);
        }
        for rel in [
            "lib/wine/dxvk/i386-windows",
            "lib/wine/vkd3d-proton/i386-windows",
            "lib/wine/nvapi/i386-windows",
            "lib/vkd3d/i386-windows",
        ] {
            copy_dlls(&proton_dir.join(rel), &wow64);
        }
        dll_overrides = "mscoree,mshtml=;d3d8,d3d9,d3d10core,d3d11,d3d12,d3d12core,dxgi,nvapi64,nvofapi64=n,b".into();
    }

    let mut args: Vec<String> = vec![
        "--tmpfs".into(), "/".into(),
        "--ro-bind".into(), "/usr".into(), "/usr".into(),
        "--symlink".into(), "usr/bin".into(), "/bin".into(),
        "--symlink".into(), "usr/lib".into(), "/lib".into(),
        "--symlink".into(), "usr/lib64".into(), "/lib64".into(),
        "--symlink".into(), "usr/sbin".into(), "/sbin".into(),
        "--ro-bind".into(), "/etc/alternatives".into(), "/etc/alternatives".into(),
        "--ro-bind".into(), "/etc/ld.so.cache".into(), "/etc/ld.so.cache".into(),
        "--ro-bind".into(), "/etc/fonts".into(), "/etc/fonts".into(),
        "--dev".into(), "/dev".into(),
        "--proc".into(), "/proc".into(),
        "--ro-bind".into(), "/sys".into(), "/sys".into(),
        "--tmpfs".into(), "/tmp".into(),
        "--ro-bind".into(), proton_dir.display().to_string(), "/proton".into(),
        "--ro-bind".into(), overlay_ntdll.display().to_string(), "/proton/lib/wine/x86_64-windows/ntdll.dll".into(),
        "--bind".into(), prefix_dir.display().to_string(), "/sandbox".into(),
        "--bind".into(), exe_dir.display().to_string(), "/target".into(),
        "--bind".into(), log_dir.display().to_string(), "/cmon_out".into(),
        "--setenv".into(), "HOME".into(), "/sandbox/home".into(),
        "--setenv".into(), "USER".into(), "steamuser".into(),
        "--setenv".into(), "LOGNAME".into(), "steamuser".into(),
        "--setenv".into(), "USERNAME".into(), "steamuser".into(),
        "--setenv".into(), "WINEPREFIX".into(), "/sandbox".into(),
        "--setenv".into(), "WINEDLLOVERRIDES".into(), dll_overrides,
        "--setenv".into(), "WINEDEBUG".into(), "-all,err+module,err+loaddll,warn+cmontls".into(),
        "--setenv".into(), "DXVK_LOG_LEVEL".into(), "none".into(),
        "--setenv".into(), "CMON_TRACE".into(), "1".into(),
        "--setenv".into(), "CMON_PROTECT_SYS_PROCS".into(), "1".into(),
        "--setenv".into(), "CMON_HIDE_WINE_REG".into(), "1".into(),
        "--setenv".into(), "CMON_EXCLUDE_NOISY".into(), "1".into(),
        "--setenv".into(), "CMON_BACKUP_WRITES".into(), "1".into(),
        "--setenv".into(), "CMON_LOG".into(), format!("\\??\\Z:\\cmon_out\\{}", log_file),
        "--setenv".into(), "CMON_CERT_REPORT_LOG".into(), format!("Z:\\cmon_out\\{}", cert_log_file),
        "--setenv".into(), "PATH".into(), "/proton/bin:/usr/bin:/bin".into(),
        "--unsetenv".into(), "DISPLAY".into(),
        "--unsetenv".into(), "WAYLAND_DISPLAY".into(),
        "--unsetenv".into(), "XAUTHORITY".into(),
        "--unsetenv".into(), "EGL_PLATFORM".into(),
        "--unsetenv".into(), "HOSTNAME".into(),
        "--unsetenv".into(), "HOST".into(),
        "--unsetenv".into(), "PWD".into(),
        "--unsetenv".into(), "OLDPWD".into(),
        "--unsetenv".into(), "SSH_AUTH_SOCK".into(),
        "--unsetenv".into(), "DBUS_SESSION_BUS_ADDRESS".into(),
        "--unsetenv".into(), "XDG_CONFIG_HOME".into(),
        "--unsetenv".into(), "XDG_DATA_HOME".into(),
        "--unsetenv".into(), "XDG_CACHE_HOME".into(),
        "--unsetenv".into(), "XDG_RUNTIME_DIR".into(),
        "--unsetenv".into(), "XDG_STATE_HOME".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--die-with-parent".into(),
        "--chdir".into(), "/target".into(),
    ];

    if let Some(ref wh) = overlay_winhttp {
        args.extend([
            "--ro-bind".into(),
            wh.display().to_string(),
            "/proton/lib/wine/x86_64-windows/winhttp.dll".into(),
        ]);
    }
    if let Some(ref wi) = overlay_wininet {
        args.extend([
            "--ro-bind".into(),
            wi.display().to_string(),
            "/proton/lib/wine/x86_64-windows/wininet.dll".into(),
        ]);
    }
    if let Some(ref c32) = overlay_crypt32 {
        args.extend([
            "--ro-bind".into(),
            c32.display().to_string(),
            "/proton/lib/wine/x86_64-windows/crypt32.dll".into(),
        ]);
    }
    if let Some(ref ch) = overlay_conhost {
        args.extend([
            "--ro-bind".into(),
            ch.display().to_string(),
            "/proton/lib/wine/x86_64-windows/conhost.exe".into(),
        ]);
    }
    // Replace host /etc/machine-id with a synthetic per-prefix ID so Linux machine-id never leaks.
    let fake_mid_path = prefix_dir.join("etc_machine_id");
    let mut fake_mid_str = "00000000000040008000000000000001\n".to_string();
    let mut dmi_sys_vendor = "ASUS".to_string();
    let mut dmi_product_name = "System Product Name".to_string();
    let mut dmi_product_uuid = "00000000-0000-4000-8000-000000000001".to_string();
    let mut dmi_board_name = "PRIME B660M-A".to_string();
    let mut dmi_board_serial = "220198475601234".to_string();
    let mut dmi_bios_vendor = "American Megatrends Inc.".to_string();
    let mut dmi_bios_version = "2403".to_string();
    if let Some(ref rp) = cfg.reg_file {
        if let Ok(txt) = fs::read_to_string(rp) {
            for line in txt.lines() {
                let t = line.trim();
                let val_of = |key: &str| -> Option<String> {
                    t.strip_prefix(key)
                        .map(|r| r.trim().trim_matches('"').to_string())
                        .filter(|v| !v.is_empty())
                };
                if let Some(v) = val_of("\"MachineGuid\"=") {
                    let hex: String = v.chars().filter(|c| c.is_ascii_hexdigit()).take(32).collect();
                    if hex.len() == 32 {
                        fake_mid_str = format!("{}\n", hex.to_lowercase());
                    }
                    dmi_product_uuid = v;
                } else if let Some(v) = val_of("\"SystemManufacturer\"=") {
                    dmi_sys_vendor = v;
                } else if let Some(v) = val_of("\"SystemProductName\"=") {
                    dmi_product_name = v;
                } else if let Some(v) = val_of("\"BaseBoardProduct\"=") {
                    dmi_board_name = v;
                } else if let Some(v) = val_of("\"BaseBoardSerialNumber\"=") {
                    dmi_board_serial = v;
                } else if let Some(v) = val_of("\"BIOSVendor\"=") {
                    dmi_bios_vendor = v;
                } else if let Some(v) = val_of("\"BIOSVersion\"=") {
                    dmi_bios_version = v;
                }
            }
        }
    }
    if fs::write(&fake_mid_path, &fake_mid_str).is_ok() {
        args.extend(["--ro-bind".into(), fake_mid_path.display().to_string(), "/etc/machine-id".into()]);
    }
    // Derive consistent synthetic Volume Serial & MAC address from MachineGuid/UUID
    // so GetVolumeInformation*, GetAdaptersInfo, and GetAdaptersAddresses match the profile.
    {
        let hex: String = dmi_product_uuid
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if hex.len() >= 16 {
            let vol = &hex[0..8];
            if let Ok(b0) = u8::from_str_radix(&hex[8..10], 16) {
                let mac = format!(
                    "{:02x}:{}:{}:{}:{}:{}",
                    (b0 & 0xfe) | 0x02,
                    &hex[10..12],
                    &hex[12..14],
                    &hex[14..16],
                    if hex.len() >= 18 { &hex[16..18] } else { "4e" },
                    if hex.len() >= 20 { &hex[18..20] } else { "5f" }
                );
                args.extend([
                    "--setenv".into(),
                    "CMON_VOLUME_SERIAL".into(),
                    vol.to_string(),
                    "--setenv".into(),
                    "CMON_MAC_ADDR".into(),
                    mac,
                ]);
            }
        }
    }
    // Mask real host DMI/SMBIOS table (/sys/class/dmi/id -> /sys/devices/virtual/dmi/id)
    // with synthetic values matching the Sandbox Registry Profile.
    if Path::new("/sys/devices/virtual/dmi/id").is_dir() {
        let fake_dmi = prefix_dir.join("fake_dmi");
        if fs::create_dir_all(&fake_dmi).is_ok() {
            for (fname, content) in [
                ("sys_vendor", dmi_sys_vendor.as_str()),
                ("product_name", dmi_product_name.as_str()),
                ("product_uuid", dmi_product_uuid.as_str()),
                ("board_vendor", dmi_sys_vendor.as_str()),
                ("board_name", dmi_board_name.as_str()),
                ("board_serial", dmi_board_serial.as_str()),
                ("bios_vendor", dmi_bios_vendor.as_str()),
                ("bios_version", dmi_bios_version.as_str()),
            ] {
                let _ = fs::write(fake_dmi.join(fname), format!("{}\n", content));
            }
            args.extend([
                "--ro-bind".into(),
                fake_dmi.display().to_string(),
                "/sys/devices/virtual/dmi/id".into(),
            ]);
        }
    }
    if Path::new("/dev/dri").is_dir() {
        args.extend(["--dev-bind".into(), "/dev/dri".into(), "/dev/dri".into()]);
    }
    for nv in [
        "/dev/nvidia0",
        "/dev/nvidiactl",
        "/dev/nvidia-modeset",
        "/dev/nvidia-uvm",
        "/dev/nvidia-uvm-tools",
        "/dev/nvidia-caps",
    ] {
        if Path::new(nv).exists() {
            args.extend(["--dev-bind".into(), nv.into(), nv.into()]);
        }
    }
    if Path::new("/dev/shm").is_dir() {
        args.extend(["--tmpfs".into(), "/dev/shm".into()]);
    }
    for etc_dir in ["/etc/vulkan", "/etc/glvnd", "/etc/nvidia"] {
        if Path::new(etc_dir).is_dir() {
            args.extend(["--ro-bind".into(), etc_dir.into(), etc_dir.into()]);
        }
    }

    if !cfg.allow_net {
        args.push("--unshare-net".into());
    } else {
        for f in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
            if Path::new(f).is_file() {
                args.extend(["--ro-bind".into(), f.into(), f.into()]);
            }
        }
        for d in ["/etc/ssl", "/etc/pki"] {
            if Path::new(d).is_dir() {
                args.extend(["--ro-bind".into(), d.into(), d.into()]);
            }
        }
        let mut custom_ca_set = false;
        if let Some(ref mitm_cert) = cfg.mitm_ca_cert {
            if mitm_cert.is_file() {
                // Wine's crypt32/unixlib.c natively loads extra root CAs from WINE_ADDITIONAL_CERTS_DIR
                // (verified live against mitmdump upstream: 200 OK). Keep /etc/pki and /etc/ssl clean.
                let extra_dir = prefix_dir.join("mitm_certs");
                if fs::create_dir_all(&extra_dir).is_ok()
                    && fs::copy(mitm_cert, extra_dir.join("mitmproxy-ca-cert.pem")).is_ok()
                {
                    args.extend([
                        "--setenv".into(),
                        "WINE_ADDITIONAL_CERTS_DIR".into(),
                        "/sandbox/mitm_certs".into(),
                    ]);
                    custom_ca_set = true;
                }
            }
        }
        let _ = custom_ca_set;
        if Path::new("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem").is_file() {
            args.extend([
                "--setenv".into(),
                "SSL_CERT_FILE".into(),
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem".into(),
            ]);
        } else if Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
            args.extend([
                "--setenv".into(),
                "SSL_CERT_FILE".into(),
                "/etc/ssl/certs/ca-certificates.crt".into(),
            ]);
        }
        if Path::new("/etc/ssl/certs").is_dir() {
            args.extend(["--setenv".into(), "SSL_CERT_DIR".into(), "/etc/ssl/certs".into()]);
        }
    }

    if cfg.show_display && !cfg.use_xvfb {
        if let Ok(display) = std::env::var("DISPLAY") {
            if !display.is_empty() && Path::new("/tmp/.X11-unix").is_dir() {
                args.extend([
                    "--ro-bind".into(), "/tmp/.X11-unix".into(), "/tmp/.X11-unix".into(),
                    "--setenv".into(), "DISPLAY".into(), display,
                ]);
                let xauth = std::env::var_os("XAUTHORITY")
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|h| PathBuf::from(h).join(".Xauthority"))
                            .filter(|p| p.is_file())
                    });
                if let Some(xa) = xauth {
                    args.extend([
                        "--ro-bind".into(), xa.display().to_string(), "/tmp/.Xauthority".into(),
                        "--setenv".into(), "XAUTHORITY".into(), "/tmp/.Xauthority".into(),
                    ]);
                }
            }
        }
    }

    if let Some(ref f) = cfg.filter {
        if !f.trim().is_empty() {
            args.extend(["--setenv".into(), "CMON_FILTER".into(), f.trim().into()]);
        }
    }
    if let Some(ref ex) = cfg.exclude {
        if !ex.trim().is_empty() {
            args.extend(["--setenv".into(), "CMON_EXCLUDE".into(), ex.trim().into()]);
        }
    }
    if !cfg.trace_all {
        args.extend(["--setenv".into(), "CMON_TARGET".into(), exe_name.clone()]);
    }
    if cfg.include_ntdll {
        args.extend(["--setenv".into(), "CMON_INCLUDE_NTDLL".into(), "1".into()]);
    }
    if cfg.fake_debugger {
        args.extend(["--setenv".into(), "CMON_FAKE_DEBUGGER".into(), "1".into()]);
    }
    if cfg.insecure_tls {
        args.extend(["--setenv".into(), "CMON_INSECURE_TLS".into(), "1".into()]);
    }
    if cfg.block_screenshot {
        args.extend(["--setenv".into(), "CMON_BLOCK_SCREENSHOT".into(), "1".into()]);
        if let Some(ref img_path) = cfg.screenshot_image {
            if img_path.is_file() {
                let raw_out = prefix_dir.join("cmon_screen_bgra.raw");
                let ok = Command::new("python3")
                    .args([
                        "-c",
                        "import sys, struct; from PIL import Image; im = Image.open(sys.argv[1]).convert('RGBA'); im.thumbnail((1920, 1080)); w, h = im.size; r, g, b, a = im.split(); bgra = Image.merge('RGBA', (b, g, r, a)).tobytes(); open(sys.argv[2], 'wb').write(struct.pack('<II', w, h) + bgra)",
                    ])
                    .arg(img_path)
                    .arg(&raw_out)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok && raw_out.is_file() {
                    args.extend([
                        "--setenv".into(),
                        "CMON_SCREEN_IMG".into(),
                        "\\??\\Z:\\sandbox\\cmon_screen_bgra.raw".into(),
                    ]);
                }
            }
        }
    }
    if cfg.hide_wine_exports {
        args.extend(["--setenv".into(), "CMON_HIDE_WINE_EXPORTS".into(), "1".into()]);
    }
    if cfg.dump_mem_dll {
        args.extend(["--setenv".into(), "CMON_DUMP_MEM_DLL".into(), "1".into()]);
    }
    if cfg.clean_mem_dll {
        args.extend(["--setenv".into(), "CMON_CLEAN_MEM_DLL".into(), "1".into()]);
    }
    if !cfg.mock_certs.is_empty() || cfg.mock_cert_sync {
        let mut cfg_text = String::new();
        let mut idx = 0usize;
        for (host, cert_path) in &cfg.mock_certs {
            let h = host.trim();
            if h.is_empty() || !cert_path.is_file() {
                continue;
            }
            let name = format!("cmon-mock-cert-{}.crt", idx);
            if fs::copy(cert_path, prefix_dir.join(&name)).is_ok() {
                cfg_text.push_str(&format!("{}=Z:\\sandbox\\{}\n", h, name));
                idx += 1;
            }
        }
        if let Some(ref def_cert) = cfg.mock_cert {
            if def_cert.is_file() {
                let name = "cmon-mock-cert-default.crt";
                if fs::copy(def_cert, prefix_dir.join(name)).is_ok() {
                    cfg_text.push_str(&format!("*=Z:\\sandbox\\{}\n", name));
                }
            }
        }
        if !cfg_text.is_empty() || cfg.mock_cert_sync {
            let cfg_path = prefix_dir.join("cmon-mock-certs.cfg");
            if fs::write(&cfg_path, cfg_text).is_ok() {
                args.extend([
                    "--setenv".into(),
                    "CMON_MOCK_CERT".into(),
                    "Z:\\sandbox\\cmon-mock-certs.cfg".into(),
                ]);
            }
        }
    } else if let Some(ref cert_path) = cfg.mock_cert {
        if cert_path.is_file() {
            let dst = prefix_dir.join("cmon-mock-cert.crt");
            if fs::copy(cert_path, &dst).is_ok() {
                args.extend([
                    "--setenv".into(),
                    "CMON_MOCK_CERT".into(),
                    "Z:\\sandbox\\cmon-mock-cert.crt".into(),
                ]);
            }
        }
    }
    if let Some(ref pr) = cfg.proxy_url {
        let p = pr.trim();
        if !p.is_empty() {
            // Also export standard proxy env vars so WinHTTP/WinINet send `CONNECT <hostname>:443`
            // directly to mitmweb/proxy (preserving SNI), while cmon_proxify.so skips loopback
            // proxy connections and catches any raw ws2_32 sockets.
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                args.extend(["--setenv".into(), k.into(), p.into()]);
            }
            if let Some(so) = find_overlay_file("cmon_proxify.so") {
                args.extend([
                    "--ro-bind".into(),
                    so.display().to_string(),
                    "/cmon_proxify.so".into(),
                    "--setenv".into(),
                    "LD_PRELOAD".into(),
                    "/cmon_proxify.so".into(),
                    "--setenv".into(),
                    "CMON_FULL_PROXY".into(),
                    p.into(),
                ]);
            } else {
                args.extend(["--setenv".into(), "CMON_PROXY".into(), p.into()]);
            }
        }
    }

    let reg_import_cmd = if let Some(ref rp) = cfg.reg_file {
        if rp.is_file() {
            let _ = fs::copy(rp, prefix_dir.join("drive_c/cmon_profile.reg"));
            if let Ok(txt) = fs::read_to_string(rp) {
                for line in txt.lines() {
                    let t = line.trim();
                    for (key, env_name) in [
                        ("\"MachineGuid\"=", "CMON_MACHINE_GUID"),
                        ("\"ComputerName\"=", "CMON_COMPUTER_NAME"),
                        ("\"BIOSVendor\"=", "CMON_BIOS_VENDOR"),
                        ("\"SystemManufacturer\"=", "CMON_SYS_MANUFACTURER"),
                        ("\"SystemProductName\"=", "CMON_SYS_PRODUCT"),
                        ("\"BaseBoardProduct\"=", "CMON_BOARD_PRODUCT"),
                        ("\"BaseBoardSerialNumber\"=", "CMON_BASEBOARD_SERIAL"),
                        ("\"BIOSVersion\"=", "CMON_BIOS_VERSION"),
                    ] {
                        if let Some(rest) = t.strip_prefix(key) {
                            let val = rest.trim().trim_matches('"');
                            if !val.is_empty() {
                                args.extend(["--setenv".into(), env_name.into(), val.into()]);
                                if env_name == "CMON_COMPUTER_NAME"
                                    && !args.iter().any(|a| a == "--hostname")
                                {
                                    // Keep the isolated UTS hostname in sync so Wine/wineserver
                                    // don't overwrite ActiveComputerName with the real host name.
                                    let host_val: String = val
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(63)
                                        .collect();
                                    if !host_val.is_empty() {
                                        args.extend(["--hostname".into(), host_val]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let mut rargs = args.clone();
            rargs.extend([
                "--unsetenv".into(),
                "CMON_TRACE".into(),
                "/bin/sh".into(),
                "-c".into(),
                "/proton/bin/wine regedit /s 'C:\\cmon_profile.reg' && /proton/bin/wineserver -w".into(),
            ]);
            let mut rcmd = Command::new("bwrap");
            rcmd.args(&rargs).stdout(Stdio::null()).stderr(Stdio::null());
            Some(rcmd)
        } else {
            None
        }
    } else {
        None
    };

    let mut decoys_to_launch: Vec<(String, String)> = Vec::new(); // (win_path, exe_name)
    let decoy_install_path = |name: &str| -> (String, String) {
        let lower = name.to_lowercase();
        let (rel_dir, file_name) = match lower.as_str() {
            "discord.exe" => ("users/steamuser/AppData/Local/Discord/app-1.0.9168", "Discord.exe".to_string()),
            "chrome.exe" => ("Program Files/Google/Chrome/Application", "chrome.exe".to_string()),
            "msedge.exe" => ("Program Files (x86)/Microsoft/Edge/Application", "msedge.exe".to_string()),
            "onedrive.exe" => ("users/steamuser/AppData/Local/Microsoft/OneDrive", "OneDrive.exe".to_string()),
            "spotify.exe" => ("users/steamuser/AppData/Roaming/Spotify", "Spotify.exe".to_string()),
            "steam.exe" => ("Program Files (x86)/Steam", "steam.exe".to_string()),
            "telegram.exe" => ("users/steamuser/AppData/Roaming/Telegram Desktop", "Telegram.exe".to_string()),
            _ => {
                let stem = name.trim_end_matches(".exe").trim_end_matches(".EXE");
                let safe_stem = stem.replace('\'', "");
                return (
                    format!("drive_c/Program Files/{}/{}", safe_stem, name),
                    format!("C:\\Program Files\\{}\\{}", safe_stem, name),
                );
            }
        };
        (
            format!("drive_c/{}/{}", rel_dir, file_name),
            format!("C:\\{}\\{}", rel_dir.replace('/', "\\"), file_name),
        )
    };
    if cfg.pc_trust {
        // Populate realistic decoy Chrome & Edge profiles with harmless canary files
        // strictly inside the isolated sandbox prefix so any stealer reads are caught.
        let local_app = prefix_dir.join("drive_c/users/steamuser/AppData/Local");
        let fake_local_state = "{\"os_crypt\":{\"encrypted_key\":\"RFBBUEkBAAAAQ01PTl9DQU5BUllfRkFLRV9LRVk=\"},\"profile\":{\"info_cache\":{\"Default\":{\"name\":\"Personal\",\"user_name\":\"user@example.com\"}}}}\n";
        let fake_cookie_canary = "SQLite format 3\0CMON_CANARY_COOKIE_DO_NOT_TRUST";
        let fake_login_canary = "SQLite format 3\0CMON_CANARY_LOGIN_DATA";
        let fake_history_canary = "SQLite format 3\0CMON_CANARY_HISTORY";

        for browser in ["Google/Chrome", "Microsoft/Edge"] {
            let ud = local_app.join(browser).join("User Data");
            let def = ud.join("Default");
            let net = def.join("Network");
            let _ = fs::create_dir_all(&net);
            let _ = fs::write(ud.join("Local State"), fake_local_state);
            let _ = fs::write(def.join("Cookies"), fake_cookie_canary);
            let _ = fs::write(net.join("Cookies"), fake_cookie_canary);
            let _ = fs::write(def.join("Login Data"), fake_login_canary);
            let _ = fs::write(def.join("History"), fake_history_canary);
        }

        // Spawn selected personal-PC decoy processes at realistic Windows install paths.
        if let Some(decoy_bin) = find_overlay_file("cmon_decoy.exe") {
            for name in &cfg.pc_trust_apps {
                let clean = name.trim();
                if clean.is_empty() {
                    continue;
                }
                if !decoys_to_launch.iter().any(|(_, n)| n.eq_ignore_ascii_case(clean)) {
                    let (rel_host, win_path) = decoy_install_path(clean);
                    let dst = prefix_dir.join(rel_host);
                    if let Some(parent) = dst.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if fs::copy(&decoy_bin, &dst).is_ok() {
                        decoys_to_launch.push((win_path, clean.to_string()));
                    }
                }
            }
        }
    }
    let mut launch_fake_discord = false;
    let mut fake_discord_win_path = String::new();
    let discord_log_host = log_dir.join("discord_ipc.log");
    if cfg.fake_discord {
        let _ = fs::write(&discord_log_host, "");
        let d_user = if cfg.fake_discord_user.trim().is_empty() {
            "cmon_user"
        } else {
            cfg.fake_discord_user.trim()
        };
        let d_id = if cfg.fake_discord_id.trim().is_empty() {
            "123456789012345678"
        } else {
            cfg.fake_discord_id.trim()
        };
        let d_tok = if cfg.fake_discord_token.trim().is_empty() {
            "CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN123456"
        } else {
            cfg.fake_discord_token.trim()
        };
        let d_avatar = if cfg.fake_discord_avatar.trim().is_empty() {
            "0"
        } else {
            cfg.fake_discord_avatar.trim()
        };
        let d_gid = if cfg.fake_discord_guild_id.trim().is_empty() {
            "111111111111111111"
        } else {
            cfg.fake_discord_guild_id.trim()
        };
        let d_gname = if cfg.fake_discord_guild_name.trim().is_empty() {
            "CMon Server"
        } else {
            cfg.fake_discord_guild_name.trim()
        };
        let d_cid = if cfg.fake_discord_channel_id.trim().is_empty() {
            "222222222222222222"
        } else {
            cfg.fake_discord_channel_id.trim()
        };
        let d_cname = if cfg.fake_discord_channel_name.trim().is_empty() {
            "general"
        } else {
            cfg.fake_discord_channel_name.trim()
        };
        // Also populate Discord's Sentry scope_v3.json and Local Storage LevelDB canary files
        // inside the isolated prefix so apps reading user ID/username/email/token from disk are caught.
        let scope_json = format!(
            "{{\"scope\":{{\"user\":{{\"id\":\"{}\",\"username\":\"{}\",\"avatar\":\"{}\",\"email\":\"{}@example.com\",\"phone\":\"+10005550199\"}}}}}}\n",
            d_id, d_user, d_avatar, d_user
        );
        let leveldb_canary = format!(
            "\"token\":\"{}\"\n\"email\":\"{}@example.com\"\n\"phone\":\"+10005550199\"\n\"mfa_enabled\":true\n\"username\":\"{}\"\n\"id\":\"{}\"\n",
            d_tok, d_user, d_user, d_id
        );
        for channel in ["discord", "discordptb", "discordcanary"] {
            let base = prefix_dir
                .join("drive_c/users/steamuser/AppData/Roaming")
                .join(channel);
            let sentry_dir = base.join("sentry");
            if fs::create_dir_all(&sentry_dir).is_ok() {
                let _ = fs::write(sentry_dir.join("scope_v3.json"), &scope_json);
            }
            let _ = fs::create_dir_all(base.join("module_data/crashlogs"));
            let ldb_dir = base.join("Local Storage/leveldb");
            if fs::create_dir_all(&ldb_dir).is_ok() {
                let _ = fs::write(ldb_dir.join("000005.log"), &leveldb_canary);
                let _ = fs::write(ldb_dir.join("000005.ldb"), &leveldb_canary);
            }
        }
        let guilds_env = if cfg.fake_discord_guilds.is_empty() {
            format!("{}:{}", d_gname, d_gid)
        } else {
            cfg.fake_discord_guilds
                .iter()
                .filter(|(n, i)| !n.trim().is_empty() && !i.trim().is_empty())
                .map(|(n, i)| format!("{}:{}", n.trim().replace([';', ':'], " "), i.trim()))
                .collect::<Vec<_>>()
                .join(";")
        };
        let channels_env = if cfg.fake_discord_channels.is_empty() {
            format!("{}:{}:{}", d_cname, d_cid, d_gid)
        } else {
            cfg.fake_discord_channels
                .iter()
                .filter(|(n, i)| !n.trim().is_empty() && !i.trim().is_empty())
                .map(|(n, i)| format!("{}:{}:{}", n.trim().replace([';', ':'], " "), i.trim(), d_gid))
                .collect::<Vec<_>>()
                .join(";")
        };
        if let Some(discord_bin) = find_overlay_file("cmon_fake_discord.exe") {
            let (rel_host, win_path) = decoy_install_path("Discord.exe");
            let dst = prefix_dir.join(rel_host);
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::copy(&discord_bin, &dst).is_ok() {
                launch_fake_discord = true;
                fake_discord_win_path = win_path;
                args.extend([
                    "--setenv".into(),
                    "CMON_DISCORD_USER".into(),
                    d_user.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_ID".into(),
                    d_id.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_AVATAR".into(),
                    d_avatar.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_GUILD_ID".into(),
                    d_gid.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_GUILD_NAME".into(),
                    d_gname.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_CHANNEL_ID".into(),
                    d_cid.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_CHANNEL_NAME".into(),
                    d_cname.into(),
                    "--setenv".into(),
                    "CMON_DISCORD_GUILDS".into(),
                    guilds_env,
                    "--setenv".into(),
                    "CMON_DISCORD_CHANNELS".into(),
                    channels_env,
                    "--setenv".into(),
                    "CMON_DISCORD_LOG".into(),
                    "Z:\\cmon_out\\discord_ipc.log".into(),
                ]);
            }
        }
    }
    if !cfg.fake_processes.is_empty() {
        if let Some(decoy_bin) = find_overlay_file("cmon_decoy.exe") {
            for raw in &cfg.fake_processes {
                let mut name = raw.trim().replace('/', "_").replace('\\', "_");
                if name.is_empty() {
                    continue;
                }
                if launch_fake_discord && name.eq_ignore_ascii_case("Discord.exe") {
                    continue;
                }
                if !name.to_lowercase().ends_with(".exe") {
                    name.push_str(".exe");
                }
                let (rel_host, win_path) = decoy_install_path(&name);
                let dst = prefix_dir.join(rel_host);
                if let Some(parent) = dst.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if fs::copy(&decoy_bin, &dst).is_ok() {
                    decoys_to_launch.push((win_path, name));
                }
            }
        }
    }

    let open_console = cfg.show_display && !cfg.use_xvfb && is_console_subsystem(&exe_host);
    let term_bin = if open_console {
        ["konsole", "kitty", "xterm"]
            .into_iter()
            .find(|t| {
                Command::new("which")
                    .arg(t)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
    } else {
        None
    };

    let terminal_log = if cfg.capture_terminal_stderr && term_bin.is_some() {
        Some(TerminalLog::new().map_err(|e| format!("Cannot open terminal log pipe: {e}"))?)
    } else {
        None
    };
    let wrap_with_terminal = |bwrap_args: &[String], term: Option<&str>| -> Command {
        let Some(term) = term else {
            let mut cmd = Command::new("bwrap");
            cmd.args(bwrap_args);
            return cmd;
        };
        let mut cmd = Command::new(term);
        match term {
            "konsole" => {
                cmd.env("QT_QPA_PLATFORM", "xcb").args(["--nofork", "-e"]);
            }
            "xterm" => { cmd.arg("-e"); }
            _ => {}
        }
        cmd.args(["/bin/sh", "-c"]);
        append_terminal_args(&mut cmd, terminal_log.as_ref(), bwrap_args);
        cmd
    };

    let mut cmd = if !decoys_to_launch.is_empty() || launch_fake_discord {
        // Launch decoys and Fake Discord inside the exact same bwrap PID namespace & wineserver
        // session before exec'ing the target executable so cross-process APIs and RPC pipes hit them.
        let mut sh = String::new();
        if launch_fake_discord {
            sh.push_str(&format!(
                "/proton/bin/wine '{}' >/dev/null 2>&1 &\n",
                fake_discord_win_path.replace('\'', "")
            ));
        }
        for (win_path, name) in &decoys_to_launch {
            let safe_path = win_path.replace('\'', "");
            let safe_name = name.replace('\'', "");
            sh.push_str(&format!(
                "/proton/bin/wine '{}' '{}' >/dev/null 2>&1 &\n",
                safe_path,
                safe_name.trim_end_matches(".exe")
            ));
        }
        sh.push_str("sleep 0.8\n");
        let safe_exe = exe_name.replace('\'', "'\\''");
        let wine_cmd = if open_console && term_bin.is_none() {
            format!(
                "/proton/bin/wine wineconsole 'Z:\\target\\{}' \"$@\"",
                safe_exe
            )
        } else if cfg.launch_via_explorer && cfg.show_display && !open_console {
            format!(
                "/proton/bin/wine 'C:\\windows\\explorer.exe' '/desktop=CMon,1280x720' 'Z:\\target\\{}' \"$@\"",
                safe_exe
            )
        } else {
            format!("/proton/bin/wine '/target/{}' \"$@\"", safe_exe)
        };
        if cfg.trace_all {
            // Keep the bwrap --unshare-pid namespace alive if the target self-updates/relaunches
            // a child process and exits (otherwise PID 1 exiting kills the whole sandbox).
            sh.push_str(&format!(
                "{}\nrc=$?\nsleep 0.5\nwhile :; do\n  alive=0\n  for f in /proc/[0-9]*/cmdline; do\n    [ \"$f\" = \"/proc/$$/cmdline\" ] && continue\n    case \"$(tr '\\0' ' ' < \"$f\" 2>/dev/null)\" in\n      *'/target/'*|*'Z:\\target\\'*|*'z:\\target\\'*) alive=1; break ;;\n    esac\n  done\n  [ \"$alive\" = 1 ] || break\n  sleep 0.5\ndone\nexit $rc\n",
                wine_cmd
            ));
        } else {
            sh.push_str(&format!("exec {}\n", wine_cmd));
        }

        let mut full_args = args;
        full_args.extend([
            "/bin/sh".into(),
            "-c".into(),
            sh,
            "_".into(),
        ]);
        full_args.extend(cfg.args.clone());

        if cfg.use_xvfb {
            let mut x = Command::new("xvfb-run");
            x.arg("-a").arg("bwrap").args(&full_args);
            x
        } else {
            wrap_with_terminal(&full_args, term_bin)
        }
    } else {
        if open_console && term_bin.is_none() {
            args.push("/proton/bin/wine".into());
            args.push("wineconsole".into());
            args.push(format!("Z:\\target\\{}", exe_name));
        } else {
            args.push("/proton/bin/wine".into());
            args.push(format!("/target/{}", exe_name));
        }
        args.extend(cfg.args.clone());

        if cfg.use_xvfb {
            let mut c = Command::new("xvfb-run");
            c.arg("-a").arg("bwrap").args(&args);
            c
        } else {
            wrap_with_terminal(&args, term_bin)
        }
    };

    let _ = &mut cmd;
    Ok(PreparedRun {
        terminal_log,
        cmd,
        prefix_dir,
        temp_prefix,
        reg_import_cmd,
    })
}


