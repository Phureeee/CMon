use crate::trace::PairedCall;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Default, Clone, Serialize)]
pub struct ApiResults {
    pub succeeded: usize,
    pub failed: usize,
    pub unresolved: usize,
}

impl ApiResults {
    pub fn total(&self) -> usize {
        self.succeeded + self.failed + self.unresolved
    }

    fn record(&mut self, call: &PairedCall) {
        match (call.ret_i, call.gle) {
            (None, _) | (Some(0), Some(997)) => self.unresolved += 1,
            (Some(0), _) => self.failed += 1,
            (Some(_), _) => self.succeeded += 1,
        }
    }
}

#[derive(Default, Clone, Serialize)]
pub struct TargetSummary {
    pub has_direct_syscall: bool,
    pub syscall_count: usize,
    pub detected_libs: Vec<String>,
    pub http_modules: Vec<String>,
    pub internet_modules: Vec<String>,
    pub crypto_modules: Vec<String>,
    pub graphics_modules: Vec<String>,
    pub hosts: Vec<String>,
    pub endpoints: Vec<String>,
    pub winhttp_sends: ApiResults,
    pub winhttp_responses: ApiResults,
    pub injection_calls: Vec<(String, usize)>,
    pub antidebug_calls: Vec<(String, usize)>,
    pub hwid_methods: Vec<String>,
    pub file_reads: usize,
    pub file_writes: usize,
    pub file_deletes: usize,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Scans executable PE sections for `syscall` (0F 05) or `sysenter` (0F 34) opcodes.
fn scan_direct_syscalls(path: &Path) -> usize {
    let Ok(data) = fs::read(path) else {
        return 0;
    };
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return 0;
    }
    let Some(pe_off) = read_u32(&data, 0x3c).map(|v| v as usize) else {
        return 0;
    };
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return 0;
    }
    let num_sections = read_u16(&data, pe_off + 6).unwrap_or(0) as usize;
    let opt_size = read_u16(&data, pe_off + 20).unwrap_or(0) as usize;
    let sec_table = pe_off + 24 + opt_size;
    let mut hits = 0usize;

    for i in 0..num_sections.min(64) {
        let off = sec_table + i * 40;
        let chars = read_u32(&data, off + 36).unwrap_or(0);
        // IMAGE_SCN_MEM_EXECUTE = 0x20000000
        if (chars & 0x2000_0000) == 0 {
            continue;
        }
        let raw_size = read_u32(&data, off + 16).unwrap_or(0) as usize;
        let raw_ptr = read_u32(&data, off + 20).unwrap_or(0) as usize;
        if raw_size == 0 || raw_ptr + raw_size > data.len() {
            continue;
        }
        let slice = &data[raw_ptr..raw_ptr + raw_size];
        for w in slice.windows(2) {
            if w == [0x0f, 0x05] || w == [0x0f, 0x34] {
                hits += 1;
            }
        }
    }
    hits
}

fn extract_http_from_text(text: &str, hosts: &mut BTreeSet<String>, endpoints: &mut BTreeSet<String>) -> bool {
    let mut found = false;
    for line in text.lines() {
        let trimmed = line.trim();
        // HTTP/1.x request line: "POST /api/v1/auth HTTP/1.1"
        for verb in ["GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS "] {
            if let Some(rest) = trimmed.strip_prefix(verb) {
                if let Some((path, _)) = rest.split_once(" HTTP/") {
                    let path = path.trim();
                    if !path.is_empty() && path.len() <= 240 {
                        endpoints.insert(format!("{}{}", verb, path));
                        found = true;
                    }
                }
            }
        }
        // Host header: "Host: example.com:443"
        if trimmed.len() > 6 && trimmed[..5].eq_ignore_ascii_case("host:") {
            let h = trimmed[5..].trim();
            if !h.is_empty() && h.len() <= 160 && !h.contains(' ') {
                hosts.insert(h.to_string());
                found = true;
            }
        }
    }
    // Inline URLs anywhere in args or payload
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        let mut rest = text;
        while let Some(pos) = rest.find(scheme) {
            let start = &rest[pos..];
            let end = start
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '\\' | '\0'))
                .unwrap_or(start.len());
            let url = &start[..end];
            if url.len() > scheme.len() + 2 && url.len() <= 240 {
                // Extract host portion too
                let after = &url[scheme.len()..];
                let h_end = after.find('/').unwrap_or(after.len());
                let host = &after[..h_end];
                if !host.is_empty() {
                    hosts.insert(host.to_string());
                }
                if h_end < after.len() {
                    endpoints.insert(format!("URL {}", url));
                }
                found = true;
            }
            rest = &start[end.max(1)..];
        }
    }
    found
}

fn is_dynamic_http_dll(dll_l: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "winhttp", "wininet", "urlmon", "webio", "httpapi", "curl", "libcurl",
        "xmlhttp", "msxml", "cryptnet", "bits", "rest", "grpc", "fetch", "oauth",
    ];
    KEYWORDS.iter().any(|k| dll_l.contains(k))
}

fn is_dynamic_internet_dll(dll_l: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "ws2_32", "wsock32", "mswsock", "dnsapi", "iphlpapi", "secur32",
        "sspicli", "schannel", "winnsi", "nsi", "ssl", "tls", "libssl",
        "boringssl", "mbedtls", "netapi32", "netutils", "sock", "quic",
        "proxy", "wininet", "rasapi", "wlanapi",
    ];
    KEYWORDS.iter().any(|k| dll_l.contains(k))
}

/// Scans PE binary bytes for known embedded frameworks, hooking libraries, and SDK strings.
fn scan_embedded_libs(path: &Path) -> Vec<String> {
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if meta.len() > 64 * 1024 * 1024 {
        return Vec::new();
    }
    let Ok(data) = fs::read(path) else {
        return Vec::new();
    };
    let contains = |needle: &[u8]| -> bool {
        data.windows(needle.len()).any(|w| w == needle)
    };
    let sigs: &[(&str, &[&[u8]])] = &[
        ("Dear ImGui", &[b"Dear ImGui", b"imgui.ini", b"imgui_impl_"]),
        ("MinHook", &[b"MH_Initialize", b"MH_CreateHook", b"MH_EnableHook", b"MinHook"]),
        ("MS Detours", &[b"DetourAttach", b"DetourTransactionBegin", b"detours"]),
        ("PolyHook", &[b"PolyHook", b"PLH::"]),
        ("SafetyHook", &[b"safetyhook", b"SafetyHook"]),
        ("Kiero (D3D Hook)", &[b"kiero::init", b"kiero.cpp"]),
        ("libcurl", &[b"libcurl/", b"curl_easy_init", b"curl_easy_perform"]),
        ("OpenSSL / BoringSSL", &[b"OPENSSL_init_ssl", b"SSL_CTX_new", b"BoringSSL"]),
        ("cpp-httplib", &[b"cpp-httplib"]),
        ("KeyAuth", &[b"keyauth.win", b"KeyAuth"]),
        ("Discord RPC/Webhook", &[b"discord.com/api/webhooks", b"discord-rpc", b"discord_rpc"]),
        ("nlohmann/json", &[b"nlohmann::", b"[json.exception."]),
        ("RapidJSON", &[b"rapidjson"]),
        ("Lua / LuaJIT", &[b"luaL_newstate", b"LuaJIT", b"lua_pcall"]),
        ("SQLite", &[b"SQLite format 3", b"sqlite3_open"]),
        ("Qt Framework", &[b"Qt5Core.dll", b"Qt6Core.dll"]),
        ("CEF (Chromium)", &[b"libcef.dll", b"Chrome_WidgetWin"]),
        (".NET Runtime", &[b"mscorlib.dll", b"mscoree.dll"]),
    ];
    let mut found = Vec::new();
    for (label, needles) in sigs {
        if needles.iter().any(|n| contains(n)) {
            found.push((*label).to_string());
        }
    }
    found
}

pub fn build_summary<'a>(exe_path: &str, calls: impl IntoIterator<Item = &'a PairedCall>) -> TargetSummary {
    let mut sum = TargetSummary::default();
    if !exe_path.trim().is_empty() {
        let p = Path::new(exe_path.trim());
        if p.is_file() {
            let count = scan_direct_syscalls(p);
            sum.syscall_count = count;
            sum.has_direct_syscall = count > 0;
            sum.detected_libs = scan_embedded_libs(p);
        }
    }

    let mut dlls: BTreeSet<String> = BTreeSet::new();
    let mut http_mods: BTreeSet<String> = BTreeSet::new();
    let mut net_mods: BTreeSet<String> = BTreeSet::new();
    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut endpoints: BTreeSet<String> = BTreeSet::new();
    let mut inj: BTreeMap<String, usize> = BTreeMap::new();
    let mut anti: BTreeMap<String, usize> = BTreeMap::new();
    let mut hwid: BTreeSet<String> = BTreeSet::new();
    let mut saw_raw_http = false;
    let mut saw_tls_handshake = false;

    for c in calls {
        let dll_l = c.dll.to_lowercase();
        let fn_l = c.func.to_lowercase();
        dlls.insert(dll_l.clone());

        match fn_l.as_str() {
            "winhttpsendrequest" => sum.winhttp_sends.record(c),
            "winhttpreceiveresponse" => sum.winhttp_responses.record(c),
            _ => {}
        }

        if is_dynamic_http_dll(&dll_l) {
            http_mods.insert(c.dll.clone());
        }
        if is_dynamic_internet_dll(&dll_l) {
            net_mods.insert(c.dll.clone());
        }

        if fn_l == "winhttpconnect" || fn_l == "internetconnecta" || fn_l == "internetconnectw" {
            if let Some(h) = c.args.get(1).and_then(|a| a.s.as_deref()) {
                let port = u64::from_str_radix(
                    c.args
                        .get(2)
                        .map(|a| a.v.trim_start_matches("0x").trim_start_matches("0X"))
                        .unwrap_or("0"),
                    16,
                )
                .unwrap_or(0);
                if !h.is_empty() {
                    hosts.insert(if port > 0 { format!("{}:{}", h, port) } else { h.to_string() });
                }
            }
        } else if fn_l == "winhttpopenrequest" || fn_l == "httpopenrequesta" || fn_l == "httpopenrequestw" {
            let verb = c.args.get(1).and_then(|a| a.s.as_deref()).unwrap_or("GET");
            if let Some(path) = c.args.get(2).and_then(|a| a.s.as_deref()) {
                if !path.is_empty() {
                    endpoints.insert(format!("{} {}", verb, path));
                }
            }
        } else if fn_l == "winhttpcrackurl"
            || fn_l == "internetopenurla"
            || fn_l == "internetopenurlw"
            || fn_l == "urldownloadtofilea"
            || fn_l == "urldownloadtofilew"
            || fn_l == "cryptretrieveobjectbyurla"
            || fn_l == "cryptretrieveobjectbyurlw"
        {
            for arg in &c.args {
                if let Some(ref s) = arg.s {
                    if s.contains("://") {
                        extract_http_from_text(s, &mut hosts, &mut endpoints);
                    }
                }
            }
        } else if fn_l == "getaddrinfo"
            || fn_l == "getaddrinfow"
            || fn_l == "getaddrinfoexw"
            || fn_l == "gethostbyname"
            || fn_l == "dnsquery_a"
            || fn_l == "dnsquery_w"
        {
            if let Some(h) = c.args.first().and_then(|a| a.s.as_deref()) {
                if !h.is_empty() {
                    hosts.insert(h.to_string());
                }
            }
        } else if fn_l.contains("initializesecuritycontext") || fn_l.contains("ssl_connect") {
            saw_tls_handshake = true;
            if let Some(target) = c.args.get(2).and_then(|a| a.s.as_deref()) {
                if !target.is_empty() && !target.contains(' ') {
                    hosts.insert(target.to_string());
                }
            }
        }

        // Dynamic scan of string arguments for URLs / HTTP headers
        for a in &c.args {
            if let Some(ref s) = a.s {
                if s.contains("://") || s.contains(" HTTP/") || s.contains("Host:") {
                    if extract_http_from_text(s, &mut hosts, &mut endpoints) {
                        saw_raw_http = true;
                    }
                }
            }
        }

        // Dynamic scan of raw send/recv/write buffers for HTTP requests & Host headers
        for buf_opt in [&c.buf_in, &c.buf_out] {
            if let Some(ref hex) = buf_opt {
                if hex.len() >= 16 {
                    let preview = crate::trace::hex_to_ascii_preview(hex);
                    let unescaped = preview.replace("\\r\\n", "\n").replace("\\n", "\n");
                    if unescaped.contains(" HTTP/")
                        || unescaped.contains("Host:")
                        || unescaped.contains("://")
                    {
                        if extract_http_from_text(&unescaped, &mut hosts, &mut endpoints) {
                            saw_raw_http = true;
                        }
                    }
                }
            }
        }

        if matches!(
            fn_l.as_str(),
            "openprocess"
                | "virtualallocex"
                | "writeprocessmemory"
                | "readprocessmemory"
                | "createremotethread"
                | "ntwritevirtualmemory"
                | "setthreadcontext"
                | "queueuserapc"
                | "duplicatehandle"
        ) {
            *inj.entry(c.full_name()).or_default() += 1;
        }

        if matches!(
            fn_l.as_str(),
            "isdebuggerpresent"
                | "checkremotedebuggerpresent"
                | "createtoolhelp32snapshot"
                | "process32firstw"
                | "process32nextw"
                | "findwindoww"
                | "findwindowa"
                | "ntquerysysteminformation"
                | "ntqueryinformationprocess"
        ) {
            *anti.entry(c.full_name()).or_default() += 1;
        }

        // Broad HWID / machine fingerprint detection
        match fn_l.as_str() {
            "getvolumeinformationw" | "getvolumeinformationa" => {
                hwid.insert("Volume Serial (GetVolumeInformation)".into());
            }
            "getsystemfirmwaretable" | "enumsystemfirmwaretables" => {
                let sig = c.args.first().map(|a| a.v.to_lowercase()).unwrap_or_default();
                if sig == "0x41435049" {
                    hwid.insert("ACPI Firmware Table (GetSystemFirmwareTable 'ACPI')".into());
                } else {
                    hwid.insert("SMBIOS / BIOS Table (GetSystemFirmwareTable 'RSMB')".into());
                }
            }
            "getdiskfreespaceexw" | "getdiskfreespaceexa" => {
                hwid.insert("Disk Size / Free Space (GetDiskFreeSpaceEx)".into());
            }
            "getusernamew" | "getusernamea" => {
                hwid.insert("Username (GetUserName)".into());
            }
            "createprocessa" | "createprocessw" | "shellexecutea" | "shellexecutew" => {
                for a in &c.args {
                    if let Some(ref s) = a.s {
                        let sl = s.to_lowercase();
                        if sl.contains("get-ciminstance")
                            || sl.contains("get-wmiobject")
                            || sl.contains("wmic ")
                            || sl.contains("win32_baseboard")
                            || sl.contains("win32_bios")
                            || sl.contains("win32_computersystemproduct")
                            || sl.contains("win32_diskdrive")
                            || sl.contains("win32_processor")
                        {
                            let short = if s.len() > 96 { &s[..96] } else { s.as_str() };
                            hwid.insert(format!("WMI / PowerShell HWID ({})", short.trim()));
                        }
                    }
                }
            }
            "getenvironmentvariablea" | "getenvironmentvariablew" => {
                if let Some(var) = c.args.first().and_then(|a| a.s.as_deref()) {
                    let vl = var.to_lowercase();
                    if matches!(vl.as_str(), "processor_identifier" | "computername" | "username" | "userdomain") {
                        hwid.insert(format!("Env Var: {}", var));
                    }
                }
            }
            "getadaptersinfo" | "getadaptersaddresses" => {
                hwid.insert("MAC / Network Adapters (iphlpapi)".into());
            }
            "getcomputernamew" | "getcomputernamea" | "getcomputernameexw" | "getcomputernameexa" => {
                hwid.insert("ComputerName (GetComputerName)".into());
            }
            "getsysteminfo" | "getnativesysteminfo" => {
                hwid.insert("CPU / System Info (GetSystemInfo)".into());
            }
            "getcurrentprofile" | "getcurrenthwprofilew" | "getcurrenthwprofilea" => {
                hwid.insert("HW Profile GUID (GetCurrentHwProfile)".into());
            }
            _ => {}
        }

        if fn_l.starts_with("regopenkey") || fn_l.starts_with("regqueryvalue") || fn_l.starts_with("reggetvalue") {
            if let Some(sub) = c.args.get(1).and_then(|a| a.s.as_deref()) {
                let sl = sub.to_lowercase();
                if sl.contains("cryptography")
                    || sl.contains("bios")
                    || sl.contains("machineguid")
                    || sl.contains("productid")
                    || sl.contains("digitalproductid")
                    || sl.contains("hwprofileguid")
                    || sl.contains("computername")
                    || sl.contains("centralprocessor")
                    || sl.contains("baseboard")
                    || sl.contains("disk")
                    || sl.contains("systeminformation")
                    || sl.contains("devicemap\\scsi")
                    || sl.contains("vioscsi")
                    || sl.contains("vioserial")
                {
                    hwid.insert(format!("Registry: {}", sub));
                }
            }
        }

        if fn_l == "readfile" {
            sum.file_reads += 1;
        } else if (fn_l == "createfilew" || fn_l == "createfilea") && c.args.len() >= 5 {
            let access = u64::from_str_radix(
                c.args[1].v.trim_start_matches("0x").trim_start_matches("0X"),
                16,
            )
            .unwrap_or(0);
            if (access & 0x4000_0002) != 0 {
                sum.file_writes += 1;
            }
            if (access & 0x8000_0001) != 0 {
                sum.file_reads += 1;
            }
        } else if fn_l == "deletefilew" || fn_l == "deletefilea" {
            sum.file_deletes += 1;
        }
    }

    if saw_raw_http && !http_mods.iter().any(|m| m.to_lowercase().contains("http")) {
        http_mods.insert("Raw HTTP (buffer/URL)".into());
    }
    if saw_tls_handshake && !net_mods.iter().any(|m| {
        let ml = m.to_lowercase();
        ml.contains("secur") || ml.contains("ssl") || ml.contains("tls")
    }) {
        net_mods.insert("TLS/SChannel".into());
    }
    sum.http_modules = http_mods.into_iter().collect();
    sum.internet_modules = net_mods.into_iter().collect();
    for (k, label) in [
        ("crypt32", "crypt32"),
        ("bcrypt", "bcrypt"),
        ("ncrypt", "ncrypt"),
        ("advapi32", "advapi32"),
    ] {
        if dlls.contains(k) {
            sum.crypto_modules.push(label.into());
        }
    }
    for (k, label) in [
        ("d3d11", "Direct3D 11"),
        ("d3d12", "Direct3D 12"),
        ("d3d9", "Direct3D 9"),
        ("dxgi", "DXGI"),
        ("opengl32", "OpenGL"),
        ("vulkan-1", "Vulkan"),
    ] {
        if dlls.contains(k) {
            sum.graphics_modules.push(label.into());
        }
    }

    sum.hosts = hosts.into_iter().collect();
    sum.endpoints = endpoints.into_iter().collect();
    let mut inj_v: Vec<_> = inj.into_iter().collect();
    inj_v.sort_by(|a, b| b.1.cmp(&a.1));
    sum.injection_calls = inj_v;
    let mut anti_v: Vec<_> = anti.into_iter().collect();
    anti_v.sort_by(|a, b| b.1.cmp(&a.1));
    sum.antidebug_calls = anti_v;
    sum.hwid_methods = hwid.into_iter().collect();

    sum
}
