use std::collections::HashMap;
use std::sync::OnceLock;

/// Official Microsoft Windows SDK (win32metadata / win32json) parameter descriptor.
pub struct ArgDesc {
    pub name: String,
    pub typ: String,
    pub dir: String,
}

static DB: OnceLock<HashMap<String, Vec<ArgDesc>>> = OnceLock::new();

fn load_db() -> HashMap<String, Vec<ArgDesc>> {
    let raw = include_str!("../assets/win32_sigs.json");
    let parsed: HashMap<String, Vec<[String; 3]>> =
        serde_json::from_str(raw).unwrap_or_default();
    parsed
        .into_iter()
        .map(|(k, v)| {
            let args = v
                .into_iter()
                .map(|[name, typ, dir]| ArgDesc { name, typ, dir })
                .collect();
            (k, args)
        })
        .collect()
}

pub fn lookup_args(func_name: &str) -> Option<&'static [ArgDesc]> {
    let db = DB.get_or_init(load_db);
    db.get(func_name).map(|v| v.as_slice())
}

pub fn gle_name(code: u32) -> Option<&'static str> {
    match code {
        0 => Some("ERROR_SUCCESS"),
        1 => Some("ERROR_INVALID_FUNCTION"),
        2 => Some("ERROR_FILE_NOT_FOUND"),
        3 => Some("ERROR_PATH_NOT_FOUND"),
        5 => Some("ERROR_ACCESS_DENIED"),
        6 => Some("ERROR_INVALID_HANDLE"),
        8 => Some("ERROR_NOT_ENOUGH_MEMORY"),
        14 => Some("ERROR_OUTOFMEMORY"),
        18 => Some("ERROR_NO_MORE_FILES"),
        32 => Some("ERROR_SHARING_VIOLATION"),
        50 => Some("ERROR_NOT_SUPPORTED"),
        87 => Some("ERROR_INVALID_PARAMETER"),
        111 => Some("ERROR_BUFFER_OVERFLOW"),
        122 => Some("ERROR_INSUFFICIENT_BUFFER"),
        123 => Some("ERROR_INVALID_NAME"),
        126 => Some("ERROR_MOD_NOT_FOUND"),
        127 => Some("ERROR_PROC_NOT_FOUND"),
        183 => Some("ERROR_ALREADY_EXISTS"),
        203 => Some("ERROR_ENVVAR_NOT_FOUND"),
        234 => Some("ERROR_MORE_DATA"),
        258 => Some("WAIT_TIMEOUT"),
        259 => Some("ERROR_NO_MORE_ITEMS"),
        995 => Some("ERROR_OPERATION_ABORTED"),
        997 => Some("ERROR_IO_PENDING"),
        1008 => Some("ERROR_NO_TOKEN"),
        1168 => Some("ERROR_NOT_FOUND"),
        1400 => Some("ERROR_INVALID_WINDOW_HANDLE"),
        1407 => Some("ERROR_CANNOT_FIND_WND_CLASS"),
        // Winsock
        10013 => Some("WSAEACCES"),
        10022 => Some("WSAEINVAL"),
        10035 => Some("WSAEWOULDBLOCK"),
        10036 => Some("WSAEINPROGRESS"),
        10038 => Some("WSAENOTSOCK"),
        10048 => Some("WSAEADDRINUSE"),
        10051 => Some("WSAENETUNREACH"),
        10053 => Some("WSAECONNABORTED"),
        10054 => Some("WSAECONNRESET"),
        10056 => Some("WSAEISCONN"),
        10057 => Some("WSAENOTCONN"),
        10060 => Some("WSAETIMEDOUT"),
        10061 => Some("WSAECONNREFUSED"),
        10065 => Some("WSAEHOSTUNREACH"),
        11001 => Some("WSAHOST_NOT_FOUND"),
        // WinHTTP / WinINet
        12002 => Some("ERROR_WINHTTP_TIMEOUT"),
        12004 => Some("ERROR_WINHTTP_INTERNAL_ERROR"),
        12005 => Some("ERROR_WINHTTP_INVALID_URL"),
        12007 => Some("ERROR_WINHTTP_NAME_NOT_RESOLVED"),
        12017 => Some("ERROR_WINHTTP_OPERATION_CANCELLED"),
        12018 => Some("ERROR_WINHTTP_INCORRECT_HANDLE_TYPE"),
        12029 => Some("ERROR_WINHTTP_CANNOT_CONNECT"),
        12030 => Some("ERROR_WINHTTP_CONNECTION_ERROR"),
        12037 => Some("ERROR_WINHTTP_SECURE_CERT_DATE_INVALID"),
        12038 => Some("ERROR_WINHTTP_SECURE_CERT_CN_INVALID"),
        12045 => Some("ERROR_WINHTTP_SECURE_INVALID_CA"),
        12057 => Some("ERROR_WINHTTP_SECURE_CERT_REV_FAILED"),
        12150 => Some("ERROR_WINHTTP_HEADER_NOT_FOUND"),
        12157 => Some("ERROR_WINHTTP_SECURE_CHANNEL_ERROR"),
        12169 => Some("ERROR_WINHTTP_SECURE_INVALID_CERT"),
        12170 => Some("ERROR_WINHTTP_SECURE_CERT_REVOKED"),
        12175 => Some("ERROR_WINHTTP_SECURE_FAILURE"),
        12179 => Some("ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE"),
        _ => None,
    }
}

/// Human-friendly hint for a raw Win32 return value.
pub fn format_ret_hint(func_name: &str, ret_hex: &str) -> String {
    let raw = ret_hex.trim_start_matches("0x").trim_start_matches("0X");
    let Ok(val) = u64::from_str_radix(raw, 16) else {
        return String::new();
    };
    if val == u64::MAX {
        return "INVALID_HANDLE_VALUE / -1".into();
    }
    let fn_l = func_name.to_lowercase();
    // STATUS / HRESULT / SECURITY_STATUS / socket-style functions where 0 = OK
    if fn_l.starts_with("nt")
        || fn_l.starts_with("rtl")
        || fn_l.starts_with("reg")
        || fn_l.starts_with("wsa")
        || fn_l == "connect"
        || fn_l == "bind"
        || fn_l == "listen"
        || fn_l == "closesocket"
        || fn_l == "setsockopt"
        || fn_l == "getsockopt"
        || fn_l == "ioctlsocket"
        || fn_l == "getaddrinfo"
        || fn_l.starts_with("acquirecredentials")
        || fn_l.starts_with("initializesecurity")
    {
        return match val {
            0 => "OK / SUCCESS".into(),
            0x90312 => "SEC_I_CONTINUE_NEEDED".into(),
            0x80090318 => "SEC_E_INCOMPLETE_MESSAGE".into(),
            0x80090308 => "SEC_E_INVALID_TOKEN".into(),
            0x80090322 => "SEC_E_WRONG_PRINCIPAL".into(),
            0x80090325 => "SEC_E_UNTRUSTED_ROOT".into(),
            0x80004005 => "E_FAIL".into(),
            0x80070005 => "E_ACCESSDENIED".into(),
            _ => gle_name(val as u32).map(|s| s.into()).unwrap_or_default(),
        };
    }
    // Common handle/pointer-returning APIs
    if fn_l.starts_with("create")
        || fn_l.starts_with("open")
        || fn_l.starts_with("loadlibrary")
        || fn_l.starts_with("getprocaddress")
        || fn_l.starts_with("getmodulehandle")
        || fn_l.starts_with("virtualalloc")
        || fn_l == "winhttpopen"
        || fn_l == "winhttpconnect"
        || fn_l == "winhttpopenrequest"
        || fn_l == "internetopenw"
        || fn_l == "internetopena"
    {
        return if val == 0 { "NULL (failed)".into() } else { "HANDLE / PTR".into() };
    }
    match val {
        0 => "FALSE / 0 / NULL".into(),
        1 => "TRUE / 1".into(),
        _ => String::new(),
    }
}
