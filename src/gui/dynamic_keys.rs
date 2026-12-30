use super::*;

#[derive(Clone, Debug, serde::Serialize)]
pub(super) struct DynamicKeyFinding {
    pub algo: String,
    pub category: String,
    pub kind: String,
    pub source: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hex: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum KeyAlgoKind {
    // Asymmetric / signatures / key exchange
    Ed25519,
    X25519,
    Rsa,
    Ecc,
    Dsa,
    Dh,
    // Symmetric ciphers
    Aes,
    ChaCha20,
    Salsa20,
    Des3Des,
    Rc4,
    BlowfishTwofish,
    // Hashing / MAC / KDF
    Sha2,
    Sha1Md5,
    Blake,
    HmacKdf,
    // Encoding / certs / DPAPI / entropy
    PemDer,
    Dpapi,
    HexBase64Keys,
}

impl KeyAlgoKind {
    pub(super) fn all() -> &'static [(KeyAlgoKind, &'static str, &'static str)] {
        &[
            // Asymmetric
            (KeyAlgoKind::Ed25519, "Ed25519", "Asymmetric"),
            (KeyAlgoKind::X25519, "X25519 / Curve25519", "Asymmetric"),
            (KeyAlgoKind::Rsa, "RSA", "Asymmetric"),
            (KeyAlgoKind::Ecc, "ECDSA / ECDH (P-256/384/521)", "Asymmetric"),
            (KeyAlgoKind::Dsa, "DSA", "Asymmetric"),
            (KeyAlgoKind::Dh, "Diffie-Hellman (DH)", "Asymmetric"),
            // Symmetric
            (KeyAlgoKind::Aes, "AES (128/192/256)", "Symmetric"),
            (KeyAlgoKind::ChaCha20, "ChaCha20", "Symmetric"),
            (KeyAlgoKind::Salsa20, "Salsa20", "Symmetric"),
            (KeyAlgoKind::Des3Des, "DES / 3DES", "Symmetric"),
            (KeyAlgoKind::Rc4, "RC4", "Symmetric"),
            (KeyAlgoKind::BlowfishTwofish, "Blowfish / Twofish / Serpent", "Symmetric"),
            // Hash / MAC / KDF
            (KeyAlgoKind::Sha2, "SHA-256 / 384 / 512", "Hash / KDF"),
            (KeyAlgoKind::Sha1Md5, "SHA-1 / MD5", "Hash / KDF"),
            (KeyAlgoKind::Blake, "BLAKE2 / BLAKE3", "Hash / KDF"),
            (KeyAlgoKind::HmacKdf, "HMAC / PBKDF2 / HKDF / scrypt / Argon2", "Hash / KDF"),
            // Misc
            (KeyAlgoKind::PemDer, "PEM / DER / X.509", "Cert / Blob"),
            (KeyAlgoKind::Dpapi, "DPAPI / Vault", "Cert / Blob"),
            (KeyAlgoKind::HexBase64Keys, "Hex / Base64 Key Candidates", "Heuristic"),
        ]
    }

    pub(super) fn index(self) -> usize {
        self as usize
    }
}

pub(super) const KEY_ALGO_COUNT: usize = 19;

fn find_bytes(hay: &[u8], needle: &[u8], max_hits: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if let Some(pos) = hay[i..].windows(needle.len()).position(|w| w == needle) {
            out.push(i + pos);
            i += pos + needle.len();
            if out.len() >= max_hits {
                break;
            }
        } else {
            break;
        }
    }
    out
}

fn hex_slice(bytes: &[u8], max_len: usize) -> String {
    let n = bytes.len().min(max_len);
    let mut s = String::with_capacity(n * 2);
    for b in &bytes[..n] {
        s.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > max_len {
        s.push_str("...");
    }
    s
}

fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn is_hex_key_candidate(s: &str) -> bool {
    let t = s.trim();
    let len = t.len();
    if !matches!(len, 32 | 48 | 64 | 96 | 128) {
        return false;
    }
    if !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    shannon_entropy(t) >= 3.0
}

fn is_b64_key_candidate(s: &str) -> bool {
    let t = s.trim();
    let len = t.len();
    if !matches!(len, 24 | 32 | 43 | 44 | 64 | 88) {
        return false;
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_')
    {
        return false;
    }
    shannon_entropy(t) >= 3.8
}

fn scan_bytes_for_keys(
    data: &[u8],
    label: &str,
    selected: &[bool; KEY_ALGO_COUNT],
    out: &mut Vec<DynamicKeyFinding>,
) {
    let is_on = |k: KeyAlgoKind| selected[k.index()];
    let push_sig = |out: &mut Vec<DynamicKeyFinding>, algo: &str, cat: &str, kind: &str, off: usize, len: usize| {
        let end = (off + len).min(data.len());
        let raw_hex = hex_slice(&data[off..end], len);
        let is_key = kind.contains("Key") || kind.contains("Blob") || kind.contains("Pub") || kind.contains("Priv");
        out.push(DynamicKeyFinding {
            algo: algo.into(),
            category: cat.into(),
            kind: kind.into(),
            source: format!("{} @ 0x{:x}", label, off),
            value: hex_slice(&data[off..end], 48),
            key_hex: if is_key { Some(raw_hex) } else { None },
        });
    };

    if is_on(KeyAlgoKind::Ed25519) {
        // SPKI DER prefix for Ed25519 public key (44 bytes)
        for off in find_bytes(data, &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00], 8) {
            push_sig(out, "Ed25519", "Asymmetric", "Public Key (DER)", off, 44);
        }
        // PKCS#8 DER prefix for Ed25519 private key (48 bytes)
        for off in find_bytes(data, &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20], 8) {
            push_sig(out, "Ed25519", "Asymmetric", "Private Key (DER)", off, 48);
        }
        // Curve25519 field prime (2^255 - 19, little-endian) — catches statically compiled Ed25519/X25519
        for off in find_bytes(data, &[0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 4) {
            push_sig(out, "Ed25519/X25519", "Asymmetric", "Curve25519 Prime (2^255-19)", off, 32);
        }
        // Ed25519 group order L (little-endian prefix)
        for off in find_bytes(data, &[0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14], 4) {
            push_sig(out, "Ed25519", "Asymmetric", "Group Order L Constant", off, 32);
        }
        for off in find_bytes(data, b"ed25519", 4) {
            let end = (off + 32).min(data.len());
            out.push(DynamicKeyFinding {
                algo: "Ed25519".into(),
                category: "Asymmetric".into(),
                kind: "Marker / String".into(),
                source: format!("{} @ 0x{:x}", label, off),
                value: String::from_utf8_lossy(&data[off..end]).replace('\0', "."),
                key_hex: None,
            });
        }
    }

    if is_on(KeyAlgoKind::X25519) {
        for off in find_bytes(data, &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00], 8) {
            push_sig(out, "X25519", "Asymmetric", "Public Key (DER)", off, 44);
        }
        for off in find_bytes(data, b"x25519", 4) {
            let end = (off + 32).min(data.len());
            out.push(DynamicKeyFinding {
                algo: "X25519".into(),
                category: "Asymmetric".into(),
                kind: "Marker / String".into(),
                source: format!("{} @ 0x{:x}", label, off),
                value: String::from_utf8_lossy(&data[off..end]).replace('\0', "."),
                key_hex: None,
            });
        }
    }

    if is_on(KeyAlgoKind::Rsa) {
        for (pat, kind) in [
            (b"RSA1".as_slice(), "BCrypt RSAPUBLICBLOB"),
            (b"RSA2".as_slice(), "BCrypt RSAPRIVATEBLOB"),
            (b"RSA3".as_slice(), "BCrypt RSAFULLPRIVATEBLOB"),
        ] {
            for off in find_bytes(data, pat, 6) {
                push_sig(out, "RSA", "Asymmetric", kind, off, 48);
            }
        }
    }

    if is_on(KeyAlgoKind::Ecc) {
        for (pat, kind) in [
            (b"ECS1".as_slice(), "BCrypt ECDSA P-256 Pub"),
            (b"ECS2".as_slice(), "BCrypt ECDSA P-256 Priv"),
            (b"ECS3".as_slice(), "BCrypt ECDSA P-384 Pub"),
            (b"ECS4".as_slice(), "BCrypt ECDSA P-384 Priv"),
            (b"ECS5".as_slice(), "BCrypt ECDSA P-521 Pub"),
            (b"ECS6".as_slice(), "BCrypt ECDSA P-521 Priv"),
            (b"ECK1".as_slice(), "BCrypt ECDH P-256 Pub"),
            (b"ECK2".as_slice(), "BCrypt ECDH P-256 Priv"),
            (b"ECK3".as_slice(), "BCrypt ECDH P-384 Pub"),
            (b"ECK4".as_slice(), "BCrypt ECDH P-384 Priv"),
        ] {
            for off in find_bytes(data, pat, 6) {
                push_sig(out, "ECDSA/ECDH", "Asymmetric", kind, off, 48);
            }
        }
    }

    if is_on(KeyAlgoKind::Dsa) {
        for (pat, kind) in [(b"DSA1".as_slice(), "DSA Pub Blob"), (b"DSA2".as_slice(), "DSA Priv Blob")] {
            for off in find_bytes(data, pat, 4) {
                push_sig(out, "DSA", "Asymmetric", kind, off, 40);
            }
        }
    }

    if is_on(KeyAlgoKind::Dh) {
        for (pat, kind) in [(b"DHB1".as_slice(), "DH Pub Blob"), (b"DHB2".as_slice(), "DH Priv Blob")] {
            for off in find_bytes(data, pat, 4) {
                push_sig(out, "DH", "Asymmetric", kind, off, 40);
            }
        }
    }

    if is_on(KeyAlgoKind::Aes) {
        // AES forward S-box prefix
        for off in find_bytes(data, &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b], 4) {
            push_sig(out, "AES", "Symmetric", "AES S-Box Table", off, 32);
        }
        // AES inverse S-box prefix
        for off in find_bytes(data, &[0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e], 4) {
            push_sig(out, "AES", "Symmetric", "AES Inv S-Box Table", off, 32);
        }
        // AES Te0 T-table prefix (OpenSSL / mbedTLS / BoringSSL / Go)
        for off in find_bytes(data, &[0xc6, 0x63, 0x63, 0xa5, 0xf8, 0x7c, 0x7c, 0x84], 4) {
            push_sig(out, "AES", "Symmetric", "AES T-Table Te0 (BE)", off, 32);
        }
        for off in find_bytes(data, &[0xa5, 0x63, 0x63, 0xc6, 0x84, 0x7c, 0x7c, 0xf8], 4) {
            push_sig(out, "AES", "Symmetric", "AES T-Table Te0 (LE)", off, 32);
        }
    }

    if is_on(KeyAlgoKind::ChaCha20) {
        for off in find_bytes(data, b"expand 32-byte k", 16) {
            // If this is a live 64-byte ChaCha20 state matrix, +0x10..+0x2f is the 32-byte key
            // and +0x34..+0x3f is the 12-byte nonce.
            if off + 64 <= data.len() {
                let key_bytes = &data[off + 16..off + 48];
                let ctr_bytes = &data[off + 48..off + 52];
                let nonce_bytes = &data[off + 52..off + 64];
                let nonzero = key_bytes.iter().filter(|&&b| b != 0).count();
                if nonzero >= 16 {
                    let key_hex = hex_slice(key_bytes, 32);
                    let nonce_hex = hex_slice(nonce_bytes, 12);
                    let ctr_hex = hex_slice(ctr_bytes, 4);
                    out.push(DynamicKeyFinding {
                        algo: "ChaCha20 Key (State)".into(),
                        category: "Dynamic Key".into(),
                        kind: "Extracted 32B Key + Nonce".into(),
                        source: format!("{} @ 0x{:x}", label, off),
                        value: format!("key={} ctr={} nonce={}", key_hex, ctr_hex, nonce_hex),
                        key_hex: Some(key_hex),
                    });
                    continue;
                }
            }
            push_sig(out, "ChaCha20/Salsa20", "Symmetric", "Magic Constant (32-byte key)", off, 16);
        }
    }

    if is_on(KeyAlgoKind::Salsa20) {
        for off in find_bytes(data, b"expand 16-byte k", 6) {
            push_sig(out, "Salsa20", "Symmetric", "Magic Constant (16-byte key)", off, 16);
        }
    }

    if is_on(KeyAlgoKind::Sha2) {
        // SHA-256 initial vector (LE and BE)
        for off in find_bytes(data, &[0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb], 4) {
            push_sig(out, "SHA-256", "Hash / KDF", "IV Constant (LE)", off, 32);
        }
        for off in find_bytes(data, &[0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85], 4) {
            push_sig(out, "SHA-256", "Hash / KDF", "IV Constant (BE)", off, 32);
        }
        // SHA-256 round constants K[0..3] (LE and BE)
        for off in find_bytes(data, &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9], 4) {
            push_sig(out, "SHA-256", "Hash / KDF", "Round Constants K (LE)", off, 32);
        }
        for off in find_bytes(data, &[0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5], 4) {
            push_sig(out, "SHA-256", "Hash / KDF", "Round Constants K (BE)", off, 32);
        }
        // SHA-512 IV (BE)
        for off in find_bytes(data, &[0x6a, 0x09, 0xe6, 0x67, 0xf3, 0xbc, 0xc9, 0x08], 4) {
            push_sig(out, "SHA-512/BLAKE", "Hash / KDF", "IV Constant (BE)", off, 32);
        }
    }

    if is_on(KeyAlgoKind::Sha1Md5) {
        // MD5 / SHA-1 IV (LE)
        for off in find_bytes(data, &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98], 4) {
            push_sig(out, "MD5 / SHA-1", "Hash / KDF", "IV Constant (LE)", off, 20);
        }
        for off in find_bytes(data, &[0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89, 0x98, 0xba, 0xdc, 0xfe], 4) {
            push_sig(out, "MD5 / SHA-1", "Hash / KDF", "IV Constant (BE)", off, 20);
        }
    }

    if is_on(KeyAlgoKind::Blake) {
        for off in find_bytes(data, &[0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a], 4) {
            push_sig(out, "BLAKE2/BLAKE3", "Hash / KDF", "IV Constant (LE)", off, 32);
        }
    }

    if is_on(KeyAlgoKind::PemDer) {
        for (pat, algo) in [
            (b"-----BEGIN PRIVATE KEY-----".as_slice(), "PEM PKCS#8 Private Key"),
            (b"-----BEGIN PUBLIC KEY-----".as_slice(), "PEM SPKI Public Key"),
            (b"-----BEGIN RSA PRIVATE KEY-----".as_slice(), "PEM RSA Private Key"),
            (b"-----BEGIN RSA PUBLIC KEY-----".as_slice(), "PEM RSA Public Key"),
            (b"-----BEGIN EC PRIVATE KEY-----".as_slice(), "PEM EC Private Key"),
            (b"-----BEGIN CERTIFICATE-----".as_slice(), "PEM X.509 Certificate"),
        ] {
            for off in find_bytes(data, pat, 6) {
                let end = (off + 96).min(data.len());
                out.push(DynamicKeyFinding {
                    algo: algo.into(),
                    category: "Cert / Blob".into(),
                    kind: "PEM Block".into(),
                    source: format!("{} @ 0x{:x}", label, off),
                    value: String::from_utf8_lossy(&data[off..end])
                        .replace('\r', "")
                        .replace('\n', " "),
                    key_hex: None,
                });
            }
        }
    }

    if is_on(KeyAlgoKind::BlowfishTwofish) {
        for (pat, name) in [
            (b"blowfish".as_slice(), "Blowfish"),
            (b"twofish".as_slice(), "Twofish"),
            (b"serpent".as_slice(), "Serpent"),
        ] {
            for off in find_bytes(data, pat, 2) {
                let end = (off + 24).min(data.len());
                out.push(DynamicKeyFinding {
                    algo: name.into(),
                    category: "Symmetric".into(),
                    kind: "Marker / String".into(),
                    source: format!("{} @ 0x{:x}", label, off),
                    value: String::from_utf8_lossy(&data[off..end]).replace('\0', "."),
                    key_hex: None,
                });
            }
        }
    }
}

fn scan_live_process_memory(
    exe_path: &str,
    selected: &[bool; KEY_ALGO_COUNT],
    out: &mut Vec<DynamicKeyFinding>,
    progress: &std::sync::atomic::AtomicU32,
    stage: &std::sync::Mutex<String>,
    base_pct: u32,
    span_pct: u32,
) -> usize {
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::Ordering;

    let target_name = PathBuf::from(exe_path.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if target_name.is_empty() {
        return 0;
    }

    // Find running Wine PIDs matching the target executable name
    let mut pids = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let cmdline_path = entry.path().join("cmdline");
            if let Ok(raw) = std::fs::read(&cmdline_path) {
                let s = String::from_utf8_lossy(&raw).to_lowercase();
                if s.contains(&target_name) && !s.contains("bwrap") && !s.contains("konsole") && !s.contains("cmon") {
                    pids.push(fname);
                }
            }
        }
    }

    let mut scanned_bytes = 0usize;
    let max_total = 128 * 1024 * 1024usize;
    let max_region = 16 * 1024 * 1024usize;

    for pid in pids {
        if scanned_bytes >= max_total {
            break;
        }
        let maps_path = format!("/proc/{}/maps", pid);
        let mem_path = format!("/proc/{}/mem", pid);
        let Ok(maps) = std::fs::read_to_string(&maps_path) else {
            continue;
        };
        let Ok(mut mem) = std::fs::File::open(&mem_path) else {
            continue;
        };

        for line in maps.lines() {
            if scanned_bytes >= max_total {
                break;
            }
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            if !perms.starts_with('r') {
                continue;
            }
            let _off = parts.next();
            let _dev = parts.next();
            let _inode = parts.next();
            let pathname = parts.next().unwrap_or("");
            // Skip Linux system libs, GPU mappings, Wine/Proton DLLs so we focus on target's unpacked memory
            if pathname.starts_with("/usr/")
                || pathname.starts_with("/lib")
                || pathname.starts_with("/dev/")
                || pathname.starts_with("[v")
                || pathname.contains("/lib/wine/")
                || pathname.contains("/proton/")
                || pathname.ends_with(".so")
                || pathname.contains(".so.")
            {
                continue;
            }
            let Some((start_s, end_s)) = range.split_once('-') else { continue };
            let Ok(start) = u64::from_str_radix(start_s, 16) else { continue };
            let Ok(end) = u64::from_str_radix(end_s, 16) else { continue };
            if end <= start {
                continue;
            }
            let len = ((end - start) as usize).min(max_region).min(max_total - scanned_bytes);
            if len < 64 {
                continue;
            }
            let mut buf = vec![0u8; len];
            if mem.seek(SeekFrom::Start(start)).is_ok() && mem.read_exact(&mut buf).is_ok() {
                let tag = format!("live pid={} 0x{:x}", pid, start);
                scan_bytes_for_keys(&buf, &tag, selected, out);
                scanned_bytes += len;
                let frac = (scanned_bytes as f32 / max_total as f32).min(1.0);
                let pct = base_pct + (frac * span_pct as f32) as u32;
                progress.store(pct.min(99), Ordering::Relaxed);
                if let Ok(mut s) = stage.lock() {
                    *s = format!(
                        "Live memory pid={} · {:.1} MB scanned · {} found",
                        pid,
                        scanned_bytes as f64 / (1024.0 * 1024.0),
                        out.len()
                    );
                }
            }
        }
    }
    scanned_bytes
}

fn run_dynamic_key_scan(
    calls: Vec<Arc<PairedCall>>,
    exe_path: String,
    trace_path: String,
    selected: [bool; KEY_ALGO_COUNT],
    scan_trace: bool,
    scan_exe: bool,
    scan_mem: bool,
    scan_live_mem: bool,
    progress: Arc<std::sync::atomic::AtomicU32>,
    stage: Arc<std::sync::Mutex<String>>,
) -> Vec<DynamicKeyFinding> {
    use std::sync::atomic::Ordering;
    let set_stage = |pct: u32, msg: String| {
        progress.store(pct.min(100), Ordering::Relaxed);
        if let Ok(mut s) = stage.lock() {
            *s = msg;
        }
    };

    let mut out = Vec::new();
    let is_on = |k: KeyAlgoKind| selected[k.index()];

    // 1. Scan API trace calls, string args, and buffers
    if scan_trace {
        set_stage(5, format!("Scanning API trace ({} calls)...", calls.len()));
    for c in &calls {
        let fn_l = c.func.to_lowercase();
        let dll_l = c.dll.to_lowercase();
        let is_crypto_api = matches!(
            dll_l.as_str(),
            "bcrypt" | "ncrypt" | "crypt32" | "rsaenh" | "dssenh" | "cryptsp" | "secur32"
        ) || fn_l.contains("crypt")
            || fn_l.contains("bcrypt")
            || fn_l.contains("ncrypt");

        let src = format!("trace #{} {}.{}", c.id, c.dll, c.func);

        if is_on(KeyAlgoKind::Dpapi)
            && (fn_l == "cryptprotectdata" || fn_l == "cryptunprotectdata")
        {
            out.push(DynamicKeyFinding {
                algo: "DPAPI".into(),
                category: "Cert / Blob".into(),
                kind: "API Call".into(),
                source: src.clone(),
                value: c.format_args(),
                key_hex: None,
            });
        }

        if is_crypto_api {
            let joined_args = c.format_args().to_lowercase();
            // Skip noisy CryptAcquireContext provider-name strings so they don't look like keys
            let is_acquire_ctx = fn_l.starts_with("cryptacquirecontext");
            let mut check = |k: KeyAlgoKind, algo: &str, cat: &str, pats: &[&str]| {
                if !is_acquire_ctx && is_on(k) && pats.iter().any(|p| joined_args.contains(p) || fn_l.contains(p)) {
                    out.push(DynamicKeyFinding {
                        algo: algo.into(),
                        category: cat.into(),
                        kind: "API Call".into(),
                        source: src.clone(),
                        value: c.format_args(),
                        key_hex: None,
                    });
                }
            };
            check(KeyAlgoKind::Aes, "AES", "Symmetric", &["aes", "0x660e", "0x660f", "0x6610"]);
            check(KeyAlgoKind::ChaCha20, "ChaCha20", "Symmetric", &["chacha"]);
            check(KeyAlgoKind::Salsa20, "Salsa20", "Symmetric", &["salsa"]);
            check(KeyAlgoKind::Des3Des, "DES / 3DES", "Symmetric", &["3des", "tripledes", "0x6603", "0x6601"]);
            check(KeyAlgoKind::Rc4, "RC4", "Symmetric", &["rc4", "0x6801"]);
            check(KeyAlgoKind::Rsa, "RSA", "Asymmetric", &["rsa", "0xa400", "0x2400"]);
            check(KeyAlgoKind::Ecc, "ECDSA / ECDH", "Asymmetric", &["ecdsa", "ecdh", "p256", "p384", "p521"]);
            check(KeyAlgoKind::Ed25519, "Ed25519", "Asymmetric", &["ed25519"]);
            check(KeyAlgoKind::X25519, "X25519", "Asymmetric", &["x25519", "curve25519"]);
            check(KeyAlgoKind::Dsa, "DSA", "Asymmetric", &["dsa", "0x2200"]);
            check(KeyAlgoKind::Dh, "DH", "Asymmetric", &["\"dh\"", "0xaa01", "0xaa02"]);
            check(KeyAlgoKind::Sha2, "SHA-256/384/512", "Hash / KDF", &["sha256", "sha384", "sha512", "0x800c", "0x800d", "0x800e"]);
            check(KeyAlgoKind::Sha1Md5, "SHA-1 / MD5", "Hash / KDF", &["sha1", "md5", "0x8003", "0x8004"]);
            check(KeyAlgoKind::Blake, "BLAKE2/BLAKE3", "Hash / KDF", &["blake"]);
            check(KeyAlgoKind::HmacKdf, "HMAC / KDF", "Hash / KDF", &["hmac", "pbkdf", "hkdf", "scrypt", "argon2", "derivekey"]);

            // Capture key blobs from buf_in / buf_out on key import/generate calls
            if fn_l.contains("importkey") || fn_l.contains("generatesymmetrickey") || fn_l.contains("derivekey") {
                for (dir, bopt) in [("in", &c.buf_in), ("out", &c.buf_out)] {
                    if let Some(hex) = bopt {
                        if hex.len() >= 16 {
                            let preview = if hex.len() > 128 { format!("{}...", &hex[..128]) } else { hex.clone() };
                            out.push(DynamicKeyFinding {
                                algo: "Key Blob".into(),
                                category: "Dynamic Key".into(),
                                kind: format!("Buffer ({})", dir),
                                source: src.clone(),
                                value: format!("{} bytes: {}", hex.len() / 2, preview),
                                key_hex: Some(hex.clone()),
                            });
                        }
                    }
                }
            }
        }

        if is_on(KeyAlgoKind::HexBase64Keys) {
            for a in &c.args {
                if let Some(ref s) = a.s {
                    if is_hex_key_candidate(s) {
                        let clean = s.trim().to_string();
                        out.push(DynamicKeyFinding {
                            algo: format!("Hex Key ({}B)", clean.len() / 2),
                            category: "Heuristic".into(),
                            kind: "String Arg".into(),
                            source: src.clone(),
                            value: clean.clone(),
                            key_hex: Some(clean),
                        });
                    } else if is_b64_key_candidate(s) && (is_crypto_api || dll_l == "winhttp" || dll_l == "wininet") {
                        out.push(DynamicKeyFinding {
                            algo: "Base64 Key".into(),
                            category: "Heuristic".into(),
                            kind: "String Arg".into(),
                            source: src.clone(),
                            value: s.trim().to_string(),
                            key_hex: None,
                        });
                    }
                }
            }
        }
    }
    }

    // 2. Scan target .exe file bytes (capped at 64 MB)
    if scan_exe && !exe_path.trim().is_empty() {
        set_stage(25, format!("Scanning target .exe ({} found)...", out.len()));
        let p = PathBuf::from(exe_path.trim());
        if p.is_file() {
            if let Ok(meta) = p.metadata() {
                if meta.len() <= 64 * 1024 * 1024 {
                    if let Ok(bytes) = std::fs::read(&p) {
                        let name = p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "exe".into());
                        scan_bytes_for_keys(&bytes, &name, &selected, &mut out);
                    }
                }
            }
        }
    }

    // 3. Scan [MEMDUMP] snapshots from the current trace run
    if scan_mem {
        set_stage(50, format!("Scanning [MEMDUMP] snapshots ({} found)...", out.len()));
    if let Some(parent) = PathBuf::from(trace_path.trim()).parent() {
        let snap_dir = parent.join("snapshots");
        if let Ok(entries) = std::fs::read_dir(&snap_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().to_string();
                if !fname.contains("_mem_") {
                    continue;
                }
                if let Ok(meta) = p.metadata() {
                    if meta.is_file() && meta.len() <= 32 * 1024 * 1024 {
                        if let Ok(bytes) = std::fs::read(&p) {
                            scan_bytes_for_keys(&bytes, &format!("memdump {}", fname), &selected, &mut out);
                        }
                    }
                }
            }
        }
    }
    }

    // 4. Scan live unpacked process memory (/proc/<pid>/mem) while target is running
    if scan_live_mem && !exe_path.trim().is_empty() {
        set_stage(70, format!("Scanning live process memory ({} found)...", out.len()));
        let _ = scan_live_process_memory(&exe_path, &selected, &mut out, &progress, &stage, 70, 28);
    }

    set_stage(99, format!("Sorting & deduplicating {} findings...", out.len()));

    // Deduplicate identical (algo, source, value) tuples, sort real keys first, and cap list
    let mut seen = HashSet::new();
    out.retain(|f| seen.insert((f.algo.clone(), f.source.clone(), f.value.clone())));
    out.sort_by_key(|f| {
        if f.key_hex.is_some() {
            0u8
        } else if f.kind == "PEM Block" {
            1u8
        } else if f.kind.contains("IV") || f.kind.contains("S-Box") || f.kind.contains("Magic") {
            2u8
        } else {
            3u8
        }
    });
    out.truncate(1000);
    set_stage(100, format!("Done ({} findings)", out.len()));
    out
}

impl CMonApp {
    pub(super) fn render_dynamic_keys_tab(&mut self, ui: &mut egui::Ui) {
        // Poll background scan job if running
        if let Some(Ok(findings)) = finished_job(&mut self.dk_job) {
            self.dk_status = format!("Scan complete: {} findings", findings.len());
            self.dk_findings = findings;
        }

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Dynamic Keys Scanner")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();
            let scanning = self.dk_job.is_some();
            let any_selected = self.dk_selected.iter().any(|&b| b);
            let any_source = self.dk_scan_trace || self.dk_scan_exe || self.dk_scan_mem || self.dk_scan_live_mem;
            let scan_btn = egui::Button::new(
                RichText::new(if scanning { "Scanning..." } else { "🔍 Scan" })
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(if scanning || !any_selected || !any_source {
                Color32::from_rgb(70, 74, 82)
            } else {
                Color32::from_rgb(38, 128, 72)
            });
            if ui.add_enabled(!scanning && any_selected && any_source, scan_btn).clicked() {
                let calls = self.calls.clone();
                let exe = self.exe_path.clone();
                let trace = self.trace_path.clone();
                let sel = self.dk_selected;
                let st = self.dk_scan_trace;
                let se = self.dk_scan_exe;
                let sm = self.dk_scan_mem;
                let sl = self.dk_scan_live_mem;
                let mut srcs = Vec::new();
                if st { srcs.push("trace"); }
                if se { srcs.push("exe"); }
                if sm { srcs.push("memdumps"); }
                if sl { srcs.push("live-mem"); }
                self.dk_status = format!("Scanning {}...", srcs.join(" + "));
                let prog = Arc::new(std::sync::atomic::AtomicU32::new(0));
                let stg = Arc::new(std::sync::Mutex::new("Starting scan...".to_string()));
                self.dk_progress = prog.clone();
                self.dk_stage = stg.clone();
                self.dk_job = Some(thread::spawn(move || {
                    run_dynamic_key_scan(calls, exe, trace, sel, st, se, sm, sl, prog, stg)
                }));
            }
            if ui.small_button("Select All").clicked() {
                self.dk_selected = [true; KEY_ALGO_COUNT];
            }
            if ui.small_button("Clear").clicked() {
                self.dk_selected = [false; KEY_ALGO_COUNT];
            }
            if ui
                .button("Dump Target")
                .on_hover_text("Dump the running target .exe/.dll from /proc/<pid>/mem with section & IAT fixes")
                .clicked()
            {
                let snap_dir = PathBuf::from(self.trace_path.trim())
                    .parent()
                    .map(|p| p.join("snapshots"))
                    .unwrap_or_else(|| crate::runner::cmon_cache_dir().join("snapshots"));
                match crate::runner::dump_live_target_image(
                    &self.exe_path,
                    &snap_dir,
                    self.clean_mem_dll,
                ) {
                    Ok((_path, report)) => {
                        self.dk_status = "Target image dumped!".into();
                        self.log_console(format!("[memdump] {}", report));
                        self.refresh_dropped_files();
                    }
                    Err(e) => {
                        self.dk_status = format!("Dump failed: {}", e);
                        self.log_console(format!("[memdump] Error: {}", e));
                    }
                }
            }
            if !self.dk_findings.is_empty() {
                if ui.small_button("Copy All").clicked() {
                    let txt = self
                        .dk_findings
                        .iter()
                        .map(|f| format!("[{}] {} | {} | {}", f.algo, f.kind, f.source, f.value))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.ctx().copy_text(txt);
                }
                if ui.small_button("Export JSON").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("dynamic_keys.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        if let Ok(json) = serde_json::to_string_pretty(&self.dk_findings) {
                            let _ = std::fs::write(&path, json);
                            self.log_console(format!("[keys] Exported {} findings to {}", self.dk_findings.len(), path.display()));
                        }
                    }
                }
            }
            ui.label(RichText::new(&self.dk_status).small().monospace().color(COL_DIM));
        });

        if self.dk_job.is_some() {
            let pct = self.dk_progress.load(std::sync::atomic::Ordering::Relaxed) as f32 / 100.0;
            let stage_txt = self
                .dk_stage
                .lock()
                .map(|s| s.clone())
                .unwrap_or_else(|_| "Scanning...".into());
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(pct)
                    .show_percentage()
                    .animate(true)
                    .text(stage_txt),
            );
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Scan source:").small().strong().color(COL_CALLER));
            ui.checkbox(&mut self.dk_scan_trace, "API Trace");
            ui.checkbox(&mut self.dk_scan_exe, "Target .exe");
            ui.checkbox(&mut self.dk_scan_mem, "Memory Dumps ([MEMDUMP])");
            ui.checkbox(&mut self.dk_scan_live_mem, "Live Process Memory")
                .on_hover_text("Reads unpacked pages directly from /proc/<pid>/mem while the target is running");
        });
        ui.add_space(2.0);
        ui.group(|ui| {
            ui.label(
                RichText::new("Select encryption / hashing / key types to scan (pick one or multiple):")
                    .small()
                    .color(COL_DIM),
            );
            ui.horizontal_wrapped(|ui| {
                for &(kind, label, _cat) in KeyAlgoKind::all() {
                    ui.checkbox(
                        &mut self.dk_selected[kind.index()],
                        RichText::new(label).small(),
                    );
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label("Filter results:");
            ui.add(
                TextEdit::singleline(&mut self.dk_search)
                    .hint_text("ed25519, aes, sha256, memdump...")
                    .desired_width(260.0),
            );
            if !self.dk_search.is_empty() && ui.small_button("×").clicked() {
                self.dk_search.clear();
            }
        });
        ui.separator();

        let q = self.dk_search.trim().to_lowercase();
        let mut copy_val: Option<String> = None;
        let mut send_to_lab: Option<DynamicKeyFinding> = None;
        ScrollArea::vertical()
            .id_salt("dynamic_keys_results")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.dk_findings.is_empty() {
                    ui.label(
                        RichText::new("Pick one or more algorithms above and click Scan.")
                            .color(COL_DIM),
                    );
                    return;
                }
                for f in &self.dk_findings {
                    if !q.is_empty()
                        && !f.algo.to_lowercase().contains(&q)
                        && !f.category.to_lowercase().contains(&q)
                        && !f.kind.to_lowercase().contains(&q)
                        && !f.source.to_lowercase().contains(&q)
                        && !f.value.to_lowercase().contains(&q)
                    {
                        continue;
                    }
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&f.algo).monospace().strong().color(COL_API));
                            ui.label(RichText::new(format!("[{} · {}]", f.category, f.kind)).small().color(COL_DIM));
                            ui.separator();
                            ui.label(RichText::new(&f.source).monospace().small().color(COL_CALLER));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Copy").clicked() {
                                    copy_val = Some(f.value.clone());
                                }
                                if ui.small_button("→ Key Lab").clicked() {
                                    send_to_lab = Some(f.clone());
                                }
                            });
                        });
                        ui.label(RichText::new(&f.value).monospace().small().color(COL_RET));
                    });
                }
            });
        if let Some(v) = copy_val {
            ui.ctx().copy_text(v);
        }
        if let Some(finding) = send_to_lab {
            self.load_finding_into_key_lab(&finding);
        }
        if self.dk_job.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(60));
        }
    }
}
