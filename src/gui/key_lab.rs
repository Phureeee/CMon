use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LabMode {
    Hash,
    Hmac,
    Encrypt,
    Decrypt,
    Xor,
    KeyInspect,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum InputFmt {
    Text,
    Hex,
    Base64,
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 2 != 0 {
        return Err("Hex input must have an even number of characters".into());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let b = cleaned.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let pair = std::str::from_utf8(&b[i..i + 2]).map_err(|_| "Invalid hex")?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| format!("Invalid hex byte: {}", pair))?;
        out.push(val);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn decode_b64(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let filtered: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(filtered.len() * 3 / 4);
    for chunk in filtered.chunks(4) {
        if chunk.len() < 2 {
            return Err("Invalid Base64 length".into());
        }
        let a = val(chunk[0]).ok_or("Invalid Base64 char")?;
        let b = val(chunk[1]).ok_or("Invalid Base64 char")?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() > 2 && chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or("Invalid Base64 char")?;
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if chunk.len() > 3 && chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or("Invalid Base64 char")?;
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    Ok(out)
}

fn parse_input(s: &str, fmt: InputFmt) -> Result<Vec<u8>, String> {
    match fmt {
        InputFmt::Text => Ok(s.as_bytes().to_vec()),
        InputFmt::Hex => decode_hex(s),
        InputFmt::Base64 => decode_b64(s),
    }
}

fn run_openssl(args: &[String], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|e| format!("Failed to write stdin to openssl: {}", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("openssl wait error: {}", e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("openssl exited with {}", out.status)
        } else {
            err
        });
    }
    Ok(out.stdout)
}

const HASH_ALGOS: &[(&str, &str)] = &[
    ("SHA-256", "-sha256"),
    ("SHA-384", "-sha384"),
    ("SHA-512", "-sha512"),
    ("SHA-1", "-sha1"),
    ("MD5", "-md5"),
    ("BLAKE2b-512", "-blake2b512"),
    ("BLAKE2s-256", "-blake2s256"),
    ("SHA3-256", "-sha3-256"),
    ("SHA3-512", "-sha3-512"),
    ("RIPEMD-160", "-ripemd160"),
];

const CIPHER_ALGOS: &[(&str, &str, bool, bool)] = &[
    // (label, openssl cipher flag, needs IV, needs legacy provider)
    ("AES-256-CBC", "-aes-256-cbc", true, false),
    ("AES-192-CBC", "-aes-192-cbc", true, false),
    ("AES-128-CBC", "-aes-128-cbc", true, false),
    ("AES-256-ECB", "-aes-256-ecb", false, false),
    ("AES-192-ECB", "-aes-192-ecb", false, false),
    ("AES-128-ECB", "-aes-128-ecb", false, false),
    ("AES-256-CTR", "-aes-256-ctr", true, false),
    ("AES-192-CTR", "-aes-192-ctr", true, false),
    ("AES-128-CTR", "-aes-128-ctr", true, false),
    ("AES-256-OFB", "-aes-256-ofb", true, false),
    ("AES-128-OFB", "-aes-128-ofb", true, false),
    ("AES-256-CFB", "-aes-256-cfb", true, false),
    ("AES-128-CFB", "-aes-128-cfb", true, false),
    ("ChaCha20", "-chacha20", true, false),
    ("DES-EDE3-CBC (3DES)", "-des-ede3-cbc", true, false),
    ("DES-CBC", "-des-cbc", true, true),
    ("DES-ECB", "-des-ecb", false, true),
    ("RC4", "-rc4", false, true),
    ("Blowfish (BF-CBC)", "-bf-cbc", true, true),
    ("Blowfish (BF-ECB)", "-bf-ecb", false, true),
];

impl CMonApp {
    pub(super) fn load_finding_into_key_lab(&mut self, f: &super::dynamic_keys::DynamicKeyFinding) {
        self.lab_error.clear();
        self.lab_match = None;
        self.lab_out_hex.clear();
        self.lab_out_b64.clear();
        self.lab_out_text.clear();

        let algo_l = f.algo.to_lowercase();
        let val = f.value.trim();

        // Prefer the exact extracted raw key hex (never an API argument list or truncated preview).
        let hex_payload = f.key_hex.clone().or_else(|| {
            if !val.is_empty() && val.len() >= 16 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some(val.to_string())
            } else {
                None
            }
        });

        let has_pem = val.contains("-----BEGIN ");
        if hex_payload.is_none() && !has_pem && !algo_l.contains("base64") {
            self.lab_error = format!(
                "No raw key bytes in this finding ({} · {}). Pick a Key Blob, DER/PEM, or Hex/Base64 Key finding.",
                f.algo, f.kind
            );
            self.center_tab = CenterTab::KeyLab;
            return;
        }

        if algo_l.contains("hmac") {
            self.lab_mode = LabMode::Hmac;
            self.lab_hash_idx = 0; // SHA-256
            if let Some(hx) = hex_payload {
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            }
        } else if algo_l.contains("sha-256") || algo_l.contains("sha256") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 0;
        } else if algo_l.contains("sha-384") || algo_l.contains("sha384") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 1;
        } else if algo_l.contains("sha-512") || algo_l.contains("sha512") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 2;
        } else if algo_l.contains("sha-1") || algo_l.contains("sha1") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 3;
        } else if algo_l.contains("md5") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 4;
        } else if algo_l.contains("blake2s") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 6;
        } else if algo_l.contains("blake") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 5;
        } else if algo_l.contains("sha3-256") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 7;
        } else if algo_l.contains("sha3-512") {
            self.lab_mode = LabMode::Hash;
            self.lab_hash_idx = 8;
        } else if algo_l.contains("chacha") {
            self.lab_mode = LabMode::Decrypt;
            self.lab_cipher_idx = 13; // ChaCha20
            if let Some(hx) = hex_payload {
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            }
            if let Some((_, rest)) = val.split_once("nonce=") {
                let nonce: String = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect();
                let ctr: String = val
                    .split_once("ctr=")
                    .map(|(_, r)| {
                        r.split_whitespace()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .filter(|c| c.is_ascii_hexdigit())
                            .collect()
                    })
                    .unwrap_or_else(|| "00000000".into());
                if nonce.len() == 24 {
                    // OpenSSL -chacha20 expects 16-byte IV = [4B LE counter][12B nonce]
                    self.lab_iv = format!("{}{}", if ctr.len() == 8 { ctr } else { "00000000".into() }, nonce);
                    self.lab_iv_fmt = InputFmt::Hex;
                }
            }
        } else if algo_l.contains("3des") || algo_l.contains("des") {
            self.lab_mode = LabMode::Decrypt;
            self.lab_cipher_idx = 14; // DES-EDE3-CBC
            if let Some(hx) = hex_payload {
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            }
        } else if algo_l.contains("rc4") {
            self.lab_mode = LabMode::Decrypt;
            self.lab_cipher_idx = 17; // RC4
            if let Some(hx) = hex_payload {
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            }
        } else if algo_l.contains("blowfish") {
            self.lab_mode = LabMode::Decrypt;
            self.lab_cipher_idx = 18; // BF-CBC
            if let Some(hx) = hex_payload {
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            }
        } else if algo_l.contains("ed25519")
            || algo_l.contains("x25519")
            || algo_l.contains("rsa")
            || algo_l.contains("ecdsa")
            || algo_l.contains("ecdh")
            || algo_l.contains("dsa")
            || algo_l.contains("dh")
            || algo_l.contains("pem")
            || algo_l.contains("x.509")
        {
            self.lab_mode = LabMode::KeyInspect;
            if let Some(hx) = hex_payload {
                self.lab_input = hx;
                self.lab_input_fmt = InputFmt::Hex;
            } else {
                self.lab_input = val.to_string();
                self.lab_input_fmt = InputFmt::Text;
            }
        } else if algo_l.contains("base64") {
            self.lab_mode = LabMode::Base64Decode;
            self.lab_input = val.to_string();
            self.lab_input_fmt = InputFmt::Text;
        } else if algo_l.contains("hex key") || algo_l.contains("key blob") || algo_l.contains("aes") {
            self.lab_mode = LabMode::Decrypt;
            if let Some(hx) = hex_payload {
                self.lab_cipher_idx = if hx.len() <= 32 {
                    2 /* AES-128-CBC */
                } else if hx.len() <= 48 {
                    1 /* AES-192-CBC */
                } else {
                    0 /* AES-256-CBC */
                };
                self.lab_key = hx;
                self.lab_key_fmt = InputFmt::Hex;
            } else {
                self.lab_cipher_idx = 0;
            }
        } else {
            self.lab_mode = LabMode::Hash;
            self.lab_input = val.to_string();
            self.lab_input_fmt = InputFmt::Text;
        }

        self.center_tab = CenterTab::KeyLab;
    }

    pub(super) fn run_key_lab(&mut self) {
        self.lab_error.clear();
        self.lab_match = None;
        self.lab_out_hex.clear();
        self.lab_out_b64.clear();
        self.lab_out_text.clear();

        let data = match parse_input(&self.lab_input, self.lab_input_fmt) {
            Ok(d) => d,
            Err(e) => {
                self.lab_error = format!("Input error: {}", e);
                return;
            }
        };
        let key = match parse_input(&self.lab_key, self.lab_key_fmt) {
            Ok(k) => k,
            Err(e) => {
                self.lab_error = format!("Key error: {}", e);
                return;
            }
        };
        let iv = match parse_input(&self.lab_iv, self.lab_iv_fmt) {
            Ok(v) => v,
            Err(e) => {
                self.lab_error = format!("IV error: {}", e);
                return;
            }
        };

        let result: Result<Vec<u8>, String> = match self.lab_mode {
            LabMode::Hash => {
                let flag = HASH_ALGOS[self.lab_hash_idx.min(HASH_ALGOS.len() - 1)].1;
                run_openssl(&["dgst".into(), flag.into(), "-binary".into()], &data)
            }
            LabMode::Hmac => {
                let flag = HASH_ALGOS[self.lab_hash_idx.min(HASH_ALGOS.len() - 1)].1;
                let algo_name = flag.trim_start_matches('-');
                let key_hex = encode_hex(&key);
                run_openssl(
                    &[
                        "dgst".into(),
                        flag.into(),
                        "-mac".into(),
                        "HMAC".into(),
                        "-macopt".into(),
                        format!("hexkey:{}", key_hex),
                        "-binary".into(),
                    ],
                    &data,
                )
                .map_err(|e| format!("HMAC-{} error: {}", algo_name, e))
            }
            LabMode::Encrypt | LabMode::Decrypt => {
                let (_, cflag, needs_iv, legacy) = CIPHER_ALGOS[self.lab_cipher_idx.min(CIPHER_ALGOS.len() - 1)];
                let mut args = vec![
                    "enc".into(),
                    cflag.into(),
                    if self.lab_mode == LabMode::Encrypt { "-e" } else { "-d" }.into(),
                    "-K".into(),
                    encode_hex(&key),
                ];
                if needs_iv {
                    let iv_hex = if iv.is_empty() {
                        "00000000000000000000000000000000".to_string()
                    } else {
                        encode_hex(&iv)
                    };
                    args.push("-iv".into());
                    args.push(iv_hex);
                }
                if self.lab_no_padding {
                    args.push("-nopad".into());
                }
                if legacy {
                    args.push("-provider".into());
                    args.push("legacy".into());
                    args.push("-provider".into());
                    args.push("default".into());
                }
                run_openssl(&args, &data)
            }
            LabMode::KeyInspect => {
                let trimmed = self.lab_input.trim();
                if trimmed.contains("BEGIN CERTIFICATE") {
                    run_openssl(&["x509".into(), "-text".into(), "-noout".into()], trimmed.as_bytes())
                } else if trimmed.contains("BEGIN PUBLIC KEY") {
                    run_openssl(&["pkey".into(), "-pubin".into(), "-text".into(), "-noout".into()], trimmed.as_bytes())
                } else if trimmed.contains("BEGIN ") {
                    run_openssl(&["pkey".into(), "-text".into(), "-noout".into()], trimmed.as_bytes())
                } else {
                    // Try DER public key -> DER private key -> ASN.1 parse
                    run_openssl(&["pkey".into(), "-inform".into(), "DER".into(), "-pubin".into(), "-text".into(), "-noout".into()], &data)
                        .or_else(|_| run_openssl(&["pkey".into(), "-inform".into(), "DER".into(), "-text".into(), "-noout".into()], &data))
                        .or_else(|_| run_openssl(&["asn1parse".into(), "-inform".into(), "DER".into()], &data))
                }
            }
            LabMode::Xor => {
                if key.is_empty() {
                    Err("XOR requires a non-empty key".into())
                } else {
                    Ok(data
                        .iter()
                        .enumerate()
                        .map(|(i, b)| b ^ key[i % key.len()])
                        .collect())
                }
            }
            LabMode::Base64Encode => Ok(encode_b64(&data).into_bytes()),
            LabMode::Base64Decode => decode_b64(&self.lab_input),
            LabMode::HexEncode => Ok(encode_hex(&data).into_bytes()),
            LabMode::HexDecode => decode_hex(&self.lab_input),
        };

        match result {
            Ok(out_bytes) => {
                self.lab_out_hex = encode_hex(&out_bytes);
                self.lab_out_b64 = encode_b64(&out_bytes);
                self.lab_out_text = String::from_utf8_lossy(&out_bytes).to_string();
                let exp = self.lab_expected.trim();
                if !exp.is_empty() {
                    let exp_low: String = exp.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect::<String>().to_lowercase();
                    let matched = exp_low == self.lab_out_hex.to_lowercase()
                        || exp == self.lab_out_b64
                        || exp == self.lab_out_text;
                    self.lab_match = Some(matched);
                }
            }
            Err(e) => {
                self.lab_error = e;
            }
        }
    }

    pub(super) fn render_key_lab_tab(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical()
            .id_salt("key_lab_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Key Lab — Test Encrypt / Decrypt / Hash / HMAC")
                            .strong()
                            .size(16.0)
                            .color(COL_ACCENT),
                    );
                    if !self.dk_findings.is_empty() {
                        ui.separator();
                        let mut picked: Option<super::dynamic_keys::DynamicKeyFinding> = None;
                        egui::ComboBox::from_id_salt("lab_from_findings")
                            .selected_text(format!("Load from Dynamic Keys ({})", self.dk_findings.len()))
                            .width(220.0)
                            .show_ui(ui, |ui| {
                                for f in self.dk_findings.iter().take(60) {
                                    let preview = if f.value.len() > 28 {
                                        format!("{}...", &f.value[..28])
                                    } else {
                                        f.value.clone()
                                    };
                                    let label = format!("[{}] {} — {}", f.algo, f.kind, preview);
                                    if ui.selectable_label(false, RichText::new(label).small().monospace()).clicked() {
                                        picked = Some(f.clone());
                                    }
                                }
                            });
                        if let Some(f) = picked {
                            self.load_finding_into_key_lab(&f);
                        }
                    }
                });
                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    for (mode, label) in [
                        (LabMode::Hash, "Hash Check"),
                        (LabMode::Hmac, "HMAC"),
                        (LabMode::Decrypt, "Decrypt"),
                        (LabMode::Encrypt, "Encrypt"),
                        (LabMode::Xor, "XOR"),
                        (LabMode::KeyInspect, "Key / Cert Inspect"),
                        (LabMode::Base64Decode, "Base64 Decode"),
                        (LabMode::Base64Encode, "Base64 Encode"),
                        (LabMode::HexDecode, "Hex Decode"),
                        (LabMode::HexEncode, "Hex Encode"),
                    ] {
                        ui.selectable_value(&mut self.lab_mode, mode, label);
                    }
                });
                ui.separator();

                match self.lab_mode {
                    LabMode::Hash | LabMode::Hmac => {
                        ui.horizontal(|ui| {
                            ui.label("Algorithm:");
                            egui::ComboBox::from_id_salt("lab_hash_algo")
                                .selected_text(HASH_ALGOS[self.lab_hash_idx].0)
                                .width(150.0)
                                .show_ui(ui, |ui| {
                                    for (i, (label, _)) in HASH_ALGOS.iter().enumerate() {
                                        ui.selectable_value(&mut self.lab_hash_idx, i, *label);
                                    }
                                });
                        });
                    }
                    LabMode::Encrypt | LabMode::Decrypt => {
                        ui.horizontal(|ui| {
                            ui.label("Cipher:");
                            egui::ComboBox::from_id_salt("lab_cipher_algo")
                                .selected_text(CIPHER_ALGOS[self.lab_cipher_idx].0)
                                .width(190.0)
                                .show_ui(ui, |ui| {
                                    for (i, (label, _, _, _)) in CIPHER_ALGOS.iter().enumerate() {
                                        ui.selectable_value(&mut self.lab_cipher_idx, i, *label);
                                    }
                                });
                            ui.checkbox(&mut self.lab_no_padding, "No padding (-nopad)");
                        });
                    }
                    _ => {}
                }

                let needs_key = matches!(
                    self.lab_mode,
                    LabMode::Hmac | LabMode::Encrypt | LabMode::Decrypt | LabMode::Xor
                );
                let needs_iv = matches!(self.lab_mode, LabMode::Encrypt | LabMode::Decrypt)
                    && CIPHER_ALGOS[self.lab_cipher_idx.min(CIPHER_ALGOS.len() - 1)].2;

                if needs_key {
                    ui.horizontal(|ui| {
                        ui.add_sized([72.0, 20.0], egui::Label::new("Key:"));
                        ui.add(
                            TextEdit::singleline(&mut self.lab_key)
                                .hint_text("hex or UTF-8 key")
                                .desired_width(400.0)
                                .font(egui::TextStyle::Monospace),
                        );
                        ui.selectable_value(&mut self.lab_key_fmt, InputFmt::Hex, "Hex");
                        ui.selectable_value(&mut self.lab_key_fmt, InputFmt::Text, "Text");
                    });
                }
                if needs_iv {
                    ui.horizontal(|ui| {
                        ui.add_sized([72.0, 20.0], egui::Label::new("IV / Nonce:"));
                        ui.add(
                            TextEdit::singleline(&mut self.lab_iv)
                                .hint_text("optional hex IV (defaults to zeros)")
                                .desired_width(400.0)
                                .font(egui::TextStyle::Monospace),
                        );
                        ui.selectable_value(&mut self.lab_iv_fmt, InputFmt::Hex, "Hex");
                        ui.selectable_value(&mut self.lab_iv_fmt, InputFmt::Text, "Text");
                    });
                }

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Input data format:");
                    ui.selectable_value(&mut self.lab_input_fmt, InputFmt::Text, "Text");
                    ui.selectable_value(&mut self.lab_input_fmt, InputFmt::Hex, "Hex");
                    ui.selectable_value(&mut self.lab_input_fmt, InputFmt::Base64, "Base64");
                });
                ui.add(
                    TextEdit::multiline(&mut self.lab_input)
                        .hint_text("Paste plaintext, hex bytes, or base64 payload...")
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_sized([72.0, 20.0], egui::Label::new("Expected:"));
                    ui.add(
                        TextEdit::singleline(&mut self.lab_expected)
                            .hint_text("optional expected hash / hex / base64 / text to verify match")
                            .desired_width(440.0)
                            .font(egui::TextStyle::Monospace),
                    );
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let run_btn = egui::Button::new(
                        RichText::new("  ▶ Run  ").strong().color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(38, 128, 72));
                    if ui.add(run_btn).clicked() {
                        self.run_key_lab();
                    }
                    if ui.button("Clear").clicked() {
                        self.lab_input.clear();
                        self.lab_expected.clear();
                        self.lab_out_hex.clear();
                        self.lab_out_b64.clear();
                        self.lab_out_text.clear();
                        self.lab_error.clear();
                        self.lab_match = None;
                    }
                    if let Some(matched) = self.lab_match {
                        if matched {
                            ui.label(RichText::new("✓ MATCH").strong().color(COL_RET));
                        } else {
                            ui.label(RichText::new("✗ NO MATCH").strong().color(COL_ERR));
                        }
                    }
                });

                if !self.lab_error.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new(&self.lab_error).monospace().color(COL_ERR));
                }

                if !self.lab_out_hex.is_empty() || !self.lab_out_text.is_empty() {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Hex Output").strong().color(COL_CALLER));
                            if ui.small_button("Copy Hex").clicked() {
                                ui.ctx().copy_text(self.lab_out_hex.clone());
                            }
                        });
                        ui.add(
                            TextEdit::multiline(&mut self.lab_out_hex.clone())
                                .desired_rows(2)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                    ui.add_space(4.0);
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Base64 Output").strong().color(COL_CALLER));
                            if ui.small_button("Copy Base64").clicked() {
                                ui.ctx().copy_text(self.lab_out_b64.clone());
                            }
                        });
                        ui.add(
                            TextEdit::multiline(&mut self.lab_out_b64.clone())
                                .desired_rows(2)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                    ui.add_space(4.0);
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("UTF-8 / Text Output").strong().color(COL_CALLER));
                            if ui.small_button("Copy Text").clicked() {
                                ui.ctx().copy_text(self.lab_out_text.clone());
                            }
                        });
                        ui.add(
                            TextEdit::multiline(&mut self.lab_out_text.clone())
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                }
            });
    }
}
