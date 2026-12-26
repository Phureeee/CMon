use std::process::{Command, Stdio};

/// Fetches the real TLS certificate presented by `target` (`host` or `host:port`)
/// using standard `openssl s_client` with strict system CA verification enabled.
/// Returns `(formatted_report, leaf_pem)`. Never modifies connections or bypasses verification.
pub fn fetch_real_cert(target: &str) -> Result<(String, String), String> {
    use std::io::Write;

    let target = target.trim();
    if target.is_empty() {
        return Err("Target host is empty".into());
    }

    let (host, addr) = if let Some((h, p)) = target.rsplit_once(':') {
        if !h.is_empty() && p.parse::<u16>().is_ok() {
            (h.to_string(), format!("{}:{}", h, p))
        } else {
            (target.to_string(), format!("{}:443", target))
        }
    } else {
        (target.to_string(), format!("{}:443", target))
    };

    let mut s_client = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            &addr,
            "-servername",
            &host,
            "-showcerts",
            "-verify_return_error",
            "-verify_hostname",
            &host,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl s_client: {}", e))?;

    if let Some(mut stdin) = s_client.stdin.take() {
        let _ = stdin.write_all(b"Q\n");
    }

    let output = s_client
        .wait_with_output()
        .map_err(|e| format!("openssl s_client failed: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = stdout.find(begin_marker).ok_or_else(|| {
        format!(
            "No certificate retrieved from {} (exit={}): {}",
            addr,
            output.status,
            stderr.trim()
        )
    })?;
    let end = stdout[start..]
        .find(end_marker)
        .map(|i| start + i + end_marker.len())
        .ok_or_else(|| format!("Incomplete PEM certificate returned by {}", addr))?;
    let pem = format!("{}\n", &stdout[start..end]);

    let mut x509 = Command::new("openssl")
        .args([
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-serial",
            "-dates",
            "-fingerprint",
            "-sha256",
            "-ext",
            "subjectAltName",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl x509: {}", e))?;

    if let Some(mut stdin) = x509.stdin.take() {
        stdin
            .write_all(pem.as_bytes())
            .map_err(|e| format!("Failed to pipe cert to openssl x509: {}", e))?;
    }
    let parsed = x509
        .wait_with_output()
        .map_err(|e| format!("openssl x509 failed: {}", e))?;

    if !parsed.status.success() {
        return Err(format!(
            "openssl x509 failed: {}",
            String::from_utf8_lossy(&parsed.stderr).trim()
        ));
    }

    let mut report = String::new();
    report.push_str(&format!("Target: {}\n", addr));
    report.push_str(&format!(
        "TLS Verify Status: {}\n",
        if output.status.success() {
            "OK (verified)"
        } else {
            "FAILED (see stderr below)"
        }
    ));
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with("Protocol")
            || t.starts_with("Cipher")
            || t.starts_with("Verify return code:")
        {
            report.push_str(t);
            report.push('\n');
        }
    }
    report.push_str(String::from_utf8_lossy(&parsed.stdout).trim());
    report.push('\n');
    if !output.status.success() && !stderr.trim().is_empty() {
        report.push_str(&format!("\n[stderr]\n{}\n", stderr.trim()));
    }

    Ok((report, pem))
}
