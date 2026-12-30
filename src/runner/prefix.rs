use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use super::find_overlay_file;

pub(super) fn copy_dlls(src: &Path, dst: &Path) {
    if !src.is_dir() {
        return;
    }
    let _ = fs::create_dir_all(dst);
    if let Ok(entries) = fs::read_dir(src) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("dll"))
                .unwrap_or(false)
            {
                if let Some(name) = p.file_name() {
                    let dst_file = dst.join(name);
                    if dst_file
                        .symlink_metadata()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_file(&dst_file);
                    }
                    let _ = fs::copy(&p, &dst_file);
                }
            }
        }
    }
}

/// Rewrites relative symlinks copied from GE-Proton's `share/default_pfx`
/// (`../../../lib/wine/...`) to absolute `/proton/lib/wine/...` targets so they
/// resolve cleanly inside the `bwrap` sandbox (including CMon DLL overlays).
#[cfg(unix)]
pub(super) fn rewrite_pfx_symlinks(dir: &Path) {
    use std::os::unix::fs::symlink;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(&p) {
                let s = target.to_string_lossy();
                if let Some(pos) = s.find("lib/wine/") {
                    let new_target = format!("/proton/{}", &s[pos..]);
                    let _ = fs::remove_file(&p);
                    let _ = symlink(new_target, &p);
                }
            }
        } else if meta.is_dir() {
            rewrite_pfx_symlinks(&p);
        }
    }
}

/// Seeds a fresh Wine prefix from GE-Proton's `share/default_pfx` using Btrfs reflinks
/// when available so `system.reg` (`MachineGuid`, `Services\nsiproxy`, etc.) and drivers
/// (`nsiproxy.sys`) are present from the very first call.
pub(super) fn seed_default_pfx(proton_dir: &Path, prefix_dir: &Path) {
    if prefix_dir.join("system.reg").is_file() {
        return;
    }
    let custom_base = super::cmon_cache_dir().join("base_pfx");
    let src = if custom_base.join("system.reg").is_file() {
        custom_base
    } else {
        proton_dir.join("share/default_pfx")
    };
    if !src.is_dir() {
        return;
    }
    let _ = fs::create_dir_all(prefix_dir);
    let _ = Command::new("cp")
        .arg("-a")
        .arg("--reflink=auto")
        .arg(format!("{}/.", src.display()))
        .arg(prefix_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        rewrite_pfx_symlinks(prefix_dir);
        let dos = prefix_dir.join("dosdevices");
        let _ = fs::create_dir_all(&dos);
        let c_drive = dos.join("c:");
        if c_drive.symlink_metadata().is_err() {
            let _ = symlink("../drive_c", &c_drive);
        }
        let z_drive = dos.join("z:");
        if z_drive.symlink_metadata().is_err() {
            let _ = symlink("/", &z_drive);
        }
    }

    // Apply standard Windows Terminal / CMD (Campbell) color palette so console apps render correctly.
    let user_reg = prefix_dir.join("user.reg");
    if let Ok(content) = fs::read_to_string(&user_reg) {
        if !content.contains("\n[Console]") {
            let console_block = concat!(
                "\n[Console] 1797275375\n",
                "\"ColorTable00\"=dword:000c0c0c\n",
                "\"ColorTable01\"=dword:00da3700\n",
                "\"ColorTable02\"=dword:000ea113\n",
                "\"ColorTable03\"=dword:00dd963a\n",
                "\"ColorTable04\"=dword:001f0fc5\n",
                "\"ColorTable05\"=dword:00981788\n",
                "\"ColorTable06\"=dword:00009cc1\n",
                "\"ColorTable07\"=dword:00cccccc\n",
                "\"ColorTable08\"=dword:00767676\n",
                "\"ColorTable09\"=dword:00ff783b\n",
                "\"ColorTable10\"=dword:000cc616\n",
                "\"ColorTable11\"=dword:00d6d661\n",
                "\"ColorTable12\"=dword:005648e7\n",
                "\"ColorTable13\"=dword:009e00b4\n",
                "\"ColorTable14\"=dword:00a5f1f9\n",
                "\"ColorTable15\"=dword:00f2f2f2\n",
                "\"FaceName\"=\"Consolas\"\n",
                "\"ScreenColors\"=dword:00000007\n",
                "\"PopupColors\"=dword:000000f5\n",
            );
            let _ = fs::write(&user_reg, format!("{}{}", content, console_block));
        }
    }
}

/// Symlinks GE-Proton's versioned ICU runtime DLLs (`icuuc68.dll`, `icuin68.dll`, `icudt68.dll`)
/// from `lib/wine/icu/*` into `system32` and `syswow64` so `icu.dll` forwarded exports resolve.
pub(super) fn link_icu_dlls(proton_dir: &Path, prefix_dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        for (src_sub, dst_sub) in [
            ("lib/wine/icu/x86_64-windows", "drive_c/windows/system32"),
            ("lib/wine/icu/i386-windows", "drive_c/windows/syswow64"),
        ] {
            let src_dir = proton_dir.join(src_sub);
            let dst_dir = prefix_dir.join(dst_sub);
            if !src_dir.is_dir() || !dst_dir.is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&src_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let name = entry.file_name();
                        let dst = dst_dir.join(&name);
                        if !dst.exists() && fs::symlink_metadata(&dst).is_err() {
                            let target = format!("/proton/{}/{}", src_sub, name.to_string_lossy());
                            let _ = symlink(target, dst);
                        }
                    }
                }
            }
        }
    }
}

/// Installs our lightweight PowerShell shim strictly inside the isolated prefix so
/// WMI/CIM HWID commands (`Get-CimInstance Win32_BaseBoard`, `Win32_BIOS`, etc.) return
/// the configured Sandbox Registry Profile values instead of failing in Wine's stub.
pub(super) fn install_powershell_shim(prefix_dir: &Path) {
    let Some(shim) = find_overlay_file("cmon_powershell.exe") else {
        return;
    };
    for sub in [
        "drive_c/windows/system32/WindowsPowerShell/v1.0/powershell.exe",
        "drive_c/windows/syswow64/WindowsPowerShell/v1.0/powershell.exe",
    ] {
        let dst = prefix_dir.join(sub);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::remove_file(&dst);
        let _ = fs::copy(&shim, &dst);
    }
}

/// Populates `drive_c/windows/Fonts` with symlinks to GE-Proton's bundled Windows fonts
/// (including `msyh.ttf`, `simsun.ttc`, `arial.ttf`, `msgothic.ttc`, `malgun.ttf`, etc.)
/// plus common Windows font filename aliases pointing to `/proton/share/fonts` or host fonts.
pub(super) fn install_windows_fonts(proton_dir: &Path, prefix_dir: &Path) {
    let fonts_dir = prefix_dir.join("drive_c/windows/Fonts");
    if fs::create_dir_all(&fonts_dir).is_err() {
        return;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_if_missing = |dst_name: &str, host_check: &Path, target_in_bwrap: &str| {
            let dst = fonts_dir.join(dst_name);
            if dst.exists() || dst.symlink_metadata().is_ok() {
                return;
            }
            if host_check.is_file() {
                let _ = symlink(target_in_bwrap, &dst);
            }
        };

        // Link all fonts bundled with GE-Proton11-19 (mounted at /proton inside bwrap).
        let pfonts = proton_dir.join("share/fonts");
        if let Ok(entries) = fs::read_dir(&pfonts) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if matches!(ext.as_str(), "ttf" | "ttc" | "otf" | "fon") {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        let target = format!("/proton/share/fonts/{}", name);
                        link_if_missing(name, &p, &target);
                    }
                }
            }
        }

        // Common Windows font aliases (e.g. msyh.ttc, Segoe UI, Tahoma, Verdana, Calibri, Consolas).
        let proton_aliases: &[(&str, &str)] = &[
            ("msyh.ttc", "msyh.ttf"),
            ("msyhbd.ttc", "msyhbd.ttf"),
            ("msyhl.ttc", "msyh.ttf"),
            ("simhei.ttf", "simsun.ttc"),
            ("simkai.ttf", "simsun.ttc"),
            ("meiryo.ttc", "msgothic.ttc"),
            ("tahoma.ttf", "micross.ttf"),
            ("tahomabd.ttf", "arialbd.ttf"),
            ("verdana.ttf", "arial.ttf"),
            ("verdanab.ttf", "arialbd.ttf"),
            ("segoeui.ttf", "arial.ttf"),
            ("segoeuib.ttf", "arialbd.ttf"),
        ];
        for &(alias, src_name) in proton_aliases {
            let host_src = pfonts.join(src_name);
            let target = format!("/proton/share/fonts/{}", src_name);
            link_if_missing(alias, &host_src, &target);
        }

        let host_aliases: &[(&str, &str)] = &[
            ("ariali.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Italic.ttf"),
            ("arialbi.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-BoldItalic.ttf"),
            ("segoeuii.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Italic.ttf"),
            ("segoeuiz.ttf", "/usr/share/fonts/liberation-sans-fonts/LiberationSans-BoldItalic.ttf"),
            ("calibri.ttf", "/usr/share/fonts/google-carlito-fonts/Carlito-Regular.ttf"),
            ("calibrib.ttf", "/usr/share/fonts/google-carlito-fonts/Carlito-Bold.ttf"),
            ("calibrii.ttf", "/usr/share/fonts/google-carlito-fonts/Carlito-Italic.ttf"),
            ("calibriz.ttf", "/usr/share/fonts/google-carlito-fonts/Carlito-BoldItalic.ttf"),
            ("timesbd.ttf", "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Bold.ttf"),
            ("timesi.ttf", "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Italic.ttf"),
            ("timesbi.ttf", "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-BoldItalic.ttf"),
            ("cambria.ttc", "/usr/share/fonts/google-crosextra-caladea-fonts/Caladea-Regular.ttf"),
            ("consola.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf"),
            ("consolab.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Bold.ttf"),
            ("couri.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Italic.ttf"),
            ("courbi.ttf", "/usr/share/fonts/liberation-mono-fonts/LiberationMono-BoldItalic.ttf"),
            ("symbol.ttf", "/usr/share/fonts/gdouros-symbola/Symbola.ttf"),
        ];
        for &(alias, host_path) in host_aliases {
            link_if_missing(alias, Path::new(host_path), host_path);
        }
    }
}

/// Returns true if the PE executable uses `IMAGE_SUBSYSTEM_WINDOWS_CUI` (3, console app).
pub(super) fn is_console_subsystem(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut dos = [0u8; 0x40];
    if f.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if f.seek(SeekFrom::Start(pe_off)).is_err() {
        return false;
    }
    let mut hdr = [0u8; 24 + 70];
    if f.read_exact(&mut hdr).is_err() || &hdr[0..4] != b"PE\0\0" {
        return false;
    }
    // Subsystem is at offset 68 inside Optional Header (identical for PE32 and PE32+)
    let subsys = u16::from_le_bytes([hdr[24 + 68], hdr[24 + 69]]);
    subsys == 3
}

// A terminal emulator attaches its child to a separate PTY. Keep stderr
// independent of that screen and leave stdin and stdout on the PTY.
