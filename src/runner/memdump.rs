use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    if off + 4 <= b.len() {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn write_u64(b: &mut [u8], off: usize, v: u64) {
    if off + 8 <= b.len() {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

fn find_target_pids(exe_name: &str) -> Vec<String> {
    let target_l = exe_name.to_lowercase();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(raw) = fs::read(entry.path().join("cmdline")) {
            let s = String::from_utf8_lossy(&raw).to_lowercase();
            if s.contains(&target_l)
                && !s.contains("bwrap")
                && !s.contains("konsole")
                && !s.contains("cmon")
            {
                pids.push(fname);
            }
        }
    }
    pids
}

/// Dumps the live unpacked target PE image from `/proc/<pid>/mem`, realigns section
/// raw offsets to `VirtualAddress`, updates `ImageBase`, and optionally resets the IAT
/// (`FirstThunk <- OriginalFirstThunk`). Returns `(saved_path, report)`.
pub fn dump_live_target_image(
    exe_path: &str,
    snapshots_dir: &Path,
    fix_iat: bool,
) -> Result<(PathBuf, String), String> {
    let exe_name = Path::new(exe_path.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "No target executable selected".to_string())?;

    let pids = find_target_pids(&exe_name);
    if pids.is_empty() {
        return Err(format!(
            "Target '{}' is not currently running (launch it first, then click Dump Target)",
            exe_name
        ));
    }

    let mut last_err = String::new();
    for pid in pids {
        let maps_path = format!("/proc/{}/maps", pid);
        let mem_path = format!("/proc/{}/mem", pid);
        let Ok(maps) = fs::read_to_string(&maps_path) else {
            last_err = format!("Cannot read {}", maps_path);
            continue;
        };

        let exe_l = exe_name.to_lowercase();
        let mut base: Option<u64> = None;
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(rng) = parts.next() else { continue };
            let _perms = parts.next();
            let _off = parts.next();
            let _dev = parts.next();
            let _inode = parts.next();
            let path = parts.next().unwrap_or("");
            if path.to_lowercase().contains(&exe_l) {
                if let Some((s, _)) = rng.split_once('-') {
                    if let Ok(addr) = u64::from_str_radix(s, 16) {
                        base = Some(addr);
                        break;
                    }
                }
            }
        }
        let Some(base) = base else {
            last_err = format!("Could not locate {} mapping in pid={}", exe_name, pid);
            continue;
        };

        let mut mem = match fs::File::open(&mem_path) {
            Ok(f) => f,
            Err(e) => {
                last_err = format!("Cannot open {}: {}", mem_path, e);
                continue;
            }
        };

        let mut hdr = vec![0u8; 0x1000];
        if mem.seek(SeekFrom::Start(base)).is_err() || mem.read_exact(&mut hdr).is_err() {
            last_err = format!("Failed reading PE header at 0x{:x} (pid={})", base, pid);
            continue;
        }
        if &hdr[0..2] != b"MZ" {
            last_err = format!("Header at 0x{:x} is not MZ (pid={})", base, pid);
            continue;
        }
        let Some(e_lfanew) = read_u32(&hdr, 0x3c).map(|v| v as usize) else {
            last_err = "Invalid e_lfanew".into();
            continue;
        };
        if hdr.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
            last_err = "Invalid PE signature".into();
            continue;
        }
        let nsec = read_u16(&hdr, e_lfanew + 6).unwrap_or(0) as usize;
        let opt_sz = read_u16(&hdr, e_lfanew + 20).unwrap_or(0) as usize;
        let chars = read_u16(&hdr, e_lfanew + 22).unwrap_or(0);
        let is_dll = (chars & 0x2000) != 0;
        let opt = e_lfanew + 24;
        let opt_magic = read_u16(&hdr, opt).unwrap_or(0);
        let is_64 = opt_magic == 0x20b;
        let ep_rva = read_u32(&hdr, opt + 16).unwrap_or(0);
        let sz_img = read_u32(&hdr, opt + 56).unwrap_or(0) as usize;

        if sz_img == 0 || sz_img > 128 * 1024 * 1024 {
            last_err = format!("Unexpected SizeOfImage: 0x{:x}", sz_img);
            continue;
        }

        // Read full SizeOfImage page-by-page so unreadable/guard pages zero-fill safely.
        let mut img = vec![0u8; sz_img];
        let page = 4096usize;
        let mut off = 0usize;
        while off < sz_img {
            let chunk = (sz_img - off).min(page);
            if mem.seek(SeekFrom::Start(base + off as u64)).is_ok() {
                let _ = mem.read(&mut img[off..off + chunk]);
            }
            off += chunk;
        }

        // Update ImageBase to live base address
        if is_64 {
            write_u64(&mut img, opt + 24, base);
        } else {
            write_u32(&mut img, opt + 28, base as u32);
        }

        // Realign every section's PointerToRawData = VirtualAddress and SizeOfRawData = next_va - va
        let sec_off = opt + opt_sz;
        for i in 0..nsec.min(64) {
            let sh = sec_off + i * 40;
            let Some(va) = read_u32(&img, sh + 12).map(|v| v as usize) else {
                break;
            };
            let next_va = if i + 1 < nsec {
                read_u32(&img, sec_off + (i + 1) * 40 + 12)
                    .map(|v| v as usize)
                    .unwrap_or(sz_img)
            } else {
                sz_img
            };
            if va < sz_img && next_va >= va {
                write_u32(&mut img, sh + 16, (next_va - va) as u32);
                write_u32(&mut img, sh + 20, va as u32);
            }
        }

        // Optionally reset IAT (FirstThunk <- OriginalFirstThunk)
        let mut iat_reset = 0usize;
        if fix_iat {
            let imp_dir_off = if is_64 { opt + 112 + 8 } else { opt + 96 + 8 };
            let imp_rva = read_u32(&img, imp_dir_off).unwrap_or(0) as usize;
            let entry_sz = if is_64 { 8usize } else { 4usize };
            if imp_rva > 0 && imp_rva + 20 <= sz_img {
                let mut d_off = imp_rva;
                let mut d_count = 0usize;
                while d_off + 20 <= sz_img && d_count < 256 {
                    let oft = read_u32(&img, d_off).unwrap_or(0) as usize;
                    let name_rva = read_u32(&img, d_off + 12).unwrap_or(0) as usize;
                    let ft = read_u32(&img, d_off + 16).unwrap_or(0) as usize;
                    if oft == 0 && name_rva == 0 && ft == 0 {
                        break;
                    }
                    if oft > 0 && ft > 0 && oft != ft && oft < sz_img && ft < sz_img {
                        let mut k = 0usize;
                        while k < 512
                            && oft + (k + 1) * entry_sz <= sz_img
                            && ft + (k + 1) * entry_sz <= sz_img
                        {
                            let val = if is_64 {
                                read_u64(&img, oft + k * 8).unwrap_or(0)
                            } else {
                                read_u32(&img, oft + k * 4).unwrap_or(0) as u64
                            };
                            let mut bytes = [0u8; 8];
                            bytes[..entry_sz].copy_from_slice(&img[oft + k * entry_sz..oft + (k + 1) * entry_sz]);
                            img[ft + k * entry_sz..ft + (k + 1) * entry_sz].copy_from_slice(&bytes[..entry_sz]);
                            if val == 0 {
                                break;
                            }
                            k += 1;
                        }
                        iat_reset += 1;
                    }
                    d_off += 20;
                    d_count += 1;
                }
            }
        }

        // Scan executable sections for a clean MSVC x64 CRT entry point stub:
        //   48 83 ec 28   sub rsp, 0x28
        //   e8 xx xx xx xx call __security_init_cookie
        //   48 83 c4 28   add rsp, 0x28
        //   e9 xx xx xx xx jmp __scrt_common_main_seh
        let mut detected_oep_rva: Option<u32> = None;
        if is_64 && fix_iat {
            'outer: for i in 0..nsec.min(64) {
                let sh = sec_off + i * 40;
                let s_chars = read_u32(&img, sh + 36).unwrap_or(0);
                // IMAGE_SCN_MEM_EXECUTE = 0x20000000
                if (s_chars & 0x2000_0000) == 0 {
                    continue;
                }
                let s_name = std::str::from_utf8(&img[sh..sh + 8]).unwrap_or("");
                if s_name.starts_with(".vmp") || s_name.starts_with(".themida") {
                    continue;
                }
                let va = read_u32(&img, sh + 12).unwrap_or(0) as usize;
                let vsz = read_u32(&img, sh + 8).unwrap_or(0) as usize;
                let end = (va + vsz).min(sz_img);
                if end <= va + 14 {
                    continue;
                }
                let slice = &img[va..end];
                let mut j = 0usize;
                while j + 14 <= slice.len() {
                    if slice[j] == 0x48
                        && slice[j + 1] == 0x83
                        && slice[j + 2] == 0xec
                        && slice[j + 3] == 0x28
                        && slice[j + 4] == 0xe8
                        && slice[j + 9] == 0x48
                        && slice[j + 10] == 0x83
                        && slice[j + 11] == 0xc4
                        && slice[j + 12] == 0x28
                        && slice[j + 13] == 0xe9
                    {
                        detected_oep_rva = Some((va + j) as u32);
                        break 'outer;
                    }
                    j += 1;
                }
            }
            if let Some(oep) = detected_oep_rva {
                write_u32(&mut img, opt + 16, oep);
            }
        }

        let _ = fs::create_dir_all(snapshots_dir);
        let stem = Path::new(&exe_name)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "target".into());
        let ext = if is_dll { "dll" } else { "exe" };
        let out_name = format!("0_mem_target_{}_unpacked.{}", stem, ext);
        let out_path = snapshots_dir.join(&out_name);
        fs::write(&out_path, &img)
            .map_err(|e| format!("Failed writing dump {}: {}", out_path.display(), e))?;

        let oep_note = match detected_oep_rva {
            Some(oep) => format!("OEP fixed 0x{:x} -> 0x{:x}", base + ep_rva as u64, base + oep as u64),
            None => format!("EP=0x{:x} (no CRT OEP stub found — may be virtualized)", base + ep_rva as u64),
        };
        let report = format!(
            "Dumped {} (pid={}, base=0x{:x}, size=0x{:x} [{:.2} MB], {} sections, {}, IAT reset={} desc) -> {}",
            exe_name,
            pid,
            base,
            sz_img,
            sz_img as f64 / (1024.0 * 1024.0),
            nsec,
            oep_note,
            iat_reset,
            out_path.display()
        );
        return Ok((out_path, report));
    }

    Err(if last_err.is_empty() {
        format!("Failed to dump '{}'", exe_name)
    } else {
        last_err
    })
}

/// Generates an IDAPython script (`*_ida_fix.py`) that maps every traced `target.exe+0x...`
/// call site back to the real Windows API it resolved to (`dll.fn`), follows `E8 rel32`
/// VMProtect/packer import stubs, renames them automatically, and annotates call sites
/// with observed arguments and return values.
pub fn export_ida_script(
    exe_name: &str,
    calls: &[std::sync::Arc<crate::trace::PairedCall>],
    out_path: &Path,
) -> Result<usize, String> {
    use std::collections::{BTreeMap, BTreeSet};

    let target_l = Path::new(exe_name.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    // Map caller_rva -> (dll, fn, sample_comment)
    let mut entries: BTreeMap<u64, (String, String, String)> = BTreeMap::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for c in calls {
        let Some((mod_part, off_part)) = c.caller_mod.split_once('+') else {
            continue;
        };
        if !target_l.is_empty() && !mod_part.trim().eq_ignore_ascii_case(&target_l) {
            continue;
        }
        let hex = off_part
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let Ok(rva) = u64::from_str_radix(hex, 16) else {
            continue;
        };
        if entries.contains_key(&rva) {
            continue;
        }
        let raw_args = c.format_args();
        let args_short = if raw_args.chars().count() > 120 {
            let truncated: String = raw_args.chars().take(120).collect();
            format!("{}...", truncated)
        } else {
            raw_args
        };
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\r', "\\r")
                .replace('\n', "\\n")
        };
        let ret = c.ret.as_deref().unwrap_or("?");
        let comment = format!(
            "{}.{}({}) -> {}",
            esc(&c.dll),
            esc(&c.func),
            esc(&args_short),
            esc(ret)
        );
        entries.insert(rva, (c.dll.clone(), c.func.clone(), comment));
    }

    let mut py = String::new();
    py.push_str("# Auto-generated by CMon Pro — resolves VMProtect/packer import stubs from live trace\n");
    py.push_str("# Run inside IDA: File -> Script file...\n");
    py.push_str("import idaapi, idc, ida_name, ida_bytes\n\n");
    py.push_str("base = idaapi.get_imagebase()\n");
    py.push_str("renamed = 0\n");
    py.push_str("commented = 0\n\n");
    py.push_str("def annotate_call(rva, api_name, cmt):\n");
    py.push_str("    global renamed, commented\n");
    py.push_str("    ret_ea = base + rva\n");
    py.push_str("    call_ea = ret_ea - 5\n");
    py.push_str("    idc.set_cmt(call_ea, cmt, 0)\n");
    py.push_str("    commented += 1\n");
    py.push_str("    # Follow direct x64/x86 E8 rel32 call stub (e.g. VMProtect import trampoline)\n");
    py.push_str("    if ida_bytes.get_byte(call_ea) == 0xE8:\n");
    py.push_str("        rel = ida_bytes.get_dword(call_ea + 1)\n");
    py.push_str("        if rel >= 0x80000000:\n");
    py.push_str("            rel -= 0x100000000\n");
    py.push_str("        stub_ea = (ret_ea + rel) & 0xFFFFFFFFFFFFFFFF\n");
    py.push_str("        if ida_name.set_name(stub_ea, api_name, ida_name.SN_NOWARN | ida_name.SN_FORCE):\n");
    py.push_str("            renamed += 1\n");
    py.push_str("        idc.set_cmt(stub_ea, f'CMon resolved import stub: {api_name}', 1)\n\n");
    py.push_str("CALLS = [\n");

    for (rva, (dll, func, cmt)) in &entries {
        let mut sym = format!("imp_{}_{}", dll, func)
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
            .collect::<String>();
        let base_sym = sym.clone();
        let mut n = 2usize;
        while !used_names.insert(sym.clone()) {
            sym = format!("{}_{}", base_sym, n);
            n += 1;
        }
        py.push_str(&format!("    (0x{:x}, \"{}\", \"{}\"),\n", rva, sym, cmt));
    }

    py.push_str("]\n\n");
    py.push_str("for rva, api_name, cmt in CALLS:\n");
    py.push_str("    annotate_call(rva, api_name, cmt)\n\n");
    py.push_str("print(f'[CMon] Annotated {commented} call sites, renamed {renamed} import stubs.')\n");

    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(out_path, py)
        .map_err(|e| format!("Failed writing IDA script {}: {}", out_path.display(), e))?;
    Ok(entries.len())
}
