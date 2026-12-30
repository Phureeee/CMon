use super::*;

impl CMonApp {
    pub(super) fn resolve_win_path_to_host(drive_c: &std::path::Path, win_path: &str) -> Option<PathBuf> {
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

    pub(super) fn refresh_dropped_files(&mut self) {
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

    pub(super) fn render_dropped_files_tab(&mut self, ui: &mut egui::Ui) {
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

        egui::CollapsingHeader::new(
            RichText::new("Dump & Bump").strong().size(14.0).color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    if ui
                        .button("Dump Target Image")
                        .on_hover_text("Dumps the running target .exe/.dll straight from /proc/<pid>/mem, realigns sections, updates ImageBase, and resets IAT")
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
                                self.log_console(format!("[memdump] {}", report));
                                self.refresh_dropped_files();
                            }
                            Err(e) => {
                                self.log_console(format!("[memdump] Error: {}", e));
                            }
                        }
                    }
                    if ui
                        .button("Export IDA Script (.py)")
                        .on_hover_text("Generates an IDAPython script that follows E8 rel32 VMProtect/packer stubs from trace.jsonl, renames them to real APIs, and comments call sites")
                        .clicked()
                    {
                        let stem = PathBuf::from(self.exe_path.trim())
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "target".into());
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(format!("{}_ida_fix.py", stem))
                            .add_filter("IDAPython Script", &["py"])
                            .save_file()
                        {
                            match crate::runner::export_ida_script(&self.exe_path, &self.calls, &path) {
                                Ok(n) => {
                                    self.log_console(format!(
                                        "[ida] Exported {} resolved call sites / import stubs to {}",
                                        n,
                                        path.display()
                                    ));
                                }
                                Err(e) => {
                                    self.log_console(format!("[ida] Export error: {}", e));
                                }
                            }
                        }
                    }
                    ui.label(
                        RichText::new("Dump unpacked PE from live memory & export IDAPython import-stub fixes")
                            .small()
                            .color(COL_DIM),
                    );
                });
            });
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

}
