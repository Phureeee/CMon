use super::*;

impl CMonApp {
    pub(super) fn pc_profile_dir(name: &str) -> PathBuf {
        let safe: String = name
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = if safe.is_empty() { "default".into() } else { safe };
        crate::runner::cmon_cache_dir().join("pc_profiles").join(safe)
    }

    pub(super) fn render_tools_tab(&mut self, ui: &mut egui::Ui) {
        ScrollArea::vertical()
            .id_salt("tools_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
        egui::CollapsingHeader::new(
            RichText::new("PC Profiler (Persistent Prefix & HWID)")
                .strong()
                .size(15.0)
                .color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.label("Active Profile:");
                    let current_label = self
                        .active_pc_profile
                        .clone()
                        .unwrap_or_else(|| "Ephemeral (fresh each run)".into());
                    let mut picked: Option<Option<String>> = None;
                    egui::ComboBox::from_id_salt("pc_profiler_combo")
                        .selected_text(current_label)
                        .width(240.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(
                                    self.active_pc_profile.is_none(),
                                    "Ephemeral (fresh each run)",
                                )
                                .clicked()
                            {
                                picked = Some(None);
                            }
                            for prof in &self.reg_profiles {
                                let sel = self.active_pc_profile.as_deref() == Some(prof.name.as_str());
                                if ui.selectable_label(sel, &prof.name).clicked() {
                                    picked = Some(Some(prof.name.clone()));
                                }
                            }
                        });
                    if let Some(choice) = picked {
                        self.active_pc_profile = choice.clone();
                        if let Some(ref name) = choice {
                            if let Some(prof) = self.reg_profiles.iter().find(|p| &p.name == name).cloned() {
                                self.apply_reg_profile_struct(&prof);
                                self.apply_reg_profile = true;
                            }
                        }
                        self.save_startup_settings();
                    }

                    if let Some(ref active) = self.active_pc_profile.clone() {
                        let pfx_dir = Self::pc_profile_dir(active);
                        if ui
                            .button("Randomize HWID")
                            .on_hover_text("Randomizes MachineGuid, ComputerName, BIOS, and BaseBoard for this profile while keeping downloaded files in its prefix")
                            .clicked()
                        {
                            self.randomize_reg_profile();
                            self.apply_reg_profile = true;
                            let snap = self.snapshot_reg_profile(active.clone());
                            if let Some(existing) = self.reg_profiles.iter_mut().find(|p| &p.name == active) {
                                *existing = snap;
                            } else {
                                self.reg_profiles.push(snap);
                            }
                            self.save_reg_profiles();
                            self.log_console(format!("[profiler] Randomized HWID for '{}'", active));
                        }
                        if ui.button("Open C:\\").clicked() {
                            let drive_c = pfx_dir.join("drive_c");
                            let _ = std::fs::create_dir_all(&drive_c);
                            let _ = Command::new("xdg-open").arg(&drive_c).spawn();
                        }
                        if ui
                            .button("Reset Prefix")
                            .on_hover_text("Deletes the saved C:\\ files for this profile (keeps HWID) so next run starts clean")
                            .clicked()
                        {
                            let _ = std::fs::remove_dir_all(&pfx_dir);
                            self.log_console(format!("[profiler] Reset prefix for '{}'", active));
                        }
                        if ui.button("Delete").clicked() {
                            let _ = std::fs::remove_dir_all(&pfx_dir);
                            self.reg_profiles.retain(|p| &p.name != active);
                            self.save_reg_profiles();
                            self.active_pc_profile = None;
                            self.save_startup_settings();
                            self.log_console(format!("[profiler] Deleted profile '{}'", active));
                        }
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("New Profile:");
                    ui.add(
                        TextEdit::singleline(&mut self.pc_profile_new_name)
                            .hint_text("e.g. pc-alpha")
                            .desired_width(160.0),
                    );
                    if ui
                        .button("Create + Randomize HWID")
                        .on_hover_text("Creates a persistent Wine prefix with a freshly randomized HWID profile")
                        .clicked()
                    {
                        let name = self.pc_profile_new_name.trim().to_string();
                        if !name.is_empty() {
                            self.randomize_reg_profile();
                            self.apply_reg_profile = true;
                            let snap = self.snapshot_reg_profile(name.clone());
                            if let Some(existing) = self.reg_profiles.iter_mut().find(|p| p.name == name) {
                                *existing = snap;
                            } else {
                                self.reg_profiles.push(snap);
                            }
                            self.save_reg_profiles();
                            let dir = Self::pc_profile_dir(&name);
                            let _ = std::fs::create_dir_all(&dir);
                            self.active_pc_profile = Some(name.clone());
                            self.pc_profile_new_name.clear();
                            self.save_startup_settings();
                            self.log_console(format!(
                                "[profiler] Created persistent profile '{}' at {}",
                                name,
                                dir.display()
                            ));
                        }
                    }
                });

                if let Some(ref active) = self.active_pc_profile {
                    let dir = Self::pc_profile_dir(active);
                    let seeded = dir.join("system.reg").is_file();
                    ui.label(
                        RichText::new(format!(
                            "Prefix: {}  [{}]  • Downloads, updates, and AppData persist across runs",
                            dir.display(),
                            if seeded { "Ready" } else { "Will seed on next run" }
                        ))
                        .small()
                        .monospace()
                        .color(if seeded { COL_RET } else { COL_DIM }),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "Ephemeral mode: a fresh throwaway prefix is created every run. Pick or create a PC Profile to keep downloaded files & HWID.",
                        )
                        .small()
                        .color(COL_DIM),
                    );
                }
            });
        });
        ui.separator();

        egui::CollapsingHeader::new(
            RichText::new("Startup & Protection").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {
        ui.label(
            RichText::new("Startup Options")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut changed = false;
            if ui
                .checkbox(
                    &mut self.use_default_proxy,
                    "Use Proxy Default when starting (first saved proxy)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.random_hwid_on_startup,
                    "Random Hardware ID when start up (enables Apply on Run)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.enable_mitm_on_startup,
                    "Enable mitmweb on start (auto-starts mitmweb chained to default proxy)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.show_load_popup,
                    "Show Load Executable popup when opening / dropping .exe",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.launch_via_explorer,
                    "Launch via explorer.exe (persistent desktop parent)",
                )
                .on_hover_text("Runs GUI targets under Wine's persistent explorer.exe /desktop=CMon,1280x720 so parent-process checks see a running C:\\windows\\explorer.exe")
                .changed()
            {
                changed = true;
            }
            ui.horizontal(|ui| {
                let mut mcp_toggled = false;
                if ui
                    .checkbox(&mut self.mcp_enabled, "Enable MCP Server (HTTP)")
                    .on_hover_text("Exposes CMon's MCP JSON-RPC 2.0 API at http://127.0.0.1:<port>/mcp while the GUI is running")
                    .changed()
                {
                    changed = true;
                    mcp_toggled = true;
                }
                ui.label("Port:");
                if ui
                    .add(TextEdit::singleline(&mut self.mcp_port).desired_width(60.0))
                    .changed()
                {
                    changed = true;
                }
                if mcp_toggled {
                    if self.mcp_enabled {
                        self.start_mcp_server();
                    } else {
                        self.stop_mcp_server();
                    }
                }
                if self.mcp_enabled {
                    let url = format!("http://127.0.0.1:{}/mcp", self.mcp_port.trim());
                    if ui.small_button("Restart").clicked() {
                        self.start_mcp_server();
                    }
                    if ui.small_button("Copy URL").clicked() {
                        ui.ctx().copy_text(url);
                    }
                }
                let st_col = if self.mcp_handle.is_some() { COL_RET } else { COL_DIM };
                ui.label(RichText::new(&self.mcp_status).small().monospace().color(st_col));
            });
            if ui
                .checkbox(
                    &mut self.hide_wine_exports,
                    "Hide ntdll.dll Wine exports (only target .exe)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.block_screenshot,
                    "Replace Screenshot / Capture (BitBlt, StretchBlt, PrintWindow, Clipboard, Magnifier)",
                )
                .changed()
            {
                changed = true;
            }
            if self.block_screenshot {
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    if ui
                        .radio_value(&mut self.screenshot_custom_enabled, false, "Black")
                        .changed()
                    {
                        changed = true;
                    }
                    if ui
                        .radio_value(&mut self.screenshot_custom_enabled, true, "Custom Image:")
                        .changed()
                    {
                        changed = true;
                    }
                    if ui
                        .add(
                            TextEdit::singleline(&mut self.screenshot_image_path)
                                .hint_text("/path/to/image.png")
                                .desired_width(220.0),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    if ui.small_button("Browse...").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Images", &["png", "jpg", "jpeg", "bmp", "webp"])
                            .pick_file()
                        {
                            self.screenshot_image_path = p.display().to_string();
                            self.screenshot_custom_enabled = true;
                            changed = true;
                        }
                    }
                });
            }
            if changed {
                self.save_startup_settings();
            }
            ui.label(
                RichText::new("Saved automatically to ~/.config/cmon/settings.json")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Dropped Files / Memory Dump")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut df_changed = false;
            if ui
                .checkbox(
                    &mut self.dump_mem_dll,
                    "Dump PE (DLL / EXE) from VirtualAlloc / VirtualProtect memory",
                )
                .on_hover_text("Automatically dump large executable private allocations and unbacked LoadLibrary callers into Dropped Files ([MEMDUMP])")
                .changed()
            {
                df_changed = true;
            }
            if ui
                .checkbox(
                    &mut self.clean_mem_dll,
                    "Clean dumped PE (DLL / EXE) (fix sections, ImageBase & IAT)",
                )
                .on_hover_text("Realign section raw offsets to VirtualAddress, update ImageBase to allocation base, and reset IAT FirstThunk <- OriginalFirstThunk")
                .changed()
            {
                df_changed = true;
            }
            if df_changed {
                self.save_startup_settings();
            }
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new("Trigger Detection")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            let mut trig_changed = false;
            if ui
                .checkbox(
                    &mut self.fake_vm,
                    "Fake VM (inject VirtualBox / VMware / vioserial registry flags)",
                )
                .changed()
            {
                trig_changed = true;
            }
            if ui
                .checkbox(
                    &mut self.fake_wine,
                    "Fake Wine (expose 100% Wine exports/flags to target)",
                )
                .changed()
            {
                trig_changed = true;
            }
            ui.checkbox(
                &mut self.fake_debugger,
                "Fake Debugger (return TRUE from IsDebuggerPresent to trigger anti-debug)",
            );
            if trig_changed {
                self.save_startup_settings();
            }
            ui.label(
                RichText::new("Intentionally exposes analysis flags to test how the target reacts.")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Network & TLS Diagnosis").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(false)
        .show(ui, |ui| {

        // Plugins section (mitmweb)
        let mitm_running = self
            .mitm_child
            .as_mut()
            .and_then(|c| c.try_wait().ok())
            .map(|st| st.is_none())
            .unwrap_or(false);
        if !mitm_running && self.mitm_child.is_some() {
            self.mitm_child = None;
            self.mitm_status = "Stopped".into();
            self.mitm_upstream_note.clear();
        }
        ui.label(
            RichText::new("Plugins")
                .strong()
                .color(COL_CALLER),
        );
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("mitmweb").strong().monospace().color(COL_CALLER));
                ui.separator();
                ui.checkbox(
                    &mut self.mitm_enabled,
                    "Enable on Run (app → mitmweb → proxy)",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Proxy Port:");
                ui.add(TextEdit::singleline(&mut self.mitm_port).desired_width(64.0));
                ui.label("Web UI Port:");
                ui.add(TextEdit::singleline(&mut self.mitm_web_port).desired_width(64.0));
                if mitm_running {
                    if ui.button("Stop mitmweb").clicked() {
                        self.stop_mitmweb();
                    }
                } else if ui.button("Start mitmweb").clicked() {
                    self.start_mitmweb();
                }
                if ui.button("Open Web UI").clicked() {
                    let wp = self.mitm_web_port.trim().parse::<u16>().unwrap_or(8081);
                    let url = format!("http://127.0.0.1:{}/?token=cmon", wp);
                    let _ = Command::new("xdg-open").arg(&url).spawn();
                }
            });
            let upstream_preview = if self.proxy_url.trim().is_empty() {
                "direct".to_string()
            } else {
                Self::split_proxy_auth(self.proxy_url.trim()).0
            };
            let port_disp = self.mitm_port.trim().parse::<u16>().unwrap_or(8080);
            ui.label(
                RichText::new(format!(
                    "Chain: Target App → 127.0.0.1:{} → {}",
                    port_disp, upstream_preview
                ))
                .monospace()
                .small()
                .color(COL_API),
            );
            let st_col = if mitm_running { COL_RET } else { COL_DIM };
            ui.label(
                RichText::new(format!("Status: {}", self.mitm_status))
                    .monospace()
                    .small()
                    .color(st_col),
            );
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Mock Certificate")
                        .strong()
                        .monospace()
                        .color(COL_CALLER),
                );
                ui.separator();
                ui.checkbox(
                    &mut self.mock_cert_enabled,
                    "Enable reporting-only override (CMON_MOCK_CERT)",
                );
                ui.checkbox(
                    &mut self.mock_cert_sync,
                    "Sync every cert with request",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Default (*):");
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_path)
                        .hint_text("/path/to/default-mock.pem (optional)")
                        .desired_width(280.0),
                );
                if ui.button("Browse...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Certificates", &["pem", "crt", "cer", "der"])
                        .pick_file()
                    {
                        self.mock_cert_path = p.display().to_string();
                        self.mock_cert_enabled = true;
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Per-Host Mappings (exact or *.domain wildcard):")
                    .small()
                    .color(COL_API),
            );
            let mut remove_idx: Option<usize> = None;
            for (idx, (host, path)) in self.mock_cert_maps.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}  →  {}", host, path))
                            .monospace()
                            .small()
                            .color(COL_RET),
                    );
                    if ui.small_button("×").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                self.mock_cert_maps.remove(idx);
            }
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_new_host)
                        .hint_text("tt.tt.com")
                        .desired_width(140.0),
                );
                ui.label("→");
                ui.add(
                    TextEdit::singleline(&mut self.mock_cert_new_path)
                        .hint_text("/path/to/a.pem")
                        .desired_width(210.0),
                );
                if ui.button("Browse").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Certificates", &["pem", "crt", "cer", "der"])
                        .pick_file()
                    {
                        self.mock_cert_new_path = p.display().to_string();
                    }
                }
                if ui.button("Add").clicked() {
                    let h = self.mock_cert_new_host.trim().to_string();
                    let p = self.mock_cert_new_path.trim().to_string();
                    if !h.is_empty() && !p.is_empty() {
                        if let Some(existing) = self
                            .mock_cert_maps
                            .iter_mut()
                            .find(|(eh, _)| eh.eq_ignore_ascii_case(&h))
                        {
                            existing.1 = p;
                        } else {
                            self.mock_cert_maps.push((h, p));
                        }
                        self.mock_cert_new_host.clear();
                        self.mock_cert_new_path.clear();
                        self.mock_cert_enabled = true;
                    }
                }
            });
            ui.label(
                RichText::new("Overrides WINHTTP_OPTION_SERVER_CERT_CONTEXT / WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT for testing only. Real TLS verification is NOT modified.")
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Real TLS Certificate Inspector")
                        .strong()
                        .monospace()
                        .color(COL_CALLER),
                );
                ui.separator();
                ui.label(
                    RichText::new("diagnostic only · strict CA verification")
                        .small()
                        .color(COL_DIM),
                );
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.insecure_tls, "Insecure TLS").on_hover_text(
                    "Accept untrusted/incomplete server certificate chains (WinHTTP 12045)",
                );
            });
            ui.horizontal(|ui| {
                ui.label("Host[:port]:");
                ui.add(
                    TextEdit::singleline(&mut self.cert_probe_target)
                        .hint_text("google.com")
                        .desired_width(200.0),
                );
                let fetch_btn = ui.add_enabled(
                    !self.cert_probe_busy,
                    egui::Button::new(if self.cert_probe_busy {
                        "Fetching..."
                    } else {
                        "Fetch & Report"
                    }),
                );
                if fetch_btn.clicked() {
                    let target = self.cert_probe_target.trim().to_string();
                    let (tx, rx) = mpsc::channel();
                    self.cert_probe_busy = true;
                    self.cert_probe_report = format!("Fetching certificate from {}...", target);
                    self.cert_probe_pem.clear();
                    self.cert_probe_rx = Some(rx);
                    thread::spawn(move || {
                        let _ = tx.send(crate::runner::fetch_real_cert(&target));
                    });
                }
                if ui
                    .add_enabled(!self.cert_probe_pem.is_empty(), egui::Button::new("Save PEM..."))
                    .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_file_name("server-cert.pem")
                        .add_filter("PEM Certificate", &["pem", "crt"])
                        .save_file()
                    {
                        match std::fs::write(&p, &self.cert_probe_pem) {
                            Ok(()) => self.log_console(format!("[cert] Saved PEM to {}", p.display())),
                            Err(e) => self.log_console(format!("[cert] Failed to save PEM: {}", e)),
                        }
                    }
                }
                if ui
                    .add_enabled(!self.cert_probe_pem.is_empty(), egui::Button::new("Use as Mock"))
                    .clicked()
                {
                    let safe_host = self
                        .cert_probe_target
                        .trim()
                        .replace([':', '/', '\\'], "_");
                    let path = crate::runner::cmon_cache_dir()
                        .join(format!("fetched-{}.pem", if safe_host.is_empty() { "server" } else { &safe_host }));
                    if std::fs::write(&path, &self.cert_probe_pem).is_ok() {
                        let host = self.cert_probe_target.trim();
                        let host_only = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
                        let p_str = path.display().to_string();
                        if !host_only.is_empty() {
                            if let Some(existing) = self
                                .mock_cert_maps
                                .iter_mut()
                                .find(|(eh, _)| eh.eq_ignore_ascii_case(host_only))
                            {
                                existing.1 = p_str.clone();
                            } else {
                                self.mock_cert_maps.push((host_only.to_string(), p_str.clone()));
                            }
                            self.log_console(format!("[cert] Mapped {} -> {}", host_only, p_str));
                        } else {
                            self.mock_cert_path = p_str;
                        }
                        self.mock_cert_enabled = true;
                    }
                }
            });
            if !self.cert_probe_report.is_empty() {
                egui::ScrollArea::vertical()
                    .id_salt("cert_probe_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut self.cert_probe_report.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(8),
                        );
                    });
            }
            if !self.captured_certs.is_empty() {
                ui.add_space(6.0);
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Auto-captured from Target ({}):",
                        self.captured_certs.len()
                    ))
                    .strong()
                    .small()
                    .color(COL_API),
                );
                let mut fetch_host: Option<String> = None;
                egui::ScrollArea::vertical()
                    .id_salt("captured_certs_scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for val in self.captured_certs.iter().rev() {
                            let host = val.get("host").and_then(|v| v.as_str()).unwrap_or("?");
                            let subj = val.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                            let iss = val.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
                            let proto = val.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
                            let cipher = val.get("cipher").and_then(|v| v.as_str()).unwrap_or("");
                            let bits = val.get("key_size").and_then(|v| v.as_u64()).unwrap_or(0);
                            let not_after = val.get("not_after").and_then(|v| v.as_str()).unwrap_or("");
                            let sha1 = val.get("sha1").and_then(|v| v.as_str()).unwrap_or("");
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{}  [{} {} {}b]", host, proto, cipher, bits))
                                        .monospace()
                                        .small()
                                        .color(COL_RET),
                                );
                                if !host.is_empty() && host != "?" && ui.small_button("Fetch PEM").clicked() {
                                    fetch_host = Some(host.to_string());
                                }
                            });
                            ui.label(
                                RichText::new(format!("  Subj: {} | Iss: {} | Exp: {} | SHA1: {}", subj, iss, not_after, sha1))
                                    .monospace()
                                    .small()
                                    .color(COL_DIM),
                            );
                        }
                    });
                if let Some(target) = fetch_host {
                    self.cert_probe_target = target.clone();
                    let (tx, rx) = mpsc::channel();
                    self.cert_probe_busy = true;
                    self.cert_probe_report = format!("Fetching certificate from {}...", target);
                    self.cert_probe_pem.clear();
                    self.cert_probe_rx = Some(rx);
                    thread::spawn(move || {
                        let _ = tx.send(crate::runner::fetch_real_cert(&target));
                    });
                }
            }
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Honeypots & Decoys").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(false)
        .show(ui, |ui| {

        ui.label(
            RichText::new("Create PC Trust (Honeypot)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Populates decoy personal-PC processes (chrome.exe, msedge.exe, OneDrive.exe, Spotify.exe, Steam.exe, Telegram.exe) and fake Chrome/Edge canary profiles (Cookies, Login Data, History, Local State) inside the sandbox to catch credential/cookie stealers.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            if ui
                .checkbox(
                    &mut self.pc_trust,
                    "Enable Create PC Trust (Chrome/Edge canary profiles + selected apps)",
                )
                .changed()
            {
                self.save_startup_settings();
            }
            let mut pc_changed = false;
            ui.horizontal_wrapped(|ui| {
                for (name, enabled) in &mut self.pc_trust_presets {
                    if ui
                        .checkbox(enabled, RichText::new(name.as_str()).monospace())
                        .changed()
                    {
                        pc_changed = true;
                    }
                }
            });
            if pc_changed {
                self.save_startup_settings();
            }
            if self.pc_trust {
                let armed_apps: Vec<&str> = self
                    .pc_trust_presets
                    .iter()
                    .filter(|(_, on)| *on)
                    .map(|(n, _)| n.as_str())
                    .collect();
                ui.label(
                    RichText::new(format!(
                        "Armed: {} + Chrome/Edge Cookies, Login Data, History, Local State",
                        if armed_apps.is_empty() {
                            "profiles only".into()
                        } else {
                            armed_apps.join(", ")
                        }
                    ))
                        .monospace()
                        .small()
                        .color(COL_RET),
                );
                let hit_col = if self.pc_trust_hits > 0 { COL_ERR } else { COL_DIM };
                let hit_txt = if self.pc_trust_hits > 0 {
                    format!(
                        "Stealer / Profile Access Detected: YES ({} events) | Last: {}",
                        self.pc_trust_hits, self.pc_trust_last_msg
                    )
                } else {
                    "Stealer / Profile Access Detected: none yet".into()
                };
                ui.label(RichText::new(hit_txt).monospace().small().color(hit_col));
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        ui.label(
            RichText::new("Fake Discord (RPC Pipe)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Spawns a fake Discord.exe inside the sandbox with a Chrome_WidgetWin_1 \"Discord\" window and named pipes \\\\.\\pipe\\discord-ipc-0 / discord-ipc-1. Logs all RPC frames live to the Console tab.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            let mut d_changed = false;
            if ui
                .checkbox(
                    &mut self.fake_discord,
                    "Enable Fake Discord (Discord.exe + \\\\.\\pipe\\discord-ipc-0 / 1)",
                )
                .changed()
            {
                d_changed = true;
            }
            ui.horizontal(|ui| {
                ui.label("Username:");
                if ui
                    .add(TextEdit::singleline(&mut self.fake_discord_user).desired_width(150.0))
                    .changed()
                {
                    d_changed = true;
                }
                ui.label("User ID:");
                if ui
                    .add(TextEdit::singleline(&mut self.fake_discord_id).desired_width(180.0))
                    .changed()
                {
                    d_changed = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Fake Token:");
                if ui
                    .add(
                        TextEdit::singleline(&mut self.fake_discord_token)
                            .hint_text("CMONFAKE.DUMMYTOKEN.NOTAREALDISCORDTOKEN")
                            .desired_width(360.0),
                    )
                    .changed()
                {
                    d_changed = true;
                }
            });
            ui.horizontal(|ui| {
                ui.label("Avatar Hash:");
                if ui
                    .add(
                        TextEdit::singleline(&mut self.fake_discord_avatar)
                            .hint_text("0 or avatar hash")
                            .desired_width(180.0),
                    )
                    .changed()
                {
                    d_changed = true;
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Guilds:").strong().small().color(COL_CALLER));
                if ui.small_button("+ Add Guild").clicked() {
                    let n = self.fake_discord_guilds.len() + 1;
                    self.fake_discord_guilds.push((
                        format!("Server {}", n),
                        format!("1111111111111111{:02}", n),
                    ));
                    d_changed = true;
                }
            });
            let mut del_guild: Option<usize> = None;
            let guilds_len = self.fake_discord_guilds.len();
            for (i, (gname, gid)) in self.fake_discord_guilds.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    if ui.add(TextEdit::singleline(gname).hint_text("Guild Name").desired_width(140.0)).changed() {
                        d_changed = true;
                    }
                    if ui.add(TextEdit::singleline(gid).hint_text("Guild ID").desired_width(180.0)).changed() {
                        d_changed = true;
                    }
                    if guilds_len > 1 && ui.small_button("×").clicked() {
                        del_guild = Some(i);
                    }
                });
            }
            if let Some(i) = del_guild {
                self.fake_discord_guilds.remove(i);
                d_changed = true;
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Channels:").strong().small().color(COL_CALLER));
                if ui.small_button("+ Add Channel").clicked() {
                    let n = self.fake_discord_channels.len() + 1;
                    self.fake_discord_channels.push((
                        format!("channel-{}", n),
                        format!("2222222222222222{:02}", n),
                    ));
                    d_changed = true;
                }
            });
            let mut del_chan: Option<usize> = None;
            let chans_len = self.fake_discord_channels.len();
            for (i, (cname, cid)) in self.fake_discord_channels.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    if ui.add(TextEdit::singleline(cname).hint_text("Channel Name").desired_width(140.0)).changed() {
                        d_changed = true;
                    }
                    if ui.add(TextEdit::singleline(cid).hint_text("Channel ID").desired_width(180.0)).changed() {
                        d_changed = true;
                    }
                    if chans_len > 1 && ui.small_button("×").clicked() {
                        del_chan = Some(i);
                    }
                });
            }
            if let Some(i) = del_chan {
                self.fake_discord_channels.remove(i);
                d_changed = true;
            }
            if d_changed {
                self.save_startup_settings();
            }
            if self.fake_discord {
                ui.label(
                    RichText::new(format!(
                        "Armed: Discord.exe (user=\"{}\", id={}, avatar={}, {} guild(s), {} channel(s)) + LevelDB token/email/phone canaries → \\\\.\\pipe\\discord-ipc-0..9",
                        self.fake_discord_user,
                        self.fake_discord_id,
                        self.fake_discord_avatar,
                        self.fake_discord_guilds.len(),
                        self.fake_discord_channels.len()
                    ))
                    .monospace()
                    .small()
                    .color(COL_RET),
                );
                let hit_col = if self.discord_call_count > 0 { COL_RET } else { COL_DIM };
                let hit_txt = if self.discord_call_count > 0 {
                    format!(
                        "App called Fake Discord: YES ({} events) | Last: {}",
                        self.discord_call_count,
                        self.discord_last_msg
                    )
                } else {
                    "App called Fake Discord: no calls yet".into()
                };
                ui.label(RichText::new(hit_txt).monospace().small().color(hit_col));
            }
        });
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);

        ui.label(
            RichText::new("Fake Processes (Injectable Decoys)")
                .strong()
                .color(COL_CALLER),
        );
        ui.label(
            RichText::new("Spawns harmless decoy .exe processes inside the isolated sandbox so any OpenProcess / VirtualAllocEx / WriteProcessMemory / CreateRemoteThread calls targeting them are recorded live.")
                .small()
                .color(COL_DIM),
        );
        ui.group(|ui| {
            let mut decoy_changed = false;
            ui.horizontal_wrapped(|ui| {
                for (name, enabled) in &mut self.decoy_presets {
                    if ui
                        .checkbox(enabled, RichText::new(name.as_str()).monospace())
                        .changed()
                    {
                        decoy_changed = true;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Custom .exe:");
                ui.add(
                    TextEdit::singleline(&mut self.decoy_custom_input)
                        .hint_text("e.g. game.exe")
                        .desired_width(180.0),
                );
                if ui.button("Summon / Add").clicked() {
                    let mut n = self.decoy_custom_input.trim().to_string();
                    if !n.is_empty() {
                        if !n.to_lowercase().ends_with(".exe") {
                            n.push_str(".exe");
                        }
                        if let Some((_, on)) = self
                            .decoy_presets
                            .iter_mut()
                            .find(|(existing, _)| existing.eq_ignore_ascii_case(&n))
                        {
                            *on = true;
                        } else {
                            self.decoy_presets.push((n, true));
                        }
                        self.decoy_custom_input.clear();
                        decoy_changed = true;
                    }
                }
                if ui.small_button("Disable All").clicked() {
                    for (_, on) in &mut self.decoy_presets {
                        *on = false;
                    }
                    decoy_changed = true;
                }
            });
            if decoy_changed {
                self.save_startup_settings();
            }
            let active_decoys: Vec<&str> = self
                .decoy_presets
                .iter()
                .filter(|(_, on)| *on)
                .map(|(n, _)| n.as_str())
                .collect();
            if !active_decoys.is_empty() {
                ui.label(
                    RichText::new(format!("Armed for next run: {}", active_decoys.join(", ")))
                        .monospace()
                        .small()
                        .color(COL_RET),
                );
            }
        });
        ui.add_space(10.0);
        });
        ui.add_space(4.0);
        egui::CollapsingHeader::new(
            RichText::new("Sandbox Registry Profile").strong().size(15.0).color(COL_ACCENT),
        )
        .default_open(true)
        .show(ui, |ui| {

        ui.horizontal(|ui| {
            ui.checkbox(&mut self.apply_reg_profile, "Apply on Run");
            if ui.button("Randomize All").clicked() {
                self.randomize_reg_profile();
            }
            if ui.button("Export .reg").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("sandbox_profile.reg")
                    .add_filter("Windows Registry", &["reg"])
                    .save_file()
                {
                    let _ = std::fs::write(&path, self.build_reg_text());
                    self.log_console(format!("[tools] Exported registry file to {}", path.display()));
                }
            }
            if ui.button("Copy .reg").clicked() {
                ui.ctx().copy_text(self.build_reg_text());
            }
        });
        ui.label(
            RichText::new("Applied strictly inside the isolated bwrap Wine prefix before the target .exe launches.")
                .small()
                .color(COL_DIM),
        );
        ui.separator();

        ui.add_space(6.0);
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Default / Backup Profiles").strong().color(COL_CALLER));
                if let Some(ref def) = self.default_reg_profile {
                    ui.label(
                        RichText::new(format!("(Default: {})", def))
                            .small()
                            .monospace()
                            .color(COL_RET),
                    );
                } else {
                    ui.label(RichText::new("(No default set)").small().color(COL_DIM));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Name:");
                ui.add(
                    TextEdit::singleline(&mut self.reg_profile_name_input)
                        .hint_text("e.g. pc-backup-1")
                        .desired_width(180.0),
                );
                if ui.button("Backup / Save").clicked() {
                    let name = self.reg_profile_name_input.trim().to_string();
                    if !name.is_empty() {
                        let snap = self.snapshot_reg_profile(name.clone());
                        if let Some(existing) = self.reg_profiles.iter_mut().find(|p| p.name == name) {
                            *existing = snap;
                        } else {
                            self.reg_profiles.push(snap);
                        }
                        self.save_reg_profiles();
                        self.log_console(format!("[tools] Saved registry profile '{}'", name));
                    }
                }
            });
            if !self.reg_profiles.is_empty() {
                ui.add_space(4.0);
                let mut load_prof: Option<RegProfile> = None;
                let mut set_def: Option<String> = None;
                let mut clear_def = false;
                let mut del_name: Option<String> = None;
                for prof in &self.reg_profiles {
                    let is_def = self.default_reg_profile.as_deref() == Some(prof.name.as_str());
                    ui.horizontal(|ui| {
                        let label = if is_def {
                            format!("★ {}", prof.name)
                        } else {
                            prof.name.clone()
                        };
                        ui.label(
                            RichText::new(label)
                                .monospace()
                                .strong()
                                .color(if is_def { COL_RET } else { COL_API }),
                        );
                        ui.label(
                            RichText::new(format!("{} | {}", prof.computer_name, prof.machine_guid))
                                .small()
                                .monospace()
                                .color(COL_DIM),
                        );
                        if ui.small_button("Load").clicked() {
                            load_prof = Some(prof.clone());
                        }
                        if is_def {
                            if ui.small_button("Unset Default").clicked() {
                                clear_def = true;
                            }
                        } else if ui.small_button("Set Default").clicked() {
                            set_def = Some(prof.name.clone());
                        }
                        if ui.small_button("Delete").clicked() {
                            del_name = Some(prof.name.clone());
                        }
                    });
                }
                if let Some(p) = load_prof {
                    self.apply_reg_profile_struct(&p);
                    self.reg_profile_name_input = p.name.clone();
                    self.apply_reg_profile = true;
                    self.log_console(format!("[tools] Loaded registry profile '{}'", p.name));
                }
                if let Some(name) = set_def {
                    self.default_reg_profile = Some(name.clone());
                    self.save_startup_settings();
                    self.log_console(format!("[tools] Default registry profile set to '{}'", name));
                }
                if clear_def {
                    self.default_reg_profile = None;
                    self.save_startup_settings();
                    self.log_console("[tools] Cleared default registry profile");
                }
                if let Some(name) = del_name {
                    self.reg_profiles.retain(|p| p.name != name);
                    self.save_reg_profiles();
                    if self.default_reg_profile.as_deref() == Some(name.as_str()) {
                        self.default_reg_profile = None;
                        self.save_startup_settings();
                    }
                    self.log_console(format!("[tools] Deleted registry profile '{}'", name));
                }
            }
        });

        ui.add_space(6.0);
        // Hardware Registry Profile fields (inside outer tools_scroll)
        {
            ui.group(|ui| {
                ui.label(RichText::new("SOFTWARE\\Microsoft\\Cryptography").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("MachineGuid:"));
                    ui.add(TextEdit::singleline(&mut self.reg_machine_guid).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("ProductId:"));
                    ui.add(TextEdit::singleline(&mut self.reg_product_id).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("SYSTEM\\CurrentControlSet\\Control\\ComputerName").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("ComputerName:"));
                    ui.add(TextEdit::singleline(&mut self.reg_computer_name).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.label(RichText::new("HARDWARE\\DESCRIPTION\\System\\BIOS").strong().monospace().color(COL_CALLER));
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BIOSVendor:"));
                    ui.add(TextEdit::singleline(&mut self.reg_bios_vendor).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("SystemManufacturer:"));
                    ui.add(TextEdit::singleline(&mut self.reg_sys_manufacturer).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("SystemProductName:"));
                    ui.add(TextEdit::singleline(&mut self.reg_sys_product).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BaseBoardProduct:"));
                    ui.add(TextEdit::singleline(&mut self.reg_board_product).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BaseBoardSerialNumber:"));
                    ui.add(TextEdit::singleline(&mut self.reg_board_serial).desired_width(340.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([165.0, 20.0], egui::Label::new("BIOSVersion:"));
                    ui.add(TextEdit::singleline(&mut self.reg_bios_version).desired_width(340.0));
                });
            });
            ui.add_space(6.0);
            egui::CollapsingHeader::new(RichText::new("Preview (.reg)").strong().size(12.0))
                .default_open(false)
                .show(ui, |ui| {
                    ui.label(RichText::new(self.build_reg_text()).monospace().size(11.5).color(COL_DIM));
                });
        }
        });
        });
    }

}
