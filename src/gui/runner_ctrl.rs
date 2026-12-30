use super::*;

impl CMonApp {
    pub(super) fn log_console(&mut self, line: impl Into<String>) {
        self.console_lines.push(line.into());
        if self.console_lines.len() > 2000 {
            let drain = self.console_lines.len() - 2000;
            self.console_lines.drain(0..drain);
        }
    }

    pub(super) fn open_exe_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Windows Executable", &["exe", "EXE"])
            .add_filter("All Files", &["*"])
            .pick_file()
        {
            if !self.running {
                if self.show_load_popup {
                    self.pending_load_exe = Some(path);
                } else {
                    self.run_target_exe(path);
                }
            }
        }
    }

    pub(super) fn find_mitmweb() -> Option<PathBuf> {
        if let Some(home) = std::env::var_os("HOME") {
            let local = PathBuf::from(home).join(".local/bin/mitmweb");
            if local.is_file() {
                return Some(local);
            }
        }
        let out = Command::new("which").arg("mitmweb").output().ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }

    /// Splits `scheme://user:pass@host:port` into `(scheme://host:port, Some("user:pass"))`.
    pub(super) fn split_proxy_auth(raw: &str) -> (String, Option<String>) {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(idx) = trimmed.find("://") {
            (&trimmed[..idx + 3], &trimmed[idx + 3..])
        } else {
            ("http://", trimmed)
        };
        if let Some(at) = rest.rfind('@') {
            let auth = &rest[..at];
            let host = &rest[at + 1..];
            if !auth.is_empty() && !host.is_empty() {
                return (format!("{}{}", scheme, host), Some(auth.to_string()));
            }
        }
        (format!("{}{}", scheme, rest), None)
    }

    pub(super) fn stop_mitmweb(&mut self) {
        if let Some(mut child) = self.mitm_child.take() {
            let _ = child.kill();
            let _ = child.wait();
            self.log_console("[mitmweb] Stopped");
        }
        self.mitm_status = "Stopped".into();
        self.mitm_upstream_note.clear();
    }

    pub(super) fn pick_free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
            .unwrap_or(8080)
    }

    pub(super) fn start_mitmweb(&mut self) {
        self.stop_mitmweb();
        let Some(bin) = Self::find_mitmweb() else {
            self.mitm_status = "Error: mitmweb not found".into();
            self.log_console("[mitmweb] Not found (expected in PATH or ~/.local/bin/mitmweb)");
            return;
        };
        let port = Self::pick_free_port();
        let mut web_port = Self::pick_free_port();
        if web_port == port {
            web_port = port.saturating_add(1);
        }
        self.mitm_port = port.to_string();
        self.mitm_web_port = web_port.to_string();
        let upstream_raw = self.proxy_url.trim().to_string();

        let mut cmd = Command::new(&bin);
        cmd.args([
            "--listen-host",
            "127.0.0.1",
            "--web-host",
            "127.0.0.1",
            "--web-port",
            &web_port.to_string(),
            "--set",
            "web_password=cmon",
            "--no-web-open-browser",
        ]);
        let note = if !upstream_raw.is_empty() {
            let (clean, auth) = Self::split_proxy_auth(&upstream_raw);
            cmd.args(["--mode", &format!("upstream:{}@{}", clean, port)]);
            if let Some(a) = auth {
                cmd.args(["--upstream-auth", &a]);
            }
            clean
        } else {
            cmd.args(["--listen-port", &port.to_string()]);
            "direct".into()
        };
        cmd.stdout(Stdio::null()).stderr(Stdio::inherit());

        match cmd.spawn() {
            Ok(mut child) => {
                // Wait briefly for mitmweb to finish binding its proxy port before launching the target.
                let addr = format!("127.0.0.1:{}", port);
                let deadline = Instant::now() + Duration::from_millis(1500);
                loop {
                    if let Ok(Some(status)) = child.try_wait() {
                        self.mitm_status = format!("Exited: {status}");
                        self.log_console(format!("[error] mitmweb exited during startup: {status}. Check terminal stderr."));
                        return;
                    }
                    if std::net::TcpStream::connect(&addr).is_ok() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        self.mitm_child = Some(child);
                        self.mitm_status = "Startup unconfirmed".into();
                        self.log_console("[error] mitmweb did not accept a TCP connection within 1.5 s. Check terminal stderr.");
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                self.mitm_child = Some(child);
                self.mitm_upstream_note = note.clone();
                self.mitm_status = format!(
                    "Running — 127.0.0.1:{} → {} (UI: http://127.0.0.1:{}  password: cmon)",
                    port, note, web_port
                );
                self.log_console(format!(
                    "[mitmweb] Started on 127.0.0.1:{} → {} (Web UI: http://127.0.0.1:{}/?token=cmon  password: cmon)",
                    port, note, web_port
                ));
            }
            Err(e) => {
                self.mitm_status = format!("Failed: {}", e);
                self.log_console(format!("[mitmweb] Failed to start: {}", e));
            }
        }
    }

    pub(super) fn clear_session_state(&mut self) {
        self.reset_views();
        self.console_lines.clear();
        self.calls.clear();
        self.flows.clear();
        self.open_calls.clear();
        self.total_seen_calls = 0;
        self.dropped_old_calls = 0;
        self.api_counts.clear();
        self.caller_counts.clear();
        self.dll_counts.clear();
        self.tid_counts.clear();
        self.gle_counts.clear();
        self.top_apis.clear();
        self.top_callers.clear();
        self.top_dlls.clear();
        self.top_tids.clear();
        self.top_gle.clear();
        self.error_count = 0;
        self.selected_call_id = None;
        self.cached_indices.clear();
        self.cached_calls_len = usize::MAX;
        self.cached_summary = crate::summary::TargetSummary::default();
        self.dirty_summary = true;
        self.dropped_files.clear();
        self.dropped_preview.clear();
        self.dropped_preview_title.clear();
        self.active_prefix_dir = None;
        self.captured_certs.clear();
        self.synced_cert_hosts.clear();
        self.discord_call_count = 0;
        self.discord_last_msg.clear();
        self.pc_trust_hits = 0;
        self.pc_trust_last_msg.clear();
        self.dk_findings.clear();
        self.dk_job = None;
        self.dk_status = "Ready".into();
    }

    pub(super) fn run_target_exe(&mut self, path: PathBuf) {
        if self.running {
            return;
        }
        self.exe_path = path.display().to_string();
        let session_dir = crate::runner::cmon_cache_dir().join(format!("live-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&session_dir);
        let log_file = session_dir.join("trace.jsonl");
        self.trace_path = log_file.display().to_string();
        self.clear_session_state();
        self.start_run();
    }

    pub(super) fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            if let Some(path) = file.path {
                if !self.running {
                    if self.show_load_popup {
                        self.pending_load_exe = Some(path);
                    } else {
                        self.run_target_exe(path);
                    }
                }
                break;
            }
        }
    }

    pub(super) fn render_load_popup(&mut self, ctx: &egui::Context) {
        let Some(pending_path) = self.pending_load_exe.clone() else {
            return;
        };
        let fname = pending_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| pending_path.display().to_string());

        let mut do_run = false;
        let mut do_cancel = false;

        // Dim backdrop behind modal
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("load_popup_backdrop"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                ui.painter().rect_filled(
                    screen,
                    0.0,
                    Color32::from_rgba_unmultiplied(10, 11, 14, 175),
                );
                let _ = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            });

        egui::Window::new(format!("Load Executable — {}", fname))
            .id(egui::Id::new("load_executable_modal"))
            .order(egui::Order::Tooltip)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .fixed_size(egui::vec2(560.0, 0.0))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(pending_path.display().to_string())
                        .monospace()
                        .small()
                        .color(COL_DIM),
                );
                ui.separator();

                // Quick DLL preset + filter
                ui.horizontal(|ui| {
                    ui.label("Preset:");
                    let prev = self.preset_idx;
                    egui::ComboBox::from_id_salt("popup_dll_preset")
                        .selected_text(PRESETS[self.preset_idx].0)
                        .width(120.0)
                        .show_ui(ui, |ui| {
                            for (i, (label, _)) in PRESETS.iter().enumerate() {
                                ui.selectable_value(&mut self.preset_idx, i, *label);
                            }
                        });
                    if self.preset_idx != prev {
                        self.dll_filter = PRESETS[self.preset_idx].1.to_string();
                    }
                    ui.label("DLLs:");
                    ui.add(TextEdit::singleline(&mut self.dll_filter).desired_width(240.0));
                });

                ui.add_space(6.0);
                ui.columns(2, |cols| {
                    cols[0].label(RichText::new("Network & Sandbox").strong().color(COL_CALLER));
                    cols[0].checkbox(&mut self.allow_net, "Allow Network");
                    cols[0].checkbox(&mut self.mitm_enabled, "Use mitmweb Proxy");
                    cols[0].checkbox(&mut self.insecure_tls, "Insecure TLS")
                        .on_hover_text("Accept untrusted/incomplete server certificate chains (WinHTTP 12045)");
                    cols[0].checkbox(&mut self.mock_cert_enabled, "Mock Cert");
                    cols[0].checkbox(&mut self.hide_wine_exports, "Hide ntdll Wine exports");
                    cols[0].checkbox(&mut self.apply_reg_profile, "Apply Sandbox Registry Profile");
                    cols[0].checkbox(&mut self.trace_children, "Trace Children (all processes)");

                    cols[1].label(RichText::new("Dump, Privacy & Decoys").strong().color(COL_CALLER));
                    cols[1].checkbox(&mut self.block_screenshot, "Replace Screenshot / Capture");
                    cols[1].checkbox(&mut self.dump_mem_dll, "Dump PE (DLL / EXE) from memory");
                    cols[1].checkbox(&mut self.clean_mem_dll, "Clean dumped PE (fix IAT / base)");
                    cols[1].checkbox(&mut self.fake_discord, "Fake Discord");
                    cols[1].checkbox(&mut self.pc_trust, "Create PC Trust");
                    cols[1].checkbox(&mut self.fake_debugger, "Fake Debugger");
                    cols[1].checkbox(&mut self.fake_vm, "Fake VM");
                    cols[1].checkbox(&mut self.fake_wine, "Fake Wine");
                });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    let run_btn = egui::Button::new(
                        RichText::new("  ▶ Load & Run  ").strong().color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(38, 128, 72))
                    .min_size(egui::vec2(128.0, 28.0));
                    if ui.add(run_btn).clicked() {
                        do_run = true;
                    }
                    if ui
                        .add(egui::Button::new("  Cancel  ").min_size(egui::vec2(88.0, 28.0)))
                        .clicked()
                    {
                        do_cancel = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.mitm_enabled && !self.proxy_url.trim().is_empty() {
                            ui.label(
                                RichText::new(format!("Proxy: {}", self.proxy_url.trim()))
                                    .monospace()
                                    .small()
                                    .color(COL_RET),
                            );
                        }
                    });
                });
            });

        if do_run {
            self.pending_load_exe = None;
            self.save_startup_settings();
            self.run_target_exe(pending_path);
        } else if do_cancel {
            self.pending_load_exe = None;
        }
    }

    pub(super) fn reset_views(&mut self) {
        // A result from a different trace must never replace this trace's views.
        self.summary_job = None;
        self.flow_job = None;
        self.selected_index = None;
        self.cached_summary = Default::default();
        self.dirty_summary = true;
        self.dirty_flows = false;
    }

    pub(super) fn load_trace(&mut self) {
        let path = PathBuf::from(self.trace_path.trim());
        match load_paired_calls(&path) {
            Ok((calls, skipped)) => {
                self.reset_views();
                self.flows = build_value_flows(&calls);
                self.recompute_stats(&calls);
                let total = calls.len();
                let active_flows = self.flows.iter().filter(|f| !f.uses.is_empty()).count();
                self.selected_call_id = calls.first().map(|c| c.id);
                self.cached_calls_len = usize::MAX;
                self.calls = calls.into_iter().map(Arc::new).collect();
                self.skipped = skipped;
                self.status_msg = format!("{} calls | {} flows", total, active_flows);
                self.log_console(format!(
                    "[trace] Loaded {} calls ({} flows) from {}",
                    total,
                    active_flows,
                    path.display()
                ));
            }
            Err(e) => {
                self.status_msg = "LOAD ERROR".into();
                self.log_console(format!("[error] {}", e));
            }
        }
    }

    pub(super) fn recompute_stats(&mut self, calls: &[PairedCall]) {
        self.api_counts.clear();
        self.dll_counts.clear();
        self.caller_counts.clear();
        self.tid_counts.clear();
        self.gle_counts.clear();
        let mut errors = 0usize;

        for c in calls {
            *self.api_counts.entry(c.full_name()).or_default() += 1;
            *self.dll_counts.entry(c.dll.clone()).or_default() += 1;
            *self.caller_counts.entry(c.caller_mod.clone()).or_default() += 1;
            *self.tid_counts.entry(c.tid).or_default() += 1;
            if let Some(g) = c.gle {
                if g != 0 {
                    errors += 1;
                    *self.gle_counts.entry(g).or_default() += 1;
                }
            }
        }

        self.error_count = errors;
        self.sort_top_lists();
    }

    pub(super) fn sort_top_lists(&mut self) {
        let mut apis: Vec<_> = self.api_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        apis.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_apis = apis;

        let mut callers: Vec<_> = self.caller_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        callers.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_callers = callers;

        let mut dlls: Vec<_> = self.dll_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        dlls.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_dlls = dlls;

        let mut tids: Vec<_> = self.tid_counts.iter().map(|(k, v)| (*k, *v)).collect();
        tids.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_tids = tids;

        let mut gles: Vec<_> = self.gle_counts.iter().map(|(k, v)| (*k, *v)).collect();
        gles.sort_by(|a, b| b.1.cmp(&a.1));
        self.top_gle = gles;
    }

    pub(super) fn start_run(&mut self) {
        if self.running {
            return;
        }
        let exe = self.exe_path.trim().to_string();
        if exe.is_empty() {
            self.open_exe_dialog();
            return;
        }
        if !PathBuf::from(&exe).is_file() {
            self.log_console(format!("[error] Target not found: {}", exe));
            self.status_msg = "TARGET NOT FOUND".into();
            return;
        }

        let log_path = if self.trace_path.trim().is_empty() {
            let session_dir = crate::runner::cmon_cache_dir().join(format!("live-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&session_dir);
            let p = session_dir.join("trace.jsonl");
            self.trace_path = p.display().to_string();
            p
        } else {
            let p = PathBuf::from(self.trace_path.trim());
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            p
        };

        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&log_path)
        {
            Ok(file) => file,
            Err(err) => {
                self.log_console(format!("[error] Cannot open trace {}: {err}", log_path.display()));
                self.status_msg = "TRACE ERROR".into();
                return;
            }
        };

        // Clear stale state & sidecar files from any previous run in the same session folder.
        self.clear_session_state();
        let _ = std::fs::remove_file(format!("{}.certs.jsonl", log_path.display()));
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::remove_file(parent.join("discord_ipc.log"));
            let snap_dir = parent.join("snapshots");
            if snap_dir.is_dir() {
                let _ = std::fs::remove_dir_all(&snap_dir);
            }
            let _ = std::fs::create_dir_all(&snap_dir);
        }

        let filter = self.dll_filter.trim().to_string();
        let allow_net = self.allow_net;
        let proxy_url = if self.mitm_enabled {
            let mitm_alive = self
                .mitm_child
                .as_mut()
                .and_then(|c| c.try_wait().ok())
                .map(|st| st.is_none())
                .unwrap_or(false);
            if !mitm_alive {
                self.start_mitmweb();
            }
            if self.mitm_child.is_none() {
                self.status_msg = "PLUGIN STARTUP FAILED".into();
                return;
            }
            let port = self.mitm_port.trim().parse::<u16>().unwrap_or(8080);
            format!("http://127.0.0.1:{}", port)
        } else {
            self.proxy_url.trim().to_string()
        };
        let fake_debugger = self.fake_debugger;
        let insecure_tls = self.insecure_tls;
        let block_screenshot = self.block_screenshot;
        let reg_path = if self.apply_reg_profile || self.fake_vm {
            let p = std::env::temp_dir().join(format!("cmon-reg-{}.reg", std::process::id()));
            let _ = std::fs::write(&p, self.build_reg_text());
            Some(p)
        } else {
            None
        };
        let fake_processes: Vec<String> = self
            .decoy_presets
            .iter()
            .filter(|(_, on)| *on)
            .map(|(name, _)| name.clone())
            .collect();
        let mitm_ca_cert = if self.mitm_enabled {
            std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".mitmproxy/mitmproxy-ca-cert.pem"))
                .filter(|p| p.is_file())
        } else {
            None
        };
        let persistent_pfx = self.active_pc_profile.as_deref().map(|name| {
            let dir = Self::pc_profile_dir(name);
            let _ = std::fs::create_dir_all(&dir);
            dir
        });
        let cfg = crate::runner::RunConfig {
            exe: PathBuf::from(&exe),
            args: Vec::new(),
            log_path: log_path.clone(),
            proton_dir: None,
            prefix_dir: persistent_pfx,
            filter: if filter.is_empty() { None } else { Some(filter) },
            exclude: None,
            include_ntdll: false,
            trace_all: self.trace_children,
            use_dxvk: true,
            allow_net,
            show_display: true,
            capture_terminal_stderr: true,
            use_xvfb: false,
            proxy_url: if proxy_url.is_empty() { None } else { Some(proxy_url) },
            reg_file: reg_path,
            fake_debugger,
            insecure_tls,
            block_screenshot,
            screenshot_image: if self.screenshot_custom_enabled
                && !self.screenshot_image_path.trim().is_empty()
            {
                let p = PathBuf::from(self.screenshot_image_path.trim());
                if p.is_file() { Some(p) } else { None }
            } else {
                None
            },
            fake_processes,
            fake_discord: self.fake_discord,
            fake_discord_user: self.fake_discord_user.clone(),
            fake_discord_id: self.fake_discord_id.clone(),
            fake_discord_token: self.fake_discord_token.clone(),
            fake_discord_avatar: self.fake_discord_avatar.clone(),
            fake_discord_guild_id: self.fake_discord_guild_id.clone(),
            fake_discord_guild_name: self.fake_discord_guild_name.clone(),
            fake_discord_channel_id: self.fake_discord_channel_id.clone(),
            fake_discord_channel_name: self.fake_discord_channel_name.clone(),
            fake_discord_guilds: self.fake_discord_guilds.clone(),
            fake_discord_channels: self.fake_discord_channels.clone(),
            dump_mem_dll: self.dump_mem_dll,
            clean_mem_dll: self.clean_mem_dll,
            pc_trust: self.pc_trust,
            pc_trust_apps: self
                .pc_trust_presets
                .iter()
                .filter(|(_, on)| *on)
                .map(|(n, _)| n.clone())
                .collect(),
            mitm_ca_cert,
            mock_cert: if self.mock_cert_enabled && !self.mock_cert_path.trim().is_empty() {
                let p = PathBuf::from(self.mock_cert_path.trim());
                if p.is_file() { Some(p) } else { None }
            } else {
                None
            },
            mock_certs: if self.mock_cert_enabled || self.mock_cert_sync {
                self.mock_cert_maps
                    .iter()
                    .filter_map(|(h, p)| {
                        let h = h.trim();
                        let pb = PathBuf::from(p.trim());
                        if !h.is_empty() && pb.is_file() {
                            Some((h.to_string(), pb))
                        } else {
                            None
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            },
            mock_cert_sync: self.mock_cert_sync,
            hide_wine_exports: self.hide_wine_exports && !self.fake_wine,
            launch_via_explorer: self.launch_via_explorer,
        };

        let (tx, rx) = mpsc::sync_channel(32);
        let (done_tx, done_rx) = mpsc::channel();
        self.running = true;
        self.run_exit_code = None;
        self.cert_log_path = Some(PathBuf::from(format!("{}.certs.jsonl", log_path.display())));
        self.cert_log_offset = 0;
        self.discord_log_path = log_path.parent().map(|p| p.join("discord_ipc.log"));
        self.discord_log_offset = 0;
        self.discord_call_count = 0;
        self.discord_last_msg.clear();
        self.pc_trust_hits = 0;
        self.pc_trust_last_msg.clear();
        self.dk_findings.clear();
        self.dk_job = None;
        self.dk_status = "Ready".into();
        self.captured_certs.clear();
        self.synced_cert_hosts.clear();
        self.last_summary_update = Instant::now() - Duration::from_secs(1);
        self.last_flow_update = self.last_summary_update;
        self.run_rx = Some(rx);
        self.center_tab = CenterTab::Trace;
        self.status_msg = "TRACING LIVE".into();
        self.log_console(format!(
            "[run] Live tracing {} directly via GE-Proton11-19 + bwrap...",
            exe
        ));

        // Deliver completion after the last read, even for runs shorter than one poll.
        let tx_tail = tx.clone();
        thread::spawn(move || {
            let mut reader = BufReader::with_capacity(64 * 1024, file);
            let mut pending = Vec::new();
            loop {
                let finished = match done_rx.recv_timeout(Duration::from_millis(60)) {
                    Ok(event) => Some(event),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                };
                let finished = match read_trace_batch(&mut reader, &mut pending, &tx_tail) {
                    Ok(()) => finished,
                    Err(err) => {
                        let msg = RunEvent::Log(format!("[error] Trace read: {err}"));
                        if tx_tail.send(msg).is_err() {
                            return;
                        }
                        finished.or_else(|| done_rx.recv().ok())
                    }
                };
                if let Some(event) = finished {
                    let _ = tx_tail.send(event);
                    return;
                }
            }
        });

        thread::spawn(move || {
            let mut prep = match crate::runner::prepare_bwrap_command(&cfg) {
                Ok(p) => p,
                Err(e) => {
                    let _ = done_tx.send(RunEvent::Finished {
                        exit_code: None,
                        error: Some(e),
                    });
                    return;
                }
            };
            if let Some(mut rcmd) = prep.reg_import_cmd.take() {
                let _ = rcmd.status();
            }
            prep.cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let prefix_dir = prep.prefix_dir.clone();
            let mut child: Child = match prep.cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    if let Some(tmp) = prep.temp_prefix {
                        let _ = std::fs::remove_dir_all(tmp);
                    }
                    let _ = done_tx.send(RunEvent::Finished {
                        exit_code: None,
                        error: Some(format!("Failed to launch bwrap: {}", e)),
                    });
                    return;
                }
            };

            let _ = tx.send(RunEvent::Started {
                pid: child.id(),
                prefix_dir,
            });

            if let Some(stdout) = child.stdout.take() {
                let tx_out = tx.clone();
                thread::spawn(move || {
                    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                        let _ = tx_out.send(RunEvent::Log(line));
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx_err = tx.clone();
                thread::spawn(move || {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if log_stderr(&tx_err, &line).is_err() {
                            break;
                        }
                    }
                });
            }

            let status = if let Some(log) = prep.terminal_log {
                wait_with_terminal_log(&mut child, log, &tx)
            } else {
                child.wait()
            };
            // Keep temp_prefix alive so the user can inspect/dump dropped files
            // until the next run or CMon Pro restart (cleanup_stale_prefixes removes it).
            let _ = prep.temp_prefix;
            let exit_code = status.ok().and_then(|s| s.code());
            let _ = done_tx.send(RunEvent::Finished {
                exit_code,
                error: None,
            });
        });
    }

    pub(super) fn apply_raw_events(&mut self, events: Vec<RawEvent>) {
        const MAX_KEEP: usize = 1_000_000;
        for ev in events {
            if ev.ev == "call" {
                self.total_seen_calls += 1;
                if self.calls.len() >= MAX_KEEP {
                    if self.auto_scroll {
                        let drain = (MAX_KEEP / 10).max(1);
                        self.calls.drain(0..drain);
                        self.selected_index = None;
                        self.dropped_old_calls += drain as u64;
                        self.cached_calls_len = usize::MAX;
                        self.open_calls.retain(|_, idx| {
                            if *idx < drain { return false; }
                            *idx -= drain;
                            true
                        });
                    } else {
                        // Keep existing rows completely still so the user's scroll position never jumps.
                        self.dropped_old_calls += 1;
                        continue;
                    }
                }
                let idx = self.calls.len();
                self.open_calls.insert((ev.pid, ev.id), idx);
                let full_name = format!("{}.{}", ev.dll, ev.func);
                *self.api_counts.entry(full_name).or_default() += 1;
                *self.dll_counts.entry(ev.dll.clone()).or_default() += 1;
                *self.caller_counts.entry(ev.caller_mod.clone()).or_default() += 1;
                *self.tid_counts.entry(ev.tid).or_default() += 1;
                let pc = PairedCall {
                    id: ev.id,
                    pid: ev.pid,
                    tid: ev.tid,
                    ts_call: ev.ts,
                    ts_ret: None,
                    dur_us: None,
                    dll: ev.dll,
                    func: ev.func,
                    caller: ev.caller,
                    caller_mod: ev.caller_mod,
                    args: ev.args,
                    ret: None,
                    ret_i: None,
                    gle: None,
                    buf_in: ev.buf,
                    buf_in_len: ev.buf_len,
                    buf_out: None,
                    buf_out_len: None,
                };
                // Detect Discord file/pipe lookups from trace events (not just discord_ipc.log)
                let fn_l = pc.func.to_lowercase();
                if fn_l.starts_with("createfile")
                    || fn_l.starts_with("findfirstfile")
                    || fn_l.starts_with("getfileattributes")
                {
                    if let Some(s) = pc.args.first().and_then(|a| a.s.as_deref()) {
                        let sl = s.to_lowercase();
                        if sl.contains("discord-ipc-")
                            || sl.contains("\\discord\\")
                            || sl.contains("\\discordptb\\")
                            || sl.contains("\\discordcanary\\")
                        {
                            self.discord_call_count += 1;
                            self.discord_last_msg = format!("{} {}", pc.func, s);
                        }
                        if sl.contains("\\google\\chrome\\")
                            || sl.contains("\\microsoft\\edge\\")
                            || sl.ends_with("\\cookies")
                            || sl.ends_with("\\login data")
                            || sl.ends_with("\\local state")
                        {
                            self.pc_trust_hits += 1;
                            self.pc_trust_last_msg = format!("{} {}", pc.func, s);
                            self.log_console(format!(
                                "[ALERT][pc-trust] Target accessed {} ({})",
                                s, pc.func
                            ));
                        }
                    }
                }
                self.calls.push(Arc::new(pc));
            } else if ev.ev == "ret" {
                if let Some(idx) = self.open_calls.remove(&(ev.pid, ev.id)) {
                    if let Some(c) = self.calls.get_mut(idx) {
                        let c = Arc::make_mut(c);
                        c.ts_ret = Some(ev.ts);
                        c.dur_us = ev.ts.checked_sub(c.ts_call);
                        c.ret = ev.ret;
                        c.ret_i = ev.ret_i;
                        c.gle = ev.gle;
                        c.buf_out = ev.buf;
                        c.buf_out_len = ev.buf_len;
                        if let Some(g) = ev.gle {
                            if g != 0 {
                                self.error_count += 1;
                                *self.gle_counts.entry(g).or_default() += 1;
                            }
                        }
                    }
                    // Returns can arrive after the corresponding call was already drawn.
                    let depends_on_return = self.errors_only
                        || self.has_buf_only
                        || !self.follow_filter.is_empty()
                        || !self.search.is_empty();
                    if depends_on_return
                        && idx < self.cached_calls_len.min(self.calls.len())
                        && self.matches_current_filter(&self.calls[idx])
                    {
                        if let Err(pos) = self.cached_indices.binary_search(&idx) {
                            self.cached_indices.insert(pos, idx);
                        }
                    }
                }
            }
        }
        self.dirty_stats = true;
        self.dirty_flows = true;
        self.dirty_summary = true;
    }

    pub(super) fn stop_run(&mut self) {
        let Some(pid) = self.child_pid else {
            self.log_console("[run] Waiting for the process to start or the final events to arrive.");
            return;
        };
        let result = Command::new("kill").arg("-TERM").arg(pid.to_string()).status();
        if !matches!(result, Ok(status) if status.success()) {
            self.log_console("[error] Failed to stop the process.");
            return;
        }
        self.child_pid = None;
        self.status_msg = "STOPPING".into();
        self.log_console("[run] Stop requested.");
    }

    pub(super) fn poll_run(&mut self) -> bool {
        if let Some(ref rx) = self.proxy_rx {
            if let Ok(msg) = rx.try_recv() {
                self.proxy_testing = false;
                self.proxy_rx = None;
                self.proxy_test_status = msg.clone();
                self.log_console(format!("[proxy] {}", msg));
            }
        }
        let mut cert_probe_done = false;
        if let Some(ref rx) = self.cert_probe_rx {
            if let Ok(res) = rx.try_recv() {
                cert_probe_done = true;
                self.cert_probe_busy = false;
                match res {
                    Ok((report, pem)) => {
                        self.cert_probe_report = report;
                        self.cert_probe_pem = pem;
                    }
                    Err(e) => {
                        self.cert_probe_report = format!("Error: {}", e);
                        self.cert_probe_pem.clear();
                    }
                }
            }
        }
        if cert_probe_done {
            self.cert_probe_rx = None;
        }
        // Auto-tail Fake Discord named-pipe IPC events (discord_ipc.log) into Console.
        if let Some(ref dp) = self.discord_log_path.clone() {
            if dp.is_file() {
                if let Ok(mut f) = std::fs::File::open(dp) {
                    use std::io::{Read, Seek, SeekFrom};
                    if let Ok(meta) = f.metadata() {
                        if meta.len() > self.discord_log_offset {
                            let _ = f.seek(SeekFrom::Start(self.discord_log_offset));
                            let mut chunk = String::new();
                            if f.read_to_string(&mut chunk).is_ok() {
                                if let Some(last_nl) = chunk.rfind('\n') {
                                    let complete = &chunk[..=last_nl];
                                    self.discord_log_offset += complete.len() as u64;
                                    for line in complete.lines() {
                                        let trimmed = line.trim();
                                        if !trimmed.is_empty() {
                                            if trimmed.contains("CONNECT")
                                                || trimmed.contains("HANDSHAKE")
                                                || trimmed.contains("CMD:")
                                                || trimmed.contains("PING")
                                            {
                                                self.discord_call_count += 1;
                                                self.discord_last_msg = trimmed.to_string();
                                            }
                                            self.log_console(format!("[discord] {}", trimmed));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Auto-tail real server certificates logged passively by winhttp.dll (CMON_CERT_REPORT_LOG).
        if let Some(ref cp) = self.cert_log_path.clone() {
            if cp.is_file() {
                if let Ok(mut f) = std::fs::File::open(cp) {
                    use std::io::{Read, Seek, SeekFrom};
                    if let Ok(meta) = f.metadata() {
                        if meta.len() > self.cert_log_offset {
                            let _ = f.seek(SeekFrom::Start(self.cert_log_offset));
                            let mut chunk = String::new();
                            if f.read_to_string(&mut chunk).is_ok() {
                                if let Some(last_nl) = chunk.rfind('\n') {
                                    let complete = &chunk[..=last_nl];
                                    self.cert_log_offset += complete.len() as u64;
                                    for line in complete.lines() {
                                        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line) {
                                            let raw_host = val.get("host").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                                            let proto = val.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                            let subj = val.get("subject").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                            let is_loopback = |h: &str| -> bool {
                                                let bare = h
                                                    .split(':')
                                                    .next()
                                                    .unwrap_or(h)
                                                    .trim()
                                                    .trim_matches(['[', ']'])
                                                    .to_lowercase();
                                                bare.is_empty()
                                                    || bare == "localhost"
                                                    || bare == "127.0.0.1"
                                                    || bare == "::1"
                                                    || bare == "0.0.0.0"
                                            };
                                            let resolved_host = if is_loopback(&raw_host) {
                                                subj.split([',', ';', '/'])
                                                    .find_map(|part| {
                                                        let p = part.trim();
                                                        p.strip_prefix("CN=").or_else(|| p.strip_prefix("cn="))
                                                    })
                                                    .map(|s| s.trim().to_string())
                                                    .filter(|s| !s.is_empty() && !s.starts_with("*.") && !is_loopback(s))
                                                    .unwrap_or_default()
                                            } else {
                                                raw_host.clone()
                                            };
                                            if resolved_host.is_empty() {
                                                continue;
                                            }
                                            if resolved_host != raw_host {
                                                val["host"] = serde_json::Value::String(resolved_host.clone());
                                            }
                                            let already_seen = self.captured_certs.iter().any(|existing| {
                                                let eh = existing.get("host").and_then(|v| v.as_str()).unwrap_or("");
                                                let es = existing.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                                                eh.eq_ignore_ascii_case(&resolved_host) && es == subj
                                            });
                                            if already_seen {
                                                continue;
                                            }
                                            self.log_console(format!("[cert] {} ({}) {}", resolved_host, proto, subj));
                                            if self.mock_cert_sync {
                                                let h_low = resolved_host.to_lowercase();
                                                if self.synced_cert_hosts.insert(h_low) {
                                                    let tx = self.sync_cert_tx.clone();
                                                    let h_fetch = resolved_host.clone();
                                                    thread::spawn(move || {
                                                        let res = crate::runner::fetch_real_cert(&h_fetch);
                                                        let _ = tx.send((h_fetch, res));
                                                    });
                                                }
                                            }
                                            self.captured_certs.push(val);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Drain background auto-synced real certificates into Mock Cert mappings (+ live cfg reload).
        while let Ok((host, res)) = self.sync_cert_rx.try_recv() {
            match res {
                Ok((_report, pem)) => {
                    let safe_host = host.trim().replace([':', '/', '\\'], "_");
                    let path = crate::runner::cmon_cache_dir()
                        .join(format!("fetched-{}.pem", if safe_host.is_empty() { "server" } else { &safe_host }));
                    if std::fs::write(&path, &pem).is_ok() {
                        let p_str = path.display().to_string();
                        if let Some(existing) = self
                            .mock_cert_maps
                            .iter_mut()
                            .find(|(eh, _)| eh.eq_ignore_ascii_case(&host))
                        {
                            existing.1 = p_str.clone();
                        } else {
                            self.mock_cert_maps.push((host.clone(), p_str.clone()));
                        }
                        self.mock_cert_enabled = true;
                        self.log_console(format!("[cert-sync] {} -> {}", host, p_str));
                        if let Some(ref pfx) = self.active_prefix_dir {
                            let mut cfg_text = String::new();
                            for (idx, (h, p)) in self.mock_cert_maps.iter().enumerate() {
                                let pb = PathBuf::from(p.trim());
                                if !h.trim().is_empty() && pb.is_file() {
                                    let name = format!("cmon-mock-cert-{}.crt", idx);
                                    if std::fs::copy(&pb, pfx.join(&name)).is_ok() {
                                        cfg_text.push_str(&format!("{}=Z:\\sandbox\\{}\n", h.trim(), name));
                                    }
                                }
                            }
                            if !self.mock_cert_path.trim().is_empty() {
                                let pb = PathBuf::from(self.mock_cert_path.trim());
                                if pb.is_file() {
                                    let name = "cmon-mock-cert-default.crt";
                                    if std::fs::copy(&pb, pfx.join(name)).is_ok() {
                                        cfg_text.push_str(&format!("*=Z:\\sandbox\\{}\n", name));
                                    }
                                }
                            }
                            let _ = std::fs::write(pfx.join("cmon-mock-certs.cfg"), cfg_text);
                        }
                    }
                }
                Err(e) => {
                    self.log_console(format!("[cert-sync] {} failed: {}", host, e));
                }
            }
        }
        let mut finished = false;
        let started = Instant::now();
        let mut backlog = false;
        while let Some(Ok(ev)) = self.run_rx.as_ref().map(Receiver::try_recv) {
            match ev {
                RunEvent::Started { pid, prefix_dir } => {
                    self.child_pid = Some(pid);
                    self.active_prefix_dir = Some(prefix_dir);
                    self.dropped_files.clear();
                    self.dropped_preview.clear();
                    self.dropped_preview_title.clear();
                }
                RunEvent::Log(line) => self.log_console(line),
                RunEvent::Events(batch) => {
                    self.apply_raw_events(batch);
                    if self.dropped_old_calls > 0 {
                        self.status_msg = format!(
                            "LIVE: {} (total {})",
                            self.calls.len(),
                            self.total_seen_calls
                        );
                    } else {
                        self.status_msg = format!("LIVE: {} calls", self.calls.len());
                    }
                }
                RunEvent::Finished { exit_code, error } => {
                    finished = true;
                    self.running = false;
                    self.run_rx = None;
                    self.child_pid = None;
                    self.run_exit_code = exit_code;
                    if let Some(err) = error {
                        self.log_console(format!("[error] {}", err));
                        self.status_msg = "RUN ERROR".into();
                    } else {
                        self.log_console(format!("[run] Exited with code {:?}", exit_code));
                        self.refresh_dropped_files();
                        self.status_msg = format!(
                            "DONE ({:?}) | {} calls (total {})",
                            exit_code,
                            self.calls.len(),
                            self.total_seen_calls
                        );
                    }
                }
            }
            if started.elapsed() >= Duration::from_millis(3) && self.running {
                backlog = true;
                break;
            }
        }

        if self.dirty_stats
            && (finished || self.last_stats_update.elapsed() >= Duration::from_millis(1200))
        {
            self.dirty_stats = false;
            self.last_stats_update = Instant::now();
            self.sort_top_lists();
            if !finished && self.center_tab == CenterTab::DroppedFiles {
                self.refresh_dropped_files();
            }
        } else if self.running
            && self.center_tab == CenterTab::DroppedFiles
            && self.last_stats_update.elapsed() >= Duration::from_millis(1200)
        {
            self.last_stats_update = Instant::now();
            self.refresh_dropped_files();
        }
        if let Some(result) = finished_job(&mut self.summary_job) {
            match result {
                Ok(summary) => self.cached_summary = summary,
                Err(_) => self.log_console("[error] Summary worker failed"),
            }
        }
        if let Some(result) = finished_job(&mut self.flow_job) {
            match result {
                Ok(flows) => self.flows = flows,
                Err(_) => self.log_console("[error] Flow worker failed"),
            }
        }
        // Only compute handle/pointer flows when a Flow view is actually visible!
        if self.dirty_flows
            && self.flow_job.is_none()
            && (!self.running || self.last_flow_update.elapsed() >= Duration::from_secs(1))
            && (self.center_tab == CenterTab::Flows || self.right_tab == RightTab::Flow)
        {
            self.dirty_flows = false;
            let start = self.calls.len().saturating_sub(100_000);
            let calls = self.calls[start..].to_vec();
            self.flow_job = Some(thread::spawn(move || {
                build_value_flows(calls.iter().map(Arc::as_ref))
            }));
            self.last_flow_update = Instant::now();
        }
        backlog
    }

}
