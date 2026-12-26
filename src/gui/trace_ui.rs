use super::*;

impl CMonApp {
    pub(super) fn selected_call(&mut self) -> Option<Arc<PairedCall>> {
        let id = self.selected_call_id?;
        let idx = self.selected_index
            .filter(|&i| self.calls.get(i).is_some_and(|c| c.id == id))
            .or_else(|| self.calls.iter().position(|c| c.id == id));
        self.selected_index = idx;
        idx.map(|i| Arc::clone(&self.calls[i]))
    }

    pub(super) fn ensure_icon_tex(&mut self, ctx: &egui::Context) -> egui::TextureId {
        if let Some(ref tex) = self.icon_tex {
            return tex.id();
        }
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [ICON_SIZE as usize, ICON_SIZE as usize],
            ICON_RGBA,
        );
        let tex = ctx.load_texture("cmon_icon", img, egui::TextureOptions::LINEAR);
        let id = tex.id();
        self.icon_tex = Some(tex);
        id
    }

    pub(super) fn render_toolbar(&mut self, ui: &mut egui::Ui) {
        let icon_id = self.ensure_icon_tex(ui.ctx());
        ui.horizontal(|ui| {
            ui.image((icon_id, egui::vec2(22.0, 22.0)));
            ui.label(
                RichText::new("CMon Pro")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();

            if ui.button("Open .exe").clicked() {
                self.open_exe_dialog();
            }
            ui.separator();

            if !self.running {
                let run_btn = egui::Button::new(
                    RichText::new("▶ Run")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(38, 128, 72));
                if ui.add(run_btn).clicked() {
                    self.start_run();
                }
            } else {
                let stop_btn = egui::Button::new(
                    RichText::new("■ Stop").strong().color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(168, 48, 48));
                if ui.add(stop_btn).clicked() {
                    self.stop_run();
                }
            }

            ui.separator();
            ui.label("Preset:");
            let prev = self.preset_idx;
            egui::ComboBox::from_id_salt("dll_preset")
                .selected_text(PRESETS[self.preset_idx].0)
                .width(105.0)
                .show_ui(ui, |ui| {
                    for (i, (label, _)) in PRESETS.iter().enumerate() {
                        ui.selectable_value(&mut self.preset_idx, i, *label);
                    }
                });
            if self.preset_idx != prev {
                self.dll_filter = PRESETS[self.preset_idx].1.to_string();
            }

            ui.label("DLLs:");
            ui.add(TextEdit::singleline(&mut self.dll_filter).desired_width(170.0));
            ui.checkbox(&mut self.allow_net, "Net");
            if ui
                .checkbox(&mut self.trace_children, "Trace Children")
                .on_hover_text("Also trace child processes spawned with a different .exe name (disables CMON_TARGET filter)")
                .changed()
            {
                self.save_startup_settings();
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let badge_col = if self.running {
                    Color32::from_rgb(245, 190, 60)
                } else {
                    COL_RET
                };
                ui.label(
                    RichText::new(&self.status_msg)
                        .monospace()
                        .strong()
                        .color(badge_col),
                );
            });
        });

        ui.horizontal(|ui| {
            ui.label(RichText::new("Target:").color(COL_DIM).small());
            ui.add(
                TextEdit::singleline(&mut self.exe_path)
                    .hint_text("Drop any Windows .exe anywhere on this window to run & trace it")
                    .desired_width(360.0),
            );
            ui.separator();
            ui.label(RichText::new("Proxy:").color(COL_DIM).small());
            ui.add(
                TextEdit::singleline(&mut self.proxy_url)
                    .hint_text("http://127.0.0.1:8080")
                    .desired_width(180.0),
            );
            if !self.proxy_url.is_empty() && ui.small_button("×").clicked() {
                self.proxy_url.clear();
            }
            if !self.saved_proxies.is_empty() {
                let mut picked: Option<String> = None;
                let mut del_idx: Option<usize> = None;
                egui::ComboBox::from_id_salt("saved_proxies")
                    .selected_text("Saved")
                    .width(70.0)
                    .show_ui(ui, |ui| {
                        for (i, p) in self.saved_proxies.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if ui.selectable_label(self.proxy_url == *p, p).clicked() {
                                    picked = Some(p.clone());
                                }
                                if ui.small_button("✕").clicked() {
                                    del_idx = Some(i);
                                }
                            });
                        }
                    });
                if let Some(p) = picked {
                    self.proxy_url = p;
                }
                if let Some(i) = del_idx {
                    self.saved_proxies.remove(i);
                    self.save_proxies_to_disk();
                }
            }
            if ui.small_button("Save").clicked() {
                let trimmed = self.proxy_url.trim().to_string();
                if !trimmed.is_empty() && !self.saved_proxies.contains(&trimmed) {
                    self.saved_proxies.push(trimmed.clone());
                    self.save_proxies_to_disk();
                    self.log_console(format!("[proxy] Saved {}", trimmed));
                }
            }
            let test_btn = ui.add_enabled(
                !self.proxy_testing,
                egui::Button::new(if self.proxy_testing { "Testing..." } else { "Test IP" }).small(),
            );
            if test_btn.clicked() {
                self.start_proxy_test();
            }
            if !self.proxy_test_status.is_empty() {
                let col = if self.proxy_test_status.starts_with("Exit IP:") {
                    COL_RET
                } else if self.proxy_test_status == "Testing..." {
                    COL_CALLER
                } else {
                    COL_ERR
                };
                ui.label(RichText::new(&self.proxy_test_status).monospace().small().color(col));
            }
        });
    }

    pub(super) fn render_left_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Apis, "APIs");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Callers, "Callers");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Dlls, "DLLs");
            ui.selectable_value(&mut self.sidebar_tab, SidebarTab::Threads, "TIDs");
        });
        ui.separator();

        if !self.api_filter.is_empty()
            || !self.caller_filter.is_empty()
            || !self.dll_col_filter.is_empty()
            || self.tid_filter.is_some()
            || !self.hidden_dlls.is_empty()
            || !self.hidden_tids.is_empty()
        {
            if ui.small_button("Clear sidebar filter").clicked() {
                self.api_filter.clear();
                self.caller_filter.clear();
                self.dll_col_filter.clear();
                self.tid_filter = None;
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
            }
        }

        let count = match self.sidebar_tab {
            SidebarTab::Apis => self.top_apis.len(),
            SidebarTab::Callers => self.top_callers.len(),
            SidebarTab::Dlls => self.top_dlls.len(),
            SidebarTab::Threads => self.top_tids.len(),
        };
        let height = ui.spacing().interact_size.y;
        ScrollArea::vertical()
            .id_salt(("sidebar_scroll", std::mem::discriminant(&self.sidebar_tab)))
            .show_rows(ui, height, count, |ui, rows| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                match self.sidebar_tab {
                    SidebarTab::Apis => {
                        for (name, count) in &self.top_apis[rows] {
                            let active = self.api_filter.eq_ignore_ascii_case(name);
                            let text = format!("{:>4}  {}", count, name);
                            if ui
                                .selectable_label(
                                    active,
                                    RichText::new(text).monospace().size(12.0).color(COL_API),
                                )
                                .clicked()
                            {
                                if active {
                                    self.api_filter.clear();
                                } else {
                                    self.api_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                        }
                    }
                    SidebarTab::Callers => {
                        for (name, count) in &self.top_callers[rows] {
                            let active = self.caller_filter.eq_ignore_ascii_case(name);
                            let text = format!("{:>4}  {}", count, name);
                            if ui
                                .selectable_label(
                                    active,
                                    RichText::new(text).monospace().size(12.0).color(COL_CALLER),
                                )
                                .clicked()
                            {
                                if active {
                                    self.caller_filter.clear();
                                } else {
                                    self.caller_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                        }
                    }
                    SidebarTab::Dlls => {
                        let mut hide_dll: Option<String> = None;
                        let mut only_dll: Option<String> = None;
                        for (name, count) in &self.top_dlls[rows] {
                            let key = name.to_lowercase();
                            let active = self.dll_col_filter.eq_ignore_ascii_case(name);
                            let hidden = self.hidden_dlls.contains(&key);
                            let prefix = if hidden { "✕ " } else { "" };
                            let text = format!("{}{:>4}  {}", prefix, count, name);
                            let col = if hidden { COL_DIM } else { Color32::LIGHT_GRAY };
                            let resp = ui.selectable_label(
                                active,
                                RichText::new(text).monospace().size(12.0).color(col),
                            );
                            if resp.clicked() {
                                if active {
                                    self.dll_col_filter.clear();
                                } else {
                                    self.dll_col_filter = name.clone();
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                            resp.context_menu(|ui| {
                                if ui.button(format!("Only show module {}", name)).clicked() {
                                    only_dll = Some(name.clone());
                                    ui.close_menu();
                                }
                                let label = if hidden {
                                    format!("Unhide module {}", name)
                                } else {
                                    format!("Hide module {}", name)
                                };
                                if ui.button(label).clicked() {
                                    hide_dll = Some(key);
                                    ui.close_menu();
                                }
                            });
                        }
                        if let Some(d) = only_dll {
                            self.dll_col_filter = d;
                            self.center_tab = CenterTab::Trace;
                        }
                        if let Some(k) = hide_dll {
                            if !self.hidden_dlls.remove(&k) {
                                self.hidden_dlls.insert(k);
                            }
                        }
                    }
                    SidebarTab::Threads => {
                        let mut hide_tid: Option<u32> = None;
                        let mut only_tid: Option<u32> = None;
                        for &(tid, count) in &self.top_tids[rows] {
                            let active = self.tid_filter == Some(tid);
                            let hidden = self.hidden_tids.contains(&tid);
                            let prefix = if hidden { "✕ " } else { "" };
                            let text = format!("{}{:>5}  TID {}", prefix, count, tid);
                            let col = if hidden { COL_DIM } else { Color32::from_rgb(160, 180, 210) };
                            let resp = ui.selectable_label(
                                active,
                                RichText::new(text).monospace().size(12.0).color(col),
                            );
                            if resp.clicked() {
                                if active {
                                    self.tid_filter = None;
                                } else {
                                    self.tid_filter = Some(tid);
                                    self.center_tab = CenterTab::Trace;
                                }
                            }
                            resp.context_menu(|ui| {
                                if ui.button(format!("Only show TID {}", tid)).clicked() {
                                    only_tid = Some(tid);
                                    ui.close_menu();
                                }
                                let label = if hidden {
                                    format!("Unhide TID {}", tid)
                                } else {
                                    format!("Hide TID {}", tid)
                                };
                                if ui.button(label).clicked() {
                                    hide_tid = Some(tid);
                                    ui.close_menu();
                                }
                            });
                        }
                        if let Some(t) = only_tid {
                            self.tid_filter = Some(t);
                            self.center_tab = CenterTab::Trace;
                        }
                        if let Some(t) = hide_tid {
                            if !self.hidden_tids.remove(&t) {
                                self.hidden_tids.insert(t);
                            }
                        }
                    }
                }
            });
    }

    pub(super) fn render_right_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.right_tab, RightTab::Inspector, "Inspector");
            ui.selectable_value(&mut self.right_tab, RightTab::Flow, "Flow");
            ui.selectable_value(&mut self.right_tab, RightTab::Hex, "Hex");
        });
        ui.separator();

        let Some(c) = self.selected_call() else {
            ui.label(RichText::new("Select a call to inspect.").color(COL_DIM));
            return;
        };

        match self.right_tab {
            RightTab::Inspector => {
                ScrollArea::vertical().id_salt("right_inspector_scroll").show(ui, |ui| {
                    let ret = c.ret.as_deref().unwrap_or("?");
                    let gle = c.gle.unwrap_or(0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("#{}  {}", c.id, c.full_name()))
                                .monospace()
                                .strong()
                                .color(COL_API),
                        );
                        if ui.small_button("Copy Fn").clicked() {
                            ui.ctx().copy_text(c.full_name());
                        }
                        if ui.small_button("Copy All").clicked() {
                            let mut txt = format!(
                                "#{} {}({}) from {} ({}) -> {} gle={} {}us",
                                c.id,
                                c.full_name(),
                                c.format_args(),
                                c.caller_mod,
                                c.caller,
                                ret,
                                gle,
                                c.dur_us.unwrap_or(0)
                            );
                            if let Some(ref b) = c.buf_in {
                                txt.push_str(&format!(
                                    "\nin: \"{}\"",
                                    crate::trace::hex_to_ascii_preview(b)
                                ));
                            }
                            if let Some(ref b) = c.buf_out {
                                txt.push_str(&format!(
                                    "\nout: \"{}\"",
                                    crate::trace::hex_to_ascii_preview(b)
                                ));
                            }
                            ui.ctx().copy_text(txt);
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Caller: {}", c.caller_mod))
                                .monospace()
                                .color(COL_CALLER),
                        );
                        if ui.small_button("Copy Module").clicked() {
                            ui.ctx().copy_text(c.caller_mod.clone());
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Addr:   {}  (pid:tid {}:{})", c.caller, c.pid, c.tid))
                                .monospace()
                                .size(11.5)
                                .color(COL_DIM),
                        );
                        if ui.small_button("Copy Addr").clicked() {
                            ui.ctx().copy_text(c.caller.clone());
                        }
                    });
                    let gle_col = if gle != 0 { COL_ERR } else { COL_DIM };
                    let ret_hint = crate::api_sigs::format_ret_hint(&c.func, ret);
                    let ret_display = if ret_hint.is_empty() {
                        format!("Return: {}", ret)
                    } else {
                        format!("Return: {} ({})", ret, ret_hint)
                    };
                    let gle_display = match crate::api_sigs::gle_name(gle) {
                        Some(name) => format!("gle={} ({})", gle, name),
                        None => format!("gle={}", gle),
                    };
                    ui.label(RichText::new(ret_display).monospace().color(COL_RET));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(gle_display).monospace().size(11.5).color(gle_col));
                        ui.label(RichText::new(format!("{}us", c.dur_us.unwrap_or(0))).monospace().size(11.5).color(COL_DIM));
                    });
                    ui.horizontal(|ui| {
                        if let Some(ref r) = c.ret {
                            if ui.small_button("Copy Return").clicked() {
                                ui.ctx().copy_text(r.clone());
                            }
                            if ui.small_button(format!("Follow {}", r)).clicked() {
                                self.follow_filter = normalize_hex(r);
                            }
                        }
                    });

                    ui.add_space(6.0);
                    ui.label(RichText::new("Arguments").strong().size(12.0));
                    ui.separator();
                    let arg_descs = crate::api_sigs::lookup_args(&c.func);
                    for (i, a) in c.args.iter().enumerate() {
                        let desc = arg_descs.and_then(|s| s.get(i));
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                if let Some(d) = desc {
                                    ui.label(
                                        RichText::new(format!("[{}] {} ({})", d.dir, d.name, d.typ))
                                            .monospace()
                                            .strong()
                                            .size(11.5)
                                            .color(COL_API),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(format!("arg[{}] ({})", i, a.t))
                                            .monospace()
                                            .size(11.5)
                                            .color(COL_DIM),
                                    );
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&a.v).monospace().size(11.5));
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(a.v.clone());
                                }
                                if ui.small_button("Follow").clicked() {
                                    self.follow_filter = normalize_hex(&a.v);
                                }
                            });
                            if let Some(ref s) = a.s {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("\"{}\"", s))
                                            .monospace()
                                            .size(11.5)
                                            .color(COL_CALLER),
                                    );
                                    if ui.small_button("Copy str").clicked() {
                                        ui.ctx().copy_text(s.clone());
                                    }
                                });
                            }
                        });
                    }
                });
            }
            RightTab::Flow => {
                let mut keys: Vec<String> = Vec::new();
                if let Some(ref r) = c.ret {
                    let norm = normalize_hex(r);
                    if norm != "0x0" && norm != "0x1" {
                        keys.push(norm);
                    }
                }
                for a in &c.args {
                    let norm = normalize_hex(&a.v);
                    if norm != "0x0" && norm != "0x1" && !keys.contains(&norm) {
                        keys.push(norm);
                    }
                }

                ScrollArea::vertical().id_salt("right_flow_scroll").show(ui, |ui| {
                    let mut found = false;
                    for key in &keys {
                        for f in self.flows.iter().filter(|f| &f.value == key && !f.uses.is_empty()) {
                            found = true;
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&f.value).monospace().strong().color(COL_RET));
                                    if ui.small_button("Filter").clicked() {
                                        self.follow_filter = f.value.clone();
                                        self.center_tab = CenterTab::Trace;
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "from {} (#{}, {})",
                                        f.producer_fn, f.producer_id, f.producer_caller
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(COL_CALLER),
                                );
                                ui.add_space(2.0);
                                for u in f.uses.iter().take(25) {
                                    let label = format!(
                                        "-> {} [arg{}] #{}",
                                        u.full_name, u.arg_idx, u.call_id
                                    );
                                    if ui
                                        .link(RichText::new(label).monospace().size(11.0).color(COL_API))
                                        .clicked()
                                    {
                                        self.selected_call_id = Some(u.call_id);
                                        self.center_tab = CenterTab::Trace;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                        }
                    }
                    if !found {
                        ui.label(
                            RichText::new("No tracked downstream handle flows for this call.")
                                .color(COL_DIM)
                                .size(12.0),
                        );
                    }
                });
            }
            RightTab::Hex => {
                ScrollArea::vertical().id_salt("right_hex_scroll").show(ui, |ui| {
                    let mut any = false;
                    if let Some(ref hex) = c.buf_in {
                        any = true;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "INPUT BUFFER ({}B)",
                                    c.buf_in_len.unwrap_or((hex.len() / 2) as u32)
                                ))
                                .monospace()
                                .strong()
                                .color(COL_API),
                            );
                            if ui.small_button("Copy Hex").clicked() {
                                ui.ctx().copy_text(hex.clone());
                            }
                            if ui.small_button("Copy ASCII").clicked() {
                                ui.ctx().copy_text(crate::trace::hex_to_ascii_preview(hex));
                            }
                        });
                        ui.label(RichText::new(format_hexdump(hex)).monospace().size(11.5));
                    }
                    if let Some(ref hex) = c.buf_out {
                        any = true;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "OUTPUT BUFFER ({}B)",
                                    c.buf_out_len.unwrap_or((hex.len() / 2) as u32)
                                ))
                                .monospace()
                                .strong()
                                .color(COL_RET),
                            );
                            if ui.small_button("Copy Hex").clicked() {
                                ui.ctx().copy_text(hex.clone());
                            }
                            if ui.small_button("Copy ASCII").clicked() {
                                ui.ctx().copy_text(crate::trace::hex_to_ascii_preview(hex));
                            }
                        });
                        ui.label(RichText::new(format_hexdump(hex)).monospace().size(11.5));
                    }
                    if !any {
                        ui.label(RichText::new("No captured buffer for this call.").color(COL_DIM));
                    }
                });
            }
        }
    }

    pub(super) fn matches_current_filter(&self, c: &PairedCall) -> bool {
        if self.errors_only && c.gle.unwrap_or(0) == 0 {
            return false;
        }
        if self.has_buf_only && c.buf_in.is_none() && c.buf_out.is_none() {
            return false;
        }
        if self.hide_dll_callers {
            let caller_mod_name = c
                .caller_mod
                .split('+')
                .next()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if caller_mod_name.is_empty() || caller_mod_name.ends_with(".dll") {
                return false;
            }
        }
        if !self.hidden_apis.is_empty() && self.hidden_apis.contains(&c.full_name().to_lowercase()) {
            return false;
        }
        if !self.hidden_dlls.is_empty() && self.hidden_dlls.contains(&c.dll.to_lowercase()) {
            return false;
        }
        if !self.hidden_callers.is_empty()
            && self.hidden_callers.contains(&c.caller_mod.to_lowercase())
        {
            return false;
        }
        if let Some(tf) = self.tid_filter {
            if c.tid != tf {
                return false;
            }
        }
        if !self.hidden_tids.is_empty() && self.hidden_tids.contains(&c.tid) {
            return false;
        }
        let dq = self.dll_col_filter.trim().to_lowercase();
        if !dq.is_empty() {
            let dll_l = c.dll.to_lowercase();
            let matched = dq
                .split(',')
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .any(|p| dll_l.contains(p));
            if !matched {
                return false;
            }
        }
        let aq = self.api_filter.trim().to_lowercase();
        if !aq.is_empty() && c.full_name().to_lowercase() != aq {
            return false;
        }
        let cq = self.caller_filter.trim().to_lowercase();
        if !cq.is_empty()
            && !c.caller_mod.to_lowercase().contains(&cq)
            && !c.caller.to_lowercase().contains(&cq)
        {
            return false;
        }
        let fq_raw = self.follow_filter.trim();
        if !fq_raw.is_empty() {
            let f = normalize_hex(fq_raw);
            let in_ret = c.ret.as_deref().map(|r| normalize_hex(r) == f).unwrap_or(false);
            let in_args = c.args.iter().any(|a| normalize_hex(&a.v) == f);
            if !in_ret && !in_args {
                return false;
            }
        }
        let q = self.search.trim().to_lowercase();
        if !q.is_empty() {
            let hit_name = c.full_name().to_lowercase().contains(&q);
            let hit_args = c.args.iter().any(|a| {
                a.v.to_lowercase().contains(&q)
                    || a.s.as_deref().map(|s| s.to_lowercase().contains(&q)).unwrap_or(false)
            });
            let hit_buf = c
                .buf_in
                .as_deref()
                .map(|h| crate::trace::hex_to_ascii_preview(h).to_lowercase().contains(&q))
                .unwrap_or(false)
                || c.buf_out
                    .as_deref()
                    .map(|h| crate::trace::hex_to_ascii_preview(h).to_lowercase().contains(&q))
                    .unwrap_or(false);
            if !hit_name && !hit_args && !hit_buf {
                return false;
            }
        }
        true
    }

    pub(super) fn refresh_filtered_cache(&mut self) {
        let mut hidden_a: Vec<&str> = self.hidden_apis.iter().map(|s| s.as_str()).collect();
        hidden_a.sort_unstable();
        let mut hidden_c: Vec<&str> = self.hidden_callers.iter().map(|s| s.as_str()).collect();
        hidden_c.sort_unstable();
        let mut hidden_d: Vec<&str> = self.hidden_dlls.iter().map(|s| s.as_str()).collect();
        hidden_d.sort_unstable();
        let mut hidden_t: Vec<u32> = self.hidden_tids.iter().copied().collect();
        hidden_t.sort_unstable();
        let key = format!(
            "{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}",
            self.search,
            self.caller_filter,
            self.dll_col_filter,
            self.api_filter,
            self.follow_filter,
            self.tid_filter,
            self.errors_only,
            self.has_buf_only,
            self.hide_dll_callers,
            hidden_a,
            hidden_c,
            hidden_d,
            hidden_t
        );
        if self.cached_filter_key != key || self.cached_calls_len > self.calls.len() {
            self.cached_indices.clear();
            self.cached_filter_key = key;
            self.cached_calls_len = 0;
        }
        // Keep scrolling and typing responsive while filtering a large trace.
        if self.search.is_empty() && self.caller_filter.is_empty()
            && self.dll_col_filter.is_empty() && self.api_filter.is_empty()
            && self.follow_filter.is_empty() && self.tid_filter.is_none()
            && !self.errors_only && !self.has_buf_only && !self.hide_dll_callers
            && hidden_a.is_empty() && hidden_c.is_empty()
            && hidden_d.is_empty() && hidden_t.is_empty()
        {
            self.cached_indices.extend(self.cached_calls_len..self.calls.len());
            self.cached_calls_len = self.calls.len();
            return;
        }
        let started = Instant::now();
        while self.cached_calls_len < self.calls.len() {
            let end = (self.cached_calls_len + 256).min(self.calls.len());
            for idx in self.cached_calls_len..end {
                if self.matches_current_filter(&self.calls[idx]) {
                    self.cached_indices.push(idx);
                }
            }
            self.cached_calls_len = end;
            if started.elapsed() >= Duration::from_millis(3) {
                break;
            }
        }
    }

    pub(super) fn render_trace_table(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Modules:");
            ui.add(
                TextEdit::singleline(&mut self.dll_col_filter)
                    .hint_text("winhttp,ws2_32,crypt32")
                    .desired_width(160.0),
            );
            if ui.small_button("All").clicked() {
                self.dll_col_filter.clear();
            }
            if ui.small_button("WinHTTP").clicked() {
                self.dll_col_filter = "winhttp".into();
            }
            if ui.small_button("Network").clicked() {
                self.dll_col_filter = "winhttp,ws2_32,wininet,dnsapi,secur32,crypt32".into();
            }
            if ui.small_button("File").clicked() {
                self.dll_col_filter = "kernel32,kernelbase".into();
            }
            if ui.small_button("Reg").clicked() {
                self.dll_col_filter = "advapi32".into();
            }
        });
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                TextEdit::singleline(&mut self.search)
                    .hint_text("API, string, buffer...")
                    .desired_width(180.0),
            );
            ui.label("Follow:");
            ui.add(
                TextEdit::singleline(&mut self.follow_filter)
                    .hint_text("0x48")
                    .desired_width(80.0),
            );
            ui.checkbox(&mut self.errors_only, "Errors");
            ui.checkbox(&mut self.has_buf_only, "Buffers");
            ui.checkbox(&mut self.hide_dll_callers, "Process only")
                .on_hover_text("Hide calls made by DLLs (e.g. WINHTTP.dll+0x...) and show only calls from the target executable itself");
            ui.checkbox(&mut self.auto_scroll, "Auto-scroll");
            let rule_count = self.hidden_apis.len()
                + self.hidden_callers.len()
                + self.hidden_dlls.len()
                + self.hidden_tids.len()
                + self.highlighted_apis.len();
            if rule_count > 0 && ui.small_button(format!("Clear rules ({})", rule_count)).clicked() {
                self.hidden_apis.clear();
                self.hidden_callers.clear();
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
                self.highlighted_apis.clear();
            }
            if ui.small_button("Reset").clicked() {
                self.search.clear();
                self.caller_filter.clear();
                self.dll_col_filter.clear();
                self.api_filter.clear();
                self.tid_filter = None;
                self.follow_filter.clear();
                self.errors_only = false;
                self.has_buf_only = false;
                self.hide_dll_callers = false;
                self.hidden_apis.clear();
                self.hidden_callers.clear();
                self.hidden_dlls.clear();
                self.hidden_tids.clear();
                self.highlighted_apis.clear();
            }
        });

        self.refresh_filtered_cache();
        if self.cached_calls_len < self.calls.len() {
            ui.ctx().request_repaint();
        }
        if self.calls.is_empty() && !self.running {
            let icon_id = self.ensure_icon_tex(ui.ctx());
            ui.vertical_centered(|ui| {
                ui.add_space(90.0);
                ui.image((icon_id, egui::vec2(72.0, 72.0)));
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Drop a Windows .exe file here to run & trace it")
                        .size(20.0)
                        .color(COL_DIM),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Run it, Debug It, Crack It")
                        .size(14.0)
                        .strong()
                        .color(COL_ACCENT),
                );
                ui.add_space(16.0);
                if ui.button(RichText::new("Open .exe").size(15.0)).clicked() {
                    self.open_exe_dialog();
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            if self.cached_calls_len < self.calls.len() {
                ui.spinner();
            }
            ui.label(
                RichText::new(format!("{} / {} calls", self.cached_indices.len(), self.calls.len()))
                    .monospace()
                    .small()
                    .color(COL_DIM),
            );
        });
        ui.separator();

        // Column header
        egui::Frame::new().fill(BG_HEADER).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new("#").monospace().strong().size(12.0)));
                ui.add_sized([48.0, 18.0], egui::Label::new(RichText::new("TID").monospace().strong().size(12.0)));
                ui.add_sized([200.0, 18.0], egui::Label::new(RichText::new("API").monospace().strong().size(12.0)));
                ui.add_sized([150.0, 18.0], egui::Label::new(RichText::new("Caller").monospace().strong().size(12.0)));
                ui.add_sized([140.0, 18.0], egui::Label::new(RichText::new("Return").monospace().strong().size(12.0)));
                ui.add_sized([110.0, 18.0], egui::Label::new(RichText::new("GLE").monospace().strong().size(12.0)));
                ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new("Time").monospace().strong().size(12.0)));
                ui.label(RichText::new("Arguments / Buffer Preview").monospace().strong().size(12.0));
            });
        });

        ScrollArea::vertical()
            .id_salt("trace_rows")
            .auto_shrink([false, false])
            .stick_to_bottom(self.auto_scroll)
            .show_rows(ui, 19.0, self.cached_indices.len(), |ui, row_range| {
                let mut hide_api: Option<String> = None;
                let mut only_api: Option<String> = None;
                let mut toggle_hl_api: Option<String> = None;
                let mut hide_dll: Option<String> = None;
                let mut only_dll: Option<String> = None;
                let mut hide_caller: Option<String> = None;
                let mut only_caller: Option<String> = None;
                let mut hide_tid: Option<u32> = None;
                let mut only_tid: Option<u32> = None;
                let mut follow_val: Option<String> = None;
                let mut copy_text: Option<String> = None;

                for row in row_range {
                    let c = &self.calls[self.cached_indices[row]];
                    let full_name = c.full_name();
                    let fn_key = full_name.to_lowercase();
                    let dll_name = c.dll.clone();
                    let func_name = c.func.clone();
                    let dll_key = dll_name.to_lowercase();
                    let caller_mod = c.caller_mod.clone();
                    let caller_key = caller_mod.to_lowercase();
                    let row_tid = c.tid;
                    let is_hl = self.highlighted_apis.contains(&fn_key);
                    let selected = self.selected_call_id == Some(c.id);
                    let ret = c.ret.as_deref().unwrap_or("?").to_string();
                    let gle = c.gle.unwrap_or(0);
                    let dur = c.dur_us.map(|d| format!("{}us", d)).unwrap_or_else(|| "?".into());

                    let preview = if let Some(ref b) = c.buf_in {
                        format!(
                            "[IN {}B] \"{}\"",
                            c.buf_in_len.unwrap_or((b.len() / 2) as u32),
                            crate::trace::hex_to_ascii_preview(&b[..b.len().min(160)])
                        )
                    } else if let Some(ref b) = c.buf_out {
                        format!(
                            "[OUT {}B] \"{}\"",
                            c.buf_out_len.unwrap_or((b.len() / 2) as u32),
                            crate::trace::hex_to_ascii_preview(&b[..b.len().min(160)])
                        )
                    } else {
                        c.format_args()
                    };

                    let bg = if selected {
                        BG_SELECTED
                    } else if is_hl {
                        Color32::from_rgb(74, 62, 26)
                    } else if row % 2 == 1 {
                        BG_ALT_ROW
                    } else {
                        Color32::TRANSPARENT
                    };

                    let row_resp = ui.horizontal(|ui| {
                        let rect = ui.available_rect_before_wrap();
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 18.5)),
                            0.0,
                            bg,
                        );
                        let sense = egui::Sense::click();
                        let ret_hint = crate::api_sigs::format_ret_hint(&c.func, &ret);
                        let ret_cell = if ret_hint.is_empty() {
                            ret.clone()
                        } else {
                            let short = ret_hint.split(" / ").next().unwrap_or(&ret_hint);
                            format!("{} ({})", ret, short)
                        };
                        let fn_l = c.func.to_lowercase();
                        let uses_return_status = fn_l.starts_with("reg")
                            || fn_l.starts_with("nt")
                            || fn_l.starts_with("rtl");
                        let gle_cell = if uses_return_status {
                            "— (see ret)".to_string()
                        } else if gle == 0 {
                            "0 (OK)".to_string()
                        } else if let Some(name) = crate::api_sigs::gle_name(gle) {
                            let short = name.strip_prefix("ERROR_").unwrap_or(name);
                            format!("{} ({})", gle, short)
                        } else {
                            gle.to_string()
                        };
                        let a = ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new(format!("#{}", c.id)).monospace().size(12.0).color(COL_DIM)).sense(sense));
                        let t = ui.add_sized([48.0, 18.0], egui::Label::new(RichText::new(format!("{}", c.tid)).monospace().size(12.0).color(Color32::from_rgb(160, 180, 210))).sense(sense));
                        let b = ui.add_sized([200.0, 18.0], egui::Label::new(RichText::new(&full_name).monospace().size(12.0).color(if is_hl { Color32::from_rgb(255, 226, 120) } else { COL_API })).truncate().sense(sense));
                        let d = ui.add_sized([150.0, 18.0], egui::Label::new(RichText::new(&caller_mod).monospace().size(12.0).color(COL_CALLER)).truncate().sense(sense));
                        let e = ui.add_sized([140.0, 18.0], egui::Label::new(RichText::new(ret_cell).monospace().size(12.0).color(COL_RET)).truncate().sense(sense));
                        let gcol = if gle != 0 && !uses_return_status { COL_ERR } else { COL_DIM };
                        let f = ui.add_sized([110.0, 18.0], egui::Label::new(RichText::new(gle_cell).monospace().size(12.0).color(gcol)).truncate().sense(sense));
                        if !uses_return_status && gle != 0 && f.hovered() {
                            if let Some(name) = crate::api_sigs::gle_name(gle) {
                                f.clone().on_hover_text(format!("{gle} ({name})"));
                            }
                        }
                        let g = ui.add_sized([54.0, 18.0], egui::Label::new(RichText::new(dur).monospace().size(12.0).color(COL_DIM)).sense(sense));
                        let h = ui.add(egui::Label::new(RichText::new(&preview).monospace().size(12.0)).truncate().sense(sense));

                        if a.clicked() || t.clicked() || b.clicked() || d.clicked() || e.clicked() || f.clicked() || g.clicked() || h.clicked() {
                            self.selected_call_id = Some(c.id);
                            self.selected_index = Some(self.cached_indices[row]);
                        }
                        a.union(t).union(b).union(d).union(e).union(f).union(g).union(h)
                    }).inner;

                    row_resp.context_menu(|ui| {
                        ui.label(RichText::new(&full_name).strong().monospace().color(COL_API));
                        ui.separator();
                        if ui.button(format!("Only show {}", full_name)).clicked() {
                            only_api = Some(full_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide {}", full_name)).clicked() {
                            hide_api = Some(fn_key.clone());
                            ui.close_menu();
                        }
                        let hl_label = if is_hl {
                            format!("Remove highlight from {}", full_name)
                        } else {
                            format!("Highlight {}", full_name)
                        };
                        if ui.button(hl_label).clicked() {
                            toggle_hl_api = Some(fn_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show module {}", dll_name)).clicked() {
                            only_dll = Some(dll_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide module {}", dll_name)).clicked() {
                            hide_dll = Some(dll_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show caller {}", caller_mod)).clicked() {
                            only_caller = Some(caller_mod.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide caller {}", caller_mod)).clicked() {
                            hide_caller = Some(caller_key.clone());
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button(format!("Only show TID {}", row_tid)).clicked() {
                            only_tid = Some(row_tid);
                            ui.close_menu();
                        }
                        if ui.button(format!("Hide TID {}", row_tid)).clicked() {
                            hide_tid = Some(row_tid);
                            ui.close_menu();
                        }
                        if ret != "?" && ret != "0x0" {
                            ui.separator();
                            if ui.button(format!("Follow return {}", ret)).clicked() {
                                follow_val = Some(normalize_hex(&ret));
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.button(format!("Copy module ({})", dll_name)).clicked() {
                            copy_text = Some(dll_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Copy function ({})", func_name)).clicked() {
                            copy_text = Some(func_name.clone());
                            ui.close_menu();
                        }
                        if ui.button(format!("Copy combined ({})", full_name)).clicked() {
                            copy_text = Some(full_name.clone());
                            ui.close_menu();
                        }
                        if ui.button("Copy API + Caller").clicked() {
                            copy_text = Some(format!("{} from {} -> {} ({})", full_name, caller_mod, ret, preview));
                            ui.close_menu();
                        }
                    });
                }

                if let Some(k) = hide_api {
                    self.hidden_apis.insert(k);
                }
                if let Some(name) = only_api {
                    self.api_filter = name;
                }
                if let Some(k) = toggle_hl_api {
                    if !self.highlighted_apis.remove(&k) {
                        self.highlighted_apis.insert(k);
                    }
                }
                if let Some(k) = hide_caller {
                    self.hidden_callers.insert(k);
                }
                if let Some(d) = only_dll {
                    self.dll_col_filter = d;
                }
                if let Some(k) = hide_dll {
                    self.hidden_dlls.insert(k);
                }
                if let Some(name) = only_caller {
                    self.caller_filter = name;
                }
                if let Some(tid) = only_tid {
                    self.tid_filter = Some(tid);
                }
                if let Some(tid) = hide_tid {
                    self.hidden_tids.insert(tid);
                }
                if let Some(v) = follow_val {
                    self.follow_filter = v;
                }
                if let Some(txt) = copy_text {
                    ui.ctx().copy_text(txt);
                }
            });
    }

    pub(super) fn render_bottom_console(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("CONSOLE ({})", self.console_lines.len()))
                    .strong()
                    .size(11.5)
                    .color(COL_DIM),
            );
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(self.console_lines.join("\n"));
            }
            if ui.small_button("Export").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("cmon_console.log")
                    .add_filter("Log File", &["log", "txt"])
                    .save_file()
                {
                    let _ = std::fs::write(&path, self.console_lines.join("\n"));
                }
            }
            if ui.small_button("Clear").clicked() {
                self.console_lines.clear();
            }
        });
        ui.separator();
        ScrollArea::both()
            .id_salt("console_scroll")
            .stick_to_bottom(self.auto_scroll)
            .show_rows(ui, 14.0, self.console_lines.len(), |ui, rows| {
                for line in &self.console_lines[rows] {
                    let col = if line.starts_with("[error]") || line.starts_with("[err]") {
                        COL_ERR
                    } else if line.starts_with("[run]") || line.starts_with("[trace]") {
                        COL_API
                    } else {
                        Color32::LIGHT_GRAY
                    };
                    let text = RichText::new(line).monospace().size(12.0).color(col);
                    ui.add(egui::Label::new(text).extend());
                }
            });
    }

    pub(super) fn render_flows_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Value:");
            ui.add(TextEdit::singleline(&mut self.flow_value_filter).desired_width(110.0));
            ui.label("Function:");
            ui.add(TextEdit::singleline(&mut self.flow_fn_filter).desired_width(160.0));
            ui.label("Min uses:");
            ui.add(egui::DragValue::new(&mut self.flow_min_uses).range(0..=100));
            if ui.small_button("Reset").clicked() {
                self.flow_value_filter.clear();
                self.flow_fn_filter.clear();
                self.flow_min_uses = 1;
            }
        });
        ui.separator();

        let vq = if self.flow_value_filter.trim().is_empty() {
            None
        } else {
            Some(normalize_hex(self.flow_value_filter.trim()))
        };
        let fq = self.flow_fn_filter.trim().to_lowercase();

        let matched: Vec<_> = self
            .flows
            .iter()
            .filter(|f| {
                if f.uses.len() < self.flow_min_uses {
                    return false;
                }
                if let Some(ref q) = vq {
                    if f.value != *q {
                        return false;
                    }
                }
                if !fq.is_empty() {
                    let in_p = f.producer_fn.to_lowercase().contains(&fq);
                    let in_u = f.uses.iter().any(|u| u.full_name.to_lowercase().contains(&fq));
                    if !in_p && !in_u {
                        return false;
                    }
                }
                true
            })
            .take(250)
            .collect();

        // Store one offset per producer. Even a single expanded flow can have
        // thousands of uses, so only lay out the links inside the viewport.
        let mut row_count = 0;
        let headers: Vec<_> = ui.data(|data| {
            matched.iter().map(|f| {
                let id = egui::Id::new(("flow_open", f.producer_id, &f.value));
                let open = data.get_temp::<bool>(id).unwrap_or(matched.len() <= 5);
                let first = row_count;
                row_count += 1;
                if open {
                    row_count += f.uses.len();
                }
                (first, id, open)
            }).collect()
        });
        ScrollArea::vertical()
            .id_salt("flow_rows")
            .show_rows(ui, ui.spacing().interact_size.y, row_count, |ui, rows| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                for row in rows {
                    let idx = headers.partition_point(|(first, _, _)| *first <= row) - 1;
                    let (first, id, open) = headers[idx];
                    let flow = matched[idx];
                    if row == first {
                        let arrow = if open { "▾" } else { "▸" };
                        let header = format!(
                            "{arrow} {}  <-  {} (#{}, {})  [{} uses]",
                            flow.value, flow.producer_fn, flow.producer_id,
                            flow.producer_caller, flow.uses.len()
                        );
                        let label = RichText::new(header).monospace().color(COL_RET);
                        if ui.selectable_label(false, label).clicked() {
                            ui.data_mut(|data| data.insert_temp(id, !open));
                        }
                    } else {
                        let u = &flow.uses[row - first - 1];
                        let label = format!(
                            "  -> {:<28} arg[{}]  #{:<5}  {:<24}  -> {} (gle={})",
                            u.full_name, u.arg_idx, u.call_id, u.caller_mod, u.ret, u.gle
                        );
                        if ui.link(RichText::new(label).monospace().color(COL_API)).clicked() {
                            self.selected_call_id = Some(u.call_id);
                            self.center_tab = CenterTab::Trace;
                        }
                    }
                }
            });
    }

    pub(super) fn render_stats_tab(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Calls: {}", self.calls.len())).strong());
            ui.separator();
            ui.label(RichText::new(format!("DLLs: {}", self.top_dlls.len())).strong());
            ui.separator();
            ui.label(RichText::new(format!("APIs: {}", self.top_apis.len())).strong());
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Flows: {}",
                    self.flows.iter().filter(|f| !f.uses.is_empty()).count()
                ))
                .strong(),
            );
            ui.separator();
            ui.label(
                RichText::new(format!("Errors: {}", self.error_count))
                    .strong()
                    .color(COL_ERR),
            );
        });
        ui.separator();

        ui.columns(3, |cols| {
            cols[0].label(RichText::new("Top APIs").strong());
            ScrollArea::vertical().id_salt("st_apis").show(&mut cols[0], |ui| {
                for (name, count) in self.top_apis.iter().take(50) {
                    ui.label(RichText::new(format!("{:>6}  {}", count, name)).monospace());
                }
            });
            cols[1].label(RichText::new("Top Callers").strong());
            ScrollArea::vertical().id_salt("st_callers").show(&mut cols[1], |ui| {
                for (name, count) in self.top_callers.iter().take(50) {
                    ui.label(RichText::new(format!("{:>6}  {}", count, name)).monospace());
                }
            });
            cols[2].label(RichText::new("Non-Zero LastError").strong());
            ScrollArea::vertical().id_salt("st_gle").show(&mut cols[2], |ui| {
                for (code, count) in self.top_gle.iter().take(50) {
                    ui.label(
                        RichText::new(format!("{:>6}  gle={}", count, code))
                            .monospace()
                            .color(COL_ERR),
                    );
                }
            });
        });
    }

    pub(super) fn render_drop_overlay(&self, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering {
            return;
        }
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("drop_overlay"),
        ));
        let screen = ctx.screen_rect();
        painter.rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(20, 40, 70, 200));
        painter.rect_stroke(
            screen.shrink(24.0),
            12.0,
            Stroke::new(3.0_f32, COL_ACCENT),
            egui::StrokeKind::Inside,
        );
        painter.text(
            screen.center(),
            egui::Align2::CENTER_CENTER,
            "Drop .exe to run & trace",
            egui::FontId::proportional(26.0),
            Color32::WHITE,
        );
    }
}
