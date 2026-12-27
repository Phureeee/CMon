use super::*;

impl CMonApp {
    pub(super) fn start_summary_job(&mut self) {
        self.dirty_summary = false;
        let calls = self.calls.clone();
        let path = self.exe_path.clone();
        self.summary_job = Some(thread::spawn(move || {
            crate::summary::build_summary(&path, calls.iter().map(Arc::as_ref))
        }));
        self.last_summary_update = Instant::now();
    }

    pub(super) fn render_summary_tab(&mut self, ui: &mut egui::Ui) {
        if self.dirty_summary
            && self.summary_job.is_none()
            && (!self.running || self.last_summary_update.elapsed() >= Duration::from_secs(1))
        {
            self.start_summary_job();
            ui.ctx().request_repaint_after(Duration::from_millis(30));
        }
        let s = &self.cached_summary;
        let mut outcomes = Vec::new();
        for (name, results) in [
            ("WinHttpSendRequest", &s.winhttp_sends),
            ("WinHttpReceiveResponse", &s.winhttp_responses),
        ] {
            if results.total() > 0 {
                outcomes.push(format!(
                    "{name}    {} succeeded    {} failed    {} pending or unknown",
                    results.succeeded, results.failed, results.unresolved
                ));
            } else if s.winhttp_sends.total() > 0 {
                outcomes.push(format!("{name}    No calls recorded"));
            }
        }

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Target Summary")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();
            if ui.small_button("Refresh").clicked() {
                self.dirty_summary = true;
                self.last_summary_update = Instant::now() - Duration::from_secs(1);
                ui.ctx().request_repaint();
            }
            if self.summary_job.is_some() {
                ui.spinner();
            }
            if ui
                .add_enabled(self.summary_job.is_none(), egui::Button::new("Copy Summary").small())
                .clicked()
            {
                let txt = format!(
                    "Target: {}\nSyscall: {}\nLibraries/Frameworks: {}\nHTTP Modules: {}\nInternet Modules: {}\nCrypto Modules: {}\nGraphics Modules: {}\nHosts seen in trace: {}\nRequest paths and URLs seen in trace: {}\n{}HWID Methods: {}\nFile Reads: {}\nFile Writes: {}\nFile Deletes: {}\n",
                    self.exe_path,
                    if s.has_direct_syscall {
                        format!("yes ({} opcodes)", s.syscall_count)
                    } else {
                        "no".into()
                    },
                    if s.detected_libs.is_empty() { "none".into() } else { s.detected_libs.join(", ") },
                    if s.http_modules.is_empty() { "none".into() } else { s.http_modules.join(", ") },
                    if s.internet_modules.is_empty() { "none".into() } else { s.internet_modules.join(", ") },
                    if s.crypto_modules.is_empty() { "none".into() } else { s.crypto_modules.join(", ") },
                    if s.graphics_modules.is_empty() { "none".into() } else { s.graphics_modules.join(", ") },
                    if s.hosts.is_empty() { "none".into() } else { s.hosts.join(", ") },
                    if s.endpoints.is_empty() { "none".into() } else { s.endpoints.join(", ") },
                    if outcomes.is_empty() { String::new() } else { format!("{}\n", outcomes.join("\n")) },
                    if s.hwid_methods.is_empty() { "none".into() } else { s.hwid_methods.join(", ") },
                    s.file_reads,
                    s.file_writes,
                    s.file_deletes,
                );
                ui.ctx().copy_text(txt);
            }
        });
        ui.separator();

        ScrollArea::vertical().id_salt("summary_scroll").show(ui, |ui| {
            // Network & Modules card
            ui.group(|ui| {
                ui.label(RichText::new("Network & Modules").strong().color(COL_CALLER));
                let row = |ui: &mut egui::Ui, label: &str, val: String, highlight: bool| {
                    ui.horizontal(|ui| {
                        ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new(label).monospace().color(COL_DIM)));
                        ui.label(RichText::new(val).monospace().strong().color(if highlight { COL_RET } else { Color32::LIGHT_GRAY }));
                    });
                };
                row(
                    ui,
                    "HTTP Modules:",
                    if s.http_modules.is_empty() { "none detected yet".into() } else { s.http_modules.join(", ") },
                    !s.http_modules.is_empty(),
                );
                row(
                    ui,
                    "Internet Modules:",
                    if s.internet_modules.is_empty() { "none detected yet".into() } else { s.internet_modules.join(", ") },
                    !s.internet_modules.is_empty(),
                );
                row(
                    ui,
                    "Crypto / TLS:",
                    if s.crypto_modules.is_empty() { "none detected yet".into() } else { s.crypto_modules.join(", ") },
                    !s.crypto_modules.is_empty(),
                );
                row(
                    ui,
                    "Graphics:",
                    if s.graphics_modules.is_empty() { "none detected yet".into() } else { s.graphics_modules.join(", ") },
                    !s.graphics_modules.is_empty(),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new("Libraries / SDKs:").monospace().color(COL_DIM)));
                    let lib_txt = if s.detected_libs.is_empty() {
                        "none detected".into()
                    } else {
                        s.detected_libs.join(", ")
                    };
                    ui.label(
                        RichText::new(lib_txt)
                            .monospace()
                            .strong()
                            .color(if s.detected_libs.is_empty() { COL_DIM } else { COL_API }),
                    );
                });
                ui.horizontal(|ui| {
                    ui.add_sized([185.0, 18.0], egui::Label::new(RichText::new("Syscall:").monospace().color(COL_DIM)));
                    let label = if s.has_direct_syscall {
                        format!("Yes ({} opcodes)", s.syscall_count)
                    } else {
                        "no".into()
                    };
                    ui.label(
                        RichText::new(label)
                            .monospace()
                            .strong()
                            .color(if s.has_direct_syscall { COL_ERR } else { COL_DIM }),
                    );
                });
            });
            ui.add_space(6.0);

            // Hosts & Endpoints
            ui.group(|ui| {
                ui.label(RichText::new("Hosts and request paths seen in the trace").strong().color(COL_CALLER));
                ui.label(RichText::new("CMon can read these strings before a request is sent.").small().color(COL_DIM));
                for line in &outcomes {
                    ui.label(RichText::new(line).monospace());
                }
                if s.hosts.is_empty() && s.endpoints.is_empty() {
                    ui.label(RichText::new("No host or path strings found.").color(COL_DIM));
                } else {
                    for h in &s.hosts {
                        ui.label(RichText::new(format!("  HOST: {}", h)).monospace().color(COL_API));
                    }
                    for ep in &s.endpoints {
                        ui.label(RichText::new(format!("  PATH: {}", ep)).monospace().color(COL_RET));
                    }
                }
            });
            ui.add_space(6.0);

            // Cross-process / Anti-debug / HWID / Files
            ui.columns(2, |cols| {
                cols[0].group(|ui| {
                    ui.label(RichText::new("Process / Injection Calls").strong().color(COL_CALLER));
                    if s.injection_calls.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for (name, cnt) in &s.injection_calls {
                            ui.label(RichText::new(format!("  {:>5}  {}", cnt, name)).monospace().color(COL_ERR));
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("File Activity").strong().color(COL_CALLER));
                    ui.label(RichText::new(format!("  Read files:         {}", s.file_reads)).monospace());
                    ui.label(RichText::new(format!("  Write/Create calls: {}", s.file_writes)).monospace());
                    ui.label(RichText::new(format!("  Delete calls:       {}", s.file_deletes)).monospace());
                });

                cols[1].group(|ui| {
                    ui.label(RichText::new("Anti-Debug / Recon Calls").strong().color(COL_CALLER));
                    if s.antidebug_calls.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for (name, cnt) in &s.antidebug_calls {
                            ui.label(RichText::new(format!("  {:>5}  {}", cnt, name)).monospace().color(COL_API));
                        }
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("HWID / Fingerprint Methods").strong().color(COL_CALLER));
                    if s.hwid_methods.is_empty() {
                        ui.label(RichText::new("None observed.").color(COL_DIM));
                    } else {
                        for k in &s.hwid_methods {
                            ui.label(RichText::new(format!("  {}", k)).monospace().size(11.5).color(COL_CALLER));
                        }
                    }
                });
            });
        });
    }

    pub(super) fn render_about_tab(&mut self, ui: &mut egui::Ui) {
        let icon_id = self.ensure_icon_tex(ui.ctx());
        ui.vertical_centered(|ui| {
            ui.add_space(44.0);
            egui::Frame::new()
                .fill(Color32::from_rgb(38, 39, 43))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(62, 64, 70)))
                .corner_radius(6.0)
                .inner_margin(egui::Margin::same(18))
                .show(ui, |ui| {
                    ui.set_max_width(540.0);
                    ui.horizontal(|ui| {
                        // Left square icon card (red background, no bottom strip)
                        let card_size = egui::vec2(170.0, 178.0);
                        let (rect, _) = ui.allocate_exact_size(card_size, egui::Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(rect, 6.0, Color32::from_rgb(132, 48, 52));
                        let img_rect = egui::Rect::from_center_size(
                            rect.center(),
                            egui::vec2(128.0, 128.0),
                        );
                        painter.image(
                            icon_id,
                            img_rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );

                        ui.add_space(22.0);

                        // Right metadata column
                        ui.vertical(|ui| {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("CMon Pro")
                                    .size(16.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Version 92.2612.2026 DevRes Linux (x64)")
                                    .size(13.0)
                                    .color(Color32::from_rgb(205, 208, 214)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("License: CM-BETA-*****-*****, 1 users CMONPRO, Teamed")
                                    .size(12.5)
                                    .color(Color32::from_rgb(190, 194, 200)),
                            );
                            ui.label(
                                RichText::new("License expires on Never")
                                    .size(12.5)
                                    .color(Color32::from_rgb(190, 194, 200)),
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("CMon, Dev")
                                    .size(12.5)
                                    .color(Color32::from_rgb(185, 189, 196)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("beta.cmon.pro")
                                    .size(13.5)
                                    .strong()
                                    .underline()
                                    .color(Color32::from_rgb(76, 194, 96)),
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("© 2026 CMon Right SA")
                                    .size(12.5)
                                    .color(Color32::from_rgb(175, 179, 186)),
                            );
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                let contact_btn = egui::Button::new(
                                    RichText::new("  Contact  ").size(13.0).strong(),
                                )
                                .fill(Color32::from_rgb(56, 58, 64))
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(80, 82, 88)))
                                .min_size(egui::vec2(96.0, 28.0));
                                if ui.add(contact_btn).clicked() {
                                    ui.ctx().copy_text("beta.cmon.pro".into());
                                    self.log_console("[about] Copied beta.cmon.pro to clipboard");
                                }
                                ui.add_space(6.0);
                                let details_btn = egui::Button::new(
                                    RichText::new("  Details  ").size(13.0).strong(),
                                )
                                .fill(Color32::from_rgb(54, 46, 48))
                                .stroke(Stroke::new(1.5_f32, Color32::from_rgb(148, 66, 70)))
                                .min_size(egui::vec2(96.0, 28.0));
                                if ui.add(details_btn).clicked() {
                                    self.center_tab = CenterTab::Summary;
                                }
                            });
                        });
                    });
                });
        });
    }

}
