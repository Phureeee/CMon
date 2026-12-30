use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegAction {
    Open,
    Create,
    Set,
    Read,
    Delete,
    Enum,
    Other,
}

impl RegAction {
    fn from_fn(fn_name: &str) -> Option<Self> {
        let l = fn_name.to_lowercase();
        let is_reg = l.starts_with("reg")
            || l.starts_with("ntopenkey")
            || l.starts_with("ntcreatekey")
            || l.starts_with("ntsetvaluekey")
            || l.starts_with("ntqueryvaluekey")
            || l.starts_with("ntdeletekey")
            || l.starts_with("ntdeletevaluekey")
            || l.starts_with("ntenumeratekey")
            || l.starts_with("ntenumeratevaluekey");
        if !is_reg {
            return None;
        }
        if l.contains("set") {
            Some(Self::Set)
        } else if l.contains("create") {
            Some(Self::Create)
        } else if l.contains("delete") {
            Some(Self::Delete)
        } else if l.contains("query") || l.contains("getvalue") || l.contains("read") {
            Some(Self::Read)
        } else if l.contains("enum") {
            Some(Self::Enum)
        } else if l.contains("open") {
            Some(Self::Open)
        } else {
            Some(Self::Other)
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Create => "ADD",
            Self::Set => "SET",
            Self::Read => "READ",
            Self::Delete => "DEL",
            Self::Enum => "ENUM",
            Self::Other => "REG",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Create => "CREATE",
            Self::Set => "SET",
            Self::Read => "READ",
            Self::Delete => "DELETE",
            Self::Enum => "ENUM",
            Self::Other => "OTHER",
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Set => Color32::from_rgb(255, 165, 64),
            Self::Create => Color32::from_rgb(100, 210, 130),
            Self::Delete => Color32::from_rgb(245, 95, 95),
            Self::Read => COL_API,
            Self::Open => COL_DIM,
            Self::Enum => Color32::from_rgb(180, 150, 255),
            Self::Other => COL_CALLER,
        }
    }
}

fn format_hkey(raw: &str) -> String {
    let hex = raw.trim().to_lowercase();
    match hex.as_str() {
        "0xffffffff80000000" | "0x80000000" => "HKCR".into(),
        "0xffffffff80000001" | "0x80000001" => "HKCU".into(),
        "0xffffffff80000002" | "0x80000002" => "HKLM".into(),
        "0xffffffff80000003" | "0x80000003" => "HKU".into(),
        "0xffffffff80000005" | "0x80000005" => "HKCC".into(),
        _ => raw.to_string(),
    }
}

fn is_target_caller(caller_mod: &str, exe_name: &str) -> bool {
    if exe_name.is_empty() {
        return true;
    }
    let cm_l = caller_mod.to_lowercase();
    if cm_l.starts_with(&format!("{}+", exe_name)) || cm_l == exe_name {
        return true;
    }
    // Also include unbacked/manually-mapped code (e.g. 0x180000000) since VMProtect/loaders run there
    cm_l.starts_with("0x") && !cm_l.contains(".dll")
}

fn classify_shell_cmd(fn_name: &str, args_joined: &str) -> Option<&'static str> {
    let fn_l = fn_name.to_lowercase();
    let is_exec_api = fn_l.starts_with("createprocess")
        || fn_l.starts_with("shellexecute")
        || fn_l == "winexec"
        || fn_l == "ntcreateuserprocess"
        || fn_l == "system"
        || fn_l == "_wsystem"
        || fn_l == "popen"
        || fn_l == "_wpopen";
    if !is_exec_api {
        return None;
    }
    let a = args_joined.to_lowercase();
    if a.contains("powershell") || a.contains("pwsh") {
        Some("PowerShell")
    } else if a.contains("cmd.exe") || a.contains("cmd /c") || a.contains("cmd /k") || a.contains("\\cmd") {
        Some("CMD")
    } else if a.contains("wmic") {
        Some("WMIC")
    } else if a.contains("cscript") || a.contains("wscript") {
        Some("WSH")
    } else if a.contains("mshta") {
        Some("MSHTA")
    } else if a.contains("reg.exe") || a.contains("reg add") || a.contains("reg query") {
        Some("REG.EXE")
    } else if a.contains("sc.exe") || a.contains("schtasks") {
        Some("SC/TASK")
    } else {
        Some("PROC")
    }
}

fn extract_arg_text(arg: &crate::trace::TraceArg) -> String {
    if let Some(ref s) = arg.s {
        if !s.is_empty() {
            return s.clone();
        }
    }
    arg.v.clone()
}

fn is_cmd_or_ps_tag(tag: &str) -> bool {
    matches!(tag, "PowerShell" | "CMD")
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let t: String = s.chars().take(max_chars).collect();
        format!("{}...", t)
    }
}

impl CMonApp {
    pub(super) fn render_proc_mod_tab(&mut self, ui: &mut egui::Ui) {
        let target_exe = PathBuf::from(self.exe_path.trim())
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ProcMod")
                    .strong()
                    .size(16.0)
                    .color(COL_ACCENT),
            );
            ui.separator();
            ui.checkbox(&mut self.proc_mod_target_only, "Target process only")
                .on_hover_text("Filter out Wine/system DLL calls and show calls from the target .exe (and manually-mapped code)");
            ui.label(
                RichText::new(if target_exe.is_empty() {
                    "(no target loaded)".to_string()
                } else {
                    format!("Target: {}", target_exe)
                })
                .small()
                .monospace()
                .color(COL_DIM),
            );
        });
        ui.separator();

        // Collect Reg entries
        let mut reg_all = 0usize;
        let mut reg_set = 0usize;
        let mut reg_create = 0usize;
        let mut reg_del = 0usize;
        let mut reg_read = 0usize;
        let mut reg_open = 0usize;
        let mut reg_enum = 0usize;

        let rq = self.proc_mod_reg_search.trim().to_lowercase();
        let rf = self.proc_mod_reg_filter.clone();

        struct RegRow {
            id: u64,
            action: RegAction,
            func: String,
            detail: String,
            caller: String,
            ret: String,
            raw_copy: String,
        }

        struct CmdRow {
            id: u64,
            tag: &'static str,
            func: String,
            cmdline: String,
            caller: String,
            ret: String,
            raw_copy: String,
        }

        let mut reg_rows: Vec<RegRow> = Vec::new();
        let mut cmd_rows: Vec<CmdRow> = Vec::new();

        let cq = self.proc_mod_cmd_search.trim().to_lowercase();

        for c in &self.calls {
            if self.proc_mod_target_only && !is_target_caller(&c.caller_mod, &target_exe) {
                continue;
            }
            if let Some(action) = RegAction::from_fn(&c.func) {
                reg_all += 1;
                match action {
                    RegAction::Set => reg_set += 1,
                    RegAction::Create => reg_create += 1,
                    RegAction::Delete => reg_del += 1,
                    RegAction::Read => reg_read += 1,
                    RegAction::Open => reg_open += 1,
                    RegAction::Enum => reg_enum += 1,
                    RegAction::Other => {}
                }
                if rf != "ALL" && rf != action.key() {
                    continue;
                }
                let hkey = c
                    .args
                    .first()
                    .map(|a| format_hkey(&a.v))
                    .unwrap_or_default();
                let subkey = c
                    .args
                    .get(1)
                    .map(extract_arg_text)
                    .unwrap_or_default();
                let extra = if matches!(action, RegAction::Set | RegAction::Read | RegAction::Delete)
                    && c.args.len() >= 3
                {
                    let third = extract_arg_text(&c.args[2]);
                    if !third.is_empty() && third != "0x0" {
                        format!("  [val: {}]", third)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                let detail = if subkey.is_empty() || subkey == "0x0" {
                    hkey.clone()
                } else {
                    format!("{}\\{}{}", hkey, subkey, extra)
                };
                let ret = c.ret.as_deref().unwrap_or("?").to_string();
                let caller = c.caller_mod.clone();
                if !rq.is_empty()
                    && !detail.to_lowercase().contains(&rq)
                    && !c.func.to_lowercase().contains(&rq)
                    && !caller.to_lowercase().contains(&rq)
                    && !ret.to_lowercase().contains(&rq)
                {
                    continue;
                }
                let raw_copy = format!(
                    "#{} [{}] {} {} | caller={} | ret={}",
                    c.id,
                    action.label(),
                    c.func,
                    detail,
                    caller,
                    ret
                );
                reg_rows.push(RegRow {
                    id: c.id,
                    action,
                    func: c.func.clone(),
                    detail,
                    caller,
                    ret,
                    raw_copy,
                });
            }

            let args_joined = c
                .args
                .iter()
                .map(extract_arg_text)
                .collect::<Vec<_>>()
                .join(" | ");
            if let Some(tag) = classify_shell_cmd(&c.func, &args_joined) {
                if self.proc_mod_shell_only && !is_cmd_or_ps_tag(tag) {
                    continue;
                }
                let ret = c.ret.as_deref().unwrap_or("?").to_string();
                let caller = c.caller_mod.clone();
                if !cq.is_empty()
                    && !args_joined.to_lowercase().contains(&cq)
                    && !c.func.to_lowercase().contains(&cq)
                    && !tag.to_lowercase().contains(&cq)
                    && !caller.to_lowercase().contains(&cq)
                {
                    continue;
                }
                let raw_copy = format!(
                    "#{} [{}] {}({}) | caller={} | ret={}",
                    c.id, tag, c.func, args_joined, caller, ret
                );
                cmd_rows.push(CmdRow {
                    id: c.id,
                    tag,
                    func: c.func.clone(),
                    cmdline: args_joined,
                    caller,
                    ret,
                    raw_copy,
                });
            }
        }

        // Also surface any [powershell] / [cmd] console lines captured directly
        let ps_console: Vec<String> = self
            .console_lines
            .iter()
            .filter(|l| {
                let ll = l.to_lowercase();
                ll.contains("[powershell]") || ll.contains("[cmd]") || ll.contains("powershell.exe")
            })
            .cloned()
            .collect();

        ScrollArea::vertical()
            .id_salt("procmod_main_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // ---- Section 1: Reg Mod ----
                let reg_header = format!(
                    "1. Reg Mod ({} total | SET:{} ADD:{} DEL:{} READ:{} OPEN:{} ENUM:{})",
                    reg_all, reg_set, reg_create, reg_del, reg_read, reg_open, reg_enum
                );
                egui::CollapsingHeader::new(
                    RichText::new(reg_header)
                        .strong()
                        .size(14.5)
                        .color(COL_ACCENT),
                )
                .default_open(true)
                .show(ui, |ui| {
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            for (label, key) in [
                                ("All", "ALL"),
                                ("SET", "SET"),
                                ("ADD", "CREATE"),
                                ("DEL", "DELETE"),
                                ("READ", "READ"),
                                ("OPEN", "OPEN"),
                                ("ENUM", "ENUM"),
                            ] {
                                let selected = self.proc_mod_reg_filter == key;
                                if ui.selectable_label(selected, label).clicked() {
                                    self.proc_mod_reg_filter = key.to_string();
                                }
                            }
                            ui.separator();
                            ui.label("Search:");
                            ui.add(
                                TextEdit::singleline(&mut self.proc_mod_reg_search)
                                    .desired_width(180.0),
                            );
                            if ui.small_button("Copy All").clicked() {
                                let text = reg_rows
                                    .iter()
                                    .map(|r| r.raw_copy.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                ui.ctx().copy_text(text);
                            }
                        });
                        ui.separator();
                        if reg_rows.is_empty() {
                            ui.label(
                                RichText::new(
                                    "No registry activity matching the current filter.",
                                )
                                .color(COL_DIM),
                            );
                        } else {
                            let show_n = reg_rows.len().min(500);
                            ScrollArea::vertical()
                                .id_salt("procmod_reg_scroll")
                                .max_height(260.0)
                                .show(ui, |ui| {
                                    for r in reg_rows.iter().take(show_n) {
                                        ui.horizontal(|ui| {
                                            ui.add_sized(
                                                [52.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(format!("#{}", r.id))
                                                        .monospace()
                                                        .color(COL_DIM),
                                                ),
                                            );
                                            ui.add_sized(
                                                [46.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(r.action.label())
                                                        .monospace()
                                                        .strong()
                                                        .color(r.action.color()),
                                                ),
                                            );
                                            ui.add_sized(
                                                [125.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(&r.func)
                                                        .monospace()
                                                        .color(COL_CALLER),
                                                )
                                                .truncate(),
                                            );
                                            ui.add_sized(
                                                [380.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(truncate_str(&r.detail, 110))
                                                        .monospace()
                                                        .color(COL_API),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&r.detail);
                                            ui.add_sized(
                                                [165.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(&r.caller)
                                                        .monospace()
                                                        .small()
                                                        .color(COL_DIM),
                                                )
                                                .truncate(),
                                            );
                                            ui.add_sized(
                                                [72.0, 18.0],
                                                egui::Label::new(
                                                    RichText::new(&r.ret)
                                                        .monospace()
                                                        .color(COL_RET),
                                                )
                                                .truncate(),
                                            );
                                            if ui.small_button("Copy").clicked() {
                                                ui.ctx().copy_text(r.raw_copy.clone());
                                            }
                                        });
                                    }
                                    if reg_rows.len() > show_n {
                                        ui.label(
                                            RichText::new(format!(
                                                "... showing first {} of {} entries (use Search/Filter to narrow down)",
                                                show_n,
                                                reg_rows.len()
                                            ))
                                            .small()
                                            .color(COL_DIM),
                                        );
                                    }
                                });
                        }
                    });
                });

                ui.add_space(10.0);

                // ---- Section 2: PowerShell & CMD ----
                let cmd_header = format!(
                    "2. PowerShell & CMD ({} calls{})",
                    cmd_rows.len(),
                    if ps_console.is_empty() {
                        String::new()
                    } else {
                        format!(", {} console lines", ps_console.len())
                    }
                );
                egui::CollapsingHeader::new(
                    RichText::new(cmd_header)
                        .strong()
                        .size(14.5)
                        .color(COL_ACCENT),
                )
                .default_open(true)
                .show(ui, |ui| {
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.proc_mod_shell_only, "CMD / PowerShell only")
                                .on_hover_text("When unchecked, shows all CreateProcess / ShellExecute / WinExec calls too");
                            ui.separator();
                            ui.label("Search:");
                            ui.add(
                                TextEdit::singleline(&mut self.proc_mod_cmd_search)
                                    .desired_width(220.0),
                            );
                            if ui.small_button("Copy All").clicked() {
                                let text = cmd_rows
                                    .iter()
                                    .map(|r| r.raw_copy.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                ui.ctx().copy_text(text);
                            }
                        });
                        ui.separator();
                        if cmd_rows.is_empty() && ps_console.is_empty() {
                            ui.label(
                                RichText::new(
                                    "No PowerShell / CMD / process-launch calls found in the current trace.",
                                )
                                .color(COL_DIM),
                            );
                        } else {
                            ScrollArea::vertical()
                                .id_salt("procmod_cmd_scroll")
                                .max_height(260.0)
                                .show(ui, |ui| {
                                    for r in &cmd_rows {
                                        let badge_col = match r.tag {
                                            "PowerShell" => Color32::from_rgb(90, 175, 255),
                                            "CMD" => Color32::from_rgb(255, 195, 75),
                                            "WMIC" => Color32::from_rgb(190, 150, 255),
                                            _ => COL_DIM,
                                        };
                                        ui.group(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(format!("#{}", r.id))
                                                        .monospace()
                                                        .color(COL_DIM),
                                                );
                                                ui.label(
                                                    RichText::new(format!("[{}]", r.tag))
                                                        .monospace()
                                                        .strong()
                                                        .color(badge_col),
                                                );
                                                ui.label(
                                                    RichText::new(&r.func)
                                                        .monospace()
                                                        .color(COL_CALLER),
                                                );
                                                ui.separator();
                                                ui.label(
                                                    RichText::new(format!("at {}", r.caller))
                                                        .monospace()
                                                        .small()
                                                        .color(COL_DIM),
                                                );
                                                ui.separator();
                                                ui.label(
                                                    RichText::new(format!("ret: {}", r.ret))
                                                        .monospace()
                                                        .color(COL_RET),
                                                );
                                                if ui.small_button("Copy").clicked() {
                                                    ui.ctx().copy_text(r.raw_copy.clone());
                                                }
                                            });
                                            ui.label(
                                                RichText::new(truncate_str(&r.cmdline, 360))
                                                    .monospace()
                                                    .small()
                                                    .color(COL_API),
                                            )
                                            .on_hover_text(&r.cmdline);
                                        });
                                    }
                                    if !ps_console.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            RichText::new("Captured PowerShell / CMD Console Output")
                                                .strong()
                                                .small()
                                                .color(COL_CALLER),
                                        );
                                        for line in &ps_console {
                                            ui.label(
                                                RichText::new(line)
                                                    .monospace()
                                                    .small()
                                                    .color(COL_RET),
                                            );
                                        }
                                    }
                                });
                        }
                    });
                });
            });
    }
}
