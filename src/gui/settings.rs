use super::*;

impl CMonApp {
    pub(super) fn settings_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/settings.json"))
    }

    pub(super) fn load_startup_settings(&mut self) {
        let Some(p) = Self::settings_file() else {
            return;
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return;
        };
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
            if let Some(b) = v.get("use_default_proxy").and_then(|x| x.as_bool()) {
                self.use_default_proxy = b;
            }
            if let Some(b) = v.get("random_hwid_on_startup").and_then(|x| x.as_bool()) {
                self.random_hwid_on_startup = b;
            }
            if let Some(b) = v.get("enable_mitm_on_startup").and_then(|x| x.as_bool()) {
                self.enable_mitm_on_startup = b;
            }
            if let Some(b) = v.get("mcp_enabled").and_then(|x| x.as_bool()) {
                self.mcp_enabled = b;
            }
            if let Some(s) = v.get("mcp_port").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.mcp_port = s.trim().to_string();
                }
            }
            if let Some(b) = v.get("show_load_popup").and_then(|x| x.as_bool()) {
                self.show_load_popup = b;
            }
            if let Some(b) = v.get("launch_via_explorer").and_then(|x| x.as_bool()) {
                self.launch_via_explorer = b;
            }
            if let Some(b) = v.get("insecure_tls").and_then(|x| x.as_bool()) {
                self.insecure_tls = b;
            }
            if let Some(b) = v.get("mock_cert_enabled").and_then(|x| x.as_bool()) {
                self.mock_cert_enabled = b;
            }
            if let Some(b) = v.get("mock_cert_sync").and_then(|x| x.as_bool()) {
                self.mock_cert_sync = b;
            }
            if let Some(b) = v.get("hide_wine_exports").and_then(|x| x.as_bool()) {
                self.hide_wine_exports = b;
            }
            if let Some(b) = v.get("fake_vm").and_then(|x| x.as_bool()) {
                self.fake_vm = b;
            }
            if let Some(b) = v.get("fake_wine").and_then(|x| x.as_bool()) {
                self.fake_wine = b;
            }
            if let Some(b) = v.get("fake_discord").and_then(|x| x.as_bool()) {
                self.fake_discord = b;
            }
            if let Some(s) = v.get("fake_discord_user").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_user = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_id").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_id = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_token").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_token = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_avatar").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_avatar = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_guild_id").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_guild_id = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_guild_name").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_guild_name = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_channel_id").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_channel_id = s.trim().to_string();
                }
            }
            if let Some(s) = v.get("fake_discord_channel_name").and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    self.fake_discord_channel_name = s.trim().to_string();
                }
            }
            if let Some(arr) = v.get("fake_discord_guilds").and_then(|x| x.as_array()) {
                let parsed: Vec<(String, String)> = arr
                    .iter()
                    .filter_map(|item| {
                        let a = item.as_array()?;
                        let name = a.first()?.as_str()?.trim().to_string();
                        let id = a.get(1)?.as_str()?.trim().to_string();
                        if name.is_empty() || id.is_empty() { None } else { Some((name, id)) }
                    })
                    .collect();
                if !parsed.is_empty() {
                    self.fake_discord_guilds = parsed;
                }
            }
            if let Some(arr) = v.get("fake_discord_channels").and_then(|x| x.as_array()) {
                let parsed: Vec<(String, String)> = arr
                    .iter()
                    .filter_map(|item| {
                        let a = item.as_array()?;
                        let name = a.first()?.as_str()?.trim().to_string();
                        let id = a.get(1)?.as_str()?.trim().to_string();
                        if name.is_empty() || id.is_empty() { None } else { Some((name, id)) }
                    })
                    .collect();
                if !parsed.is_empty() {
                    self.fake_discord_channels = parsed;
                }
            }
            if let Some(b) = v.get("dump_mem_dll").and_then(|x| x.as_bool()) {
                self.dump_mem_dll = b;
            }
            if let Some(b) = v.get("clean_mem_dll").and_then(|x| x.as_bool()) {
                self.clean_mem_dll = b;
            }
            if let Some(b) = v.get("pc_trust").and_then(|x| x.as_bool()) {
                self.pc_trust = b;
            }
            if let Some(arr) = v.get("pc_trust_apps").and_then(|x| x.as_array()) {
                let chosen: HashSet<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_lowercase()))
                    .collect();
                for (name, on) in &mut self.pc_trust_presets {
                    *on = chosen.contains(&name.to_lowercase());
                }
            }
            if let Some(arr) = v.get("enabled_decoys").and_then(|x| x.as_array()) {
                let chosen: Vec<String> = arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
                for (_, on) in &mut self.decoy_presets {
                    *on = false;
                }
                for name in chosen {
                    if let Some((_, on)) = self
                        .decoy_presets
                        .iter_mut()
                        .find(|(existing, _)| existing.eq_ignore_ascii_case(&name))
                    {
                        *on = true;
                    } else {
                        self.decoy_presets.push((name, true));
                    }
                }
            }
            if let Some(b) = v.get("trace_children").and_then(|x| x.as_bool()) {
                self.trace_children = b;
            }
            if let Some(b) = v.get("block_screenshot").and_then(|x| x.as_bool()) {
                self.block_screenshot = b;
            }
            if let Some(b) = v.get("screenshot_custom_enabled").and_then(|x| x.as_bool()) {
                self.screenshot_custom_enabled = b;
            }
            if let Some(s) = v.get("screenshot_image_path").and_then(|x| x.as_str()) {
                self.screenshot_image_path = s.to_string();
            }
            if let Some(s) = v.get("default_reg_profile").and_then(|x| x.as_str()) {
                let t = s.trim();
                self.default_reg_profile = if t.is_empty() { None } else { Some(t.to_string()) };
            }
            if let Some(s) = v.get("active_pc_profile").and_then(|x| x.as_str()) {
                let t = s.trim();
                self.active_pc_profile = if t.is_empty() { None } else { Some(t.to_string()) };
            }
        }
    }

    pub(super) fn start_mcp_server(&mut self) {
        self.stop_mcp_server();
        let port = self.mcp_port.trim().parse::<u16>().unwrap_or(47321);
        match crate::mcp::start_http_server(port) {
            Ok(handle) => {
                let url = format!("http://127.0.0.1:{}/mcp", handle.port);
                self.mcp_status = format!("Running: {}", url);
                self.log_console(format!("[mcp] Started HTTP server on {}", url));
                self.mcp_handle = Some(handle);
            }
            Err(e) => {
                self.mcp_status = format!("Error: {}", e);
                self.log_console(format!("[mcp] {}", e));
            }
        }
    }

    pub(super) fn stop_mcp_server(&mut self) {
        if let Some(handle) = self.mcp_handle.take() {
            handle.stop();
            self.log_console("[mcp] Stopped HTTP server");
        }
        self.mcp_status = "Disabled".into();
    }

    pub(super) fn save_startup_settings(&self) {
        if let Some(p) = Self::settings_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let obj = serde_json::json!({
                "use_default_proxy": self.use_default_proxy,
                "random_hwid_on_startup": self.random_hwid_on_startup,
                "enable_mitm_on_startup": self.enable_mitm_on_startup,
                "mcp_enabled": self.mcp_enabled,
                "mcp_port": self.mcp_port,
                "show_load_popup": self.show_load_popup,
                "launch_via_explorer": self.launch_via_explorer,
                "insecure_tls": self.insecure_tls,
                "mock_cert_enabled": self.mock_cert_enabled,
                "mock_cert_sync": self.mock_cert_sync,
                "hide_wine_exports": self.hide_wine_exports,
                "fake_vm": self.fake_vm,
                "fake_wine": self.fake_wine,
                "fake_discord": self.fake_discord,
                "fake_discord_user": self.fake_discord_user,
                "fake_discord_id": self.fake_discord_id,
                "fake_discord_token": self.fake_discord_token,
                "fake_discord_avatar": self.fake_discord_avatar,
                "fake_discord_guild_id": self.fake_discord_guild_id,
                "fake_discord_guild_name": self.fake_discord_guild_name,
                "fake_discord_channel_id": self.fake_discord_channel_id,
                "fake_discord_channel_name": self.fake_discord_channel_name,
                "fake_discord_guilds": self.fake_discord_guilds.iter().map(|(n, i)| serde_json::json!([n, i])).collect::<Vec<_>>(),
                "fake_discord_channels": self.fake_discord_channels.iter().map(|(n, i)| serde_json::json!([n, i])).collect::<Vec<_>>(),
                "dump_mem_dll": self.dump_mem_dll,
                "clean_mem_dll": self.clean_mem_dll,
                "pc_trust": self.pc_trust,
                "pc_trust_apps": self.pc_trust_presets.iter().filter(|(_, on)| *on).map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                "enabled_decoys": self.decoy_presets.iter().filter(|(_, on)| *on).map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                "trace_children": self.trace_children,
                "block_screenshot": self.block_screenshot,
                "screenshot_custom_enabled": self.screenshot_custom_enabled,
                "screenshot_image_path": self.screenshot_image_path,
                "default_reg_profile": self.default_reg_profile,
                "active_pc_profile": self.active_pc_profile,
            });
            let _ = std::fs::write(p, serde_json::to_string_pretty(&obj).unwrap_or_default());
        }
    }

    pub(super) fn proxies_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/proxies.txt"))
    }

    pub(super) fn reg_profiles_file() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".config/cmon/reg_profiles.json"))
    }

    pub(super) fn load_reg_profiles() -> Vec<RegProfile> {
        let Some(p) = Self::reg_profiles_file() else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<RegProfile>>(&content).unwrap_or_default()
    }

    pub(super) fn save_reg_profiles(&self) {
        if let Some(p) = Self::reg_profiles_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&self.reg_profiles) {
                let _ = std::fs::write(p, json);
            }
        }
    }

    pub(super) fn snapshot_reg_profile(&self, name: String) -> RegProfile {
        RegProfile {
            name,
            machine_guid: self.reg_machine_guid.clone(),
            product_id: self.reg_product_id.clone(),
            computer_name: self.reg_computer_name.clone(),
            bios_vendor: self.reg_bios_vendor.clone(),
            sys_manufacturer: self.reg_sys_manufacturer.clone(),
            sys_product: self.reg_sys_product.clone(),
            board_product: self.reg_board_product.clone(),
            board_serial: self.reg_board_serial.clone(),
            bios_version: self.reg_bios_version.clone(),
        }
    }

    pub(super) fn apply_reg_profile_struct(&mut self, p: &RegProfile) {
        self.reg_machine_guid = p.machine_guid.clone();
        self.reg_product_id = p.product_id.clone();
        self.reg_computer_name = p.computer_name.clone();
        self.reg_bios_vendor = p.bios_vendor.clone();
        self.reg_sys_manufacturer = p.sys_manufacturer.clone();
        self.reg_sys_product = p.sys_product.clone();
        self.reg_board_product = p.board_product.clone();
        if !p.board_serial.is_empty() {
            self.reg_board_serial = p.board_serial.clone();
        }
        self.reg_bios_version = p.bios_version.clone();
    }

    pub(super) fn load_saved_proxies() -> Vec<String> {
        let Some(p) = Self::proxies_file() else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    pub(super) fn save_proxies_to_disk(&self) {
        if let Some(p) = Self::proxies_file() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, self.saved_proxies.join("\n"));
        }
    }

    pub(super) fn start_proxy_test(&mut self) {
        if self.proxy_testing {
            return;
        }
        let proxy = self.proxy_url.trim().to_string();
        let (tx, rx) = mpsc::channel();
        self.proxy_testing = true;
        self.proxy_rx = Some(rx);
        self.proxy_test_status = "Testing...".into();

        thread::spawn(move || {
            let t0 = Instant::now();
            let mut cmd = Command::new("curl");
            cmd.arg("-sS").arg("--max-time").arg("8");
            if !proxy.is_empty() {
                cmd.arg("-x").arg(&proxy);
            }
            cmd.arg("https://api.ipify.org");
            let msg = match cmd.output() {
                Ok(out) if out.status.success() => {
                    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    format!("Exit IP: {} ({}ms)", ip, t0.elapsed().as_millis())
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if err.is_empty() {
                        format!("Failed (exit {:?})", out.status.code())
                    } else {
                        format!("Error: {}", err)
                    }
                }
                Err(e) => format!("curl error: {}", e),
            };
            let _ = tx.send(msg);
        });
    }

    pub(super) fn rand_u64() -> u64 {
        let mut buf = [0u8; 8];
        if let Ok(mut f) = File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
            u64::from_le_bytes(buf)
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x1234_5678_9abc_def0)
        }
    }

    pub(super) fn randomize_reg_profile(&mut self) {
        let a = Self::rand_u64();
        let b = Self::rand_u64();
        self.reg_machine_guid = format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            ((a >> 16) & 0xffff) as u16,
            (a & 0x0fff) as u16,
            (0x8000 | ((b >> 48) & 0x3fff)) as u16,
            b & 0xffff_ffff_ffff
        );
        self.reg_product_id = format!(
            "{:05}-{:05}-{:05}-AA{:03}",
            (a % 89999) + 10000,
            ((a >> 12) % 89999) + 10000,
            (b % 89999) + 10000,
            (b >> 20) % 999
        );
        self.reg_computer_name = format!("DESKTOP-{:07X}", a & 0x0fff_ffff);
        let vendors = ["American Megatrends Inc.", "Award Software", "Phoenix Technologies", "Insyde Corp."];
        let makers = ["ASUS", "MSI", "Gigabyte Technology Co., Ltd.", "ASRock", "Dell Inc.", "Lenovo"];
        let boards = ["PRIME B660M-A", "MAG B650 TOMAHAWK", "B760 GAMING X", "Z790 Steel Legend", "OptiPlex 7010"];
        self.reg_bios_vendor = vendors[(a as usize) % vendors.len()].into();
        self.reg_sys_manufacturer = makers[(b as usize) % makers.len()].into();
        self.reg_sys_product = format!("Model-{:04X}", (a >> 8) & 0xffff);
        self.reg_board_product = boards[((a ^ b) as usize) % boards.len()].into();
        self.reg_board_serial = format!("{:015}", (a ^ b.rotate_left(13)) % 900_000_000_000_000 + 100_000_000_000_000);
        self.reg_bios_version = format!("{}.{}", (a % 9) + 1, (b % 90) + 10);
    }

    pub(super) fn build_reg_text(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\").replace('"', "\\\"")
        }
        let mut txt = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography]\r\n\
\"MachineGuid\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion]\r\n\
\"ProductId\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName]\r\n\
\"ComputerName\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName]\r\n\
\"ComputerName\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS]\r\n\
\"BIOSVendor\"=\"{}\"\r\n\
\"SystemManufacturer\"=\"{}\"\r\n\
\"SystemProductName\"=\"{}\"\r\n\
\"BaseBoardProduct\"=\"{}\"\r\n\
\"BaseBoardSerialNumber\"=\"{}\"\r\n\
\"BIOSVersion\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SystemInformation]\r\n\
\"SystemManufacturer\"=\"{}\"\r\n\
\"SystemProductName\"=\"{}\"\r\n\
\"BIOSVendor\"=\"{}\"\r\n\
\"BIOSVersion\"=\"{}\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk\\Enum]\r\n\
\"0\"=\"SCSI\\\\Disk&Ven_NVMe&Prod_{}\\\\4&1a2b3c4d&0&000000\"\r\n\
\"Count\"=dword:00000001\r\n\
\"NextInstance\"=dword:00000001\r\n\r\n\
[HKEY_LOCAL_MACHINE\\HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0]\r\n\
\"Identifier\"=\"{}\"\r\n",
            esc(&self.reg_machine_guid),
            esc(&self.reg_product_id),
            esc(&self.reg_computer_name),
            esc(&self.reg_computer_name),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_bios_vendor }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_sys_manufacturer }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_sys_product }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_board_product }),
            esc(if self.fake_vm { "0" } else { &self.reg_board_serial }),
            esc(if self.fake_vm { "VBOX   - 1" } else { &self.reg_bios_version }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_sys_manufacturer }),
            esc(if self.fake_vm { "VirtualBox" } else { &self.reg_sys_product }),
            esc(if self.fake_vm { "innotek GmbH" } else { &self.reg_bios_vendor }),
            esc(if self.fake_vm { "VBOX   - 1" } else { &self.reg_bios_version }),
            esc(if self.fake_vm { "VBOX_HARDDISK" } else { "Samsung_SSD_980" }),
            esc(if self.fake_vm { "VBOX HARDDISK" } else { "Samsung SSD 980 PRO" }),
        );
        if self.fake_vm {
            txt.push_str(
                "\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vioserial]\r\n\
\"DisplayName\"=\"VirtIO Serial Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vioscsi]\r\n\
\"DisplayName\"=\"VirtIO SCSI Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\VBoxGuest]\r\n\
\"DisplayName\"=\"VirtualBox Guest Driver\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\vmtools]\r\n\
\"DisplayName\"=\"VMware Tools\"\r\n"
            );
        }
        txt
    }

}
