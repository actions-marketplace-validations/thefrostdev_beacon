//! Beacon Full Hard AI Kill Switch (pure deterministic Rust, zero external crates).

pub mod detect;
pub mod input_guard;
pub mod netblock;
pub mod pin;
pub mod procs;
pub mod state;
pub mod watchdog;
pub mod tray;
pub mod wfp;

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::json::Json;
use crate::v17_taint::rfc3339_utc_now;

pub use procs::{resume_pid, suspend_pid, terminate_pid};
pub use state::{killstate_path, KillMode, KillOptions, KillState, TrackedProc};
pub use watchdog::{is_killed, is_killed_fresh, run_foreground_watchdog, start_watcher};

#[derive(Debug, Clone)]
pub struct KillReport {
    pub state: KillState,
    pub dry_run: bool,
    pub affected_count: usize,
}

impl KillReport {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), Json::Bool(true));
        m.insert("killed".to_string(), Json::Bool(self.state.killed));
        m.insert("dry_run".to_string(), Json::Bool(self.dry_run));
        m.insert("mode".to_string(), Json::Str(self.state.mode.as_str().to_string()));
        m.insert("affected_count".to_string(), Json::Num(self.affected_count as f64));
        m.insert("firewall_applied".to_string(), Json::Bool(self.state.firewall_applied));
        m.insert("hosts_applied".to_string(), Json::Bool(self.state.hosts_applied));
        m.insert("input_guard_active".to_string(), Json::Bool(self.state.input_guard_active));
        m.insert(
            "vms_stopped".to_string(),
            Json::Arr(self.state.vms_stopped.iter().map(|s| Json::Str(s.clone())).collect()),
        );
        m.insert(
            "warnings".to_string(),
            Json::Arr(self.state.warnings.iter().map(|s| Json::Str(s.clone())).collect()),
        );
        m.insert("state".to_string(), self.state.to_json());
        Json::Obj(m)
    }
}

#[derive(Debug, Clone)]
pub struct UnkillReport {
    pub cleared: bool,
    pub resumed_count: usize,
    pub skipped_count: usize,
    pub unlock_method: String,
    pub warnings: Vec<String>,
}

impl UnkillReport {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), Json::Bool(true));
        m.insert("cleared".to_string(), Json::Bool(self.cleared));
        m.insert("resumed_count".to_string(), Json::Num(self.resumed_count as f64));
        m.insert("skipped_count".to_string(), Json::Num(self.skipped_count as f64));
        m.insert("unlock_method".to_string(), Json::Str(self.unlock_method.clone()));
        m.insert(
            "warnings".to_string(),
            Json::Arr(self.warnings.iter().map(|s| Json::Str(s.clone())).collect()),
        );
        Json::Obj(m)
    }
}

#[derive(Debug, Clone)]
pub struct KillStatus {
    pub killed: bool,
    pub pin_configured: bool,
    pub recovery_code_available: bool,
    pub auto_kill_on_critical: bool,
    pub state: Option<KillState>,
}

impl KillStatus {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("killed".to_string(), Json::Bool(self.killed));
        m.insert("pin_configured".to_string(), Json::Bool(self.pin_configured));
        m.insert(
            "recovery_code_available".to_string(),
            Json::Bool(self.recovery_code_available),
        );
        m.insert(
            "auto_kill_on_critical".to_string(),
            Json::Bool(self.auto_kill_on_critical),
        );
        m.insert(
            "wfp_provider_guid".to_string(),
            Json::Str(wfp::BEACON_WFP_PROVIDER_GUID.format_braced()),
        );
        m.insert(
            "wfp_sublayer_guid".to_string(),
            Json::Str(wfp::BEACON_WFP_SUBLAYER_GUID.format_braced()),
        );
        m.insert(
            "wfp_boottime_supported".to_string(),
            Json::Bool(true),
        );
        if let Some(st) = &self.state {
            m.insert("mode".to_string(), Json::Str(st.mode.as_str().to_string()));
            m.insert("timestamp_utc".to_string(), Json::Str(st.timestamp_utc.clone()));
            m.insert("reason".to_string(), Json::Str(st.reason.clone()));
            m.insert("trigger".to_string(), Json::Str(st.trigger.clone()));
            m.insert("firewall_applied".to_string(), Json::Bool(st.firewall_applied));
            m.insert("hosts_applied".to_string(), Json::Bool(st.hosts_applied));
            m.insert("input_guard_active".to_string(), Json::Bool(st.input_guard_active));
            m.insert("paused_procs".to_string(), Json::Num(st.paused_procs.len() as f64));
            m.insert("killed_procs".to_string(), Json::Num(st.killed_procs.len() as f64));
            m.insert(
                "warnings".to_string(),
                Json::Arr(st.warnings.iter().map(|s| Json::Str(s.clone())).collect()),
            );
            m.insert("state".to_string(), st.to_json());
        }
        Json::Obj(m)
    }
}

pub fn auto_kill_enabled() -> bool {
    if let Ok(v) = std::env::var("BEACON_AUTO_KILL") {
        let t = v.trim().to_ascii_lowercase();
        if t == "1" || t == "true" || t == "yes" || t == "on" {
            return true;
        }
        if t == "0" || t == "false" || t == "no" || t == "off" {
            return false;
        }
    }
    pin::load_config().auto_kill_on_critical
}

pub fn set_auto_kill(enabled: bool) -> Result<(), String> {
    let mut cfg = pin::load_config();
    cfg.auto_kill_on_critical = enabled;
    pin::save_config(&cfg)
}

pub fn maybe_auto_kill_on_critical(tool: &str, reason: &str) -> Option<KillReport> {
    if !auto_kill_enabled() || is_killed() {
        return None;
    }
    let opts = KillOptions {
        mode: KillMode::FullLockdown,
        keep_vms: false,
        allow_lan: false,
        dry_run: false,
        reason: format!("auto_kill_critical:{}:{}", tool, reason),
        trigger: "auto_critical".to_string(),
    };
    activate(opts).ok()
}

pub fn activate(opts: KillOptions) -> Result<KillReport, String> {
    let mut warnings = Vec::new();

    let (paused_procs, killed_procs, mut proc_warns) =
        procs::stop_matching_processes(opts.mode, opts.dry_run);
    warnings.append(&mut proc_warns);

    let mut firewall_applied = false;
    let mut hosts_applied = false;
    let mut vms_stopped = Vec::new();
    let mut input_guard_active = false;

    match opts.mode {
        KillMode::FullLockdown => {
            match netblock::apply_firewall_airgap(opts.allow_lan, opts.dry_run) {
                Ok(applied) => firewall_applied = applied,
                Err(w) => warnings.push(w),
            }
            let (stopped, mut vm_warns) =
                netblock::shutdown_vms_and_containers(opts.keep_vms, opts.dry_run);
            vms_stopped = stopped;
            warnings.append(&mut vm_warns);

            if !opts.dry_run {
                let (ig_ok, ig_warn) = input_guard::start_input_guard();
                input_guard_active = ig_ok;
                if let Some(w) = ig_warn {
                    warnings.push(w);
                }
            }
        }
        KillMode::AiOff => {
            if !opts.dry_run {
                match netblock::apply_hosts_block() {
                    Ok(()) => hosts_applied = true,
                    Err(w) => warnings.push(format!(
                        "Hosts AI domain sinkhole requires Administrator/root privileges ({})",
                        w
                    )),
                }
            }
        }
    }

    let affected_count = paused_procs.len() + killed_procs.len();
    let kill_state = KillState {
        killed: !opts.dry_run,
        mode: opts.mode,
        timestamp_utc: rfc3339_utc_now(),
        reason: opts.reason,
        trigger: opts.trigger,
        allow_lan: opts.allow_lan,
        keep_vms: opts.keep_vms,
        firewall_applied,
        hosts_applied,
        vms_stopped,
        input_guard_active,
        paused_procs,
        killed_procs,
        warnings,
    };

    if !opts.dry_run {
        state::write_state(&kill_state)?;
        watchdog::set_killed_flag(true);
    }

    Ok(KillReport {
        state: kill_state,
        dry_run: opts.dry_run,
        affected_count,
    })
}

pub fn deactivate_with_secret(
    _trigger: &str,
    secret: Option<&str>,
) -> Result<UnkillReport, String> {
    let unlock_method = if pin::pin_is_configured() {
        let s = secret.ok_or_else(|| "PIN required to unlock Beacon AI kill switch.".to_string())?;
        match pin::verify_unlock_secret(s) {
            Ok(pin::UnlockMethod::Pin) => "pin".to_string(),
            Ok(pin::UnlockMethod::RecoveryCode) => "recovery_code".to_string(),
            Ok(pin::UnlockMethod::NoPinConfigured) => "none".to_string(),
            Err(e) => return Err(e.to_string()),
        }
    } else {
        "none".to_string()
    };

    let prev = state::read_state();
    let mut warnings = Vec::new();

    input_guard::stop_input_guard();

    #[cfg(windows)]
    {
        if let Err(w) = wfp::wfp_remove_all(false) {
            warnings.push(w);
        }
    }
    if let Some(st) = &prev {
        if st.firewall_applied || st.mode == KillMode::FullLockdown {
            if let Err(w) = netblock::remove_firewall_airgap() {
                warnings.push(w);
            }
        }
        if st.hosts_applied || st.mode == KillMode::AiOff {
            if let Err(w) = netblock::remove_hosts_block() {
                warnings.push(w);
            }
        }
    } else {
        let _ = netblock::remove_hosts_block();
    }

    let (resumed_count, skipped_count) = match &prev {
        Some(st) => procs::resume_tracked_processes(&st.paused_procs),
        None => (0, 0),
    };

    let cleared = state::remove_state()?;
    watchdog::set_killed_flag(false);

    Ok(UnkillReport {
        cleared,
        resumed_count,
        skipped_count,
        unlock_method,
        warnings,
    })
}

pub fn recover_network(dry_run: bool) -> netblock::NetRecoveryReport {
    netblock::recover_all_network(dry_run)
}

pub fn status() -> KillStatus {
    let st = state::read_state();
    let killed = st.as_ref().map(|s| s.killed).unwrap_or(false);
    watchdog::set_killed_flag(killed);
    let cfg = pin::load_config();
    KillStatus {
        killed,
        pin_configured: cfg.has_pin(),
        recovery_code_available: cfg.has_recovery_code(),
        auto_kill_on_critical: auto_kill_enabled(),
        state: st,
    }
}

pub fn service_unit_preview(exe_path: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        format!(
            "[Unit]\n\
             Description=Beacon AI Kill Switch Watchdog\n\
             After=network-pre.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             ExecStart={} kill-watchdog\n\
             Restart=always\n\
             RestartSec=1\n\
             User=root\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            exe_path
        )
    }
    #[cfg(target_os = "macos")]
    {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>Label</key><string>com.beaconfirewall.killswitch</string>\n\
               <key>ProgramArguments</key><array><string>{}</string><string>kill-watchdog</string></array>\n\
               <key>RunAtLoad</key><true/>\n\
               <key>KeepAlive</key><true/>\n\
             </dict>\n\
             </plist>\n",
            exe_path
        )
    }
    #[cfg(windows)]
    {
        format!(
            "sc.exe create BeaconAIKillSwitch binPath= \"\\\"{}\\\" kill-watchdog\" start= auto obj= LocalSystem",
            exe_path
        )
    }
}

/// Strict Windows Service SDDL:
/// - SY (SYSTEM) & BA (Administrators): full control
/// - IU (Interactive Users): query status only (NO stop WP, NO config DC, NO pause, NO delete)
pub const WINDOWS_SERVICE_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)";

pub fn windows_service_hardening_commands(exe_path: &str) -> Vec<Vec<String>> {
    let bin_path = format!("\\\"{}\\\" kill-watchdog", exe_path);
    vec![
        vec![
            "create".into(), "BeaconAIKillSwitch".into(),
            "binPath=".into(), bin_path,
            "start=".into(), "auto".into(),
            "obj=".into(), "LocalSystem".into(),
        ],
        vec![
            "failure".into(), "BeaconAIKillSwitch".into(),
            "reset=".into(), "60".into(),
            "actions=".into(), "restart/1000/restart/1000/restart/2000".into(),
        ],
        vec![
            "sdset".into(), "BeaconAIKillSwitch".into(),
            WINDOWS_SERVICE_SDDL.into(),
        ],
        vec!["start".into(), "BeaconAIKillSwitch".into()],
    ]
}

pub fn install_service() -> Result<String, String> {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("beacon-app"))
        .display()
        .to_string();
    #[cfg(target_os = "linux")]
    {
        let unit_path = PathBuf::from("/etc/systemd/system/beacon-killswitch.service");
        let unit = service_unit_preview(&exe);
        state::write_atomic(&unit_path, unit.as_bytes(), true).map_err(|e| {
            format!(
                "Installing systemd service requires root privileges ({}). Unit path: {:?}",
                e, unit_path
            )
        })?;
        let _ = std::process::Command::new("systemctl").args(["daemon-reload"]).output();
        let _ = std::process::Command::new("systemctl")
            .args(["enable", "--now", "beacon-killswitch.service"])
            .output();
        Ok(format!("Installed and enabled {} (mode 0600, Restart=always)", unit_path.display()))
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = PathBuf::from("/Library/LaunchDaemons/com.beaconfirewall.killswitch.plist");
        let plist = service_unit_preview(&exe);
        state::write_atomic(&plist_path, plist.as_bytes(), true).map_err(|e| {
            format!("Installing launchd daemon requires root privileges ({}).", e)
        })?;
        let _ = std::process::Command::new("launchctl")
            .args(["load", "-w", "/Library/LaunchDaemons/com.beaconfirewall.killswitch.plist"])
            .output();
        Ok(format!("Installed and loaded {} (mode 0600)", plist_path.display()))
    }
    #[cfg(windows)]
    {
        let cmds = windows_service_hardening_commands(&exe);
        // 1. Create service
        let out = std::process::Command::new("sc.exe")
            .args(&cmds[0])
            .output()
            .map_err(|e| format!("sc.exe failed: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "Installing Windows SYSTEM service requires Administrator privileges ({})",
                String::from_utf8_lossy(&out.stdout).trim()
            ));
        }
        // 2. Configure crash auto-restart (sc failure)
        let _ = std::process::Command::new("sc.exe").args(&cmds[1]).output();
        // 3. Apply anti-tamper SDDL (sc sdset) so normal Users cannot stop/pause/reconfigure
        let _ = std::process::Command::new("sc.exe").args(&cmds[2]).output();
        // 4. Start service
        let _ = std::process::Command::new("sc.exe").args(&cmds[3]).output();
        Ok("Installed and started hardened Windows SYSTEM service BeaconAIKillSwitch (SDDL + auto-restart)".to_string())
    }
}

pub fn uninstall_service() -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "beacon-killswitch.service"])
            .output();
        let unit_path = PathBuf::from("/etc/systemd/system/beacon-killswitch.service");
        if unit_path.exists() {
            std::fs::remove_file(&unit_path)
                .map_err(|e| format!("Removing systemd unit requires root ({})", e))?;
        }
        let _ = std::process::Command::new("systemctl").args(["daemon-reload"]).output();
        Ok("Uninstalled beacon-killswitch.service".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = PathBuf::from("/Library/LaunchDaemons/com.beaconfirewall.killswitch.plist");
        let _ = std::process::Command::new("launchctl")
            .args(["unload", "-w", "/Library/LaunchDaemons/com.beaconfirewall.killswitch.plist"])
            .output();
        if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("Removing launchd plist requires root ({})", e))?;
        }
        Ok("Uninstalled com.beaconfirewall.killswitch".to_string())
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("sc.exe")
            .args(["stop", "BeaconAIKillSwitch"])
            .output();
        let out = std::process::Command::new("sc.exe")
            .args(["delete", "BeaconAIKillSwitch"])
            .output()
            .map_err(|e| format!("sc.exe failed: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "Removing Windows service requires Administrator privileges ({})",
                String::from_utf8_lossy(&out.stdout).trim()
            ));
        }
        Ok("Uninstalled Windows service BeaconAIKillSwitch".to_string())
    }
}

pub fn service_status() -> String {
    #[cfg(target_os = "linux")]
    {
        let unit_path = PathBuf::from("/etc/systemd/system/beacon-killswitch.service");
        if !unit_path.exists() {
            return "not_installed".to_string();
        }
        match std::process::Command::new("systemctl")
            .args(["is-active", "beacon-killswitch.service"])
            .output()
        {
            Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            Err(_) => "installed".to_string(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        if PathBuf::from("/Library/LaunchDaemons/com.beaconfirewall.killswitch.plist").exists() {
            "installed".to_string()
        } else {
            "not_installed".to_string()
        }
    }
    #[cfg(windows)]
    {
        match std::process::Command::new("sc.exe")
            .args(["query", "BeaconAIKillSwitch"])
            .output()
        {
            Ok(o) if o.status.success() => {
                let s = String::from_utf8_lossy(&o.stdout);
                if s.contains("RUNNING") {
                    "running".to_string()
                } else {
                    "installed".to_string()
                }
            }
            _ => "not_installed".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_pbkdf2_and_pin_recovery_and_lockout() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp_cfg = std::env::temp_dir().join(format!(
            "beacon_ks_pin_test_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_cfg);
        std::env::set_var("BEACON_KILLCONFIG_PATH", &tmp_cfg);

        let recovery = pin::set_pin("849201").expect("set_pin");
        assert!(recovery.starts_with("BEACON-"));
        assert!(pin::pin_is_configured());

        assert_eq!(pin::verify_unlock_secret("849201"), Ok(pin::UnlockMethod::Pin));

        for expected_rem in [4u32, 3, 2, 1] {
            assert_eq!(
                pin::verify_unlock_secret("000000"),
                Err(pin::PinError::WrongPin { attempts_remaining: expected_rem })
            );
        }
        assert!(matches!(
            pin::verify_unlock_secret("000000"),
            Err(pin::PinError::LockedOut { .. })
        ));

        let mut cfg = pin::load_config();
        cfg.locked_until_epoch = 0;
        pin::save_config(&cfg).unwrap();

        assert_eq!(
            pin::verify_unlock_secret(&recovery),
            Ok(pin::UnlockMethod::RecoveryCode)
        );
        assert!(matches!(
            pin::verify_unlock_secret(&recovery),
            Err(pin::PinError::WrongPin { .. })
        ));

        pin::clear_pin().unwrap();
        assert!(!pin::pin_is_configured());
        std::env::remove_var("BEACON_KILLCONFIG_PATH");
        let _ = std::fs::remove_file(&tmp_cfg);
    }

    #[test]
    fn test_magic_byte_detection_for_renamed_models() {
        assert_eq!(
            detect::detect_model_magic_bytes(b"GGUF\x03\x00\x00\x00extra"),
            Some("model_magic:GGUF")
        );
        assert_eq!(
            detect::detect_model_magic_bytes(b"GGML\x01\x00\x00\x00"),
            Some("model_magic:GGML")
        );
        let hdr = br#"{"w":{"dtype":"F16","shape":[4,4]}}"#;
        let mut st_buf = (hdr.len() as u64).to_le_bytes().to_vec();
        st_buf.extend_from_slice(hdr);
        assert_eq!(
            detect::detect_model_magic_bytes(&st_buf),
            Some("model_magic:safetensors")
        );
        assert_eq!(detect::detect_model_magic_bytes(b"hello world regular notes"), None);
    }

    #[test]
    fn test_hosts_sinkhole_idempotency_and_byte_restore() {
        let tmp = std::env::temp_dir().join(format!(
            "beacon_ks_hosts_test_{}.txt",
            std::process::id()
        ));
        for orig in [
            "127.0.0.1 localhost\n::1 localhost\n",
            "127.0.0.1 localhost",
            "",
        ] {
            std::fs::write(&tmp, orig.as_bytes()).unwrap();
            netblock::apply_hosts_block_at(&tmp).unwrap();
            let after1 = std::fs::read_to_string(&tmp).unwrap();
            assert!(after1.contains(netblock::HOSTS_BEGIN));
            assert!(after1.contains("0.0.0.0 api.openai.com"));
            netblock::apply_hosts_block_at(&tmp).unwrap();
            let after2 = std::fs::read_to_string(&tmp).unwrap();
            assert_eq!(after1, after2);
            netblock::remove_hosts_block_at(&tmp).unwrap();
            let restored = std::fs::read_to_string(&tmp).unwrap();
            assert_eq!(restored, orig);
        }
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_firewall_rule_generation() {
        let nft = netblock::generate_nftables_rules(false);
        assert!(nft.contains("table inet beacon_kill"));
        assert!(nft.contains("type filter hook input priority 0; policy drop;"));
        assert!(nft.contains("type filter hook output priority 0; policy drop;"));
        assert!(nft.contains("iif \"lo\" accept"));
        assert!(nft.contains("oif \"lo\" accept"));

        let nft_lan = netblock::generate_nftables_rules(true);
        assert!(nft_lan.contains("192.168.0.0/16"));

        let win = netblock::generate_windows_netsh_commands(true);
        assert_eq!(win.len(), 6);
        assert!(win.iter().any(|c| c.iter().any(|a| a.contains("BeaconAIKillSwitch_BlockAll_in"))));
        assert!(win.iter().any(|c| c.iter().any(|a| a.contains("BeaconAIKillSwitch_BlockAll_out"))));

        let pf = netblock::generate_macos_pf_rules(false);
        assert!(pf.contains("block drop in all"));
        assert!(pf.contains("block drop out all"));
    }

    #[test]
    fn test_auto_kill_config_toggle() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp_cfg = std::env::temp_dir().join(format!(
            "beacon_ks_autokill_test_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_cfg);
        std::env::set_var("BEACON_KILLCONFIG_PATH", &tmp_cfg);
        std::env::remove_var("BEACON_AUTO_KILL");

        assert!(!auto_kill_enabled());
        set_auto_kill(true).unwrap();
        assert!(auto_kill_enabled());
        set_auto_kill(false).unwrap();
        assert!(!auto_kill_enabled());

        std::env::set_var("BEACON_AUTO_KILL", "1");
        assert!(auto_kill_enabled());
        std::env::remove_var("BEACON_AUTO_KILL");
        std::env::remove_var("BEACON_KILLCONFIG_PATH");
        let _ = std::fs::remove_file(&tmp_cfg);
    }

    #[test]
    fn test_anti_tamper_file_and_dir_permissions() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("beacon_ks_perms_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let st_path = dir.join("killswitch.state.json");
        let cfg_path = dir.join("killswitch.config.json");
        std::env::set_var("BEACON_KILLSTATE_PATH", &st_path);
        std::env::set_var("BEACON_KILLCONFIG_PATH", &cfg_path);

        let _ = pin::set_pin("739104").expect("set_pin");
        let st = KillState {
            killed: true,
            mode: KillMode::FullLockdown,
            timestamp_utc: "2026-12-26T12:00:00Z".into(),
            reason: "perm_test".into(),
            trigger: "test".into(),
            allow_lan: false,
            keep_vms: true,
            firewall_applied: false,
            hosts_applied: false,
            vms_stopped: vec![],
            input_guard_active: false,
            paused_procs: vec![],
            killed_procs: vec![],
            warnings: vec![],
        };
        state::write_state(&st).expect("write_state");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let st_mode = std::fs::metadata(&st_path).unwrap().permissions().mode() & 0o777;
            let cfg_mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode & 0o077, 0, "dir must have zero group/other bits, got {:o}", dir_mode);
            assert_eq!(st_mode & 0o077, 0, "state file must have zero group/other bits, got {:o}", st_mode);
            assert_eq!(cfg_mode & 0o077, 0, "config/PIN file must have zero group/other bits, got {:o}", cfg_mode);
            assert_eq!(st_mode, 0o600);
            assert_eq!(cfg_mode, 0o600);
        }

        std::env::remove_var("BEACON_KILLSTATE_PATH");
        std::env::remove_var("BEACON_KILLCONFIG_PATH");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_windows_acl_and_service_sddl_hardening() {
        let elev = state::generate_windows_icacls_args("C:\\ProgramData\\Beacon\\killswitch.config.json", true, "");
        assert!(elev.contains(&"/inheritance:r".to_string()));
        assert!(elev.contains(&"*S-1-5-18:(F)".to_string()));
        assert!(elev.contains(&"*S-1-5-32-544:(F)".to_string()));
        assert!(!elev.iter().any(|a| a.contains("Users")));

        let non_elev = state::generate_windows_icacls_args("C:\\Users\\test\\killswitch.config.json", false, "alice");
        assert!(non_elev.contains(&"/inheritance:r".to_string()));
        assert!(non_elev.contains(&"alice:(F)".to_string()));

        // Verify Windows service SDDL restricts IU (Interactive Users) to query-only (no WP stop, no DC config)
        let iu_ace = WINDOWS_SERVICE_SDDL.split('(').find(|p| p.contains(";;;IU)")).unwrap();
        assert!(!iu_ace.contains("WP"), "IU must not have stop permission");
        assert!(!iu_ace.contains("DC"), "IU must not have config change permission");
        assert!(!iu_ace.contains("WD"), "IU must not have WRITE_DAC permission");

        let cmds = windows_service_hardening_commands("C:\\Beacon\\beacon-app.exe");
        assert_eq!(cmds.len(), 4);
        assert_eq!(cmds[1][0], "failure");
        assert_eq!(cmds[2][0], "sdset");
    }
}
