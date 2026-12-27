//! Atomic kill-switch state & configuration persistence.
//!
//! Pure std Rust, zero external crates. Supports BEACON_KILLSTATE_PATH and
//! BEACON_KILLCONFIG_PATH environment overrides for isolated testing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::json::{self, Json};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillMode {
    /// Full Lockdown: proxy hard-lock + process-tree kill + anti-respawn watchdog
    /// + inbound & outbound OS firewall air-gap + VM/Docker/WSL shutdown + input guard.
    FullLockdown,
    /// AI-Off: proxy hard-lock + AI runtime pause / automation kill + watchdog
    /// + managed hosts-file AI domain sinkhole (keeps normal non-AI internet & VMs).
    AiOff,
}

impl KillMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            KillMode::FullLockdown => "full_lockdown",
            KillMode::AiOff => "ai_off",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ai_off" | "ai-off" | "pause" | "soft" => KillMode::AiOff,
            _ => KillMode::FullLockdown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct KillOptions {
    pub mode: KillMode,
    pub keep_vms: bool,
    pub allow_lan: bool,
    pub dry_run: bool,
    pub reason: String,
    pub trigger: String,
}

impl Default for KillOptions {
    fn default() -> Self {
        Self {
            mode: KillMode::FullLockdown,
            keep_vms: false,
            allow_lan: false,
            dry_run: false,
            reason: "manual".to_string(),
            trigger: "cli".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedProc {
    pub pid: u32,
    pub name: String,
    pub start_time: u64,
    pub signal: String,
    pub action: String,
}

impl TrackedProc {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("pid".to_string(), Json::Num(self.pid as f64));
        m.insert("name".to_string(), Json::Str(self.name.clone()));
        m.insert("start_time".to_string(), Json::Num(self.start_time as f64));
        m.insert("signal".to_string(), Json::Str(self.signal.clone()));
        m.insert("action".to_string(), Json::Str(self.action.clone()));
        Json::Obj(m)
    }

    pub fn from_json(v: &Json) -> Option<Self> {
        let m = match v {
            Json::Obj(m) => m,
            _ => return None,
        };
        let pid = m.get("pid").and_then(|x| x.as_f64())? as u32;
        let name = m.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let start_time = m.get("start_time").and_then(|x| x.as_f64()).unwrap_or(0.0) as u64;
        let signal = m.get("signal").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let action = m.get("action").and_then(|x| x.as_str()).unwrap_or("").to_string();
        Some(Self { pid, name, start_time, signal, action })
    }
}

#[derive(Debug, Clone)]
pub struct KillState {
    pub killed: bool,
    pub mode: KillMode,
    pub timestamp_utc: String,
    pub reason: String,
    pub trigger: String,
    pub allow_lan: bool,
    pub keep_vms: bool,
    pub firewall_applied: bool,
    pub hosts_applied: bool,
    pub vms_stopped: Vec<String>,
    pub input_guard_active: bool,
    pub paused_procs: Vec<TrackedProc>,
    pub killed_procs: Vec<TrackedProc>,
    pub warnings: Vec<String>,
}

impl KillState {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("killed".to_string(), Json::Bool(self.killed));
        m.insert("mode".to_string(), Json::Str(self.mode.as_str().to_string()));
        m.insert("timestamp_utc".to_string(), Json::Str(self.timestamp_utc.clone()));
        m.insert("reason".to_string(), Json::Str(self.reason.clone()));
        m.insert("trigger".to_string(), Json::Str(self.trigger.clone()));
        m.insert("allow_lan".to_string(), Json::Bool(self.allow_lan));
        m.insert("keep_vms".to_string(), Json::Bool(self.keep_vms));
        m.insert("firewall_applied".to_string(), Json::Bool(self.firewall_applied));
        m.insert("hosts_applied".to_string(), Json::Bool(self.hosts_applied));
        m.insert(
            "vms_stopped".to_string(),
            Json::Arr(self.vms_stopped.iter().map(|s| Json::Str(s.clone())).collect()),
        );
        m.insert("input_guard_active".to_string(), Json::Bool(self.input_guard_active));
        m.insert(
            "paused_procs".to_string(),
            Json::Arr(self.paused_procs.iter().map(|p| p.to_json()).collect()),
        );
        m.insert(
            "killed_procs".to_string(),
            Json::Arr(self.killed_procs.iter().map(|p| p.to_json()).collect()),
        );
        m.insert(
            "warnings".to_string(),
            Json::Arr(self.warnings.iter().map(|s| Json::Str(s.clone())).collect()),
        );
        Json::Obj(m)
    }

    pub fn from_json(v: &Json) -> Option<Self> {
        let m = match v {
            Json::Obj(m) => m,
            _ => return None,
        };
        let killed = m.get("killed").and_then(|x| x.as_bool()).unwrap_or(false);
        let mode = m
            .get("mode")
            .and_then(|x| x.as_str())
            .map(KillMode::from_str_lossy)
            .unwrap_or(KillMode::FullLockdown);
        let timestamp_utc = m.get("timestamp_utc").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let reason = m.get("reason").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let trigger = m.get("trigger").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let allow_lan = m.get("allow_lan").and_then(|x| x.as_bool()).unwrap_or(false);
        let keep_vms = m.get("keep_vms").and_then(|x| x.as_bool()).unwrap_or(false);
        let firewall_applied = m.get("firewall_applied").and_then(|x| x.as_bool()).unwrap_or(false);
        let hosts_applied = m.get("hosts_applied").and_then(|x| x.as_bool()).unwrap_or(false);
        let input_guard_active = m.get("input_guard_active").and_then(|x| x.as_bool()).unwrap_or(false);
        let str_arr = |k: &str| -> Vec<String> {
            match m.get(k) {
                Some(Json::Arr(arr)) => arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect(),
                _ => Vec::new(),
            }
        };
        let proc_arr = |k: &str| -> Vec<TrackedProc> {
            match m.get(k) {
                Some(Json::Arr(arr)) => arr.iter().filter_map(TrackedProc::from_json).collect(),
                _ => Vec::new(),
            }
        };
        Some(Self {
            killed,
            mode,
            timestamp_utc,
            reason,
            trigger,
            allow_lan,
            keep_vms,
            firewall_applied,
            hosts_applied,
            vms_stopped: str_arr("vms_stopped"),
            input_guard_active,
            paused_procs: proc_arr("paused_procs"),
            killed_procs: proc_arr("killed_procs"),
            warnings: str_arr("warnings"),
        })
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(p) = std::env::var("LOCALAPPDATA") {
            if !p.trim().is_empty() {
                return PathBuf::from(p).join("Beacon");
            }
        }
        if let Ok(p) = std::env::var("USERPROFILE") {
            if !p.trim().is_empty() {
                return PathBuf::from(p).join(".beacon");
            }
        }
        PathBuf::from(r"C:\ProgramData\Beacon")
    }
    #[cfg(not(windows))]
    {
        if let Ok(h) = std::env::var("HOME") {
            if !h.trim().is_empty() {
                return PathBuf::from(h).join(".beacon");
            }
        }
        PathBuf::from("/tmp/.beacon")
    }
}

pub fn killstate_path() -> PathBuf {
    if let Ok(p) = std::env::var("BEACON_KILLSTATE_PATH") {
        let t = p.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    default_data_dir().join("killswitch.state.json")
}

pub fn killconfig_path() -> PathBuf {
    if let Ok(p) = std::env::var("BEACON_KILLCONFIG_PATH") {
        let t = p.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if let Ok(p) = std::env::var("BEACON_KILLSTATE_PATH") {
        let t = p.trim();
        if !t.is_empty() {
            let pb = PathBuf::from(t);
            if let Some(parent) = pb.parent() {
                return parent.join("killswitch.config.json");
            }
        }
    }
    default_data_dir().join("killswitch.config.json")
}

/// Generates Windows icacls arguments for strict anti-tamper ACLs (no inheritance,
/// no read/write for normal Users). Uses well-known SIDs (*S-1-5-18 = SYSTEM,
/// *S-1-5-32-544 = Administrators) so it works across all Windows locales.
pub fn generate_windows_icacls_args(path: &str, elevated: bool, username: &str) -> Vec<String> {
    if elevated {
        vec![
            path.to_string(),
            "/inheritance:r".to_string(),
            "/grant:r".to_string(),
            "*S-1-5-18:(F)".to_string(),
            "*S-1-5-32-544:(F)".to_string(),
        ]
    } else {
        vec![
            path.to_string(),
            "/inheritance:r".to_string(),
            "/grant:r".to_string(),
            format!("{}:(F)", username),
            "*S-1-5-18:(F)".to_string(),
        ]
    }
}

#[cfg(windows)]
fn apply_strict_windows_acl(path: &Path) {
    let p_str = path.to_string_lossy().to_string();
    // Try SYSTEM + Administrators only first (succeeds when elevated)
    let elev_args = generate_windows_icacls_args(&p_str, true, "");
    if let Ok(o) = std::process::Command::new("icacls").args(&elev_args).output() {
        if o.status.success() {
            return;
        }
    }
    // Fallback for non-elevated user: strip inheritance, grant only current user + SYSTEM
    if let Ok(user) = std::env::var("USERNAME") {
        let u = user.trim();
        if !u.is_empty() {
            let user_args = generate_windows_icacls_args(&p_str, false, u);
            let _ = std::process::Command::new("icacls").args(&user_args).output();
        }
    }
}

#[cfg(unix)]
fn is_shared_temp_dir(p: &Path) -> bool {
    matches!(
        p.to_str(),
        Some("/tmp") | Some("/var/tmp") | Some("/private/tmp") | Some("/")
    )
}

#[cfg(unix)]
fn harden_unix_path(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    // If running elevated (euid == 0), enforce root:root ownership
    extern "C" {
        fn geteuid() -> u32;
        fn chown(path: *const std::os::raw::c_char, owner: u32, group: u32) -> i32;
    }
    unsafe {
        if geteuid() == 0 {
            if let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
                let _ = chown(cpath.as_ptr(), 0, 0);
            }
        }
    }
}

/// Atomically writes a file with strict anti-tamper permissions:
/// - Unix: 0700 on dedicated parent dir, 0600 on file created with O_CREAT mode 0600
///   (zero read/write/exec for group & other), and root:root when elevated.
/// - Windows: icacls /inheritance:r granting ONLY SYSTEM+Administrators (or current user
///   when non-elevated), blocking normal Users from reading PIN/recovery hashes or tampering.
pub fn write_atomic(path: &Path, contents: &[u8], secret_perms: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create dir {:?}: {}", parent, e))?;
            #[cfg(unix)]
            if !is_shared_temp_dir(parent) {
                harden_unix_path(parent, 0o700);
            }
        }
    }
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|x| x.to_str()).unwrap_or("beacon"),
        std::process::id(),
        n
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            let file_mode = if secret_perms { 0o600 } else { 0o600 };
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(file_mode)
                .open(&tmp_path)
                .map_err(|e| format!("create {:?}: {}", tmp_path, e))?
        };
        #[cfg(not(unix))]
        let mut f = {
            let _ = secret_perms;
            fs::File::create(&tmp_path).map_err(|e| format!("create {:?}: {}", tmp_path, e))?
        };
        #[cfg(unix)]
        harden_unix_path(&tmp_path, 0o600);
        f.write_all(contents).map_err(|e| format!("write {:?}: {}", tmp_path, e))?;
        let _ = f.sync_all();
    }
    #[cfg(windows)]
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {:?} -> {:?}: {}", tmp_path, path, e)
    })?;
    #[cfg(unix)]
    harden_unix_path(path, 0o600);
    #[cfg(windows)]
    apply_strict_windows_acl(path);
    Ok(())
}

pub fn read_state() -> Option<KillState> {
    let p = killstate_path();
    let txt = fs::read_to_string(&p).ok()?;
    let j = json::parse_strict(&txt).ok()?;
    KillState::from_json(&j)
}

pub fn write_state(state: &KillState) -> Result<(), String> {
    let p = killstate_path();
    let body = state.to_json().to_json_string();
    write_atomic(&p, body.as_bytes(), true)
}

pub fn remove_state() -> Result<bool, String> {
    let p = killstate_path();
    if !p.exists() {
        return Ok(false);
    }
    fs::remove_file(&p).map_err(|e| format!("remove {:?}: {}", p, e))?;
    Ok(true)
}
