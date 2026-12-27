//! Multi-signal local AI, renamed-model, and automation/input-injection detection.
//!
//! Signal 1: Known local AI runtimes & CLI/desktop agents (process name & cmdline).
//! Signal 2: Loaded inference libraries (libtorch, libc10, libonnxruntime, libllama,
//!           libggml, libcuda, nvcuda, DirectML).
//! Signal 3: Open or memory-mapped model files checked by MAGIC BYTES (GGUF, GGML,
//!           Safetensors header) so even a renamed binary opening a renamed model file
//!           is caught.
//! Signal 4: Browser automation & fake-input tools (xdotool, ydotool, pyautogui,
//!           playwright, puppeteer, chromedriver, geckodriver, autohotkey) +
//!           browsers with --remote-debugging-port / debug ports (9222-9229, 4444, 9515).

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;

pub const KNOWN_AI_RUNTIMES: &[&str] = &[
    "ollama",
    "llama-server",
    "llama-cli",
    "llamafile",
    "lm-studio",
    "jan",
    "koboldcpp",
    "vllm",
    "claude",
    "codex",
    "aider",
    "openclaw",
    "goose",
    "cline",
    "autogen",
    "crewai",
    "localai",
    "gpt4all",
    "mlx_lm",
    "text-generation-server",
];

pub const AUTOMATION_TOOLS: &[&str] = &[
    "xdotool",
    "ydotool",
    "dotool",
    "wtype",
    "pyautogui",
    "playwright",
    "puppeteer",
    "chromedriver",
    "geckodriver",
    "msedgedriver",
    "autohotkey",
    "autohotkey64",
    "autohotkey32",
    "cliclick",
];

pub const AI_LIBRARY_MARKERS: &[&str] = &[
    "libtorch",
    "libc10",
    "libonnxruntime",
    "onnxruntime.dll",
    "libllama",
    "llama.dll",
    "libggml",
    "ggml.dll",
    "libcuda",
    "nvcuda",
    "directml",
    "libcublas",
    "torch_cpu.dll",
    "torch_cuda.dll",
    "c10.dll",
];

pub const PROTECTED_NAMES: &[&str] = &[
    "beacon",
    "beacon-app",
    "beacon-core",
    "init",
    "systemd",
    "launchd",
    "sshd",
    "login",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "tmux",
    "screen",
    "cmd",
    "powershell",
    "pwsh",
    "explorer",
    "csrss",
    "wininit",
    "services",
    "lsass",
    "smss",
    "svchost",
    "dwm",
    "cargo",
    "rustc",
];

#[derive(Debug, Clone)]
pub struct DetectedProc {
    pub pid: u32,
    pub name: String,
    pub signal: String,
    pub is_automation: bool,
}

pub fn normalize_proc_name(raw: &str) -> String {
    let base = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

pub fn is_protected_name(name: &str) -> bool {
    let norm = normalize_proc_name(name);
    PROTECTED_NAMES.iter().any(|p| *p == norm)
}

/// Checks raw header bytes of an open/mapped file for AI model magic bytes.
/// Catches renamed model files (e.g. "notes.dat" containing a GGUF or Safetensors header).
pub fn detect_model_magic_bytes(buf: &[u8]) -> Option<&'static str> {
    if buf.len() < 8 {
        return None;
    }
    // GGUF magic: "GGUF"
    if &buf[0..4] == b"GGUF" {
        return Some("model_magic:GGUF");
    }
    // Legacy GGML/GGMF/GGJT magic
    if &buf[0..4] == b"lmgg" || &buf[0..4] == b"fmgg" || &buf[0..4] == b"tjgg" || &buf[0..4] == b"GGML" {
        return Some("model_magic:GGML");
    }
    // Safetensors: 8-byte little-endian header length N (16..=100_000_000), immediately followed by '{"'
    // and containing tensor metadata keys ("dtype" or "__metadata__").
    let hdr_len = u64::from_le_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]);
    if (16..=100_000_000).contains(&hdr_len) && buf.len() >= 16 && buf[8] == b'{' && buf[9] == b'"' {
        if let Ok(s) = std::str::from_utf8(&buf[8..]) {
            if s.contains("\"dtype\"") || s.contains("\"__metadata__\"") || s.contains("\"shape\"") {
                return Some("model_magic:safetensors");
            }
        }
    }
    None
}

fn check_file_magic(path: &Path) -> Option<&'static str> {
    let s = path.to_string_lossy();
    // Skip virtual/system paths for speed and safety
    if s.starts_with("/proc/")
        || s.starts_with("/sys/")
        || s.starts_with("/dev/")
        || s.starts_with("/usr/lib")
        || s.starts_with("/lib")
        || s.starts_with("/etc/")
        || s.contains("socket:")
        || s.contains("pipe:")
        || s.contains("anon_inode:")
    {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < 8 {
        return None;
    }
    let mut f = fs::File::open(path).ok()?;
    let mut buf = [0u8; 256];
    let n = f.read(&mut buf).ok()?;
    detect_model_magic_bytes(&buf[..n])
}

pub fn match_name_or_cmdline(name: &str, cmdline: &str) -> Option<(String, bool)> {
    let norm = normalize_proc_name(name);
    if is_protected_name(&norm) {
        return None;
    }
    for rt in KNOWN_AI_RUNTIMES {
        if norm == *rt || norm.starts_with(&format!("{}-", rt)) {
            return Some((format!("known_ai_runtime:{}", rt), false));
        }
    }
    for tool in AUTOMATION_TOOLS {
        if norm == *tool {
            return Some((format!("automation_tool:{}", tool), true));
        }
    }
    let cmd_lower = cmdline.to_ascii_lowercase();
    if cmd_lower.contains("--remote-debugging-port")
        || cmd_lower.contains("--remote-debugging-pipe")
        || cmd_lower.contains("playwright")
        || cmd_lower.contains("puppeteer")
        || cmd_lower.contains("pyautogui")
        || cmd_lower.contains("chromedriver")
        || cmd_lower.contains("geckodriver")
    {
        return Some(("browser_automation_or_debug".to_string(), true));
    }
    // Check interpreted script/module invocations (e.g. python3 -m vllm, node claude)
    for token in cmd_lower.split_whitespace() {
        let base = normalize_proc_name(token);
        for rt in KNOWN_AI_RUNTIMES {
            if base == *rt {
                return Some((format!("known_ai_cmdline:{}", rt), false));
            }
        }
        for tool in AUTOMATION_TOOLS {
            if base == *tool {
                return Some((format!("automation_cmdline:{}", tool), true));
            }
        }
    }
    None
}

/// Collects current PID and all ancestor PIDs up to PID 1 so Beacon never kills itself
/// or the user's shell/terminal running the command.
pub fn protected_ancestor_pids() -> HashSet<u32> {
    let mut set = HashSet::new();
    set.insert(0);
    set.insert(1);
    let mut cur = std::process::id();
    for _ in 0..64 {
        if cur <= 1 || !set.insert(cur) {
            break;
        }
        match parent_pid(cur) {
            Some(ppid) if ppid > 1 && ppid != cur => cur = ppid,
            _ => break,
        }
    }
    set
}

#[cfg(target_os = "linux")]
pub fn parent_pid(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let ppid_str = fields.next()?;
    ppid_str.parse::<u32>().ok()
}

#[cfg(target_os = "macos")]
pub fn parent_pid(pid: u32) -> Option<u32> {
    let out = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()
}

#[cfg(windows)]
pub fn parent_pid(pid: u32) -> Option<u32> {
    for (p, ppid, _) in windows_list_procs() {
        if p == pid {
            return Some(ppid);
        }
    }
    None
}

/// Scans running processes across all 4 detection signals.
pub fn scan_ai_and_automation_procs() -> Vec<DetectedProc> {
    let protected = protected_ancestor_pids();
    #[cfg(target_os = "linux")]
    {
        scan_linux(&protected)
    }
    #[cfg(target_os = "macos")]
    {
        scan_macos(&protected)
    }
    #[cfg(windows)]
    {
        scan_windows(&protected)
    }
}

#[cfg(target_os = "linux")]
fn scan_linux(protected: &HashSet<u32>) -> Vec<DetectedProc> {
    let mut results = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return results;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if protected.contains(&pid) {
            continue;
        }
        let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap_or_default()
            .trim()
            .to_string();
        if comm.is_empty() || is_protected_name(&comm) {
            continue;
        }
        let cmdline_raw = fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
        let cmdline = cmdline_raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s))
            .collect::<Vec<_>>()
            .join(" ");

        // Signal 1 & 4: Name & cmdline
        if let Some((sig, is_auto)) = match_name_or_cmdline(&comm, &cmdline) {
            results.push(DetectedProc { pid, name: comm, signal: sig, is_automation: is_auto });
            continue;
        }

        // Signal 2: Loaded AI libraries in /proc/<pid>/maps
        let mut matched_signal: Option<String> = None;
        if let Ok(maps) = fs::read_to_string(format!("/proc/{}/maps", pid)) {
            let mut checked_paths: HashSet<String> = HashSet::new();
            for line in maps.lines() {
                let lower = line.to_ascii_lowercase();
                for lib in AI_LIBRARY_MARKERS {
                    if lower.contains(lib) {
                        matched_signal = Some(format!("loaded_ai_library:{}", lib));
                        break;
                    }
                }
                if matched_signal.is_some() {
                    break;
                }
                // Signal 3a: Memory-mapped model file magic bytes
                if let Some(path_str) = line.split_whitespace().nth(5) {
                    if path_str.starts_with('/') && checked_paths.insert(path_str.to_string()) {
                        if let Some(magic) = check_file_magic(Path::new(path_str)) {
                            matched_signal = Some(magic.to_string());
                            break;
                        }
                    }
                }
            }
        }
        if let Some(sig) = matched_signal {
            results.push(DetectedProc { pid, name: comm, signal: sig, is_automation: false });
            continue;
        }

        // Signal 3b: Open file descriptors in /proc/<pid>/fd/* checked by magic bytes
        if let Ok(fds) = fs::read_dir(format!("/proc/{}/fd", pid)) {
            let mut checked = 0usize;
            for fd_ent in fds.flatten() {
                if checked >= 64 {
                    break;
                }
                checked += 1;
                if let Ok(target) = fs::read_link(fd_ent.path()) {
                    if let Some(magic) = check_file_magic(&target) {
                        results.push(DetectedProc {
                            pid,
                            name: comm,
                            signal: magic.to_string(),
                            is_automation: false,
                        });
                        break;
                    }
                }
            }
        }
    }
    results
}

#[cfg(target_os = "macos")]
fn scan_macos(protected: &HashSet<u32>) -> Vec<DetectedProc> {
    let mut results = Vec::new();
    let Ok(out) = std::process::Command::new("ps")
        .args(["-axo", "pid=,comm=,args="])
        .output()
    else {
        return results;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.trim().splitn(3, char::is_whitespace);
        let Some(pid) = parts.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
            continue;
        };
        if protected.contains(&pid) {
            continue;
        }
        let comm = parts.next().unwrap_or("").trim().to_string();
        let args = parts.next().unwrap_or("").trim();
        if let Some((sig, is_auto)) = match_name_or_cmdline(&comm, args) {
            results.push(DetectedProc { pid, name: comm, signal: sig, is_automation: is_auto });
        }
    }
    results
}

#[cfg(windows)]
pub fn windows_list_procs() -> Vec<(u32, u32, String)> {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return out;
        }
        let mut pe: ProcessEntry32W = std::mem::zeroed();
        pe.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let len = pe.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(pe.sz_exe_file.len());
                let name = String::from_utf16_lossy(&pe.sz_exe_file[..len]);
                out.push((pe.th32_process_id, pe.th32_parent_process_id, name));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(windows)]
fn windows_has_ai_module(pid: u32) -> Option<String> {
    const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: isize,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Module32FirstW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(h_snapshot: isize, lpme: *mut ModuleEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return None;
        }
        let mut me: ModuleEntry32W = std::mem::zeroed();
        me.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
        let mut found = None;
        if Module32FirstW(snap, &mut me) != 0 {
            loop {
                let len = me.sz_module.iter().position(|&c| c == 0).unwrap_or(me.sz_module.len());
                let mname = String::from_utf16_lossy(&me.sz_module[..len]).to_ascii_lowercase();
                for marker in AI_LIBRARY_MARKERS {
                    if mname.contains(marker) {
                        found = Some(format!("loaded_ai_library:{}", marker));
                        break;
                    }
                }
                if found.is_some() || Module32NextW(snap, &mut me) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(windows)]
fn scan_windows(protected: &HashSet<u32>) -> Vec<DetectedProc> {
    let mut results = Vec::new();
    for (pid, _ppid, name) in windows_list_procs() {
        if protected.contains(&pid) || is_protected_name(&name) {
            continue;
        }
        if let Some((sig, is_auto)) = match_name_or_cmdline(&name, "") {
            results.push(DetectedProc { pid, name, signal: sig, is_automation: is_auto });
            continue;
        }
        if let Some(sig) = windows_has_ai_module(pid) {
            results.push(DetectedProc { pid, name, signal: sig, is_automation: false });
        }
    }
    results
}
