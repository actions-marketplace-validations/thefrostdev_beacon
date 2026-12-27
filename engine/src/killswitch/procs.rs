//! Process-tree pause, resume, and termination with PID-reuse start-time guard.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::killswitch::detect::{
    is_protected_name, protected_ancestor_pids, scan_ai_and_automation_procs,
};
use crate::killswitch::state::{KillMode, TrackedProc};

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(target_os = "linux")]
const SIGSTOP: i32 = 19;
#[cfg(target_os = "linux")]
const SIGCONT: i32 = 18;
#[cfg(target_os = "macos")]
const SIGSTOP: i32 = 17;
#[cfg(target_os = "macos")]
const SIGCONT: i32 = 19;
#[cfg(unix)]
const SIGTERM: i32 = 15;
#[cfg(unix)]
const SIGKILL: i32 = 9;

/// Returns a monotonic process start timestamp used to guard against PID reuse.
pub fn process_start_time(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
        let rparen = stat.rfind(')')?;
        let after = stat.get(rparen + 2..)?;
        // Field 22 (1-based) is starttime; after ') ' is field 3 (index 0), so index 19 is starttime.
        after.split_whitespace().nth(19)?.parse::<u64>().ok()
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            return None;
        }
        // Simple FNV-1a 64-bit hash of lstart string
        let mut h: u64 = 0xcbf29ce484222325;
        for b in s.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        Some(h)
    }
    #[cfg(windows)]
    {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn GetProcessTimes(
                h: isize,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                return None;
            }
            let (mut c, mut e, mut k, mut u) = (
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
                FileTime::default(),
            );
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            if ok != 0 {
                Some(((c.high as u64) << 32) | (c.low as u64))
            } else {
                None
            }
        }
    }
}

pub fn suspend_pid(pid: u32) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("refusing to suspend protected PID".to_string());
    }
    #[cfg(unix)]
    {
        let rc = unsafe { kill(pid as i32, SIGSTOP) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("SIGSTOP pid {} failed: {}", pid, std::io::Error::last_os_error()))
        }
    }
    #[cfg(windows)]
    {
        windows_nt_suspend_or_resume(pid, true)
    }
}

pub fn resume_pid(pid: u32) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let rc = unsafe { kill(pid as i32, SIGCONT) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("SIGCONT pid {} failed: {}", pid, std::io::Error::last_os_error()))
        }
    }
    #[cfg(windows)]
    {
        windows_nt_suspend_or_resume(pid, false)
    }
}

/// Sends immediate non-blocking SIGTERM on Unix (or TerminateProcess on Windows).
fn send_term_now(pid: u32) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("refusing to terminate protected PID".to_string());
    }
    #[cfg(unix)]
    {
        let rc = unsafe { kill(pid as i32, SIGTERM) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(3) {
                return Ok(()); // ESRCH: already dead
            }
            return Err(format!("SIGTERM pid {} failed: {}", pid, err));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        terminate_pid(pid)
    }
}

/// Sends SIGKILL to any PIDs still alive after a single shared grace wait.
#[cfg(unix)]
fn force_kill_survivors(pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    std::thread::sleep(Duration::from_millis(30));
    for &pid in pids {
        if pid > 1 && pid != std::process::id() && unsafe { kill(pid as i32, 0) == 0 } {
            let _ = unsafe { kill(pid as i32, SIGKILL) };
        }
    }
}

#[cfg(not(unix))]
fn force_kill_survivors(_pids: &[u32]) {}

pub fn terminate_pid(pid: u32) -> Result<(), String> {
    if pid <= 1 || pid == std::process::id() {
        return Err("refusing to terminate protected PID".to_string());
    }
    #[cfg(unix)]
    {
        let rc = unsafe { kill(pid as i32, SIGTERM) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(3) {
                return Ok(()); // ESRCH: already dead
            }
            return Err(format!("SIGTERM pid {} failed: {}", pid, err));
        }
        std::thread::sleep(Duration::from_millis(60));
        let alive = unsafe { kill(pid as i32, 0) == 0 };
        if alive {
            let _ = unsafe { kill(pid as i32, SIGKILL) };
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        const PROCESS_TERMINATE: u32 = 0x0001;
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn TerminateProcess(h: isize, exit_code: u32) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h == 0 {
                return Err(format!("OpenProcess(TERMINATE) pid {} failed", pid));
            }
            let ok = TerminateProcess(h, 1);
            CloseHandle(h);
            if ok != 0 {
                Ok(())
            } else {
                Err(format!("TerminateProcess pid {} failed", pid))
            }
        }
    }
}

#[cfg(windows)]
fn windows_nt_suspend_or_resume(pid: u32, suspend: bool) -> Result<(), String> {
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(h: isize) -> i32;
        fn GetModuleHandleA(name: *const u8) -> isize;
        fn GetProcAddress(hmod: isize, proc_name: *const u8) -> *const core::ffi::c_void;
    }
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll == 0 {
            return Err("GetModuleHandleA(ntdll.dll) failed".to_string());
        }
        let sym = if suspend {
            b"NtSuspendProcess\0".as_ptr()
        } else {
            b"NtResumeProcess\0".as_ptr()
        };
        let addr = GetProcAddress(ntdll, sym);
        if addr.is_null() {
            return Err("NtSuspend/ResumeProcess not found".to_string());
        }
        let func: extern "system" fn(isize) -> i32 = std::mem::transmute(addr);
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if h == 0 {
            return Err(format!("OpenProcess(SUSPEND_RESUME) pid {} failed", pid));
        }
        let status = func(h);
        CloseHandle(h);
        if status == 0 {
            Ok(())
        } else {
            Err(format!("NtSuspend/ResumeProcess pid {} NTSTATUS=0x{:08x}", pid, status))
        }
    }
}

fn collect_descendants(roots: &[u32], protected: &HashSet<u32>) -> Vec<(u32, String)> {
    let mut children_map: HashMap<u32, Vec<(u32, String)>> = HashMap::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let Some(pid) = ent.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                    continue;
                };
                if let Some(ppid) = crate::killswitch::detect::parent_pid(pid) {
                    let name = std::fs::read_to_string(format!("/proc/{}/comm", pid))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    children_map.entry(ppid).or_default().push((pid, name));
                }
            }
        }
    }
    #[cfg(windows)]
    {
        for (pid, ppid, name) in crate::killswitch::detect::windows_list_procs() {
            children_map.entry(ppid).or_default().push((pid, name));
        }
    }
    let mut out = Vec::new();
    let mut seen: HashSet<u32> = roots.iter().copied().collect();
    let mut stack: Vec<u32> = roots.to_vec();
    while let Some(cur) = stack.pop() {
        if let Some(kids) = children_map.get(&cur) {
            for (kpid, kname) in kids {
                if !protected.contains(kpid) && !is_protected_name(kname) && seen.insert(*kpid) {
                    out.push((*kpid, kname.clone()));
                    stack.push(*kpid);
                }
            }
        }
    }
    out
}

/// Scans and stops (kills or suspends) all matching AI & automation process trees.
/// Uses a non-blocking burst SIGTERM across all targets followed by a single shared
/// 30 ms grace wait and batch SIGKILL so rapid respawn storms are crushed in <300 ms.
pub fn stop_matching_processes(
    mode: KillMode,
    dry_run: bool,
) -> (Vec<TrackedProc>, Vec<TrackedProc>, Vec<String>) {
    let detected = scan_ai_and_automation_procs();
    let protected = protected_ancestor_pids();
    let root_pids: Vec<u32> = detected.iter().map(|d| d.pid).collect();
    let descendants = collect_descendants(&root_pids, &protected);

    let mut paused = Vec::new();
    let mut killed = Vec::new();
    let mut warnings = Vec::new();
    let mut term_batch: Vec<u32> = Vec::new();

    for (pid, name) in descendants {
        let start_time = process_start_time(pid).unwrap_or(0);
        if dry_run {
            killed.push(TrackedProc {
                pid,
                name,
                start_time,
                signal: "process_tree_child".to_string(),
                action: "dry_run_kill".to_string(),
            });
            continue;
        }
        match mode {
            KillMode::FullLockdown => {
                if let Err(e) = send_term_now(pid) {
                    warnings.push(e);
                } else {
                    term_batch.push(pid);
                    killed.push(TrackedProc {
                        pid,
                        name,
                        start_time,
                        signal: "process_tree_child".to_string(),
                        action: "killed".to_string(),
                    });
                }
            }
            KillMode::AiOff => {
                if let Err(e) = suspend_pid(pid) {
                    warnings.push(e);
                } else {
                    paused.push(TrackedProc {
                        pid,
                        name,
                        start_time,
                        signal: "process_tree_child".to_string(),
                        action: "paused".to_string(),
                    });
                }
            }
        }
    }

    for d in detected {
        let start_time = process_start_time(d.pid).unwrap_or(0);
        if dry_run {
            killed.push(TrackedProc {
                pid: d.pid,
                name: d.name,
                start_time,
                signal: d.signal,
                action: if mode == KillMode::FullLockdown || d.is_automation {
                    "dry_run_kill".to_string()
                } else {
                    "dry_run_pause".to_string()
                },
            });
            continue;
        }
        if mode == KillMode::FullLockdown || d.is_automation {
            if let Err(e) = send_term_now(d.pid) {
                warnings.push(e);
            } else {
                term_batch.push(d.pid);
                killed.push(TrackedProc {
                    pid: d.pid,
                    name: d.name,
                    start_time,
                    signal: d.signal,
                    action: "killed".to_string(),
                });
            }
        } else if let Err(e) = suspend_pid(d.pid) {
            warnings.push(e);
        } else {
            paused.push(TrackedProc {
                pid: d.pid,
                name: d.name,
                start_time,
                signal: d.signal,
                action: "paused".to_string(),
            });
        }
    }

    force_kill_survivors(&term_batch);
    (paused, killed, warnings)
}

/// Resumes previously paused processes after verifying PID start-time (PID-reuse guard).
pub fn resume_tracked_processes(procs: &[TrackedProc]) -> (usize, usize) {
    let mut resumed = 0usize;
    let mut skipped = 0usize;
    for p in procs {
        if p.start_time != 0 {
            match process_start_time(p.pid) {
                Some(cur) if cur == p.start_time => {}
                _ => {
                    skipped += 1;
                    continue;
                }
            }
        }
        if resume_pid(p.pid).is_ok() {
            resumed += 1;
        } else {
            skipped += 1;
        }
    }
    (resumed, skipped)
}
