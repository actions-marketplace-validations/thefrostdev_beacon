//! Lock-free kill-state flag & continuous anti-respawn watchdog (~250 ms polling).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::killswitch::input_guard;
use crate::killswitch::procs;
use crate::killswitch::state::{read_state, KillMode};

static KILLED_FLAG: AtomicBool = AtomicBool::new(false);
static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);

/// Lock-free hot-path check (updated every ~250 ms by background watchdog).
#[inline]
pub fn is_killed() -> bool {
    KILLED_FLAG.load(Ordering::Relaxed)
}

/// Refreshes the atomic flag directly from the kill-state file on disk.
pub fn is_killed_fresh() -> bool {
    let killed = read_state().map(|s| s.killed).unwrap_or(false);
    KILLED_FLAG.store(killed, Ordering::Relaxed);
    killed
}

pub fn set_killed_flag(v: bool) {
    KILLED_FLAG.store(v, Ordering::SeqCst);
}

/// Performs one anti-respawn enforcement sweep when the kill switch is active.
pub fn enforce_once() -> usize {
    let Some(st) = read_state() else {
        KILLED_FLAG.store(false, Ordering::Relaxed);
        if input_guard::is_active() {
            input_guard::stop_input_guard();
        }
        return 0;
    };
    KILLED_FLAG.store(st.killed, Ordering::Relaxed);
    if !st.killed {
        if input_guard::is_active() {
            input_guard::stop_input_guard();
        }
        return 0;
    }
    if st.mode == KillMode::FullLockdown && !input_guard::is_active() {
        let _ = input_guard::start_input_guard();
    }
    if std::env::var("BEACON_WATCHDOG_NO_ENFORCE").ok().as_deref() == Some("1") {
        return 0;
    }
    let (paused, killed, _) = procs::stop_matching_processes(st.mode, false);
    paused.len() + killed.len()
}

/// Starts the background anti-respawn watchdog thread (idempotent).
pub fn start_watcher() {
    let _ = is_killed_fresh();
    if WATCHER_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("beacon-kill-watchdog".to_string())
        .spawn(|| loop {
            let _ = enforce_once();
            let ms = if is_killed() { 100 } else { 250 };
            std::thread::sleep(Duration::from_millis(ms));
        });
}

/// Runs the anti-respawn watchdog in the foreground (used by the system service daemon).
pub fn run_foreground_watchdog() -> ! {
    loop {
        let _ = enforce_once();
        let ms = if is_killed() { 100 } else { 250 };
            std::thread::sleep(Duration::from_millis(ms));
    }
}
