//! "Not Even Type" Input Guard: blocks synthetic/injected keyboard & mouse events.
//!
//! - Windows: Low-level Win32 hooks (WH_KEYBOARD_LL + WH_MOUSE_LL) swallowing
//!   LLKHF_INJECTED / LLMHF_INJECTED events while passing physical user input cleanly.
//! - Linux/macOS: Audits /dev/uinput exposure and relies on process-tree termination
//!   of virtual-input & automation tools (xdotool, ydotool, pyautogui, playwright, etc.).

use std::sync::atomic::{AtomicBool, Ordering};

static INPUT_GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn is_active() -> bool {
    INPUT_GUARD_ACTIVE.load(Ordering::Relaxed)
}

#[cfg(windows)]
mod win_hook {
    use super::INPUT_GUARD_ACTIVE;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    const WH_KEYBOARD_LL: i32 = 13;
    const WH_MOUSE_LL: i32 = 14;
    const WM_QUIT: u32 = 0x0012;
    const LLKHF_INJECTED: u32 = 0x0000_0010;
    const LLKHF_LOWER_IL_INJECTED: u32 = 0x0000_0002;
    const LLMHF_INJECTED: u32 = 0x0000_0001;
    const LLMHF_LOWER_IL_INJECTED: u32 = 0x0000_0002;

    static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);

    #[repr(C)]
    struct KbdLlHookStruct {
        vk_code: u32,
        scan_code: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MsLlHookStruct {
        pt: Point,
        mouse_data: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
    }

    type HookProc = unsafe extern "system" fn(i32, usize, isize) -> isize;

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowsHookExW(id_hook: i32, lpfn: HookProc, hmod: isize, thread_id: u32) -> isize;
        fn UnhookWindowsHookEx(hhk: isize) -> i32;
        fn CallNextHookEx(hhk: isize, n_code: i32, w_param: usize, l_param: isize) -> isize;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }

    unsafe extern "system" fn kb_hook(n_code: i32, w_param: usize, l_param: isize) -> isize {
        if n_code >= 0 && l_param != 0 && INPUT_GUARD_ACTIVE.load(Ordering::Relaxed) {
            let info = &*(l_param as *const KbdLlHookStruct);
            if (info.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)) != 0 {
                return 1;
            }
        }
        CallNextHookEx(0, n_code, w_param, l_param)
    }

    unsafe extern "system" fn mouse_hook(n_code: i32, w_param: usize, l_param: isize) -> isize {
        if n_code >= 0 && l_param != 0 && INPUT_GUARD_ACTIVE.load(Ordering::Relaxed) {
            let info = &*(l_param as *const MsLlHookStruct);
            if (info.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0 {
                return 1;
            }
        }
        CallNextHookEx(0, n_code, w_param, l_param)
    }

    pub fn start() -> Result<bool, String> {
        if INPUT_GUARD_ACTIVE.swap(true, Ordering::SeqCst) {
            return Ok(true);
        }
        thread::Builder::new()
            .name("beacon-input-guard".to_string())
            .spawn(|| unsafe {
                let tid = GetCurrentThreadId();
                HOOK_THREAD_ID.store(tid, Ordering::SeqCst);
                let h_kb = SetWindowsHookExW(WH_KEYBOARD_LL, kb_hook, 0, 0);
                let h_ms = SetWindowsHookExW(WH_MOUSE_LL, mouse_hook, 0, 0);
                if h_kb != 0 || h_ms != 0 {
                    let mut msg: Msg = std::mem::zeroed();
                    while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
                if h_kb != 0 {
                    UnhookWindowsHookEx(h_kb);
                }
                if h_ms != 0 {
                    UnhookWindowsHookEx(h_ms);
                }
                HOOK_THREAD_ID.store(0, Ordering::SeqCst);
                INPUT_GUARD_ACTIVE.store(false, Ordering::SeqCst);
            })
            .map_err(|e| format!("spawn input guard thread: {}", e))?;
        Ok(true)
    }

    pub fn stop() {
        INPUT_GUARD_ACTIVE.store(false, Ordering::SeqCst);
        let tid = HOOK_THREAD_ID.load(Ordering::SeqCst);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
            }
        }
    }
}

pub fn start_input_guard() -> (bool, Option<String>) {
    #[cfg(windows)]
    {
        match win_hook::start() {
            Ok(active) => (active, None),
            Err(e) => (false, Some(e)),
        }
    }
    #[cfg(not(windows))]
    {
        INPUT_GUARD_ACTIVE.store(true, Ordering::SeqCst);
        let mut warning = None;
        #[cfg(target_os = "linux")]
        {
            if std::fs::OpenOptions::new().write(true).open("/dev/uinput").is_ok() {
                warning = Some(
                    "/dev/uinput is writable by current user; automation processes are killed continuously by watchdog".to_string(),
                );
            }
        }
        (true, warning)
    }
}

pub fn stop_input_guard() {
    #[cfg(windows)]
    {
        win_hook::stop();
    }
    #[cfg(not(windows))]
    {
        INPUT_GUARD_ACTIVE.store(false, Ordering::SeqCst);
    }
}
