//! Native Windows System Tray, Floating Brian Panic Pill & Global Emergency Hotkey
//! for Beacon Firewall, pure std Rust + raw Win32 FFI, zero external crates.
//!
//! Includes cross-platform procedural 32x32 RGBA Brian icon rasterization,
//! hotkey chord parsing, widget layout/state machine, --dry-run preview, and
//! 64-bit Windows SDK ABI struct layout verification.

use std::ffi::c_void;

// ---------------------------------------------------------------------------
// 64-bit Windows ABI Structs (#[repr(C)], verified against Windows SDK)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Msg {
    pub hwnd: isize,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt: Point,
}

pub type WndProcFn = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WndClassExW {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wnd_proc: Option<WndProcFn>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: isize,
    pub h_icon: isize,
    pub h_cursor: isize,
    pub hbr_background: isize,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: isize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PaintStruct {
    pub hdc: isize,
    pub f_erase: i32,
    pub rc_paint: Rect,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IconInfo {
    pub f_icon: i32,
    pub x_hotspot: u32,
    pub y_hotspot: u32,
    pub hbm_mask: isize,
    pub hbm_color: isize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BitmapInfoHeader {
    pub bi_size: u32,
    pub bi_width: i32,
    pub bi_height: i32,
    pub bi_planes: u16,
    pub bi_bit_count: u16,
    pub bi_compression: u32,
    pub bi_size_image: u32,
    pub bi_x_pels_per_meter: i32,
    pub bi_y_pels_per_meter: i32,
    pub bi_clr_used: u32,
    pub bi_clr_important: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NotifyIconDataW {
    pub cb_size: u32,
    pub hwnd: isize,
    pub u_id: u32,
    pub u_flags: u32,
    pub u_callback_message: u32,
    pub h_icon: isize,
    pub sz_tip: [u16; 128],
    pub dw_state: u32,
    pub dw_state_mask: u32,
    pub sz_info: [u16; 256],
    pub u_timeout_or_version: u32,
    pub sz_info_title: [u16; 64],
    pub dw_info_flags: u32,
    pub guid_item: [u8; 16],
    pub h_balloon_icon: isize,
}

// ---------------------------------------------------------------------------
// Hotkey Parser & Tray Configuration
// ---------------------------------------------------------------------------

pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_SHIFT: u32 = 0x0004;
pub const MOD_WIN: u32 = 0x0008;
pub const MOD_NOREPEAT: u32 = 0x4000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeySpec {
    pub modifiers: u32,
    pub vk: u32,
    pub display: String,
}

impl Default for HotkeySpec {
    fn default() -> Self {
        Self {
            modifiers: MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT,
            vk: b'K' as u32,
            display: "Ctrl+Alt+Shift+K".to_string(),
        }
    }
}

pub fn parse_hotkey(spec: &str) -> Result<HotkeySpec, String> {
    let mut mods = MOD_NOREPEAT;
    let mut vk: Option<u32> = None;
    let mut labels = Vec::new();

    for raw in spec.split('+') {
        let tok = raw.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }
        match tok.as_str() {
            "ctrl" | "control" => {
                mods |= MOD_CONTROL;
                labels.push("Ctrl".to_string());
            }
            "alt" => {
                mods |= MOD_ALT;
                labels.push("Alt".to_string());
            }
            "shift" => {
                mods |= MOD_SHIFT;
                labels.push("Shift".to_string());
            }
            "win" | "super" | "meta" => {
                mods |= MOD_WIN;
                labels.push("Win".to_string());
            }
            other => {
                if other.len() == 1 {
                    let ch = other.as_bytes()[0].to_ascii_uppercase();
                    if ch.is_ascii_alphanumeric() {
                        vk = Some(ch as u32);
                        labels.push((ch as char).to_string());
                        continue;
                    }
                }
                if let Some(num) = other.strip_prefix('f') {
                    if let Ok(n) = num.parse::<u32>() {
                        if (1..=12).contains(&n) {
                            vk = Some(0x6F + n);
                            labels.push(format!("F{}", n));
                            continue;
                        }
                    }
                }
                return Err(format!("invalid hotkey token '{}'", raw.trim()));
            }
        }
    }

    let key = vk.ok_or_else(|| "hotkey must include a key (e.g. ctrl+alt+shift+k)".to_string())?;
    if (mods & (MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_WIN)) == 0 {
        return Err("hotkey must include at least one modifier (ctrl, alt, shift, or win)".to_string());
    }
    Ok(HotkeySpec {
        modifiers: mods,
        vk: key,
        display: labels.join("+"),
    })
}

#[derive(Debug, Clone)]
pub struct TrayConfig {
    pub show_widget: bool,
    pub hotkey: HotkeySpec,
    pub ui_port: u16,
    pub dry_run: bool,
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            show_widget: true,
            hotkey: HotkeySpec::default(),
            ui_port: 8765,
            dry_run: false,
        }
    }
}

pub const WIDGET_WIDTH: i32 = 256;
pub const WIDGET_HEIGHT: i32 = 56;
pub const WIDGET_RADIUS: i32 = 16;
pub const WIDGET_BTN_RECT: Rect = Rect { left: 162, top: 10, right: 246, bottom: 46 };

pub fn widget_dock_position(screen_w: i32, _screen_h: i32) -> (i32, i32) {
    let x = (screen_w - WIDGET_WIDTH - 20).max(16);
    (x, 20)
}

pub fn point_in_rect(x: i32, y: i32, r: Rect) -> bool {
    x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
}

pub const MENU_ITEMS: &[(&str, u32)] = &[
    ("KILL AI NOW (AI-Off)", 1001),
    ("TOTAL LOCKDOWN (Hard Air-Gap)", 1002),
    ("Show / Hide Floating Brian Widget", 1003),
    ("Open Beacon Unlock UI (127.0.0.1)", 1004),
    ("Emergency Network Recovery", 1005),
    ("Exit Tray", 1006),
];

pub fn format_tray_dry_run(cfg: &TrayConfig) -> String {
    let mut out = String::new();
    out.push_str("Beacon Firewall Desktop Tray & Brian Panic Widget (DRY-RUN):\n");
    out.push_str(&format!("  Global Hotkey : {} (mods=0x{:04X}, vk=0x{:02X})\n", cfg.hotkey.display, cfg.hotkey.modifiers, cfg.hotkey.vk));
    out.push_str(&format!("  Brian Widget  : {} ({}x{} px rounded pill, top-right dock, draggable)\n",
        if cfg.show_widget { "enabled" } else { "hidden" }, WIDGET_WIDTH, WIDGET_HEIGHT));
    out.push_str("  Brian Icons   : embedded 32x32 RGBA procedural HICON (Standby #FF4D00 / Lockdown #FF2A2A)\n");
    out.push_str(&format!("  Local UI URL  : http://127.0.0.1:{}\n", cfg.ui_port));
    out.push_str("  Context Menu  :\n");
    for (label, id) in MENU_ITEMS {
        out.push_str(&format!("    - [{}] {}\n", id, label));
    }
    out
}

// ---------------------------------------------------------------------------
// Procedural 32x32 BGRA Brian Mascot Icon Rasterizer (zero external assets)
// ---------------------------------------------------------------------------

pub const ICON_SIZE: usize = 32;

/// Generates a 32x32 BGRA pixel buffer (4096 bytes) for Brian the Beacon Firewall mascot.
/// - Standby (locked_down = false): vibrant Beacon orange (#FF4D00) round body, antenna dot,
///   white expressive eyes, calm smile on transparent background.
/// - Lockdown (locked_down = true): crimson alert shield ring (#FF2A2A) around Brian with
///   determined brows and focused eyes.
pub fn rasterize_brian_icon(locked_down: bool) -> Vec<u8> {
    let mut buf = vec![0u8; ICON_SIZE * ICON_SIZE * 4];
    let set_px = |buf: &mut [u8], x: i32, y: i32, r: u8, g: u8, b: u8, a: u8| {
        if x >= 0 && y >= 0 && (x as usize) < ICON_SIZE && (y as usize) < ICON_SIZE {
            let idx = ((y as usize) * ICON_SIZE + (x as usize)) * 4;
            buf[idx] = b;
            buf[idx + 1] = g;
            buf[idx + 2] = r;
            buf[idx + 3] = a;
        }
    };

    let cx = 15.5_f32;
    let cy = 18.0_f32;
    let body_r = if locked_down { 10.2_f32 } else { 11.2_f32 };

    for y in 0..ICON_SIZE as i32 {
        for x in 0..ICON_SIZE as i32 {
            let fx = x as f32;
            let fy = y as f32;
            let dx = fx - cx;
            let dy = fy - cy;
            let dist = (dx * dx + dy * dy).sqrt();

            // Outer red alert shield ring when locked down
            if locked_down && dist >= 11.2 && dist <= 13.8 {
                set_px(&mut buf, x, y, 0xFF, 0x2A, 0x2A, 0xFF);
                continue;
            }

            // Antenna stem (x=15..=16, y=5..=8)
            if (x == 15 || x == 16) && (5..=8).contains(&y) {
                set_px(&mut buf, x, y, 0xFF, 0x4D, 0x00, 0xFF);
            }

            // Antenna glowing Signal-Dot tip centered at (15.5, 3.5)
            let ad = ((fx - 15.5).powi(2) + (fy - 3.5).powi(2)).sqrt();
            if ad <= 2.4 {
                if locked_down {
                    set_px(&mut buf, x, y, 0xFF, 0x2A, 0x2A, 0xFF);
                } else {
                    set_px(&mut buf, x, y, 0xFF, 0x6A, 0x1A, 0xFF);
                }
            }

            // Brian's round head/body
            if dist <= body_r {
                let mut r = 0xFFu8;
                let mut g: u8 = if locked_down { 0x3A } else { 0x4D };
                let b = 0x00u8;
                if dy < -3.0 && dist < body_r - 1.5 {
                    g = g.saturating_add(24);
                }
                if dist > body_r - 1.1 {
                    r = 0xC8;
                    g = 0x28;
                }
                set_px(&mut buf, x, y, r, g, b, 0xFF);
            }

            // White expressive eyes at (11.5, 16.5) and (19.5, 16.5)
            let el = ((fx - 11.5).powi(2) + (fy - 16.5).powi(2)).sqrt();
            let er = ((fx - 19.5).powi(2) + (fy - 16.5).powi(2)).sqrt();
            if el <= 2.6 || er <= 2.6 {
                set_px(&mut buf, x, y, 0xFF, 0xFF, 0xFF, 0xFF);
            }
            // Dark pupils
            let pl = ((fx - 11.8).powi(2) + (fy - 16.8).powi(2)).sqrt();
            let pr = ((fx - 19.2).powi(2) + (fy - 16.8).powi(2)).sqrt();
            if pl <= 1.15 || pr <= 1.15 {
                set_px(&mut buf, x, y, 0x08, 0x08, 0x08, 0xFF);
            }

            if locked_down {
                // Determined angled eyebrows
                if y == 13 && (10..=13).contains(&x) && (x - 10) >= 1 {
                    set_px(&mut buf, x, y, 0x08, 0x08, 0x08, 0xFF);
                }
                if y == 13 && (18..=21).contains(&x) && (21 - x) >= 1 {
                    set_px(&mut buf, x, y, 0x08, 0x08, 0x08, 0xFF);
                }
                // Serious flat mouth
                if y == 22 && (12..=19).contains(&x) {
                    set_px(&mut buf, x, y, 0x08, 0x08, 0x08, 0xFF);
                }
            } else {
                // Calm happy smile curve
                let md = ((fx - 15.5).powi(2) + (fy - 20.5).powi(2)).sqrt();
                if fy >= 21.5 && md >= 2.2 && md <= 3.4 {
                    set_px(&mut buf, x, y, 0x08, 0x08, 0x08, 0xFF);
                }
            }
        }
    }

    buf
}

// ---------------------------------------------------------------------------
// Native Windows Tray, Global Hotkey & Floating Brian Pill (#[cfg(windows)])
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_tray {
    use super::*;
    use crate::killswitch::{self, KillMode, KillOptions};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, Ordering};

    const WM_DESTROY: u32 = 0x0002;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_COMMAND: u32 = 0x0111;
    const WM_TIMER: u32 = 0x0113;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_HOTKEY: u32 = 0x0312;
    const WM_APP_TRAY: u32 = 0x8001;

    const HTCLIENT: isize = 1;
    const HTCAPTION: isize = 2;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const NIF_INFO: u32 = 0x0000_0010;
    const NIIF_INFO: u32 = 0x0000_0001;
    const NIIF_WARNING: u32 = 0x0000_0002;

    const MF_STRING: u32 = 0x0000_0000;
    const TPM_RIGHTALIGN: u32 = 0x0008;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_RETURNCMD: u32 = 0x0100;
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const DI_NORMAL: u32 = 0x0003;
    const TRANSPARENT: i32 = 1;
    const DT_VCENTER: u32 = 0x0004;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_CENTER: u32 = 0x0001;

    const HOTKEY_ID: i32 = 0xB3AC;
    const TIMER_SYNC_ID: usize = 1;

    static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
    static WIDGET_HWND: AtomicIsize = AtomicIsize::new(0);
    static ICON_STANDBY: AtomicIsize = AtomicIsize::new(0);
    static ICON_LOCKDOWN: AtomicIsize = AtomicIsize::new(0);
    static LAST_KILLED: AtomicBool = AtomicBool::new(false);
    static WIDGET_VISIBLE: AtomicBool = AtomicBool::new(true);
    static UI_PORT: AtomicU16 = AtomicU16::new(8765);

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> isize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(wc: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex_style: u32, class_name: *const u16, window_name: *const u16, style: u32,
            x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, inst: isize, param: *mut c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
        fn InvalidateRect(hwnd: isize, rect: *const Rect, erase: i32) -> i32;
        fn GetMessageW(msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn RegisterHotKey(hwnd: isize, id: i32, mods: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: isize, id: i32) -> i32;
        fn SetTimer(hwnd: isize, id: usize, elapse_ms: u32, func: *const c_void) -> usize;
        fn KillTimer(hwnd: isize, id: usize) -> i32;
        fn CreatePopupMenu() -> isize;
        fn AppendMenuW(hmenu: isize, flags: u32, id: usize, item: *const u16) -> i32;
        fn TrackPopupMenu(hmenu: isize, flags: u32, x: i32, y: i32, res: i32, hwnd: isize, r: *const Rect) -> i32;
        fn DestroyMenu(hmenu: isize) -> i32;
        fn GetCursorPos(pt: *mut Point) -> i32;
        fn ScreenToClient(hwnd: isize, pt: *mut Point) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
        fn BeginPaint(hwnd: isize, ps: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, ps: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, r: *const Rect, hbr: isize) -> i32;
        fn FrameRect(hdc: isize, r: *const Rect, hbr: isize) -> i32;
        fn DrawTextW(hdc: isize, text: *const u16, count: i32, r: *mut Rect, fmt: u32) -> i32;
        fn CreateIconIndirect(info: *const IconInfo) -> isize;
        fn DestroyIcon(hicon: isize) -> i32;
        fn DrawIconEx(hdc: isize, x: i32, y: i32, hicon: isize, w: i32, h: i32, step: u32, br: isize, flags: u32) -> i32;
        fn SetWindowRgn(hwnd: isize, hrgn: isize, redraw: i32) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateDIBSection(hdc: isize, bmi: *const BitmapInfoHeader, usage: u32, bits: *mut *mut c_void, sec: isize, off: u32) -> isize;
        fn CreateBitmap(w: i32, h: i32, planes: u32, bpp: u32, bits: *const c_void) -> isize;
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> isize;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
        fn DeleteObject(obj: isize) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(msg: u32, data: *const NotifyIconDataW) -> i32;
        fn ShellExecuteW(hwnd: isize, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn copy_wide_fixed<const N: usize>(dst: &mut [u16; N], s: &str) {
        for (i, ch) in s.encode_utf16().take(N - 1).enumerate() {
            dst[i] = ch;
        }
    }

    fn create_brian_hicon(locked_down: bool) -> isize {
        let pixels = rasterize_brian_icon(locked_down);
        unsafe {
            let mut bmi = BitmapInfoHeader::default();
            bmi.bi_size = std::mem::size_of::<BitmapInfoHeader>() as u32;
            bmi.bi_width = ICON_SIZE as i32;
            bmi.bi_height = -(ICON_SIZE as i32);
            bmi.bi_planes = 1;
            bmi.bi_bit_count = 32;
            let mut bits: *mut c_void = ptr::null_mut();
            let hbm_color = CreateDIBSection(0, &bmi, 0, &mut bits, 0, 0);
            if hbm_color == 0 || bits.is_null() {
                return 0;
            }
            ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, pixels.len());
            let mask_bytes = vec![0u8; ICON_SIZE * ICON_SIZE / 8];
            let hbm_mask = CreateBitmap(ICON_SIZE as i32, ICON_SIZE as i32, 1, 1, mask_bytes.as_ptr() as *const c_void);
            let info = IconInfo {
                f_icon: 1,
                x_hotspot: 0,
                y_hotspot: 0,
                hbm_mask,
                hbm_color,
            };
            let hicon = CreateIconIndirect(&info);
            DeleteObject(hbm_color);
            DeleteObject(hbm_mask);
            hicon
        }
    }

    fn open_local_ui() {
        let port = UI_PORT.load(Ordering::Relaxed);
        let url = wide(&format!("http://127.0.0.1:{}", port));
        let op = wide("open");
        unsafe {
            let _ = ShellExecuteW(0, op.as_ptr(), url.as_ptr(), ptr::null(), ptr::null(), SW_SHOW);
        }
    }

    fn update_tray_icon(killed: bool, balloon_title: Option<&str>, balloon_msg: Option<&str>) {
        let hwnd = TRAY_HWND.load(Ordering::Relaxed);
        if hwnd == 0 {
            return;
        }
        let hicon = if killed {
            ICON_LOCKDOWN.load(Ordering::Relaxed)
        } else {
            ICON_STANDBY.load(Ordering::Relaxed)
        };
        unsafe {
            let mut nid: NotifyIconDataW = std::mem::zeroed();
            nid.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
            nid.hwnd = hwnd;
            nid.u_id = 1;
            nid.u_flags = NIF_ICON | NIF_TIP;
            nid.h_icon = hicon;
            let tip = if killed {
                "Beacon Firewall · LOCKED DOWN (AI Halted)"
            } else {
                "Beacon Firewall · Ready (Brian Watching)"
            };
            copy_wide_fixed(&mut nid.sz_tip, tip);
            if let (Some(t), Some(m)) = (balloon_title, balloon_msg) {
                nid.u_flags |= NIF_INFO;
                copy_wide_fixed(&mut nid.sz_info_title, t);
                copy_wide_fixed(&mut nid.sz_info, m);
                nid.dw_info_flags = if killed { NIIF_WARNING } else { NIIF_INFO };
            }
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
        let wh = WIDGET_HWND.load(Ordering::Relaxed);
        if wh != 0 {
            unsafe {
                InvalidateRect(wh, ptr::null(), 1);
            }
        }
    }

    fn trigger_kill(mode: KillMode, trigger: &str) {
        let opts = KillOptions {
            mode,
            keep_vms: false,
            allow_lan: false,
            dry_run: false,
            reason: format!("tray_{}", trigger),
            trigger: trigger.to_string(),
        };
        if let Ok(rep) = killswitch::activate(opts) {
            LAST_KILLED.store(true, Ordering::SeqCst);
            let msg = format!(
                "{} AI process(es) stopped. Enter PIN in Beacon UI to unlock.",
                rep.affected_count
            );
            update_tray_icon(true, Some("BEACON LOCKED DOWN"), Some(&msg));
        }
    }

    fn toggle_widget_visibility() {
        let wh = WIDGET_HWND.load(Ordering::Relaxed);
        if wh == 0 {
            return;
        }
        let now_vis = !WIDGET_VISIBLE.load(Ordering::SeqCst);
        WIDGET_VISIBLE.store(now_vis, Ordering::SeqCst);
        unsafe {
            ShowWindow(wh, if now_vis { SW_SHOW } else { SW_HIDE });
        }
    }

    fn handle_menu_cmd(cmd: u32) {
        match cmd {
            1001 => trigger_kill(KillMode::AiOff, "tray_menu_ai_off"),
            1002 => trigger_kill(KillMode::FullLockdown, "tray_menu_lockdown"),
            1003 => toggle_widget_visibility(),
            1004 => open_local_ui(),
            1005 => {
                let rep = killswitch::recover_network(false);
                update_tray_icon(
                    killswitch::is_killed_fresh(),
                    Some("Beacon Network Recovery"),
                    Some(&rep.wfp_detail),
                );
            }
            1006 => unsafe { PostQuitMessage(0) },
            _ => {}
        }
    }

    unsafe extern "system" fn tray_wnd_proc(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize {
        match msg {
            WM_HOTKEY if wp as i32 == HOTKEY_ID => {
                trigger_kill(KillMode::FullLockdown, "global_hotkey");
                0
            }
            WM_TIMER if wp == TIMER_SYNC_ID => {
                let cur = killswitch::is_killed_fresh();
                let prev = LAST_KILLED.swap(cur, Ordering::SeqCst);
                if cur != prev {
                    if cur {
                        update_tray_icon(true, Some("BEACON LOCKED DOWN"), Some("Kill switch activated. Enter PIN to unlock."));
                    } else {
                        update_tray_icon(false, Some("BEACON UNLOCKED"), Some("System back to normal."));
                    }
                }
                0
            }
            WM_APP_TRAY => {
                let ev = (lp & 0xFFFF) as u32;
                if ev == WM_LBUTTONUP {
                    if WIDGET_HWND.load(Ordering::Relaxed) != 0 {
                        toggle_widget_visibility();
                    } else {
                        open_local_ui();
                    }
                } else if ev == WM_RBUTTONUP {
                    let hmenu = CreatePopupMenu();
                    if hmenu != 0 {
                        for (label, id) in MENU_ITEMS {
                            let w = wide(label);
                            AppendMenuW(hmenu, MF_STRING, *id as usize, w.as_ptr());
                        }
                        let mut pt = Point::default();
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        let cmd = TrackPopupMenu(hmenu, TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD, pt.x, pt.y, 0, hwnd, ptr::null());
                        DestroyMenu(hmenu);
                        if cmd > 0 {
                            handle_menu_cmd(cmd as u32);
                        }
                    }
                }
                0
            }
            WM_COMMAND => {
                handle_menu_cmd((wp & 0xFFFF) as u32);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    unsafe extern "system" fn widget_wnd_proc(hwnd: isize, msg: u32, wp: usize, lp: isize) -> isize {
        match msg {
            WM_NCHITTEST => {
                let mut pt = Point {
                    x: (lp & 0xFFFF) as i16 as i32,
                    y: ((lp >> 16) & 0xFFFF) as i16 as i32,
                };
                ScreenToClient(hwnd, &mut pt);
                if point_in_rect(pt.x, pt.y, WIDGET_BTN_RECT) {
                    HTCLIENT
                } else {
                    HTCAPTION
                }
            }
            WM_LBUTTONDOWN => {
                let x = (lp & 0xFFFF) as i16 as i32;
                let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
                if point_in_rect(x, y, WIDGET_BTN_RECT) {
                    if LAST_KILLED.load(Ordering::Relaxed) {
                        open_local_ui();
                    } else {
                        trigger_kill(KillMode::FullLockdown, "brian_widget");
                    }
                }
                0
            }
            WM_PAINT => {
                let mut ps: PaintStruct = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                let killed = LAST_KILLED.load(Ordering::Relaxed);
                let full = Rect { left: 0, top: 0, right: WIDGET_WIDTH, bottom: WIDGET_HEIGHT };

                let bg = CreateSolidBrush(0x0008_0808);
                FillRect(hdc, &full, bg);
                DeleteObject(bg);

                let border_col = if killed { 0x002A_2AFF } else { 0x0000_4DFF };
                let br = CreateSolidBrush(border_col);
                FrameRect(hdc, &full, br);
                DeleteObject(br);

                let hicon = if killed {
                    ICON_LOCKDOWN.load(Ordering::Relaxed)
                } else {
                    ICON_STANDBY.load(Ordering::Relaxed)
                };
                if hicon != 0 {
                    DrawIconEx(hdc, 12, 12, hicon, 32, 32, 0, 0, DI_NORMAL);
                }

                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, 0x00FF_FFFF);
                let mut txt_rc = Rect { left: 50, top: 8, right: 158, bottom: 48 };
                let status_txt = wide(if killed { "LOCKED DOWN" } else { "BEACON READY" });
                DrawTextW(hdc, status_txt.as_ptr(), -1, &mut txt_rc, DT_SINGLELINE | DT_VCENTER);

                let btn_col = if killed { 0x002A_2AFF } else { 0x0000_4DFF };
                let btn_br = CreateSolidBrush(btn_col);
                FillRect(hdc, &WIDGET_BTN_RECT, btn_br);
                DeleteObject(btn_br);
                let mut btn_rc = WIDGET_BTN_RECT;
                let btn_txt = wide(if killed { "UNLOCK" } else { "KILL AI" });
                DrawTextW(hdc, btn_txt.as_ptr(), -1, &mut btn_rc, DT_SINGLELINE | DT_VCENTER | DT_CENTER);

                EndPaint(hwnd, &ps);
                0
            }
            WM_CLOSE => {
                WIDGET_VISIBLE.store(false, Ordering::SeqCst);
                ShowWindow(hwnd, SW_HIDE);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    pub fn run(cfg: &TrayConfig) -> Result<(), String> {
        UI_PORT.store(cfg.ui_port, Ordering::SeqCst);
        WIDGET_VISIBLE.store(cfg.show_widget, Ordering::SeqCst);
        let initial_killed = killswitch::is_killed_fresh();
        LAST_KILLED.store(initial_killed, Ordering::SeqCst);

        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let h_standby = create_brian_hicon(false);
            let h_lockdown = create_brian_hicon(true);
            ICON_STANDBY.store(h_standby, Ordering::SeqCst);
            ICON_LOCKDOWN.store(h_lockdown, Ordering::SeqCst);

            let tray_cls = wide("BeaconFirewallTrayWnd");
            let mut wc: WndClassExW = std::mem::zeroed();
            wc.cb_size = std::mem::size_of::<WndClassExW>() as u32;
            wc.lpfn_wnd_proc = Some(tray_wnd_proc);
            wc.h_instance = hinst;
            wc.lpsz_class_name = tray_cls.as_ptr();
            RegisterClassExW(&wc);

            let tray_title = wide("Beacon Firewall Tray");
            let hwnd = CreateWindowExW(
                0, tray_cls.as_ptr(), tray_title.as_ptr(), 0,
                0, 0, 0, 0, 0, 0, hinst, ptr::null_mut(),
            );
            if hwnd == 0 {
                return Err("CreateWindowExW failed for Beacon Firewall Tray".to_string());
            }
            TRAY_HWND.store(hwnd, Ordering::SeqCst);

            let _ = RegisterHotKey(hwnd, HOTKEY_ID, cfg.hotkey.modifiers, cfg.hotkey.vk);

            let mut nid: NotifyIconDataW = std::mem::zeroed();
            nid.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
            nid.hwnd = hwnd;
            nid.u_id = 1;
            nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.u_callback_message = WM_APP_TRAY;
            nid.h_icon = if initial_killed { h_lockdown } else { h_standby };
            copy_wide_fixed(&mut nid.sz_tip, "Beacon Firewall · Ready (Brian Watching)");
            Shell_NotifyIconW(NIM_ADD, &nid);

            let wid_cls = wide("BeaconFirewallBrianWidget");
            let mut wwc: WndClassExW = std::mem::zeroed();
            wwc.cb_size = std::mem::size_of::<WndClassExW>() as u32;
            wwc.lpfn_wnd_proc = Some(widget_wnd_proc);
            wwc.h_instance = hinst;
            wwc.lpsz_class_name = wid_cls.as_ptr();
            RegisterClassExW(&wwc);

            let (dx, dy) = widget_dock_position(GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            let wid_title = wide("Beacon Firewall");
            let style = WS_POPUP | if cfg.show_widget { WS_VISIBLE } else { 0 };
            let whwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                wid_cls.as_ptr(),
                wid_title.as_ptr(),
                style,
                dx, dy, WIDGET_WIDTH, WIDGET_HEIGHT,
                0, 0, hinst, ptr::null_mut(),
            );
            if whwnd != 0 {
                WIDGET_HWND.store(whwnd, Ordering::SeqCst);
                let rgn = CreateRoundRectRgn(0, 0, WIDGET_WIDTH + 1, WIDGET_HEIGHT + 1, WIDGET_RADIUS, WIDGET_RADIUS);
                if rgn != 0 {
                    SetWindowRgn(whwnd, rgn, 1);
                }
            }

            SetTimer(hwnd, TIMER_SYNC_ID, 1000, ptr::null());

            let mut msg: Msg = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            KillTimer(hwnd, TIMER_SYNC_ID);
            UnregisterHotKey(hwnd, HOTKEY_ID);
            Shell_NotifyIconW(NIM_DELETE, &nid);
            if whwnd != 0 {
                DestroyWindow(whwnd);
            }
            DestroyWindow(hwnd);
            if h_standby != 0 { DestroyIcon(h_standby); }
            if h_lockdown != 0 { DestroyIcon(h_lockdown); }
        }
        Ok(())
    }
}

pub fn run_tray(cfg: &TrayConfig) -> Result<String, String> {
    if cfg.dry_run {
        return Ok(format_tray_dry_run(cfg));
    }
    #[cfg(windows)]
    {
        win_tray::run(cfg)?;
        Ok("Beacon Firewall tray exited cleanly.".to_string())
    }
    #[cfg(not(windows))]
    {
        Ok(format!(
            "{}\nNote: Native Windows system tray & floating Brian widget run on Windows (use --dry-run on Linux/macOS to inspect config).",
            format_tray_dry_run(cfg)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn test_win32_tray_64bit_abi_struct_layouts() {
        if size_of::<*const c_void>() == 8 {
            assert_eq!((size_of::<Point>(), align_of::<Point>()), (8, 4));
            assert_eq!((size_of::<Rect>(), align_of::<Rect>()), (16, 4));
            assert_eq!((size_of::<Msg>(), align_of::<Msg>()), (48, 8));
            assert_eq!((size_of::<WndClassExW>(), align_of::<WndClassExW>()), (80, 8));
            assert_eq!((size_of::<PaintStruct>(), align_of::<PaintStruct>()), (72, 8));
            assert_eq!((size_of::<IconInfo>(), align_of::<IconInfo>()), (32, 8));
            assert_eq!((size_of::<BitmapInfoHeader>(), align_of::<BitmapInfoHeader>()), (40, 4));
            assert_eq!((size_of::<NotifyIconDataW>(), align_of::<NotifyIconDataW>()), (976, 8));
        }
    }

    #[test]
    fn test_brian_icon_rasterizer_states() {
        let standby = rasterize_brian_icon(false);
        let lockdown = rasterize_brian_icon(true);
        assert_eq!(standby.len(), ICON_SIZE * ICON_SIZE * 4);
        assert_eq!(lockdown.len(), ICON_SIZE * ICON_SIZE * 4);
        assert_ne!(standby, lockdown, "Standby and Lockdown Brian icons must differ visually");

        let has_orange = standby.chunks_exact(4).any(|p| p[2] == 0xFF && p[1] == 0x4D && p[0] == 0x00 && p[3] == 0xFF);
        assert!(has_orange, "Standby Brian icon missing Beacon orange #FF4D00");

        let has_red = lockdown.chunks_exact(4).any(|p| p[2] == 0xFF && p[1] == 0x2A && p[0] == 0x2A && p[3] == 0xFF);
        assert!(has_red, "Lockdown Brian icon missing alert red #FF2A2A");
    }

    #[test]
    fn test_hotkey_parser_and_widget_geometry() {
        let hk = parse_hotkey("ctrl+alt+shift+k").unwrap();
        assert_eq!(hk.vk, b'K' as u32);
        assert_eq!(hk.modifiers, MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT);
        assert_eq!(hk.display, "Ctrl+Alt+Shift+K");

        let f12 = parse_hotkey("ctrl+shift+f12").unwrap();
        assert_eq!(f12.vk, 0x7B);

        assert!(parse_hotkey("k").is_err(), "hotkey without modifier must fail");
        assert!(parse_hotkey("ctrl+alt").is_err(), "hotkey without key must fail");

        let (x, y) = widget_dock_position(1920, 1080);
        assert_eq!((x, y), (1920 - WIDGET_WIDTH - 20, 20));
        assert!(point_in_rect(200, 28, WIDGET_BTN_RECT));
        assert!(!point_in_rect(20, 28, WIDGET_BTN_RECT));
    }
}
