//! Human-only PIN lock & one-time emergency recovery code for Beacon AI Kill Switch.
//!
//! Uses pure Rust salted PBKDF2-HMAC-SHA256 (zero external crates), 0600 config file
//! permissions, rate-limited lockout after 5 wrong attempts, and interactive stdin/TTY
//! reading (CLI flags like --pin are strictly rejected so AI agents cannot pass them).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::canonical::sha256_bytes;
use crate::json::{self, Json};
use crate::killswitch::state::{killconfig_path, write_atomic};

const PBKDF2_ITERS: u32 = 50_000;
const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_SECS: u64 = 300;
const RECOVERY_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

#[derive(Debug, Clone)]
pub struct KillConfig {
    pub pin_salt_hex: Option<String>,
    pub pin_hash_hex: Option<String>,
    pub recovery_salt_hex: Option<String>,
    pub recovery_hash_hex: Option<String>,
    pub failed_attempts: u32,
    pub locked_until_epoch: u64,
    pub auto_kill_on_critical: bool,
}

impl Default for KillConfig {
    fn default() -> Self {
        Self {
            pin_salt_hex: None,
            pin_hash_hex: None,
            recovery_salt_hex: None,
            recovery_hash_hex: None,
            failed_attempts: 0,
            locked_until_epoch: 0,
            auto_kill_on_critical: false,
        }
    }
}

impl KillConfig {
    pub fn has_pin(&self) -> bool {
        self.pin_salt_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
            && self.pin_hash_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
    }

    pub fn has_recovery_code(&self) -> bool {
        self.recovery_salt_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
            && self.recovery_hash_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
    }

    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        if let Some(s) = &self.pin_salt_hex {
            m.insert("pin_salt_hex".to_string(), Json::Str(s.clone()));
        }
        if let Some(s) = &self.pin_hash_hex {
            m.insert("pin_hash_hex".to_string(), Json::Str(s.clone()));
        }
        if let Some(s) = &self.recovery_salt_hex {
            m.insert("recovery_salt_hex".to_string(), Json::Str(s.clone()));
        }
        if let Some(s) = &self.recovery_hash_hex {
            m.insert("recovery_hash_hex".to_string(), Json::Str(s.clone()));
        }
        m.insert("failed_attempts".to_string(), Json::Num(self.failed_attempts as f64));
        m.insert("locked_until_epoch".to_string(), Json::Num(self.locked_until_epoch as f64));
        m.insert("auto_kill_on_critical".to_string(), Json::Bool(self.auto_kill_on_critical));
        Json::Obj(m)
    }

    pub fn from_json(v: &Json) -> Self {
        let mut cfg = Self::default();
        if let Json::Obj(m) = v {
            cfg.pin_salt_hex = m.get("pin_salt_hex").and_then(|x| x.as_str()).map(|s| s.to_string());
            cfg.pin_hash_hex = m.get("pin_hash_hex").and_then(|x| x.as_str()).map(|s| s.to_string());
            cfg.recovery_salt_hex = m.get("recovery_salt_hex").and_then(|x| x.as_str()).map(|s| s.to_string());
            cfg.recovery_hash_hex = m.get("recovery_hash_hex").and_then(|x| x.as_str()).map(|s| s.to_string());
            cfg.failed_attempts = m.get("failed_attempts").and_then(|x| x.as_f64()).unwrap_or(0.0) as u32;
            cfg.locked_until_epoch = m.get("locked_until_epoch").and_then(|x| x.as_f64()).unwrap_or(0.0) as u64;
            cfg.auto_kill_on_critical = m.get("auto_kill_on_critical").and_then(|x| x.as_bool()).unwrap_or(false);
        }
        cfg
    }
}

pub fn load_config() -> KillConfig {
    let p = killconfig_path();
    let Ok(txt) = fs::read_to_string(&p) else {
        return KillConfig::default();
    };
    let Ok(j) = json::parse_strict(&txt) else {
        return KillConfig::default();
    };
    KillConfig::from_json(&j)
}

pub fn save_config(cfg: &KillConfig) -> Result<(), String> {
    let p = killconfig_path();
    let body = cfg.to_json().to_json_string();
    write_atomic(&p, body.as_bytes(), true)
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256_bytes(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = Vec::with_capacity(64 + msg.len());
    for b in &k_block {
        i_pad.push(b ^ 0x36);
    }
    i_pad.extend_from_slice(msg);
    let inner = sha256_bytes(&i_pad);

    let mut o_pad = [0u8; 96];
    for i in 0..64 {
        o_pad[i] = k_block[i] ^ 0x5c;
    }
    o_pad[64..96].copy_from_slice(&inner);
    sha256_bytes(&o_pad)
}

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {}", e))?;
        f.read_exact(buf).map_err(|e| format!("read /dev/urandom: {}", e))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            fn SystemFunction036(buf: *mut u8, len: u32) -> u8;
        }
        let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) };
        if ok != 0 {
            Ok(())
        } else {
            Err("Windows CSPRNG (RtlGenRandom) failed".to_string())
        }
    }
}

fn generate_recovery_code() -> Result<String, String> {
    let mut raw = [0u8; 12];
    fill_random(&mut raw)?;
    let chars: Vec<char> = raw
        .iter()
        .map(|b| RECOVERY_ALPHABET[(*b as usize) % RECOVERY_ALPHABET.len()] as char)
        .collect();
    Ok(format!(
        "BEACON-{}-{}-{}",
        chars[0..4].iter().collect::<String>(),
        chars[4..8].iter().collect::<String>(),
        chars[8..12].iter().collect::<String>(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockMethod {
    NoPinConfigured,
    Pin,
    RecoveryCode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    InvalidPinFormat(String),
    LockedOut { remaining_secs: u64 },
    WrongPin { attempts_remaining: u32 },
    PinRequired,
    Io(String),
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PinError::InvalidPinFormat(s) => write!(f, "{}", s),
            PinError::LockedOut { remaining_secs } => {
                write!(f, "PIN locked out due to too many failed attempts. Try again in {}s.", remaining_secs)
            }
            PinError::WrongPin { attempts_remaining } => {
                write!(f, "Incorrect PIN or recovery code ({} attempt(s) remaining before lockout).", attempts_remaining)
            }
            PinError::PinRequired => write!(f, "PIN required to unlock Beacon AI kill switch."),
            PinError::Io(s) => write!(f, "{}", s),
        }
    }
}

/// Sets a new human unlock PIN and generates a one-time emergency recovery code.
/// Returns the plaintext recovery code once so it can be displayed to the user.
pub fn set_pin(pin: &str) -> Result<String, PinError> {
    let trimmed = pin.trim();
    if trimmed.len() < 4 || trimmed.len() > 64 {
        return Err(PinError::InvalidPinFormat(
            "PIN must be between 4 and 64 characters.".to_string(),
        ));
    }
    let mut salt = [0u8; 16];
    fill_random(&mut salt).map_err(PinError::Io)?;
    let hash = pbkdf2_hmac_sha256(trimmed.as_bytes(), &salt, PBKDF2_ITERS);

    let recovery = generate_recovery_code().map_err(PinError::Io)?;
    let mut rec_salt = [0u8; 16];
    fill_random(&mut rec_salt).map_err(PinError::Io)?;
    let rec_hash = pbkdf2_hmac_sha256(recovery.as_bytes(), &rec_salt, PBKDF2_ITERS);

    let mut cfg = load_config();
    cfg.pin_salt_hex = Some(hex_encode(&salt));
    cfg.pin_hash_hex = Some(hex_encode(&hash));
    cfg.recovery_salt_hex = Some(hex_encode(&rec_salt));
    cfg.recovery_hash_hex = Some(hex_encode(&rec_hash));
    cfg.failed_attempts = 0;
    cfg.locked_until_epoch = 0;
    save_config(&cfg).map_err(PinError::Io)?;
    Ok(recovery)
}

pub fn clear_pin() -> Result<(), PinError> {
    let mut cfg = load_config();
    cfg.pin_salt_hex = None;
    cfg.pin_hash_hex = None;
    cfg.recovery_salt_hex = None;
    cfg.recovery_hash_hex = None;
    cfg.failed_attempts = 0;
    cfg.locked_until_epoch = 0;
    save_config(&cfg).map_err(PinError::Io)
}

pub fn pin_is_configured() -> bool {
    load_config().has_pin()
}

pub fn verify_unlock_secret(secret: &str) -> Result<UnlockMethod, PinError> {
    let mut cfg = load_config();
    if !cfg.has_pin() {
        return Ok(UnlockMethod::NoPinConfigured);
    }
    let now = now_epoch();
    if cfg.locked_until_epoch > now {
        return Err(PinError::LockedOut {
            remaining_secs: cfg.locked_until_epoch - now,
        });
    }
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(PinError::PinRequired);
    }

    // Check primary PIN
    if let (Some(salt_h), Some(hash_h)) = (&cfg.pin_salt_hex, &cfg.pin_hash_hex) {
        if let (Some(salt), Some(expected)) = (hex_decode(salt_h), hex_decode(hash_h)) {
            let derived = pbkdf2_hmac_sha256(trimmed.as_bytes(), &salt, PBKDF2_ITERS);
            if ct_eq(&derived, &expected) {
                cfg.failed_attempts = 0;
                cfg.locked_until_epoch = 0;
                let _ = save_config(&cfg);
                return Ok(UnlockMethod::Pin);
            }
        }
    }

    // Check one-time emergency recovery code (case-insensitive)
    let upper = trimmed.to_ascii_uppercase();
    if let (Some(salt_h), Some(hash_h)) = (&cfg.recovery_salt_hex, &cfg.recovery_hash_hex) {
        if let (Some(salt), Some(expected)) = (hex_decode(salt_h), hex_decode(hash_h)) {
            let derived = pbkdf2_hmac_sha256(upper.as_bytes(), &salt, PBKDF2_ITERS);
            if ct_eq(&derived, &expected) {
                // One-time recovery code consumed; reset lockout and clear recovery hash
                cfg.failed_attempts = 0;
                cfg.locked_until_epoch = 0;
                cfg.recovery_salt_hex = None;
                cfg.recovery_hash_hex = None;
                let _ = save_config(&cfg);
                return Ok(UnlockMethod::RecoveryCode);
            }
        }
    }

    // Wrong secret: increment counter and enforce lockout after MAX_FAILED_ATTEMPTS
    cfg.failed_attempts = cfg.failed_attempts.saturating_add(1);
    if cfg.failed_attempts >= MAX_FAILED_ATTEMPTS {
        cfg.locked_until_epoch = now + LOCKOUT_SECS;
        cfg.failed_attempts = 0;
        let _ = save_config(&cfg);
        return Err(PinError::LockedOut {
            remaining_secs: LOCKOUT_SECS,
        });
    }
    let rem = MAX_FAILED_ATTEMPTS.saturating_sub(cfg.failed_attempts);
    let _ = save_config(&cfg);
    Err(PinError::WrongPin { attempts_remaining: rem })
}

/// Reads a PIN or recovery code interactively from stdin (never from CLI args).
pub fn read_pin_interactive(prompt: &str) -> Result<String, PinError> {
    eprint!("{}", prompt);
    let _ = io::stderr().flush();
    let mut line = String::new();
    #[cfg(unix)]
    let _echo_guard = UnixNoEchoGuard::try_enable();
    let stdin = io::stdin();
    let n = stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| PinError::Io(format!("read PIN from stdin: {}", e)))?;
    #[cfg(unix)]
    if _echo_guard.is_some() {
        eprintln!();
    }
    if n == 0 {
        return Err(PinError::PinRequired);
    }
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[cfg(unix)]
struct UnixNoEchoGuard {
    orig: [u8; 64],
}

#[cfg(unix)]
impl UnixNoEchoGuard {
    fn try_enable() -> Option<Self> {
        extern "C" {
            fn isatty(fd: i32) -> i32;
            fn tcgetattr(fd: i32, termios_p: *mut u8) -> i32;
            fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const u8) -> i32;
        }
        unsafe {
            if isatty(0) == 0 {
                return None;
            }
            let mut orig = [0u8; 64];
            if tcgetattr(0, orig.as_mut_ptr()) != 0 {
                return None;
            }
            let mut modified = orig;
            #[cfg(target_os = "linux")]
            {
                let mut lflag = u32::from_ne_bytes([modified[12], modified[13], modified[14], modified[15]]);
                lflag &= !0x0000_0008;
                modified[12..16].copy_from_slice(&lflag.to_ne_bytes());
            }
            #[cfg(target_os = "macos")]
            {
                let mut lflag = u64::from_ne_bytes([
                    modified[24], modified[25], modified[26], modified[27],
                    modified[28], modified[29], modified[30], modified[31],
                ]);
                lflag &= !0x0000_0008;
                modified[24..32].copy_from_slice(&lflag.to_ne_bytes());
            }
            if tcsetattr(0, 0, modified.as_ptr()) != 0 {
                return None;
            }
            Some(Self { orig })
        }
    }
}

#[cfg(unix)]
impl Drop for UnixNoEchoGuard {
    fn drop(&mut self) {
        extern "C" {
            fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const u8) -> i32;
        }
        unsafe {
            let _ = tcsetattr(0, 0, self.orig.as_ptr());
        }
    }
}
