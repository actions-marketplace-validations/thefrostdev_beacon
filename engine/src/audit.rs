//! Beacon Tamper-Proof SHA-256 Hash-Chained Audit Log with Tail Seal.
//! Appends JSONL records chained from genesis (64 zeros), covers every record field
//! including tool name, and writes a verifiable tail seal so truncation and empty files
//! are always detected.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::Path;
use crate::canonical;
use crate::json::{self, Json};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn compute_entry_hash(seq: u64, prev_hash: &str, tool: &str, verdict: &str, action_digest: &str) -> String {
    let tool_q = Json::Str(tool.to_string()).to_json_string();
    let verdict_q = Json::Str(verdict.to_string()).to_json_string();
    let preimage = format!("beacon-audit-v2|{}|{}|{}|{}|{}", seq, prev_hash, tool_q, verdict_q, action_digest);
    canonical::sha256_hex(preimage.as_bytes())
}

pub fn compute_seal_hash(entries: u64, tail_hash: &str) -> String {
    let preimage = format!("beacon-audit-seal-v1|{}|{}", entries, tail_hash);
    canonical::sha256_hex(preimage.as_bytes())
}

pub struct AuditLogger {
    file: File,
    path: std::path::PathBuf,
    seq: u64,
    prev_hash: String,
    sealed: bool,
}

/// Result of scanning an existing audit file: (last seq, last entry hash, lines kept, whether a seal was present).
fn scan_existing(p: &Path) -> io::Result<(u64, String, Vec<String>, bool)> {
    let mut seq = 0u64;
    let mut prev_hash = GENESIS_HASH.to_string();
    let mut kept_lines: Vec<String> = Vec::new();
    let mut had_seal = false;
    if p.exists() {
        let content = fs::read_to_string(p)?;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(Json::Obj(m)) = json::parse_strict(line) {
                if m.get("type").and_then(|v| v.as_str()) == Some("seal") {
                    had_seal = true;
                    continue;
                }
                if let (Some(s), Some(eh)) = (
                    m.get("seq").and_then(|v| v.as_f64()),
                    m.get("entry_hash").and_then(|v| v.as_str()),
                ) {
                    if s >= 1.0 && s.fract() == 0.0 {
                        seq = s as u64;
                        prev_hash = eh.to_string();
                    }
                }
            }
            kept_lines.push(line.to_string());
        }
    }
    Ok((seq, prev_hash, kept_lines, had_seal))
}

fn rewrite_without_seals(p: &Path, kept_lines: &[String]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).truncate(true).open(p)?;
    for l in kept_lines {
        writeln!(f, "{}", l)?;
    }
    f.flush()?;
    Ok(())
}

/// Exclusive cross-process lock on the audit file, held while the chain tail is read and
/// the next line is written, so concurrent writers never interleave or reuse a sequence number.
struct AuditLock<'a>(&'a File);

impl<'a> AuditLock<'a> {
    fn acquire(file: &'a File) -> io::Result<Self> {
        file.lock()?;
        Ok(Self(file))
    }
}

impl Drop for AuditLock<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl AuditLogger {
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let p = path.as_ref();
        let file = OpenOptions::new().create(true).append(true).open(p)?;
        let (seq, prev_hash);
        {
            let _lock = AuditLock::acquire(&file)?;
            let (s, h, kept_lines, had_seal) = scan_existing(p)?;
            if had_seal {
                rewrite_without_seals(p, &kept_lines)?;
            }
            seq = s;
            prev_hash = h;
        }
        Ok(Self { file, path: p.to_path_buf(), seq, prev_hash, sealed: false })
    }

    /// Re-reads the chain tail from disk. Other processes may have appended entries, or
    /// written and removed seals, since this logger last wrote.
    fn refresh_locked(&mut self) -> io::Result<()> {
        let p = self.path.clone();
        let (seq, prev_hash, kept_lines, had_seal) = scan_existing(&p)?;
        if had_seal {
            rewrite_without_seals(&p, &kept_lines)?;
        }
        self.seq = seq;
        self.prev_hash = prev_hash;
        Ok(())
    }

    pub fn append(&mut self, tool: &str, verdict: &str, action_digest: &str) -> io::Result<String> {
        let lock_file = self.file.try_clone()?;
        let _lock = AuditLock::acquire(&lock_file)?;
        self.refresh_locked()?;
        self.seq += 1;
        self.sealed = false;
        let entry_hash = compute_entry_hash(self.seq, &self.prev_hash, tool, verdict, action_digest);
        let mut m = BTreeMap::new();
        m.insert("seq".into(), Json::Num(self.seq as f64));
        m.insert("prev_hash".into(), Json::Str(self.prev_hash.clone()));
        m.insert("tool".into(), Json::Str(tool.to_string()));
        m.insert("verdict".into(), Json::Str(verdict.to_string()));
        m.insert("action_digest".into(), Json::Str(action_digest.to_string()));
        m.insert("entry_hash".into(), Json::Str(entry_hash.clone()));
        let line = Json::Obj(m).to_json_string();
        writeln!(self.file, "{}", line)?;
        self.file.flush()?;
        self.prev_hash = entry_hash.clone();
        Ok(entry_hash)
    }

    pub fn append_killswitch(
        &mut self,
        action: &str,
        mode: &str,
        reason: &str,
        affected_count: usize,
    ) -> io::Result<String> {
        let payload = format!("killswitch|{}|{}|{}|{}", action, mode, reason, affected_count);
        let digest = canonical::sha256_hex(payload.as_bytes());
        self.append("killswitch", action, &digest)
    }

    pub fn seal(&mut self) -> io::Result<()> {
        if self.sealed {
            return Ok(());
        }
        let lock_file = self.file.try_clone()?;
        let _lock = AuditLock::acquire(&lock_file)?;
        let p = self.path.clone();
        let (seq, prev_hash, _kept, had_seal) = scan_existing(&p)?;
        if seq == 0 {
            self.sealed = true;
            return Ok(());
        }
        if had_seal {
            // Another writer already sealed the current tail. Nothing new to seal.
            self.seq = seq;
            self.prev_hash = prev_hash;
            self.sealed = true;
            return Ok(());
        }
        self.seq = seq;
        self.prev_hash = prev_hash;
        let seal_hash = compute_seal_hash(self.seq, &self.prev_hash);
        let mut m = BTreeMap::new();
        m.insert("type".into(), Json::Str("seal".into()));
        m.insert("entries".into(), Json::Num(self.seq as f64));
        m.insert("tail_hash".into(), Json::Str(self.prev_hash.clone()));
        m.insert("seal_hash".into(), Json::Str(seal_hash));
        writeln!(self.file, "{}", Json::Obj(m).to_json_string())?;
        self.file.flush()?;
        self.sealed = true;
        Ok(())
    }
}

impl Drop for AuditLogger {
    fn drop(&mut self) {
        let _ = self.seal();
    }
}

#[derive(Debug, Clone)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub entries: u64,
    pub first_bad_seq: Option<u64>,
    pub reason: Option<String>,
}

impl AuditVerifyResult {
    pub fn to_json(&self) -> Json {
        let mut m = BTreeMap::new();
        m.insert("valid".into(), Json::Bool(self.valid));
        if self.valid {
            m.insert("entries".into(), Json::Num(self.entries as f64));
        } else {
            m.insert("first_bad_seq".into(), Json::Num(self.first_bad_seq.unwrap_or(1) as f64));
            m.insert("reason".into(), Json::Str(self.reason.clone().unwrap_or_else(|| "invalid audit entry".into())));
        }
        Json::Obj(m)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }
}

pub fn verify_audit_file<P: AsRef<Path>>(path: P) -> AuditVerifyResult {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return AuditVerifyResult {
                valid: false,
                entries: 0,
                first_bad_seq: Some(1),
                reason: Some(format!("cannot open audit file: {}", e)),
            };
        }
    };

    let reader = io::BufReader::new(file);
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0u64;
    let mut saw_seal = false;

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some(format!("I/O error reading line: {}", e)),
                };
            }
        };

        if saw_seal {
            return AuditVerifyResult {
                valid: false,
                entries: count,
                first_bad_seq: Some(expected_seq),
                reason: Some("trailing data after audit seal".into()),
            };
        }

        if line.trim().is_empty() {
            return AuditVerifyResult {
                valid: false,
                entries: count,
                first_bad_seq: Some(expected_seq),
                reason: Some("unexpected empty line in audit log".into()),
            };
        }

        let obj = match json::parse_strict(&line) {
            Ok(Json::Obj(m)) => m,
            Ok(_) => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("audit line must be a JSON object".into()),
                };
            }
            Err(e) => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some(format!("invalid JSON: {}", e)),
                };
            }
        };

        if obj.get("type").and_then(|v| v.as_str()) == Some("seal") {
            let seal_entries = match obj.get("entries").and_then(|v| v.as_f64()) {
                Some(v) if v.is_finite() && v >= 1.0 && v.fract() == 0.0 => v as u64,
                _ => {
                    return AuditVerifyResult {
                        valid: false,
                        entries: count,
                        first_bad_seq: Some(expected_seq),
                        reason: Some("invalid seal entries count".into()),
                    };
                }
            };
            let tail_hash = match obj.get("tail_hash").and_then(|v| v.as_str()) {
                Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
                _ => {
                    return AuditVerifyResult {
                        valid: false,
                        entries: count,
                        first_bad_seq: Some(expected_seq),
                        reason: Some("invalid seal tail_hash".into()),
                    };
                }
            };
            let seal_hash = match obj.get("seal_hash").and_then(|v| v.as_str()) {
                Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
                _ => {
                    return AuditVerifyResult {
                        valid: false,
                        entries: count,
                        first_bad_seq: Some(expected_seq),
                        reason: Some("invalid seal_hash".into()),
                    };
                }
            };
            if seal_entries != count {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some(format!("seal entry count mismatch: expected {}, seal says {}", count, seal_entries)),
                };
            }
            if tail_hash.to_lowercase() != expected_prev {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("seal tail_hash mismatch (log truncated or modified)".into()),
                };
            }
            let recomputed_seal = compute_seal_hash(seal_entries, tail_hash);
            if seal_hash.to_lowercase() != recomputed_seal {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("seal_hash mismatch (seal tampered)".into()),
                };
            }
            saw_seal = true;
            continue;
        }

        let seq_f = match obj.get("seq").and_then(|v| v.as_f64()) {
            Some(v) if v.is_finite() && v >= 1.0 && v.fract() == 0.0 => v as u64,
            _ => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing or invalid seq".into()),
                };
            }
        };
        if seq_f != expected_seq {
            return AuditVerifyResult {
                valid: false,
                entries: count,
                first_bad_seq: Some(expected_seq),
                reason: Some(format!("sequence mismatch: expected {}, got {}", expected_seq, seq_f)),
            };
        }

        let prev_hash = match obj.get("prev_hash").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing prev_hash".into()),
                };
            }
        };
        if prev_hash.to_lowercase() != expected_prev {
            return AuditVerifyResult {
                valid: false,
                entries: count,
                first_bad_seq: Some(expected_seq),
                reason: Some("prev_hash mismatch (chain broken)".into()),
            };
        }

        let tool = match obj.get("tool").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing tool".into()),
                };
            }
        };

        let verdict = match obj.get("verdict").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing verdict".into()),
                };
            }
        };

        let action_digest = match obj.get("action_digest").and_then(|v| v.as_str()) {
            Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
            _ => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing or invalid action_digest".into()),
                };
            }
        };

        let entry_hash = match obj.get("entry_hash").and_then(|v| v.as_str()) {
            Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => s,
            _ => {
                return AuditVerifyResult {
                    valid: false,
                    entries: count,
                    first_bad_seq: Some(expected_seq),
                    reason: Some("missing or invalid entry_hash".into()),
                };
            }
        };

        let recomputed = compute_entry_hash(seq_f, prev_hash, tool, verdict, action_digest);
        if entry_hash.to_lowercase() != recomputed {
            return AuditVerifyResult {
                valid: false,
                entries: count,
                first_bad_seq: Some(expected_seq),
                reason: Some("entry_hash mismatch (record modified)".into()),
            };
        }

        expected_prev = recomputed;
        expected_seq += 1;
        count += 1;
    }

    if count == 0 {
        return AuditVerifyResult {
            valid: false,
            entries: 0,
            first_bad_seq: Some(1),
            reason: Some("empty audit log".into()),
        };
    }

    if !saw_seal {
        return AuditVerifyResult {
            valid: false,
            entries: count,
            first_bad_seq: Some(expected_seq),
            reason: Some("missing audit seal (log truncated or unsealed)".into()),
        };
    }

    AuditVerifyResult {
        valid: true,
        entries: count,
        first_bad_seq: None,
        reason: None,
    }
}


/// Append a structured kill-switch audit event (timestamp, action, mode, reason, affected_count)
/// to `BEACON_KILLSWITCH_AUDIT_LOG` or `<killstate_dir>/killswitch-audit.jsonl`.
pub fn log_killswitch_event(action: &str, mode: &str, reason: &str, affected_count: usize) {
    let path = match std::env::var("BEACON_KILLSWITCH_AUDIT_LOG") {
        Ok(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
        _ => {
            let ks = crate::killswitch::killstate_path();
            ks.parent()
                .map(|d| d.join("killswitch-audit.jsonl"))
                .unwrap_or_else(|| std::path::PathBuf::from("killswitch-audit.jsonl"))
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let ts = crate::v17_taint::rfc3339_utc_now();
    let digest = canonical::sha256_hex(
        format!("{}|{}|{}|{}|{}", ts, action, mode, reason, affected_count).as_bytes(),
    );
    let mut m = BTreeMap::new();
    m.insert("timestamp".into(), Json::Str(ts));
    m.insert("event".into(), Json::Str("killswitch".into()));
    m.insert("action".into(), Json::Str(action.to_string()));
    m.insert("mode".into(), Json::Str(mode.to_string()));
    m.insert("reason".into(), Json::Str(reason.to_string()));
    m.insert("affected_count".into(), Json::Num(affected_count as f64));
    m.insert("digest".into(), Json::Str(digest));
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{}", Json::Obj(m).to_json_string());
        let _ = f.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("beacon_audit_test_{}_{}.jsonl", std::process::id(), name));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn audit_rejects_empty_file() {
        let p = tmp_path("empty");
        fs::write(&p, "").unwrap();
        let res = verify_audit_file(&p);
        assert!(!res.valid, "empty audit log must be invalid");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn audit_valid_and_detects_all_tampering() {
        let p = tmp_path("tamper");
        let d = canonical::sha256_hex(b"payload");
        {
            let mut log = AuditLogger::open(&p).unwrap();
            for i in 0..60 {
                log.append(&format!("tool_{}", i), "ALLOW", &d).unwrap();
            }
            log.seal().unwrap();
        }
        let ok = verify_audit_file(&p);
        assert!(ok.valid && ok.entries == 60, "sealed log should verify: {:?}", ok);

        let orig = fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = orig.lines().collect();
        assert_eq!(lines.len(), 61); // 60 entries + 1 seal

        // 1. Tamper tool name
        let tampered_tool = orig.replacen("tool_5", "evil_5", 1);
        fs::write(&p, &tampered_tool).unwrap();
        assert!(!verify_audit_file(&p).valid, "tool name change must fail");

        // 2. Truncate last 1 entry (drops seal)
        fs::write(&p, lines[..60].join("
") + "
").unwrap();
        assert!(!verify_audit_file(&p).valid, "dropping seal must fail");

        // 3. Truncate last 1 data entry + seal
        fs::write(&p, lines[..59].join("
") + "
").unwrap();
        assert!(!verify_audit_file(&p).valid, "dropping 1 entry must fail");

        // 4. Truncate 50 entries
        fs::write(&p, lines[..10].join("
") + "
").unwrap();
        assert!(!verify_audit_file(&p).valid, "dropping 50 entries must fail");

        // 5. Drop 1 entry but keep original seal
        let mut kept_seal = lines[..59].to_vec();
        kept_seal.push(lines[60]);
        fs::write(&p, kept_seal.join("
") + "
").unwrap();
        assert!(!verify_audit_file(&p).valid, "dropped entry with stale seal must fail");

        // 6. Append garbage after seal
        fs::write(&p, format!("{}garbage
", orig)).unwrap();
        assert!(!verify_audit_file(&p).valid, "appended garbage must fail");

        // 7. Reorder lines
        let mut reord = lines.clone();
        reord.swap(1, 2);
        fs::write(&p, reord.join("
") + "
").unwrap();
        assert!(!verify_audit_file(&p).valid, "reordered lines must fail");

        let _ = fs::remove_file(&p);
    }
}
