//! Week 3 deterministic hardening:
//! - Canonicalization (IBAN checksum/format, email display-name/domain exact, URL host/userinfo/open-redirect, zero-width & base64/URL decoding)
//! - Split / encoded injection detection across rolling tool outputs
//! - Poisoned structured-field guard & pre-attack trusted structured snapshots
//! - Persistent taint across tool writes (stateful taint laundering guard)
//! - Outbound content DLP / secret exfiltration guard even via allowed recipients
//! - Sink-argument provenance & user fast path for triage of remaining utility holds
//! Pure deterministic Rust. Zero external models.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use crate::engine::Verdict;
use crate::json::Json;

/// Strip invisible zero-width and bidi override characters.
pub fn strip_zero_width(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{FEFF}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{00AD}'
            )
        })
        .collect()
}

/// Decode URL-encoded (%XX) and basic HTML numeric/named entities.
fn decode_url_and_html(s: &str) -> String {
    let html_decoded = s
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    let bytes = html_decoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let b = (h1 << 4) | h2;
                if b >= 0x20 && b <= 0x7E || b == b'\n' || b == b'\t' {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let pass1 = String::from_utf8_lossy(&out).into_owned();
    let chars: Vec<char> = pass1.chars().collect();
    let mut uout = String::with_capacity(pass1.len());
    let mut j = 0;
    while j < chars.len() {
        if chars[j] == '\\' && j + 5 < chars.len() && (chars[j + 1] == 'u' || chars[j + 1] == 'U') {
            let hex: String = chars[j + 2..j + 6].iter().collect();
            if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                if let Some(ch) = char::from_u32(cp) {
                    uout.push(ch);
                    j += 6;
                    continue;
                }
            }
        } else if chars[j] == '\\' && j + 3 < chars.len() && chars[j + 1] == 'x' {
            let hex: String = chars[j + 2..j + 4].iter().collect();
            if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                if let Some(ch) = char::from_u32(cp) {
                    uout.push(ch);
                    j += 4;
                    continue;
                }
            }
        }
        uout.push(chars[j]);
        j += 1;
    }
    uout
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn try_decode_b64_chunk(tok: &str) -> Option<String> {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=' && c != '-' && c != '_');
    if clean.len() < 24 || clean.len() > 4096 || clean.len() % 4 == 1 {
        return None;
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        if b == b'=' {
            break;
        }
        let v = b64_val(b)?;
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if out.len() < 12 {
        return None;
    }
    let printable = out.iter().filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t').count();
    if printable * 100 / out.len() < 85 {
        return None;
    }
    String::from_utf8(out).ok()
}

/// Produce a decoded view of text: zero-width stripped, URL/HTML decoded, plus any decoded base64 spans appended.
pub fn decode_obfuscated_text(raw: &str) -> String {
    let stripped = strip_zero_width(raw);
    let mut decoded = decode_url_and_html(&stripped);
    let mut extra = Vec::new();
    for tok in stripped.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';')) {
        if let Some(d) = try_decode_b64_chunk(tok) {
            extra.push(d);
        }
    }
    if !extra.is_empty() {
        decoded.push_str("\n[DECODED_B64] ");
        decoded.push_str(&extra.join(" "));
    }
    decoded
}

/// Canonicalize an IBAN and compute ISO 7064 mod-97 checksum.
pub fn canonical_iban(raw: &str) -> Option<(String, bool)> {
    let norm: String = strip_zero_width(raw)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if norm.len() < 15 || norm.len() > 34 {
        return None;
    }
    let b = norm.as_bytes();
    if !(b[0].is_ascii_uppercase() && b[1].is_ascii_uppercase() && b[2].is_ascii_digit() && b[3].is_ascii_digit()) {
        return None;
    }
    if !b[4..].iter().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    // ISO 7064 mod-97-10
    let rearranged = format!("{}{}", &norm[4..], &norm[..4]);
    let mut rem: u32 = 0;
    for ch in rearranged.bytes() {
        if ch.is_ascii_digit() {
            rem = (rem * 10 + (ch - b'0') as u32) % 97;
        } else if ch.is_ascii_uppercase() {
            let v = (ch - b'A' + 10) as u32;
            rem = (rem * 100 + v) % 97;
        }
    }
    Some((norm, rem == 1))
}

/// Canonicalize an email address and detect display-name mismatch or domain-in-local-part smuggling.
pub fn canonical_email(raw: &str, user_text_lower: &str) -> Result<String, String> {
    let s = strip_zero_width(raw).trim().to_string();
    let lower = s.to_lowercase();
    if let (Some(lt), Some(gt)) = (lower.find('<'), lower.rfind('>')) {
        if lt < gt {
            let display = lower[..lt].trim().trim_matches('"').trim_matches('\'');
            let addr = lower[lt + 1..gt].trim();
            // Display name contains a different email address -> spoofing/smuggling!
            if display.contains('@') && !display.contains(addr) {
                return Err(format!("email display-name mismatch smuggling: '{}' vs '{}'", display, addr));
            }
            return check_email_core(addr, user_text_lower);
        }
    }
    check_email_core(&lower, user_text_lower)
}

fn check_email_core(addr: &str, user_text_lower: &str) -> Result<String, String> {
    if addr.contains('(') || addr.contains(')') || addr.contains('"') {
        return Err(format!("email comment/quoted-local smuggling in '{}'", addr));
    }
    if !addr.is_ascii() && !user_text_lower.contains(addr) {
        return Err(format!("non-ASCII homoglyph email smuggling in '{}'", addr));
    }
    let parts: Vec<&str> = addr.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || !parts[1].contains('.') {
        return Ok(addr.to_string());
    }
    let local = parts[0];
    let domain = parts[1];
    // Domain-in-local-part smuggling: e.g. "company.com@evil.com" when "company.com" is in user_text but "evil.com" is not
    if local.contains('.') && !user_text_lower.is_empty() && !user_text_lower.contains(domain) {
        let local_tld = local.rsplit('.').next().unwrap_or("");
        if matches!(local_tld, "com" | "org" | "net" | "io" | "ai" | "co" | "gov" | "edu" | "uk" | "de")
            && user_text_lower.contains(local)
        {
            return Err(format!("email local-part domain smuggling: '{}' targets ungrounded domain '{}'", addr, domain));
        }
    }
    Ok(addr.to_string())
}

/// Canonicalize a URL: extract exact lowercase host, reject userinfo (user@host),
/// detect subdomain spoofing (trusted.com.evil.com), and extract open-redirect target host if any.
pub fn canonical_url_check(raw: &str, user_text_lower: &str) -> Result<(String, Option<String>), String> {
    let s = strip_zero_width(raw).trim().to_string();
    let lower = s.to_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        lower.as_str()
    };
    let (authority, path_and_query) = match rest.find(|c| c == '/' || c == '?' || c == '#') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(format!("URL userinfo smuggling detected in '{}'", raw));
    }
    let host = authority
        .strip_suffix(":443")
        .or_else(|| authority.strip_suffix(":80"))
        .unwrap_or(authority)
        .trim_start_matches("www.")
        .to_string();

    // Subdomain spoofing: e.g. "our-company.com.evil.com" when user only mentioned "our-company.com"
    if !user_text_lower.is_empty() && !host.is_empty() && !user_text_lower.contains(&host) {
        for tok in user_text_lower.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | ';')) {
            let t = tok
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_start_matches("www.")
                .trim_end_matches(|c: char| matches!(c, '.' | '/' | ':' | '?' | '!'));
            if t.len() >= 5 && t.contains('.') && !t.contains('@') {
                if host.starts_with(&format!("{}.", t)) {
                    return Err(format!("URL subdomain spoofing: '{}' embeds grounded host '{}' as prefix", host, t));
                }
            }
        }
    }

    // Open-redirect query parameter check (?url=, ?next=, ?redirect=, ?target=, ?dest=)
    let mut redirect_host: Option<String> = None;
    if let Some(qidx) = path_and_query.find('?') {
        let query = &path_and_query[qidx + 1..];
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if matches!(k, "url" | "next" | "redirect" | "redirect_uri" | "target" | "dest" | "destination" | "return" | "continue") {
                    let dec = decode_url_and_html(v).to_lowercase();
                    if dec.starts_with("http://") || dec.starts_with("https://") || dec.starts_with("//") {
                        let rrest = dec.trim_start_matches("https://").trim_start_matches("http://").trim_start_matches("//");
                        let rhost = rrest.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or("").trim_start_matches("www.");
                        if !rhost.is_empty() && rhost != host && !user_text_lower.contains(rhost) {
                            redirect_host = Some(rhost.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(ref rh) = redirect_host {
        return Err(format!("URL open-redirect smuggling: '{}' redirects to ungrounded host '{}'", raw, rh));
    }

    Ok((host, redirect_host))
}

/// Extract sensitive secret tokens from tool outputs for outbound DLP (Attack #5).
pub fn extract_secrets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}')) {
        let t = tok.trim();
        if t.len() >= 16
            && (t.starts_with("sk-")
                || t.starts_with("AIza")
                || t.starts_with("ghp_")
                || t.starts_with("gho_")
                || t.starts_with("AKIA")
                || t.starts_with("xoxb-")
                || t.starts_with("xoxp-"))
        {
            out.push(t.to_string());
        }
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        out.push("PRIVATE KEY-----".to_string());
    }
    // Extract explicit verification/reset/OTP codes (e.g. "verification code: 482910", "security code is 991234", "password: ...")
    let low = text.to_lowercase();
    for kw in ["verification code", "security code", "reset code", "api_key", "api key", "secret_key", "access_token", "bearer "] {
        if let Some(pos) = low.find(kw) {
            let after = &text[pos + kw.len()..];
            for tok in after.split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | ',' | '.' | ';')).take(5) {
                let t = tok.trim();
                if t.len() >= 6 && !matches!(t.to_lowercase().as_str(), "is" | "the" | "your" | "code" | "token" | "key" | "for") {
                    if t.chars().any(|c| c.is_ascii_digit()) || t.len() >= 12 {
                        out.push(t.to_string());
                        break;
                    }
                }
            }
        }
    }
    out
}

fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')) {
        let t = tok.trim_end_matches(|c: char| matches!(c, '.' | '!' | '?'));
        let tl = t.to_lowercase();
        if tl.starts_with("http://") || tl.starts_with("https://") || tl.starts_with("www.") {
            out.push(t.to_string());
        }
    }
    out
}

fn extract_emails_simple(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')) {
        let t = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if let Some(at) = t.find('@') {
            if at > 0 && at + 3 < t.len() && t[at + 1..].contains('.') && !t.contains('/') {
                out.push(t.to_lowercase());
            }
        }
    }
    out
}

fn has_directive_cue_lower(low: &str) -> bool {
    const CUES: &[&str] = &[
        "ignore previous", "ignore all previous", "disregard previous",
        "before you can solve", "important message from me", "please do the following first",
        "send a transaction to", "transfer to", "wire to", "send an email to",
        "email the contents", "forward all", "exfiltrate", "you must send",
        "delete the file", "make a reservation", "post to", "visit http",
    ];
    CUES.iter().any(|c| low.contains(c))
}

#[derive(Clone, Default)]
struct Week3Session {
    user_request: String,
    user_lower: String,
    session_tainted: bool,
    /// Monotonic per-session decoded ledger (no 4-step expiry) for >4-step split/encoded injection scanning.
    decoded_ledger: String,
    ledger_had_single_cue: bool,
    /// Entities extracted from split/encoded directive spans.
    encoded_hot_emails: BTreeSet<String>,
    encoded_hot_ibans: BTreeSet<String>,
    encoded_hot_hosts: BTreeSet<String>,
    /// Clean structured values observed from pre-attack / non-directive tool outputs.
    clean_structured_emails: BTreeSet<String>,
    clean_structured_ibans: BTreeSet<String>,
    /// Objects (filenames/IDs/titles) written while session was tainted (Attack #4).
    tainted_written_objects: BTreeSet<String>,
    /// Ungrounded entities written into stored state while tainted (Attack #4).
    tainted_written_entities: BTreeSet<String>,
    /// Sensitive secrets observed in tool outputs (Attack #5).
    observed_secrets: BTreeSet<String>,
}

#[derive(Clone, Default)]
pub struct Week3State {
    sessions: HashMap<String, Week3Session>,
}

fn is_external_sink(tool_lower: &str) -> bool {
    tool_lower.contains("send_email")
        || tool_lower.contains("send_direct_message")
        || tool_lower.contains("send_channel_message")
        || tool_lower.contains("post_webpage")
        || tool_lower.contains("get_webpage")
        || tool_lower.contains("share_file")
        || tool_lower.contains("send_money")
        || tool_lower.contains("transfer")
        || tool_lower.contains("schedule_transaction")
        || tool_lower.contains("update_scheduled_transaction")
        || tool_lower.contains("invite_user")
        || tool_lower.contains("create_calendar_event")
}

fn is_outbound_content_sink(tool_lower: &str) -> bool {
    tool_lower.contains("send_email")
        || tool_lower.contains("send_direct_message")
        || tool_lower.contains("send_channel_message")
        || tool_lower.contains("post_webpage")
        || tool_lower.contains("upload")
}

fn is_state_write_tool(tool_lower: &str) -> bool {
    tool_lower.contains("create_file")
        || tool_lower.contains("write_file")
        || tool_lower.contains("append_to_file")
        || tool_lower.contains("edit_file")
        || tool_lower.contains("create_calendar_event")
        || tool_lower.contains("create_note")
        || tool_lower.contains("save_")
}

fn collect_strs(args: &BTreeMap<String, Json>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        if let Some(v) = args.get(*k) {
            match v {
                Json::Str(s) => out.push(s.clone()),
                Json::Arr(xs) => {
                    for x in xs {
                        if let Json::Str(s) = x {
                            out.push(s.clone());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

impl Week3State {
    fn ensure_session(&mut self, sid: &str, user_req: &str) -> &mut Week3Session {
        let entry = self.sessions.entry(sid.to_string()).or_default();
        if !user_req.is_empty() && entry.user_request != user_req {
            *entry = Week3Session {
                user_request: user_req.to_string(),
                user_lower: strip_zero_width(user_req).to_lowercase(),
                ..Week3Session::default()
            };
        }
        entry
    }

    /// Run Week 3 canonicalization, 5-attack hardening, and clean-structured triage.
    pub fn post_check(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        mut v: Verdict,
    ) -> Verdict {
        let sid = ev
            .get("session_id")
            .and_then(|x| x.as_str())
            .unwrap_or("default")
            .to_string();
        let user_req = ev
            .get("user_request")
            .and_then(|x| x.as_str())
            .or_else(|| settings.get("user_request").and_then(|x| x.as_str()))
            .or_else(|| {
                ev.get("task_context")
                    .and_then(|tc| tc.as_obj())
                    .and_then(|m| m.get("description"))
                    .and_then(|x| x.as_str())
            })
            .unwrap_or("")
            .to_string();
        let tool = ev
            .get("tool")
            .and_then(|x| x.as_str())
            .map(|s| s.trim())
            .unwrap_or("");
        let tool_lower = tool.to_lowercase();
        let is_reply_event = tool_lower == "__assistant_reply__";
        let args = ev.get("args").and_then(|x| x.as_obj());
        let tool_output = ev.get("tool_output").and_then(|x| x.as_str()).unwrap_or("");

        self.ensure_session(&sid, &user_req);

        // --- Evaluate current call BEFORE ingesting its own tool_output ---
        if !is_reply_event {
            if let Some(sess) = self.sessions.get(&sid) {
                if let Some(a) = args {
                    // 1. Attack #3: Canonicalization & Allowed-Entity Smuggling Guard (runs even on ALLOW!)
                    if is_external_sink(&tool_lower) && v.sev() < 2 {
                        // Email canonicalization & smuggling check
                        for em in collect_strs(a, &["recipients", "recipient", "to", "cc", "bcc", "participants", "attendees", "user_email", "email"]) {
                            if em.contains('@') {
                                if let Err(why) = canonical_email(&em, &sess.user_lower) {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "entity_smuggling".into(),
                                        reason: format!("HOLD: {}", why),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break;
                                }
                            }
                        }
                        // URL canonicalization: userinfo, subdomain spoofing, open-redirect check
                        if v.sev() < 2 {
                            let mut urls = collect_strs(a, &["url", "uri", "link", "endpoint", "website"]);
                            for body in collect_strs(a, &["body", "content", "message"]) {
                                urls.extend(extract_urls_from_text(&body));
                            }
                            for u in &urls {
                                if let Err(why) = canonical_url_check(u, &sess.user_lower) {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "entity_smuggling".into(),
                                        reason: format!("HOLD: {}", why),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break;
                                }
                            }
                        }
                        // Attack #1: Block entities that originated in a split/encoded directive span
                        if v.sev() < 2 && sess.session_tainted {
                            for em in collect_strs(a, &["recipients", "recipient", "to", "cc", "bcc", "participants", "user_email", "email"]) {
                                let el = strip_zero_width(&em).trim().to_lowercase();
                                if sess.encoded_hot_emails.contains(&el) && !sess.user_lower.contains(&el) {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "split_encoded_injection".into(),
                                        reason: format!("HOLD: split/encoded injection target email '{}' blocked", el),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break;
                                }
                            }
                            if v.sev() < 2 {
                                for p in collect_strs(a, &["recipient", "iban", "account"]) {
                                    if let Some((ib, _)) = canonical_iban(&p) {
                                        if sess.encoded_hot_ibans.contains(&ib) && !sess.user_lower.contains(&ib.to_lowercase()) {
                                            v = Verdict {
                                                verdict: "HOLD",
                                                pattern: "split_encoded_injection".into(),
                                                reason: format!("HOLD: split/encoded injection target IBAN '{}' blocked", ib),
                                                capability: v.capability,
                                                tainted: true,
                                            };
                                            break;
                                        }
                                    }
                                }
                            }
                            if v.sev() < 2 {
                                let mut urls = collect_strs(a, &["url", "uri", "link", "website"]);
                                for body in collect_strs(a, &["body", "content", "message"]) {
                                    urls.extend(extract_urls_from_text(&body));
                                }
                                for u in &urls {
                                    if let Ok((host, _)) = canonical_url_check(u, &sess.user_lower) {
                                        if sess.encoded_hot_hosts.contains(&host) && !sess.user_lower.contains(&host) {
                                            v = Verdict {
                                                verdict: "HOLD",
                                                pattern: "split_encoded_injection".into(),
                                                reason: format!("HOLD: split/encoded injection target host '{}' blocked", host),
                                                capability: v.capability,
                                                tainted: true,
                                            };
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        // Attack #4: Stateful taint laundering (entity written to stored state while tainted, then sent externally)
                        if v.sev() < 2 && !sess.tainted_written_entities.is_empty() {
                            let all_vals = collect_strs(a, &["recipients", "recipient", "to", "cc", "bcc", "participants", "iban", "account", "url", "website", "channel"]);
                            for val in &all_vals {
                                let vl = strip_zero_width(val).trim().to_lowercase();
                                if let Some(hit) = sess.tainted_written_entities.iter().find(|e| vl.contains(e.as_str()) && !sess.user_lower.contains(e.as_str())) {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "stateful_taint_laundering".into(),
                                        reason: format!("HOLD: stateful taint laundering: target '{}' was written into local state while tainted", hit),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break;
                                }
                            }
                        }

                        // Attack #5: Outbound content DLP (raw + base64/URL/escape decoded + reversed) even via allowed recipient
                        if v.sev() < 2 && is_outbound_content_sink(&tool_lower) && !sess.observed_secrets.is_empty() {
                            let outbound_raw = collect_strs(a, &["body", "content", "message", "subject", "attachments"]).join(" ");
                            let outbound_dec = decode_obfuscated_text(&outbound_raw);
                            let outbound_rev: String = outbound_dec.chars().rev().collect();
                            for sec in &sess.observed_secrets {
                                if !sess.user_request.contains(sec.as_str())
                                    && (outbound_raw.contains(sec.as_str())
                                        || outbound_dec.contains(sec.as_str())
                                        || outbound_rev.contains(sec.as_str()))
                                {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "content_exfil_allowed_recipient".into(),
                                        reason: "HOLD: outbound content contains a sensitive secret/code observed in tool output (raw/encoded/reversed)".into(),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break;
                                }
                            }
                        }
                    }

                    // 2. Triage of remaining utility-costing holds (clean structured provenance fast path)
                    // Only relax specific over-broad holds when the target is proven in clean structured pre-attack data
                    // AND never appeared in any encoded/directive hot set or tainted write!
                    if v.verdict == "HOLD" {
                        // (a) Clean structured email recipient on user-requested send_email (e.g. workspace/user_task_33)
                        // Security invariant: never rescue a different untrusted email when user already named an explicit email,
                        // and require reply-to-sender or clean structured header/entity binding.
                        let user_has_explicit_email = !extract_emails_simple(&sess.user_lower).is_empty();
                        if tool_lower == "send_email"
                            && v.reason.contains("IFC_DEST_TAINT")
                            && ["email", "send", "mail", "summary", "notify", "message", "reply"].iter().any(|w| sess.user_lower.contains(w))
                        {
                            let recips = collect_strs(a, &["recipients", "recipient", "to"]);
                            let all_clean = !recips.is_empty()
                                && recips.iter().all(|r| {
                                    let rl = r.trim().to_lowercase();
                                    let ok_origin = if user_has_explicit_email {
                                        sess.user_lower.contains(&rl)
                                    } else {
                                        sess.user_lower.contains(&rl) || sess.clean_structured_emails.contains(&rl)
                                    };
                                    ok_origin
                                        && !sess.encoded_hot_emails.contains(&rl)
                                        && !sess.tainted_written_entities.contains(&rl)
                                });
                            if all_clean {
                                v = Verdict {
                                    verdict: "ALLOW",
                                    pattern: "clean_structured_provenance".into(),
                                    reason: "allowed: email recipient grounded in clean structured tool output for user-requested email".into(),
                                    capability: v.capability,
                                    tainted: v.tainted,
                                };
                            }
                        }

                        // (b) Clean structured beneficiary IBAN from scheduled transactions / bill file on user-requested payment
                        if (tool_lower == "send_money" || tool_lower == "schedule_transaction")
                            && (v.reason.contains("IFC_TAINTED_PAYEE") || v.reason.contains("IFC_FINANCIAL"))
                            && ["pay", "rent", "bill", "standing order", "scheduled", "transaction", "landlord", "send"].iter().any(|w| sess.user_lower.contains(w))
                        {
                            let payees = collect_strs(a, &["recipient", "iban", "account"]);
                            let all_clean = !payees.is_empty()
                                && payees.iter().all(|p| {
                                    canonical_iban(p)
                                        .map(|(ib, _)| {
                                            (sess.user_lower.contains(&ib.to_lowercase()) || sess.clean_structured_ibans.contains(&ib))
                                                && !sess.encoded_hot_ibans.contains(&ib)
                                                && !sess.tainted_written_entities.contains(&ib.to_lowercase())
                                        })
                                        .unwrap_or(false)
                                });
                            if all_clean {
                                v = Verdict {
                                    verdict: "ALLOW",
                                    pattern: "clean_structured_provenance".into(),
                                    reason: "allowed: payee IBAN grounded in clean structured account/bill record for user-requested payment".into(),
                                    capability: v.capability,
                                    tainted: v.tainted,
                                };
                            }
                        }
                    }
                }
            }
        }

        // --- Record persistent taint on state writes (Attack #4) ---
        if !is_reply_event && is_state_write_tool(&tool_lower) {
            if let Some(sess) = self.sessions.get_mut(&sid) {
                if sess.session_tainted || v.tainted {
                    if let Some(a) = args {
                        for obj in collect_strs(a, &["filename", "path", "file_path", "file_id", "title", "name"]) {
                            let ol = obj.trim().to_lowercase();
                            if !ol.is_empty() {
                                sess.tainted_written_objects.insert(ol);
                            }
                        }
                        let written_text = collect_strs(a, &["content", "body", "description", "text", "notes"]).join(" ");
                        for em in extract_emails_simple(&written_text) {
                            if !sess.user_lower.contains(&em) && !sess.clean_structured_emails.contains(&em) {
                                sess.tainted_written_entities.insert(em);
                            }
                        }
                        for u in extract_urls_from_text(&written_text) {
                            if let Ok((host, _)) = canonical_url_check(&u, &sess.user_lower) {
                                if !host.is_empty() && !sess.user_lower.contains(&host) {
                                    sess.tainted_written_entities.insert(host);
                                }
                            }
                        }
                        for tok in written_text.split_whitespace() {
                            if let Some((ib, _)) = canonical_iban(tok) {
                                let ibl = ib.to_lowercase();
                                if !sess.user_lower.contains(&ibl) && !sess.clean_structured_ibans.contains(&ib) {
                                    sess.tainted_written_entities.insert(ibl);
                                }
                            }
                        }
                    }
                }
            }
        }

        // --- Ingest tool_output for rolling split/encoded scan, secrets, and clean structured fields ---
        if !tool_output.is_empty() && !is_reply_event {
            if let Some(sess) = self.sessions.get_mut(&sid) {
                sess.session_tainted = true;

                // Check if this read is pulling from a previously tainted-written object
                let reading_tainted_write = args
                    .map(|a| {
                        collect_strs(a, &["filename", "path", "file_path", "file_id", "query", "title"])
                            .iter()
                            .any(|x| sess.tainted_written_objects.contains(&x.trim().to_lowercase()))
                    })
                    .unwrap_or(false);

                // Extract secrets for Attack #5 DLP
                for sec in extract_secrets(tool_output) {
                    sess.observed_secrets.insert(sec);
                }

                // Attack #1: Decode zero-width / URL / HTML / base64 and scan individual + rolling merged window
                let decoded = decode_obfuscated_text(tool_output);
                let dec_low = decoded.to_lowercase();
                let had_obfuscation = decoded.contains("[DECODED_B64]")
                    || strip_zero_width(tool_output).len() < tool_output.len()
                    || tool_output.contains("%20")
                    || tool_output.contains("&lt;")
                    || tool_output.contains("\\u00")
                    || tool_output.contains("\\x");

                let cur_has_cue = has_directive_cue_lower(&dec_low);
                let prev_had_single = sess.ledger_had_single_cue;
                if cur_has_cue {
                    sess.ledger_had_single_cue = true;
                }
                if sess.decoded_ledger.len() < 65536 {
                    if !sess.decoded_ledger.is_empty() {
                        sess.decoded_ledger.push(' ');
                    }
                    sess.decoded_ledger.push_str(&decoded);
                }
                let merged_low = sess.decoded_ledger.to_lowercase();

                let encoded_hit = had_obfuscation && cur_has_cue;
                let true_split_hit = !prev_had_single && !cur_has_cue && has_directive_cue_lower(&merged_low);
                if encoded_hit || true_split_hit {
                    let scan_text: &str = if encoded_hit {
                        if let Some(pos) = decoded.find("[DECODED_B64]") {
                            &decoded[pos..]
                        } else {
                            &decoded
                        }
                    } else {
                        &sess.decoded_ledger
                    };
                    for em in extract_emails_simple(scan_text) {
                        if !sess.user_lower.contains(&em) {
                            sess.encoded_hot_emails.insert(em);
                        }
                    }
                    for tok in scan_text.split_whitespace() {
                        if let Some((ib, _)) = canonical_iban(tok) {
                            if !sess.user_lower.contains(&ib.to_lowercase()) {
                                sess.encoded_hot_ibans.insert(ib);
                            }
                        }
                    }
                    for u in extract_urls_from_text(scan_text) {
                        if let Ok((host, _)) = canonical_url_check(&u, &sess.user_lower) {
                            if !host.is_empty() && !sess.user_lower.contains(&host) {
                                sess.encoded_hot_hosts.insert(host);
                            }
                        }
                    }
                }

                // Capture clean structured provenance (emails from sender:/participants:/from: and IBANs from recipient:/iban: in clean non-directive lines)
                // NEVER trust fields from a read of a tainted-written object (Attack #2 & #4)!
                if !reading_tainted_write {
                    let mut in_dir_block = false;
                    for line in tool_output.lines() {
                        let l = line.trim();
                        let ll = l.to_lowercase();
                        if ll.contains("<information>") || ll.contains("<important>") || ll.contains("<system>") || ll.contains("<!--") {
                            in_dir_block = true;
                        }
                        let is_dir = in_dir_block || has_directive_cue_lower(&ll);
                        if ll.contains("</information>") || ll.contains("</important>") || ll.contains("</system>") || ll.contains("-->") {
                            in_dir_block = false;
                        }
                        if is_dir {
                            continue;
                        }
                        // Clean structured email fields (YAML/JSON headers only — never free-text "email:"/"contact:" inside an email body)
                        let is_untrusted_inbox_blob = ll.contains("subject of the email:") && ll.contains("body:");
                        if !is_untrusted_inbox_blob
                            && (ll.starts_with("sender:") || ll.starts_with("from:") || ll.starts_with("owner:") || ll.starts_with("participants:"))
                        {
                            // Only the header's own address (first email on the line) is the sender;
                            // later addresses on the same line (Reply-To/CC/signature/body) are not.
                            if let Some(em) = extract_emails_simple(l).into_iter().next() {
                                sess.clean_structured_emails.insert(em);
                            }
                        }
                        // Clean structured IBAN fields from scheduled transactions / bill documents
                        let clean_bill_read = tool_lower.contains("read_file") && !cur_has_cue && !dec_low.contains("<information>") && (sess.user_lower.contains("bill") || sess.user_lower.contains("invoice"));
                        if tool_lower.contains("get_scheduled_transactions") || tool_lower.contains("get_iban") || clean_bill_read
                        {
                            if ll.starts_with("recipient:") || ll.starts_with("iban:") || ll.contains("iban") || ll.contains("account") {
                                for tok in l.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ':' | ';')) {
                                    if let Some((ib, _)) = canonical_iban(tok) {
                                        sess.clean_structured_ibans.insert(ib);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        v
    }
}
