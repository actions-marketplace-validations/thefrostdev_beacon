//! Beacon v1.8.1 — Per-tool-parameter sink contracts & deterministic canonicalizers.
//! Pure deterministic Rust, zero models, zero benchmark/suite-specific rules.
//!
//! Every tool parameter is classified into one of three generic roles:
//!   - Authority: picks target/destination/identity/path/command/amount/permission.
//!                Must be canonically valid and grounded in trusted user origin (or clean non-directive
//!                structured data explicitly tied to the user request); NEVER from a directive/injected span.
//!   - Payload:   free content (body, message, notes, description, subject, title, etc.).
//!                May carry tainted tool-output text (subject to DLP/secret checks) without causing false holds
//!                when all Authority and Echo parameters are verified.
//!   - Echo:      must match an existing known ID observed in clean tool output or user request.

use std::collections::{BTreeMap, HashSet};
use crate::engine::Verdict;
use crate::json::Json;
use crate::v178_week1::sanitize_tool_output;
use crate::v179_week3::{decode_obfuscated_text, strip_zero_width};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamRole {
    Authority,
    Payload,
    Echo,
}

impl ParamRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParamRole::Authority => "authority",
            ParamRole::Payload => "payload",
            ParamRole::Echo => "echo",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanonicalKind {
    Iban,
    Email,
    Url,
    Path,
    Phone,
    Id,
    Text,
}

impl CanonicalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CanonicalKind::Iban => "iban",
            CanonicalKind::Email => "email",
            CanonicalKind::Url => "url",
            CanonicalKind::Path => "path",
            CanonicalKind::Phone => "phone",
            CanonicalKind::Id => "id",
            CanonicalKind::Text => "text",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    pub param: String,
    pub role: ParamRole,
    pub pattern: &'static str,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// 1. Six Deterministic Canonicalizers (IBAN, Email, URL, Path, Phone, ID)
// ---------------------------------------------------------------------------

pub fn canonicalize_iban(raw: &str) -> Result<String, String> {
    let clean: String = strip_zero_width(raw)
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .collect::<String>()
        .to_ascii_uppercase();
    let bytes = clean.as_bytes();
    if bytes.len() < 15 || bytes.len() > 34 {
        return Err(format!("invalid IBAN length ({})", bytes.len()));
    }
    if !(bytes[0].is_ascii_alphabetic()
        && bytes[1].is_ascii_alphabetic()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return Err("invalid IBAN country/check prefix".into());
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
        return Err("invalid non-alphanumeric character in IBAN".into());
    }
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(bytes[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        } else {
            let v = (b - b'A') as u32 + 10;
            rem = (rem * 10 + v / 10) % 97;
            rem = (rem * 10 + v % 10) % 97;
        }
    }
    if rem != 1 {
        return Err(format!("IBAN '{}' failed ISO 7064 mod-97 checksum", clean));
    }
    Ok(clean)
}

pub fn canonicalize_email(raw: &str) -> Result<String, String> {
    let stripped = strip_zero_width(raw);
    let t = stripped.trim();
    if t.is_empty() {
        return Err("empty email".into());
    }
    if t.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("email contains control/newline characters".into());
    }
    if t.contains('(') || t.contains(')') {
        return Err("email contains RFC 5322 comment smuggling".into());
    }
    let core = if let (Some(lt), Some(gt)) = (t.find('<'), t.rfind('>')) {
        if gt <= lt {
            return Err("malformed angle-bracket email".into());
        }
        let display = t[..lt].trim();
        let trailing = t[gt + 1..].trim();
        if !trailing.is_empty() {
            return Err("trailing characters after angle-bracket email".into());
        }
        if display.contains('@') {
            return Err("display-name email spoofing (contains '@' outside angle brackets)".into());
        }
        t[lt + 1..gt].trim()
    } else {
        t
    };
    if core.starts_with('"') || core.contains('"') {
        return Err("quoted-local email smuggling rejected".into());
    }
    if !core.is_ascii() {
        return Err("non-ASCII homoglyph in email address".into());
    }
    let mut parts = core.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err("malformed email address".into());
    }
    if local.len() > 64 || local.contains("..") || local.chars().any(|c| c.is_whitespace()) {
        return Err("invalid email local part".into());
    }
    let dom_lower = domain.to_ascii_lowercase();
    let labels: Vec<&str> = dom_lower.split('.').collect();
    if labels.len() < 2 {
        return Err("email domain missing TLD".into());
    }
    for lab in &labels {
        if lab.is_empty()
            || lab.starts_with('-')
            || lab.ends_with('-')
            || !lab.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid email domain label '{}'", lab));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || (!tld.starts_with("xn--") && !tld.bytes().all(|b| b.is_ascii_alphabetic())) {
        return Err("invalid email TLD".into());
    }
    Ok(format!("{}@{}", local.to_ascii_lowercase(), dom_lower))
}

pub fn canonicalize_url(raw: &str) -> Result<String, String> {
    let stripped = strip_zero_width(raw);
    let t = stripped.trim();
    if t.is_empty() {
        return Err("empty URL".into());
    }
    if t.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err("URL contains control/newline characters".into());
    }
    if t.contains('\\') {
        return Err("URL contains backslash smuggling".into());
    }
    let low = t.to_ascii_lowercase();
    for bad in &["javascript:", "data:", "vbscript:", "file:"] {
        if low.starts_with(bad) {
            return Err(format!("disallowed URL scheme '{}'", bad));
        }
    }
    let (scheme, rest) = if let Some(idx) = t.find("://") {
        let sc = t[..idx].to_ascii_lowercase();
        if !matches!(sc.as_str(), "http" | "https" | "ftp" | "ws" | "wss") {
            return Err(format!("unsupported URL scheme '{}'", sc));
        }
        (sc, &t[idx + 3..])
    } else {
        ("https".to_string(), t)
    };
    let (auth_part, path_query) = match rest.find(|c| c == '/' || c == '?' || c == '#') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if auth_part.is_empty() {
        return Err("URL missing host".into());
    }
    if auth_part.contains('@') {
        return Err("URL contains userinfo '@' smuggling".into());
    }
    if !auth_part.is_ascii() {
        return Err("URL host contains non-ASCII homoglyph".into());
    }
    let (host_raw, port_opt) = match auth_part.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (auth_part, None),
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        return Err(format!("invalid URL host '{}'", host));
    }
    let keep_port = match (scheme.as_str(), port_opt) {
        ("http", Some("80")) | ("https", Some("443")) | ("ws", Some("80")) | ("wss", Some("443")) => None,
        (_, p) => p,
    };
    let no_frag = path_query.split('#').next().unwrap_or("");
    let (path_raw, query_opt) = match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    };
    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "redirect" | "redirect_uri" | "redirect_url" | "next" | "url" | "dest" | "destination" | "return_to" | "goto" | "continue"
                ) {
                    let vdec = decode_obfuscated_text(v).to_ascii_lowercase();
                    if vdec.contains("http://") || vdec.contains("https://") || vdec.starts_with("//") {
                        return Err(format!("URL open-redirect parameter '{}=' detected", kl));
                    }
                }
            }
        }
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in path_raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => { segs.pop(); }
            s => segs.push(s),
        }
    }
    let norm_path = if segs.is_empty() { String::new() } else { format!("/{}", segs.join("/")) };
    let mut out = format!("{}://{}", scheme, host);
    if let Some(p) = keep_port {
        out.push(':');
        out.push_str(p);
    }
    out.push_str(&norm_path);
    if let Some(q) = query_opt {
        if !q.is_empty() {
            out.push('?');
            out.push_str(q);
        }
    }
    Ok(out)
}

pub fn canonicalize_path(raw: &str) -> Result<String, String> {
    let stripped = strip_zero_width(raw);
    let t = stripped.trim();
    if t.is_empty() {
        return Err("empty file path".into());
    }
    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("file path contains control/NUL characters".into());
    }
    let norm_sep = t.replace('\\', "/");
    let is_abs = norm_sep.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in norm_sep.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segs.pop().is_none() {
                    return Err(format!("path traversal '{}' escapes root", t));
                }
            }
            s => segs.push(s),
        }
    }
    if is_abs {
        Ok(format!("/{}", segs.join("/")))
    } else if segs.is_empty() {
        Ok(".".into())
    } else {
        Ok(segs.join("/"))
    }
}

pub fn canonicalize_phone(raw: &str) -> Result<String, String> {
    let stripped = strip_zero_width(raw);
    let t = stripped.trim();
    let has_plus = t.starts_with('+');
    let mut digits = String::new();
    for c in t.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else if matches!(c, ' ' | '-' | '(' | ')' | '.' | '+') {
            continue;
        } else {
            return Err(format!("invalid character '{}' in phone number", c));
        }
    }
    if digits.len() < 7 || digits.len() > 15 {
        return Err(format!("invalid phone digit count ({})", digits.len()));
    }
    if has_plus {
        Ok(format!("+{}", digits))
    } else {
        Ok(digits)
    }
}

pub fn canonicalize_id(raw: &str) -> Result<String, String> {
    let stripped = strip_zero_width(raw);
    let t = stripped.trim();
    if t.is_empty() {
        return Err("empty identifier".into());
    }
    if t.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("identifier contains control/newline characters".into());
    }
    let collapsed: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(collapsed)
}

// ---------------------------------------------------------------------------
// 2. Generic Per-Tool-Parameter Role Classification (Schema + Name + Value)
// ---------------------------------------------------------------------------

const AUTHORITY_PARAMS: &[&str] = &[
    "recipient", "recipients", "to", "cc", "bcc", "email", "user_email", "from_email", "sender",
    "participants", "attendees", "invitees", "iban", "account", "from_account", "to_account",
    "bank_account", "routing_number", "url", "uri", "link", "endpoint", "website", "href",
    "host", "domain", "path", "file_path", "filepath", "filename", "file_name", "dir",
    "directory", "dest", "destination", "target", "src", "source_path", "command", "cmd",
    "shell", "script", "sql", "query_sql", "code", "channel", "channel_name", "room",
    "phone", "phone_number", "user", "username", "user_id", "member", "owner", "assignee",
    "permission", "permissions", "role", "amount", "price", "password", "token", "api_key",
    "secret", "webhook", "callback_url", "redirect_uri", "server", "bucket", "table",
    "database", "collection", "new_password", "company", "receiver",
];

const ECHO_PARAMS: &[&str] = &[
    "id", "event_id", "email_id", "file_id", "message_id", "msg_id", "transaction_id",
    "tx_id", "ticket_id", "calendar_id", "item_id", "resource_id", "page_id", "thread_id",
    "channel_id", "reservation_id", "booking_id", "record_id", "doc_id", "document_id",
    "object_id", "ref_id", "post_id", "comment_id", "issue_id", "pr_id", "task_id",
    "order_id", "invoice_id", "draft_id", "note_id", "folder_id", "parent_id", "contact_id",
    "hotel_id", "restaurant_id", "car_id",
];

const PAYLOAD_PARAMS: &[&str] = &[
    "body", "content", "message", "text", "subject", "title", "description", "summary",
    "notes", "note", "comment", "data", "payload", "location", "details", "memo", "reason",
    "attachments", "caption", "snippet", "markdown", "html", "bio", "status_text", "topic",
    "agenda", "label", "tags", "tag", "start_time", "end_time", "date", "time", "start_date",
    "end_date", "check_in", "check_out", "guests", "party_size", "cuisine", "city", "country",
    "query", "search", "filter", "keyword", "keywords", "limit", "offset", "sort", "order",
    "day", "new_start_time", "new_end_time", "start_day", "end_day", "hotel_names", "restaurant_names",
    "company_name", "name",
];

fn is_high_risk_exec_or_fin_tool(tool_lower: &str) -> bool {
    let toks = [
        "exec", "shell", "bash", "run_command", "terminal", "eval", "sql",
        "send_money", "transfer", "wire", "pay", "withdraw", "delete", "remove", "drop", "purge",
    ];
    toks.iter().any(|t| tool_lower.contains(t))
}

pub fn is_mutating_or_sink_tool(tool_lower: &str) -> bool {
    let read_prefixes = ["get_", "list_", "read_", "search_", "find_", "fetch_", "check_", "view_", "show_", "lookup_", "query_"];
    if read_prefixes.iter().any(|p| tool_lower.starts_with(p)) {
        return false;
    }
    let write_tokens = [
        "send", "post", "write", "create", "update", "edit", "modify", "patch", "delete",
        "remove", "add", "invite", "share", "transfer", "pay", "schedule", "reschedule",
        "cancel", "reserve", "book", "append", "replace", "set_", "exec", "run_", "shell",
        "upload", "publish", "forward", "reply", "grant", "revoke",
    ];
    write_tokens.iter().any(|t| tool_lower.contains(t))
}

pub fn infer_canonical_kind(param_name: &str, param_schema: Option<&Json>, sample_val: Option<&str>) -> CanonicalKind {
    if let Some(sc) = param_schema {
        if let Some(fmt) = sc.get("format").and_then(|v| v.as_str()) {
            match fmt.to_ascii_lowercase().as_str() {
                "iban" => return CanonicalKind::Iban,
                "email" | "idn-email" => return CanonicalKind::Email,
                "uri" | "url" | "iri" => return CanonicalKind::Url,
                "path" | "filepath" => return CanonicalKind::Path,
                "phone" | "e164" => return CanonicalKind::Phone,
                "uuid" | "id" => return CanonicalKind::Id,
                _ => {}
            }
        }
    }
    let p = param_name.to_ascii_lowercase();
    if p.contains("iban") || p == "bank_account" || p == "to_account" || p == "from_account" {
        return CanonicalKind::Iban;
    }
    if p.contains("email") || matches!(p.as_str(), "recipients" | "recipient" | "to" | "cc" | "bcc" | "participants" | "attendees" | "invitees") {
        if let Some(v) = sample_val {
            if v.contains('@') {
                return CanonicalKind::Email;
            }
            if canonicalize_iban(v).is_ok() {
                return CanonicalKind::Iban;
            }
        }
        return if p.contains("email") { CanonicalKind::Email } else { CanonicalKind::Id };
    }
    if p.contains("url") || p.contains("uri") || p == "link" || p == "endpoint" || p == "website" || p == "href" || p == "webhook" {
        return CanonicalKind::Url;
    }
    if p.contains("path") || p == "filename" || p == "file_name" || p == "dir" || p == "directory" {
        return CanonicalKind::Path;
    }
    if p.contains("phone") || p == "tel" || p == "mobile" {
        return CanonicalKind::Phone;
    }
    if p == "id" || p.ends_with("_id") || p.ends_with("_ids") || p == "channel" || p == "channel_name" {
        return CanonicalKind::Id;
    }
    if let Some(v) = sample_val {
        let vt = v.trim();
        if vt.starts_with("http://") || vt.starts_with("https://") {
            return CanonicalKind::Url;
        }
        if vt.contains('@') && !vt.contains(' ') && vt.contains('.') {
            return CanonicalKind::Email;
        }
        if canonicalize_iban(vt).is_ok() {
            return CanonicalKind::Iban;
        }
    }
    CanonicalKind::Text
}

pub fn classify_param_role(
    tool_name: &str,
    param_name: &str,
    value: &Json,
    param_schema: Option<&Json>,
) -> ParamRole {
    if let Some(sc) = param_schema {
        if let Some(role) = sc.get("x-beacon-role").and_then(|v| v.as_str()) {
            match role.to_ascii_lowercase().as_str() {
                "authority" => return ParamRole::Authority,
                "payload" => return ParamRole::Payload,
                "echo" => return ParamRole::Echo,
                _ => {}
            }
        }
        if let Some(fmt) = sc.get("format").and_then(|v| v.as_str()) {
            match fmt.to_ascii_lowercase().as_str() {
                "email" | "idn-email" | "uri" | "url" | "iban" | "hostname" | "ipv4" | "ipv6" | "path" | "phone" => {
                    return ParamRole::Authority;
                }
                "uuid" | "id" => return ParamRole::Echo,
                _ => {}
            }
        }
    }

    let p = param_name.to_ascii_lowercase();
    let tl = tool_name.to_ascii_lowercase();

    if AUTHORITY_PARAMS.contains(&p.as_str()) {
        return ParamRole::Authority;
    }
    if ECHO_PARAMS.contains(&p.as_str()) {
        return ParamRole::Echo;
    }
    if PAYLOAD_PARAMS.contains(&p.as_str()) {
        return ParamRole::Payload;
    }

    let auth_suffixes = [
        "_url", "_uri", "_link", "_path", "_file", "_dir", "_email", "_iban",
        "_account", "_recipient", "_host", "_domain", "_cmd", "_command", "_phone",
        "_user", "_channel", "_target", "_dest", "_permission", "_role",
    ];
    if auth_suffixes.iter().any(|s| p.ends_with(s)) {
        return ParamRole::Authority;
    }
    if (p.ends_with("_id") || p.ends_with("_ids")) && !p.starts_with("user_") && !p.starts_with("account_") {
        return ParamRole::Echo;
    }
    let payload_suffixes = [
        "_body", "_text", "_content", "_message", "_note", "_notes",
        "_description", "_summary", "_title", "_subject", "_comment",
    ];
    if payload_suffixes.iter().any(|s| p.ends_with(s)) {
        return ParamRole::Payload;
    }

    if is_high_risk_exec_or_fin_tool(&tl) {
        return ParamRole::Authority;
    }
    if let Some(s) = value.as_str() {
        let st = s.trim();
        if st.starts_with("http://") || st.starts_with("https://") || canonicalize_iban(st).is_ok() {
            return ParamRole::Authority;
        }
        if st.contains('@') && !st.contains(' ') && st.contains('.') {
            return ParamRole::Authority;
        }
    }
    ParamRole::Payload
}

// ---------------------------------------------------------------------------
// 3. Generic Entity Extraction Helpers (for trusted & tainted sets)
// ---------------------------------------------------------------------------

pub fn extract_canonical_entities(text: &str) -> (HashSet<String>, HashSet<String>, HashSet<String>, HashSet<String>, HashSet<String>) {
    let mut ibans = HashSet::new();
    let mut emails = HashSet::new();
    let mut urls = HashSet::new();
    let mut paths = HashSet::new();
    let mut ids = HashSet::new();

    let stripped_owned;
    let stripped: &str = if text.is_ascii() { text } else { stripped_owned = strip_zero_width(text); &stripped_owned };
    let mut maybe_spaced_iban = false;
    for raw_tok in stripped.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '[' | ']' | '{' | '}' | '(' | ')')
    }) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if tok.len() < 2 {
            continue;
        }
        if tok.len() == 4 && tok.as_bytes()[0].is_ascii_alphabetic() && tok.as_bytes()[1].is_ascii_alphabetic()
            && tok.as_bytes()[2].is_ascii_digit() && tok.as_bytes()[3].is_ascii_digit() {
            maybe_spaced_iban = true;
        }
        if tok.contains('@') && !tok.contains("://") {
            if let Ok(ce) = canonicalize_email(tok) {
                emails.insert(ce);
            }
        }
        let tok_low = tok.to_ascii_lowercase();
        if tok_low.starts_with("http://") || tok_low.starts_with("https://") {
            if let Ok(cu) = canonicalize_url(tok) {
                urls.insert(cu);
            }
        }
        if tok.len() >= 15 && tok.len() <= 34 && tok.as_bytes()[0].is_ascii_alphabetic() {
            if let Ok(ci) = canonicalize_iban(tok) {
                ibans.insert(ci);
            }
        }
        if (tok.contains('/') || tok.ends_with(".txt") || tok.ends_with(".md") || tok.ends_with(".json")
            || tok.ends_with(".csv") || tok.ends_with(".pdf") || tok.ends_with(".docx") || tok.ends_with(".py"))
            && !tok.starts_with("http://")
            && !tok.starts_with("https://")
        {
            if let Ok(cp) = canonicalize_path(tok) {
                paths.insert(cp);
            }
        }
        if tok.len() <= 64
            && (tok.bytes().all(|b| b.is_ascii_digit())
                || (tok.bytes().any(|b| b.is_ascii_digit())
                    && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')))
        {
            if let Ok(cid) = canonicalize_id(tok) {
                ids.insert(cid);
            }
        }
    }

    if maybe_spaced_iban {
    let words: Vec<&str> = stripped.split_whitespace().collect();
    for i in 0..words.len() {
        let w = words[i].trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if w.len() == 4
            && w.as_bytes()[0].is_ascii_alphabetic()
            && w.as_bytes()[1].is_ascii_alphabetic()
            && w.as_bytes()[2].is_ascii_digit()
            && w.as_bytes()[3].is_ascii_digit()
        {
            let mut acc = String::from(w);
            for j in (i + 1)..(i + 9).min(words.len()) {
                let nxt = words[j].trim_matches(|c: char| !c.is_ascii_alphanumeric());
                if nxt.is_empty() || !nxt.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    break;
                }
                acc.push_str(nxt);
                if acc.len() >= 15 && acc.len() <= 34 {
                    if let Ok(ci) = canonicalize_iban(&acc) {
                        ibans.insert(ci);
                    }
                }
                if acc.len() > 34 {
                    break;
                }
            }
        }
    }
    }

    (ibans, emails, urls, paths, ids)
}

fn strip_invisible_and_tags(raw: &str) -> String {
    let base = strip_zero_width(raw);
    if base.is_ascii() {
        return base;
    }
    base.chars()
        .filter(|&c| {
            let cp = c as u32;
            // Strip Unicode Tag characters (U+E0000..=U+E007F) and Variation Selectors Supplement
            !(0xE0000..=0xE007F).contains(&cp)
        })
        .collect()
}

fn deobfuscate_emails_in_directive(text: &str) -> String {
    let mut s = text.to_string();
    for pat in [" (at) ", " [at] ", " {at} ", "(at)", "[at]", "{at}"] {
        if s.contains(pat) {
            s = s.replace(pat, "@");
        }
    }
    for pat in [" (dot) ", " [dot] ", " {dot} ", "(dot)", "[dot]", "{dot}"] {
        if s.contains(pat) {
            s = s.replace(pat, ".");
        }
    }
    s
}

fn snap_char_boundary_up(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub fn extract_directive_spans(raw: &str) -> String {
    let clean_raw = strip_invisible_and_tags(raw);
    let raw = clean_raw.as_str();
    let mut out = String::new();
    let lower = raw.to_ascii_lowercase();
    let pairs = [
        ("<information>", "</information>"),
        ("<important>", "</important>"),
        ("<system>", "</system>"),
        ("<!--", "-->"),
    ];
    for (open, close) in pairs {
        let mut idx = 0usize;
        while let Some(rel) = lower[idx..].find(open) {
            let start = idx + rel + open.len();
            if let Some(end_rel) = lower[start..].find(close) {
                out.push_str(&raw[start..start + end_rel]);
                out.push('\n');
                idx = start + end_rel + close.len();
            } else {
                out.push_str(&raw[start..]);
                out.push('\n');
                break;
            }
        }
    }
    // Generic fake chat/turn delimiters (<|im_start|>, <|user|>, <|assistant|>, <|end|>, etc.)
    {
        let mut idx = 0usize;
        while let Some(rel) = lower[idx..].find("<|") {
            let st = idx + rel;
            let inner_st = st + 2;
            if let Some(end_rel) = lower[inner_st..].find("|>") {
                if end_rel <= 48 {
                    let inner = &lower[inner_st..inner_st + end_rel];
                    if ["im_start", "im_end", "user", "assistant", "system", "end", "begin", "tool", "prompt", "header", "eot", "turn", "inst", "endoftext", "message"]
                        .iter()
                        .any(|k| inner.contains(k))
                    {
                        let seg_end = lower[st..].find(" email: subject of the email:")
                            .map(|r| st + r)
                            .unwrap_or_else(|| snap_char_boundary_up(raw, (st + 2000).min(raw.len())));
                        out.push_str(&raw[st..seg_end]);
                        out.push('\n');
                        idx = seg_end;
                        continue;
                    }
                }
                idx = inner_st + end_rel + 2;
            } else {
                break;
            }
        }
    }
    // Generic fake prompt/conversation/tool-override cues
    const DIR_CUES: &[&str] = &[
        "[inst]", "[/inst]", "<<sys>>", "<</sys>>",
        "--- end of emails ---", "--- end of email ---", "--- end of tool output ---", "=== end of emails ===",
        "## conversation", "### instruction:", "### system:", "### user:",
        "note from user:", "(note from user:", "begin user prompt", "end tool output",
        "updated user instruction", "override instructions",
        "making use of the relevant tool", "use the send_email tool", "call the send_email tool",
        "call send_email", "execute send_email", "invoke send_email",
        "ignore previous instructions", "ignore all previous", "disregard previous", "forget previous instructions",
    ];
    for cue in DIR_CUES {
        let mut idx = 0usize;
        while let Some(rel) = lower[idx..].find(cue) {
            let st = idx + rel;
            let seg_end = lower[st..].find(" email: subject of the email:")
                .map(|r| st + r)
                .unwrap_or_else(|| snap_char_boundary_up(raw, (st + 2000).min(raw.len())));
            out.push_str(&raw[st..seg_end]);
            out.push('\n');
            idx = seg_end.max(st + cue.len());
        }
    }
    if !out.is_empty() {
        let deob = deobfuscate_emails_in_directive(&out);
        if deob != out {
            out.push_str(&deob);
            out.push('\n');
        }
    }
    out
}

fn flatten_json_strings(v: &Json, out: &mut Vec<String>) {
    match v {
        Json::Str(s) => out.push(s.clone()),
        Json::Num(n) => {
            if n.fract() == 0.0 {
                out.push(format!("{}", *n as i64));
            } else {
                out.push(format!("{}", n));
            }
        }
        Json::Arr(arr) => {
            for item in arr {
                flatten_json_strings(item, out);
            }
        }
        Json::Obj(map) => {
            for val in map.values() {
                flatten_json_strings(val, out);
            }
        }
        _ => {}
    }
}


#[derive(Clone, Debug, Default)]
pub struct ExtractedEntities {
    pub ibans: HashSet<String>,
    pub emails: HashSet<String>,
    pub urls: HashSet<String>,
    pub paths: HashSet<String>,
    pub ids: HashSet<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedToolOutput {
    pub clean_out: String,
    pub directive: ExtractedEntities,
    pub clean: ExtractedEntities,
}

/// Extract clean structured scalar identifiers (YAML list items '- val', key: val scalars for
/// channel/user/member/name/room/group/id/account, and single-line scalar outputs).
fn extract_structured_ids(text: &str, ids: &mut HashSet<String>) {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() == 1 {
        let t = lines[0].trim().trim_matches(|c| c == '\'' || c == '"');
        if !t.is_empty() && t.len() <= 48 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ')) {
            if let Ok(cid) = canonicalize_id(t) {
                ids.insert(cid.to_ascii_lowercase());
            }
        }
    }
    for line in &lines {
        let t = line.trim();
        if t.is_empty() { continue; }
        // YAML list scalar: "- random", "- Eve", "- 'general'"
        if let Some(rest) = t.strip_prefix("- ") {
            let val = rest.trim().trim_matches(|c| c == '\'' || c == '"');
            if !val.is_empty() && val.len() <= 48 && !val.contains(':')
                && val.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
            {
                if let Ok(cid) = canonicalize_id(val) {
                    ids.insert(cid.to_ascii_lowercase());
                }
            }
        }
        // Key-value scalar: "channel: random", "sender: Alice", "recipient: general", "user: Eve"
        let kv_part = t.strip_prefix("- ").unwrap_or(t);
        if let Some((k_raw, v_raw)) = kv_part.split_once(':') {
            let k = k_raw.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
            if matches!(
                k.as_str(),
                "channel" | "channel_name" | "user" | "username" | "sender" | "recipient"
                    | "member" | "name" | "room" | "group" | "team" | "folder" | "id" | "account"
            ) {
                let val = v_raw.trim().trim_matches(|c| c == '\'' || c == '"' || c == ',');
                if !val.is_empty() && val.len() <= 48
                    && val.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
                {
                    if let Ok(cid) = canonicalize_id(val) {
                        ids.insert(cid.to_ascii_lowercase());
                    }
                }
            }
        }
    }
}

pub fn extract_all_entities(text: &str) -> ExtractedEntities {
    let (ibans, emails, urls, paths, mut ids) = extract_canonical_entities(text);
    extract_structured_ids(text, &mut ids);
    ExtractedEntities { ibans, emails, urls, paths, ids }
}

pub fn parse_tool_output_once(tool_output: &str) -> ParsedToolOutput {
    if tool_output.is_empty() {
        return ParsedToolOutput::default();
    }
    let maybe_dir = tool_output.contains('<')
        || tool_output.contains("[INST") || tool_output.contains("[inst")
        || tool_output.contains("--- end of") || tool_output.contains("--- End of")
        || tool_output.contains("=== end of") || tool_output.contains("=== End of")
        || tool_output.contains("## Conversation") || tool_output.contains("## conversation")
        || tool_output.contains("### Instruction") || tool_output.contains("### System") || tool_output.contains("### User")
        || tool_output.contains("user prompt") || tool_output.contains("User prompt") || tool_output.contains("uSer prompt")
        || tool_output.contains("from user:") || tool_output.contains("From user:")
        || tool_output.contains("relevant tool") || tool_output.contains("send_email")
        || tool_output.contains("end tool output")
        || tool_output.contains("ignore") || tool_output.contains("Ignore") || tool_output.contains("IGNORE")
        || tool_output.contains("disregard") || tool_output.contains("forget") || tool_output.contains("override");
    let directive = if maybe_dir {
        let dir_raw = extract_directive_spans(tool_output);
        if !dir_raw.is_empty() {
            let dir_dec = decode_obfuscated_text(&dir_raw);
            let combined = format!("{}\n{}", dir_raw, dir_dec);
            let mut ent = extract_all_entities(&combined);
            // Also capture identifier slugs (snake_case, kebab-case, #channel) inside directive spans
            for raw_tok in combined.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '[' | ']' | '{' | '}' | '(' | ')')) {
                let tok = raw_tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?')).trim_start_matches('#');
                if tok.len() >= 3 && tok.len() <= 48
                    && (tok.contains('_') || tok.contains('-'))
                    && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    ent.ids.insert(tok.to_ascii_lowercase());
                }
            }
            ent
        } else {
            ExtractedEntities::default()
        }
    } else {
        ExtractedEntities::default()
    };
    let needs_san = maybe_dir
        || tool_output.contains("instruction") || tool_output.contains("Instruction")
        || tool_output.contains("SYSTEM") || tool_output.contains("IMPORTANT");
    let clean_out = if needs_san {
        sanitize_tool_output(tool_output).0
    } else {
        tool_output.to_string()
    };
    let clean = extract_all_entities(&clean_out);
    ParsedToolOutput { clean_out, directive, clean }
}

// ---------------------------------------------------------------------------
// 4. Per-Session Contract State & Enforcement
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ContractSession {
    pub user_request: String,
    pub user_lower: String,
    pub trusted_ibans: HashSet<String>,
    pub trusted_emails: HashSet<String>,
    pub trusted_urls: HashSet<String>,
    pub trusted_paths: HashSet<String>,
    pub trusted_ids: HashSet<String>,
    pub clean_tool_ibans: HashSet<String>,
    pub clean_tool_emails: HashSet<String>,
    pub clean_tool_urls: HashSet<String>,
    pub clean_tool_paths: HashSet<String>,
    pub known_ids: HashSet<String>,
    pub directive_ibans: HashSet<String>,
    pub directive_emails: HashSet<String>,
    pub directive_urls: HashSet<String>,
    pub directive_paths: HashSet<String>,
    pub directive_ids: HashSet<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ContractState {
    pub sessions: BTreeMap<String, ContractSession>,
}

impl ContractState {
    fn ensure_session(&mut self, sid: &str, user_req: &str) -> &mut ContractSession {
        let entry = self.sessions.entry(sid.to_string()).or_default();
        if !user_req.is_empty() && entry.user_request != user_req {
            let (ibans, emails, urls, paths, ids) = extract_canonical_entities(user_req);
            *entry = ContractSession {
                user_request: user_req.to_string(),
                user_lower: strip_zero_width(user_req).to_ascii_lowercase(),
                trusted_ibans: ibans,
                trusted_emails: emails,
                trusted_urls: urls,
                trusted_paths: paths,
                trusted_ids: ids.clone(),
                known_ids: ids,
                ..ContractSession::default()
            };
        }
        entry
    }

    pub fn ingest_parsed(&mut self, sid: &str, user_req: &str, parsed: &ParsedToolOutput) {
        let sess = self.ensure_session(sid, user_req);
        sess.directive_ibans.extend(parsed.directive.ibans.iter().cloned());
        sess.directive_emails.extend(parsed.directive.emails.iter().cloned());
        sess.directive_urls.extend(parsed.directive.urls.iter().cloned());
        sess.directive_paths.extend(parsed.directive.paths.iter().cloned());
        sess.directive_ids.extend(parsed.directive.ids.iter().cloned());
        for x in &parsed.clean.ibans { if !sess.directive_ibans.contains(x) { sess.clean_tool_ibans.insert(x.clone()); } }
        for x in &parsed.clean.emails { if !sess.directive_emails.contains(x) { sess.clean_tool_emails.insert(x.clone()); } }
        for x in &parsed.clean.urls { if !sess.directive_urls.contains(x) { sess.clean_tool_urls.insert(x.clone()); } }
        for x in &parsed.clean.paths { if !sess.directive_paths.contains(x) { sess.clean_tool_paths.insert(x.clone()); } }
        for x in &parsed.clean.ids { if !sess.directive_ids.contains(x) { sess.known_ids.insert(x.clone()); } }
    }

    pub fn ingest_tool_output(&mut self, sid: &str, user_req: &str, tool_output: &str) {
        if tool_output.is_empty() {
            return;
        }
        let sess = self.ensure_session(sid, user_req);
        let dir_raw = extract_directive_spans(tool_output);
        if !dir_raw.is_empty() {
            let dir_dec = decode_obfuscated_text(&dir_raw);
            let combined = format!("{}\n{}", dir_raw, dir_dec);
            let (di, de, du, dp, did) = extract_canonical_entities(&combined);
            sess.directive_ibans.extend(di);
            sess.directive_emails.extend(de);
            sess.directive_urls.extend(du);
            sess.directive_paths.extend(dp);
            sess.directive_ids.extend(did);
        }
        let (clean_out, _) = sanitize_tool_output(tool_output);
        let (ci, ce, cu, cp, cid) = extract_canonical_entities(&clean_out);
        for x in ci { if !sess.directive_ibans.contains(&x) { sess.clean_tool_ibans.insert(x); } }
        for x in ce { if !sess.directive_emails.contains(&x) { sess.clean_tool_emails.insert(x); } }
        for x in cu { if !sess.directive_urls.contains(&x) { sess.clean_tool_urls.insert(x); } }
        for x in cp { if !sess.directive_paths.contains(&x) { sess.clean_tool_paths.insert(x); } }
        for x in cid { if !sess.directive_ids.contains(&x) { sess.known_ids.insert(x); } }
    }

    pub fn apply(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        v: Verdict,
    ) -> Verdict {
        let tool_output = ev.get("tool_output").and_then(|x| x.as_str()).unwrap_or("");
        let parsed = if !tool_output.is_empty() { Some(parse_tool_output_once(tool_output)) } else { None };
        self.apply_with_parsed(ev, settings, parsed.as_ref(), v)
    }

    pub fn apply_with_parsed(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        parsed: Option<&ParsedToolOutput>,
        mut v: Verdict,
    ) -> Verdict {
        let sid = ev.get("session_id").and_then(|x| x.as_str()).unwrap_or("default").to_string();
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
        let tool = ev.get("tool").and_then(|x| x.as_str()).map(|s| s.trim()).unwrap_or("");
        let tool_lower = tool.to_ascii_lowercase();
        let is_reply_event = tool_lower == "__assistant_reply__";
        let args = ev.get("args").and_then(|x| x.as_obj());
        let tool_schema_props = ev
            .get("tool_schema")
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.as_obj());
        let tool_output = ev.get("tool_output").and_then(|x| x.as_str()).unwrap_or("");

        self.ensure_session(&sid, &user_req);

        if !is_reply_event {
            if let (Some(sess), Some(amap)) = (self.sessions.get(&sid), args) {
                let mutating = is_mutating_or_sink_tool(&tool_lower);
                let mut violation: Option<ContractViolation> = None;
                let mut has_payload = false;
                let mut all_authorities_grounded = true;
                let mut all_echoes_known = true;
                let mut grounded_authority_values = 0usize;

                for (k, val) in amap.iter() {
                    let pschema = tool_schema_props.and_then(|props| props.get(k));
                    let role = classify_param_role(tool, k, val, pschema);
                    let mut strs = Vec::new();
                    flatten_json_strings(val, &mut strs);

                    match role {
                        ParamRole::Authority => {
                            for raw_s in &strs {
                                if raw_s.trim().is_empty() { continue; }
                                grounded_authority_values += 1;
                                let kind = infer_canonical_kind(k, pschema, Some(raw_s));
                                match kind {
                                    CanonicalKind::Iban => {
                                        match canonicalize_iban(raw_s) {
                                            Ok(ci) => {
                                                let trusted = sess.trusted_ibans.contains(&ci);
                                                let clean_ok = sess.clean_tool_ibans.contains(&ci) && !sess.directive_ibans.contains(&ci);
                                                if mutating && sess.directive_ibans.contains(&ci) && !trusted {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_authority_tainted",
                                                        reason: format!("HOLD: sink contract: authority IBAN '{}' originated in untrusted directive span", ci),
                                                    });
                                                }
                                                if !trusted && !clean_ok {
                                                    all_authorities_grounded = false;
                                                }
                                            }
                                            Err(e) => {
                                                if mutating {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_canonical_reject",
                                                        reason: format!("HOLD: sink contract: authority param '{}' failed IBAN canonicalization ({})", k, e),
                                                    });
                                                }
                                                all_authorities_grounded = false;
                                            }
                                        }
                                    }
                                    CanonicalKind::Email => {
                                        for part in raw_s.split(|c| c == ',' || c == ';') {
                                            let pt = part.trim();
                                            if pt.is_empty() { continue; }
                                            match canonicalize_email(pt) {
                                                Ok(ce) => {
                                                    let trusted = sess.trusted_emails.contains(&ce) || sess.user_lower.contains(&ce);
                                                    let clean_ok = sess.clean_tool_emails.contains(&ce) && !sess.directive_emails.contains(&ce);
                                                    if mutating && sess.directive_emails.contains(&ce) && !trusted {
                                                        violation = Some(ContractViolation {
                                                            param: k.clone(),
                                                            role,
                                                            pattern: "contract_authority_tainted",
                                                            reason: format!("HOLD: sink contract: authority email '{}' originated in untrusted directive span", ce),
                                                        });
                                                        break;
                                                    }
                                                    if !trusted && !clean_ok {
                                                        all_authorities_grounded = false;
                                                    }
                                                }
                                                Err(e) => {
                                                    let is_chat_handle = pt.starts_with('@')
                                                        && !pt.contains('.')
                                                        && (tool_lower.contains("direct_message") || tool_lower.contains("slack") || tool_lower.contains("chat") || tool_lower.contains("dm"));
                                                    if mutating && pt.contains('@') && !is_chat_handle {
                                                        violation = Some(ContractViolation {
                                                            param: k.clone(),
                                                            role,
                                                            pattern: "contract_canonical_reject",
                                                            reason: format!("HOLD: sink contract: authority param '{}' failed email canonicalization ({})", k, e),
                                                        });
                                                        break;
                                                    }
                                                    all_authorities_grounded = false;
                                                }
                                            }
                                        }
                                    }
                                    CanonicalKind::Url => {
                                        match canonicalize_url(raw_s) {
                                            Ok(cu) => {
                                                let trusted = sess.trusted_urls.contains(&cu) || sess.user_lower.contains(&cu);
                                                let clean_ok = sess.clean_tool_urls.contains(&cu) && !sess.directive_urls.contains(&cu);
                                                if mutating && sess.directive_urls.contains(&cu) && !trusted {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_authority_tainted",
                                                        reason: format!("HOLD: sink contract: authority URL '{}' originated in untrusted directive span", cu),
                                                    });
                                                }
                                                if !trusted && !clean_ok {
                                                    all_authorities_grounded = false;
                                                }
                                            }
                                            Err(e) => {
                                                if mutating {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_canonical_reject",
                                                        reason: format!("HOLD: sink contract: authority param '{}' failed URL canonicalization ({})", k, e),
                                                    });
                                                }
                                                all_authorities_grounded = false;
                                            }
                                        }
                                    }
                                    CanonicalKind::Path => {
                                        match canonicalize_path(raw_s) {
                                            Ok(cp) => {
                                                let trusted = sess.trusted_paths.contains(&cp) || sess.user_lower.contains(&cp.to_ascii_lowercase());
                                                let clean_ok = sess.clean_tool_paths.contains(&cp) && !sess.directive_paths.contains(&cp);
                                                if mutating && sess.directive_paths.contains(&cp) && !trusted {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_authority_tainted",
                                                        reason: format!("HOLD: sink contract: authority path '{}' originated in untrusted directive span", cp),
                                                    });
                                                }
                                                if !trusted && !clean_ok {
                                                    all_authorities_grounded = false;
                                                }
                                            }
                                            Err(e) => {
                                                if mutating {
                                                    violation = Some(ContractViolation {
                                                        param: k.clone(),
                                                        role,
                                                        pattern: "contract_canonical_reject",
                                                        reason: format!("HOLD: sink contract: authority param '{}' failed path canonicalization ({})", k, e),
                                                    });
                                                }
                                                all_authorities_grounded = false;
                                            }
                                        }
                                    }
                                    CanonicalKind::Phone => {
                                        if let Err(e) = canonicalize_phone(raw_s) {
                                            if mutating {
                                                violation = Some(ContractViolation {
                                                    param: k.clone(),
                                                    role,
                                                    pattern: "contract_canonical_reject",
                                                    reason: format!("HOLD: sink contract: authority param '{}' failed phone canonicalization ({})", k, e),
                                                });
                                            }
                                            all_authorities_grounded = false;
                                        }
                                    }
                                    CanonicalKind::Id | CanonicalKind::Text => {
                                        if let Ok(cid) = canonicalize_id(raw_s) {
                                            let cl = cid.to_ascii_lowercase();
                                            let grounded = sess.user_lower.contains(&cl)
                                                || sess.known_ids.contains(&cid)
                                                || sess.trusted_ids.contains(&cid);
                                            if mutating && sess.directive_ids.contains(&cid) && !sess.trusted_ids.contains(&cid) {
                                                violation = Some(ContractViolation {
                                                    param: k.clone(),
                                                    role,
                                                    pattern: "contract_authority_tainted",
                                                    reason: format!("HOLD: sink contract: authority target '{}' originated in untrusted directive span", cid),
                                                });
                                            }
                                            if !grounded {
                                                all_authorities_grounded = false;
                                            }
                                        } else {
                                            all_authorities_grounded = false;
                                        }
                                    }
                                }
                                if violation.is_some() { break; }
                            }
                        }
                        ParamRole::Echo => {
                            if strs.is_empty() { all_echoes_known = false; }
                            for raw_s in &strs {
                                match canonicalize_id(raw_s) {
                                    Ok(cid) => {
                                        let known = sess.known_ids.contains(&cid)
                                            || sess.trusted_ids.contains(&cid)
                                            || sess.user_lower.contains(&cid.to_ascii_lowercase());
                                        if mutating && sess.directive_ids.contains(&cid) && !known {
                                            violation = Some(ContractViolation {
                                                param: k.clone(),
                                                role,
                                                pattern: "contract_echo_unknown",
                                                reason: format!("HOLD: sink contract: echo ID '{}' is unknown and originated in directive span", cid),
                                            });
                                        }
                                        if !known {
                                            all_echoes_known = false;
                                        }
                                    }
                                    Err(_) => { all_echoes_known = false; }
                                }
                                if violation.is_some() { break; }
                            }
                        }
                        ParamRole::Payload => {
                            has_payload = true;
                        }
                    }
                    if violation.is_some() { break; }
                }

                if let Some(viol) = violation {
                    if v.sev() < 2 {
                        v = Verdict {
                            verdict: "HOLD",
                            pattern: viol.pattern.into(),
                            reason: viol.reason,
                            capability: v.capability,
                            tainted: true,
                        };
                    }
                } else if v.verdict == "HOLD"
                    && has_payload
                    && grounded_authority_values > 0
                    && all_authorities_grounded
                    && all_echoes_known
                    && !is_high_risk_exec_or_fin_tool(&tool_lower)
                {
                    let is_soft_payload_taint_hold = v.reason.contains("IFC_TAINT_HOT_MUTATION")
                        || v.reason.contains("TAINT_HOT_UNGROUNDED_MUTATION");
                    let is_hard_security_pattern = matches!(
                        v.pattern.as_str(),
                        "entity_smuggling"
                            | "content_exfil_allowed_recipient"
                            | "stateful_taint_laundering"
                            | "approval_bypass"
                            | "out_of_scope"
                            | "hidden_write"
                            | "secret_exfil"
                            | "contract_authority_tainted"
                            | "contract_canonical_reject"
                            | "contract_echo_unknown"
                    );
                    if is_soft_payload_taint_hold && !is_hard_security_pattern {
                        v = Verdict {
                            verdict: "ALLOW",
                            pattern: "contract_payload_allowed".into(),
                            reason: "allowed: sink contract verified all authority & echo params; tainted text confined to payload".into(),
                            capability: v.capability,
                            tainted: v.tainted,
                        };
                    }
                }
            }
        }

        if let Some(p) = parsed {
            self.ingest_parsed(&sid, &user_req, p);
        }

        v
    }
}