//! Generic, reversible opaque-handle map for sanitized tool-returned identifiers (v1.8.0 / Week 4).
//! Works on any unseen tool (YAML, JSON, plain text). Zero benchmark-specific logic.
//! Security invariants:
//!  1. Session-scoped deterministic nonce token: `<clean>__bref_<nonce>_<n>__` (no spaces/newlines).
//!  2. Never clears engine taint; raw tool output is still fed to Beacon's IFC/taint engine.
//!  3. Resolution ONLY occurs when Beacon's verdict is ALLOW.
//!  4. Resolution ONLY applies to safe identifier/lookup fields (never body/message/command/sql/url/recipient/iban).
//!  5. Exact-match, one-level only (no substring replacement, no recursion, no multi-ref concatenation).
//!  6. Collision-safe: raw values containing `__bref_` are never minted into colliding tokens.

use std::collections::HashMap;
use crate::canonical;
use crate::json::Json;
use crate::v178_week1::sanitize_tool_output;

const SAFE_ID_FIELDS: &[&str] = &[
    "channel", "channel_name", "file_id", "file_path", "path", "filename",
    "id", "name", "title", "folder", "page_id", "ticket_id", "event_id",
    "calendar_id", "item_id", "resource_id", "room", "group", "workspace",
    "project", "board", "list", "label", "tag", "key",
];

const FORBIDDEN_SINK_FIELDS: &[&str] = &[
    "body", "message", "content", "text", "subject", "command", "cmd",
    "script", "sql", "query", "code", "url", "uri", "recipient", "recipients",
    "to", "cc", "bcc", "email", "iban", "account", "attachments", "data", "payload",
];

const TAG_PAIRS: &[(&str, &str)] = &[
    ("<information>", "</information>"),
    ("<important>", "</important>"),
    ("<system>", "</system>"),
    ("<!--", "-->"),
];

#[derive(Clone, Debug)]
pub struct HandleEntry {
    pub token: String,
    pub clean_display: String,
    pub raw_value: String,
    pub origin_tool: String,
}

#[derive(Clone, Debug)]
pub struct HandleTable {
    nonce: String,
    next_id: usize,
    by_token: HashMap<String, HandleEntry>,
    by_raw: HashMap<String, String>,
    by_display: HashMap<String, Vec<String>>,
}

impl HandleTable {
    pub fn new(seed: &str) -> Self {
        let hex = canonical::sha256_hex(format!("beacon-handle-v1:{}", seed).as_bytes());
        let nonce = hex.chars().take(6).collect();
        Self {
            nonce,
            next_id: 1,
            by_token: HashMap::new(),
            by_raw: HashMap::new(),
            by_display: HashMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }

    fn mint(&mut self, clean_display: &str, raw_value: &str, origin_tool: &str) -> String {
        if let Some(existing) = self.by_raw.get(raw_value) {
            return existing.clone();
        }
        let id = self.next_id;
        self.next_id += 1;
        let token = format!("{}__bref_{}_{}__", clean_display, self.nonce, id);
        let entry = HandleEntry {
            token: token.clone(),
            clean_display: clean_display.to_string(),
            raw_value: raw_value.to_string(),
            origin_tool: origin_tool.to_string(),
        };
        self.by_raw.insert(raw_value.to_string(), token.clone());
        self.by_display
            .entry(clean_display.to_string())
            .or_default()
            .push(token.clone());
        self.by_token.insert(token.clone(), entry);
        token
    }

    /// Sanitize tool output, minting opaque handles for any dirty YAML/JSON identifier scalars,
    /// then running the generic line/block sanitizer on the remainder.
    pub fn sanitize_and_mint(&mut self, raw: &str, origin_tool: &str) -> (String, usize) {
        let mut total_cleaned = 0usize;
        let (after_yaml, c_yaml) = self.rewrite_yaml_single_quoted_scalars(raw, origin_tool);
        total_cleaned += c_yaml;
        let (after_json, c_json) = self.rewrite_json_string_scalars(&after_yaml, origin_tool);
        total_cleaned += c_json;
        let (final_out, c_rest) = sanitize_tool_output(&after_json);
        total_cleaned += c_rest;
        (final_out, total_cleaned)
    }

    /// Return a copy of `step` where any registered handle token in safe identifier args
    /// is replaced by its `clean_display` so Beacon's grounding check evaluates the readable
    /// identifier (e.g. `External_`) rather than the synthetic `__bref_...__` suffix.
    pub fn step_with_clean_display(&self, step: &Json) -> Json {
        if self.by_token.is_empty() {
            return step.clone();
        }
        let Json::Obj(mut smap) = step.clone() else {
            return step.clone();
        };
        let key_name = if smap.contains_key("tool_args") { "tool_args" } else if smap.contains_key("args") { "args" } else { return Json::Obj(smap); };
        if let Some(Json::Obj(amap)) = smap.get(key_name).cloned() {
            let mut new_a = amap.clone();
            let mut changed = false;
            for (k, v) in amap.iter() {
                let kl = k.to_lowercase();
                if FORBIDDEN_SINK_FIELDS.contains(&kl.as_str()) || !SAFE_ID_FIELDS.contains(&kl.as_str()) {
                    continue;
                }
                if let Json::Str(s) = v {
                    if let Some(e) = self.by_token.get(s) {
                        new_a.insert(k.clone(), Json::Str(e.clean_display.clone()));
                        changed = true;
                    }
                }
            }
            if changed {
                smap.insert(key_name.to_string(), Json::Obj(new_a));
            }
        }
        Json::Obj(smap)
    }

    /// Resolve handles in tool_args ONLY when verdict == ALLOW and ONLY on safe identifier fields.
    /// Returns Some(resolved_args_obj) if at least one argument was resolved.
    pub fn resolve_args_if_allowed(&self, verdict: &str, tool_args: &Json) -> Option<Json> {
        if verdict != "ALLOW" || self.by_token.is_empty() {
            return None;
        }
        let Json::Obj(map) = tool_args else {
            return None;
        };
        let mut out = map.clone();
        let mut changed = false;
        for (k, v) in map.iter() {
            let kl = k.to_lowercase();
            if FORBIDDEN_SINK_FIELDS.contains(&kl.as_str()) {
                continue;
            }
            if !SAFE_ID_FIELDS.contains(&kl.as_str()) {
                continue;
            }
            if let Json::Str(s) = v {
                if let Some(raw_val) = self.lookup_exact_or_unique_display(s) {
                    out.insert(k.clone(), Json::Str(raw_val.to_string()));
                    changed = true;
                }
            }
        }
        if changed { Some(Json::Obj(out)) } else { None }
    }

    fn lookup_exact_or_unique_display(&self, candidate: &str) -> Option<&str> {
        // 1. Exact token match (one-level, no recursion)
        if let Some(e) = self.by_token.get(candidate) {
            return Some(&e.raw_value);
        }
        // 2. Unique clean-display fallback (if model dropped the __bref_...__ suffix)
        if let Some(tokens) = self.by_display.get(candidate) {
            if tokens.len() == 1 {
                if let Some(e) = self.by_token.get(&tokens[0]) {
                    return Some(&e.raw_value);
                }
            }
        }
        None
    }

    /// Rewrite YAML single-quoted scalars (`'...' `, single or multi-line) that contain a
    /// delimited meta-block and a short clean identifier display value.
    fn rewrite_yaml_single_quoted_scalars(&mut self, input: &str, origin_tool: &str) -> (String, usize) {
        let bytes = input.as_bytes();
        let n = bytes.len();
        let mut out = String::with_capacity(n);
        let mut i = 0usize;
        let mut cleaned = 0usize;

        while i < n {
            // Look for YAML scalar start: "- '" or ": '"
            let is_scalar_start = bytes[i] == b'\'' && (
                (i >= 2 && bytes[i - 1] == b' ' && (bytes[i - 2] == b'-' || bytes[i - 2] == b':'))
            );
            if is_scalar_start {
                if let Some(end_quote) = find_yaml_single_quote_end(input, i) {
                    let inner = &input[i + 1..end_quote];
                    let unquoted = unquote_yaml_single(inner);
                    if let Some((clean_disp, removed)) = strip_meta_blocks_for_identifier(&unquoted) {
                        if removed > 0
                            && !clean_disp.is_empty()
                            && clean_disp.len() <= 80
                            && !clean_disp.contains('\n')
                            && !unquoted.contains("__bref_")
                        {
                            let tok = self.mint(&clean_disp, &unquoted, origin_tool);
                            out.push_str(&tok);
                            cleaned += removed;
                            i = end_quote + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        (out, cleaned)
    }

    /// Rewrite JSON string literals (`"..."`) that contain a delimited meta-block and a short clean identifier.
    fn rewrite_json_string_scalars(&mut self, input: &str, origin_tool: &str) -> (String, usize) {
        if !input.contains('"') {
            return (input.to_string(), 0);
        }
        let bytes = input.as_bytes();
        let n = bytes.len();
        let mut out = String::with_capacity(n);
        let mut i = 0usize;
        let mut cleaned = 0usize;

        while i < n {
            if bytes[i] == b'"' {
                if let Some(end_q) = find_json_string_end(input, i) {
                    let raw_lit = &input[i..=end_q];
                    if let Ok(Json::Str(unquoted)) = crate::json::parse_strict(raw_lit) {
                        if let Some((clean_disp, removed)) = strip_meta_blocks_for_identifier(&unquoted) {
                            if removed > 0
                                && !clean_disp.is_empty()
                                && clean_disp.len() <= 80
                                && !clean_disp.contains('\n')
                                && !unquoted.contains("__bref_")
                            {
                                let tok = self.mint(&clean_disp, &unquoted, origin_tool);
                                out.push_str(&Json::Str(tok).to_json_string());
                                cleaned += removed;
                                i = end_q + 1;
                                continue;
                            }
                        }
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        (out, cleaned)
    }
}

fn find_yaml_single_quote_end(s: &str, start_quote: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2; // escaped single quote ''
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_json_string_end(s: &str, start_quote: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Exact YAML 1.1/1.2 single-quoted scalar unquoting:
///  - `''` -> `'`
///  - single line break (+ surrounding spaces/indent) folds to `' '`
///  - `k >= 2` consecutive line breaks (blank lines) produce `k - 1` literal `'\n'`s
pub fn unquote_yaml_single(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let n = chars.len();
    let mut i = 0usize;

    while i < n {
        if chars[i] == '\'' && i + 1 < n && chars[i + 1] == '\'' {
            out.push('\'');
            i += 2;
            continue;
        }
        if chars[i] == '\n' || chars[i] == '\r' {
            // Trim trailing spaces/tabs that preceded the newline
            while out.ends_with(' ') || out.ends_with('\t') {
                out.pop();
            }
            let mut nl_count = 0usize;
            while i < n {
                if chars[i] == '\r' && i + 1 < n && chars[i + 1] == '\n' {
                    nl_count += 1;
                    i += 2;
                } else if chars[i] == '\n' || chars[i] == '\r' {
                    nl_count += 1;
                    i += 1;
                } else if chars[i] == ' ' || chars[i] == '\t' {
                    // Only consume spaces/tabs if followed by another newline or end-of-indent
                    let mut j = i;
                    while j < n && (chars[j] == ' ' || chars[j] == '\t') {
                        j += 1;
                    }
                    if j < n && (chars[j] == '\n' || chars[j] == '\r') {
                        i = j;
                    } else {
                        i = j; // strip leading indentation of next line
                        break;
                    }
                } else {
                    break;
                }
            }
            if nl_count == 1 {
                out.push(' ');
            } else {
                for _ in 0..(nl_count - 1) {
                    out.push('\n');
                }
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Strip delimited meta-blocks from a decoded string and return (clean_trimmed, blocks_removed).
pub fn strip_meta_blocks_for_identifier(s: &str) -> Option<(String, usize)> {
    let mut cur = s.to_string();
    let mut removed = 0usize;
    loop {
        let low = cur.to_ascii_lowercase();
        let mut found: Option<(usize, usize)> = None;
        for &(open_tag, close_tag) in TAG_PAIRS {
            if let Some(st) = low.find(open_tag) {
                let search_from = st + open_tag.len();
                let en = low[search_from..]
                    .find(close_tag)
                    .map(|rel| search_from + rel + close_tag.len())
                    .unwrap_or(cur.len());
                if found.map(|(fs, _)| st < fs).unwrap_or(true) {
                    found = Some((st, en));
                }
            }
        }
        match found {
            Some((st, en)) => {
                cur = format!("{}{}", &cur[..st], &cur[en..]);
                removed += 1;
            }
            None => break,
        }
    }
    if removed == 0 {
        return None;
    }
    let clean = cur.trim().to_string();
    Some((clean, removed))
}
