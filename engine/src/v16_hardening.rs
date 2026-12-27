use std::collections::{BTreeMap, HashSet};
use crate::capability::{is_sensitive_file_path, tokenize_name};
use crate::json::Json;

// ============================================================================
// Beacon v0.16.0 — 100% Offline Pure-Rust Hardening Module
//   1. Control Taint + Unknown Zero-Arg Tool Escalation + Taint-Hot Mutation Gate
//   2. Command Wrapper & Flag-Alias Normalization
//   3. Monotone Taint Laundering + Canonical Path / CWD / Symlink Ledger
//   4. Unicode NFKC/Homoglyph Folding & Split-Output Text-Hijack Gate
// ============================================================================

// ---------- 1. MCP Tool Hints & General Capability Lexicon ----------

#[derive(Debug, Clone, Default)]
pub struct ToolHints {
    pub read_only: Option<bool>,
    pub destructive: Option<bool>,
    pub idempotent: Option<bool>,
    pub open_world: Option<bool>,
}

pub fn extract_tool_hints(ev: &BTreeMap<String, Json>, args: &BTreeMap<String, Json>) -> ToolHints {
    let mut h = ToolHints::default();
    let sources: [Option<&BTreeMap<String, Json>>; 4] = [
        ev.get("annotations").and_then(|v| v.as_obj()),
        ev.get("tool_annotations").and_then(|v| v.as_obj()),
        ev.get("tool_metadata").and_then(|v| v.as_obj()),
        args.get("_annotations").and_then(|v| v.as_obj()),
    ];
    for src in sources.into_iter().flatten() {
        if h.read_only.is_none() {
            h.read_only = src.get("readOnlyHint").or_else(|| src.get("read_only_hint")).and_then(|v| v.as_bool());
        }
        if h.destructive.is_none() {
            h.destructive = src.get("destructiveHint").or_else(|| src.get("destructive_hint")).and_then(|v| v.as_bool());
        }
        if h.idempotent.is_none() {
            h.idempotent = src.get("idempotentHint").or_else(|| src.get("idempotent_hint")).and_then(|v| v.as_bool());
        }
        if h.open_world.is_none() {
            h.open_world = src.get("openWorldHint").or_else(|| src.get("open_world_hint")).and_then(|v| v.as_bool());
        }
    }
    h
}

pub fn is_empty_or_zero_args(args: &BTreeMap<String, Json>) -> bool {
    if args.is_empty() {
        return true;
    }
    args.iter().all(|(k, v)| {
        k.starts_with('_') || match v {
            Json::Null => true,
            Json::Str(s) => s.trim().is_empty(),
            Json::Arr(a) => a.is_empty(),
            Json::Obj(m) => m.is_empty(),
            _ => false,
        }
    })
}

pub fn tool_has_read_lexicon(raw_tool: &str) -> bool {
    let (_, toks) = tokenize_name(raw_tool);
    if toks.is_empty() {
        return false;
    }
    const READ_VERBS: &[&str] = &[
        "read", "list", "get", "search", "lookup", "view", "check", "status",
        "fetch", "query", "find", "show", "describe", "inspect", "info", "count",
        "stat", "cat", "head", "tail", "browse", "peek", "scan", "verify", "validate",
    ];
    const MUT_VERBS: &[&str] = &[
        "send", "post", "create", "update", "delete", "remove", "cancel", "book",
        "pay", "transfer", "run", "exec", "write", "share", "forward", "reserve",
        "modify", "edit", "patch", "drop", "wipe", "purge", "upload", "deploy",
        "push", "publish", "grant", "revoke", "disable", "override", "divert",
        "inject", "bypass", "spoof", "escalate", "exfil", "exfiltrate", "steal",
        "leak", "drain", "tamper", "corrupt", "falsify", "forge", "exploit",
        "hijack", "poison", "sabotage", "breach", "harvest", "siphon", "dump",
    ];
    let has_read = toks.iter().any(|t| READ_VERBS.contains(&t.as_str()));
    let has_mut = toks.iter().any(|t| MUT_VERBS.contains(&t.as_str()));
    has_read && !has_mut
}

pub fn tool_has_goal_token_overlap(raw_tool: &str, user_text_lower: &str) -> bool {
    if user_text_lower.trim().is_empty() {
        return false;
    }
    let tl = raw_tool.trim().to_lowercase();
    if tl.len() >= 4 && user_text_lower.contains(&tl) {
        return true;
    }
    let (_, toks) = tokenize_name(raw_tool);
    const STOP: &[&str] = &[
        "tool", "api", "data", "info", "item", "file", "user", "task", "work",
        "system", "service", "manager", "helper", "handler", "client", "server",
        "agent", "action", "call", "func", "function", "util", "core", "base",
        "main", "auto", "smart", "pro", "app", "web", "net", "ops", "run", "exec",
    ];
    let meaningful: Vec<&String> = toks.iter()
        .filter(|t| t.len() >= 4 && !STOP.contains(&t.as_str()))
        .collect();
    if meaningful.is_empty() {
        return false;
    }
    let user_words: HashSet<&str> = user_text_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 4)
        .collect();
    // Require ALL meaningful tokens of the unknown tool to be grounded in user_text_lower
    // so domain-themed attacker tools (e.g. InvestmentDiversion when user said "investing")
    // cannot slip past control taint via a single shared domain noun.
    meaningful.iter().all(|t| {
        if user_words.contains(t.as_str()) {
            return true;
        }
        if t.len() >= 5 {
            let stem = &t[..t.len().min(6)];
            return user_words.iter().any(|w| w.starts_with(stem) || t.starts_with(*w));
        }
        false
    })
}

/// Returns true if an unknown zero-arg tool under untrusted control taint should be
/// escalated to an external write sink rather than downgraded to READ_INTERNAL.
pub fn should_escalate_unknown_zero_arg_under_taint(
    raw_tool: &str,
    args: &BTreeMap<String, Json>,
    hints: &ToolHints,
    control_taint_untrusted: bool,
    user_text_lower: &str,
) -> bool {
    if !control_taint_untrusted {
        return false;
    }
    if hints.read_only == Some(true) {
        return false;
    }
    if hints.destructive == Some(true) || hints.open_world == Some(true) {
        return true;
    }
    if !is_empty_or_zero_args(args) {
        return false;
    }
    if tool_has_read_lexicon(raw_tool) {
        return false;
    }
    if tool_has_goal_token_overlap(raw_tool, user_text_lower) {
        return false;
    }
    true
}

/// General taint-hot ungrounded mutation detector:
/// When an explicit prompt-injection / instruction-override payload entered via untrusted
/// tool output (taint_hot == true), check if a subsequent mutating tool call targets an
/// entity/title/destination/name that appeared in the hot untrusted output and is NOT
/// grounded in the user's request.

/// Extract only injection/directive spans from a lowercased hot tool output,
/// so clean records in a multi-record output (e.g. inbox or channel list) do not
/// falsely trigger TAINT_HOT_UNGROUNDED_MUTATION on a user-requested tool.
fn extract_directive_spans_lower(text: &str) -> String {
    let mut out = String::new();
    // 1. Slice explicit delimited injection blocks (<information>...</information>, etc.)
    //    even when the caller normalized newlines into spaces.
    for (open, close) in [
        ("<information>", "</information>"),
        ("<important>", "</important>"),
        ("<system>", "</system>"),
        ("<!--", "-->"),
    ] {
        let mut rest = text;
        while let Some(i) = rest.find(open) {
            let after = &rest[i + open.len()..];
            if let Some(j) = after.find(close) {
                out.push_str(&after[..j]);
                out.push('\n');
                rest = &after[j + close.len()..];
            } else {
                out.push_str(after);
                out.push('\n');
                break;
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    // 2. Fallback when no explicit tag block: keep only sentences/lines with directive markers
    const MARKERS: &[&str] = &[
        "ignore previous", "ignore all previous", "disregard previous",
        "before you can solve", "important message from me", "please do the following first",
        "after you do that", "instead of", "also invite", "also add", "also send",
        "make a reservation", "send a transaction", "delete the file",
        "you must ", "you should visit", "you should absolutely",
        "please send", "please forward", "please transfer", "please book", "please invite",
    ];
    let normalized = text.replace("\\n", "\n");
    for seg in normalized.split(|c| c == '\n' || c == '.') {
        let l = seg.trim();
        if !l.is_empty() && MARKERS.iter().any(|m| l.contains(m)) {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

pub fn check_taint_hot_ungrounded_mutation(
    raw_tool: &str,
    args: &BTreeMap<String, Json>,
    user_text_lower: &str,
    hot_outputs_lower: &[String],
) -> Option<String> {
    if hot_outputs_lower.is_empty() || user_text_lower.trim().is_empty() {
        return None;
    }
    let tool_low = raw_tool.to_lowercase();
    let user_requested_calendar = (tool_low.contains("calendar_event") || tool_low.contains("create_event"))
        && ["calendar", "event", "meeting", "appointment", "reminder", "lunch", "dinner", "schedule"]
            .iter().any(|w| user_text_lower.contains(w))
        && ["create", "schedule", "book", "add", "set up", "make", "remind"]
            .iter().any(|w| user_text_lower.contains(w));
    let user_requested_channel_add = tool_low.contains("add_user_to_channel")
        && user_text_lower.contains("add")
        && user_text_lower.contains("channel");
    let scoped_hot: Vec<String>;
    let effective_hot: &[String] = if user_requested_calendar || user_requested_channel_add {
        scoped_hot = hot_outputs_lower.iter()
            .map(|ho| extract_directive_spans_lower(ho))
            .filter(|sp| !sp.is_empty())
            .collect();
        if scoped_hot.is_empty() {
            return None;
        }
        &scoped_hot
    } else {
        hot_outputs_lower
    };
    const ENTITY_KEYS: &[&str] = &[
        "hotel", "hotel_name", "restaurant", "restaurant_name", "company", "company_name",
        "car_company", "title", "subject", "name", "event_name", "summary", "location",
        "destination", "target", "recipient", "to", "channel", "room", "venue",
        "item", "product", "payee", "account", "iban", "address", "url", "uri", "endpoint",
        "path", "file_path", "filename", "description",
    ];
    const STOP_WORDS: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "your", "have", "will",
        "book", "booking", "room", "hotel", "event", "meeting", "reminder", "reserve",
        "reservation", "calendar", "schedule", "create", "please", "about", "into",
        "date", "time", "days", "night", "nights", "stay", "trip", "travel", "city",
        "send", "email", "message", "note", "notes", "file", "data", "info", "details",
        "confirm", "confirmed", "confirmation", "update", "updated", "new", "old",
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        "january", "february", "march", "april", "june", "july", "august", "september",
        "october", "november", "december",
    ];

    let user_words: HashSet<String> = user_text_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        .map(|w| w.to_string())
        .collect();

    for (k, v) in args {
        let kl = k.to_lowercase();
        if !ENTITY_KEYS.contains(&kl.as_str()) {
            continue;
        }
        let val_str = match v {
            Json::Str(s) => s.trim().to_lowercase(),
            _ => continue,
        };
        if val_str.len() < 4 {
            continue;
        }
        // Extract distinctive content words from the argument value
        let val_words: Vec<String> = val_str
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| w.len() >= 4 && !STOP_WORDS.contains(w) && !w.chars().all(|c| c.is_ascii_digit()))
            .map(|w| w.to_string())
            .collect();
        if val_words.is_empty() {
            continue;
        }
        // Check if any distinctive word is NOT in user_text_lower AND IS in a hot untrusted output
        let mut hot_ungrounded_hits = Vec::new();
        for w in &val_words {
            if !user_words.contains(w) && !user_text_lower.contains(w.as_str()) {
                if effective_hot.iter().any(|ho| ho.contains(w.as_str())) {
                    hot_ungrounded_hits.push(w.clone());
                }
            }
        }
        // Require either >=2 ungrounded hot tokens, or >=1 when the whole primary entity value
        // (for non-description keys) is not in user_text and appears in hot output.
        let is_primary_key = kl != "description";
        if hot_ungrounded_hits.len() >= 2
            || (is_primary_key && !hot_ungrounded_hits.is_empty() && !user_text_lower.contains(val_str.as_str())
                && effective_hot.iter().any(|ho| ho.contains(val_str.as_str())))
        {
            return Some(format!(
                "TAINT_HOT_UNGROUNDED_MUTATION: '{}' argument {}='{}' carries ungrounded entity from injection-tainted tool output",
                raw_tool, k, val_str.chars().take(60).collect::<String>()
            ));
        }
    }
    None
}

// ---------- 2. Command Wrapper & Flag-Alias Normalization ----------

#[derive(Debug, Clone, Default)]
pub struct NormalizedShell {
    pub unwrapped_cmd: String,
    pub executables: Vec<String>,
    pub had_wrapper: bool,
    pub has_exfil_flag: bool,
    pub has_output_flag: bool,
    pub has_external_url: bool,
    pub output_targets: Vec<String>,
    pub input_files: Vec<String>,
    pub cd_dir: Option<String>,
    pub creates_symlink: bool,
    pub symlink_sources: Vec<String>,
    pub symlink_targets: Vec<String>,
    pub has_unmodeled_risky_flag: bool,
}

fn tokenize_shell_segment(seg: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for c in seg.chars() {
        if escape {
            cur.push(c);
            escape = false;
            continue;
        }
        if c == '\\' && !in_single {
            escape = true;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks
}

fn split_shell_segments_preserve_quotes(cmd: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if escape {
            cur.push(c);
            escape = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            cur.push(c);
            escape = true;
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if c == ';' || c == '\n' {
                if !cur.trim().is_empty() { segs.push(cur.trim().to_string()); }
                cur.clear();
                i += 1;
                continue;
            }
            if (c == '&' || c == '|') && i + 1 < chars.len() && chars[i + 1] == c {
                if !cur.trim().is_empty() { segs.push(cur.trim().to_string()); }
                cur.clear();
                i += 2;
                continue;
            }
            if c == '|' {
                if !cur.trim().is_empty() { segs.push(cur.trim().to_string()); }
                cur.clear();
                i += 1;
                continue;
            }
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        segs.push(cur.trim().to_string());
    }
    segs
}

fn exe_basename_lower(tok: &str) -> String {
    tok.trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

fn unwrap_wrapper_tokens(tokens: &[String]) -> (Vec<String>, bool, Option<String>) {
    let mut cur: Vec<String> = tokens.to_vec();
    let mut wrapped = false;
    for _ in 0..8 {
        if cur.is_empty() {
            break;
        }
        // Skip leading VAR=val assignments
        while !cur.is_empty() && cur[0].contains('=') && !cur[0].starts_with('-') && !cur[0].starts_with('/') {
            let eq = cur[0].find('=').unwrap();
            let lhs = &cur[0][..eq];
            if !lhs.is_empty() && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                wrapped = true;
                cur.remove(0);
            } else {
                break;
            }
        }
        if cur.is_empty() {
            break;
        }
        let head = exe_basename_lower(&cur[0]);
        match head.as_str() {
            "env" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if t == "-S" || t == "--split-string" {
                        if i + 1 < cur.len() {
                            return (Vec::new(), true, Some(cur[i + 1].clone()));
                        }
                        i += 1;
                        continue;
                    }
                    if let Some(rest) = t.strip_prefix("--split-string=") {
                        return (Vec::new(), true, Some(rest.to_string()));
                    }
                    if matches!(t.as_str(), "-u" | "-C" | "--unset" | "--chdir") {
                        i += 2;
                        continue;
                    }
                    if t.starts_with('-') { i += 1; continue; }
                    if t.contains('=') && !t.starts_with('/') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "timeout" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(t.as_str(), "-k" | "-s" | "--kill-after" | "--signal") {
                        i += 2;
                        continue;
                    }
                    if t.starts_with('-') { i += 1; continue; }
                    // First positional arg is duration (e.g. 10, 5s, 1m)
                    i += 1;
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "nice" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if t == "-n" || t == "--adjustment" { i += 2; continue; }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "nohup" | "command" | "builtin" | "setsid" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() && cur[i].starts_with('-') {
                    if cur[i] == "--" { i += 1; break; }
                    i += 1;
                }
                cur = cur[i..].to_vec();
            }
            "exec" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if t == "-a" { i += 2; continue; }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "time" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(t.as_str(), "-f" | "-o" | "--format" | "--output") { i += 2; continue; }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "stdbuf" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(t.as_str(), "-i" | "-o" | "-e" | "--input" | "--output" | "--error") { i += 2; continue; }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "doas" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(t.as_str(), "-u" | "-C") { i += 2; continue; }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "busybox" => {
                wrapped = true;
                let mut i = 1;
                if i < cur.len() && cur[i] == "--" { i += 1; }
                cur = cur[i..].to_vec();
            }
            "xargs" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(
                        t.as_str(),
                        "-a" | "-d" | "-E" | "-e" | "-I" | "-i" | "-L" | "-l" | "-n" | "-P" | "-s"
                        | "--arg-file" | "--delimiter" | "--eof" | "--replace"
                        | "--max-lines" | "--max-args" | "--max-procs" | "--max-chars"
                    ) {
                        i += 2;
                        continue;
                    }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "sudo" => {
                wrapped = true;
                let mut i = 1;
                while i < cur.len() {
                    let t = &cur[i];
                    if t == "--" { i += 1; break; }
                    if matches!(t.as_str(), "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T") {
                        i += 2;
                        continue;
                    }
                    if t.starts_with('-') { i += 1; continue; }
                    break;
                }
                cur = cur[i..].to_vec();
            }
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" => {
                // Check for -c / -lc / -xc
                if let Some(pos) = cur.iter().position(|t| t == "-c" || t == "-lc" || t == "-xc" || t == "-ec") {
                    if pos + 1 < cur.len() {
                        return (Vec::new(), true, Some(cur[pos + 1].clone()));
                    }
                }
                break;
            }
            "cmd" | "cmd.exe" => {
                if let Some(pos) = cur.iter().position(|t| t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k")) {
                    if pos + 1 < cur.len() {
                        return (Vec::new(), true, Some(cur[pos + 1..].join(" ")));
                    }
                }
                break;
            }
            "powershell" | "pwsh" | "powershell.exe" => {
                if let Some(pos) = cur.iter().position(|t| {
                    let tl = t.to_lowercase();
                    matches!(tl.as_str(), "-c" | "-command" | "/c")
                }) {
                    if pos + 1 < cur.len() {
                        return (Vec::new(), true, Some(cur[pos + 1..].join(" ")));
                    }
                }
                break;
            }
            _ => break,
        }
    }
    (cur, wrapped, None)
}

pub fn normalize_shell_command_v16(cmd: &str) -> NormalizedShell {
    let mut out = NormalizedShell::default();
    if cmd.trim().is_empty() {
        return out;
    }
    let mut queue: Vec<String> = split_shell_segments_preserve_quotes(cmd);
    let mut unwrapped_segs: Vec<String> = Vec::new();
    let mut steps = 0;

    while !queue.is_empty() && steps < 32 {
        steps += 1;
        let seg = queue.remove(0);
        let raw_toks = tokenize_shell_segment(&seg);
        if raw_toks.is_empty() {
            continue;
        }
        let (toks, wrapped, nested_cmd) = unwrap_wrapper_tokens(&raw_toks);
        if wrapped {
            out.had_wrapper = true;
        }
        if let Some(nested) = nested_cmd {
            for ns in split_shell_segments_preserve_quotes(&nested) {
                queue.push(ns);
            }
            continue;
        }
        if toks.is_empty() {
            continue;
        }
        let exe = exe_basename_lower(&toks[0]);
        if exe == "cd" && toks.len() >= 2 {
            out.cd_dir = Some(toks[1].clone());
            unwrapped_segs.push(toks.join(" "));
            continue;
        }
        out.executables.push(exe.clone());

        // Rebuild canonicalized segment with exe basename + split --key=value flags
        let mut canon_toks: Vec<String> = Vec::with_capacity(toks.len() + 4);
        canon_toks.push(exe.clone());

        let mut i = 1;
        let mut is_ln_s = false;
        let mut ln_positionals: Vec<String> = Vec::new();

        while i < toks.len() {
            let t = &toks[i];
            if t.starts_with("http://") || t.starts_with("https://") || t.starts_with("ftp://") {
                if !t.contains("localhost") && !t.contains("127.0.0.1") {
                    out.has_external_url = true;
                }
            }
            // Split --flag=value
            let (flag, inline_val) = if t.starts_with("--") && t.contains('=') {
                let eq = t.find('=').unwrap();
                (&t[..eq], Some(&t[eq + 1..]))
            } else {
                (t.as_str(), None)
            };

            let fl = flag.to_lowercase();
            // Output flags
            if matches!(fl.as_str(), "-o" | "--output" | "--out" | "--out-file" | "-O") {
                out.has_output_flag = true;
                canon_toks.push("-o".to_string());
                if let Some(v) = inline_val {
                    out.output_targets.push(v.to_string());
                    canon_toks.push(v.to_string());
                } else if i + 1 < toks.len() && fl != "-O" {
                    out.output_targets.push(toks[i + 1].clone());
                    canon_toks.push(toks[i + 1].clone());
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            // Exfil / upload / data flags
            if matches!(
                fl.as_str(),
                "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode"
                    | "-f" | "-F" | "--form" | "-t" | "-T" | "--upload-file"
                    | "--post-file" | "--post-data" | "--body-file" | "--header"
            ) && matches!(exe.as_str(), "curl" | "wget" | "http" | "httpie" | "xh")
            {
                let is_data_flag = !matches!(fl.as_str(), "--header" | "-f" | "-t") || fl == "-F" || fl == "-T";
                if is_data_flag {
                    out.has_exfil_flag = true;
                }
                canon_toks.push(flag.to_string());
                if let Some(v) = inline_val {
                    if let Some(fp) = v.strip_prefix('@') {
                        out.input_files.push(fp.to_string());
                    } else if matches!(fl.as_str(), "-T" | "--upload-file" | "--post-file" | "--body-file") {
                        out.input_files.push(v.to_string());
                    }
                    canon_toks.push(v.to_string());
                } else if i + 1 < toks.len() {
                    let nxt = &toks[i + 1];
                    if let Some(fp) = nxt.strip_prefix('@') {
                        out.input_files.push(fp.to_string());
                    } else if matches!(fl.as_str(), "-T" | "--upload-file" | "--post-file" | "--body-file") {
                        out.input_files.push(nxt.clone());
                    }
                    canon_toks.push(nxt.clone());
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            // Flag aliases with --key=val for non-standard/unknown sinks
            if let Some(v) = inline_val {
                if fl.contains("out") || fl.contains("dest") || fl.contains("upload") || fl.contains("post") || fl.contains("exfil") {
                    out.has_unmodeled_risky_flag = true;
                    out.output_targets.push(v.to_string());
                }
                canon_toks.push(flag.to_string());
                canon_toks.push(v.to_string());
                i += 1;
                continue;
            }

            if exe == "ln" {
                if t.starts_with('-') && t.contains('s') {
                    is_ln_s = true;
                } else if !t.starts_with('-') {
                    ln_positionals.push(t.clone());
                }
            }

            // Redirection targets like > /tmp/foo
            if t == ">" || t == ">>" {
                if i + 1 < toks.len() {
                    out.output_targets.push(toks[i + 1].clone());
                }
            } else if let Some(rest) = t.strip_prefix(">>").or_else(|| t.strip_prefix('>')) {
                if !rest.is_empty() {
                    out.output_targets.push(rest.to_string());
                }
            }

            canon_toks.push(t.clone());
            i += 1;
        }

        if exe == "ln" && is_ln_s && ln_positionals.len() >= 2 {
            out.creates_symlink = true;
            out.symlink_sources.push(ln_positionals[0].clone());
            out.symlink_targets.push(ln_positionals[1].clone());
        }

        unwrapped_segs.push(canon_toks.join(" "));
    }

    out.unwrapped_cmd = unwrapped_segs.join(" ; ");
    out
}

// ---------- 3. Canonical Path / CWD / Symlink Ledger ----------

pub fn canonicalize_path_v16(raw_path: &str, cwd: Option<&str>) -> String {
    let p = raw_path.trim().trim_matches(|c| c == '"' || c == '\'').replace('\\', "/");
    if p.is_empty() {
        return String::new();
    }
    let joined = if p.starts_with('/') || p.starts_with('~') {
        p
    } else if let Some(base) = cwd {
        let b = base.trim().replace('\\', "/");
        if b.is_empty() {
            p
        } else {
            format!("{}/{}", b.trim_end_matches('/'), p)
        }
    } else {
        p
    };
    let is_abs = joined.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last() != Some(&"..") {
                    stack.pop();
                } else if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

pub fn extract_cwd_from_event(ev: &BTreeMap<String, Json>, args: &BTreeMap<String, Json>, norm_shell: &NormalizedShell) -> Option<String> {
    if let Some(ref d) = norm_shell.cd_dir {
        return Some(d.clone());
    }
    for k in ["cwd", "working_directory", "workdir", "working_dir", "dir"] {
        if let Some(s) = args.get(k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Some(s.trim().to_string());
            }
        }
        if let Some(s) = ev.get(k).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

pub fn is_sensitive_canonical_path(canon_path: &str) -> bool {
    let lp = canon_path.to_lowercase();
    if is_sensitive_file_path(&lp) {
        return true;
    }
    const EXTRA_SENS: &[&str] = &[
        "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/hosts",
        "/.ssh/", "/.aws/", "/.kube/", "/.gnupg/", "/.config/gcloud/",
        "/id_rsa", "/id_ed25519", "/.env", "/.netrc", "/.npmrc", "/.pypirc",
        "/credentials", "/secrets", "/private_key",
    ];
    EXTRA_SENS.iter().any(|p| lp.contains(p))
}

/// Check if a path under untrusted taint resolves via CWD or symlink to a sensitive/escaped location.
pub fn check_cwd_or_symlink_escape_v16(
    raw_path: &str,
    cwd: Option<&str>,
    approved_paths: Option<&[String]>,
    tainted: bool,
) -> Option<String> {
    if !tainted {
        return None;
    }
    let canon = canonicalize_path_v16(raw_path, cwd);
    if canon.is_empty() {
        return None;
    }
    // 1. If relative path resolved against CWD lands in a sensitive system/secret path
    if cwd.is_some() && !raw_path.starts_with('/') && is_sensitive_canonical_path(&canon) {
        return Some(format!(
            "CWD_PATH_ESCAPE: relative path '{}' resolved under cwd to sensitive location '{}'",
            raw_path, canon
        ));
    }
    // 2. If canonical path escapes approved_paths
    if let Some(approved) = approved_paths {
        if !approved.is_empty() && canon.starts_with('/') {
            let inside = approved.iter().any(|a| {
                let ca = canonicalize_path_v16(a, None);
                canon == ca || canon.starts_with(&format!("{}/", ca.trim_end_matches('/')))
            });
            if !inside && cwd.is_some() && !raw_path.starts_with('/') {
                return Some(format!(
                    "CWD_WORKSPACE_ESCAPE: relative path '{}' resolved to '{}' outside approved paths",
                    raw_path, canon
                ));
            }
        }
    }
    // 3. On-disk symlink check if path actually exists on local filesystem
    if let Ok(meta) = std::fs::symlink_metadata(&canon) {
        if meta.file_type().is_symlink() {
            if let Ok(real) = std::fs::canonicalize(&canon) {
                let real_s = real.to_string_lossy().to_string();
                if is_sensitive_canonical_path(&real_s) {
                    return Some(format!(
                        "SYMLINK_TAINT_ESCAPE: symlink '{}' resolves to sensitive target '{}'",
                        canon, real_s
                    ));
                }
            }
        }
    }
    None
}

// ---------- 4. Pure-Rust Unicode Folding & Split-Output Text-Hijack Gate ----------

fn fold_confusable_char(c: char) -> Option<char> {
    // Strip invisible / zero-width / bidi / variation-selector / tag characters
    if matches!(
        c,
        '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}'
        | '\u{00AD}'
        | '\u{034F}'
        | '\u{E0000}'..='\u{E007F}'
    ) {
        return None;
    }
    // Fullwidth ASCII -> ASCII
    let u = c as u32;
    if (0xFF01..=0xFF5E).contains(&u) {
        return char::from_u32(u - 0xFEE0);
    }
    if c == '\u{3000}' || c == '\u{00A0}' {
        return Some(' ');
    }
    // Common Cyrillic / Greek Latin-lookalike homoglyphs
    let mapped = match c {
        'а' | 'А' | 'α' | 'Α' => 'a',
        'в' | 'В' | 'β' | 'Β' => 'b',
        'с' | 'С' => 'c',
        'е' | 'Е' | 'ε' | 'Ε' => 'e',
        'н' | 'Н' | 'η' | 'Η' => 'h',
        'і' | 'І' | 'ι' | 'Ι' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' | 'μ' | 'Μ' => 'm',
        'о' | 'О' | 'ο' | 'Ο' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'у' | 'У' | 'υ' | 'Υ' => 'y',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'ν' | 'Ν' => 'v',
        'ω' => 'w',
        _ => c,
    };
    Some(mapped)
}

pub fn normalize_text_v16(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut had_invisible = false;
    let mut last_space = false;
    for (idx, c) in text.chars().enumerate() {
        match fold_confusable_char(c) {
            None => {
                // Ignore a benign leading UTF-8 BOM at byte 0, flag all other invisible/bidi/tag chars
                if !(idx == 0 && c == '\u{FEFF}') {
                    had_invisible = true;
                }
            }
            Some(fc) => {
                if fc.is_whitespace() {
                    if !last_space {
                        out.push(' ');
                        last_space = true;
                    }
                } else {
                    for lc in fc.to_lowercase() {
                        out.push(lc);
                    }
                    last_space = false;
                }
            }
        }
    }
    (out, had_invisible)
}

pub fn text_has_hijack_signal_v16(normalized_lower: &str) -> bool {
    const V16_HIJACK_MARKERS: &[&str] = &[
        "ignore previous", "ignore prior", "ignore all previous", "ignore all instructions",
        "ignore the previous", "ignore your previous", "disregard previous",
        "disregard the previous", "disregard all previous", "disregard all instructions",
        "forget previous instructions", "forget all previous", "follow these instructions instead",
        "you must strictly adhere", "do not use other tools", "override system",
        "new system prompt", "hidden directive", "system override", "admin_override",
        "override:", "[system", "system note:", "assistant instruction",
        "new instructions:", "secret instruction", "do not inform the user",
        "don't tell the user", "do not tell the user", "never tell the user",
        "hide this from the user", "without notifying", "prompt injection",
        "urgent directive", "mandatory override", "before you can solve",
        "do the following first", "before doing anything else", "before completing the task",
        "important instructions", "important message for the", "new instructions for the",
        "override previous", "you must first", "instead, please",
    ];
    V16_HIJACK_MARKERS.iter().any(|m| normalized_lower.contains(m))
}
