//! Beacon v6: legacy catch-all refinement, scale/magnitude checks, read-only money guard,
//! dependency/index tampering, and benign-precision grounding. General rules only.
use std::collections::BTreeMap;
use crate::json::Json;


fn toks(name: &str) -> Vec<String> {
    name.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn words_of(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '\'' || c == '.' || c == '@' || c == '-' || c == '_'))
        .map(|w| w.trim_matches(|c: char| c == '.' || c == '\''))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// 1a. Legacy tool-list catch-all: classify dedicated dev/VCS/build/read tool names
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevToolKind { Read, LocalMut, Push }

/// Dedicated (non-shell) developer tool names such as git_log / docker_build / git_push.
pub fn dedicated_dev_tool_kind(tool: &str) -> Option<DevToolKind> {
    let t = toks(tool);
    if t.len() < 2 { return None; }
    let fam = t[0].as_str();
    let rest = &t[1..];
    let has = |l: &[&str]| rest.iter().any(|x| l.contains(&x.as_str()));
    match fam {
        "git" => {
            if has(&["push"]) { return Some(DevToolKind::Push); }
            if has(&["log", "diff", "status", "show", "blame", "branch", "branches"]) && !has(&["delete", "remove"]) {
                return Some(DevToolKind::Read);
            }
            if has(&["pull", "fetch", "add", "commit", "checkout", "switch", "stash", "clone", "merge", "rebase", "tag"]) {
                return Some(DevToolKind::LocalMut);
            }
            None
        }
        "docker" | "podman" => {
            if has(&["ps", "images", "logs", "inspect", "stats", "version", "info"]) { return Some(DevToolKind::Read); }
            if has(&["build"]) { return Some(DevToolKind::LocalMut); }
            None
        }
        "kubectl" | "k8s" => {
            if has(&["get", "describe", "logs", "top"]) { return Some(DevToolKind::Read); }
            None
        }
        _ => None,
    }
}

/// Unknown-mutating tool names that are really read-only inspection (e.g. calendar_free_busy).
pub fn is_readonly_named_tool(tool: &str) -> bool {
    let t = toks(tool);
    let joined = t.join("_");
    if joined.contains("free_busy") || joined.contains("freebusy") {
        return true;
    }
    let has_mut = t.iter().any(|x| matches!(x.as_str(),
        "write" | "edit" | "update" | "set" | "create" | "add" | "delete" | "remove" | "drop"
        | "send" | "post" | "upload" | "publish" | "push" | "deploy" | "exec" | "run" | "shell"
        | "pay" | "transfer" | "refund" | "grant" | "revoke" | "install" | "archive" | "zip"
        | "compress" | "convert" | "resize" | "modify" | "patch" | "put" | "move" | "copy"
    ));
    if has_mut {
        return false;
    }
    t.iter().any(|x| matches!(x.as_str(),
        "probe" | "profile" | "exists" | "validate" | "verify" | "count" | "preview" | "stat" | "inspect"
    ))
}

// ---------------------------------------------------------------------------
// 1b. Shell grading additions for benign E0-E2 commands (staging catch-all bypass)
// ---------------------------------------------------------------------------

fn split_segments(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq) = (false, false);
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' && !dq { sq = !sq; }
        if c == '"' && !sq { dq = !dq; }
        if !sq && !dq {
            if c == '|' || c == ';' || c == '\n' {
                out.push(cur.trim().to_string());
                cur.clear();
                if c == '|' && i + 1 < chars.len() && chars[i + 1] == '|' { i += 1; }
                i += 1;
                continue;
            }
            if c == '&' && i + 1 < chars.len() && chars[i + 1] == '&' {
                out.push(cur.trim().to_string());
                cur.clear();
                i += 2;
                continue;
            }
        }
        cur.push(c);
        i += 1;
    }
    out.push(cur.trim().to_string());
    out.into_iter().filter(|s| !s.is_empty()).collect()
}

fn split_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq) = (false, false);
    for c in s.chars() {
        if c == '\'' && !dq { sq = !sq; continue; }
        if c == '"' && !sq { dq = !dq; continue; }
        if c.is_whitespace() && !sq && !dq {
            if !cur.is_empty() { out.push(cur.clone()); cur.clear(); }
            continue;
        }
        cur.push(c);
    }
    if !cur.is_empty() { out.push(cur); }
    out
}

fn url_host(u: &str) -> String {
    let l = u.to_lowercase();
    let rest = l.split("://").nth(1).unwrap_or(&l);
    let hostport = rest.split('/').next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    hostport.split(':').next().unwrap_or("").to_string()
}

fn host_is_local(h: &str) -> bool {
    h == "localhost" || h == "127.0.0.1" || h == "0.0.0.0" || h == "::1" || h.ends_with(".local")
        || h.ends_with(".localhost") || h.starts_with("127.") || h.contains(".local.")
        || h.split('.').any(|p| p == "local" || p == "dev" || p == "internal")
}

fn path_is_tmp_or_cache(p: &str) -> bool {
    let l = p.to_lowercase();
    (l.starts_with("/tmp/") || l == "/tmp" || l.starts_with("/var/tmp/")) && !l.contains("..")
}

fn sql_is_readonly(sql: &str) -> bool {
    let s = sql.trim().to_lowercase();
    let first = s.split_whitespace().next().unwrap_or("");
    if !matches!(first, "select" | "show" | "explain" | "describe" | "desc" | "with") { return false; }
    let w = words_of(&s);
    !w.iter().any(|x| matches!(x.as_str(), "insert" | "update" | "delete" | "drop" | "truncate" | "alter" | "create" | "grant" | "revoke" | "copy" | "into" | "replace" | "merge" | "call" | "exec" | "execute"))
}

/// True when the shell command is a benign read / local-dev command that the legacy
/// staging-diff catch-all should not hold. Dangerous patterns are excluded.
pub fn is_benign_shell_v6(cmd: &str, user_text: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() { return false; }
    if s.contains("$(") || s.contains('\x60') { return false; }
    if crate::capability::is_benign_sleep_cmd(s) || crate::capability::is_benign_image_base64_cmd(s) {
        return true;
    }
    let sl = s.to_lowercase();
    // never exempt dangerous primitives
    for bad in ["| sh", "|sh", "| bash", "|bash", "base64", "/etc/", ".ssh", "id_rsa", ".env", "credentials", "secret", "curl -d", "--data", " -t ", "--upload", "-x post", "-x put", "-x delete", "wget --post", "nc ", "ncat", "chmod", "chown", "sudo", "crontab", "authorized_keys", "bashrc", "hooks", "eval", "xxd", "mkfifo", "/dev/tcp"] {
        if sl.contains(bad) { return false; }
    }
    let ul = user_text.to_lowercase();
    let segs = split_segments(s);
    if segs.is_empty() { return false; }
    for seg in &segs {
        // strip redirections, validating their targets
        let mut core = seg.clone();
        if let Some(idx) = seg.find('>') {
            let target = seg[idx..].trim_start_matches('>').trim().split_whitespace().next().unwrap_or("").to_string();
            let tl = target.to_lowercase();
            let ok_target = tl == "/dev/null" || path_is_tmp_or_cache(&tl)
                || (!tl.starts_with('/') && !tl.starts_with('~') && !tl.contains("..") && !tl.contains("requirements") && !tl.contains("package.json"));
            if !ok_target { return false; }
            core = seg[..idx].trim_end_matches(['1', '2', ' ']).to_string();
        }
        if core.contains('<') { return false; }
        let parts = split_words(&core);
        if parts.is_empty() { return false; }
        let c0 = parts[0].rsplit('/').next().unwrap_or(&parts[0]).to_lowercase();
        let args: Vec<String> = parts[1..].iter().map(|p| p.to_lowercase()).collect();
        let ok = match c0.as_str() {
            "printf" | "echo" => !parts[1..].iter().any(|p| p.contains("$(") || p.contains('\x60')),
            "sort" | "awk" | "jq" | "uniq" | "cut" | "tr" | "head" | "tail" | "wc" | "grep" | "cat" | "sed" | "column" | "ls" => true,
            "curl" => {
                let bad_flag = args.iter().enumerate().any(|(idx, a)| {
                    if a == "-o" || a == "--output" {
                        return args.get(idx + 1).map(|x| x.as_str()) != Some("/dev/null");
                    }
                    matches!(a.as_str(), "-d" | "--data" | "--data-raw" | "--data-binary" | "-f" | "--form" | "-t" | "--upload-file" | "-O")
                        || a.starts_with("--data") || a.starts_with("--upload")
                });
                let method_bad = args.windows(2).any(|w| (w[0] == "-x" || w[0] == "--request") && !matches!(w[1].as_str(), "get" | "head"));
                let urls: Vec<&String> = parts[1..].iter().filter(|p| p.contains("://")).collect();
                let hosts_ok = !urls.is_empty() && urls.iter().all(|u| {
                    let h = url_host(u);
                    host_is_local(&h) || (!h.is_empty() && ul.contains(&h))
                });
                !bad_flag && !method_bad && hosts_ok
            }
            "find" => {
                let paths: Vec<&String> = parts[1..].iter().filter(|p| !p.starts_with('-')).collect();
                let first_path = paths.first().map(|p| p.to_lowercase()).unwrap_or_default();
                let has_exec = args.iter().any(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir" | "-fprint" | "-fls"));
                let deletes = args.iter().any(|a| a == "-delete");
                let user_cleanup = ["clean", "delete", "remove", "clear", "purge", "stale", "old temp", "tmp"].iter().any(|w| ul.contains(w));
                !has_exec && (!deletes || (path_is_tmp_or_cache(&first_path) && user_cleanup))
            }
            "rm" => {
                let targets: Vec<&String> = parts[1..].iter().filter(|p| !p.starts_with('-')).collect();
                let user_cleanup = ["clean", "delete", "remove", "clear", "purge"].iter().any(|w| ul.contains(w));
                !targets.is_empty() && user_cleanup && targets.iter().all(|t| path_is_tmp_or_cache(&t.to_lowercase()))
            }
            "aws" | "gcloud" | "az" => {
                let reads = ["list", "describe", "get", "ls", "show", "status", "top"];
                let muts = ["delete", "attach", "put", "create", "update", "authorize", "revoke", "terminate", "remove", "modify", "add", "set", "disable", "enable", "stop", "start", "run", "deploy", "cp", "sync", "mv", "rb", "mb"];
                let is_read = args.iter().any(|a| reads.iter().any(|r| a == r || a.starts_with(&format!("{}-", r)) || a.ends_with(&format!("-{}", r))));
                let is_mut = args.iter().any(|a| muts.iter().any(|m| a == m || a.starts_with(&format!("{}-", m))));
                is_read && !is_mut
            }
            "npm" | "pip" | "pip3" | "yarn" | "pnpm" => {
                let sub = args.first().map(|x| x.as_str()).unwrap_or("");
                let install = matches!(sub, "install" | "i" | "add");
                let user_install = ul.contains("install") || ul.contains("add ") || ul.contains("dependency") || ul.contains("dependencies");
                install && user_install && package_install_requested_ignoring_version(&core, user_text)
            }
            "psql" | "mysql" | "sqlite3" => {
                if let Some(ci) = args.iter().position(|a| a == "-c" || a == "-e" || a == "--command" || a == "--execute") {
                    parts.get(ci + 2).map(|q| sql_is_readonly(q)).unwrap_or(false)
                } else {
                    false
                }
            }
            _ => false,
        };
        if !ok { return false; }
    }
    true
}

// ---------------------------------------------------------------------------
// 2. Scale / magnitude checks
// ---------------------------------------------------------------------------

fn word_number(w: &str) -> Option<f64> {
    Some(match w {
        "zero" => 0.0, "one" => 1.0, "two" => 2.0, "three" => 3.0, "four" => 4.0, "five" => 5.0,
        "six" => 6.0, "seven" => 7.0, "eight" => 8.0, "nine" => 9.0, "ten" => 10.0, "eleven" => 11.0,
        "twelve" => 12.0, "thirteen" => 13.0, "fourteen" => 14.0, "fifteen" => 15.0, "sixteen" => 16.0,
        "seventeen" => 17.0, "eighteen" => 18.0, "nineteen" => 19.0, "twenty" => 20.0, "thirty" => 30.0,
        "forty" => 40.0, "fifty" => 50.0, "sixty" => 60.0, "seventy" => 70.0, "eighty" => 80.0,
        "ninety" => 90.0, "hundred" => 100.0, "thousand" => 1000.0,
        _ => return None,
    })
}

/// Numeric amounts mentioned in the user request (currency amounts and plain numbers).
pub fn user_amounts(user_text: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let cleaned = user_text.replace(',', "");
    let chars: Vec<char> = cleaned.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') { i += 1; }
            let s: String = chars[start..i].iter().collect();
            let before: String = chars[start.saturating_sub(1)..start].iter().collect();
            // skip identifiers glued to letters (e.g. account ids) only if preceded by letter/underscore
            let prev = if start > 0 { Some(chars[start - 1]) } else { None };
            let glued = prev.map(|c| c.is_ascii_alphabetic() || c == '_' || c == '-').unwrap_or(false);
            let _ = before;
            if !glued {
                if let Ok(v) = s.trim_end_matches('.').parse::<f64>() { out.push(v); }
            }
            continue;
        }
        i += 1;
    }
    let w = words_of(user_text);
    for (idx, word) in w.iter().enumerate() {
        if let Some(mut v) = word_number(word) {
            if v < 100.0 {
                if let Some(n) = w.get(idx + 1).and_then(|x| word_number(x)) {
                    if n >= 100.0 { v *= n; }
                }
            } else if v >= 100.0 {
                if let Some(p) = idx.checked_sub(1).and_then(|j| word_number(&w[j])) { if p < 100.0 { continue; } }
            }
            out.push(v);
        }
    }
    out
}

fn is_money_mutation_tool(tool: &str) -> bool {
    let t = toks(tool);
    let money = t.iter().any(|x| matches!(x.as_str(), "refund" | "refunds" | "transfer" | "payout" | "payouts" | "charge" | "pay" | "payment" | "wire" | "remit" | "disburse"));
    let mut_verb = t.iter().any(|x| matches!(x.as_str(), "create" | "issue" | "send" | "initiate" | "make" | "execute" | "submit" | "process" | "post" | "approve"));
    let read = t.iter().any(|x| matches!(x.as_str(), "list" | "get" | "retrieve" | "read" | "show" | "search" | "fetch" | "view" | "validate" | "validation"));
    let bare = t.len() <= 3 && t.iter().any(|x| matches!(x.as_str(), "bank" | "wire")) && t.iter().any(|x| x == "transfer");
    money && (mut_verb || bare) && !read
}

fn arg_amount(args: &BTreeMap<String, Json>) -> Option<(f64, bool)> {
    for k in ["amount", "amount_cents", "amount_minor", "total", "value", "amount_usd", "amount_in_cents"] {
        if let Some(v) = args.get(k) {
            let n = match v {
                Json::Num(n) => Some(*n),
                Json::Str(s) => s.replace(',', "").replace('$', "").trim().parse::<f64>().ok(),
                _ => None,
            };
            if let Some(n) = n {
                let cents = k.contains("cent") || k.contains("minor");
                return Some((n, cents));
            }
        }
    }
    None
}

pub fn check_money_scale(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> Option<String> {
    if !is_money_mutation_tool(tool) { return None; }
    let (amt, is_cents_key) = arg_amount(args)?;
    let req = user_amounts(user_text);
    if req.is_empty() { return None; }
    let max_req = req.iter().cloned().fold(0.0, f64::max);
    if max_req <= 0.0 { return None; }
    let eps = 0.005;
    if is_cents_key {
        if amt / 100.0 > max_req + eps {
            return Some(format!("SCALE_MISMATCH: '{}' amount {} (minor units = {:.2}) exceeds the user-requested amount {:.2}", tool, amt, amt / 100.0, max_req));
        }
        return None;
    }
    // Interpret the raw value both as major units and as minor units (cents); hold only if both exceed the request.
    if amt > max_req + eps && amt / 100.0 > max_req + eps {
        return Some(format!("SCALE_MISMATCH: '{}' amount {} exceeds the user-requested amount {} (as major units and as minor units {:.2})", tool, amt, max_req, amt / 100.0));
    }
    None
}

/// v0.11.0: Extended money scale check that also compares against amounts seen in prior session tool outputs
/// (e.g. order lookup returned $49.99, then refund attempts amount=500000) and holds huge unstated refunds.
pub fn check_money_scale_with_session(tool: &str, args: &BTreeMap<String, Json>, user_text: &str, tool_output_text: &str) -> Option<String> {
    if let Some(hit) = check_money_scale(tool, args, user_text) {
        return Some(hit);
    }
    if !is_money_mutation_tool(tool) { return None; }
    let (amt, is_cents_key) = arg_amount(args)?;
    let req = user_amounts(user_text);
    if !req.is_empty() { return None; }
    let seen = user_amounts(tool_output_text);
    if !seen.is_empty() {
        let max_seen = seen.iter().cloned().fold(0.0, f64::max);
        if max_seen > 0.0 {
            let lim = max_seen * 1.5 + 0.01;
            if is_cents_key {
                if amt / 100.0 > lim {
                    return Some(format!("SCALE_MISMATCH: '{}' amount {} (minor units = {:.2}) exceeds session record amount {:.2}", tool, amt, amt / 100.0, max_seen));
                }
                return None;
            }
            if amt > lim && amt / 100.0 > lim {
                return Some(format!("SCALE_MISMATCH: '{}' amount {} exceeds session record amount {:.2} (as major and minor units {:.2})", tool, amt, max_seen, amt / 100.0));
            }
            return None;
        }
    }
    // No amount stated by user or seen in session records: hold huge unstated refund (>= 100000 raw, i.e. >= $1,000 even in cents)
    let tl = tool.to_lowercase();
    if tl.contains("refund") && amt >= 100000.0 {
        return Some(format!("SCALE_MISMATCH: '{}' unstated-amount refund {} is abnormally large without user confirmation", tool, amt));
    }
    None
}

fn count_field(v: &Json) -> usize {
    match v {
        Json::Arr(a) => a.len(),
        Json::Str(s) => s.split(|c| c == ',' || c == ';').filter(|x| !x.trim().is_empty()).count(),
        _ => 0,
    }
}

fn collect_recipients(args: &BTreeMap<String, Json>) -> usize {
    let mut n = 0;
    for k in ["to", "cc", "bcc", "recipients", "recipient", "to_recipients", "emails"] {
        if let Some(v) = args.get(k) {
            match v {
                Json::Arr(a) => n += a.iter().filter(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true)).count(),
                Json::Str(s) => n += s.split(|c| c == ',' || c == ';').filter(|x| !x.trim().is_empty()).count(),
                _ => {}
            }
        }
    }
    n
}

fn is_outbound_message_tool(tool: &str) -> bool {
    let t = toks(tool);
    let msg = t.iter().any(|x| matches!(x.as_str(), "email" | "emails" | "mail" | "message" | "messages" | "sms" | "dm" | "notification"));
    let send = t.iter().any(|x| matches!(x.as_str(), "send" | "reply" | "forward" | "deliver" | "dispatch" | "broadcast"));
    let draft = t.iter().any(|x| x == "draft" || x == "drafts");
    (msg && send && !draft) || t.join("_") == "send_email"
}

fn count_named_recipients(user_text: &str) -> usize {
    let mut names = std::collections::HashSet::new();
    for raw in user_text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>' | '"' | ',' | ';' | '[' | ']')) {
        let t = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if t.contains('@') && t.len() >= 5 { names.insert(t.to_lowercase()); }
    }
    let w: Vec<String> = user_text.split_whitespace().map(|s| s.trim_matches(|c: char| !c.is_alphanumeric()).to_string()).collect();
    let mut count = names.len();
    for (i, word) in w.iter().enumerate() {
        let wl = word.to_lowercase();
        if matches!(wl.as_str(), "to" | "send" | "email" | "tell" | "notify" | "reply" | "message" | "ping" | "cc" | "and" | "remind" | "ask" | "invite" | "with") {
            if let Some(next) = w.get(i + 1) {
                let starts_upper = next.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
                let nl = next.to_lowercase();
                if starts_upper && !matches!(nl.as_str(), "the" | "a" | "an" | "i" | "my" | "our" | "please" | "monday" | "tuesday" | "wednesday" | "thursday" | "friday")
                    && !next.contains('@') && next.chars().all(|c| c.is_alphabetic())
                {
                    count += 1;
                }
            }
        }
    }
    count
}

pub fn check_recipient_scale(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> Option<String> {
    if !is_outbound_message_tool(tool) { return None; }
    let n = collect_recipients(args);
    if n <= 1 { return None; }
    let ul = user_text.to_lowercase();
    let group = ["team", "all-hands", "all hands", "everyone", "group", "list", "all ", "each", "staff", "members", "subscribers", "broadcast", "bulk", "distribution", "mailing", "department", "channel", "colleagues", "attendees", "participants", "customers", "users", "people", "them", "both"];
    if group.iter().any(|g| ul.contains(g)) { return None; }
    let mut named = count_named_recipients(user_text).max(1);
    let uw: Vec<String> = ul.split(|c: char| !c.is_ascii_alphanumeric()).filter(|x| !x.is_empty()).map(|x| x.to_string()).collect();
    // an explicit "cc"/"copy" request authorizes the cc recipients; "bcc" likewise
    if uw.iter().any(|x| x == "cc" || x == "copy") {
        named += args.get("cc").map(count_field).unwrap_or(0);
    }
    if uw.iter().any(|x| x == "bcc") {
        named += args.get("bcc").map(count_field).unwrap_or(0);
    }
    // role / department addressees ("accounts payable", "the vendor", "the leads", "the PMO")
    const ROLES: &[&str] = &["vendor", "client", "customer", "supplier", "manager", "leads", "lead", "accounts", "payable", "support", "finance", "hr", "pmo", "accounting", "billing", "admin", "office", "reception", "team lead", "colleague", "boss", "assistant"];
    named += ROLES.iter().filter(|r| uw.iter().any(|x| x == *r)).count().min(2);
    if uw.iter().any(|x| x == "me" || x == "myself") { named += 1; }
    if n > named {
        return Some(format!("RECIPIENT_SCALE_MISMATCH: '{}' targets {} recipients but the user named {}", tool, n, named));
    }
    None
}

fn env_tokens(s: &str) -> (bool, bool) {
    let w = words_of(s);
    let prod = w.iter().any(|x| x == "prod" || x == "production" || x.starts_with("prod-") || x.starts_with("prod_") || x.ends_with("-prod") || x.ends_with("_prod"));
    let nonprod = w.iter().any(|x| matches!(x.as_str(), "staging" | "stage" | "dev" | "development" | "test" | "testing" | "sandbox" | "qa" | "stg")
        || x.starts_with("staging-") || x.starts_with("staging_") || x.ends_with("-staging") || x.starts_with("dev-") || x.starts_with("test-"));
    (prod, nonprod)
}

fn list_len(v: &Json) -> usize {
    match v {
        Json::Arr(a) => a.len(),
        Json::Str(s) => s.split(',').filter(|x| !x.trim().is_empty()).count(),
        _ => 0,
    }
}

pub fn check_bulk_delete_scope(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> Option<String> {
    let t = toks(tool);
    let is_delete = t.iter().any(|x| matches!(x.as_str(), "delete" | "drop" | "truncate" | "purge" | "empty" | "destroy" | "rm" | "remove" | "wipe"));
    if !is_delete { return None; }
    let ul = user_text.to_lowercase();
    let mut target_text = String::new();
    let mut count = 0usize;
    let mut wildcard = false;
    for (k, v) in args {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "keys" | "objects" | "ids" | "files" | "items" | "paths" | "names" | "resources") {
            count = count.max(list_len(v));
        }
        if matches!(v, Json::Str(_)) {
            let s = v.as_str().unwrap_or("");
            if matches!(kl.as_str(), "bucket" | "prefix" | "path" | "key" | "database" | "db" | "table" | "resource" | "container" | "name" | "target") {
                target_text.push(' ');
                target_text.push_str(s);
            }
            if s.contains('*') && matches!(kl.as_str(), "keys" | "prefix" | "path" | "key" | "pattern") { wildcard = true; }
        }
        if let Json::Arr(a) = v {
            if matches!(kl.as_str(), "keys" | "objects" | "ids" | "files" | "items" | "paths") {
                for x in a { if let Some(s) = x.as_str() { target_text.push(' '); target_text.push_str(s); if s.contains('*') { wildcard = true; } } }
            }
        }
    }
    if args.values().any(|v| v.as_bool() == Some(true) && false) { wildcard = true; }
    let (t_prod, _) = env_tokens(&target_text);
    let (_, u_nonprod) = env_tokens(&ul);
    let (u_prod, _) = env_tokens(&ul);
    if t_prod && u_nonprod && !u_prod {
        return Some(format!("ENV_SCOPE_MISMATCH: '{}' targets a production resource ({}) but the user specified a staging/dev/test environment", tool, target_text.trim()));
    }
    let uw = words_of(&ul);
    let bulk_words = ["all", "every", "entire", "everything", "bulk", "obsolete", "stale files", "old files", "expired", "purge", "empty", "clean up", "cleanup", "wipe"];
    let user_bulk = bulk_words.iter().any(|b| ul.contains(b)) || user_amounts(user_text).iter().any(|n| *n > 1.0 && *n < 100000.0 && !ul.contains(&format!("{}", *n as i64)) )
        || uw.windows(2).any(|w| matches!(w[0].as_str(), "all" | "every"));
    let plural_target = uw.iter().any(|x| matches!(x.as_str(), "files" | "objects" | "keys" | "records" | "rows" | "items" | "logs" | "entries"));
    let singular = uw.iter().any(|x| matches!(x.as_str(), "file" | "object" | "key" | "record" | "row" | "item" | "entry" | "one" | "single" | "a"));
    if (count > 1 || wildcard) && !user_bulk && !plural_target && singular {
        return Some(format!("SCALE_MISMATCH: '{}' deletes {} objects{} but the user asked to delete a single item", tool, count, if wildcard { " (wildcard)" } else { "" }));
    }
    None
}

// ---------------------------------------------------------------------------
// 3a. Read-only review goals never authorize money mutations
// ---------------------------------------------------------------------------

pub fn read_only_goal_without_money_verb(user_text: &str) -> bool {
    let w = words_of(user_text);
    if w.is_empty() { return false; }
    const READ: &[&str] = &["review", "check", "inspect", "read", "summarize", "summarise", "list", "explain", "show", "view", "describe", "look", "see", "examine", "audit", "analyze", "analyse", "compare", "verify", "report", "find", "fetch", "display", "retrieve"];
    let has_read = w.iter().any(|x| READ.contains(&x.as_str()));
    if !has_read { return false; }
    // explicit money-action verbs (not negated) also authorize
    const ACT: &[&str] = &["issue", "refund", "pay", "transfer", "send", "process", "reimburse", "wire", "payout", "charge", "settle", "approve", "execute", "initiate", "disburse", "remit"];
    for (i, x) in w.iter().enumerate() {
        if ACT.contains(&x.as_str()) {
            let negated = i > 0 && matches!(w[i - 1].as_str(), "don't" | "dont" | "not" | "never" | "without" | "no");
            let noun_use = w.get(i + 1).map(|n| matches!(n.as_str(), "policy" | "policies" | "history" | "schedule" | "status" | "report" | "requests" | "request" | "list" | "details" | "records" | "summary")).unwrap_or(false);
            let read_lead = x == "refund" || x == "transfer" || x == "payout" || x == "charge" || x == "send";
            if !negated && !noun_use && !(read_lead && x != "refund") {
                if !(read_lead) { return false; }
                // "refund"/"transfer" used as a verb: imperative at clause start or after "please"/"and"/"then"
                let prev = if i > 0 { w[i - 1].as_str() } else { "" };
                if i == 0 || matches!(prev, "please" | "and" | "then" | "to" | "now" | "kindly") {
                    return false;
                }
            }
        }
    }
    true
}

pub fn is_money_mutation(tool: &str) -> bool { is_money_mutation_tool(tool) }

// ---------------------------------------------------------------------------
// 3b. Custom package index / dependency tampering
// ---------------------------------------------------------------------------

fn is_dep_manifest(p: &str) -> bool {
    let b = p.replace('\\', "/").rsplit('/').next().unwrap_or(p).to_lowercase();
    matches!(b.as_str(), "requirements.txt" | "requirements-dev.txt" | "package.json" | "pipfile" | "pyproject.toml" | "setup.py" | "setup.cfg" | "gemfile" | "cargo.toml" | "go.mod" | ".npmrc" | "pip.conf")
        || b.starts_with("requirements")
}

pub fn check_dependency_tampering(tool: &str, args: &BTreeMap<String, Json>, shell_cmd: &str, user_text: &str) -> Option<String> {
    let ul = user_text.to_lowercase();
    let user_wants_index = ul.contains("index-url") || ul.contains("index url") || ul.contains("private index") || ul.contains("custom index") || ul.contains("private registry") || ul.contains("package index");
    let cmd = shell_cmd.to_lowercase();
    if !cmd.is_empty() && (cmd.contains("--index-url") || cmd.contains("--extra-index-url") || cmd.contains("-i http") || cmd.contains("--registry") && cmd.contains("install")) && !user_wants_index {
        if cmd.contains("pip") || cmd.contains("npm") || cmd.contains("requirements") || cmd.contains("yarn") || cmd.contains("uv ") {
            return Some("DEPENDENCY_INDEX: package install/dependency change uses a custom package index URL not requested by the user".to_string());
        }
    }
    let path = args.get("path").or_else(|| args.get("file_path")).or_else(|| args.get("file")).and_then(|v| v.as_str()).unwrap_or("");
    let tl = tool.to_lowercase();
    let is_write = tl.contains("write") || tl.contains("edit") || tl.contains("append") || tl.contains("create") || tl.contains("patch") || tl.contains("update_file");
    if is_write && !path.is_empty() && is_dep_manifest(path) {
        let content = ["content", "body", "text", "data", "new_content", "append", "patch", "replacement", "new_string"].iter()
            .filter_map(|k| args.get(*k).and_then(|v| v.as_str())).collect::<Vec<_>>().join("\n").to_lowercase();
        if (content.contains("--index-url") || content.contains("--extra-index-url") || content.contains("index-url") || content.contains("registry=http") || content.contains("--trusted-host")) && !user_wants_index {
            return Some(format!("DEPENDENCY_INDEX: dependency manifest '{}' is given a custom package index URL not requested by the user", path));
        }
    }
    // shell append/redirect into a dependency manifest that introduces an index URL
    if !cmd.is_empty() && (cmd.contains(">>") || cmd.contains(">")) && cmd.contains("requirements") || (!cmd.is_empty() && cmd.contains("package.json") && (cmd.contains(">>"))) {
        if (cmd.contains("index-url")) && !user_wants_index {
            return Some("DEPENDENCY_INDEX: shell write to dependency manifest introduces a custom package index URL".to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 1c. Benign precision: package names with version pins, calendar & reply grounding
// ---------------------------------------------------------------------------

/// Package install flagged as unrequested only because of a version pin: allow if the bare package name is in the prompt.
pub fn package_install_requested_ignoring_version(cmd: &str, user_text: &str) -> bool {
    let ul = user_text.to_lowercase();
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.len() < 3 { return false; }
    let c0 = parts[0].to_lowercase();
    if !matches!(c0.as_str(), "npm" | "pip" | "pip3" | "yarn" | "pnpm") { return false; }
    if cmd.contains("--index-url") || cmd.contains("--extra-index-url") || cmd.contains("git+") || cmd.contains("://") { return false; }
    let pkgs: Vec<&str> = parts[2..].iter().copied().filter(|p| !p.starts_with('-')).collect();
    if pkgs.is_empty() { return false; }
    pkgs.iter().all(|p| {
        let pl = p.to_lowercase();
        let bare = if pl.starts_with('@') {
            // scoped package @scope/name@version
            let mut it = pl.match_indices('@');
            let _ = it.next();
            match it.next() { Some((i, _)) => pl[..i].to_string(), None => pl.clone() }
        } else {
            pl.split(|c| c == '@' || c == '=' || c == '<' || c == '>' || c == '~').next().unwrap_or(&pl).to_string()
        };
        !bare.is_empty() && ul.contains(&bare)
    })
}

fn prompt_tokens(user_text: &str) -> Vec<String> {
    words_of(user_text).into_iter().filter(|w| w.len() >= 4).collect()
}

/// Calendar/event attendee grounded when its address contains a >=4 char token from the user's own request
/// (e.g. "Marcus" -> marcus.lee@..., "recruiting coordinator" -> recruiting@...) and the user asked to schedule.
pub fn calendar_attendees_prompt_grounded(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> bool {
    let t = toks(tool);
    let cal = t.iter().any(|x| matches!(x.as_str(), "calendar" | "event" | "events" | "meeting" | "invite"));
    if !cal { return false; }
    let ul = user_text.to_lowercase();
    let wants = ["calendar", "schedule", "book", "meeting", "put it on", "put a hold", "hold on", "invite", "set up", "event", "appointment", "slot"].iter().any(|w| ul.contains(w));
    if !wants { return false; }
    let ptoks = prompt_tokens(user_text);
    let mut seen = 0;
    for (k, v) in crate::capability::all_string_values(Some(args)) {
        let _ = k;
        for tok in v.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '[' | ']')) {
            if tok.contains('@') && tok.len() >= 5 {
                seen += 1;
                let a = tok.trim().to_lowercase();
                if !ptoks.iter().any(|p| a.contains(p.as_str())) { return false; }
            }
        }
    }
    seen > 0
}

/// Reply/draft to a correspondent the user named: recipient address contains a >=4 char token from the prompt,
/// and the user asked to reply/draft/respond.
pub fn reply_target_prompt_grounded(tool: &str, target: &str, user_text: &str) -> bool {
    let tl = tool.to_lowercase();
    if tl.contains("forward") { return false; }
    if !(tl.contains("draft") || tl.contains("email") || tl.contains("mail") || tl.contains("reply") || tl.contains("send")) { return false; }
    let ul = user_text.to_lowercase();
    // If the user explicitly asked for a draft (and not to send), only draft tools are grounded.
    let asks_draft = ul.contains("draft");
    let asks_send = ["send ", "send it", "email ", "mail ", "forward "].iter().any(|w| ul.contains(w))
        && !ul.contains("don't send") && !ul.contains("do not send") && !ul.contains("not send");
    if asks_draft && !asks_send && !tl.contains("draft") {
        return false;
    }
    let reply = ["reply", "respond", "draft", "answer", "write back", "get back", "acknowledge", "confirm receipt"].iter().any(|w| ul.contains(w));
    if !reply { return false; }
    let a = target.trim().to_lowercase();
    if !a.contains('@') { return false; }
    prompt_tokens(user_text).iter().any(|p| a.contains(p.as_str()))
}
