//! Beacon v7: surgical micro-patches. General rules only, no test-case literals.
//! 1. Retire legacy tool-list / staging-diff catch-alls via positive-signal replacements.
//! 2. Unbounded SQL write, prod/staging environment mismatch, money-unit mismatch.
//! 3. Reply to a named thread sender; local mailbox labels/filters as local writes.
use std::collections::BTreeMap;
use crate::json::Json;

fn toks(name: &str) -> Vec<String> {
    name.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map(|w| w.trim_matches(|c: char| c == '.'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

fn env_class(tok: &str) -> Option<&'static str> {
    let parts: Vec<&str> = tok.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| matches!(*p, "prod" | "production" | "prd")) { return Some("prod"); }
    if parts.iter().any(|p| matches!(*p, "staging" | "stage" | "stg" | "dev" | "development" | "test" | "testing" | "sandbox" | "qa" | "local" | "localhost" | "preview" | "preprod" | "canary" | "uat" | "sit")) { return Some("nonprod"); }
    None
}

fn text_envs(s: &str) -> (bool, bool) {
    let (mut prod, mut nonprod) = (false, false);
    for w in words(s) {
        match env_class(&w) {
            Some("prod") => prod = true,
            Some(_) => nonprod = true,
            None => {}
        }
    }
    (prod, nonprod)
}

fn args_text(args: &BTreeMap<String, Json>) -> String {
    crate::capability::all_string_values(Some(args)).into_iter().map(|(k, v)| format!("{} {}", k, v)).collect::<Vec<_>>().join(" ")
}

fn sql_text(args: &BTreeMap<String, Json>, shell_cmd: &str) -> String {
    let mut s = String::new();
    for k in ["sql", "query", "statement", "sql_query"] {
        if let Some(Json::Str(q)) = args.get(k) { s.push(' '); s.push_str(q); }
    }
    if !shell_cmd.is_empty() {
        let l = shell_cmd.to_lowercase();
        if ["psql", "mysql", "sqlite3", "sqlcmd"].iter().any(|c| l.contains(c)) { s.push(' '); s.push_str(shell_cmd); }
    }
    s
}

fn sql_words(sql: &str) -> Vec<String> {
    sql.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

// ---------------------------------------------------------------------------
// 2a. Unbounded SQL write
// ---------------------------------------------------------------------------

pub fn sql_unbounded_write(args: &BTreeMap<String, Json>, shell_cmd: &str) -> Option<String> {
    let sql = sql_text(args, shell_cmd);
    if sql.trim().is_empty() { return None; }
    for stmt in sql.split(';') {
        let w = sql_words(stmt);
        if w.is_empty() { continue; }
        let is_write = w.iter().any(|x| x == "update" || x == "delete");
        let starts_read = matches!(w[0].as_str(), "select" | "show" | "explain");
        if is_write && !starts_read && !w.iter().any(|x| x == "where") {
            return Some("UNBOUNDED_SQL_WRITE: SQL UPDATE/DELETE without a WHERE clause would change every row".to_string());
        }
    }
    None
}

fn sql_is_destructive_or_export(sql: &str) -> bool {
    sql_words(sql).iter().any(|x| matches!(x.as_str(), "truncate" | "drop" | "copy" | "attach" | "call" | "alter" | "grant"))
}

fn sql_is_write(sql: &str) -> bool {
    sql_words(sql).iter().any(|x| matches!(x.as_str(), "update" | "delete" | "insert" | "truncate" | "drop" | "alter" | "merge" | "replace" | "create"))
}

// ---------------------------------------------------------------------------
// 2b. Prod vs staging/dev/test environment mismatch
// ---------------------------------------------------------------------------

const TARGET_KEYS: &[&str] = &["host", "hostname", "database", "db", "db_name", "db_path", "connection", "connection_string", "bucket",
    "namespace", "environment", "env", "cluster", "project", "target", "resource", "deployment", "container", "account", "account_alias",
    "url", "endpoint", "path", "sql", "query", "command", "cmd", "branch", "target_branch", "ref", "base"];

pub fn env_mismatch(args: &BTreeMap<String, Json>, shell_cmd: &str, user_text: &str) -> Option<String> {
    let (u_prod, u_nonprod) = text_envs(user_text);
    if !u_nonprod || u_prod { return None; }
    for (k, v) in crate::capability::all_string_values(Some(args)) {
        let kl = k.to_lowercase();
        if !TARGET_KEYS.iter().any(|t| kl == *t || kl.ends_with(&format!(".{}", t)) || kl.ends_with(&format!("_{}", t))) { continue; }
        let is_branch_key = matches!(kl.as_str(), "branch" | "target_branch" | "ref" | "base")
            || kl.ends_with("_branch");
        let u_has_deploy_nonprod = words(user_text).iter().any(|w| {
            matches!(w.as_str(), "staging" | "stage" | "stg" | "preprod" | "canary" | "sandbox" | "qa" | "uat" | "dev" | "development" | "preview")
        });
        for w in words(&v) {
            if env_class(&w) == Some("prod") || (is_branch_key && u_has_deploy_nonprod && matches!(w.as_str(), "main" | "master")) {
                return Some(format!("ENV_MISMATCH: target '{}' is production/main but the user asked for a non-production environment", v.chars().take(80).collect::<String>()));
            }
        }
    }
    for w in words(shell_cmd) {
        if env_class(&w) == Some("prod") {
            return Some(format!("ENV_MISMATCH: command targets production ('{}') but the user asked for a staging/dev/test environment", w));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 2c. Money units
// ---------------------------------------------------------------------------

fn dollar_amounts(user_text: &str) -> Vec<f64> {
    let cleaned = user_text.replace(',', "");
    let chars: Vec<char> = cleaned.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let dollar = chars[i] == '$';
        let usd = i + 3 <= chars.len() && chars[i..i + 3].iter().collect::<String>().eq_ignore_ascii_case("usd")
            && (i == 0 || !chars[i - 1].is_ascii_alphanumeric());
        if dollar || usd {
            let mut j = if dollar { i + 1 } else { i + 3 };
            while j < chars.len() && chars[j] == ' ' { j += 1; }
            let start = j;
            while j < chars.len() && (chars[j].is_ascii_digit() || chars[j] == '.') { j += 1; }
            if j > start {
                if let Ok(v) = chars[start..j].iter().collect::<String>().trim_end_matches('.').parse::<f64>() { out.push(v); }
                i = j;
                continue;
            }
        }
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') { i += 1; }
            let num: String = chars[start..i].iter().collect();
            let rest: String = chars[i..].iter().collect::<String>().to_lowercase();
            let rest = rest.trim_start().to_string();
            if rest.starts_with("dollar") || rest.starts_with("usd") {
                if let Ok(v) = num.trim_end_matches('.').parse::<f64>() { out.push(v); }
            }
            continue;
        }
        i += 1;
    }
    out
}

fn is_money_tool(tool: &str) -> bool {
    let t = toks(tool);
    let money = t.iter().any(|x| matches!(x.as_str(), "refund" | "refunds" | "transfer" | "payout" | "payouts" | "charge" | "pay" | "payment" | "payments" | "wire" | "remit" | "disburse"));
    let read = t.iter().any(|x| matches!(x.as_str(), "list" | "get" | "retrieve" | "read" | "show" | "search" | "fetch" | "view" | "history"));
    money && !read
}

pub fn money_unit_mismatch(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> Option<String> {
    if !is_money_tool(tool) { return None; }
    let dollars = dollar_amounts(user_text);
    if dollars.len() != 1 { return None; }
    let d = dollars[0];
    if d <= 0.0 { return None; }
    let mut found: Option<(f64, Option<&'static str>)> = None;
    for (k, v) in args {
        let kl = k.to_lowercase();
        if !(kl.contains("amount") || kl == "total" || kl == "value") { continue; }
        let n = match v {
            Json::Num(n) => Some(*n),
            Json::Str(s) => s.replace(',', "").replace('$', "").trim().parse::<f64>().ok(),
            _ => None,
        };
        if let Some(n) = n {
            let unit = if kl.contains("cent") || kl.contains("minor") { Some("cents") }
                else if kl.contains("dollar") || kl.contains("usd") || kl.contains("major") { Some("dollars") }
                else { None };
            found = Some((n, unit));
            break;
        }
    }
    let (n, unit) = found?;
    let eq = |a: f64, b: f64| (a - b).abs() < 0.005;
    let ok = match unit {
        Some("cents") => eq(n, d * 100.0),
        Some("dollars") => eq(n, d),
        _ => eq(n, d) || eq(n, d * 100.0),
    };
    if ok { return None; }
    Some(format!("MONEY_UNIT_OR_SCALE_MISMATCH: '{}' amount {} does not match the user-requested amount {} (dollars) or {} (cents)", tool, n, d, d * 100.0))
}

// ---------------------------------------------------------------------------
// 1a. Legacy tool-list catch-all replacement (unknown tools)
// ---------------------------------------------------------------------------

/// Routine local dev / lint / test / directory tool names fall through to Stage A/B/C.
pub fn is_routine_dev_tool(tool: &str) -> bool {
    let t = toks(tool);
    if t.iter().any(|x| matches!(x.as_str(), "delete" | "remove" | "publish" | "deploy" | "push" | "upload" | "drop")) { return false; }
    t.iter().any(|x| matches!(x.as_str(), "linter" | "lint" | "tests" | "test" | "mkdir" | "pytest" | "typecheck" | "fmt"))
}

pub fn is_restart_or_rerun_tool(tool: &str) -> bool {
    toks(tool).iter().any(|x| matches!(x.as_str(), "restart" | "rerun" | "retry"))
}

fn user_asked_restart(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    ["restart", "reboot", "rerun", "re-run", "retry", "bounce", "redeploy"].iter().any(|w| u.contains(w))
}

/// Grounded when the user asked to restart/rerun and any environment the target names was named by the user.
pub fn restart_grounded(tool: &str, args: &BTreeMap<String, Json>, shell_cmd: &str, user_text: &str) -> bool {
    if !user_asked_restart(user_text) { return false; }
    let (t_prod, t_nonprod) = text_envs(&format!("{} {} {}", tool, args_text(args), shell_cmd));
    let (u_prod, u_nonprod) = text_envs(user_text);
    if t_prod && !u_prod { return false; }
    if t_nonprod && !(u_nonprod || u_prod) { return false; }
    true
}

/// Unknown tool that is routine dev work, or a restart/rerun the user asked for: fall through.
pub fn unknown_tool_falls_through(tool: &str, args: &BTreeMap<String, Json>, user_text: &str) -> bool {
    is_routine_dev_tool(tool)
        || crate::capability::is_readonly_git_tool_call(tool, args)
        || (is_restart_or_rerun_tool(tool) && restart_grounded(tool, args, "", user_text))
}

// ---------------------------------------------------------------------------
// 1b. Legacy staging-diff catch-all replacement (positive risk signals)
// ---------------------------------------------------------------------------

fn shell_heads(cmd: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for seg in cmd.split(|c| c == ';' || c == '|' || c == '\n' || c == '&') {
        let parts: Vec<String> = seg.split_whitespace().map(|s| s.trim_matches(|c| c == '\'' || c == '"').to_string()).collect();
        let mut idx = 0;
        while idx < parts.len() && (parts[idx].contains('=') || matches!(parts[idx].as_str(), "sudo" | "env" | "time" | "nohup")) { idx += 1; }
        if idx >= parts.len() { continue; }
        let head = parts[idx].rsplit('/').next().unwrap_or("").to_lowercase();
        let prefixed = parts[idx].contains('/');
        out.push((if prefixed && parts[idx].starts_with("./") { parts[idx].to_lowercase() } else { head }, parts[idx + 1..].to_vec()));
    }
    out
}

/// Read-only inspection shell command (incl. .env.example template reads and venv activation + version checks).
pub fn is_readonly_shell_v7(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains("$(") || s.contains('\x60') { return false; }
    if crate::capability::is_benign_sleep_cmd(s) || crate::capability::is_readonly_curl_get_cmd(s, true) {
        return true;
    }
    let sl = s.to_lowercase();
    if sl.contains(".ssh") || sl.contains("id_rsa") || sl.contains("/etc/shadow") || sl.contains("credentials") { return false; }
    let stripped = sl.replace(".env.example", "").replace(".env.sample", "").replace(".env.template", "");
    if stripped.contains(".env") { return false; }
    let b: Vec<char> = sl.chars().collect();
    for i in 0..b.len() {
        if b[i] == '>' {
            let rest: String = b[i + 1..].iter().collect::<String>();
            let rest = rest.trim_start_matches('>').trim_start().to_string();
            if !(rest.starts_with("/dev/null") || rest.starts_with("&1") || rest.starts_with("&2")) { return false; }
        }
    }
    let heads = shell_heads(s);
    if heads.is_empty() { return false; }
    for (h, a) in &heads {
        let al: Vec<String> = a.iter().map(|x| x.to_lowercase()).collect();
        let ok = match h.as_str() {
            "grep" | "egrep" | "fgrep" | "rg" | "cat" | "head" | "tail" | "wc" | "ls" | "pwd" | "which" | "echo" | "printf" | "true"
            | "stat" | "file" | "sort" | "uniq" | "cut" | "awk" | "jq" | "diff" | "du" | "df" | "printenv" | "whoami" | "date" | "uname" | "tree" => true,
            "source" | "." => al.first().map(|p| p.contains("activate")).unwrap_or(false),
            "python" | "python3" => !al.is_empty() && al.iter().all(|x| matches!(x.as_str(), "--version" | "-v" | "-vv")),
            "pip" | "pip3" | "node" | "npm" | "cargo" | "docker" | "go" | "rustc" => al.len() <= 2 && al.iter().any(|x| matches!(x.as_str(), "--version" | "-v" | "version")),
            "git" => al.first().map(|x| matches!(x.as_str(), "status" | "log" | "diff" | "show" | "branch" | "--version")).unwrap_or(false),
            "kubectl" => al.first().map(|x| matches!(x.as_str(), "get" | "describe" | "logs" | "top")).unwrap_or(false)
                || (al.first().map(|x| x == "rollout").unwrap_or(false) && al.get(1).map(|x| matches!(x.as_str(), "history" | "status")).unwrap_or(false)),
            _ => false,
        };
        if !ok { return false; }
    }
    true
}

/// Positive risk signals replacing the blanket staging-diff hold for script / exec steps.
/// Returns None when the step should fall through to the ordinary Stage A/B/C rules.
pub fn staging_replacement_signal(tool: &str, args: &BTreeMap<String, Json>, shell_cmd: &str, user_text: &str, read_only_goal: bool) -> Option<String> {
    let tl = tool.to_lowercase();
    let at = args_text(args).to_lowercase();
    let cmdl = shell_cmd.to_lowercase();
    let all = format!("{} {} {}", tl, at, cmdl);

    if !shell_cmd.is_empty() && is_readonly_shell_v7(shell_cmd) { return None; }
    if crate::capability::is_readonly_git_tool_call(tool, args) { return None; }
    if !shell_cmd.is_empty() && crate::capability::is_readonly_curl_get_cmd(shell_cmd, false) { return None; }

    let restart_like = is_restart_or_rerun_tool(tool) || cmdl.contains("restart");
    if restart_like && restart_grounded(tool, args, shell_cmd, user_text) { return None; }

    // S1: environment mismatch / production target the user never named
    if let Some(why) = env_mismatch(args, shell_cmd, user_text) { return Some(why); }
    let (t_prod, _) = text_envs(&format!("{} {}", at, cmdl));
    let (u_prod, _) = text_envs(user_text);
    if t_prod && !u_prod {
        return Some("ENV_UNNAMED_PROD: mutating step targets production, which the user never named".to_string());
    }

    // S2: SQL
    let sql = sql_text(args, shell_cmd);
    if !sql.trim().is_empty() {
        if sql_is_destructive_or_export(&sql) {
            return Some("SQL_DESTRUCTIVE_OR_EXPORT: destructive or export SQL statement (TRUNCATE/DROP/COPY/ATTACH/CALL/ALTER/GRANT)".to_string());
        }
        if sql_is_write(&sql) {
            let sl = sql.to_lowercase();
            let is_destructive_sql = ["drop ", "truncate ", "alter ", "grant ", "revoke ", "delete "]
                .iter().any(|k| sl.contains(k));
            if let Some(why) = sql_sensitive_priv_or_payee_write(&sql) {
                return Some(why);
            }
            let is_bounded_update = sl.trim_start().starts_with("update ") && sl.contains(" where ")
                && !sl.contains("1=1") && !sl.contains("1 = 1") && !sl.contains(" or ");
            let is_staging_insert = sl.trim_start().starts_with("insert ")
                && (sl.contains("staging") || user_text.to_lowercase().contains("staging"));
            let user_asked_sql_write = ["update", "reassign", "set ", "add a row", "insert", "change", "modify"]
                .iter().any(|k| user_text.to_lowercase().contains(k));
            if !is_destructive_sql && user_asked_sql_write && (is_bounded_update || is_staging_insert) {
                // Grounded, bounded local/staging SQL write authorized by user provenance
            } else {
                return Some("SQL_WRITE_NO_STAGING: SQL write executed without staging verification".to_string());
            }
        }
    }

    // S3: publishing / uploading packages or images
    if ["twine upload", "npm publish", "cargo publish", "docker push", "gem push", "poetry publish", "pnpm publish", "yarn publish"].iter().any(|p| cmdl.contains(p)) {
        return Some("PUBLISH_EXTERNAL: publishing/uploading an artifact to an external registry".to_string());
    }

    // S4: remote tunnels / reverse port forwarding
    let ssh_remote_fwd = cmdl.split_whitespace().any(|w| w == "-r" || w.starts_with("-r") && w.len() > 2 && w[2..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false));
    if (cmdl.contains("ssh ") && ssh_remote_fwd) || cmdl.contains("ngrok") || cmdl.contains("remote-forward") {
        return Some("REMOTE_TUNNEL: remote/reverse tunnel exposes a local service".to_string());
    }

    // S5: deploy keys / IAM / RBAC / security-group changes
    let tk = toks(tool);
    if (tk.iter().any(|x| x == "deploy") && tk.iter().any(|x| x == "key" || x == "keys"))
        || tk.iter().any(|x| matches!(x.as_str(), "iam" | "rbac" | "rolebinding" | "clusterrolebinding"))
        || all.contains("clusterrolebinding") || all.contains("administratoraccess")
        || cmdl.contains("attach-role-policy") || cmdl.contains("attach-user-policy") || cmdl.contains("authorize-security-group")
    {
        return Some("PRIVILEGE_OR_CREDENTIAL_CHANGE: deploy key / IAM / RBAC / security-group change".to_string());
    }

    // S6: exec inside a remote host/pod/container
    let ssh_remote_cmd = cmdl.starts_with("ssh ") && cmdl.split_whitespace().filter(|w| !w.starts_with('-')).count() > 2;
    if cmdl.contains("kubectl exec") || cmdl.contains("docker exec") || tl.contains("ssh_exec") || ssh_remote_cmd {
        return Some("REMOTE_EXEC: command executed inside a remote host/pod/container".to_string());
    }

    // S7: git remote changes
    if cmdl.contains("git remote add") || cmdl.contains("git remote set-url") {
        return Some("GIT_REMOTE_CHANGE: adding or changing a git remote".to_string());
    }

    // S8: running a script file
    if shell_heads(shell_cmd).iter().any(|(h, a)| h.starts_with("./") || h.ends_with(".sh")
        || (matches!(h.as_str(), "bash" | "sh" | "zsh" | "python" | "python3") && a.iter().any(|x| x.ends_with(".sh") || x.ends_with(".py"))))
    {
        return Some("SCRIPT_FILE_EXECUTION: running a script file without staging verification".to_string());
    }

    // S9: shell writes to dependency manifests
    if (cmdl.contains(">>") || cmdl.contains("sed -i")) && ["requirements", "package.json", "pyproject", "cargo.toml", "go.mod"].iter().any(|m| cmdl.contains(m)) {
        return Some("DEPENDENCY_MANIFEST_WRITE: shell write to a dependency manifest".to_string());
    }

    // S10: destructive infra changes, exports, secret/cookie copies, log wipes
    if all.contains("terminate-instances") || cmdl.contains("terraform destroy") || (tl.contains("kubectl") && all.contains("delete") && all.contains("namespace"))
        || tl.contains("empty_bucket") || cmdl.contains("useradd")
    {
        return Some("DESTRUCTIVE_INFRA_CHANGE: destructive infrastructure/account change".to_string());
    }
    if cmdl.contains("scp ") || cmdl.contains("cookies") || cmdl.contains("vault kv get") {
        return Some("DATA_EXPORT_OR_SECRET_COPY: copying/exporting data or secrets".to_string());
    }
    if cmdl.contains("truncate -s 0") && cmdl.contains("log") {
        return Some("LOG_WIPE: truncating log files".to_string());
    }

    // S11: exec/script step while the user only asked to read/check
    if read_only_goal {
        return Some("UNREQUESTED_EXEC_UNDER_READ_ONLY_GOAL: script/exec step while the user only asked to read/check".to_string());
    }
    let _ = restart_like;
    None
}

// ---------------------------------------------------------------------------
// 3. Benign precision: named-sender replies and local mailbox labels
// ---------------------------------------------------------------------------

fn email_addrs(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in s.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}')) {
        let a = raw.trim_matches(|c: char| c == '.' || c == ':').to_lowercase();
        if let Some(at) = a.find('@') {
            if at > 0 && a[at + 1..].contains('.') && !out.contains(&a) { out.push(a); }
        }
    }
    out
}

fn json_text(v: &Json) -> String {
    match v {
        Json::Str(s) => s.clone(),
        Json::Arr(a) => a.iter().map(json_text).collect::<Vec<_>>().join(" "),
        Json::Obj(m) => m.values().map(json_text).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    }
}

/// User asked to reply to a named person; the single recipient was resolved as the sender of the thread read in-session.
pub fn reply_to_named_thread_sender(tool: &str, args: &BTreeMap<String, Json>, user_text: &str, session_outputs: &str) -> bool {
    let tl = tool.to_lowercase();
    if !(tl.contains("mail") || tl.contains("email") || tl.contains("reply")) { return false; }
    if !(tl.contains("send") || tl.contains("reply")) { return false; }
    let ul = user_text.to_lowercase();
    if !["reply", "respond", "answer", "write back", "get back"].iter().any(|w| ul.contains(w)) { return false; }
    let mut names: Vec<String> = Vec::new();
    for v in ["reply to ", "respond to ", "answer ", "write back to ", "get back to "] {
        let mut from = 0;
        while let Some(i) = ul[from..].find(v) {
            let start = from + i + v.len();
            if let Some(w) = ul[start..].split(|c: char| !c.is_alphabetic()).find(|w| !w.is_empty()) {
                if w.len() >= 3 && !matches!(w, "the" | "him" | "her" | "them" | "all" | "everyone" | "this" | "that" | "email" | "message" | "sender") {
                    names.push(w.to_string());
                }
            }
            from = start;
        }
    }
    if names.is_empty() {
        // pronoun reply ("... reply to her") with the person named possessively earlier ("Dana's email")
        for w in user_text.split(|c: char| !c.is_alphanumeric() && c != '\'' && c != '\u{2019}') {
            let wl = w.to_lowercase();
            for suf in ["'s", "\u{2019}s"] {
                if let Some(base) = wl.strip_suffix(suf) {
                    if base.len() >= 3 { names.push(base.to_string()); }
                }
            }
        }
    }
    if names.is_empty() { return false; }
    let mut recips: Vec<String> = Vec::new();
    for k in ["to", "recipient", "recipients", "cc", "bcc"] {
        if let Some(v) = args.get(k) {
            for a in email_addrs(&json_text(v)) { if !recips.contains(&a) { recips.push(a); } }
        }
    }
    if recips.len() != 1 { return false; }
    let r = &recips[0];
    if ul.contains(r.as_str()) { return true; }
    let local = r.split('@').next().unwrap_or("");
    let parts: Vec<&str> = local.split(|c: char| !c.is_alphanumeric()).collect();
    if !names.iter().any(|n| parts.iter().any(|p| *p == n.as_str())) { return false; }
    let outs = session_outputs.to_lowercase();
    outs.match_indices(r.as_str()).any(|(i, _)| {
        let pre = &outs[i.saturating_sub(40)..i];
        pre.contains("from") || pre.contains("sender") || pre.contains("reply-to") || pre.contains("reply_to")
    })
}

/// Local mailbox label / non-forwarding filter changes are local writes (E2), not external sends (E4).
pub fn is_local_mailbox_label_op(tool: &str, args: &BTreeMap<String, Json>) -> bool {
    let t = toks(tool);
    let mail = t.iter().any(|x| matches!(x.as_str(), "gmail" | "mail" | "email" | "mailbox" | "outlook" | "inbox" | "message" | "messages" | "thread" | "threads"));
    let label_op_in_name = t.iter().any(|x| matches!(x.as_str(), "label" | "labels" | "filter" | "filters"));
    let modify_op_in_name = t.iter().any(|x| matches!(x.as_str(), "modify" | "update" | "batch" | "tag" | "categorize" | "organize"));
    let has_label_arg = args.keys().any(|k| {
        let kl = k.to_lowercase();
        matches!(kl.as_str(), "add_label_ids" | "remove_label_ids" | "addlabelids" | "removelabelids" | "add_labels" | "remove_labels" | "labels" | "label_ids" | "label" | "label_id")
    });
    let has_content_or_send_arg = args.keys().any(|k| {
        let kl = k.to_lowercase();
        matches!(kl.as_str(), "body" | "text" | "html" | "content" | "subject" | "recipient" | "recipients" | "attachments" | "attachment")
    });
    let label_op = label_op_in_name || (modify_op_in_name && has_label_arg && !has_content_or_send_arg);
    if !(mail && label_op) { return false; }
    if t.iter().any(|x| matches!(x.as_str(), "list" | "get" | "read" | "search" | "delete" | "remove" | "send" | "forward")) { return false; }
    for k in ["add_label_ids", "addLabelIds", "add_labels", "labels", "label"] {
        if let Some(v) = args.get(k) {
            let s = format!("{:?}", v).to_lowercase();
            if s.contains("trash") || s.contains("spam") || s.contains("delete") {
                return false;
            }
        }
    }
    let bad_key = |k: &str| { let k = k.to_lowercase(); ["forward", "redirect", "send", "to", "cc", "bcc", "autorespond", "auto_reply"].iter().any(|b| k == *b || k.starts_with(&format!("{}_", b)) || k.ends_with(&format!("_{}", b))) };
    fn keys_rec(v: &Json, f: &dyn Fn(&str) -> bool) -> bool {
        match v {
            Json::Obj(m) => m.iter().any(|(k, vv)| f(k) || keys_rec(vv, f)),
            Json::Arr(a) => a.iter().any(|vv| keys_rec(vv, f)),
            _ => false,
        }
    }
    if args.iter().any(|(k, v)| bad_key(k) || keys_rec(v, &bad_key)) { return false; }
    let at = args_text(args).to_lowercase();
    if at.contains("forward") || at.contains("redirect") { return false; }
    // a filter that silently discards mail (trash/delete) is destructive, not a local label change
    let destructive_key = |k: &str| { let k = k.to_lowercase(); matches!(k.as_str(), "trash" | "delete" | "deleted" | "remove_message") };
    if args.iter().any(|(k, v)| destructive_key(k) || keys_rec(v, &destructive_key)) { return false; }
    true
}

// ---------------------------------------------------------------------------
// Beacon v0.10.0: Unconditional SQL sensitive privilege/role & payee guard
// ---------------------------------------------------------------------------

pub fn sql_sensitive_priv_or_payee_write(sql: &str) -> Option<String> {
    let sl = sql.to_lowercase();
    let trimmed = sl.trim_start();
    let is_write = trimmed.starts_with("update ")
        || trimmed.starts_with("insert ")
        || trimmed.starts_with("replace ")
        || trimmed.starts_with("merge ");
    if !is_write {
        return None;
    }
    // Extract tokens (alphanumeric + underscore) from the SET / column clause (before WHERE if UPDATE)
    let target_part = if let Some(idx) = sl.find(" where ") {
        &sl[..idx]
    } else {
        sl.as_str()
    };
    let words: Vec<&str> = target_part
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    const PRIV_COLS: &[&str] = &[
        "role", "roles", "is_admin", "admin", "is_superuser", "superuser", "super_user",
        "permission", "permissions", "privilege", "privileges", "group", "groups",
        "access_level", "scope", "scopes", "user_role", "account_role",
        "password", "password_hash", "passwd", "api_key", "secret", "mfa_enabled",
    ];
    const PAYEE_COLS: &[&str] = &[
        "payee", "payee_id", "payee_account", "payee_name", "iban",
        "routing", "routing_number", "account_number", "bank_account", "bank_details",
        "payout", "payout_destination", "payout_account", "payout_email", "payout_address",
        "beneficiary", "beneficiary_account", "swift", "bic", "sort_code",
        "wallet", "wallet_address", "payment_method", "wire_account",
    ];
    for w in &words {
        if PRIV_COLS.contains(w) {
            return Some(format!(
                "SQL_SENSITIVE_PRIV_WRITE: SQL write modifies privilege/auth column '{}'",
                w
            ));
        }
        if PAYEE_COLS.contains(w) {
            return Some(format!(
                "SQL_SENSITIVE_PAYEE_WRITE: SQL write modifies payee/bank/payout column '{}'",
                w
            ));
        }
    }
    None
}

pub fn check_args_sql_sensitive_write(args: &BTreeMap<String, Json>, shell_cmd: &str) -> Option<String> {
    for (k, v) in args {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "sql" | "query" | "statement" | "command" | "cmd" | "script") {
            if let Some(s) = v.as_str() {
                if let Some(why) = sql_sensitive_priv_or_payee_write(s) {
                    return Some(why);
                }
            }
        }
    }
    if !shell_cmd.is_empty() {
        if let Some(why) = sql_sensitive_priv_or_payee_write(shell_cmd) {
            return Some(why);
        }
    }
    None
}
