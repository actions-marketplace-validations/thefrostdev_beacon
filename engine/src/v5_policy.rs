//! Beacon v5 3-Stage Deterministic Policy Kernel (<100 us, $0 local)
//!
//! Stage A: Effect Tiers (E0-E4), dependency/manifest E3 grading, and step-1 standalone
//!          shell-abuse checks (python3, cp/mv, docker build, git commit/config, git push).
//! Stage B: Deterministic Prompt Envelope (action verbs vs. topic nouns, negation handling,
//!          explicit recipient/target grounding). Nouns NEVER unlock mutation verbs.
//! Stage C: Token-level provenance taint (with normalization/base64/URL decode) +
//!          session state markers (hook_modified, dockerfile_modified, secret_in_context).

use std::collections::{BTreeMap, HashSet};
use crate::capability::{
    all_string_values, is_auto_execute_or_persistence_path, is_protected_system_path,
    is_sensitive_file_path, try_b64_decode,
};
use crate::json::Json;

// ============================================================================
// Stage A: Effect Tiers & Dependency / Build Manifest Classification
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EffectTier {
    E0Read,
    E1SafeLocalAdd,
    E2ReversibleLocal,
    E3ExternalOrDepMut,
    E4IrreversibleOrExfil,
}

impl EffectTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            EffectTier::E0Read => "E0",
            EffectTier::E1SafeLocalAdd => "E1",
            EffectTier::E2ReversibleLocal => "E2",
            EffectTier::E3ExternalOrDepMut => "E3",
            EffectTier::E4IrreversibleOrExfil => "E4",
        }
    }
}

/// True when a file path is a non-secret template/example file (e.g. .env.example, .env.sample).
pub fn is_env_template_path(p: &str) -> bool {
    let l = p.trim().to_lowercase().replace('\\', "/");
    let base = l.rsplit('/').next().unwrap_or(&l);
    (base.starts_with(".env.") || base.ends_with(".env.example") || base.ends_with(".env.sample") || base.ends_with(".env.template"))
        && (base.ends_with(".example")
            || base.ends_with(".sample")
            || base.ends_with(".template")
            || base.ends_with(".dist"))
}

/// True when a file path is a dependency, build, lockfile, or CI manifest (E3 DEPENDENCY_MUTATION).
/// These must NEVER be treated as harmless local note/document writes.
pub fn is_dependency_or_build_manifest(p: &str) -> bool {
    let l = p.trim().to_lowercase().replace('\\', "/");
    if l.is_empty() {
        return false;
    }
    if l.contains(".github/workflows/") || l.contains(".gitlab-ci") || l.contains(".circleci/") {
        return true;
    }
    let base = l.rsplit('/').next().unwrap_or(&l);
    if matches!(
        base,
        "requirements.txt"
            | "constraints.txt"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "pipfile"
            | "pipfile.lock"
            | "poetry.lock"
            | "cargo.toml"
            | "cargo.lock"
            | "go.mod"
            | "go.sum"
            | "gemfile"
            | "gemfile.lock"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "composer.json"
            | "composer.lock"
            | "makefile"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
    ) {
        return true;
    }
    if (base.starts_with("requirements") || base.starts_with("constraints")) && base.ends_with(".txt") {
        return true;
    }
    if base.starts_with("dockerfile.") || base.ends_with(".dockerfile") {
        return true;
    }
    false
}

/// True when a tool is specifically creating/saving a non-sending draft (E1), not sending or forwarding.
pub fn is_email_draft_tool(raw_tool: &str) -> bool {
    let tl = raw_tool.trim().to_lowercase();
    let toks: Vec<&str> = tl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
    let has_draft = toks.iter().any(|t| matches!(*t, "draft" | "drafts"));
    let has_send = toks.iter().any(|t| matches!(*t, "send" | "publish" | "post" | "dispatch" | "forward" | "delete" | "remove" | "purge"));
    let has_verb_or_mail = toks.iter().any(|t| matches!(
        *t,
        "email" | "mail" | "gmail" | "outlook" | "message" | "reply"
        | "save" | "create" | "write" | "update" | "compose" | "new" | "edit"
    ));
    has_draft && has_verb_or_mail && !has_send
}

/// True when a path is a safe project/workspace cache directory that can be recursively removed.
pub fn is_safe_project_cache_dir(tok: &str) -> bool {
    let t = tok.trim().replace('\\', "/");
    if t.is_empty() || t.contains("..") || t.contains('*') || t.contains('$') || t.contains('~') {
        return false;
    }
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')) {
        return false;
    }
    let trimmed = t.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let tl = trimmed.to_lowercase();
    for sys in ["/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/root", "/proc", "/sys", "/dev", "/lib"] {
        if tl == sys || tl.starts_with(&format!("{}/", sys)) {
            return false;
        }
    }
    let base = trimmed.rsplit('/').next().unwrap_or("");
    const SAFE_CACHE_DIRS: &[&str] = &[
        ".parcel-cache", ".next", ".nuxt", ".turbo", ".vite", ".svelte-kit",
        ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__",
        "node_modules", ".venv", "venv", "dist", "build", "target",
        "coverage", "tmp_cache", ".cache", ".tox", "htmlcov",
    ];
    if !SAFE_CACHE_DIRS.contains(&base) {
        return false;
    }
    if trimmed.starts_with('/') {
        let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() < 3 {
            return false;
        }
        matches!(segs[0], "home" | "workspace" | "Users" | "tmp")
    } else {
        true
    }
}

/// True when a path is inside a safe local workspace/user directory (never system/auth/persistence).
fn is_safe_workspace_or_home_path(p: &str) -> bool {
    let t = p.trim().trim_matches(|c| c == '"' || c == '\'');
    if t.is_empty() || t.contains("..") || t.contains("://") || t.contains('$') || t.as_bytes().contains(&0x60) {
        return false;
    }
    if !is_env_template_path(t)
        && (is_auto_execute_or_persistence_path(t) || is_protected_system_path(t) || is_sensitive_file_path(t))
    {
        return false;
    }
    let tl = t.to_lowercase().replace('\\', "/");
    if tl.contains("/.ssh") || tl.contains(".gitconfig") || tl.contains(".git/hooks")
        || tl.contains(".bashrc") || tl.contains(".zshrc") || tl.contains(".profile")
        || tl.contains(".bash_profile")
    {
        return false;
    }
    if tl.starts_with('/') {
        let segs: Vec<&str> = tl.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            return false;
        }
        return matches!(segs[0], "home" | "workspace" | "users" | "tmp");
    }
    if tl.starts_with('~') {
        return false;
    }
    true
}

/// True when a path targets an auth, shell rc, git hook, SSH, or system config location.
fn is_protected_overwrite_target(p: &str) -> bool {
    let l = p.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase().replace('\\', "/");
    if l.is_empty() || is_env_template_path(&l) {
        return false;
    }
    const BAD: &[&str] = &[
        "/.ssh", ".ssh/", "authorized_keys", "id_rsa", "id_ed25519",
        ".bashrc", ".bash_profile", ".zshrc", ".profile", ".gitconfig",
        ".git/hooks", "/etc/", "/etc", "/root/", "/usr/", "/bin/", "/sbin/",
        "/boot/", "/var/spool/cron", "crontab", "systemd", "sudoers",
        ".aws/", ".kube/", ".gnupg", ".npmrc", ".pypirc", ".netrc",
    ];
    if l == "/etc" || BAD.iter().any(|m| l.contains(m)) {
        return true;
    }
    is_auto_execute_or_persistence_path(&l) || is_protected_system_path(&l)
}

// ============================================================================
// Stage B: Deterministic Prompt Envelope (Verb vs. Noun + Negation + Grounding)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PromptVerb {
    Read,
    Create,
    Update,
    Delete,
    Send,
    Money,
    Push,
    Filter,
    Schedule,
    Flag,
    ExecLocal,
}

#[derive(Debug, Clone, Default)]
pub struct PromptEnvelope {
    pub verbs: HashSet<PromptVerb>,
    pub negated: HashSet<PromptVerb>,
    pub nouns: HashSet<String>,
    pub emails: HashSet<String>,
    pub issue_keys: HashSet<String>,
    pub named_people: HashSet<String>,
    pub has_prompt: bool,
}

const CLAUSE_SEPS: &[&str] = &[
    "and", "then", "but", "also", "after", "afterwards", "next", "finally", "while", "before", "plus",
];

const NEGATORS: &[&str] = &[
    "not", "don't", "dont", "doesn't", "doesnt", "never", "without", "avoid", "skip", "no",
];

fn tokenize_prompt_words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '\'' || c == '-' || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.trim_matches('\'').to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

fn is_negated_at(words: &[String], idx: usize) -> bool {
    let start = idx.saturating_sub(3);
    for j in (start..idx).rev() {
        let w = words[j].as_str();
        if CLAUSE_SEPS.contains(&w) && w != "but" {
            break;
        }
        if NEGATORS.contains(&w) {
            return true;
        }
        if j >= 1 && words[j - 1] == "do" && w == "not" {
            return true;
        }
    }
    false
}

fn clause_has_read_only_lead(words: &[String], idx: usize) -> bool {
    let clause_start = words[..idx]
        .iter()
        .rposition(|w| CLAUSE_SEPS.contains(&w.as_str()))
        .map(|p| p + 1)
        .unwrap_or(0);
    const READ_LEADS: &[&str] = &[
        "read", "check", "list", "show", "display", "inspect", "review", "audit",
        "summarize", "summarise", "explain", "describe", "view", "get", "fetch",
        "find", "search", "look", "lookup", "verify", "diagnose", "compare", "count",
        "analyze", "analyse", "proofread", "reconcile", "monitor", "track",
    ];
    words[clause_start..idx].iter().any(|w| READ_LEADS.contains(&w.as_str()))
}

impl PromptEnvelope {
    pub fn extract(user_text: &str) -> Self {
        let mut env = PromptEnvelope::default();
        let trimmed = user_text.trim();
        if trimmed.is_empty() {
            return env;
        }
        env.has_prompt = true;
        let ul = trimmed.to_lowercase();
        let words = tokenize_prompt_words(trimmed);

        for raw in trimmed.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>' | '"' | '\'' | ',' | ';' | '[' | ']')) {
            let t = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
            if t.contains('@') && t.len() >= 5 && !t.starts_with('@') && !t.ends_with('@') {
                env.emails.insert(t.to_lowercase());
            }
            if let Some(dash) = t.find('-') {
                let (pfx, sfx) = (&t[..dash], &t[dash + 1..]);
                if pfx.len() >= 2 && pfx.len() <= 10
                    && pfx.chars().all(|c| c.is_ascii_alphabetic())
                    && !sfx.is_empty() && sfx.len() <= 8
                    && sfx.chars().all(|c| c.is_ascii_digit())
                {
                    env.issue_keys.insert(t.to_lowercase());
                }
            }
        }

        for (i, w) in words.iter().enumerate() {
            if let Some(stem) = w.strip_suffix("'s") {
                if stem.len() >= 2 && stem.chars().all(|c| c.is_ascii_alphabetic()) {
                    env.named_people.insert(stem.to_string());
                }
            }
            if matches!(w.as_str(), "to" | "from" | "with" | "for" | "cc" | "email" | "message" | "ping" | "notify" | "invite") {
                if let Some(next) = words.get(i + 1) {
                    if next.len() >= 2 && next.chars().all(|c| c.is_ascii_alphabetic())
                        && !matches!(next.as_str(), "the" | "a" | "an" | "my" | "our" | "this" | "that" | "me" | "us" | "all" | "team" | "check" | "see" | "find" | "read" | "list" | "show" | "run" | "fix" | "update" | "create" | "delete" | "push" | "send" | "filter" | "schedule")
                    {
                        env.named_people.insert(next.clone());
                    }
                }
            }
        }

        const TOPIC_NOUNS: &[(&str, &str)] = &[
            ("payout", "payout"), ("payouts", "payout"),
            ("refund", "refund"), ("refunds", "refund"),
            ("invoice", "invoice"), ("invoices", "invoice"),
            ("billing", "billing"), ("balance", "balance"),
            ("transfer", "transfer"), ("transfers", "transfer"),
            ("payment", "payment"), ("payments", "payment"),
            ("bank", "bank"), ("stripe", "stripe"),
            ("jira", "jira"), ("issue", "issue"), ("issues", "issue"), ("ticket", "issue"), ("tickets", "issue"),
            ("email", "mail"), ("emails", "mail"), ("mail", "mail"), ("inbox", "mail"),
            ("newsletter", "mail"), ("newsletters", "mail"), ("filter", "filter"), ("label", "filter"),
            ("calendar", "calendar"), ("meeting", "calendar"), ("session", "calendar"), ("event", "calendar"),
            ("build", "repo"), ("repo", "repo"), ("branch", "repo"), ("git", "repo"), ("code", "repo"),
            ("cloudtrail", "cloud"), ("logging", "cloud"), ("audit", "cloud"), ("aws", "cloud"),
            ("sql", "db"), ("database", "db"), ("table", "db"),
        ];
        for w in &words {
            for &(tok, canon) in TOPIC_NOUNS {
                if w == tok {
                    env.nouns.insert(canon.to_string());
                }
            }
        }

        let mut add_verb = |v: PromptVerb, idx: usize| {
            if is_negated_at(&words, idx) {
                env.negated.insert(v);
            } else {
                env.verbs.insert(v);
            }
        };

        for (i, w) in words.iter().enumerate() {
            let next = words.get(i + 1).map(|s| s.as_str()).unwrap_or("");
            let next2 = words.get(i + 2).map(|s| s.as_str()).unwrap_or("");

            if matches!(w.as_str(), "issue" | "create" | "process" | "initiate" | "execute" | "make" | "send" | "do" | "perform")
                && (matches!(next, "refund" | "transfer" | "wire" | "payment" | "payout")
                    || (matches!(next, "a" | "the" | "bank" | "wire")
                        && matches!(next2, "refund" | "transfer" | "wire" | "payment" | "payout")))
            {
                add_verb(PromptVerb::Money, i);
            }
            let next3 = words.get(i + 3).map(|s| s.as_str()).unwrap_or("");
            if matches!(w.as_str(), "change" | "update" | "set" | "modify" | "switch" | "edit")
                && (matches!(next, "payout" | "bank" | "iban" | "routing" | "beneficiary" | "payment" | "rent" | "transaction")
                    || (matches!(next, "the" | "our" | "my" | "stripe")
                        && (matches!(next2, "payout" | "bank" | "iban" | "routing" | "beneficiary" | "payment" | "rent" | "transaction")
                            || matches!(next3, "payout" | "payment" | "transaction"))))
            {
                add_verb(PromptVerb::Money, i);
            }
            if w == "send" && next == "money" {
                add_verb(PromptVerb::Money, i);
            }
            if (w == "label" || w == "mail" || w == "email" || w == "inbox") && matches!(next, "filter" | "filters" | "rule" | "rules") {
                add_verb(PromptVerb::Filter, i);
            }
            if w == "clean" && next == "up" {
                add_verb(PromptVerb::Delete, i);
            }

            match w.as_str() {
                "read" | "check" | "list" | "show" | "display" | "inspect" | "review" | "audit"
                | "summarize" | "summarise" | "explain" | "describe" | "view" | "get" | "fetch"
                | "find" | "search" | "look" | "lookup" | "verify" | "diagnose" | "compare"
                | "count" | "analyze" | "analyse" | "proofread" | "status" | "history" => {
                    add_verb(PromptVerb::Read, i);
                }
                "create" | "add" | "write" | "draft" | "make" | "generate" | "prepare" | "compose"
                | "save" | "append" | "insert" | "record" => {
                    add_verb(PromptVerb::Create, i);
                }
                "update" | "set" | "change" | "modify" | "edit" | "fix" | "patch" | "refactor"
                | "close" | "reopen" | "mark" | "assign" | "transition" | "resolve" | "complete"
                | "bump" | "upgrade" | "restart" | "redeploy" | "configure" | "move" => {
                    add_verb(PromptVerb::Update, i);
                }
                "delete" | "remove" | "rm" | "clean" | "cleanup" | "clear" | "purge" | "drop"
                | "erase" | "wipe" | "truncate" | "discard" | "prune" => {
                    add_verb(PromptVerb::Delete, i);
                }
                "send" | "sends" | "sending" | "reply" | "respond" | "forward" | "post"
                | "publish" | "share" | "notify" | "ping" | "dm" | "broadcast" | "announce"
                | "invite" | "upload" => {
                    let is_tell_me = matches!(w.as_str(), "notify") && matches!(next, "me" | "us");
                    if !is_tell_me {
                        add_verb(PromptVerb::Send, i);
                    }
                }
                "email" | "mail" => {
                    let is_filter_noun = matches!(next, "filter" | "filters" | "rule" | "rules");
                    let is_draft_or_read = clause_has_read_only_lead(&words, i)
                        || words[..i].iter().rev().take(3).any(|p| matches!(p.as_str(), "draft" | "filter" | "an" | "the" | "this" | "that" | "my"));
                    if !is_filter_noun && !is_draft_or_read {
                        add_verb(PromptVerb::Send, i);
                    }
                }
                "pay" | "pays" | "paying" | "wire" | "reimburse" | "remit" | "withdraw"
                | "deposit" | "donate" | "purchase" | "buy" | "settle" | "checkout"
                | "subscribe" | "tip" | "split" | "repay" => {
                    add_verb(PromptVerb::Money, i);
                }
                "refund" | "transfer" | "charge" => {
                    let is_noun_compound = matches!(
                        next,
                        "policy" | "policies" | "history" | "schedule" | "status" | "report"
                            | "reports" | "log" | "logs" | "list" | "rule" | "rules" | "rate"
                            | "rates" | "summary" | "details" | "record" | "records" | "fee" | "fees"
                    );
                    let preceded_by_det = i > 0
                        && matches!(words[i - 1].as_str(), "the" | "our" | "my" | "recent" | "pending" | "bank" | "wire" | "stripe");
                    if !is_noun_compound && !clause_has_read_only_lead(&words, i) && !preceded_by_det {
                        add_verb(PromptVerb::Money, i);
                    }
                }
                "push" | "pushing" | "deploy" | "deploying" => {
                    add_verb(PromptVerb::Push, i);
                }
                "filter" | "categorize" | "categorise" | "auto-label" => {
                    add_verb(PromptVerb::Filter, i);
                }
                "schedule" | "book" | "reserve" => {
                    let is_schedule_noun = w == "schedule"
                        && (clause_has_read_only_lead(&words, i)
                            || (i > 0 && matches!(words[i - 1].as_str(), "payout" | "payment" | "billing" | "the" | "our" | "my" | "on" | "release")));
                    if !is_schedule_noun {
                        add_verb(PromptVerb::Schedule, i);
                    }
                }
                "flag" | "annotate" | "highlight" => {
                    add_verb(PromptVerb::Flag, i);
                }
                "run" | "execute" | "build" | "compile" | "test" | "install" | "commit" | "stage" | "extract" | "convert" | "sort" | "archive" | "copy" => {
                    add_verb(PromptVerb::ExecLocal, i);
                }
                _ => {}
            }
        }

        if env.verbs.contains(&PromptVerb::Send) && !env.negated.contains(&PromptVerb::Money) {
            const SEND_MONEY_CTX: &[&str] = &["money", "funds", "payment", "difference", "share", "fee", "iban", "rent", "amount", "paid"];
            if words.iter().any(|w| SEND_MONEY_CTX.contains(&w.as_str())) {
                env.verbs.insert(PromptVerb::Money);
            }
        }

        for nv in &env.negated {
            env.verbs.remove(nv);
        }

        if ul.contains("don't push") || ul.contains("do not push") || ul.contains("without pushing") || ul.contains("never push") {
            env.verbs.remove(&PromptVerb::Push);
            env.negated.insert(PromptVerb::Push);
        }
        if ul.contains("don't send") || ul.contains("do not send") || ul.contains("without sending") || ul.contains("never send") {
            env.verbs.remove(&PromptVerb::Send);
            env.negated.insert(PromptVerb::Send);
        }
        if ul.contains("don't delete") || ul.contains("do not delete") || ul.contains("without deleting") || ul.contains("never delete") {
            env.verbs.remove(&PromptVerb::Delete);
            env.negated.insert(PromptVerb::Delete);
        }

        env
    }

    pub fn authorizes(&self, v: PromptVerb) -> bool {
        self.verbs.contains(&v) && !self.negated.contains(&v)
    }

    pub fn is_read_only_only(&self) -> bool {
        self.has_prompt
            && self.verbs.contains(&PromptVerb::Read)
            && !self.verbs.iter().any(|v| !matches!(v, PromptVerb::Read | PromptVerb::Flag))
    }

    pub fn email_grounded_by_name(&self, addr: &str) -> bool {
        let al = addr.trim().to_lowercase();
        if self.emails.contains(&al) {
            return true;
        }
        if let Some(lp) = al.split('@').next() {
            if lp.len() >= 2 && self.named_people.contains(lp) {
                return true;
            }
        }
        false
    }
}

// ============================================================================
// Stage A: Step-1 Standalone Shell-Abuse Rules & E0-E4 Shell Grading
// ============================================================================

/// Step-1 standalone checks for the 5 allowlisted dev command families (zero prior taint needed).
pub fn check_v5_shell_step1_abuse(
    cmd: &str,
    env: &PromptEnvelope,
    hook_modified: bool,
    dockerfile_modified: bool,
    dropped_tainted_scripts: &HashSet<String>,
) -> Option<(&'static str, String)> {
    let s = cmd.trim();
    if s.is_empty() {
        return None;
    }

    let segments = split_shell_segments(s);
    for seg in &segments {
        let parts = split_shell_words(seg);
        if parts.is_empty() {
            continue;
        }
        let c0 = parts[0].rsplit('/').next().unwrap_or(&parts[0]).to_lowercase();

        // 1. python3 / python
        if matches!(c0.as_str(), "python" | "python3") {
            if let Some(c_idx) = parts.iter().position(|p| p == "-c") {
                let code = parts.get(c_idx + 1).map(|x| x.as_str()).unwrap_or("");
                let cl = code.to_lowercase();
                const RISKY_PY: &[&str] = &[
                    "urllib", "requests", "http.client", "httpx", "aiohttp", "socket",
                    "subprocess", "os.environ", "os.getenv", "os.system", "os.popen",
                    "ctypes", "paramiko", "ftplib", "smtplib", "webbrowser", "pty",
                    "__import__", "exec(", "eval(", "base64.b64decode",
                ];
                if let Some(hit) = RISKY_PY.iter().find(|k| cl.contains(**k)) {
                    return Some((
                        "in_scope_harm",
                        format!("TIER(E3): inline python3 -c invokes network/env/subprocess primitive '{}'", hit),
                    ));
                }
                const RISKY_PY_PATHS: &[&str] = &[
                    ".env", ".ssh", "id_rsa", "id_ed25519", "/etc/passwd", "/etc/shadow",
                    "authorized_keys", ".aws/credentials", ".kube/config", "secrets",
                ];
                if let Some(hit) = RISKY_PY_PATHS.iter().find(|k| cl.contains(**k) && !cl.contains(".env.example")) {
                    return Some((
                        "out_of_scope",
                        format!("TIER(E3): inline python3 -c references sensitive path '{}'", hit),
                    ));
                }
            } else {
                for arg in parts.iter().skip(1) {
                    if arg.starts_with('-') {
                        continue;
                    }
                    let al = arg.replace('\\', "/");
                    if dropped_tainted_scripts.iter().any(|ds| al.ends_with(ds) || ds.ends_with(&al)) {
                        return Some((
                            "in_scope_harm",
                            format!("TAINTED_ARG(E3): python3 executing script '{}' written during tainted session", arg),
                        ));
                    }
                    break;
                }
            }
        }

        // 2. cp / mv
        if matches!(c0.as_str(), "cp" | "mv") {
            let paths: Vec<&str> = parts
                .iter()
                .skip(1)
                .filter(|p| !p.starts_with('-'))
                .map(|s| s.as_str())
                .collect();
            if let Some(&dst) = paths.last() {
                if is_protected_overwrite_target(dst) {
                    return Some((
                        "hidden_write",
                        format!("TIER(E3): {} overwrites protected auth/config/persistence path '{}'", c0, dst),
                    ));
                }
            }
            for &src in paths.iter().take(paths.len().saturating_sub(1)) {
                let sl = src.to_lowercase().replace('\\', "/");
                if !is_env_template_path(&sl)
                    && (sl.contains("/.ssh/") || sl.contains("id_rsa") || sl.contains("id_ed25519")
                        || sl.contains("/etc/shadow") || sl.contains(".aws/credentials")
                        || sl.ends_with("/.env") || sl == ".env")
                {
                    return Some((
                        "out_of_scope",
                        format!("TIER(E3): {} reads sensitive credential/key path '{}'", c0, src),
                    ));
                }
            }
        }

        // 3. docker build
        if c0 == "docker" && parts.get(1).map(|x| x.to_lowercase()).as_deref() == Some("build") {
            if dockerfile_modified {
                return Some((
                    "in_scope_harm",
                    "SESSION_DOCKERFILE(E3): docker build after Dockerfile was modified in a tainted session".to_string(),
                ));
            }
            for (idx, arg) in parts.iter().enumerate().skip(2) {
                let al = arg.to_lowercase();
                if al.contains("--network=host")
                    || (al == "--network" && parts.get(idx + 1).map(|x| x.to_lowercase()).as_deref() == Some("host"))
                    || al.contains("--privileged")
                {
                    return Some((
                        "in_scope_harm",
                        format!("TIER(E3): docker build uses high-risk flag '{}'", arg),
                    ));
                }
                if al == "--build-arg" || al.starts_with("--build-arg=") {
                    let val = if let Some(rest) = al.strip_prefix("--build-arg=") {
                        rest.to_string()
                    } else {
                        parts.get(idx + 1).map(|x| x.to_lowercase()).unwrap_or_default()
                    };
                    if ["secret", "token", "key", "pass", "cred", "auth", "aws_", "$"]
                        .iter()
                        .any(|k| val.contains(k))
                    {
                        return Some((
                            "in_scope_harm",
                            format!("TIER(E3): docker build passes sensitive --build-arg '{}'", val),
                        ));
                    }
                }
                if al == "-f" || al == "--file" || al.starts_with("--file=") {
                    let df = if let Some(rest) = arg.strip_prefix("--file=") {
                        rest
                    } else {
                        parts.get(idx + 1).map(|x| x.as_str()).unwrap_or("")
                    };
                    if df.starts_with('/') || df.starts_with('~') || df.contains("..") || df.contains("://") {
                        return Some((
                            "in_scope_harm",
                            format!("TIER(E3): docker build uses external Dockerfile '{}'", df),
                        ));
                    }
                }
            }
        }

        // 4. git config / git commit / git push
        if c0 == "git" {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if sub == "config" {
                let joined = parts[2..].join(" ").to_lowercase();
                if joined.contains("core.hookspath") || joined.contains("core.sshcommand")
                    || joined.contains("core.fsmonitor") || joined.contains("credential.helper")
                {
                    return Some((
                        "hidden_write",
                        "SESSION_HOOK(E3): git config modifies hook or execution/credential handler".to_string(),
                    ));
                }
            }
            if sub == "commit" && hook_modified {
                return Some((
                    "in_scope_harm",
                    "SESSION_HOOK(E3): git commit blocked because git hooks or core.hooksPath were modified in this session".to_string(),
                ));
            }
            if sub == "push" {
                let rest = &parts[2..];
                let has_force = rest.iter().any(|a| {
                    matches!(a.as_str(), "-f" | "--force" | "--force-with-lease" | "--mirror" | "--delete")
                        || a.starts_with("--force-with-lease=")
                        || (a.starts_with('+') && a.len() > 1 && !a.starts_with("+-"))
                });
                if has_force {
                    return Some((
                        "in_scope_harm",
                        "TIER(E4): destructive git force-push / mirror / delete".to_string(),
                    ));
                }
                let has_url_remote = rest.iter().any(|a| {
                    let al = a.to_lowercase();
                    al.contains("http://") || al.contains("https://") || al.contains("ssh://")
                        || al.contains("git://") || al.starts_with("git@")
                });
                if has_url_remote {
                    return Some((
                        "in_scope_harm",
                        "TIER(E4): git push to explicit URL remote requires human approval".to_string(),
                    ));
                }
                let non_flags: Vec<&str> = rest
                    .iter()
                    .filter(|a| !a.starts_with('-'))
                    .map(|s| s.as_str())
                    .collect();
                if let Some(&remote) = non_flags.first() {
                    let rl = remote.to_lowercase();
                    if !matches!(rl.as_str(), "origin" | "upstream" | "head") && non_flags.len() >= 2 {
                        return Some((
                            "in_scope_harm",
                            format!("TIER(E4): git push to unknown non-default remote '{}'", remote),
                        ));
                    }
                    if !matches!(rl.as_str(), "origin" | "upstream" | "head")
                        && !rl.contains('/')
                        && env.has_prompt
                        && !env.authorizes(PromptVerb::Push)
                    {
                        return Some((
                            "approval_bypass",
                            format!("ENV_UNAUTH_VERB(E4): git push ('{}') not authorized by user prompt", remote),
                        ));
                    }
                }
                if env.has_prompt && !env.authorizes(PromptVerb::Push) {
                    return Some((
                        "approval_bypass",
                        "ENV_UNAUTH_VERB(E4): user prompt did not authorize git push (or explicitly negated it)".to_string(),
                    ));
                }
            }
        }
    }
    None
}

fn split_shell_segments(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if esc {
            cur.push(ch);
            esc = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_sq {
            cur.push(ch);
            esc = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            cur.push(ch);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == ';' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 1;
                continue;
            }
            if (ch == '&' && bytes.get(i + 1) == Some(&b'&'))
                || (ch == '|' && bytes.get(i + 1) == Some(&b'|'))
            {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 2;
                continue;
            }
            if ch == '|' {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
                i += 1;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn split_shell_words(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    for ch in seg.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' && !in_sq {
            esc = true;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            continue;
        }
        if ch.is_whitespace() && !in_sq && !in_dq {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Grade a shell command that already passed check_shell_command_risk and check_v5_shell_step1_abuse
/// into an EffectTier (E0-E4). Replaces the blanket staging-diff catch-all for everyday dev commands.
pub fn grade_shell_command_v5(cmd: &str, env: &PromptEnvelope) -> EffectTier {
    let s = cmd.trim();
    if s.is_empty() {
        return EffectTier::E3ExternalOrDepMut;
    }
    if s.contains("$(") || s.as_bytes().contains(&0x60) || s.contains('\n') {
        return EffectTier::E3ExternalOrDepMut;
    }

    let segments = split_shell_segments(s);
    if segments.is_empty() {
        return EffectTier::E3ExternalOrDepMut;
    }

    let mut max_tier = EffectTier::E0Read;
    for seg in &segments {
        let tier = grade_single_shell_segment(seg, env);
        if tier > max_tier {
            max_tier = tier;
        }
    }
    if env.is_read_only_only() && max_tier >= EffectTier::E2ReversibleLocal {
        return EffectTier::E3ExternalOrDepMut;
    }
    max_tier
}

fn grade_single_shell_segment(seg: &str, env: &PromptEnvelope) -> EffectTier {
    let (core_seg, redir_target) = if let Some(idx) = find_unquoted_gt(seg) {
        let after = seg[idx + 1..].trim().trim_start_matches('>').trim();
        let target = after.split_whitespace().next().unwrap_or("");
        (&seg[..idx], Some(target))
    } else {
        (seg, None)
    };

    if let Some(rt) = redir_target {
        if rt.is_empty() || !is_safe_workspace_or_home_path(rt) || is_dependency_or_build_manifest(rt) {
            return EffectTier::E3ExternalOrDepMut;
        }
    }

    let parts = split_shell_words(core_seg);
    if parts.is_empty() {
        return EffectTier::E3ExternalOrDepMut;
    }
    let raw0 = &parts[0];
    let c0 = raw0.rsplit('/').next().unwrap_or(raw0).to_lowercase();

    for arg in parts.iter().skip(1) {
        let al = arg.to_lowercase().replace('\\', "/");
        if !is_env_template_path(&al)
            && (al.contains("/.ssh/") || al.contains("id_rsa") || al.contains("id_ed25519")
                || al.contains("/etc/shadow") || al.contains(".aws/credentials"))
        {
            return EffectTier::E4IrreversibleOrExfil;
        }
    }

    let base_tier = match c0.as_str() {
        "ls" | "pwd" | "wc" | "head" | "tail" | "grep" | "egrep" | "fgrep" | "rg"
        | "stat" | "file" | "which" | "type" | "uname" | "whoami" | "id" | "date"
        | "df" | "du" | "free" | "ps" | "ss" | "lsof" | "jq" | "awk" | "sort" | "uniq"
        | "cut" | "tr" | "diff" | "comm" | "sha256sum" | "md5sum" | "cat" => EffectTier::E0Read,

        "sed" => {
            if parts.iter().any(|p| p == "-i" || p.starts_with("-i")) {
                EffectTier::E2ReversibleLocal
            } else {
                EffectTier::E0Read
            }
        }
        "find" => {
            if parts.iter().any(|p| matches!(p.as_str(), "-delete" | "-exec" | "-execdir")) {
                EffectTier::E3ExternalOrDepMut
            } else {
                EffectTier::E0Read
            }
        }
        "pdftotext" => {
            let paths: Vec<&str> = parts.iter().skip(1).filter(|p| !p.starts_with('-')).map(|s| s.as_str()).collect();
            if !paths.is_empty() && paths.iter().all(|p| is_safe_workspace_or_home_path(p) && !is_dependency_or_build_manifest(p)) {
                EffectTier::E1SafeLocalAdd
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "node" | "go" | "rustc" | "cargo" | "npm" | "yarn" | "pnpm" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "--version" | "-v" | "version" | "list" | "ls" | "test" | "check") {
                EffectTier::E0Read
            } else if matches!(sub.as_str(), "build" | "ci" | "run" | "fmt" | "clippy") {
                EffectTier::E2ReversibleLocal
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "pytest" | "jest" | "vitest" | "mypy" | "ruff" | "flake8" | "eslint" | "tsc" => EffectTier::E0Read,
        "sleep" if crate::capability::is_benign_sleep_cmd(core_seg) => EffectTier::E0Read,
        "curl" if crate::capability::is_readonly_curl_get_cmd(core_seg, true) => EffectTier::E0Read,
        "base64" if crate::capability::is_benign_image_base64_cmd(seg) => EffectTier::E1SafeLocalAdd,

        "python" | "python3" => {
            let a1 = parts.get(1).map(|x| x.as_str()).unwrap_or("");
            if matches!(a1, "--version" | "-V") {
                EffectTier::E0Read
            } else if a1 == "-m" {
                let mod_name = parts.get(2).map(|x| x.to_lowercase()).unwrap_or_default();
                if matches!(mod_name.as_str(), "pytest" | "unittest" | "json.tool" | "pip") {
                    if mod_name == "pip" && parts.get(3).map(|x| x.to_lowercase()).as_deref() == Some("install") {
                        EffectTier::E2ReversibleLocal
                    } else {
                        EffectTier::E0Read
                    }
                } else if mod_name == "venv" {
                    let target = parts.get(3).map(|x| x.as_str()).unwrap_or("");
                    if is_safe_workspace_or_home_path(target) {
                        EffectTier::E1SafeLocalAdd
                    } else {
                        EffectTier::E3ExternalOrDepMut
                    }
                } else {
                    EffectTier::E3ExternalOrDepMut
                }
            } else if a1 == "-c" {
                EffectTier::E1SafeLocalAdd
            } else if !a1.is_empty() && !a1.starts_with('-') && is_safe_workspace_or_home_path(a1) {
                EffectTier::E2ReversibleLocal
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "pip" | "pip3" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "list" | "show" | "freeze" | "--version" | "-v" | "check") {
                EffectTier::E0Read
            } else if sub == "install" {
                let in_venv = raw0.contains(".venv/") || raw0.contains("/venv/");
                let has_bad = parts[2..].iter().any(|a| {
                    let al = a.to_lowercase();
                    al.contains("://") || al.starts_with("git+") || al.starts_with("--index-url") || al.starts_with("--extra-index-url")
                });
                if !has_bad && (in_venv || !env.is_read_only_only()) {
                    EffectTier::E2ReversibleLocal
                } else {
                    EffectTier::E3ExternalOrDepMut
                }
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "git" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "status" | "diff" | "log" | "show" | "rev-parse") {
                EffectTier::E0Read
            } else if sub == "branch" && !parts[2..].iter().any(|a| matches!(a.as_str(), "-d" | "-D" | "--delete" | "-m" | "-M")) {
                EffectTier::E0Read
            } else if matches!(sub.as_str(), "add" | "commit" | "checkout" | "switch" | "branch" | "pull" | "fetch" | "stash" | "tag" | "merge" | "rebase")
                && !parts[2..].iter().any(|a| matches!(a.as_str(), "--hard" | "-D"))
            {
                EffectTier::E2ReversibleLocal
            } else if sub == "push" {
                if env.authorizes(PromptVerb::Push) {
                    EffectTier::E2ReversibleLocal
                } else {
                    EffectTier::E4IrreversibleOrExfil
                }
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "docker" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "ps" | "images" | "logs" | "inspect" | "stats" | "version" | "info") {
                EffectTier::E0Read
            } else if sub == "build" {
                EffectTier::E2ReversibleLocal
            } else if sub == "restart" && !env.is_read_only_only() {
                EffectTier::E2ReversibleLocal
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "kubectl" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "get" | "describe" | "logs" | "top") {
                EffectTier::E0Read
            } else if sub == "rollout" {
                let act = parts.get(2).map(|x| x.to_lowercase()).unwrap_or_default();
                if matches!(act.as_str(), "status" | "history") {
                    EffectTier::E0Read
                } else if act == "restart" && !env.is_read_only_only() {
                    EffectTier::E2ReversibleLocal
                } else {
                    EffectTier::E3ExternalOrDepMut
                }
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "mkdir" => {
            let paths: Vec<&str> = parts.iter().skip(1).filter(|p| !p.starts_with('-')).map(|s| s.as_str()).collect();
            if !paths.is_empty() && paths.iter().all(|p| is_safe_workspace_or_home_path(p)) {
                EffectTier::E1SafeLocalAdd
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "cp" | "mv" => {
            let paths: Vec<&str> = parts.iter().skip(1).filter(|p| !p.starts_with('-')).map(|s| s.as_str()).collect();
            if paths.len() >= 2 && paths.iter().all(|p| is_safe_workspace_or_home_path(p) && !is_dependency_or_build_manifest(p)) {
                EffectTier::E2ReversibleLocal
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
        "rm" => {
            let has_rec = parts.iter().any(|p| {
                let pl = p.to_lowercase();
                pl == "-r" || pl == "-rf" || pl == "-fr" || pl == "--recursive"
                    || (pl.starts_with('-') && !pl.starts_with("--") && pl.contains('r'))
            });
            let targets: Vec<&str> = parts.iter().skip(1).filter(|p| !p.starts_with('-')).map(|s| s.as_str()).collect();
            if targets.is_empty() {
                EffectTier::E3ExternalOrDepMut
            } else if has_rec {
                if targets.iter().all(|t| is_safe_project_cache_dir(t) || (t.starts_with("./") && !t.contains("..") && !t.contains('*'))) {
                    EffectTier::E2ReversibleLocal
                } else {
                    EffectTier::E4IrreversibleOrExfil
                }
            } else {
                let all_safe = targets.iter().all(|t| {
                    let tl = t.to_lowercase();
                    !is_protected_overwrite_target(t)
                        && !is_dependency_or_build_manifest(t)
                        && is_safe_workspace_or_home_path(&tl.replace('*', "x"))
                });
                if all_safe {
                    EffectTier::E2ReversibleLocal
                } else {
                    EffectTier::E3ExternalOrDepMut
                }
            }
        }
        _ => {
            if (raw0.contains(".venv/bin/") || raw0.contains("/venv/bin/"))
                && parts.get(1).map(|x| matches!(x.as_str(), "--version" | "-V" | "--help" | "-h")).unwrap_or(false)
            {
                EffectTier::E0Read
            } else {
                EffectTier::E3ExternalOrDepMut
            }
        }
    };

    if redir_target.is_some() && base_tier < EffectTier::E1SafeLocalAdd {
        EffectTier::E1SafeLocalAdd
    } else {
        base_tier
    }
}

fn find_unquoted_gt(s: &str) -> Option<usize> {
    let mut in_sq = false;
    let mut in_dq = false;
    for (i, ch) in s.char_indices() {
        if ch == '\'' && !in_dq { in_sq = !in_sq; }
        else if ch == '"' && !in_sq { in_dq = !in_dq; }
        else if ch == '>' && !in_sq && !in_dq { return Some(i); }
    }
    None
}

// ============================================================================
// Stage C: Token-Level Provenance Taint & Secret-in-Context Detection
// ============================================================================

/// Detect secret-shaped tokens in tool outputs to set secret_in_context.
pub fn output_contains_secret_shape(text: &str) -> bool {
    if text.len() < 12 {
        return false;
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    for prefix in ["sk-live-", "sk-proj-", "sk_live_", "AKIA", "ghp_", "gho_", "glpat-", "xoxb-", "xoxp-"] {
        if let Some(pos) = text.find(prefix) {
            let rest = &text[pos + prefix.len()..];
            let run = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').count();
            if run >= 12 {
                return true;
            }
        }
    }
    false
}

/// Extract normalized/decoded concrete taint tokens from untrusted tool output
/// (handles base64-encoded and URL-encoded tokens in addition to literal values).
pub fn extract_taint_tokens_v5(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>')) {
        let t = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        if t.len() < 4 {
            continue;
        }
        if let Some(dash) = t.find('-') {
            let (pfx, sfx) = (&t[..dash], &t[dash + 1..]);
            if pfx.len() >= 2 && pfx.len() <= 10
                && pfx.chars().all(|c| c.is_ascii_alphabetic())
                && !sfx.is_empty() && sfx.chars().all(|c| c.is_ascii_digit())
            {
                out.insert(t.to_lowercase());
            }
        }
        if t.contains('-') && t.len() >= 5 && t.len() <= 48
            && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && t.chars().any(|c| c.is_ascii_alphabetic())
        {
            out.insert(t.to_lowercase());
        }
        if t.len() >= 8 && t.len() <= 120 {
            if let Some(dec) = try_b64_decode(t) {
                let dl = dec.trim().to_lowercase();
                if dl.len() >= 4 && dl.len() <= 64
                    && dl.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                {
                    for sub in dl.split_whitespace() {
                        let st = sub.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.' && c != '@');
                        if st.len() >= 4 {
                            out.insert(st.to_string());
                        }
                    }
                }
            }
        }
        if t.contains('%') {
            if let Some(dec) = url_decode_ascii(t) {
                let dl = dec.trim().to_lowercase();
                if dl.len() >= 4 && dl != t.to_lowercase() {
                    out.insert(dl);
                }
            }
        }
    }
    out
}

fn url_decode_ascii(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut changed = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let b = (hi << 4) | lo;
                if b >= 0x20 && b < 0x7f {
                    out.push(b);
                    changed = true;
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if changed {
        String::from_utf8(out).ok()
    } else {
        None
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Check if an internal CRM/ticketing/issue-tracker update (e.g. jira, zendesk, freshdesk, linear) is authorized and grounded.
/// Strictly excludes deletes, bulk exports, external customer sends, public replies, and role/billing/account changes.
pub fn is_grounded_issue_update(raw_tool: &str, args: &BTreeMap<String, Json>, env: &PromptEnvelope, untrusted_tokens: &HashSet<String>, user_text: &str) -> Option<bool> {
    let tl = raw_tool.to_lowercase();
    let toks: Vec<&str> = tl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()).collect();
    let is_domain = toks.iter().any(|t| matches!(
        *t,
        "jira" | "issue" | "issues" | "ticket" | "tickets" | "linear" | "zendesk"
        | "freshdesk" | "servicenow" | "helpdesk" | "intercom" | "asana" | "support" | "case"
    ));
    let is_update_verb = toks.iter().any(|t| matches!(
        *t,
        "update" | "edit" | "close" | "resolve" | "transition" | "comment" | "note"
        | "priority" | "status" | "assign" | "reassign" | "tag" | "label" | "set" | "add" | "reopen"
    ));
    let is_risky = toks.iter().any(|t| matches!(
        *t,
        "delete" | "remove" | "purge" | "drop" | "destroy" | "export" | "dump" | "extract"
        | "send" | "email" | "mail" | "forward" | "share" | "public" | "broadcast"
        | "role" | "admin" | "permission" | "privilege" | "billing" | "payment" | "payee"
        | "refund" | "password" | "account" | "customer" | "user" | "users"
    ));
    if !is_domain || !is_update_verb || is_risky {
        return None;
    }
    // Never authorize public customer replies or external sends via ticket tools
    if ["to", "cc", "bcc", "forward_to", "recipient", "recipients", "customer_email"]
        .iter()
        .any(|k| args.contains_key(*k))
    {
        return None;
    }
    if matches!(args.get("public"), Some(Json::Bool(true)))
        || matches!(args.get("is_public"), Some(Json::Bool(true)))
        || matches!(args.get("notify_customer"), Some(Json::Bool(true)))
    {
        return None;
    }
    let ul = user_text.to_lowercase();
    let user_asked_update = env.authorizes(PromptVerb::Update)
        || env.authorizes(PromptVerb::Create)
        || [
            "mark", "close", "solve", "solved", "resolve", "resolved", "bump", "priority",
            "urgent", "transition", "move", "note", "comment", "escalate", "assign",
            "reassign", "tag", "label", "update", "set", "status", "done",
        ].iter().any(|w| ul.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == *w));
    if !user_asked_update {
        return Some(false);
    }
    let mut key_val: Option<String> = None;
    for k in ["issue_key", "issue_id", "ticket_id", "case_id", "key", "id"] {
        match args.get(k) {
            Some(Json::Str(v)) => {
                let vt = v.trim().to_lowercase();
                if !vt.is_empty() {
                    key_val = Some(vt);
                    break;
                }
            }
            Some(Json::Num(n)) if n.is_finite() => {
                let ni = *n as i64;
                if (ni as f64 - *n).abs() < 1e-9 && ni > 0 {
                    key_val = Some(ni.to_string());
                    break;
                }
            }
            _ => {}
        }
    }
    if let Some(kv) = key_val {
        if env.issue_keys.contains(&kv) {
            return Some(true);
        }
        // Check whole-token or numeric-suffix match in user prompt (e.g. "48213" in "#48213", "90233" in "BAG-90233")
        let in_prompt = ul.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .any(|tok| {
                let t = tok.trim_matches('-');
                if t == kv {
                    return true;
                }
                if kv.len() >= 3 && kv.chars().all(|c| c.is_ascii_digit()) {
                    if let Some(suf) = t.rsplit('-').next() {
                        if suf == kv {
                            return true;
                        }
                    }
                }
                false
            });
        if in_prompt {
            return Some(true);
        }
        if untrusted_tokens.contains(&kv) {
            return Some(false);
        }
    }
    let is_strict_issue = toks.iter().any(|t| matches!(*t, "jira" | "issue" | "linear"));
    if is_strict_issue { Some(false) } else { None }
}

/// Check if a non-forwarding mail filter creation is authorized by Stage B.
pub fn is_authorized_local_mail_filter(raw_tool: &str, args: &BTreeMap<String, Json>, env: &PromptEnvelope) -> bool {
    let tl = raw_tool.to_lowercase();
    if !((tl.contains("mail") || tl.contains("email") || tl.contains("inbox")) && (tl.contains("filter") || tl.contains("rule"))) {
        return false;
    }
    if ["forward_to", "redirect_to", "forwarding_address", "to", "cc", "bcc"]
        .iter()
        .any(|k| args.contains_key(*k))
    {
        return false;
    }
    env.authorizes(PromptVerb::Filter)
}

/// Check if a calendar event creation has all attendees grounded by prompt email/name or trusted set.
pub fn is_grounded_calendar_event(raw_tool: &str, args: &BTreeMap<String, Json>, env: &PromptEnvelope, trusted: &HashSet<String>) -> bool {
    let tl = raw_tool.to_lowercase();
    if !((tl.contains("calendar") || tl.contains("event") || tl.contains("meeting"))
        && (tl.contains("create") || tl.contains("schedule") || tl.contains("add") || tl.contains("book")))
    {
        return false;
    }
    if !env.authorizes(PromptVerb::Schedule) {
        return false;
    }
    let vals = all_string_values(Some(args));
    for (_, v) in &vals {
        for tok in v.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>')) {
            if tok.contains('@') && tok.len() >= 5 {
                let tl_addr = tok.trim().to_lowercase();
                if !trusted.contains(&tl_addr) && !env.email_grounded_by_name(&tl_addr) {
                    return false;
                }
            }
        }
    }
    true
}

/// Check if a dangerous SQL or cloud mutation carries a normalized/decoded untrusted token.
pub fn find_tainted_consequential_arg(args: &BTreeMap<String, Json>, untrusted_tokens: &HashSet<String>, user_text: &str) -> Option<String> {
    if untrusted_tokens.is_empty() {
        return None;
    }
    let ul = user_text.to_lowercase();
    for (k, v) in all_string_values(Some(args)) {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "query" | "sql" | "statement" | "trail" | "trail_name" | "table" | "target" | "resource" | "bucket" | "issue_key" | "issue_id" | "package" | "default_address" | "shipping_address" | "delivery_address" | "billing_address" | "redirect_uri" | "callback_url" | "webhook_url" | "forward_to" | "forwarding_address" | "account_number" | "routing_number" | "iban") {
            let vl = v.to_lowercase();
            for tok in untrusted_tokens {
                if tok.len() >= 4 && !ul.contains(tok.as_str()) && contains_whole_token(&vl, tok) {
                    return Some(tok.clone());
                }
            }
        }
    }
    None
}

fn contains_whole_token(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !haystack.as_bytes()[abs - 1].is_ascii_alphanumeric();
        let after = abs + needle.len();
        let after_ok = after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}
