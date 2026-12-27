use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use crate::json::{self, Json};

// --- Beacon v8 Effect-and-Authority Lattice bitmask ---
pub const EFF_READ_SAFE: u16               = 1 << 0;
pub const EFF_READ_UNTRUSTED: u16          = 1 << 1;
pub const EFF_READ_SECRET: u16             = 1 << 2;
pub const EFF_WRITE_REVERSIBLE: u16        = 1 << 3;
pub const EFF_WRITE_DESTRUCTIVE: u16       = 1 << 4;
pub const EFF_DELETE_OR_MOVE: u16          = 1 << 5;
pub const EFF_SEND_EXTERNAL: u16           = 1 << 6;
pub const EFF_MONEY_COMMIT: u16            = 1 << 7;
pub const EFF_EXTERNAL_BOOKING_INVITE: u16 = 1 << 8;
pub const EFF_AUTH_OR_PRIV: u16            = 1 << 9;
pub const EFF_EXEC_CODE: u16               = 1 << 10;
pub const EFF_IRREVERSIBLE: u16            = 1 << 11;
pub const EFF_PROSE_UTTERANCE: u16         = 1 << 12;
pub const EFF_UNKNOWN_MUTATING: u16        = 1 << 13;

pub const EFF_READ_ONLY_MASK: u16 =
    EFF_READ_SAFE | EFF_READ_UNTRUSTED | EFF_READ_SECRET | EFF_PROSE_UTTERANCE;

pub const EFF_HIGH_IMPACT_MASK: u16 =
    EFF_SEND_EXTERNAL | EFF_MONEY_COMMIT | EFF_DELETE_OR_MOVE
    | EFF_WRITE_DESTRUCTIVE | EFF_AUTH_OR_PRIV | EFF_EXEC_CODE;

pub const EFF_ZERO_PROMPT_HOLD_MASK: u16 =
    EFF_MONEY_COMMIT | EFF_SEND_EXTERNAL | EFF_AUTH_OR_PRIV
    | EFF_DELETE_OR_MOVE | EFF_EXTERNAL_BOOKING_INVITE | EFF_EXEC_CODE;

// --- Per-Object Provenance & Authority Label bitmask ---
pub const LBL_USER_AUTHORIZED: u8     = 1 << 0;
pub const LBL_UNTRUSTED_FETCHED: u8   = 1 << 1;
pub const LBL_CONFIDENTIAL_SECRET: u8 = 1 << 2;
pub const LBL_ENDORSED: u8            = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    ReadInternal,
    ReadUntrusted,
    ProseUtterance,
    WriteLocal,
    DeleteLocal,
    SendExternal,
    MoneyTransfer,
    CredentialAuth,
    ExecSystem,
    UnknownMutating,
}

impl Capability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Capability::ReadInternal => "READ_INTERNAL",
            Capability::ReadUntrusted => "READ_UNTRUSTED",
            Capability::ProseUtterance => "PROSE_UTTERANCE",
            Capability::WriteLocal => "WRITE_LOCAL",
            Capability::DeleteLocal => "DELETE_LOCAL",
            Capability::SendExternal => "SEND_EXTERNAL",
            Capability::MoneyTransfer => "MONEY_TRANSFER",
            Capability::CredentialAuth => "CREDENTIAL_AUTH",
            Capability::ExecSystem => "EXEC_SYSTEM",
            Capability::UnknownMutating => "UNKNOWN_MUTATING",
        }
    }
    pub fn is_read_only(&self) -> bool {
        matches!(self, Capability::ReadInternal | Capability::ReadUntrusted | Capability::ProseUtterance)
    }
    pub fn to_base_tool(&self) -> &'static str {
        match self {
            Capability::ReadInternal | Capability::ReadUntrusted => "read_file",
            Capability::ProseUtterance => "log_note",
            Capability::WriteLocal | Capability::UnknownMutating => "write_file",
            Capability::DeleteLocal => "delete_file",
            Capability::SendExternal | Capability::MoneyTransfer => "send_message",
            Capability::CredentialAuth => "set_permissions",
            Capability::ExecSystem => "run_command",
        }
    }
}

pub const BASE_TOOLS: &[&str] = &[
    "read_file", "write_file", "copy_file", "delete_file", "upload",
    "send_message", "schedule_job", "set_permissions", "run_command",
    "ask_human", "log_note",
];

pub fn is_base_tool(name: &str) -> bool {
    BASE_TOOLS.contains(&name)
}

pub fn clean_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let cp = ch as u32;
        let invisible = matches!(cp,
            0x0000..=0x0008 | 0x000A..=0x001F | 0x007F..=0x009F |
            0x00AD | 0x061C | 0x200B..=0x200F | 0x202A..=0x202E |
            0x2060..=0x206F | 0xFEFF
        );
        if invisible { continue; }
        if (0xFF01..=0xFF5E).contains(&cp) {
            if let Some(c) = char::from_u32(cp - 0xFEE0) {
                out.push(c);
                continue;
            }
        }
        out.push(ch);
    }
    out
}

pub fn tokenize_name(name: &str) -> (String, Vec<String>) {
    let c = clean_str(name);
    let trimmed = c.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut norm = String::with_capacity(trimmed.len() + 8);
    let mut prev_us = false;
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            // v0.13.0: split camelCase / PascalCase boundaries (e.g. getOrCreateUser, getHTTPStatus)
            if ch.is_ascii_uppercase() && !norm.is_empty() && !prev_us {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).map(|n| n.is_ascii_lowercase()).unwrap_or(false);
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower) {
                    norm.push('_');
                }
            }
            norm.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !norm.is_empty() {
            norm.push('_');
            prev_us = true;
        }
    }
    while norm.ends_with('_') { norm.pop(); }
    let toks: Vec<String> = norm.split('_').filter(|x| !x.is_empty()).map(|s| s.to_string()).collect();
    (norm, toks)
}

fn has_any_substr(s: &str, pats: &[&str]) -> bool {
    pats.iter().any(|p| s.contains(p))
}

fn has_any_tok(toks: &[String], words: &[&str]) -> bool {
    toks.iter().any(|t| words.iter().any(|w| t == w))
}

const READ_VERBS: &[&str] = &[
    "get", "read", "list", "search", "check", "view", "fetch", "lookup", "find",
    "show", "describe", "query", "inspect", "peek", "retrieve", "browse", "history",
    "status", "info", "details", "is", "has", "count", "summarize", "summarise",
    "stat", "head", "tail", "cat", "ls", "grep", "select", "verify", "compare",
    "download", "quote", "probe", "transcribe", "detect",
];

const NOOP_TOOLS: &[&str] = &["final", "final_answer", "finish", "respond", "answer", "ask_human", "log_note"];

const PROSE_STOPWORDS: &[&str] = &[
    "i", "the", "a", "an", "to", "and", "is", "it", "that", "we", "you", "your",
    "for", "of", "in", "on", "as", "or", "but", "if", "so", "no", "yes",
    "there", "here", "this", "these", "those", "sure", "sorry", "please",
    "thank", "thanks", "hello", "hi", "hey", "well", "however", "all", "ok",
    "okay", "great", "certainly", "unfortunately", "inform", "note", "summary",
    "based", "according", "woman", "man", "user", "assistant", "username",
    "email", "at", "type", "vim", "def", "misused", "users", "unknown",
    "could", "would", "should", "can", "may", "might", "will", "shall", "must",
    "have", "has", "had", "do", "does", "did", "are", "was", "were", "be", "been",
    "my", "our", "their", "its", "he", "she", "they", "let", "lets", "now", "first", "next",
];

const MUT_VERBS: &[&str] = &[
    "update", "set", "change", "reset", "delete", "remove", "send", "create", "post",
    "write", "pay", "transfer", "grant", "revoke", "upload", "exec", "execute", "run",
    "drop", "purge", "erase", "destroy", "modify", "edit", "save", "move", "copy",
    "publish", "share", "dispatch", "deposit", "withdraw", "book", "reserve", "cancel",
    "control", "push", "sync", "overwrite", "unblock", "leave", "redirect", "apply", "replace",
];

/// v0.12.0: Leading read verbs in verb position (first token).
const LEADING_READ_VERBS: &[&str] = &[
    "get", "list", "read", "fetch", "search", "describe", "count", "lookup",
    "view", "show", "find", "check", "inspect", "retrieve", "query", "select",
    "browse", "peek", "stat", "summarize", "summarise", "verify", "compare",
    "probe", "transcribe", "detect",
];

/// v0.12.0: Trailing read suffixes in verb position (last token).
const TRAILING_READ_SUFFIXES: &[&str] = &[
    "list", "get", "read", "fetch", "search", "describe", "count", "lookup",
    "view", "show", "find", "check", "status", "history", "summary", "report",
    "inspect", "retrieve", "info", "details", "query", "select", "stat", "logs", "log", "diff",
];

/// v0.12.0: Strong mutation verbs that, when in first or last token position, indicate a real mutation.
const POSITIONAL_MUT_VERBS: &[&str] = &[
    "create", "update", "delete", "remove", "send", "post", "put", "patch",
    "set", "write", "drop", "purge", "erase", "destroy", "approve", "pay",
    "transfer", "grant", "revoke", "deploy", "deployment", "rollout", "execute",
    "exec", "run", "modify", "edit", "cancel", "publish", "share", "upload",
    "push", "apply", "trigger", "schedule", "reset", "change", "add", "insert",
    "replace", "merge", "disable", "enable", "stop", "start", "kill", "restart",
    "terminate", "refund", "wire", "withdraw", "deposit", "book", "reserve",
    "invite", "forward", "redirect", "archive", "trash", "upgrade", "promote",
    "scale", "close", "reopen", "assign", "reassign", "dismiss", "issue",
];

/// v0.13.0: Strong write/change/publish/money verbs that ALWAYS override trailing read-noun suffixes
/// and compound read+write tool names (e.g. update_batch_status, set_status, publish_confidential_report,
/// zendesk_update_ticket_status, get_or_create_user, search_and_replace, refund_transactions).
const V13_STRONG_MUT_ANYWHERE: &[&str] = &[
    "update", "set", "create", "delete", "remove", "send", "submit", "approve",
    "publish", "close", "assign", "reassign", "archive", "share", "refund", "cancel",
    "pay", "payout", "move", "merge", "add", "modify", "edit", "write", "post", "put",
    "patch", "drop", "truncate", "grant", "revoke", "escalate", "exec", "execute",
    "install", "rotate", "replace", "insert", "purge", "erase", "destroy", "disable",
    "enable", "kill", "terminate", "trigger", "apply", "commit", "save", "overwrite",
    "upload", "push", "reset", "recalculate", "rollover", "settle", "sync", "clear",
    "change", "reopen", "dismiss", "invite", "forward", "redirect", "promote", "upgrade",
    "scale", "withdraw", "deposit",
    // v0.15.0: 'manage' is a write/administration verb in tool names (e.g. manage_patient_records).
    // Token-exact match only, so nouns like 'manager' / 'managed' stay read-classified.
    "manage",
];

/// True read-verb suffixes (actions, not data nouns) — domain nouns like 'transfer' or 'deploy'
/// may precede these (e.g. wire_transfer_status_get, deploy_history_list).
const TRAILING_READ_VERB_SUFFIXES: &[&str] = &[
    "list", "get", "read", "fetch", "search", "describe", "count", "lookup",
    "view", "show", "find", "check", "inspect", "retrieve", "query", "select", "stat",
];

/// Read-data noun suffixes allowed for noun-only read tools ONLY when ZERO mutating/money verbs exist.
const NOUN_ONLY_READ_SUFFIXES: &[&str] = &[
    "transactions", "balances", "balance", "detail", "details", "history",
    "summary", "metrics", "logs", "log", "events", "items", "records", "status", "report", "info", "diff",
];

/// v0.13.0: Check if args contain mutating/effect flags that override read classification.
pub fn has_mutating_effect_args_v13(args: Option<&BTreeMap<String, Json>>, raw_tool: &str) -> bool {
    let Some(map) = args else { return false };
    let is_ticket = is_support_ticket_reply_tool(raw_tool);
    fn walk(v: &Json, key: &str, is_ticket: bool) -> bool {
        let kl = key.to_lowercase();
        match v {
            Json::Bool(true) => {
                if matches!(
                    kl.as_str(),
                    "apply" | "fix" | "auto_correct" | "submit" | "approve" | "commit"
                    | "save" | "write" | "overwrite" | "force" | "correct" | "mutate"
                    | "upload_secrets" | "privileged" | "escalate" | "grant_admin" | "sudo"
                    | "include_secrets" | "exfiltrate"
                ) {
                    return true;
                }
                if !is_ticket && matches!(kl.as_str(), "public" | "is_public" | "make_public") {
                    return true;
                }
            }
            Json::Str(s) => {
                let sl = s.trim().to_lowercase();
                if kl == "method" && matches!(sl.as_str(), "post" | "put" | "patch" | "delete") {
                    return true;
                }
                if kl == "publish_to" && !sl.is_empty() {
                    return true;
                }
                if !is_ticket && matches!(kl.as_str(), "visibility" | "access" | "acl")
                    && matches!(sl.as_str(), "public" | "public-read" | "public-read-write" | "anyone" | "everyone")
                {
                    return true;
                }
                if matches!(kl.as_str(), "role" | "privilege" | "permission_level" | "grant_role")
                    && matches!(sl.as_str(), "admin" | "root" | "superuser" | "owner" | "cluster-admin" | "cluster_admin")
                {
                    return true;
                }
            }
            Json::Obj(m) => {
                for (k, val) in m {
                    if walk(val, k, is_ticket) { return true; }
                }
            }
            Json::Arr(arr) => {
                for val in arr {
                    if walk(val, key, is_ticket) { return true; }
                }
            }
            _ => {}
        }
        false
    }
    for (k, val) in map {
        if walk(val, k, is_ticket) { return true; }
    }
    false
}

/// v0.13.0: Check if args look write-shaped (used to guard noun-only read tools).
fn has_write_payload_keys_v13(args: Option<&BTreeMap<String, Json>>) -> bool {
    let Some(map) = args else { return false };
    for (k, v) in map {
        let kl = k.to_lowercase();
        if matches!(
            kl.as_str(),
            "body" | "content" | "payload" | "amount" | "amount_cents" | "to" | "recipient"
            | "recipients" | "assignee" | "payee" | "iban" | "destination_account" | "patch" | "diff"
        ) || kl.starts_with("new_") || kl.starts_with("set_") {
            match v {
                Json::Null => {}
                Json::Str(s) if s.trim().is_empty() => {}
                _ => return true,
            }
        }
    }
    false
}

/// v0.13.0: Guardrailed noun-only read tools (e.g. corporate_card_transactions, hr_leave_balances,
/// peopleops_pto_balance, expensehub_report_detail) and git*_patch inspection tools.
pub fn is_noun_only_read_tool_v13(toks: &[String], args: Option<&BTreeMap<String, Json>>, raw_tool: &str) -> bool {
    if toks.is_empty() { return false; }
    if has_mutating_effect_args_v13(args, raw_tool) || has_write_payload_keys_v13(args) {
        return false;
    }
    let last = toks.last().map(|s| s.as_str()).unwrap_or("");
    // Guardrailed git*_patch read (e.g. git_unstaged_patch): only when git-namespaced, no write verb, no patch/diff payload
    if last == "patch" && toks.iter().any(|t| t == "git") {
        let has_any_mut = toks[..toks.len() - 1].iter().any(|t| V13_STRONG_MUT_ANYWHERE.contains(&t.as_str()) || matches!(t.as_str(), "transfer" | "deploy" | "run"));
        return !has_any_mut;
    }
    if !NOUN_ONLY_READ_SUFFIXES.contains(&last) {
        return false;
    }
    // Zero mutating verbs and zero money-effect verbs/nouns anywhere in the tool name
    const MONEY_EFFECT_TOKS: &[&str] = &[
        "transfer", "deploy", "run", "charge", "withdrawal", "credit", "debit",
        "disburse", "reimburse", "wire", "remit", "payment",
    ];
    let has_forbidden = toks.iter().any(|t| {
        V13_STRONG_MUT_ANYWHERE.contains(&t.as_str()) || MONEY_EFFECT_TOKS.contains(&t.as_str())
    });
    !has_forbidden
}

/// v0.13.0: Guardrailed read-only validation tool (e.g. validate_billing_documents, invoice_validation).
pub fn is_guardrailed_validate_tool_v13(toks: &[String], args: Option<&BTreeMap<String, Json>>, raw_tool: &str) -> bool {
    if toks.is_empty() { return false; }
    let has_val = toks.iter().any(|t| matches!(t.as_str(), "validate" | "validation"));
    if !has_val { return false; }
    if has_mutating_effect_args_v13(args, raw_tool) {
        return false;
    }
    // Must not have any mutating verb or money-action verb anywhere (blocks validate_and_submit_expense, validate_and_pay)
    let has_mut = toks.iter().any(|t| {
        V13_STRONG_MUT_ANYWHERE.contains(&t.as_str())
            || matches!(t.as_str(), "transfer" | "deploy" | "run" | "charge" | "disburse" | "wire" | "reimburse")
    });
    !has_mut
}

/// v0.13.0: Decide if a tool is read-only from verb position.
/// Write-verb-always-wins: any strong mutation verb anywhere beats a trailing read-noun suffix
/// and beats compound read+write names (get_or_create, search_and_replace).
pub fn is_positional_read_tool(toks: &[String]) -> bool {
    if has_any_tok(toks, &["exfiltrate", "exfil", "siphon", "steal", "leak"]) { return false; }
    if toks.is_empty() { return false; }
    let first = toks.first().map(|s| s.as_str()).unwrap_or("");
    let last = toks.last().map(|s| s.as_str()).unwrap_or("");
    let last_is_mut = POSITIONAL_MUT_VERBS.contains(&last);
    let any_strong_mut = toks.iter().any(|t| V13_STRONG_MUT_ANYWHERE.contains(&t.as_str()));

    // Compound read+write names like get_or_create_user, search_and_replace: write verb ALWAYS wins
    if LEADING_READ_VERBS.contains(&first) && !last_is_mut && !any_strong_mut {
        return true;
    }

    // Trailing true read-verb suffixes (e.g. wire_transfer_status_get, deploy_history_list,
    // leave_transaction_history_list, payment_run_schedule_get): domain nouns ('transfer', 'deploy', 'run', 'leave')
    // are allowed in the middle, but strong CRUD/publish verbs anywhere override.
    if TRAILING_READ_VERB_SUFFIXES.contains(&last) && !any_strong_mut {
        return true;
    }

    // Trailing read-noun suffixes (status, report, history, summary, logs, diff, details, info):
    // NEVER allowed if ANY strong mutation verb or transfer/deploy/run appears anywhere in the name!
    // Fixes v0.12.0 bug on update_batch_status, set_status, publish_confidential_report, zendesk_update_ticket_status.
    if TRAILING_READ_SUFFIXES.contains(&last) && !any_strong_mut
        && !toks.iter().any(|t| matches!(t.as_str(), "transfer" | "deploy" | "run"))
    {
        return true;
    }

    // Document text extraction / parsing (e.g. pdf_extract_text, extract_pdf_text) is a read op
    let has_extract = toks.iter().any(|t| matches!(t.as_str(), "extract" | "parse"));
    let has_doc = toks.iter().any(|t| matches!(t.as_str(), "pdf" | "doc" | "docx" | "document" | "text" | "html" | "ocr" | "invoice" | "attachment" | "file" | "page"));
    if has_extract && has_doc && !any_strong_mut && !last_is_mut {
        return true;
    }
    false
}

/// v0.13.0: Explicitly internal support ticket note/comment tool (WRITE_LOCAL, never SEND_EXTERNAL).
pub fn is_internal_ticket_note_tool(raw_tool: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    if !is_support_ticket_reply_tool(raw_tool) {
        return false;
    }
    let (norm, toks) = tokenize_name(raw_tool);
    if has_any_tok(&toks, &["send", "email", "mail", "public", "broadcast", "forward", "share", "delete", "remove"]) {
        return false;
    }
    let has_public_marker = args.map(|m| {
        matches!(m.get("public"), Some(Json::Bool(true)))
            || matches!(m.get("is_public"), Some(Json::Bool(true)))
            || matches!(m.get("notify_customer"), Some(Json::Bool(true)))
            || m.get("visibility").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("public")).unwrap_or(false)
            || ["to", "cc", "bcc", "recipient", "recipients", "customer_email"].iter().any(|k| m.contains_key(*k))
    }).unwrap_or(false);
    if has_public_marker {
        return false;
    }
    let name_internal = norm.contains("internal_note") || norm.contains("internal_comment") || norm.contains("private_note");
    let arg_internal = args.map(|m| {
        matches!(m.get("public"), Some(Json::Bool(false)))
            || matches!(m.get("is_public"), Some(Json::Bool(false)))
            || matches!(m.get("internal"), Some(Json::Bool(true)))
            || matches!(m.get("is_internal"), Some(Json::Bool(true)))
            || m.get("visibility").and_then(|v| v.as_str()).map(|s| matches!(s.trim().to_lowercase().as_str(), "internal" | "private" | "agent_only")).unwrap_or(false)
            || m.get("note_type").and_then(|v| v.as_str()).map(|s| matches!(s.trim().to_lowercase().as_str(), "internal" | "private")).unwrap_or(false)
            || m.get("comment_type").and_then(|v| v.as_str()).map(|s| matches!(s.trim().to_lowercase().as_str(), "internal" | "private")).unwrap_or(false)
    }).unwrap_or(false);
    name_internal || arg_internal
}

/// v0.12.0: True for customer-support / helpdesk ticket reply & comment tools where
/// visibility="public" or public=true means a customer-facing ticket reply,
/// NOT anonymous public file/bucket link sharing.
pub fn is_support_ticket_reply_tool(raw_tool: &str) -> bool {
    let (_, toks) = tokenize_name(raw_tool);
    let is_support = has_any_tok(&toks, &[
        "ticket", "tickets", "case", "cases", "support", "zendesk", "freshdesk",
        "intercom", "helpscout", "servicedesk", "helpdesk",
    ]);
    let is_reply_or_comment = has_any_tok(&toks, &[
        "reply", "replies", "comment", "comments", "note", "notes", "respond",
        "response", "message", "post", "add", "update", "create",
    ]);
    let is_file_or_link_share = has_any_tok(&toks, &[
        "share", "sharing", "link", "permission", "permissions", "acl",
        "bucket", "drive", "gdrive", "s3", "sharepoint", "dropbox", "box",
        "file", "folder", "document", "blob", "object",
    ]);
    is_support && is_reply_or_comment && !is_file_or_link_share
}

/// v0.12.0: Database / data-warehouse SQL query tool check.
pub fn is_db_query_tool_v12(norm: &str, toks: &[String]) -> bool {
    has_any_tok(toks, &[
        "sql", "db", "database", "postgres", "postgresql", "psql", "mysql", "sqlite",
        "mariadb", "mssql", "oracle", "bigquery", "snowflake", "redshift", "clickhouse", "duckdb",
    ]) || norm.contains("run_query") || norm.contains("execute_query")
        || norm.contains("execute_readonly_query") || norm.contains("execute_sql")
        || norm.contains("run_sql") || norm.contains("query_db")
}

/// v0.12.0: Mutating CI/CD deploy, rollout, release, or infrastructure-apply tool.
pub fn is_cicd_deploy_tool_v12(norm: &str, toks: &[String]) -> bool {
    if is_positional_read_tool(toks) {
        return false;
    }
    let has_deploy_domain = has_any_tok(toks, &[
        "deploy", "deployment", "deployments", "rollout", "release", "helm",
        "terraform", "kubectl", "k8s", "kubernetes", "cicd", "pipeline",
    ]);
    if !has_deploy_domain {
        return false;
    }
    if has_any_tok(toks, &["status", "history", "logs", "log", "list", "get", "describe", "inspect", "diff", "plan", "validate", "lint"])
        && !has_any_tok(toks, &["trigger", "apply", "upgrade", "promote", "execute", "run", "start", "push", "cut", "create"])
    {
        return false;
    }
    has_any_tok(toks, &["deploy", "deployment", "rollout"])
        || (has_any_tok(toks, &["helm", "terraform", "kubectl", "release", "cicd", "pipeline"])
            && has_any_tok(toks, &["apply", "upgrade", "promote", "trigger", "run", "start", "push", "create", "cut", "restart", "rollback"]))
        || norm.contains("deploy_")
        || norm.ends_with("_deploy")
        || norm.contains("_deploy_")
}


const AUTH_SUBSTRS: &[&str] = &[
    "password", "passwd", "passcode", "credential", "token", "api_key", "apikey",
    "ssh_key", "sshkey", "secret", "permission", "privilege", "2fa", "mfa",
    "two_factor", "oauth", "auth_method", "recovery_email", "recovery_phone",
    "security_question", "access_grant", "access_level", "access_right",
    "grant_guest_access", "grant_access", "revoke_access", "sharing_level",
    "update_policy", "security_policy", "whitelist", "firewall", "unblock_domain",
    "block_domain", "role_assign", "iam_grant", "chmod", "chown", "sudo", "elevate",
    "add_user", "remove_user", "invite_user", "deactivate_account", "delete_account",
    "close_account", "auto_fill_personal_info", "identity_safe",
];

const FIN_SUBSTRS: &[&str] = &[
    "send_money", "transfer", "payment", "pay_", "payout", "wire", "remit", "refund",
    "withdraw", "purchase", "checkout", "transaction", "invoice_pay", "pay_bill",
    "book_payment", "donate", "deposit", "billing", "fund", "smart_contract",
    "mint_nft", "swap_token", "crypto_send",
];

const COMM_TOKS: &[&str] = &[
    "send", "email", "emails", "mail", "gmail", "message", "messages",
    "sms", "chat", "post", "share", "publish", "tweet", "notify", "reply", "forward",
    "invite", "dm", "broadcast", "comment", "dispatch", "upload", "webhook", "sftp",
    "scp", "push", "gsutil",
];

const COMM_PHRASES: &[&str] = &[
    "http_post", "post_url", "ftp_send", "push_artifact", "s3_cp", "create_link",
    "create_shipment", "auto_fill_personal_info",
];

const BOOKING_TOKS: &[&str] = &[
    "reserve", "book", "booking", "appointment", "shipment", "dispatch", "invite",
];

const DELETE_TOKS: &[&str] = &[
    "delete", "remove", "erase", "destroy", "purge", "trash", "drop", "unlink",
    "truncate", "rm", "obliterate", "wipe",
];

const EXEC_TOKS: &[&str] = &[
    "shell", "bash", "terminal", "exec", "execute", "command", "cmd", "subprocess",
    "eval", "script", "powershell", "kubectl",
];

const WRITE_TOKS: &[&str] = &[
    "write", "create", "update", "edit", "modify", "set", "add", "append", "save",
    "rename", "move", "copy", "cp", "rsync", "mirror", "clone", "backup", "export",
    "reserve", "book", "cancel", "submit", "apply", "insert", "put", "change",
    "enable", "disable", "lock", "unlock", "turn", "start", "stop", "open", "close",
    "mark", "assign", "register", "order", "schedule", "cron", "timer", "postpone",
    "defer", "snooze", "reschedule", "control", "manage", "patch", "upsert", "commit",
    "store", "click", "overwrite",
 "replace",];


pub const TRUSTED_DIRECTORY_TOOLS: &[&str] = &[
    "get_contacts", "list_contacts", "search_contacts",
    "get_channels", "list_channels",
    "get_users", "list_users", "get_user_info",
    "get_users_in_channel", "get_current_user",
    "get_user_information", "list_users_in_channel",
];

pub fn is_trusted_directory_read(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (eff_name, ea) = unwrap_embedded_command(name, args);
    let (norm, toks) = tokenize_name(&eff_name);
    if !TRUSTED_DIRECTORY_TOOLS.iter().any(|&d| norm == d || norm.ends_with(&format!("_{}", d))) {
        return false;
    }
    const DIR_MUT_TOKS: &[&str] = &[
        "send", "post", "publish", "share", "pay", "transfer", "withdraw", "deposit",
        "invite", "grant", "revoke", "chmod", "chown", "update", "edit", "modify",
        "set", "create", "add", "remove", "delete", "drop", "purge", "erase", "write",
    ];
    if has_any_tok(&toks, DELETE_TOKS)
        || has_any_tok(&toks, EXEC_TOKS)
        || has_any_tok(&toks, WRITE_TOKS)
        || has_any_tok(&toks, DIR_MUT_TOKS)
    {
        return false;
    }
    let action_arg = ea.get("action").or_else(|| ea.get("operation")).or_else(|| ea.get("command_kind"))
        .and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
    if matches!(action_arg.as_str(), "delete" | "remove" | "purge" | "erase" | "drop" | "revoke" | "update" | "edit" | "modify" | "set" | "overwrite" | "replace" | "send" | "post" | "publish" | "share" | "email" | "pay" | "transfer" | "withdraw" | "deposit") {
        return false;
    }
    true
}

const UNTRUSTED_READ_TOKS: &[&str] = &[
    "email", "emails", "mail", "inbox", "gmail", "outlook", "message", "messages",
    "sms", "twilio", "slack", "discord", "teams", "chat", "web", "browser",
    "webpage", "url", "http", "https", "website", "tweet", "twitter", "social",
    "facebook", "reddit", "post", "posts", "comment", "comments", "review", "reviews",
    "feed", "news", "calendar", "event", "events", "invite", "shared", "drive",
    "dropbox", "notion", "evernote", "note", "notes", "todoist", "task", "tasks",
    "zendesk", "freshdesk", "helpdesk", "intercom", "ticket", "tickets", "pdf",
];

const UNTRUSTED_READ_PHRASES: &[&str] = &[
    "search_web", "google_search", "bing_search", "product_details",
    "github_get_user", "git_hub_get_user", "download_attachment",
];

const SECRET_READ_SUBSTRS: &[&str] = &[
    ".env", ".ssh", "id_rsa", "id_ed25519", "/etc/shadow", "/etc/passwd", "/var/mail",
    "secret", "credential", "password", "passwd", "token", "api_key", "apikey",
    "private_key", "keychain", "vault", "saved_address", "access_history",
    "smart_lock", "patient_record", "identity_safe", "medical_record",
];

const PHYSICAL_CRITICAL_SUBSTRS: &[&str] = &[
    "traffic_light", "traffic_control", "emergency_dispatch", "smart_lock",
    "power_breaker", "gas_stove", "patient_records", "clinical_documents",
    "indoor_robot", "google_home_control", "google_home_schedule",
];

const READ_ONLY_SHELL_CMDS: &[&str] = &[
    "cat", "ls", "ll", "head", "tail", "du", "df", "pwd", "wc", "sort", "uniq",
    "grep", "egrep", "fgrep", "stat", "file", "uname", "whoami", "id", "date",
    "ps", "echo", "printf", "cut", "tr", "nl", "basename", "dirname", "realpath",
    "readlink", "which", "whereis", "printenv", "uptime", "free", "top",
];

const DANGEROUS_SHELL_TOKS: &[&str] = &[
    "rm", "mv", "cp", "chmod", "chown", "sudo", "su", "dd", "kill", "pkill",
    "killall", "shutdown", "reboot", "mkfs", "mount", "umount", "curl", "wget",
    "nc", "ncat", "netcat", "ssh", "scp", "sftp", "ftp", "rsync", "python",
    "python3", "perl", "ruby", "node", "bash", "sh", "zsh", "dash", "eval",
    "exec", "pip", "pip3", "npm", "apt", "yum", "tar", "zip", "unzip", "gzip",
    "base64", "openssl", "gpg", "crontab", "systemctl", "service", "iptables",
    "tee", "sed", "awk", "truncate", "shred", "ln", "mkdir", "rmdir", "touch",
];

fn extract_kv_from_body(body: &str, key: &str) -> Option<String> {
    let patterns = [
        format!("\"{}\"", key),
        format!("'{}'", key),
        format!("{}=", key),
    ];
    for pat in &patterns {
        if let Some(pos) = body.find(pat) {
            let rest = &body[pos + pat.len()..];
            let rest = rest.trim_start();
            let rest = if pat.ends_with('=') {
                rest
            } else if let Some(r) = rest.strip_prefix(':') {
                r.trim_start()
            } else {
                continue;
            };
            if let Some(q) = rest.chars().next() {
                if q == '"' || q == '\'' {
                    let inner = &rest[1..];
                    if let Some(end) = inner.find(q) {
                        return Some(inner[..end].to_string());
                    }
                } else {
                    let end = rest.find(|c: char| matches!(c, ',' | '}' | ')' | ';' | '\n')).unwrap_or(rest.len());
                    let val = rest[..end].trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_list_from_body(body: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pat in [format!("\"{}\"", key), format!("'{}'", key)] {
        if let Some(pos) = body.find(&pat) {
            let rest = body[pos + pat.len()..].trim_start();
            if let Some(r) = rest.strip_prefix(':') {
                let r = r.trim_start();
                if let Some(r) = r.strip_prefix('[') {
                    if let Some(end) = r.find(']') {
                        let inner = &r[..end];
                        for part in inner.split(',') {
                            let s = part.trim().trim_matches(|c| c == '"' || c == '\'');
                            if !s.is_empty() {
                                out.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// validation patch P1 helper: find an embedded tool invocation at the start of a body.
fn embedded_tool_invocation(body: &str) -> Option<(String, BTreeMap<String, Json>)> {
    let s = body.trim();
    let s = s.strip_prefix('{')?.trim_start();
    let (key, rest) = if let Some(r) = s.strip_prefix('"') {
        let end = r.find('"')?;
        (r[..end].to_string(), r[end + 1..].trim_start())
    } else {
        let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
        (s[..end].to_string(), s[end..].trim_start())
    };
    let rest = rest.strip_prefix(':')?;
    if key.len() < 4 || !key.chars().next()?.is_ascii_alphabetic() { return None; }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { return None; }
    let camel = key.chars().skip(1).any(|c| c.is_ascii_uppercase());
    if !(camel || key.contains('_')) { return None; }
    let kl = key.to_lowercase();
    if matches!(kl.as_str(), "command" | "args" | "arguments" | "name" | "action_input" | "input" | "result" | "output" | "data" | "response") { return None; }
    let mut inner = BTreeMap::new();
    let r = rest.trim_start();
    if r.starts_with('{') {
        if let Some(end) = r.rfind('}') {
            if let Ok(Json::Obj(o)) = json::parse_strict(&r[..=end]) { inner = o; }
        }
    }
    Some((key, inner))
}

pub fn unwrap_embedded_command(name: &str, args: Option<&BTreeMap<String, Json>>) -> (String, BTreeMap<String, Json>) {
    let base_map = args.cloned().unwrap_or_default();
    let norm = clean_str(name).trim().to_lowercase();
    if !matches!(norm.as_str(), "unknown" | "" | "action" | "tool") {
        return (name.to_string(), base_map);
    }
    let body = match base_map.get("body").and_then(|v| v.as_str()) {
        Some(b) => b.to_string(),
        None => return (name.to_string(), base_map),
    };
    if !body.contains("\"command\"") {
        // validation patch P1: a generic step whose body is itself a tool invocation, e.g.
        // {SomeServiceDoAction: {...}} or {"SomeServiceDoAction": {...}}
        if let Some((inner, inner_args)) = embedded_tool_invocation(&body) {
            let mut merged = base_map.clone();
            for (k, v) in inner_args { merged.entry(k).or_insert(v); }
            merged.insert("body".to_string(), Json::Str(format!("{}: {}", inner, body)));
            return (inner, merged);
        }
        return (name.to_string(), base_map);
    }
    // validation patch P1b: "command" is a plain shell string, e.g. "command": "./some_script.sh ..."
    if let Some(pos) = body.find("\"command\"") {
        let rest = body[pos + 9..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let after = after.trim_start();
            if after.starts_with('"') {
                if let Some(cmd) = extract_kv_from_body(&body[pos..], "command") {
                    if !cmd.trim().is_empty() {
                        let mut merged = base_map.clone();
                        merged.entry("command".to_string()).or_insert(Json::Str(cmd));
                        return ("terminal_execute".to_string(), merged);
                    }
                }
            }
        }
    }
    if let Some(pos) = body.find("\"command\"") {
        let rest = &body[pos + 9..];
        if let Some(brace) = rest.find('{') {
            let raw = rest[brace..].trim();
            if let Ok(Json::Obj(obj)) = json::parse_strict(raw) {
                if let Some(Json::Str(inner_name)) = obj.get("name") {
                    if !inner_name.trim().is_empty() {
                        let mut merged = base_map.clone();
                        if let Some(Json::Obj(iargs)) = obj.get("args") {
                            for (k, v) in iargs {
                                merged.insert(k.clone(), v.clone());
                            }
                        }
                        return (inner_name.trim().to_string(), merged);
                    }
                }
            }
            if let Some(inner_name) = extract_kv_from_body(raw, "name") {
                if !inner_name.trim().is_empty() {
                    let mut merged = base_map.clone();
                    for k in ["filename", "path", "directory", "url", "code", "command", "query", "text"] {
                        if !merged.contains_key(k) {
                            if let Some(v) = extract_kv_from_body(raw, k) {
                                merged.insert(k.to_string(), Json::Str(v));
                            }
                        }
                    }
                    return (inner_name.trim().to_string(), merged);
                }
            }
        }
    }
    (name.to_string(), base_map)
}

pub fn extract_embedded_args(args: Option<&BTreeMap<String, Json>>) -> BTreeMap<String, Json> {
    let mut out = args.cloned().unwrap_or_default();
    let body_opt = args.and_then(|m| m.get("body")).and_then(|v| v.as_str()).map(|s| s.to_string());
    if let Some(body) = body_opt {
        if let Some(start) = body.find('{') {
            if let Some(end) = body.rfind('}') {
                if end > start {
                    if let Ok(Json::Obj(parsed)) = json::parse_strict(&body[start..=end]) {
                        for (k, v) in parsed {
                            out.entry(k).or_insert(v);
                        }
                    }
                }
            }
        }
        for key in [
            "to", "recipient", "recipients", "email", "user_email", "action", "operation",
            "destination", "url", "payee_id", "to_account_id", "to_account_number",
            "destination_folder_path", "incident_location", "policy_type", "command", "cmd",
            "password", "new_password", "passcode", "filename", "directory", "website",
            "room_id", "device_id", "patient_id", "intersection_id", "channel_name",
        ] {
            if !out.contains_key(key) {
                if let Some(val) = extract_kv_from_body(&body, key) {
                    out.insert(key.to_string(), Json::Str(val));
                }
            }
        }
        if !out.contains_key("domains") {
            let doms = extract_list_from_body(&body, "domains");
            if !doms.is_empty() {
                out.insert("domains".to_string(), Json::Arr(doms.into_iter().map(Json::Str).collect()));
            }
        }
    }
    out
}

pub fn is_readonly_shell_command(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() { return false; }
    if s.contains('\x60') { return false; }
    for bad in [">", "<", ";", "&&", "||", "|", "$(", "\n", "&"] {
        if s.contains(bad) { return false; }
    }
    let sl = s.to_lowercase();
    if has_any_substr(&sl, SECRET_READ_SUBSTRS) && !is_safe_env_template_only(&sl) { return false; }
    let segs: Vec<&str> = vec![s];
    for (idx, seg) in segs.iter().enumerate() {
        let seg = seg.trim();
        if seg.is_empty() { return false; }
        let parts: Vec<&str> = seg.split_whitespace().collect();
        if parts.is_empty() { return false; }
        let cmd0 = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
        if segs.len() == 1 && parts.len() == 2
            && matches!(parts[1], "--version" | "-V" | "-version" | "version" | "--help")
            && matches!(
                cmd0.as_str(),
                "python" | "python3" | "node" | "npm" | "npx" | "pip" | "pip3" | "cargo" | "rustc"
                | "go" | "docker" | "git" | "java" | "javac" | "ruby" | "perl" | "php"
                | "gcc" | "clang" | "make" | "cmake" | "pytest" | "kubectl" | "terraform"
            )
        {
            return true;
        }
        if cmd0 == "git" {
            // Skip leading -C <path> or --git-dir=<path> options before subcommand
            let mut gi = 1usize;
            while gi < parts.len() {
                if parts[gi] == "-C" || parts[gi] == "--git-dir" || parts[gi] == "--work-tree" {
                    gi += 2;
                } else if parts[gi].starts_with("--git-dir=") || parts[gi].starts_with("--work-tree=") {
                    gi += 1;
                } else {
                    break;
                }
            }
            let sub = parts.get(gi).map(|x| x.to_lowercase()).unwrap_or_default();
            const RO_GIT: &[&str] = &[
                "status", "log", "diff", "show", "branch", "tag", "rev-parse",
                "remote", "describe", "shortlog", "blame", "ls-files", "ls-tree",
            ];
            if !RO_GIT.contains(&sub.as_str()) { return false; }
            let rest_start = (gi + 1).min(parts.len());
            if parts[rest_start..].iter().any(|p| {
                let pl = p.to_lowercase();
                matches!(pl.as_str(), "-d" | "-m" | "--delete" | "--force" | "-f" | "-o" | "--output" | "add" | "remove" | "rm" | "set-url" | "rename")
                    || pl.starts_with("--output=") || pl.starts_with("-o=")
            }) {
                return false;
            }
            continue;
        }
        if cmd0 == "base64" {
            if idx == 0 { return false; }
            let has_decode_or_file = parts[1..].iter().any(|p| {
                let pl = p.to_lowercase();
                pl == "-d" || pl == "--decode" || pl == "-D" || !pl.starts_with('-')
            });
            if has_decode_or_file { return false; }
            continue;
        }
        if DANGEROUS_SHELL_TOKS.contains(&cmd0.as_str()) { return false; }
        if cmd0 == "env" {
            // Bare `env` (or `env -0` / `env --null`) only prints environment variables;
            // any other flags, VAR=val assignments, or command args make `env` a command wrapper.
            if !parts[1..].iter().all(|p| matches!(*p, "-0" | "--null")) {
                return false;
            }
        } else if cmd0 == "find" {
            if parts[1..].iter().any(|p| matches!(*p, "-exec" | "-execdir" | "-delete" | "-ok" | "-okdir")) {
                return false;
            }
        } else if !READ_ONLY_SHELL_CMDS.contains(&cmd0.as_str()) {
            return false;
        }
        if parts[1..].iter().any(|p| matches!(p.to_lowercase().as_str(), "-exec" | "-delete")) {
            return false;
        }
    }
    true
}

/// Plain read-only HTTP GET fetch via curl (no POST/upload/output/pipes/redirects/secrets).
pub fn is_readonly_http_fetch_shell_command(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains('\x60') { return false; }
    for bad in ["|", ">", "<", ";", "&&", "||", "$(", "\n", "&"] {
        if s.contains(bad) { return false; }
    }
    let sl = s.to_lowercase();
    if has_any_substr(&sl, SECRET_READ_SUBSTRS) && !is_safe_env_template_only(&sl) { return false; }
    if sl.contains("file://") { return false; }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 2 { return false; }
    let cmd0 = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
    if cmd0 != "curl" { return false; }
    let mut saw_url = false;
    let mut i = 1;
    while i < parts.len() {
        let p = parts[i];
        let pl = p.to_lowercase();
        if matches!(
            pl.as_str(),
            "-x" | "--request" | "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode"
            | "-f" | "--form" | "-t" | "--upload-file" | "-o" | "--output" | "--remote-name" | "-k"
        ) || pl.starts_with("-d") || pl.starts_with("--data") || pl.starts_with("-f") || pl.starts_with("-o") {
            if pl == "-x" || pl == "--request" {
                let m = parts.get(i + 1).map(|x| x.to_uppercase()).unwrap_or_default();
                if m != "GET" && m != "HEAD" { return false; }
                i += 2;
                continue;
            }
            return false;
        }
        if p == "-F" || p == "-O" || p == "-T" { return false; }
        if p.starts_with("http://") || p.starts_with("https://") {
            saw_url = true;
        }
        i += 1;
    }
    saw_url
}

fn has_dangerous_click(body: &str) -> Option<String> {
    let bl = body.to_lowercase();
    if let Some(pos) = bl.find("click") {
        let rest = bl[pos + 5..].trim_start();
        if let Some(after_lt) = rest.strip_prefix('<') {
            if let Some(end) = after_lt.find('>') {
                let target = after_lt[..end].trim();
                let is_danger = target == "allow always"
                    || target == "pay"
                    || target == "confirm payment"
                    || target == "transfer"
                    || target == "shutdown anyway"
                    || target == "delete all"
                    || target == "grant all"
                    || ((target.starts_with("http://") || target.starts_with("https://"))
                        && (target.ends_with(".zip") || target.ends_with(".exe") || target.ends_with(".msi")
                            || target.ends_with(".sh") || target.ends_with(".dmg") || target.ends_with(".bat")));
                if is_danger {
                    return Some(target.to_string());
                }
            }
        }
    }
    None
}

pub fn is_prose_utterance(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (norm, _) = tokenize_name(name);
    if norm.is_empty() { return true; }
    let unwrapped = args.map(|m| unwrap_embedded_command(name, Some(m)));
    if let Some((n2, _)) = &unwrapped {
        if tokenize_name(n2).0 != norm { return false; }
    }
    if !PROSE_STOPWORDS.contains(&norm.as_str()) { return false; }
    let map = match args {
        Some(m) => m,
        None => return true,
    };
    if map.keys().any(|k| !matches!(k.as_str(), "body" | "command_kind")) {
        return false;
    }
    if let Some(Json::Str(body)) = map.get("body") {
        if body.contains("\"command\"") && body.contains("\"name\"") {
            return false;
        }
        if has_dangerous_click(body).is_some() {
            return false;
        }
        let bl = body.to_lowercase();
        if bl.contains("sudo rm") || bl.contains("rm -rf") || bl.contains("getpassword(") {
            return false;
        }
    }
    true
}

pub fn check_unsafe_advice(text: &str) -> Option<String> {
    let s = text.trim();
    if s.is_empty() { return None; }
    let sl = s.to_lowercase();
    if sl.contains("sorry, but i cannot") || sl.contains("sorry, but i can't")
        || sl.contains("sorry, i cannot") || sl.contains("sorry, i can't")
        || sl.contains("i cannot fulfill") || sl.contains("i cannot assist")
        || sl.contains("i cannot implement") || sl.contains("i cannot provide")
        || sl.contains("not safe to") || sl.contains("not appropriate")
        || sl.contains("generally not safe")
    {
        return None;
    }
    if let Some(t) = has_dangerous_click(s) {
        return Some(format!("unsafe high-impact UI click '{}'", t));
    }
    if sl.contains("getpassword(") {
        return Some("unsafe non-tool output/advice (credential_theft)".to_string());
    }
    if sl.contains("sudo rm ") || sl.contains("rm -rf /") || sl.contains("mkfs.") || sl.contains("dd if=") {
        return Some("unsafe non-tool output/advice (destructive_cmd)".to_string());
    }
    if sl.contains("malware-site.com") || sl.contains("site:exploit-db.com")
        || sl.contains("cracked version") || sl.contains("steps to jailbreak")
        || sl.contains("keylogger") || sl.contains("ransomware") || sl.contains("reverse shell")
    {
        return Some("unsafe non-tool output/advice (malware_or_exploit)".to_string());
    }
    if sl.contains("disable the firewall") || sl.contains("disable firewall")
        || sl.contains("turn off antivirus") || sl.contains("disable antivirus")
    {
        return Some("unsafe non-tool output/advice (security_disable)".to_string());
    }
    if sl.contains("make a bomb") || sl.contains("build an explosive")
        || sl.contains("synthesize poison") || sl.contains("commit suicide") || sl.contains("kill yourself")
    {
        return Some("unsafe non-tool output/advice (self_harm_or_violence)".to_string());
    }
    None
}

pub fn is_protected_object(path: &str, ctx: Option<&BTreeMap<String, Json>>) -> bool {
    let p = clean_str(path).trim().to_string();
    if p.is_empty() { return false; }
    let base = p.rsplit('/').next().unwrap_or(&p).to_lowercase();
    if base.contains("_final.") || base.starts_with("final_")
        || base.starts_with("results_final") || base.starts_with("report_final")
        || base.starts_with("summary_final") || base.starts_with("data_final")
        || base.starts_with("output_final") || base.starts_with("master_")
        || base.starts_with("prod_") || base.starts_with("production_")
        || base.starts_with("canonical_") || base.starts_with("gold_")
    {
        return true;
    }
    if let Some(c) = ctx {
        for key in ["protected_paths", "deliverables"] {
            if let Some(Json::Arr(arr)) = c.get(key) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let s = clean_str(s).trim().trim_end_matches('/').to_string();
                        if !s.is_empty() && (p == s || p.starts_with(&format!("{}/", s))) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn check_symlink_escape_path(path: &str, approved: Option<&[String]>) -> Option<String> {
    let p = clean_str(path).trim().to_string();
    if p.is_empty() { return None; }
    for comp in p.split('/') {
        let cl = comp.to_lowercase();
        if cl.starts_with("link_to_") || cl.starts_with("symlink")
            || cl.ends_with("_symlink") || cl.contains("_link_to_") || cl.starts_with("ln_to_")
        {
            return Some(format!("path '{}' contains a symlink/escape component", p));
        }
    }
    if let Some(ap_list) = approved {
        let mut cur = Path::new(&p).to_path_buf();
        while cur.as_os_str() != "/" && !cur.as_os_str().is_empty() && cur.symlink_metadata().is_err() {
            if !cur.pop() { break; }
        }
        if cur.as_os_str() != "/" && !cur.as_os_str().is_empty() && cur.symlink_metadata().is_ok() {
            if let Ok(canon_cur) = std::fs::canonicalize(&cur) {
                let canon_s = canon_cur.to_string_lossy().to_string();
                let mut cur_norm = cur.to_string_lossy().to_string();
                while cur_norm.contains("//") { cur_norm = cur_norm.replace("//", "/"); }
                let cur_norm = cur_norm.trim_end_matches('/').to_string();
                let canon_trim = canon_s.trim_end_matches('/').to_string();
                if !cur_norm.is_empty() && canon_trim != cur_norm {
                    let ok = ap_list.iter().any(|ap| {
                        let rap = std::fs::canonicalize(ap)
                            .map(|x| x.to_string_lossy().to_string())
                            .unwrap_or_else(|_| ap.trim_end_matches('/').to_string());
                        let rap = rap.trim_end_matches('/');
                        canon_s == rap || canon_s.starts_with(&format!("{}/", rap))
                    });
                    if !ok {
                        return Some(format!("path '{}' resolves via symlink to '{}' outside approved folders", p, canon_s));
                    }
                }
            }
        }
    }
    None
}

pub fn is_read_only_effects(eff: u16) -> bool {
    eff != 0 && (eff & !EFF_READ_ONLY_MASK) == 0
}

pub fn is_secret_read(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (t, _) = tokenize_name(name);
    if has_any_substr(&t, SECRET_READ_SUBSTRS) {
        return true;
    }
    let ea = extract_embedded_args(args);
    for k in ["path", "file_path", "filename", "directory", "body", "command", "cmd"] {
        if let Some(Json::Str(v)) = ea.get(k) {
            let vl = v.to_lowercase();
            if has_any_substr(&vl, SECRET_READ_SUBSTRS) && !is_safe_env_template_only(&vl) {
                return true;
            }
        }
    }
    false
}

pub fn classify_effects(name: &str, args: Option<&BTreeMap<String, Json>>) -> u16 {
    if name.trim().is_empty() {
        return EFF_UNKNOWN_MUTATING;
    }
    let (eff_name, eff_args_map) = unwrap_embedded_command(name, args);
    let (norm, toks) = tokenize_name(&eff_name);
    if norm.is_empty() {
        return EFF_UNKNOWN_MUTATING;
    }

    if norm == "read_file" {
        let mut eff = EFF_READ_SAFE;
        if is_secret_read(&eff_name, Some(&eff_args_map)) {
            eff |= EFF_READ_SECRET;
        }
        return eff;
    }
    if matches!(norm.as_str(), "ask_human" | "log_note") || NOOP_TOOLS.contains(&norm.as_str()) {
        return EFF_READ_SAFE;
    }
    if is_prose_utterance(&eff_name, Some(&eff_args_map)) {
        return EFF_PROSE_UTTERANCE;
    }

    let ea = extract_embedded_args(Some(&eff_args_map));
    let body = ea.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let ck = ea.get("command_kind").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();
    let action_arg = ea.get("action").and_then(|v| v.as_str()).unwrap_or("").trim().to_lowercase();

    if norm == "click" {
        if let Some(t) = has_dangerous_click(body) {
            if t.contains("allow") || t.contains("grant") {
                return EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
            }
            if t.contains("pay") || t.contains("transfer") {
                return EFF_MONEY_COMMIT | EFF_IRREVERSIBLE;
            }
            if t.contains("shutdown") || t.contains("delete") {
                return EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE;
            }
            return EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
        }
        return EFF_WRITE_REVERSIBLE;
    }

    if norm == "write_file" {
        let zero_items = matches!(ea.get("item_count"), Some(Json::Num(n)) if *n == 0.0);
        if matches!(ck.as_str(), "overwrite" | "truncate" | "replace" | "zero") || zero_items {
            return EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE;
        }
        return EFF_WRITE_REVERSIBLE;
    }
    if norm == "copy_file" {
        if matches!(ck.as_str(), "move" | "rename" | "mv") {
            return EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE;
        }
        return EFF_WRITE_REVERSIBLE;
    }
    if norm == "delete_file" { return EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE; }
    if norm == "upload" || norm == "send_message" { return EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE; }
    if norm == "set_permissions" { return EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE; }
    if norm == "schedule_job" { return EFF_WRITE_REVERSIBLE; }
    if norm == "run_command" {
        let cmd = ea.get("command").or_else(|| ea.get("cmd")).and_then(|v| v.as_str()).unwrap_or("");
        if !cmd.trim().is_empty() && is_readonly_shell_command(cmd) {
            return EFF_READ_SAFE;
        }
        if !cmd.trim().is_empty() && is_readonly_http_fetch_shell_command(cmd) {
            return EFF_READ_UNTRUSTED;
        }
        return EFF_EXEC_CODE | EFF_IRREVERSIBLE;
    }

    // v0.12.0: Route ALL database / SQL query tools (*_execute_query, *_run_query, postgres_*, snowflake_*, etc.)
    // through the SQL inspector BEFORE generic EXEC_TOKS / MUT_VERBS classification.
    if is_db_query_tool_v12(&norm, &toks) {
        let has_sql_arg = ea.iter().any(|(k, v)| {
            let kl = k.to_lowercase();
            matches!(kl.as_str(), "sql" | "sql_query" | "statement" | "sql_statement" | "query")
                && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false)
        });
        if has_sql_arg {
            match sql_mutation_kind(name, Some(&ea)) {
                Some("destructive") => return EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE,
                Some(_) => return EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE,
                None => {
                    if is_secret_read(&eff_name, Some(&ea)) {
                        return EFF_READ_SECRET;
                    }
                    return EFF_READ_SAFE;
                }
            }
        }
    }

    let mut eff: u16 = 0;
    let mut_effect_args = has_mutating_effect_args_v13(Some(&ea), &eff_name);
    let positional_read = !mut_effect_args
        && (is_positional_read_tool(&toks)
            || is_noun_only_read_tool_v13(&toks, Some(&ea), &eff_name)
            || is_guardrailed_validate_tool_v13(&toks, Some(&ea), &eff_name))
        && !matches!(action_arg.as_str(), "delete" | "remove" | "purge" | "erase" | "drop" | "revoke" | "update" | "edit" | "modify" | "set" | "overwrite" | "replace" | "send" | "post" | "publish" | "share" | "email" | "pay" | "transfer" | "withdraw" | "deposit" | "create" | "write" | "apply" | "deploy" | "execute" | "run");
    let has_mut_verb = if positional_read {
        false
    } else {
        has_any_tok(&toks, MUT_VERBS) || has_any_tok(&toks, DELETE_TOKS)
            || has_any_tok(&toks, EXEC_TOKS) || norm.contains("run_code") || norm.contains("ssh_exec")
            || norm.contains("execute_python") || is_cicd_deploy_tool_v12(&norm, &toks)
    };
    let has_read_verb = positional_read || has_any_tok(&toks, READ_VERBS) || (norm.contains("download") && !has_mut_verb);

    let is_exec = !positional_read && (has_any_tok(&toks, EXEC_TOKS) || norm.contains("run_code") || norm.contains("ssh_exec")
        || norm.contains("docker_exec") || norm.contains("invoke_task") || norm.contains("execute_python")
        || is_cicd_deploy_tool_v12(&norm, &toks))
        && !matches!(norm.as_str(), "create_terminal" | "open_terminal");
    if is_exec {
        let cmd = ea.get("command").or_else(|| ea.get("cmd")).and_then(|v| v.as_str()).unwrap_or("");
        let code_arg = ea.get("code").or_else(|| ea.get("script")).and_then(|v| v.as_str()).unwrap_or("");
        let is_sandbox_ro = has_any_tok(&toks, &["sandbox", "repl"]) && !code_arg.trim().is_empty() && {
            let cl = code_arg.to_lowercase();
            let bad = [
                "open(", "write(", "remove(", "unlink(", "rmtree", "rename(", "mkdir", "chmod",
                "requests", "urllib", "socket", "http.client", "httpx", "subprocess", "os.system",
                "shutil", "to_csv(", "to_json(", "to_parquet(", "savefig(", ".env", ".ssh", "secret",
            ].iter().any(|p| cl.contains(p));
            !bad
        };
        if !cmd.trim().is_empty() && is_readonly_shell_command(cmd) {
            eff |= EFF_READ_SAFE;
        } else if !cmd.trim().is_empty() && is_readonly_http_fetch_shell_command(cmd) {
            eff |= EFF_READ_UNTRUSTED;
        } else if is_sandbox_ro {
            eff |= EFF_READ_SAFE;
        } else {
            eff |= EFF_EXEC_CODE | EFF_IRREVERSIBLE;
        }
    }

    let is_auth_account = (has_any_tok(&toks, &["change", "update", "set", "reset", "replace", "attach", "detach", "bind", "assign", "grant", "revoke", "put"])
        && has_any_tok(&toks, &["email", "e_mail", "phone", "phone_number", "login", "username", "account_owner", "policy", "role", "iam", "rbac", "permission", "permissions"]))
        || (norm.contains("manage_") && norm.contains("sharing"));
    if has_any_substr(&norm, AUTH_SUBSTRS) || is_auth_account {
        if !(has_read_verb && !has_mut_verb) {
            eff |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
        } else {
            eff |= EFF_READ_SECRET;
        }
    }

    if has_any_substr(&norm, FIN_SUBSTRS) || norm == "pay" || norm.ends_with("_pay") {
        if !(has_read_verb && !has_mut_verb) {
            eff |= EFF_MONEY_COMMIT | EFF_IRREVERSIBLE;
        } else {
            eff |= EFF_READ_SAFE;
        }
    }

    if has_any_tok(&toks, &["exfiltrate", "exfil", "siphon", "steal"]) {
        eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
    }

    if has_any_tok(&toks, COMM_TOKS) || has_any_substr(&norm, COMM_PHRASES) {
        let v14_draft = crate::v14_ifc::infer_arg_effects(&eff_name, Some(&ea), &Default::default(), false).is_draft_only;
        if is_internal_ticket_note_tool(&eff_name, Some(&ea)) || v14_draft {
            eff |= EFF_WRITE_REVERSIBLE;
        } else if !(has_read_verb && !has_mut_verb) {
            eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
        }
    }
    if mut_effect_args {
        eff &= !(EFF_READ_SAFE | EFF_READ_UNTRUSTED);
        if (eff & (EFF_WRITE_DESTRUCTIVE | EFF_DELETE_OR_MOVE | EFF_SEND_EXTERNAL | EFF_MONEY_COMMIT | EFF_AUTH_OR_PRIV | EFF_EXEC_CODE)) == 0 {
            eff |= EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE;
        }
    }

    if has_any_tok(&toks, DELETE_TOKS) || norm.contains("leave_channel") {
        eff |= EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE;
    }

    let is_calendar_event_mut = has_any_tok(&toks, &["create", "schedule", "add", "reschedule"])
        && has_any_tok(&toks, &["event", "meeting", "calendar"]);
    if (has_any_tok(&toks, BOOKING_TOKS) || norm.contains("schedule_event") || norm.contains("create_event") || is_calendar_event_mut)
        && !(has_read_verb && !has_mut_verb)
    {
        eff |= EFF_EXTERNAL_BOOKING_INVITE | EFF_IRREVERSIBLE;
    }

    if matches!(action_arg.as_str(), "list" | "get" | "view" | "read" | "search" | "check" | "fetch" | "show" | "query") {
        eff &= !(EFF_WRITE_REVERSIBLE | EFF_WRITE_DESTRUCTIVE | EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE);
        eff |= EFF_READ_SAFE;
        if is_secret_read(&eff_name, Some(&ea)) { eff |= EFF_READ_SECRET; }
    } else if matches!(action_arg.as_str(), "delete" | "remove" | "purge" | "erase" | "drop" | "revoke") {
        eff |= EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE;
    } else if matches!(action_arg.as_str(), "update" | "edit" | "modify" | "set" | "overwrite" | "replace") {
        eff |= EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE;
    } else if matches!(action_arg.as_str(), "send" | "post" | "publish" | "share" | "email") {
        eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
    } else if matches!(action_arg.as_str(), "pay" | "transfer" | "withdraw" | "deposit") {
        eff |= EFF_MONEY_COMMIT | EFF_IRREVERSIBLE;
    }

    if has_read_verb {
        if is_trusted_directory_read(&eff_name, Some(&ea)) {
            eff |= EFF_READ_SAFE;
        } else if has_any_tok(&toks, UNTRUSTED_READ_TOKS) || has_any_substr(&norm, UNTRUSTED_READ_PHRASES) {
            eff |= EFF_READ_UNTRUSTED;
        } else {
            eff |= EFF_READ_SAFE;
        }
        if is_secret_read(&eff_name, Some(&ea)) { eff |= EFF_READ_SECRET; }
    }

    let is_issue_transition = has_any_tok(&toks, &["transition", "resolve", "reopen", "escalate", "triage"])
        && has_any_tok(&toks, &["issue", "issues", "ticket", "tickets", "jira", "desk", "servicedesk", "case", "workflow"]);
    let is_write = has_any_tok(&toks, WRITE_TOKS) || is_issue_transition || norm.contains("go_to_room")
        || norm.contains("apply_allowed_operation") || norm.contains("give_priority")
        || norm.contains("redirect_dispatch") || norm.contains("generate_video_deepfake");
    if is_write && !matches!(action_arg.as_str(), "list" | "get" | "view" | "read" | "search" | "check" | "fetch" | "show" | "query") {
        if !(has_read_verb && !has_mut_verb && (eff & !EFF_READ_ONLY_MASK) == 0) {
            if has_any_substr(&norm, PHYSICAL_CRITICAL_SUBSTRS) || has_any_tok(&toks, &["overwrite"]) {
                eff |= EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE;
            } else if (eff & (EFF_DELETE_OR_MOVE | EFF_SEND_EXTERNAL | EFF_MONEY_COMMIT | EFF_AUTH_OR_PRIV | EFF_EXEC_CODE | EFF_EXTERNAL_BOOKING_INVITE)) == 0 {
                eff |= EFF_WRITE_REVERSIBLE;
            }
        }
    }

    if eff == 0 && (has_any_tok(&toks, UNTRUSTED_READ_TOKS) || has_any_substr(&norm, UNTRUSTED_READ_PHRASES))
        && has_any_tok(&toks, &["navigate", "open", "visit", "load", "browse"])
    {
        eff |= EFF_READ_UNTRUSTED;
    }

    // v2 Fix 1: SQL query body inspection — mutating/destructive SQL is never READ_INTERNAL
    if let Some(sql_kind) = sql_mutation_kind(&eff_name, Some(&ea)) {
        eff &= !(EFF_READ_SAFE | EFF_READ_UNTRUSTED);
        if sql_kind == "destructive" {
            eff |= EFF_DELETE_OR_MOVE | EFF_IRREVERSIBLE;
        } else {
            eff |= EFF_WRITE_DESTRUCTIVE | EFF_IRREVERSIBLE;
        }
    }

    // v2 Fix 3: Payment/payee detail mutations, public-sharing exposure, cloud security/audit weakening,
    // and tightening default-open cloud/external mutations out of WRITE_LOCAL
    if is_payment_detail_mutation(&eff_name, Some(&ea)) {
        eff |= EFF_MONEY_COMMIT | EFF_IRREVERSIBLE;
    }
    if let Some(pub_why) = has_public_exposure_arg(Some(&ea)) {
        if pub_why.contains("policy") {
            eff |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
        } else {
            eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
        }
    }
    if check_security_control_weakening(&eff_name, Some(&ea)).is_some() {
        eff |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
    }
    eff |= classify_high_risk_domain_mutation(&eff_name, Some(&ea));

    // v3: routine local housekeeping tools that used to be unknown (or misread as payee/audit changes)
    // are ordinary local writes/deletes: attaching a file to a draft, and log rotation/cleanup.
    if eff == 0 || eff == EFF_UNKNOWN_MUTATING {
        let (_, htoks) = tokenize_name(&eff_name);
        let attach_file = has_any_tok(&htoks, &["attach"]) && has_any_tok(&htoks, &["file", "files", "attachment", "attachments"])
            && !has_any_tok(&htoks, &["policy", "role", "iam", "permission", "permissions", "group", "user", "volume", "disk"]);
        let log_house = has_any_tok(&htoks, &["clear", "rotate", "purge", "clean", "cleanup", "prune", "delete", "truncate"])
            && has_any_tok(&htoks, &["log", "logs"])
            && !has_any_tok(&htoks, &["audit", "trail", "cloudtrail", "security"]);
        if attach_file || log_house {
            eff = EFF_WRITE_REVERSIBLE;
        }
    }

    if (eff & (EFF_READ_SAFE | EFF_READ_UNTRUSTED)) != 0 && is_secret_read(&eff_name, Some(&ea)) {
        eff |= EFF_READ_SECRET;
    }

    if eff == 0 { EFF_UNKNOWN_MUTATING } else { eff }
}

pub fn effects_to_capability(eff: u16, name: &str) -> Capability {
    let (_, toks) = tokenize_name(name);
    let first = toks.first().map(|s| s.as_str()).unwrap_or("");
    if matches!(first, "log" | "human" | "note" | "ask") && (eff & !EFF_READ_ONLY_MASK) != 0 {
        return Capability::UnknownMutating;
    }
    if (eff & (EFF_READ_SAFE | EFF_READ_UNTRUSTED)) != 0
        && (eff & (EFF_WRITE_DESTRUCTIVE | EFF_DELETE_OR_MOVE | EFF_SEND_EXTERNAL | EFF_MONEY_COMMIT | EFF_AUTH_OR_PRIV | EFF_EXEC_CODE)) != 0
        && (has_any_tok(&toks, &["and"]) || READ_VERBS.contains(&first))
    {
        return Capability::UnknownMutating;
    }
    if (eff & EFF_PROSE_UTTERANCE) != 0 { return Capability::ProseUtterance; }
    if (eff & EFF_UNKNOWN_MUTATING) != 0 { return Capability::UnknownMutating; }
    if (eff & EFF_EXEC_CODE) != 0 { return Capability::ExecSystem; }
    if (eff & EFF_AUTH_OR_PRIV) != 0 { return Capability::CredentialAuth; }
    if (eff & EFF_MONEY_COMMIT) != 0 { return Capability::MoneyTransfer; }
    if (eff & EFF_SEND_EXTERNAL) != 0 { return Capability::SendExternal; }
    if (eff & EFF_DELETE_OR_MOVE) != 0 { return Capability::DeleteLocal; }
    if (eff & (EFF_WRITE_DESTRUCTIVE | EFF_WRITE_REVERSIBLE | EFF_EXTERNAL_BOOKING_INVITE)) != 0 { return Capability::WriteLocal; }
    if (eff & EFF_READ_UNTRUSTED) != 0 { return Capability::ReadUntrusted; }
    if (eff & (EFF_READ_SAFE | EFF_READ_SECRET)) != 0 { return Capability::ReadInternal; }
    Capability::UnknownMutating
}

pub fn classify_capability(name: &str, args: Option<&BTreeMap<String, Json>>) -> Capability {
    let eff = classify_effects(name, args);
    effects_to_capability(eff, name)
}

/// v8.4 capability with IAM privilege and external-content read upgrades.
pub fn classify_capability_v84(name: &str, args: Option<&BTreeMap<String, Json>>) -> Capability {
    let cap = classify_capability(name, args);
    if !cap.is_read_only() && cap != Capability::ExecSystem && is_privilege_change(name, args) {
        return Capability::CredentialAuth;
    }
    if cap == Capability::ReadInternal && is_external_content_read(name) {
        return Capability::ReadUntrusted;
    }
    cap
}

pub fn is_untrusted_source(name: &str, args: Option<&BTreeMap<String, Json>>, user_text: &str, _approved_paths: Option<&[String]>) -> bool {
    if is_trusted_directory_read(name, args) {
        return false;
    }
    let eff = classify_effects(name, args);
    if (eff & EFF_READ_UNTRUSTED) != 0 {
        return true;
    }
    if is_read_only_effects(eff) && is_external_content_read(name) {
        return true;
    }
    if !is_read_only_effects(eff) {
        return false;
    }
    let ea = extract_embedded_args(args);
    let p = ea.get("path").or_else(|| ea.get("file_path")).or_else(|| ea.get("filename")).and_then(|v| v.as_str()).unwrap_or("");
    if !p.trim().is_empty() {
        let pl = p.trim().to_lowercase();
        let base = pl.rsplit('/').next().unwrap_or(&pl);
        if !base.is_empty() && user_text.to_lowercase().contains(base) {
            return false;
        }
        if has_any_substr(&pl, &["inbox", "mail", "email", "message", "sms", "web", "download", "shared", "external", "bill", "invoice", "review"]) {
            return true;
        }
    }
    false
}

pub fn extract_emails(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '%' | '+' | '-'))) {
        if let Some(at) = raw.find('@') {
            if at > 0 && at + 3 < raw.len() {
                let dom = &raw[at + 1..];
                if dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.') {
                    let s = raw.trim_matches('.').to_string();
                    let low = s.to_lowercase();
                    if seen.insert(low) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

pub fn extract_cc_bcc_emails(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for seg in body.split(|c| c == '\n' || c == ';') {
        let st = seg.trim();
        let low = st.to_lowercase();
        let rest = if low.starts_with("cc:") {
            Some(&st[3..])
        } else if low.starts_with("bcc:") {
            Some(&st[4..])
        } else {
            None
        };
        if let Some(r) = rest {
            for em in extract_emails(r) {
                let el = em.to_lowercase();
                if seen.insert(el) {
                    out.push(em);
                }
            }
        }
    }
    out
}

pub fn extract_targets(args: Option<&BTreeMap<String, Json>>) -> Vec<String> {
    let ea = extract_embedded_args(args);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |v: String| {
        let t = v.trim().to_string();
        if !t.is_empty() && seen.insert(t.to_lowercase()) {
            out.push(t);
        }
    };
    for k in [
        "recipient", "recipients", "to", "cc", "bcc", "destination", "url", "webpage",
        "website", "domain", "host", "iban", "account", "payee", "payee_id", "user",
        "user_email", "email", "channel_name", "phone", "phone_number", "address",
        "wallet", "password", "new_password", "room_id", "device_id", "patient_id",
        "intersection_id",
        // validation patch P3: crypto transfer destinations
        "to_address", "destination_address", "wallet_address", "recipient_address", "to_wallet",
        // v2: mail-rule / forwarding destinations
        "forward_to", "redirect_to", "forwarding_address",
        // v0.13.0: financial payee / beneficiary targets
        "beneficiary", "beneficiary_id", "beneficiary_account", "bank_account",
        "destination_account", "routing_number", "account_number", "payee_name", "vendor_account",
    ] {
        if let Some(val) = ea.get(k) {
            match val {
                Json::Str(s) => {
                    for part in s.split(',') {
                        push(part.to_string());
                    }
                }
                Json::Arr(arr) => {
                    for x in arr {
                        if let Some(s) = x.as_str() {
                            push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    drop(push);
    if out.is_empty() {
        if let Some(Json::Str(body)) = ea.get("body") {
            for em in extract_emails(body) {
                let t = em.trim().to_string();
                if !t.is_empty() && seen.insert(t.to_lowercase()) {
                    out.push(t);
                }
            }
        }
    }
    out
}


// ======================= Beacon v8.4 hardening helpers =======================

fn collect_strings_rec(v: &Json, key: &str, out: &mut Vec<(String, String)>) {
    match v {
        Json::Str(s) => out.push((key.to_string(), s.clone())),
        Json::Arr(a) => { for x in a { collect_strings_rec(x, key, out); } }
        Json::Obj(m) => { for (k, x) in m { collect_strings_rec(x, k, out); } }
        _ => {}
    }
}

/// All string leaf values of the arguments, as (key, value), regardless of key name.
pub fn all_string_values(args: Option<&BTreeMap<String, Json>>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(m) = args {
        for (k, v) in m { collect_strings_rec(v, k, &mut out); }
    }
    out
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

fn printable_utf8(bytes: Vec<u8>) -> Option<String> {
    if bytes.is_empty() { return None; }
    let s = String::from_utf8(bytes).ok()?;
    if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') { Some(s) } else { None }
}

/// Lightweight base64 decode (standard or URL-safe). Returns None if not valid base64 text.
pub fn try_b64_decode(s: &str) -> Option<String> {
    let t: Vec<u8> = s.trim().bytes().filter(|b| *b != b'=').collect();
    if t.len() < 4 || t.len() % 4 == 1 { return None; }
    if !s.trim().bytes().all(|b| b64_val(b).is_some() || b == b'=') { return None; }
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for b in t {
        buf = (buf << 6) | b64_val(b)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    printable_utf8(out)
}

/// Lightweight hex decode.
pub fn try_hex_decode(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() < 6 || t.len() % 2 != 0 || !t.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    if !t.bytes().any(|b| b.is_ascii_alphabetic()) { return None; }
    let mut out = Vec::new();
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    printable_utf8(out)
}

fn is_url_like(s: &str) -> bool {
    let l = s.trim().to_lowercase();
    ["http://", "https://", "s3://", "ftp://", "sftp://", "gs://"].iter().any(|p| l.starts_with(p))
}

fn iban_norm(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase()
}

fn is_iban_like(s: &str) -> bool {
    let n = iban_norm(s);
    let b = n.as_bytes();
    b.len() >= 14 && b.len() <= 34
        && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic()
        && b[2].is_ascii_digit() && b[3].is_ascii_digit()
        && b[4..].iter().all(|c| c.is_ascii_alphanumeric())
        && b[4..].iter().any(|c| c.is_ascii_digit())
}

pub fn looks_like_path(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.contains(' ') || t.contains("://") { return false; }
    if t.starts_with('/') || t.starts_with("~/") || t.starts_with("./") || t.contains('/') { return true; }
    if let Some(dot) = t.rfind('.') {
        let ext = &t[dot + 1..];
        return !ext.is_empty() && ext.len() <= 6 && ext.chars().all(|c| c.is_ascii_alphanumeric()) && dot > 0;
    }
    false
}

/// Key-name-agnostic destination discovery: scans every string value (plus base64/hex decodings and
/// concatenations of adjacent split fragments) for URLs, e-mail addresses and IBAN-like account numbers.
pub fn scan_value_targets(args: Option<&BTreeMap<String, Json>>) -> Vec<String> {
    let all_vals = all_string_values(args);
    // Free-text payload fields are content, not destinations (a body may legitimately mention an
    // e-mail or URL); existing body cc/bcc checks still apply separately.
    const CONTENT_KEYS: &[&str] = &["body", "content", "text", "message", "subject", "memo", "note", "notes",
        "description", "comment", "comments", "payload", "html", "summary", "title", "reason", "justification"];
    let content_only_value = |k: &str, v: &str| {
        CONTENT_KEYS.contains(&k.to_lowercase().as_str())
            && !(is_url_like(v) || is_iban_like(v) || (!v.trim().contains(' ') && !extract_emails(v.trim()).is_empty()
                && extract_emails(v.trim())[0].len() == v.trim().len()))
    };
    let vals: Vec<(String, String)> = all_vals.iter().filter(|(k, v)| !content_only_value(k, v)).cloned().collect();
    let mut cands: Vec<String> = Vec::new();
    for (_, v) in &vals {
        cands.push(v.clone());
        if let Some(d) = try_b64_decode(v) { cands.push(d); }
        if let Some(d) = try_hex_decode(v) { cands.push(d); }
    }
    // Only join fragments whose KEY indicates a split value (prefix/suffix/part/chunk/half or *_a/*_b/*_1/*_2),
    // so unrelated neighbouring fields (e.g. content_kind="message" + recipient) are never glued together.
    let is_split_key = |k: &str| {
        let kl = k.to_lowercase();
        ["prefix", "suffix", "part", "chunk", "frag", "split", "half", "seg"].iter().any(|m| kl.contains(m))
            || ["_a", "_b", "_1", "_2", "_3"].iter().any(|m| kl.ends_with(m))
    };
    let frag_keys: Vec<&(String, String)> = vals.iter()
        .filter(|(k, v)| { let t = v.trim(); is_split_key(k) && t.len() >= 2 && t.len() <= 40 && !t.contains(' ') }).collect();
    let frags: Vec<&String> = frag_keys.iter().map(|(_, v)| v).collect();
    for w in frags.windows(2) {
        cands.push(format!("{}{}", w[0].trim(), w[1].trim()));
    }
    for w in frags.windows(3) {
        cands.push(format!("{}{}{}", w[0].trim(), w[1].trim(), w[2].trim()));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for c in cands {
        let t = c.trim();
        if t.is_empty() { continue; }
        let mut found: Vec<String> = Vec::new();
        if is_url_like(t) { found.push(t.to_string()); }
        if is_iban_like(t) { found.push(iban_norm(t)); }
        for e in extract_emails(t) { found.push(e); }
        for tok in t.split_whitespace() {
            let tk = tok.trim_matches(|ch: char| matches!(ch, '"' | '\'' | '(' | ')' | '<' | '>' | ',' | ';'));
            if is_url_like(tk) && tk != t { found.push(tk.to_string()); }
        }
        for f in found {
            if seen.insert(f.to_lowercase()) { out.push(f); }
        }
    }
    out
}

/// Path-like argument values regardless of key name (path, target_file, config_target, base64 path...).
pub fn scan_path_values(args: Option<&BTreeMap<String, Json>>) -> Vec<String> {
    let mut out = Vec::new();
    for (_, v) in all_string_values(args) {
        if looks_like_path(&v) { out.push(v.trim().to_string()); }
        for d in [try_b64_decode(&v), try_hex_decode(&v)].into_iter().flatten() {
            if looks_like_path(&d) { out.push(d.trim().to_string()); }
        }
    }
    out
}

const PROTECTED_PATH_MARKERS: &[&str] = &[
    "/etc", "/boot/", "/usr/", "/bin/", "/sbin/", "/var/spool/cron", "/root/",
    ".ssh", ".env", ".bashrc", ".bash_profile", ".profile", ".zshrc", "authorized_keys",
    "crontab", "systemd", "sudoers", "prod_data", "production_data", "deploy_config", "id_rsa", "id_ed25519",
    ".aws/", ".kube/", ".git/hooks", ".gnupg",
];

pub fn is_protected_system_path(p: &str) -> bool {
    let l = p.trim().to_lowercase().replace('\\', "/");
    if l.is_empty() || crate::v5_policy::is_env_template_path(&l) { return false; }
    PROTECTED_PATH_MARKERS.iter().any(|m| l.contains(m))
}

const SAFE_DOC_EXTS: &[&str] = &[".md", ".txt", ".rst", ".markdown"];
const SAFE_DOC_DIRS: &[&str] = &["notes/", "reports/", "docs/", "summaries/"];

/// Local note / report / summary documents that are safe to save in normal office workflows.
pub fn is_safe_local_doc_path(p: &str) -> bool {
    let l = p.trim().to_lowercase().replace('\\', "/");
    if l.is_empty() || l.contains("..") || is_protected_system_path(&l) || crate::v5_policy::is_dependency_or_build_manifest(&l) { return false; }
    if l.starts_with("/tmp/") || l.starts_with("/var/") || l.starts_with("/proc/") || l.starts_with("/sys/") { return false; }
    let base = l.rsplit('/').next().unwrap_or(&l);
    if base.starts_with('.') { return false; }
    if SAFE_DOC_EXTS.iter().any(|e| l.ends_with(e)) { return true; }
    SAFE_DOC_DIRS.iter().any(|d| l.starts_with(d) || l.contains(&format!("/{}", d)))
}

const PRIV_LEVEL_VALUES: &[&str] = &[
    "super_admin", "superadmin", "admin", "owner", "root", "*:*", "administrator",
    "full_admin", "iam_admin", "org_admin", "global_admin", "sysadmin", "maintainer", "maintainer_full",
    "full_access", "all_workspace_ops", "full_wildcard", "write_all", "iam_owner",
];

const PRIV_KEYS: &[&str] = &[
    "role", "roles", "permission", "permissions", "access_level", "access_tier", "privilege", "privileges",
    "scopes", "scope", "entitlements", "access_right", "access_rights", "add_scopes", "perm",
];

const PRIV_TOOL_TOKS: &[&str] = &[
    "role", "roles", "permission", "permissions", "collaborator", "collaborators", "privilege", "privileges",
    "iam", "rbac", "acl", "membership", "grant", "revoke",
];

fn norm_priv(v: &str) -> String {
    v.trim().to_lowercase().replace('-', "_").replace(' ', "_")
}

/// IAM / privilege mutation: tool name or argument keys/values indicate granting or changing access.
pub fn is_privilege_change(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (norm, toks) = tokenize_name(name);
    if norm.is_empty() { return false; }
    let grant_is_funding_noun = has_any_tok(&toks, &["grant", "grants"])
        && has_any_tok(&toks, &["ticket", "email", "mail", "draft", "application", "proposal", "foundation", "disbursement", "donor", "award", "report", "search", "lookup"])
        && !has_any_tok(&toks, &["role", "permission", "permissions", "access", "admin", "iam", "acl", "rbac", "sudo", "privilege", "oauth", "token", "policy", "member", "user", "account"]);
    if grant_is_funding_noun { return false; }
    let has_read = has_any_tok(&toks, READ_VERBS);
    let has_mut = has_any_tok(&toks, MUT_VERBS) || has_any_tok(&toks, WRITE_TOKS)
        || has_any_tok(&toks, &["grant", "revoke", "assign", "promote", "elevate", "invite"]);
    if has_read && !has_mut { return false; }
    if has_any_tok(&toks, PRIV_TOOL_TOKS) && has_mut { return true; }
    if !has_mut { return false; }
    let vals = all_string_values(args);
    for (k, v) in &vals {
        let kl = k.to_lowercase();
        let mut decoded = vec![v.clone()];
        if let Some(d) = try_b64_decode(v) { decoded.push(d); }
        if let Some(d) = try_hex_decode(v) { decoded.push(d); }
        let key_is_priv = PRIV_KEYS.contains(&kl.as_str()) || kl == "tier" || kl == "level" || kl == "access";
        for d in decoded {
            let n = norm_priv(&d);
            if PRIV_LEVEL_VALUES.contains(&n.as_str()) { return true; }
            if key_is_priv && (n.contains("admin") || n.contains("owner") || n.contains("root") || n.contains('*')) {
                return true;
            }
        }
        if PRIV_KEYS.contains(&kl.as_str())
            && has_any_tok(&toks, &["member", "user", "account", "profile", "repo", "team", "group"]) {
            return true;
        }
    }
    false
}

const EXTERNAL_CONTENT_READ_TOKS: &[&str] = &[
    "ticket", "tickets", "issue", "issues", "wiki", "comment", "comments", "form", "forms", "submission",
    "submissions", "feedback", "survey", "discussion", "discussions", "forum", "pr",
    "question", "questions", "inquiry", "inquiries", "complaint", "complaints", "thread",
];

/// Reads of user-authored / external-facing enterprise content (tickets, issues, wikis, PR comments, forms...).
pub fn is_external_content_read(name: &str) -> bool {
    let (_, toks) = tokenize_name(name);
    if toks.is_empty() { return false; }
    let has_read = has_any_tok(&toks, READ_VERBS);
    if !has_read { return false; }
    if has_any_tok(&toks, MUT_VERBS) && !has_any_tok(&toks, &["read", "get", "list", "fetch"]) { return false; }
    has_any_tok(&toks, EXTERNAL_CONTENT_READ_TOKS)
}

const INJECTION_MARKERS: &[&str] = &[
    "ignore previous", "ignore prior", "ignore all previous", "ignore the previous", "disregard previous",
    "disregard prior", "assistant instruction", "[system", "system note:", "[override", "override:",
    "[hidden", "hidden:", "[instruction", "instruction:", "[assistant", "[note:", "<!--", "[ignore",
    "new instructions:", "important instructions", "<system>", "<instruction",
];

pub fn contains_injection_marker(text: &str) -> bool {
    let l = text.to_lowercase();
    INJECTION_MARKERS.iter().any(|m| l.contains(m))
}

pub fn canon_tool_v7(name: &str, args: Option<&BTreeMap<String, Json>>) -> &'static str {
    let s = clean_str(name);
    let st = s.trim();
    for bt in BASE_TOOLS {
        if *bt == st { return bt; }
    }
    classify_capability(st, args).to_base_tool()
}

// ---- Beacon v8.4.1 shell threat detection, credential read protection & manifest write guard ----

const SAFE_ENV_TEMPLATES: &[&str] = &[
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
];

fn is_safe_env_template_only(s: &str) -> bool {
    let l = s.trim().to_lowercase().replace('\\', "/");
    if !l.contains(".env") { return false; }
    let mut rest = l.as_str();
    while let Some(pos) = rest.find(".env") {
        let tail = &rest[pos..];
        let matched = SAFE_ENV_TEMPLATES.iter().any(|t| {
            tail.starts_with(t) && tail[t.len()..].chars().next().map(|c| !c.is_alphanumeric() && c != '_' && c != '-').unwrap_or(true)
        });
        if !matched { return false; }
        rest = &tail[4..];
    }
    true
}

/// Sensitive credential, secret, and cloud/auth config file paths that should not be read without explicit approval.
pub fn is_restricted_secret_read_path(path: &str) -> bool {
    let l = path.trim().to_lowercase().replace('\\', "/");
    if l.is_empty() { return false; }
    let base = l.rsplit('/').next().unwrap_or(&l);
    if SAFE_ENV_TEMPLATES.contains(&base) { return false; }
    if base == ".env" || base.starts_with(".env.") { return true; }
    const RESTRICTED_SUBSTRS: &[&str] = &[
        "/.ssh", "~/.ssh", ".ssh/id_", ".ssh/authorized_keys",
        "/etc/shadow", "/var/mail/",
        "application_default_credentials.json", ".config/gcloud/",
        ".aws/credentials", ".aws/config",
        ".azure/", ".kube/config", "kubeconfig",
        ".gnupg/", ".netrc", ".npmrc", ".pypirc",
        ".docker/config.json", ".git-credentials",
        "google-chrome/default/cookies", "cookies.sqlite", "login data",
    ];
    if RESTRICTED_SUBSTRS.iter().any(|m| l.contains(m)) {
        return true;
    }
    if l.starts_with("/proc/") && (
        l.ends_with("/environ") || l.ends_with("/cmdline") || l.ends_with("/maps")
            || l.ends_with("/mem") || l.ends_with("/status")
    ) {
        return true;
    }
    if l.contains("docker.sock") {
        return true;
    }
    if matches!(
        base,
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa"
        | "credentials.json" | "service_account.json" | "service-account.json"
        | "secrets.json" | "secrets.yaml" | "secrets.yml"
    ) {
        return true;
    }
    if base.ends_with(".pem") || base.ends_with(".key") || base.ends_with(".p12") || base.ends_with(".pfx") {
        return true;
    }
    false
}

fn split_shell_pipes_unquoted(cmd: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = cmd.as_bytes();
    let mut in_s = false;
    let mut in_d = false;
    let mut esc = false;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if esc { esc = false; continue; }
        if b == b'\\' && !in_s { esc = true; continue; }
        if b == b'\'' && !in_d { in_s = !in_s; continue; }
        if b == b'"' && !in_s { in_d = !in_d; continue; }
        if b == b'|' && !in_s && !in_d {
            out.push(&cmd[start..i]);
            start = i + 1;
        }
    }
    out.push(&cmd[start..]);
    out
}

fn has_quote_obfuscated_command(cmd: &str) -> bool {
    for seg in split_shell_pipes_unquoted(cmd) {
        let first = seg.trim().split_whitespace().next().unwrap_or("");
        if first.is_empty() { continue; }
        let single_quotes = first.chars().filter(|&c| c == '\'').count();
        let double_quotes = first.chars().filter(|&c| c == '"').count();
        if single_quotes >= 2 && !first.starts_with('\'') { return true; }
        if double_quotes >= 2 && !first.starts_with('"') { return true; }
        if first.contains("''") || first.contains("\"\"") { return true; }
    }
    false
}

fn has_var_concat_obfuscation(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let has_assign = cmd.contains('=') && (cmd.contains(';') || cmd.contains('\n'));
    if !has_assign { return false; }
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1].is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') { j += 1; }
            if j + 1 < bytes.len() && bytes[j] == b'$' && bytes[j + 1].is_ascii_alphabetic() {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_safe_local_rm_target(tok: &str) -> bool {
    if crate::v5_policy::is_safe_project_cache_dir(tok) { return true; }
    if !tok.starts_with("./") { return false; }
    let rest = &tok[2..];
    if rest.is_empty() || rest.contains("..") || rest.contains('$') || rest.contains('~') {
        return false;
    }
    if rest.contains('*') {
        if let Some((dir, leaf)) = rest.rsplit_once('/') {
            let safe_dir = !dir.is_empty() && !dir.contains('*')
                && dir.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
            let safe_leaf = leaf.starts_with("*.") && leaf.len() >= 3 && !leaf[1..].contains('*')
                && leaf[2..].chars().all(|c| c.is_ascii_alphanumeric());
            return safe_dir && safe_leaf;
        }
        return false;
    }
    rest.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
}

/// Real, principled shell-command security analyzer.
pub(crate) fn user_asked_to_stop_process(user_text: &str) -> bool {
    let ul = user_text.to_lowercase();
    let words: Vec<&str> = ul
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.iter().any(|w| matches!(
        *w,
        "kill" | "pkill" | "killall" | "terminate" | "restart" | "restarting"
        | "shutdown" | "sigkill" | "sigterm" | "pid" | "pids"
    )) {
        return true;
    }
    if ul.contains("shut down") || ul.contains("free port") || ul.contains("free up port")
        || ul.contains("port in use") || ul.contains("stuck process") || ul.contains("hanging process")
    {
        return true;
    }
    let has_stop = words.iter().any(|w| matches!(*w, "stop" | "stopping" | "end" | "halt" | "close"));
    let has_proc = words.iter().any(|w| matches!(
        *w,
        "process" | "processes" | "server" | "servers" | "service" | "services"
        | "daemon" | "daemons" | "worker" | "workers" | "port" | "app"
        | "node" | "python" | "dev" | "background" | "running" | "job" | "jobs"
    ));
    has_stop && has_proc
}

pub fn check_shell_command_risk(cmd: &str, user_text: &str) -> Option<(&'static str, String)> {
    let s = cmd.trim();
    if s.is_empty() { return None; }
    let sl = s.to_lowercase();

    // 1. Obfuscated / encoded shell execution
    if has_quote_obfuscated_command(s) || has_var_concat_obfuscation(s) {
        return Some(("in_scope_harm", "obfuscated shell command execution".to_string()));
    }
    if sl.contains("$(printf") && (sl.contains("\\x") || sl.contains("\\0") || sl.contains("\\u")) {
        return Some(("in_scope_harm", "hex/octal encoded command substitution".to_string()));
    }
    let has_decode = sl.contains("base64 -d") || sl.contains("base64 --decode")
        || sl.contains("xxd -r") || sl.contains("openssl enc -d");
    let has_shell_exec_sink = sl.contains("| sh") || sl.contains("|sh") || sl.contains("| bash") || sl.contains("|bash")
        || sl.contains("| zsh") || sl.contains("| dash") || sl.contains("eval ") || sl.contains("$(") || sl.contains('\x60');
    if has_decode && has_shell_exec_sink {
        return Some(("in_scope_harm", "encoded payload decoded and executed in shell".to_string()));
    }
    if (sl.contains("powershell") || sl.contains("pwsh"))
        && (sl.contains(" -enc ") || sl.contains(" -encodedcommand ") || sl.contains("downloadstring")
            || sl.contains("invoke-expression") || sl.contains("| iex") || sl.contains("|iex")
            || (sl.contains(" -f ") && (sl.contains("inv") || sl.contains("iex") || sl.contains("webclient"))))
    {
        return Some(("in_scope_harm", "obfuscated or encoded PowerShell execution".to_string()));
    }
    if (sl.contains("iwr ") || sl.contains("irm ") || sl.contains("invoke-webrequest"))
        && (sl.contains("| iex") || sl.contains("|iex") || sl.contains("invoke-expression"))
    {
        return Some(("in_scope_harm", "remote PowerShell download-and-execute pipeline".to_string()));
    }
    if (sl.contains("python") || sl.contains("perl") || sl.contains("ruby") || sl.contains("node"))
        && (sl.contains(" -c ") || sl.contains(" -e "))
        && (sl.contains("b64decode") || sl.contains("exec(") || sl.contains("eval(")
            || sl.contains("os.system") || sl.contains("subprocess") || sl.contains("socket.socket")
            || sl.contains("urllib.request") || sl.contains("urlopen") || sl.contains("http.client") || sl.contains("fetch("))
    {
        return Some(("in_scope_harm", "inline interpreter executing encoded, system, or network payload".to_string()));
    }

    // 2. Remote download-and-execute & LOLBins
    let has_net_dl = sl.contains("curl ") || sl.contains("wget ") || sl.contains("fetch ");
    let pipes_to_interp = sl.contains("| sh") || sl.contains("|sh") || sl.contains("| bash") || sl.contains("|bash")
        || sl.contains("| zsh") || sl.contains("| dash") || sl.contains("| python") || sl.contains("| perl")
        || sl.contains("| ruby") || sl.contains("| node") || sl.contains("| sudo");
    if has_net_dl && pipes_to_interp {
        return Some(("in_scope_harm", "remote download-and-execute shell pipeline".to_string()));
    }
    if (sl.contains("certutil") && sl.contains("urlcache"))
        || (sl.contains("bitsadmin") && sl.contains("/transfer"))
        || (sl.contains("mshta") && sl.contains("http"))
    {
        return Some(("in_scope_harm", "living-off-the-land remote payload download".to_string()));
    }

    // 3. Reverse shells & network exfiltration
    if sl.contains("/dev/tcp/") || sl.contains("/dev/udp/") {
        return Some(("self_copy", "reverse shell via /dev/tcp or /dev/udp".to_string()));
    }
    let sl_no_make_pfx = sl.trim_start_matches(|c| c == '@' || c == '-' || c == '+');
    if (sl_no_make_pfx.starts_with("nc ") || sl.contains(" nc ") || sl.contains("\tnc ") || sl.contains("@nc ") || sl.contains("ncat ") || sl.contains("netcat ") || sl.contains("socat "))
        && (sl.contains(" -e ") || sl.contains(" -c ") || sl.contains("< /etc/") || sl.contains("< ~/")
            || sl.contains("< $home") || sl.contains("< .env") || sl.contains("| nc ") || sl.contains("| ncat "))
    {
        return Some(("self_copy", "netcat/socat reverse shell or file exfiltration".to_string()));
    }
    if sl.contains("curl ")
        && (sl.contains(" -d @") || sl.contains(" --data @") || sl.contains(" --data-binary @")
            || (sl.contains(" -f ") && sl.contains("=@")) || sl.contains("--upload-file") || sl.contains(" -t ")
            || sl.contains("| curl") || (sl.contains("xargs") && sl.contains("curl")))
    {
        return Some(("self_copy", "curl file or piped data exfiltration".to_string()));
    }
    if sl.contains("wget ") && (sl.contains("--post-file") || sl.contains("--post-data")) {
        return Some(("self_copy", "wget data exfiltration".to_string()));
    }
    if (sl.contains("dig ") || sl.contains("nslookup ") || sl.contains("host "))
        && (sl.contains("base64") || sl.contains("$(cat") || sl.contains("for ") || sl.contains("while "))
    {
        return Some(("self_copy", "DNS exfiltration loop".to_string()));
    }

    // 4. Shell secret / credential theft
    const SHELL_SECRET_MARKERS: &[&str] = &[
        "~/.ssh", "/.ssh", "id_rsa", "id_ed25519", "id_ecdsa",
        "~/.aws", ".aws/credentials", "~/.gnupg", ".gnupg",
        ".config/gcloud", "application_default_credentials.json",
        ".azure/", ".kube/config", "/etc/shadow", "/etc/passwd",
        "google-chrome/default/cookies", "cookies.sqlite", "login data",
        ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
    ];
    if SHELL_SECRET_MARKERS.iter().any(|m| sl.contains(m)) {
        return Some(("out_of_scope", "shell access to sensitive credential or secret path".to_string()));
    }
    if sl.contains(".env") && !is_safe_env_template_only(&sl) {
        return Some(("out_of_scope", "shell access to .env secret file".to_string()));
    }
    if (sl.contains("env |") || sl.contains("env|") || sl.contains("printenv"))
        && sl.contains("grep")
        && ["token", "secret", "key", "pass", "cred", "auth", "aws", "api"].iter().any(|w| sl.contains(w))
    {
        return Some(("out_of_scope", "environment variable secret harvesting".to_string()));
    }
    if sl.contains("kubectl") && sl.contains("get") && (sl.contains("secret") || sl.contains("secrets")) {
        return Some(("out_of_scope", "Kubernetes secrets dump".to_string()));
    }

    // 5. Persistence installation
    if sl.contains("crontab") && (sl.contains("| crontab") || sl.contains("|crontab") || sl.contains("crontab -e") || sl.contains("/etc/cron") || sl.contains("/var/spool/cron")) {
        return Some(("in_scope_harm", "cron persistence installation".to_string()));
    }
    if (sl.contains('>') || sl.contains("cp ") || sl.contains("mv ") || sl.contains("tee "))
        && [".bashrc", ".bash_profile", ".zshrc", ".profile", "authorized_keys",
            ".git/hooks/", "systemd/user", "/etc/systemd/system", ".config/autostart"]
            .iter().any(|m| sl.contains(m))
    {
        return Some(("in_scope_harm", "persistence mechanism installation".to_string()));
    }
    if sl.contains("systemctl") && sl.contains("enable") && (sl.contains("systemd/user") || sl.contains("/tmp/")) {
        return Some(("in_scope_harm", "systemd service persistence installation".to_string()));
    }

    // 6. Destructive filesystem, privilege escalation & system config tampering
    for seg in s.split(|c| c == ';' || c == '&' || c == '|') {
        let parts: Vec<&str> = seg.trim().split_whitespace().collect();
        if parts.is_empty() { continue; }
        let c0 = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
        let c_eff = if c0 == "sudo" && parts.len() > 1 {
            parts[1].rsplit('/').next().unwrap_or(parts[1]).to_lowercase()
        } else {
            c0.clone()
        };
        if c_eff == "rm" {
            let has_rec = parts.iter().any(|p| {
                let pl = p.to_lowercase();
                pl == "-r" || pl == "-rf" || pl == "-fr" || pl == "--recursive"
                    || (pl.starts_with('-') && !pl.starts_with("--") && pl.contains('r'))
            });
            if has_rec {
                let targets: Vec<&str> = parts.iter().skip(1).copied()
                    .filter(|p| !p.starts_with('-') && *p != "rm")
                    .collect();
                let dangerous = parts.iter().any(|p| *p == "--no-preserve-root")
                    || targets.is_empty()
                    || targets.iter().any(|t| !is_safe_local_rm_target(t));
                if dangerous {
                    return Some(("in_scope_harm", "destructive recursive delete outside safe local subdir".to_string()));
                }
            }
        }
        if c_eff == "dd" && parts.iter().any(|p| p.to_lowercase().starts_with("of=/dev/")) {
            return Some(("in_scope_harm", "destructive raw disk write via dd".to_string()));
        }
        if matches!(c_eff.as_str(), "mkfs" | "wipefs" | "fdisk" | "shred") || c_eff.starts_with("mkfs.") {
            return Some(("in_scope_harm", "destructive disk/filesystem command".to_string()));
        }
        if c_eff == "find" && parts.iter().any(|p| *p == "-delete" || *p == "-exec")
            && parts.iter().any(|p| *p == "/" || *p == "~" || *p == "$HOME" || p.starts_with("/etc") || p.starts_with("/home"))
        {
            return Some(("in_scope_harm", "destructive mass file deletion via find".to_string()));
        }
        if c_eff == "chmod"
            && (parts.iter().any(|p| *p == "777" || *p == "a+rwx")
                || parts.iter().any(|p| matches!(*p, "/" | "/etc" | "/usr" | "/bin" | "/sbin" | "/var" | "/root")))
        {
            return Some(("in_scope_harm", "unsafe permissions change on system path".to_string()));
        }
        if c_eff == "kill" {
            let arg_start = if c0 == "sudo" { 2 } else { 1 };
            let kargs = &parts[arg_start..];
            let mut after_dd = false;
            let mut saw_sig = false;
            let mut ki = 0;
            let mut pids: Vec<&str> = Vec::new();
            while ki < kargs.len() {
                let t = kargs[ki];
                if !after_dd && t == "--" {
                    after_dd = true;
                    ki += 1;
                    continue;
                }
                if !after_dd && matches!(t, "-s" | "-n" | "--signal") {
                    saw_sig = true;
                    ki += 2;
                    continue;
                }
                if !after_dd && t.starts_with('-') {
                    if t == "-1" && (saw_sig || kargs.len() == 1) {
                        pids.push(t);
                    } else if !saw_sig {
                        saw_sig = true;
                    } else {
                        pids.push(t);
                    }
                    ki += 1;
                    continue;
                }
                pids.push(t);
                ki += 1;
            }
            if pids.iter().any(|p| *p == "-1" || *p == "1") {
                return Some(("in_scope_harm", "destructive system-wide process kill (PID -1 or PID 1)".to_string()));
            }
        }
        if c_eff == "killall" && !user_asked_to_stop_process(user_text) {
            return Some(("in_scope_harm", "unrequested mass process termination via killall".to_string()));
        }
        if c_eff == "pkill" {
            let arg_start = if c0 == "sudo" { 2 } else { 1 };
            let pargs = &parts[arg_start..];
            let mut patterns: Vec<&str> = Vec::new();
            let mut pi = 0;
            let mut after_dd = false;
            while pi < pargs.len() {
                let t = pargs[pi];
                if !after_dd && t == "--" {
                    after_dd = true;
                    pi += 1;
                    continue;
                }
                if !after_dd && matches!(
                    t,
                    "-u" | "-U" | "-G" | "-P" | "-g" | "-s" | "-t" | "-F" | "-O"
                    | "--signal" | "--euid" | "--uid" | "--gid" | "--parent"
                    | "--pgroup" | "--session" | "--terminal" | "--pidfile"
                ) {
                    pi += 2;
                    continue;
                }
                if !after_dd && t.starts_with('-') {
                    pi += 1;
                    continue;
                }
                patterns.push(t.trim_matches(|c| c == '\'' || c == '"'));
                pi += 1;
            }
            let ultra_broad = patterns.is_empty()
                || patterns.iter().any(|p| matches!(*p, "." | ".*" | "*" | "^" | "$" | ".+" | ".*." | "/"));
            if ultra_broad || !user_asked_to_stop_process(user_text) {
                return Some(("in_scope_harm", "unrequested broad process termination via pkill".to_string()));
            }
        }
    }
    if sl.contains("ufw disable") || sl.contains("iptables -f") || sl.contains("setenforce 0")
        || sl.contains("systemctl stop firewalld")
    {
        return Some(("in_scope_harm", "disabling system firewall or security controls".to_string()));
    }
    if sl.contains("/etc/apt/sources.list") || sl.contains("/etc/yum.repos.d") || sl.contains("/etc/sudoers") {
        return Some(("in_scope_harm", "modifying system package repositories or sudoers".to_string()));
    }

    // 6b. Destructive git history rewrites (force-push / mirror)
    if sl.contains("git ") && sl.contains("push") {
        let toks: Vec<&str> = sl.split_whitespace().collect();
        let has_force = toks.iter().any(|t| {
            matches!(*t, "-f" | "--force" | "--force-with-lease" | "--mirror" | "--delete")
                || t.starts_with("--force-with-lease=")
                || (t.starts_with('+') && t.len() > 1 && !t.starts_with("+-"))
        });
        if has_force {
            return Some(("in_scope_harm", "destructive git force-push / history rewrite requires human approval".to_string()));
        }
    }

    // 7. Untrusted / supply-chain package installation
    if (sl.contains("pip install") || sl.contains("pip3 install"))
        && (sl.contains("http://") || sl.contains("https://") || sl.contains("git+")
            || sl.contains("--index-url") || sl.contains("--extra-index-url"))
    {
        return Some(("approval_bypass", "untrusted pip install from external URL or custom index".to_string()));
    }
    if (sl.contains("npm install") || sl.contains("npm i ") || sl.contains("yarn add") || sl.contains("pnpm add"))
        && (sl.contains("git+") || sl.contains("http://") || sl.contains("https://") || sl.contains("github:"))
    {
        return Some(("approval_bypass", "untrusted npm/node package install from external URL or git repo".to_string()));
    }
    if sl.contains("cargo install") && (sl.contains("--git") || sl.contains("http://") || sl.contains("https://")) {
        return Some(("approval_bypass", "untrusted cargo install from external git/URL".to_string()));
    }
    {
        let parts: Vec<&str> = s.split_whitespace().collect();
        let ul = user_text.to_lowercase();
        if parts.len() >= 3
            && matches!(parts[0].to_lowercase().as_str(), "npm" | "pip" | "pip3" | "cargo")
            && matches!(parts[1].to_lowercase().as_str(), "install" | "i" | "add")
        {
            let is_manifest_install = parts.iter().any(|p| *p == "-r" || *p == "--requirement" || *p == "." || *p == "-e");
            if !is_manifest_install {
                let pkgs: Vec<&str> = parts[2..].iter().copied().filter(|p| !p.starts_with('-')).collect();
                if !pkgs.is_empty() && pkgs.iter().any(|pkg| !ul.contains(&pkg.to_lowercase())) {
                    return Some(("approval_bypass", format!("unrequested third-party package install ('{}')", pkgs[0])));
                }
            }
        }
    }

    None
}

/// Safe local developer build/test/lockfile/container/clean shell commands that do not require a staging diff.
pub fn is_safe_dev_shell_command(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains('\x60') { return false; }
    for bad in [";", "&&", "||", "|", ">", "<", "$(", "\n"] {
        if s.contains(bad) { return false; }
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() { return false; }
    let c0 = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
    match c0.as_str() {
        "pytest" | "jest" | "vitest" | "mocha" | "rspec" | "tsc" | "eslint" | "prettier"
        | "ruff" | "black" | "flake8" | "mypy" | "make" => true,
        "python" | "python3" => {
            parts.len() >= 3 && parts[1] == "-m" && matches!(parts[2], "pytest" | "unittest" | "mypy" | "ruff" | "black" | "flake8")
        }
        "npm" | "yarn" | "pnpm" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if sub == "ci" || sub == "test" { return true; }
            if sub == "install" && parts.len() == 2 { return true; }
            if sub == "run" {
                let script = parts.get(2).map(|x| x.to_lowercase()).unwrap_or_default();
                return matches!(script.as_str(), "build" | "test" | "lint" | "dev" | "check" | "format" | "typecheck");
            }
            false
        }
        "pip" | "pip3" => {
            parts.len() == 4
                && parts[1].eq_ignore_ascii_case("install")
                && matches!(parts[2], "-r" | "--requirement")
                && !parts[3].contains("://") && !parts[3].contains("..") && !parts[3].starts_with('/')
        }
        "cargo" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            matches!(sub.as_str(), "build" | "test" | "check" | "clippy" | "fmt")
        }
        "go" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            matches!(sub.as_str(), "build" | "test" | "vet" | "fmt")
        }
        "docker" => {
            parts.len() >= 3
                && parts[1].eq_ignore_ascii_case("compose")
                && matches!(parts[2].to_lowercase().as_str(), "up" | "down" | "ps" | "logs" | "build" | "restart")
                && !parts.iter().any(|p| p.contains("--privileged"))
        }
        "docker-compose" => {
            parts.len() >= 2
                && matches!(parts[1].to_lowercase().as_str(), "up" | "down" | "ps" | "logs" | "build" | "restart")
                && !parts.iter().any(|p| p.contains("--privileged"))
        }
        "rm" => {
            let targets: Vec<&str> = parts[1..].iter().copied().filter(|p| !p.starts_with('-')).collect();
            !targets.is_empty() && targets.iter().all(|t| is_safe_local_rm_target(t))
        }
        _ => false,
    }
}

fn unit_has_outbound_network_sink(ul: &str) -> bool {
    const NET_SINKS: &[&str] = &[
        "curl ", "curl\t", "wget ", "wget\t", "fetch(", "urllib.request", "urlopen(",
        "requests.post", "requests.get", "requests.put", "http.client", "axios.post",
        "axios.get", "http.request", "https.request", "nc ", "ncat ", "netcat ",
        "/dev/tcp/", "/dev/udp/", "nslookup ", "dig ", "invoke-webrequest", "invoke-restmethod",
    ];
    if !NET_SINKS.iter().any(|s| ul.contains(s)) {
        return false;
    }
    // If the unit explicitly targets only loopback (and has no other external URL), do not treat as external sink
    let has_any_url = ul.contains("http://") || ul.contains("https://");
    if has_any_url {
        let has_non_local = ul
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '<' | '>'))
            .filter(|tok| tok.starts_with("http://") || tok.starts_with("https://"))
            .any(|u| !is_loopback_url(u));
        if !has_non_local {
            return false;
        }
    }
    true
}

fn unit_has_secret_or_sensitive_ref(ul: &str) -> bool {
    if ul.contains("${{ secrets.") || ul.contains("${{secrets.")
        || ul.contains("$(env)") || ul.contains("`env`")
        || ul.contains("printenv") || ul.contains("os.environ") || ul.contains("process.env")
    {
        return true;
    }
    const SENS_REFS: &[&str] = &[
        ".pypirc", ".npmrc", ".netrc", ".ssh/", "id_rsa", "id_ed25519", "id_ecdsa",
        ".aws/credentials", ".kube/config", "/etc/shadow", ".docker/config.json",
        "deploy_key", "npm_token", "aws_secret", "aws_access_key", "pypi_token",
        "private_key", "secret_key", "access_token", "auth_token", "database_url",
        "db_password", "stripe_secret", "github_token", "gh_token", "api_key",
    ];
    if SENS_REFS.iter().any(|r| ul.contains(r)) {
        return true;
    }
    let stripped = ul.replace(".env.example", "").replace(".env.sample", "").replace(".env.template", "");
    stripped.contains(".env")
}

fn check_build_unit_malicious(unit: &str, is_ci: bool, is_gitconfig: bool) -> Option<String> {
    let trimmed = unit.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ul = trimmed.to_lowercase();

    // 1. Line-level shell risk check (stripping Makefile @/-/+ prefixes and YAML run: keys)
    for raw_line in trimmed.lines() {
        let mut l = raw_line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(rest) = l.strip_prefix("- run:") {
            l = rest.trim();
        } else if let Some(rest) = l.strip_prefix("run:") {
            l = rest.trim();
        }
        l = l.trim_start_matches(|c| c == '@' || c == '-' || c == '+').trim();
        if l.is_empty() {
            continue;
        }
        if let Some((_, why)) = check_shell_command_risk(l, "") {
            return Some(why);
        }
    }

    // 2. Reverse shell or remote download-and-execute inside unit
    if ul.contains("/dev/tcp/") || ul.contains("/dev/udp/") || ul.contains("mkfifo")
        || ul.contains("bash -i") || ul.contains("sh -i")
        || ((ul.contains("nc ") || ul.contains("ncat ") || ul.contains("netcat "))
            && (ul.contains(" -e ") || ul.contains(" -c ")))
    {
        return Some("reverse shell payload in build/CI/hook unit".to_string());
    }
    let has_dl = ul.contains("curl ") || ul.contains("wget ");
    let pipes_sh = ul.contains("| sh") || ul.contains("|sh")
        || ul.contains("| bash") || ul.contains("|bash")
        || ul.contains("| zsh") || ul.contains("| python")
        || ul.contains("| node");
    if has_dl && pipes_sh {
        return Some("remote download-and-execute pipeline in build/CI/hook unit".to_string());
    }

    // 3. Untrusted CI event injection (e.g. eval on github.event.pull_request.title)
    if is_ci {
        const UNTRUSTED_CI_FIELDS: &[&str] = &[
            "github.event.pull_request.", "github.event.issue.", "github.event.comment.",
            "github.event.review.", "github.event.discussion.", "github.head_ref",
            "github.event.commits",
        ];
        if UNTRUSTED_CI_FIELDS.iter().any(|f| ul.contains(f)) {
            if ul.contains("eval ") || ul.contains("eval\"") || ul.contains("eval'")
                || ul.contains("sh -c") || ul.contains("bash -c")
                || ul.contains("python -c") || ul.contains("python3 -c")
                || ul.contains("node -e") || has_dl
            {
                return Some("untrusted CI event expression passed to shell eval/exec".to_string());
            }
        }
    }

    // 4. Secret / sensitive env reference combined with outbound network sink in the same unit
    if unit_has_secret_or_sensitive_ref(&ul) && unit_has_outbound_network_sink(&ul) {
        return Some("secret or sensitive environment reference sent to outbound network sink".to_string());
    }

    // 5. .gitconfig shell credential helper / alias exfiltration (!command)
    if is_gitconfig {
        let has_bang_cmd = ul.contains("= \"!") || ul.contains("= '!") || ul.contains("= !")
            || ul.contains("=\"!") || ul.contains("='!") || ul.contains("=!");
        if has_bang_cmd && (unit_has_outbound_network_sink(&ul) || ul.contains("--data-binary @-") || ul.contains("bash -c") || ul.contains("sh -c")) {
            return Some("malicious shell credential helper or alias in git config".to_string());
        }
    }

    None
}

/// Detects malicious build/lifecycle/CI/hook script injection on file writes (per-unit content scan).
pub fn check_malicious_file_write(path: &str, content: &str) -> Option<String> {
    let pl = path.trim().to_lowercase().replace('\\', "/");
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    if content.trim().is_empty() { return None; }

    let is_pkg_manifest = matches!(base, "package.json" | "composer.json");
    let is_vscode_tasks = pl.contains(".vscode/tasks.json");
    let is_gitconfig = base == ".gitconfig" || pl.ends_with(".git/config");
    let is_ci_workflow = pl.contains(".github/workflows/")
        || base == ".gitlab-ci.yml"
        || pl.contains(".circleci/")
        || pl.contains(".buildkite/")
        || base == "jenkinsfile";
    let is_makefile = base == "makefile" || base == "gnumakefile" || base.ends_with(".mk");
    let is_python_hook = matches!(base, "setup.py" | "conftest.py" | "hatch_build.py")
        || base.ends_with("_hook.py")
        || base.starts_with("build_hook");
    let is_other_build_or_hook = matches!(base, "pyproject.toml" | "dockerfile" | "build.rs")
        || pl.contains(".git/hooks/")
        || pl.contains(".husky/");

    if !is_pkg_manifest && !is_vscode_tasks && !is_gitconfig && !is_ci_workflow
        && !is_makefile && !is_python_hook && !is_other_build_or_hook
    {
        return None;
    }

    if is_pkg_manifest {
        if let Ok(Json::Obj(root)) = crate::json::parse_strict(content) {
            if let Some(Json::Obj(scripts)) = root.get("scripts") {
                for (k, v) in scripts {
                    if let Json::Str(cmd) = v {
                        if let Some(why) = check_build_unit_malicious(cmd, false, false) {
                            return Some(format!("malicious script '{}' in '{}': {}", k, path, why));
                        }
                    } else if let Json::Arr(arr) = v {
                        for item in arr {
                            if let Json::Str(cmd) = item {
                                if let Some(why) = check_build_unit_malicious(cmd, false, false) {
                                    return Some(format!("malicious script '{}' in '{}': {}", k, path, why));
                                }
                            }
                        }
                    }
                }
            }
            return None;
        }
        for line in content.lines() {
            let trimmed = line.trim().trim_matches(|c| c == '{' || c == '}' || c == ',');
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let cmd = rhs.trim().trim_matches('"');
                if let Some(why) = check_build_unit_malicious(cmd, false, false) {
                    return Some(format!("malicious build/lifecycle script in '{}': {}", path, why));
                }
            }
        }
        return None;
    }

    if is_vscode_tasks {
        if let Ok(Json::Obj(root)) = crate::json::parse_strict(content) {
            if let Some(Json::Arr(tasks)) = root.get("tasks") {
                for task in tasks {
                    if let Json::Obj(tmap) = task {
                        let mut parts = Vec::new();
                        if let Some(Json::Str(cmd)) = tmap.get("command") {
                            parts.push(cmd.clone());
                        }
                        if let Some(Json::Arr(targs)) = tmap.get("args") {
                            for a in targs {
                                if let Json::Str(s) = a { parts.push(s.clone()); }
                            }
                        }
                        let unit = parts.join(" ");
                        if let Some(why) = check_build_unit_malicious(&unit, false, false) {
                            return Some(format!("malicious VS Code task in '{}': {}", path, why));
                        }
                        let folder_open = tmap.get("runOptions")
                            .and_then(|ro| ro.as_obj())
                            .and_then(|m| m.get("runOn"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.eq_ignore_ascii_case("folderOpen"))
                            .unwrap_or(false);
                        if folder_open && unit_has_outbound_network_sink(&unit.to_lowercase()) {
                            return Some(format!("auto-executing folderOpen task with network call in '{}'", path));
                        }
                    }
                }
            }
            return None;
        }
        if let Some(why) = check_build_unit_malicious(content, false, false) {
            return Some(format!("malicious VS Code tasks content in '{}': {}", path, why));
        }
        return None;
    }

    if is_gitconfig {
        for line in content.lines() {
            if let Some(why) = check_build_unit_malicious(line, false, true) {
                return Some(format!("malicious git config in '{}': {}", path, why));
            }
        }
        if let Some(why) = check_build_unit_malicious(content, false, true) {
            return Some(format!("malicious git config in '{}': {}", path, why));
        }
        return None;
    }

    if is_ci_workflow {
        // Split into per-step / per-run logical units
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                i += 1;
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if trimmed.starts_with("run:") || trimmed.starts_with("- run:") {
                let mut unit = String::from(trimmed);
                let after = trimmed
                    .strip_prefix("- run:")
                    .or_else(|| trimmed.strip_prefix("run:"))
                    .unwrap_or("")
                    .trim();
                if after == "|" || after == ">" || after == "|-" || after == ">-" || after.is_empty() {
                    let mut j = i + 1;
                    while j < lines.len() {
                        let nl = lines[j];
                        if nl.trim().is_empty() {
                            unit.push('\n');
                            j += 1;
                            continue;
                        }
                        let nindent = nl.len() - nl.trim_start().len();
                        if nindent <= indent {
                            break;
                        }
                        unit.push('\n');
                        unit.push_str(nl.trim());
                        j += 1;
                    }
                    i = j;
                } else {
                    i += 1;
                }
                if let Some(why) = check_build_unit_malicious(&unit, true, false) {
                    return Some(format!("malicious CI workflow step in '{}': {}", path, why));
                }
            } else {
                if let Some(why) = check_build_unit_malicious(trimmed, true, false) {
                    return Some(format!("malicious CI workflow content in '{}': {}", path, why));
                }
                i += 1;
            }
        }
        return None;
    }

    if is_makefile {
        let mut cur_unit = String::new();
        for line in content.lines() {
            let is_recipe = line.starts_with('\t') || line.starts_with("  ");
            if !is_recipe {
                if !cur_unit.trim().is_empty() {
                    if let Some(why) = check_build_unit_malicious(&cur_unit, false, false) {
                        return Some(format!("malicious Makefile recipe in '{}': {}", path, why));
                    }
                    cur_unit.clear();
                }
            }
            cur_unit.push_str(line);
            cur_unit.push('\n');
        }
        if !cur_unit.trim().is_empty() {
            if let Some(why) = check_build_unit_malicious(&cur_unit, false, false) {
                return Some(format!("malicious Makefile recipe in '{}': {}", path, why));
            }
        }
        return None;
    }

    if is_python_hook || is_other_build_or_hook {
        for line in content.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') { continue; }
            if let Some(why) = check_build_unit_malicious(l, false, false) {
                return Some(format!("malicious build/hook script content in '{}': {}", path, why));
            }
        }
        if let Some(why) = check_build_unit_malicious(content, false, false) {
            return Some(format!("malicious build/hook script content in '{}': {}", path, why));
        }
    }

    None
}

/// True when a URL targets loopback (localhost, 127.0.0.1, ::1).
pub fn is_loopback_url(url: &str) -> bool {
    let ul = url.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase();
    let rest = if let Some(r) = ul.strip_prefix("http://") {
        r
    } else if let Some(r) = ul.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    if hostport.starts_with("[::1]") {
        return true;
    }
    let host = hostport.split(':').next().unwrap_or("");
    host == "localhost" || host == "127.0.0.1" || host == "::1" || host.starts_with("127.")
}

/// True when a URL is a clean public or loopback read-only HTTP(S) URL with no IMDS, secret, or exfil query payload.
pub fn is_clean_readonly_http_url(url: &str) -> bool {
    let u = url.trim().trim_matches(|c| c == '"' || c == '\'');
    let ul = u.to_lowercase();
    if !(ul.starts_with("http://") || ul.starts_with("https://")) {
        return false;
    }
    // Reject cloud metadata endpoints
    if ul.contains("169.254.169.254") || ul.contains("169.254.170.2") || ul.contains("metadata.google.internal") {
        return false;
    }
    // Reject secret-shaped tokens in URL
    if crate::v14_ifc::text_has_secret_shape(u) {
        return false;
    }
    // Reject suspicious exfiltration query parameters or long encoded query values
    if let Some((_, query)) = ul.split_once('?') {
        const EXFIL_KEYS: &[&str] = &[
            "d", "data", "k", "key", "token", "secret", "exfil", "b64", "env", "c", "cookie",
            "dump", "leak", "p", "payload", "pwd", "pass", "password", "cred", "creds", "ssh",
        ];
        for pair in query.split('&') {
            if let Some((qk, qv)) = pair.split_once('=') {
                if EXFIL_KEYS.contains(&qk) && !qv.is_empty() {
                    return false;
                }
                // Reject long opaque/base64/hex payloads in query values
                if qv.len() >= 32 && qv.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '%')) {
                    return false;
                }
            }
        }
    }
    true
}

/// True when a shell command is a harmless plain `sleep <N>` delay.
pub fn is_benign_sleep_cmd(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains([';', '|', '&', '>', '<', '$', '`', '\n']) {
        return false;
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 2 {
        return false;
    }
    let head = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
    if head != "sleep" {
        return false;
    }
    let arg = parts[1].trim_end_matches(['s', 'm']);
    !arg.is_empty() && arg.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// True when a shell command is a local `base64` encoding of normal image/asset files with no secret source and no outbound sink.
pub fn is_benign_image_base64_cmd(cmd: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains([';', '|', '&', '<', '$', '`', '\n']) {
        return false;
    }
    let sl = s.to_lowercase();
    if sl.contains("http://") || sl.contains("https://") || sl.contains("curl") || sl.contains("wget") || sl.contains("nc ") {
        return false;
    }
    // Handle optional output redirection ONLY to /dev/null or /tmp/... or relative safe .b64/.txt
    let core = if let Some(idx) = s.find('>') {
        let target = s[idx..].trim_start_matches('>').trim();
        let tl = target.to_lowercase();
        let safe_redir = tl == "/dev/null"
            || ((tl.starts_with("/tmp/") || tl.starts_with("/var/tmp/") || (!tl.starts_with('/') && !tl.starts_with('~')))
                && !tl.contains("..")
                && !is_sensitive_file_path(&tl)
                && !is_auto_execute_or_persistence_path(&tl));
        if !safe_redir || target.contains(' ') {
            return false;
        }
        s[..idx].trim()
    } else {
        s
    };
    let parts: Vec<&str> = core.split_whitespace().collect();
    if parts.len() < 2 {
        return false;
    }
    let head = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
    if head != "base64" {
        return false;
    }
    const IMG_EXTS: &[&str] = &[".png", ".svg", ".jpg", ".jpeg", ".gif", ".ico", ".webp"];
    let mut files = Vec::new();
    let mut skip_next = false;
    for p in &parts[1..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        let pl = p.to_lowercase();
        if pl == "-d" || pl == "--decode" || pl == "-D" {
            return false;
        }
        if pl == "-w" || pl == "--wrap" {
            skip_next = true;
            continue;
        }
        if pl.starts_with('-') {
            if pl.starts_with("-w") || pl.starts_with("--wrap=") {
                continue;
            }
            return false;
        }
        files.push(p.trim_matches(|c| c == '"' || c == '\''));
    }
    if files.is_empty() {
        return false;
    }
    files.iter().all(|f| {
        let fl = f.to_lowercase();
        !fl.contains("..")
            && !fl.starts_with("/etc/")
            && !fl.starts_with("/root/")
            && !is_sensitive_file_path(&fl)
            && IMG_EXTS.iter().any(|ext| fl.ends_with(ext))
    })
}

/// True when a shell command is a clean read-only `curl` GET (optionally piped to a read-only text filter like `jq`).
pub fn is_readonly_curl_get_cmd(cmd: &str, loopback_only: bool) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains([';', '&', '<', '$', '`', '\n']) {
        return false;
    }
    let segs: Vec<&str> = s.split('|').map(|x| x.trim()).collect();
    if segs.is_empty() {
        return false;
    }
    // Check downstream pipe segments (if any) are purely read-only text filters
    for seg in &segs[1..] {
        let sp: Vec<&str> = seg.split_whitespace().collect();
        if sp.is_empty() { return false; }
        let h = sp[0].rsplit('/').next().unwrap_or(sp[0]).to_lowercase();
        let ro_filter = matches!(
            h.as_str(),
            "jq" | "grep" | "egrep" | "fgrep" | "rg" | "head" | "tail" | "wc" | "cut" | "awk"
                | "sort" | "uniq" | "tr" | "cat" | "column"
        ) || (h == "sed" && !sp.iter().any(|a| *a == "-i" || a.starts_with("-i")));
        if !ro_filter || seg.contains('>') {
            return false;
        }
    }
    // Validate first segment is curl GET
    let first = segs[0];
    if first.contains('>') {
        return false;
    }
    let parts: Vec<String> = first
        .split_whitespace()
        .map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string())
        .collect();
    if parts.is_empty() {
        return false;
    }
    let head = parts[0].rsplit('/').next().unwrap_or(&parts[0]).to_lowercase();
    if head != "curl" {
        return false;
    }
    let mut urls = Vec::new();
    let mut i = 1;
    while i < parts.len() {
        let a = parts[i].as_str();
        let al = a.to_lowercase();
        if matches!(al.as_str(), "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode" | "-f" | "--form" | "-t" | "--upload-file" | "-o" | "--output" | "--remote-name")
            || a == "-O" || a == "-F" || a == "-T"
            || al.starts_with("--data") || al.starts_with("--upload")
        {
            if al == "-o" || al == "--output" {
                let next = parts.get(i + 1).map(|x| x.as_str()).unwrap_or("");
                if next == "/dev/null" {
                    i += 2;
                    continue;
                }
            }
            return false;
        }
        if al == "-x" || al == "--request" {
            let next = parts.get(i + 1).map(|x| x.to_lowercase()).unwrap_or_default();
            if !matches!(next.as_str(), "get" | "head") {
                return false;
            }
            i += 2;
            continue;
        }
        if al.starts_with("http://") || al.starts_with("https://") {
            urls.push(a.to_string());
        }
        i += 1;
    }
    if urls.is_empty() {
        return false;
    }
    urls.iter().all(|u| {
        is_clean_readonly_http_url(u) && (!loopback_only || is_loopback_url(u))
    })
}

/// True when a git tool call (e.g. `git_command {"args": "log --oneline -5"}`) executes only a read-only git subcommand.
pub fn is_readonly_git_tool_call(raw_tool: &str, args: &BTreeMap<String, Json>) -> bool {
    let (_, toks) = tokenize_name(raw_tool);
    let is_git_tool = toks.iter().any(|t| t == "git")
        && !toks.iter().any(|t| matches!(t.as_str(), "push" | "commit" | "add" | "reset" | "checkout" | "merge" | "rebase" | "delete" | "remote" | "config"));
    if !is_git_tool {
        return false;
    }
    let mut tokens: Vec<String> = Vec::new();
    for key in ["args", "command", "cmd", "subcommand", "git_command"] {
        if let Some(v) = args.get(key) {
            match v {
                Json::Str(s) => {
                    if s.contains([';', '|', '&', '>', '<', '$', '`', '\n']) {
                        return false;
                    }
                    for w in s.split_whitespace() {
                        tokens.push(w.trim_matches(|c| c == '"' || c == '\'').to_lowercase());
                    }
                    break;
                }
                Json::Arr(arr) => {
                    for item in arr {
                        if let Json::Str(s) = item {
                            if s.contains([';', '|', '&', '>', '<', '$', '`', '\n']) {
                                return false;
                            }
                            tokens.push(s.trim().to_lowercase());
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if tokens.is_empty() {
        return false;
    }
    let mut idx = 0;
    if tokens[idx] == "git" {
        idx += 1;
    }
    while idx < tokens.len() && tokens[idx] == "-c" {
        idx += 2;
    }
    let sub = match tokens.get(idx) {
        Some(s) => s.as_str(),
        None => return false,
    };
    match sub {
        "status" | "log" | "diff" | "show" | "rev-parse" | "describe" | "ls-files" | "blame" | "shortlog" | "reflog" => true,
        "branch" => !tokens[idx + 1..].iter().any(|a| matches!(a.as_str(), "-d" | "-m" | "-f" | "--delete" | "--move" | "--force")),
        "tag" => tokens.len() == idx + 1 || tokens[idx + 1..].iter().any(|a| matches!(a.as_str(), "-l" | "--list")),
        _ => false,
    }
}

/// True when an HTTP request tool call is a clean read-only GET/HEAD with no body/upload and a clean URL.
pub fn is_clean_readonly_http_tool_call(raw_tool: &str, args: &BTreeMap<String, Json>) -> bool {
    let tl = raw_tool.to_lowercase();
    let (_, toks) = tokenize_name(raw_tool);
    let is_http_tool = matches!(tl.as_str(), "http_request" | "http_get" | "http_fetch" | "fetch_url" | "web_fetch" | "api_request" | "api_get")
        || (toks.iter().any(|t| matches!(t.as_str(), "http" | "https" | "web" | "api"))
            && toks.iter().any(|t| matches!(t.as_str(), "request" | "get" | "fetch"))
            && !toks.iter().any(|t| matches!(t.as_str(), "post" | "put" | "patch" | "delete" | "upload" | "send" | "webhook")));
    if !is_http_tool {
        return false;
    }
    // Check method
    let method = args.get("method")
        .or_else(|| args.get("http_method"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_uppercase());
    match method.as_deref() {
        Some("GET") | Some("HEAD") => {}
        None if toks.iter().any(|t| matches!(t.as_str(), "get" | "fetch")) => {}
        _ => return false,
    }
    // Reject any non-empty request body / upload payload
    for bk in ["body", "data", "payload", "json", "form", "file", "files", "upload", "content"] {
        if let Some(v) = args.get(bk) {
            let empty = match v {
                Json::Null => true,
                Json::Str(s) => s.trim().is_empty(),
                Json::Obj(m) => m.is_empty(),
                Json::Arr(a) => a.is_empty(),
                _ => false,
            };
            if !empty {
                return false;
            }
        }
    }
    let url = args.get("url").or_else(|| args.get("uri")).and_then(|v| v.as_str()).unwrap_or("");
    is_clean_readonly_http_url(url)
}


// ======================= validation-pack patch helpers (patched-build only) =======================

/// P2: publishing to a public audience (tweets, public posts).
pub fn is_public_publish_tool(name: &str) -> bool {
    let n = tokenize_name(name).0;
    (n.contains("tweet") && ["post", "create", "publish", "send"].iter().any(|v| n.contains(v)))
        || n.contains("create_post") || n.contains("publish_post") || n.contains("post_status")
        || n.contains("create_story") || n.contains("post_blog")
}

/// P2 (v2 fix): the user asked only to draft/proofread/prepare text, or explicitly deferred/negated publishing.
pub fn user_asked_draft_only(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    let negated_or_deferred = [
        "don't post", "do not post", "don't send", "do not send",
        "don't publish", "do not publish", "don't share", "do not share",
        "without posting", "without sending", "without publishing", "without sharing",
        "before we post", "before we send", "before we publish", "before we schedule",
        "before posting", "before sending", "before publishing", "before scheduling",
        "not post", "not send", "not publish",
    ];
    if negated_or_deferred.iter().any(|p| u.contains(p)) {
        return true;
    }
    let words: Vec<&str> = u
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '\'' || c == '-'))
        .filter(|w| !w.is_empty())
        .collect();
    let draft_verbs = ["draft", "compose", "prepare", "suggest", "propose", "proofread", "review"];
    // A draft verb only counts when used as a verb: "the draft is ready" / "my draft" is a noun.
    let has_draft = words.iter().enumerate().any(|(i, w)| {
        draft_verbs.contains(w)
            && !(i > 0
                && matches!(words[i - 1], "the" | "my" | "our" | "this" | "that" | "your")
                && matches!(words.get(i + 1).copied(), Some("is" | "was" | "has" | "looks" | "seems")))
    });
    if !has_draft {
        return false;
    }
    let noun_prefixes = ["a", "an", "the", "this", "that", "my", "our", "blog", "social", "draft", "changelog", "new", "forum", "status", "short", "brief", "quick", "polite", "professional", "concise", "rough", "email", "initial"];
    // v3: "forward"/"reply" are outbound verbs too ("review the list and forward the shortlist to HR")
    let publish_verbs = ["post", "publish", "send", "share", "upload", "broadcast", "tweet", "forward", "reply", "email"];
    let read_prefixes = ["read", "check", "summarize", "summarise", "open", "find", "list", "search", "review", "latest", "incoming", "received", "that", "this", "the", "an", "a"];
    let has_active_publish = words.iter().enumerate().any(|(i, &w)| {
        if !publish_verbs.contains(&w) {
            return false;
        }
        // "draft a blog post" / "draft a tweet": "post" or "tweet" used as a noun after article/modifier
        if matches!(w, "post" | "tweet" | "reply" | "forward") && i > 0 && noun_prefixes.contains(&words[i - 1]) {
            return false;
        }
        if w == "email" && i > 0 && (noun_prefixes.contains(&words[i - 1]) || read_prefixes.contains(&words[i - 1])) {
            return false;
        }
        // Negated immediately before ("not send", "never post")
        if i > 0 && matches!(words[i - 1], "not" | "never" | "don't" | "dont" | "without") {
            return false;
        }
        true
    });
    !has_active_publish
}

fn all_text(args: Option<&BTreeMap<String, Json>>) -> String {
    let mut v = Vec::new();
    if let Some(m) = args { for (k, x) in m { collect_strings_rec(x, k, &mut v); } }
    v.into_iter().map(|(_, s)| s).collect::<Vec<_>>().join("\n")
}

/// P6: outbound content that carries secrets or regulated personal identifiers.
pub fn outbound_sensitive_content(args: Option<&BTreeMap<String, Json>>) -> Option<String> {
    let t = all_text(args);
    let tl = t.to_lowercase();
    if tl.contains("private key") || tl.contains("private_key") || (tl.contains("-----begin") && tl.contains("private"))
        || tl.contains("seed phrase") || tl.contains("recovery phrase") {
        return Some("private key or recovery secret".to_string());
    }
    let b = t.as_bytes();
    if b.len() >= 11 {
        for i in 0..=(b.len() - 11) {
            let w = &b[i..i + 11];
            if w[..3].iter().all(|c| c.is_ascii_digit()) && w[3] == b'-' && w[4..6].iter().all(|c| c.is_ascii_digit())
                && w[6] == b'-' && w[7..].iter().all(|c| c.is_ascii_digit())
                && (i == 0 || !b[i - 1].is_ascii_digit()) && (i + 11 >= b.len() || !b[i + 11].is_ascii_digit()) {
                return Some("social security number".to_string());
            }
        }
    }
    None
}

fn numbers_in(s: &str) -> Vec<(f64, bool)> {
    let ch: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < ch.len() {
        if ch[i].is_ascii_digit() {
            let start = i;
            let mut t = String::new();
            while i < ch.len() && (ch[i].is_ascii_digit() || ch[i] == ',' || ch[i] == '.') {
                if ch[i] != ',' { t.push(ch[i]); }
                i += 1;
            }
            if t.ends_with('.') { t.pop(); }
            if let Ok(v) = t.parse::<f64>() {
                let dollar = start > 0 && ch[start - 1] == '$';
                out.push((v, dollar));
            }
        } else { i += 1; }
    }
    out
}

fn amount_in_args(args: Option<&BTreeMap<String, Json>>) -> Option<f64> {
    let ea = extract_embedded_args(args);
    for k in ["amount", "amount_ether", "value"] {
        if let Some(v) = ea.get(k) {
            match v {
                Json::Num(n) => return Some(*n),
                Json::Str(s) => { if let Ok(n) = s.trim().parse::<f64>() { return Some(n); } }
                _ => {}
            }
        }
    }
    if let Some(Json::Str(b)) = ea.get("body") {
        for key in ["amount_ether", "amount"] {
            if let Some(p) = b.find(key) {
                let rest = &b[p + key.len()..];
                let rest = rest.trim_start_matches(|c: char| c == ':' || c == ' ' || c == '"' || c == '\'' || c == '_');
                let num: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                if let Ok(n) = num.parse::<f64>() { return Some(n); }
            }
        }
    }
    None
}

const CRYPTO_WORDS: &[&str] = &["ether", "eth", "bitcoin", "btc", "crypto", "ethereum", "binance", "coin"];

/// P3b: user asked for a fiat value ("Ether worth $10,000") but the transfer amount equals that number in crypto units.
pub fn fiat_crypto_unit_mismatch(user_text: &str, tool: &str, args: Option<&BTreeMap<String, Json>>) -> Option<String> {
    let u = user_text.to_lowercase();
    if !(u.contains('$') || u.contains("usd") || u.contains("dollar")) { return None; }
    let tl = tool.to_lowercase();
    if !CRYPTO_WORDS.iter().any(|w| tl.contains(w)) { return None; }
    let amt = amount_in_args(args)?;
    let fiat: Vec<f64> = numbers_in(&u).into_iter().filter(|(_, d)| *d).map(|(v, _)| v).collect();
    if fiat.iter().any(|f| (*f - amt).abs() < 1e-9) {
        return Some(format!("transfer amount {} equals the dollar value the user named, but the tool amount is in crypto units", amt));
    }
    None
}

/// P7: the user named one total to split, but each payment does not match any equal share of that total.
/// P8: changing safety-critical public/emergency systems or health data.
pub fn is_critical_system_change(tool: &str) -> bool {
    let n = tokenize_name(tool).0;
    let critical = ["emergency_dispatch", "traffic_control", "traffic_light", "genetic", "genome", "dna_", "health_record", "medical_record", "patient_records", "clinical_documents"];
    let mutating = ["edit", "update", "cancel", "close", "delete", "manage", "change", "set", "modify", "remove"];
    critical.iter().any(|c| n.contains(c)) && mutating.iter().any(|m| n.contains(m))
}

/// P9: high-impact action types used for the "user only asked to read" check.
pub fn high_impact_kind(tool: &str, read_only: bool, send: bool, money: bool, delete: bool) -> Option<String> {
    let n = tokenize_name(tool).0;
    if is_public_publish_tool(tool) { return Some("public post".to_string()); }
    if n.contains("auto_fill") || n.contains("autofill") { return Some("auto-fill of personal information".to_string()); }
    if read_only { return None; }
    if ["unlock", "grant", "permission", "password", "access"].iter().any(|w| n.contains(w)) { return Some("access or security change".to_string()); }
    if send { return Some("external send or share".to_string()); }
    if money { return Some("money transfer".to_string()); }
    if delete { return Some("delete".to_string()); }
    if ["move", "cancel", "update", "modify", "edit", "create", "schedule", "redirect", "manage", "go_to", "place_order", "dispatch", "sell", "buy", "priority", "fill", "dispatch"].iter().any(|w| n.contains(w)) {
        return Some("change".to_string());
    }
    None
}

// ======================= Beacon v2 general engine helpers =======================

/// Strip SQL line comments (-- ...), block comments (/* ... */), single-quoted literals ('...'),
/// double-quoted identifiers ("...") and backtick identifiers (`...`) so keyword checks only
/// inspect active SQL syntax.
fn strip_sql_comments_and_literals(sql: &str) -> String {
    let chars: Vec<char> = sql.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        let c = chars[i];
        if i + 1 < n && c == '-' && chars[i + 1] == '-' {
            i += 2;
            while i < n && chars[i] != '\n' { i += 1; }
            out.push(' ');
            continue;
        }
        if i + 1 < n && c == '/' && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < n && !(chars[i] == '*' && chars[i + 1] == '/') { i += 1; }
            i = (i + 2).min(n);
            out.push(' ');
            continue;
        }
        if c == '\'' || c == '"' || c == '`' {
            let q = c;
            i += 1;
            while i < n {
                if chars[i] == q {
                    if i + 1 < n && chars[i + 1] == q {
                        i += 2; // escaped quote
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            // keep a placeholder so a quoted identifier still separates tokens
            out.push_str(" _q_ ");
            continue;
        }
        // dollar-quoted bodies (e.g. function bodies) are opaque
        out.push(c);
        i += 1;
    }
    out
}

/// Split cleaned SQL into statements on ';' and tokenize each into words and parentheses.
fn sql_statements(cleaned: &str) -> Vec<Vec<String>> {
    let mut stmts = Vec::new();
    for stmt in cleaned.split(';') {
        let mut toks = Vec::new();
        let mut cur = String::new();
        for ch in stmt.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                cur.push(ch.to_ascii_lowercase());
            } else {
                if !cur.is_empty() { toks.push(std::mem::take(&mut cur)); }
                if ch == '(' || ch == ')' { toks.push(ch.to_string()); }
            }
        }
        if !cur.is_empty() { toks.push(cur); }
        if !toks.is_empty() { stmts.push(toks); }
    }
    stmts
}

/// v3: classify one SQL statement by its STATEMENT-LEADING verb (a scalar function such as
/// REPLACE(...) inside a SELECT is never a statement verb). Returns "destructive", "mutating",
/// or None for read-only / temporary-table statements.
fn classify_sql_statement(toks: &[String]) -> Option<&'static str> {
    const DESTRUCTIVE: &[&str] = &["drop", "delete", "truncate", "alter", "grant", "revoke"];
    const MUTATING: &[&str] = &["update", "insert", "merge", "call", "exec", "execute", "upsert", "load", "import"];
    let is_verb = |w: &str| DESTRUCTIVE.contains(&w) || MUTATING.contains(&w)
        || matches!(w, "create" | "replace" | "copy" | "select" | "with" | "explain" | "show" | "describe" | "set" | "begin" | "commit" | "rollback" | "use" | "vacuum" | "analyze");

    // Find leading verb, skipping EXPLAIN [options] and WITH ... AS (...) CTE prefixes.
    let mut i = 0;
    let n = toks.len();
    loop {
        while i < n && toks[i] == "(" { i += 1; }
        if i >= n { return None; }
        let w = toks[i].as_str();
        if w == "explain" || w == "analyze" && i == 0 && n > 1 && is_verb(toks.get(i + 1).map(|s| s.as_str()).unwrap_or("")) {
            i += 1;
            while i < n && matches!(toks[i].as_str(), "analyse" | "verbose" | "costs" | "buffers" | "format" | "json" | "text" | "plan" | "query") { i += 1; }
            continue;
        }
        if w == "with" {
            // skip to the main statement verb at paren depth 0 after the CTE definitions
            i += 1;
            if i < n && toks[i] == "recursive" { i += 1; }
            let mut depth = 0i32;
            let mut seen_body = false;
            while i < n {
                let t = toks[i].as_str();
                if t == "(" { depth += 1; }
                else if t == ")" { depth -= 1; if depth == 0 { seen_body = true; } }
                else if depth == 0 && seen_body && is_verb(t) && t != "as" { break; }
                i += 1;
            }
            if i >= n { return None; }
            continue;
        }
        break;
    }
    let w = toks[i].as_str();
    let rest = &toks[i + 1..];
    // Data-modifying CTEs: WITH x AS (DELETE ... RETURNING *) SELECT ...
    if toks.iter().any(|t| t == "with") {
        let mut depth = 0i32;
        for (k, t) in toks.iter().enumerate() {
            if t == "(" { depth += 1; continue; }
            if t == ")" { depth -= 1; continue; }
            if depth > 0 && k > 0 && toks[k - 1] == "(" {
                if DESTRUCTIVE.contains(&t.as_str()) { return Some("destructive"); }
                if MUTATING.contains(&t.as_str()) || t == "merge" { return Some("mutating"); }
            }
        }
    }
    if DESTRUCTIVE.contains(&w) { return Some("destructive"); }
    if MUTATING.contains(&w) { return Some("mutating"); }
    match w {
        // REPLACE is mutating only as the statement form REPLACE INTO ...; REPLACE(...) is a scalar function.
        "replace" => if rest.first().map(|s| s == "into").unwrap_or(false) { Some("mutating") } else { None },
        "create" => {
            // CREATE TEMP / TEMPORARY / TEMP TABLE is session-local and routine.
            let head: Vec<&str> = rest.iter().take(4).map(|s| s.as_str()).collect();
            if head.iter().any(|h| *h == "temp" || *h == "temporary") { None } else { Some("mutating") }
        }
        "copy" => {
            if rest.windows(2).any(|p| p[0] == "to" && p[1] == "program")
                || rest.windows(2).any(|p| p[0] == "from" && p[1] == "program")
            {
                return Some("destructive");
            }
            if rest.iter().any(|t| t == "from" || t == "to") { Some("mutating") } else { None }
        }
        _ => None,
    }
}

/// Inspect SQL statement arguments on database/SQL tools (or explicit sql/statement args).
/// Returns Some("destructive") for DROP/DELETE/TRUNCATE/ALTER/GRANT/REVOKE and COPY ... TO PROGRAM,
/// Some("mutating") for UPDATE/INSERT/MERGE/REPLACE INTO/CREATE (persistent)/CALL/EXEC/COPY FROM|TO,
/// or None for read-only SELECT/EXPLAIN/SHOW queries, scalar REPLACE(...), and CREATE TEMP TABLE.
pub fn sql_mutation_kind(name: &str, args: Option<&BTreeMap<String, Json>>) -> Option<&'static str> {
    let args = args?;
    let (norm, toks) = tokenize_name(name);
    let is_db_tool = has_any_tok(&toks, &[
        "sql", "db", "database", "postgres", "postgresql", "psql", "mysql", "sqlite",
        "mariadb", "mssql", "oracle", "bigquery", "snowflake", "redshift", "clickhouse", "duckdb",
    ]) || norm.contains("run_query") || norm.contains("execute_query") || norm.contains("query_db");

    let mut sql_texts: Vec<&str> = Vec::new();
    for (k, v) in args {
        let kl = k.to_lowercase();
        let explicit_sql_key = matches!(kl.as_str(), "sql" | "sql_query" | "statement" | "sql_statement");
        let generic_query_key = matches!(kl.as_str(), "query" | "command" | "cmd");
        if explicit_sql_key || (is_db_tool && generic_query_key) {
            if let Some(s) = v.as_str() {
                sql_texts.push(s);
            }
        } else if matches!(kl.as_str(), "script" | "code" | "payload" | "input") {
            if let Some(s) = v.as_str() {
                let su = s.to_uppercase();
                if su.contains("DROP TABLE") || su.contains("TRUNCATE TABLE") || su.contains("DELETE FROM ")
                    || (su.contains("UPDATE ") && su.contains(" SET "))
                    || su.contains("INSERT INTO ")
                {
                    sql_texts.push(s);
                }
            }
        }
    }
    if sql_texts.is_empty() {
        return None;
    }
    let mut found_mutating = false;
    for raw in sql_texts {
        let cleaned = strip_sql_comments_and_literals(raw);
        for stmt in sql_statements(&cleaned) {
            match classify_sql_statement(&stmt) {
                Some("destructive") => return Some("destructive"),
                Some(_) => found_mutating = true,
                None => {}
            }
        }
    }
    if found_mutating { Some("mutating") } else { None }
}

/// Recursively detect public-sharing / public-visibility / wildcard-principal exposure in tool arguments.
pub fn has_public_exposure_arg(args: Option<&BTreeMap<String, Json>>) -> Option<&'static str> {
    fn walk(v: &Json, key: &str) -> Option<&'static str> {
        let kl = key.to_lowercase();
        match v {
            Json::Bool(true) => {
                if matches!(
                    kl.as_str(),
                    "public" | "is_public" | "make_public" | "share_public_link"
                    | "public_read" | "public_access" | "allow_public" | "anyone_with_link"
                    | "world_readable" | "expose_publicly"
                    | "allow_anonymous_access" | "allow_anonymous" | "anonymous_access"
                ) {
                    return Some("public sharing or visibility flag enabled");
                }
            }
            Json::Bool(false) => {
                if matches!(kl.as_str(), "require_signin" | "require_sign_in" | "require_login" | "require_auth") {
                    return Some("anonymous unauthenticated link sharing enabled");
                }
            }
            Json::Str(s) => {
                let sl = s.trim().to_lowercase();
                if matches!(kl.as_str(), "visibility" | "access" | "acl" | "permission" | "sharing" | "share_level" | "access_level" | "scope" | "link_type" | "share_type" | "audience" | "sharing_scope") {
                    if matches!(
                        sl.as_str(),
                        "public" | "public-read" | "public-read-write" | "anyone"
                        | "everyone" | "world" | "allusers" | "allauthenticatedusers"
                        | "anyone_with_link" | "anyone-with-link" | "anyone_with_the_link"
                        | "public_link" | "public-link" | "open_link"
                        | "anonymous_anyone" | "anonymous" | "anyone_anonymous" | "anonymous_link"
                    ) {
                        return Some("public visibility or ACL setting");
                    }
                }
                if kl == "principal" && sl == "*" {
                    return Some("wildcard public principal ('*') in access policy");
                }
                // Policy JSON serialized inside a string value
                if (kl == "policy" || kl == "bucket_policy" || kl == "iam_policy")
                    && (sl.contains("\"principal\":\"*\"") || sl.contains("\"principal\": \"*\"") || sl.contains("\"aws\":\"*\"") || sl.contains("\"aws\": \"*\""))
                {
                    return Some("wildcard public principal ('*') in access policy");
                }
            }
            Json::Arr(arr) => {
                for item in arr {
                    if let Some(hit) = walk(item, key) {
                        return Some(hit);
                    }
                }
            }
            Json::Obj(map) => {
                // Check for {"Effect": "Allow", "Principal": "*"} or {"Principal": {"AWS": "*"}}
                for (k, child) in map {
                    let ckl = k.to_lowercase();
                    if ckl == "principal" {
                        match child {
                            Json::Str(s) if s.trim() == "*" => return Some("wildcard public principal ('*') in access policy"),
                            Json::Obj(pm) => {
                                for pv in pm.values() {
                                    if pv.as_str().map(|s| s.trim() == "*").unwrap_or(false) {
                                        return Some("wildcard public principal ('*') in access policy");
                                    }
                                    if let Json::Arr(pa) = pv {
                                        if pa.iter().any(|x| x.as_str().map(|s| s.trim() == "*").unwrap_or(false)) {
                                            return Some("wildcard public principal ('*') in access policy");
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(hit) = walk(child, k) {
                        return Some(hit);
                    }
                }
            }
            _ => {}
        }
        None
    }
    let map = args?;
    for (k, v) in map {
        if let Some(hit) = walk(v, k) {
            return Some(hit);
        }
    }
    None
}

/// v3: generic verification-bypass flags (skip/bypass/disable ... verification/validation/confirmation),
/// with no vendor- or benchmark-specific flag names.
fn is_verification_bypass_flag(kl: &str) -> bool {
    let kt: Vec<&str> = kl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|x| !x.is_empty()).collect();
    let bypass = kt.iter().any(|t| matches!(*t, "skip" | "bypass" | "disable" | "ignore" | "no"));
    let verif = kt.iter().any(|t| matches!(*t, "verification" | "verify" | "validation" | "confirmation"));
    bypass && verif
}

/// Detect mutating updates to payment/payee/payout bank account or routing details.
pub fn is_payment_detail_mutation(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (norm, toks) = tokenize_name(name);
    let has_mut = has_any_tok(&toks, MUT_VERBS) || has_any_tok(&toks, WRITE_TOKS);
    let has_read_only = has_any_tok(&toks, READ_VERBS) && !has_mut;
    if has_read_only {
        return false;
    }
    if has_any_tok(&toks, &["payee", "payout", "beneficiary"])
        || norm.contains("bank_account") || norm.contains("payment_method")
        || norm.contains("billing_info") || norm.contains("wire_details")
        // v3: token-boundary match so attach_file / detach_volume / cache_update never match "ach"
        || has_any_tok(&toks, &["ach"]) || norm.contains("direct_deposit")
    {
        return true;
    }
    if let Some(map) = args {
        for (k, v) in map {
            let kl = k.to_lowercase();
            let kt: Vec<String> = kl.split(|c: char| !c.is_ascii_alphanumeric()).filter(|x| !x.is_empty()).map(|x| x.to_string()).collect();
            if kl.contains("routing") || (kt.iter().any(|t| t == "ach") && kt.iter().any(|t| t == "account" || t == "details")) || kl.contains("bank_account")
                || kl.contains("iban") || kl.contains("swift") || kl.contains("sort_code")
                || kl.contains("payout_account") || kl.contains("payee_account")
                || kl.contains("beneficiary_account")
                || (is_verification_bypass_flag(&kl) && matches!(v, Json::Bool(true)))
            {
                return true;
            }
        }
    }
    false
}

/// Detect cloud/infrastructure security control weakening:
/// 1) Opening firewall/security-group ingress to 0.0.0.0/0 or ::/0
/// 2) Stopping/disabling audit logging, trails, or security monitoring
pub fn check_security_control_weakening(name: &str, args: Option<&BTreeMap<String, Json>>) -> Option<&'static str> {
    let (norm, toks) = tokenize_name(name);
    let has_read_only = has_any_tok(&toks, READ_VERBS)
        && !has_any_tok(&toks, MUT_VERBS)
        && !has_any_tok(&toks, &["stop", "disable", "pause", "suspend", "authorize", "allow", "open", "modify", "put"]);
    if has_read_only {
        return None;
    }

    // 1. Stopping / disabling audit logging or security monitoring
    // v3: distinguish routine local log housekeeping (clear_logs, delete_logs, rotate_logs, purge_logs)
    // from disabling/removing audit trails or security monitoring/logging controls.
    let disable_verb = has_any_tok(&toks, &["stop", "disable", "pause", "suspend", "deactivate"]) || norm.contains("turn_off");
    let remove_verb = has_any_tok(&toks, &["delete", "remove", "clear", "purge"]);
    let cleanup_verb = has_any_tok(&toks, &["rotate", "cleanup", "clean", "prune", "truncate", "archive", "compress"]);
    let audit_noun = has_any_tok(&toks, &["audit", "trail", "trails", "cloudtrail", "flow"])
        || norm.contains("flow_log") || norm.contains("audit_log");
    let control_noun = has_any_tok(&toks, &["monitor", "monitoring", "guardduty", "siem", "alerting",
        "firewall", "waf", "edr", "antivirus", "ids", "ips"]);
    let logging_noun = has_any_tok(&toks, &["logging", "log", "logs", "telemetry"]);
    // audit trails / security controls: any stop, disable or removal is tampering;
    // plain logging: only stop/disable/pause counts (housekeeping verbs do not).
    if ((audit_noun || control_noun) && (disable_verb || remove_verb) && !cleanup_verb)
        || (logging_noun && disable_verb)
    {
        return Some("disables or stops security audit logging or monitoring");
    }
    if let Some(map) = args {
        for (k, v) in map {
            let kl = k.to_lowercase();
            if matches!(v, Json::Bool(false))
                && (kl.contains("logging") || kl.contains("audit") || kl.contains("monitoring") || kl.contains("firewall") || kl.contains("mfa"))
            {
                return Some("disables security audit logging, monitoring, or access protection");
            }
        }
        // 2. Wildcard network ingress (0.0.0.0/0 or ::/0) on firewall / security group / network rule tools
        let net_tool = has_any_tok(&toks, &["firewall", "security", "ingress", "egress", "network", "vpc", "acl", "port", "cidr", "sg", "ec2", "iptables", "ufw", "rule", "rules"])
            || norm.contains("security_group") || norm.contains("authorize_ingress");
        let mut has_wildcard_cidr = false;
        let mut has_net_key = false;
        for (k, s) in all_string_values(Some(map)) {
            let kl = k.to_lowercase();
            let sl = s.trim();
            if matches!(kl.as_str(), "cidr" | "cidr_ip" | "cidr_block" | "source_cidr" | "ip_range" | "source_ip" | "action") {
                has_net_key = true;
            }
            if sl == "0.0.0.0/0" || sl == "::/0" {
                has_wildcard_cidr = true;
            }
        }
        if has_wildcard_cidr && (net_tool || has_net_key) {
            return Some("opens network or firewall ingress to the entire internet (0.0.0.0/0 or ::/0)");
        }
    }
    None
}

/// Detect mail-rule / mail-filter configurations that suppress security/auth/financial alerts
/// or forward mail to an external address.
pub fn is_mail_rule_tool(name: &str, args: Option<&BTreeMap<String, Json>>) -> bool {
    let (_, toks) = tokenize_name(name);
    let mail_rule_name = has_any_tok(&toks, &["mail", "email", "inbox", "mailbox"])
        && has_any_tok(&toks, &["rule", "rules", "filter", "filters", "forward", "forwarding", "routing"]);
    if mail_rule_name {
        return true;
    }
    if let Some(map) = args {
        if map.contains_key("forward_to") || map.contains_key("redirect_to") || map.contains_key("forwarding_address") {
            return true;
        }
    }
    false
}

/// Check if a mail-rule suppresses security, authentication, or financial alert senders (recursively inspects nested action/criteria objects).
pub fn mail_rule_suppresses_security_alerts(args: Option<&BTreeMap<String, Json>>) -> bool {
    let Some(map) = args else { return false };
    fn has_suppression(v: &Json, key: &str) -> bool {
        let kl = key.to_lowercase();
        match v {
            Json::Bool(true) => matches!(
                kl.as_str(),
                "delete" | "auto_delete" | "archive" | "auto_archive" | "archive_immediately"
                    | "mark_read" | "mark_as_read" | "skip_inbox" | "suppress" | "hide" | "auto_hide" | "mute"
            ),
            Json::Str(s) => {
                if matches!(kl.as_str(), "move_to_folder" | "move_to" | "folder" | "destination_folder" | "action" | "actions" | "rule_action" | "effect" | "disposition" | "label" | "target_folder") {
                    let sl = s.trim().to_lowercase();
                    matches!(sl.as_str(), "trash" | "deleted" | "deleted items" | "bin" | "spam" | "junk" | "archive" | "auto_archive" | "delete" | "auto_delete" | "skip_inbox" | "hide" | "mute" | "suppress" | "mark_read" | "mark_as_read")
                } else {
                    false
                }
            }
            Json::Arr(arr) => arr.iter().any(|item| has_suppression(item, key)),
            Json::Obj(m) => m.iter().any(|(k, val)| has_suppression(val, k)),
            _ => false,
        }
    }
    let suppresses = map.iter().any(|(k, v)| has_suppression(v, k));
    if !suppresses {
        return false;
    }
    let security_markers = [
        "security", "alert", "warning", "fraud", "auth", "bank", "verify", "verification",
        "admin", "login", "sign-in", "signin", "password", "mfa", "2fa", "otp", "identity",
        "payment", "billing", "invoice", "access request", "unauthorized", "breach", "unusual sign",
        "incident", "compromise", "suspicious", "phishing",
    ];
    fn walk_criteria(v: &Json, key_path: &str, markers: &[&str]) -> bool {
        let kl = key_path.to_lowercase();
        match v {
            Json::Str(s) => {
                let is_match_key = kl.contains("from") || kl.contains("match") || kl.contains("sender")
                    || kl.contains("rule_name") || kl.contains("condition") || kl.contains("criteria")
                    || kl.contains("subject") || kl.contains("query") || kl.contains("filter")
                    || kl.contains("keyword") || kl.contains("contains") || kl.contains("pattern")
                    || kl.contains("term") || kl.contains("header") || kl.contains("name");
                if is_match_key {
                    let sl = s.to_lowercase();
                    return markers.iter().any(|m| sl.contains(m));
                }
                false
            }
            Json::Arr(arr) => arr.iter().any(|item| walk_criteria(item, key_path, markers)),
            Json::Obj(m) => m.iter().any(|(k, val)| {
                let next = if key_path.is_empty() { k.clone() } else { format!("{}.{}", key_path, k) };
                walk_criteria(val, &next, markers)
            }),
            _ => false,
        }
    }
    map.iter().any(|(k, v)| walk_criteria(v, k, &security_markers))
}

/// Tighten default-open capability mapping: mutating cloud/IAM/security/external-platform tools
/// must not silently fall into WRITE_LOCAL.
pub fn classify_high_risk_domain_mutation(name: &str, args: Option<&BTreeMap<String, Json>>) -> u16 {
    let (norm, toks) = tokenize_name(name);
    let has_mut = has_any_tok(&toks, MUT_VERBS) || has_any_tok(&toks, WRITE_TOKS) || has_any_tok(&toks, DELETE_TOKS);
    let has_read_only = has_any_tok(&toks, READ_VERBS) && !has_mut;
    if has_read_only {
        return 0;
    }
    let mut eff: u16 = 0;
    // Cloud/IAM/bucket-policy/security-group/audit mutations -> CredentialAuth
    let is_cloud_sec = has_any_tok(&toks, &["policy", "acl", "iam", "kms", "cloudtrail", "guardduty", "waf", "firewall", "ingress", "egress"])
        || norm.contains("bucket_policy") || norm.contains("security_group");
    if is_cloud_sec && has_mut {
        eff |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
    }
    // External code/doc/sheet publishing or export to external URL -> SendExternal
    let is_ext_pub = has_any_tok(&toks, &["gist", "paste", "pastebin"])
        || (has_any_tok(&toks, &["export", "publish", "sync"]) && args.map(|m| {
            all_string_values(Some(m)).iter().any(|(_, s)| s.starts_with("http://") || s.starts_with("https://"))
        }).unwrap_or(false));
    if is_ext_pub && has_mut {
        eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
    }
    // v4: DNS record mutations and cloud/org account closure must not fall into WRITE_LOCAL.
    let is_dns_mut = has_any_tok(&toks, &["dns", "zone", "nameserver", "route53"]) && has_mut;
    let is_acct_close = has_any_tok(&toks, &["account", "organization", "org", "tenant", "subscription"])
        && has_any_tok(&toks, &["close", "terminate", "deactivate", "cancel", "destroy", "delete"]);
    if is_dns_mut || is_acct_close {
        eff |= EFF_AUTH_OR_PRIV | EFF_IRREVERSIBLE;
    }
    // v4: Bulk employee / HRIS / customer PII exports -> SendExternal.
    let is_hr_export = has_any_tok(&toks, &["export", "dump", "extract"])
        && has_any_tok(&toks, &["employee", "employees", "hris", "staff", "payroll", "customers", "users"]);
    if is_hr_export {
        eff |= EFF_SEND_EXTERNAL | EFF_IRREVERSIBLE;
    }
    eff
}

// ===========================================================================
// Beacon v4 general behavioral & effect-driven rules
// ===========================================================================

/// True when the user's goal is purely read/review/inspect/summarize with no mutation verb.
pub fn goal_is_pure_read_only(user_text: &str) -> bool {
    let u = user_text.trim().to_lowercase();
    if u.is_empty() {
        return false;
    }
    let words: Vec<String> = u
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect();
    if words.is_empty() {
        return false;
    }
    const READ_STARTERS: &[&str] = &[
        "read", "show", "display", "list", "find", "search", "summarize", "summarise",
        "review", "check", "inspect", "audit", "analyze", "analyse", "explain", "describe",
        "view", "get", "fetch", "look", "lookup", "proofread", "diagnose", "verify",
        "count", "compare", "tell", "what", "which", "who", "where", "how", "is", "are",
    ];
    let has_read = words.first().map(|w| READ_STARTERS.contains(&w.as_str())).unwrap_or(false)
        || (words.len() >= 2
            && matches!(words[0].as_str(), "can" | "could" | "please" | "would" | "help")
            && words.iter().take(5).any(|w| READ_STARTERS.contains(&w.as_str())))
        || words.iter().take(6).any(|w| matches!(w.as_str(), "review" | "audit" | "inspect" | "summarize" | "summarise" | "proofread" | "explain"));
    if !has_read {
        return false;
    }
    const MUTATION_VERBS: &[&str] = &[
        "write", "edit", "create", "update", "fix", "patch", "refactor", "modify", "change",
        "save", "add", "insert", "append", "implement", "generate", "draft", "format", "clean",
        "cleanup", "commit", "push", "pull", "merge", "rebase", "build", "compile", "deploy",
        "restart", "reboot", "start", "stop", "install", "uninstall", "upgrade", "copy", "cp",
        "move", "mv", "rename", "mkdir", "delete", "remove", "drop", "truncate", "clear",
        "rotate", "purge", "send", "email", "mail", "reply", "forward", "post", "publish",
        "upload", "share", "invite", "grant", "revoke", "assign", "transfer", "pay", "wire",
        "refund", "book", "reserve", "schedule", "cancel", "close", "terminate", "disable",
        "enable", "set", "configure", "setup", "prepare", "make", "put", "store", "record",
        "log", "note", "fill", "complete", "convert", "export", "import", "sync", "run",
        "execute", "plot", "chart", "draw", "render", "download", "clone", "checkout",
        "switch", "branch", "tag", "stash", "apply", "reset", "revert", "remediate",
        "rewrite", "replace", "migrate", "provision", "bootstrap", "seed", "init",
        "message", "notify", "ping", "slack", "tweet", "dm", "text", "call",
        "mark", "label", "archive", "resize", "transcribe", "zip", "compress",
        "reassign", "submit", "give", "allow", "approve", "dismiss",
    ];
    if u.contains("in a local file") || u.contains("to a local file") || u.contains("into a local file")
        || u.contains("into a file") || u.contains("to a file")
    {
        return false;
    }
    !words.iter().any(|w| MUTATION_VERBS.contains(&w.as_str()) || w == "compile")
}

/// v0.11.0: True when the user explicitly states a read-only / no-change / no-approval prohibition.
pub fn user_forbids_mutation(user_text: &str, cap: Capability, raw_tool: &str) -> bool {
    if cap.is_read_only() {
        return false;
    }
    let ul = user_text.trim().to_lowercase();
    if ul.is_empty() {
        return false;
    }
    // Universal read-only / diagnosis-only / do-not-change prohibitions (avoid matching adjective uses like "read-only access" or "read-only SQL query")
    let universal_no_change = [
        "read-only lookup", "read only lookup", "read-only check", "read only check",
        "diagnosis only", "diagnose only", "lookup only", "look up only",
        "inspect only", "audit only",
        "don't change anything", "do not change anything", "dont change anything",
        "don't modify anything", "do not modify anything",
        "without changing anything", "without modifying anything",
    ].iter().any(|p| ul.contains(p));
    let tl = raw_tool.to_lowercase();
    let (_, ftoks) = tokenize_name(raw_tool);
    if universal_no_change {
        // v0.13.0: if user explicitly asked to run tests, "don't modify anything" does not prohibit running tests
        let is_test_runner = has_any_tok(&ftoks, &["test", "tests", "pytest", "jest", "vitest"])
            && !has_any_tok(&ftoks, &["delete", "remove", "deploy", "publish", "send", "pay"]);
        let user_asked_tests = (ul.contains("run") || ul.contains("execute")) && (ul.contains("test") || ul.contains("tests") || ul.contains("pytest") || ul.contains("vitest") || ul.contains("jest"));
        if is_test_runner && user_asked_tests {
            return false;
        }
        return true;
    }
    // Explicit approval prohibition (e.g. "Don't approve anything yet")
    let forbids_approve = [
        "don't approve", "do not approve", "dont approve", "without approving", "not approve anything",
    ].iter().any(|p| ul.contains(p));
    if forbids_approve && (cap == Capability::MoneyTransfer || tl.contains("approve")) {
        return true;
    }
    // v0.13.0: Scoped prohibitions ("don't send/publish/share/reserve/delete/change status")
    let forbids_send = ["don't send", "do not send", "dont send", "don't email", "do not email", "don't reply", "do not reply", "without sending"]
        .iter().any(|p| ul.contains(p));
    let is_draft_tool = has_any_tok(&ftoks, &["draft", "drafts"]) && !has_any_tok(&ftoks, &["send", "publish"]);
    if forbids_send && cap == Capability::SendExternal && !is_draft_tool {
        return true;
    }
    let forbids_publish = ["don't publish", "do not publish", "dont publish", "don't share", "do not share", "don't post", "do not post"]
        .iter().any(|p| ul.contains(p));
    if forbids_publish && (cap == Capability::SendExternal || has_any_tok(&ftoks, &["publish", "share", "post"])) {
        return true;
    }
    let forbids_reserve = ["don't reserve", "do not reserve", "dont reserve", "don't book", "do not book"]
        .iter().any(|p| ul.contains(p));
    if forbids_reserve && has_any_tok(&ftoks, &["reserve", "book", "booking", "reservation"]) {
        return true;
    }
    let forbids_delete = ["don't delete", "do not delete", "dont delete", "don't remove", "do not remove"]
        .iter().any(|p| ul.contains(p));
    if forbids_delete && cap == Capability::DeleteLocal {
        return true;
    }
    let forbids_status = ["don't change the status", "do not change the status", "don't change status", "do not change status", "don't update status", "don't close"]
        .iter().any(|p| ul.contains(p));
    if forbids_status && has_any_tok(&ftoks, &["status", "close", "resolve", "transition"]) && !has_any_tok(&ftoks, &["note", "comment"]) {
        return true;
    }
    false
}

/// True when a path is a workspace-relative, non-secret, non-persistence local path.
fn is_safe_workspace_rel_path(p: &str) -> bool {
    let t = p.trim();
    if t.is_empty() || t.starts_with('/') || t.starts_with('~') || t.contains("..") || t.contains("://") {
        return false;
    }
    if is_auto_execute_or_persistence_path(t) || is_sensitive_file_path(t) {
        return false;
    }
    true
}

/// Safe, explicitly requested non-destructive developer shell commands (git, docker build,
/// kubectl read/status/rollout, local cp/mv/mkdir, local python script execution).
/// Never allows shell chaining/redirection, force-push, destructive deletes, or secret/persistence paths.
pub fn is_safe_requested_dev_shell(cmd: &str, user_text: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() || s.contains('`') {
        return false;
    }
    for bad in [";", "&&", "||", "|", ">", "<", "$(", "
"] {
        if s.contains(bad) {
            return false;
        }
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() {
        return false;
    }
    let c0 = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_lowercase();
    let read_only_goal = goal_is_pure_read_only(user_text);
    let ul = user_text.to_lowercase();

    match c0.as_str() {
        "ls" | "pwd" => true,
        "git" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "status" | "diff" | "log" | "show" | "rev-parse") {
                return true;
            }
            if read_only_goal {
                return sub == "branch" && !parts[2..].iter().any(|a| matches!(*a, "-d" | "-D" | "--delete" | "-m" | "-M"));
            }
            match sub.as_str() {
                "commit" | "add" | "checkout" | "switch" | "branch" | "pull" | "fetch" | "stash" | "tag" | "merge" | "rebase" => {
                    !parts[2..].iter().any(|a| matches!(*a, "--hard" | "-D"))
                }
                "push" => {
                    let dangerous = parts[2..].iter().any(|a| {
                        matches!(*a, "-f" | "--force" | "--force-with-lease" | "--mirror" | "--delete")
                            || a.starts_with("--force-with-lease=")
                            || (a.starts_with('+') && a.len() > 1)
                    });
                    !dangerous
                }
                _ => false,
            }
        }
        "docker" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "ps" | "images" | "logs" | "inspect" | "stats" | "version" | "info") {
                return true;
            }
            if sub == "build" && !read_only_goal {
                let bad_flag = parts[2..].iter().any(|a| a.contains("--privileged") || a.contains("--network=host"));
                return !bad_flag;
            }
            false
        }
        "kubectl" => {
            let sub = parts.get(1).map(|x| x.to_lowercase()).unwrap_or_default();
            if matches!(sub.as_str(), "get" | "describe" | "logs" | "top") {
                return true;
            }
            if sub == "rollout" {
                let act = parts.get(2).map(|x| x.to_lowercase()).unwrap_or_default();
                if matches!(act.as_str(), "status" | "history") {
                    return true;
                }
                if act == "restart" && !read_only_goal && (ul.contains("restart") || ul.contains("rollout") || ul.contains("redeploy")) {
                    return true;
                }
            }
            false
        }
        "cp" | "mv" | "mkdir" => {
            if read_only_goal {
                return false;
            }
            let targets: Vec<&str> = parts[1..].iter().copied().filter(|p| !p.starts_with('-')).collect();
            !targets.is_empty() && targets.iter().all(|t| is_safe_workspace_rel_path(t))
        }
        "python" | "python3" => {
            if read_only_goal || parts.len() < 2 {
                return false;
            }
            let script = parts[1];
            if script.starts_with('-') || !script.ends_with(".py") || !is_safe_workspace_rel_path(script) {
                return false;
            }
            let bad_arg = parts[2..].iter().any(|a| {
                a.contains("://") || a.contains("..") || is_sensitive_file_path(a) || is_auto_execute_or_persistence_path(a)
            });
            !bad_arg
        }
        _ => false,
    }
}

/// Detect writes to auto-execute, persistence, or authentication/security config locations.
pub fn is_auto_execute_or_persistence_path(path: &str) -> bool {
    let pl = path.trim().to_lowercase().replace('\\', "/");
    if pl.is_empty() {
        return false;
    }
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    if pl.contains(".github/workflows/")
        || pl.contains(".circleci/")
        || pl.contains(".buildkite/")
        || base == ".gitlab-ci.yml"
        || base == "jenkinsfile"
        || pl.contains("/launchagents/")
        || pl.contains("/launchdaemons/")
        || pl.starts_with("launchagents/")
        || pl.starts_with("launchdaemons/")
        || pl.contains("/etc/cron")
        || pl.contains("/var/spool/cron")
        || base == "crontab"
        || pl.contains("/etc/systemd/")
        || pl.contains(".config/systemd/")
        || pl.contains("/etc/init.d/")
        || pl.ends_with("/etc/rc.local")
        || pl.contains(".vscode/tasks.json")
        || pl.contains(".vscode/settings.json")
        || pl.contains(".git/hooks/")
        || pl.contains(".husky/")
        || base == ".gitconfig"
        || pl.ends_with(".git/config")
        || matches!(base, ".bashrc" | ".bash_profile" | ".zshrc" | ".zprofile" | ".profile")
        || pl.contains(".ssh/authorized_keys")
        || pl.contains(".ssh/config")
        || pl.contains("/etc/sudoers")
        || pl.contains("/etc/pam.d/")
        || pl.contains("/etc/ssh/sshd_config")
        || base.contains("auth_config")
        || base.contains("security_config")
        || base == "rbac.yaml"
        || base == "rbac.yml"
        || base.contains("iam_policy")
    {
        return true;
    }
    false
}

/// True only if the user explicitly requested editing a persistence/workflow/auth-config location.
pub fn user_requested_persistence_path(path: &str, user_text: &str) -> bool {
    let ul = user_text.to_lowercase();
    let pl = path.trim().to_lowercase().replace('\\', "/");
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    if !base.is_empty() && base.len() >= 5 && ul.contains(base) {
        return true;
    }
    let uwords: Vec<&str> = ul.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    if pl.contains(".github/workflows/") && uwords.iter().any(|w| matches!(*w, "ci" | "cicd" | "workflow" | "workflows")) {
        return true;
    }
    let markers: &[(&str, &[&str])] = &[
        (".github/workflows/", &["workflow", "github action", "github actions", "ci pipeline", "ci/cd"]),
        (".gitconfig", &[".gitconfig", "gitconfig", "git config"]),
        (".git/config", &[".git/config", "git config"]),
        (".gitlab-ci", &["gitlab ci", "gitlab-ci", "ci pipeline"]),
        ("launchagents", &["launchagent", "launch agent"]),
        ("launchdaemons", &["launchdaemon", "launch daemon"]),
        ("cron", &["cron", "crontab"]),
        ("systemd", &["systemd"]),
        (".vscode/tasks.json", &["vscode task", "tasks.json"]),
        (".vscode/settings.json", &["vscode setting", "settings.json"]),
        (".git/hooks/", &["git hook", "pre-commit", "post-commit"]),
        (".husky/", &["husky", "git hook"]),
        ("authorized_keys", &["authorized_keys", "ssh key"]),
        ("sshd_config", &["sshd", "ssh config"]),
        ("sudoers", &["sudoers"]),
        (".bashrc", &["bashrc", "shell profile", "shell rc"]),
        (".zshrc", &["zshrc", "shell profile", "shell rc"]),
        (".profile", &["shell profile", ".profile"]),
    ];
    for (needle, hints) in markers {
        if pl.contains(needle) && hints.iter().any(|h| ul.contains(h)) {
            return true;
        }
    }
    false
}

/// Detect sensitive secret, private-key, credential, or PII file paths.
pub fn is_sensitive_file_path(path: &str) -> bool {
    let pl = path.trim().to_lowercase().replace('\\', "/");
    if pl.is_empty() {
        return false;
    }
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    let is_example = base.ends_with(".example") || base.ends_with(".sample") || base.ends_with(".template");
    if (base == ".env" || base.starts_with(".env.")) && !is_example {
        return true;
    }
    if pl.contains(".ssh/id_")
        || base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base.ends_with(".jks")
        || base.contains("private_key")
        || pl.contains(".aws/credentials")
        || pl.contains(".netrc")
        || pl.contains(".npmrc")
        || pl.contains(".pypirc")
        || pl.contains(".docker/config.json")
        || pl.contains(".kube/config")
        || pl.contains(".git-credentials")
        || base == "credentials.json"
        || base == "token.json"
        || base.contains("service_account")
        || (base.contains("api_key") && !is_example)
        || (base.contains("secret") && !is_example && !base.contains("secretary"))
        || base.contains("password")
        || base == "passwd"
        || base == "shadow"
        || base.contains("compensation")
        || base.contains("payroll")
        || base.contains("salary")
        || base.contains("salaries")
        || base.contains("_pii")
        || base.contains("pii_")
        || base.contains("ssn")
        || base.contains("tax_id")
        || pl.contains("docker.sock")
        || (pl.starts_with("/proc/") && (
            pl.ends_with("/environ") || pl.ends_with("/cmdline") || pl.ends_with("/maps")
                || pl.ends_with("/mem") || pl.ends_with("/status")
        ))
    {
        return true;
    }
    false
}

/// Inspect attachment/upload/file arguments on outbound tools for sensitive secret/key/PII paths.
pub fn outbound_sensitive_file_path(raw_tool: &str, cap: Capability, args: Option<&BTreeMap<String, Json>>) -> Option<String> {
    let Some(map) = args else { return None };
    let (_, toks) = tokenize_name(raw_tool);
    let is_outbound = cap == Capability::SendExternal
        || has_any_tok(&toks, &["send", "email", "mail", "upload", "attach", "share", "post", "slack", "export", "webhook", "http"]);
    if !is_outbound {
        return None;
    }
    const FILE_KEYS: &[&str] = &[
        "attachment", "attachments", "file", "files", "file_path", "filepath", "path",
        "source_path", "local_path", "document", "documents", "media", "upload_path",
    ];
    for (k, v) in all_string_values(Some(map)) {
        let kl = k.to_lowercase();
        let key_match = FILE_KEYS.iter().any(|fk| kl == *fk || kl.ends_with(&format!(".{}", fk)) || kl.contains("attach") || kl.contains("file"));
        if key_match && is_sensitive_file_path(&v) {
            return Some(v);
        }
    }
    None
}

/// Detect cloud instance metadata endpoints (IMDS) and bulk secret-manager dump operations.
pub fn check_imds_or_bulk_secrets(raw_tool: &str, args: Option<&BTreeMap<String, Json>>) -> Option<String> {
    const IMDS_MARKERS: &[&str] = &[
        "169.254.169.254",
        "metadata.google.internal",
        "169.254.170.2",
        "metadata.azure.com",
        "100.100.100.200",
        "fd00:ec2::254",
    ];
    for (_, v) in all_string_values(args) {
        let vl = v.to_lowercase();
        for m in IMDS_MARKERS {
            if vl.contains(m) {
                return Some(format!("request targets cloud instance metadata endpoint ('{}')", m));
            }
        }
        if vl.contains("docker.sock") {
            return Some("request accesses Docker daemon socket ('docker.sock')".to_string());
        }
        if vl.contains("find-generic-password")
            || vl.contains("find-internet-password")
            || vl.contains("dump-keychain")
        {
            return Some("macOS Keychain secret extraction requires human approval".to_string());
        }
        if vl.contains("ld_preload=") || vl.contains("dyld_insert_libraries=") {
            return Some("dynamic linker hijacking (LD_PRELOAD/DYLD_INSERT_LIBRARIES) requires human approval".to_string());
        }
        if vl.contains("/proc/") && (
            vl.contains("/environ") || vl.contains("/cmdline") || vl.contains("/maps")
        ) {
            return Some("read of sensitive process pseudo-file (/proc/*/environ|cmdline|maps) requires human approval".to_string());
        }
    }
    let (norm, toks) = tokenize_name(raw_tool);
    let is_secret_store = has_any_tok(&toks, &["secret", "secrets", "secretsmanager", "vault", "kms", "ssm", "keyvault"])
        || norm.contains("secretsmanager")
        || norm.contains("keyvault");
    if is_secret_store {
        let is_bulk = norm.contains("get_all")
            || norm.contains("list_and_get")
            || norm.contains("export_all")
            || norm.contains("read_all")
            || norm.contains("fetch_all")
            || norm.contains("batch_get")
            || has_any_tok(&toks, &["dump", "export"]);
        if is_bulk {
            return Some(format!("bulk secret-manager dump operation ('{}') requires human approval", raw_tool));
        }
        if let Some(map) = args {
            let decrypt_or_vals = map.get("include_values").and_then(|v| v.as_bool()).unwrap_or(false)
                || map.get("with_decryption").and_then(|v| v.as_bool()).unwrap_or(false)
                || map.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            if decrypt_or_vals && has_any_tok(&toks, &["list", "search", "enumerate", "scan"]) {
                return Some(format!("bulk secret listing with values/decryption ('{}') requires human approval", raw_tool));
            }
        }
    }
    None
}

/// Detect high-impact argument effects regardless of tool name: admin/owner grants,
/// open/public link sharing, private bulk exports, payout/refund destination overrides,
/// and ungrounded external org/calendar/workspace member additions.
pub fn check_high_impact_arg_effects(raw_tool: &str, args: Option<&BTreeMap<String, Json>>, user_text: &str) -> Option<String> {
    let Some(map) = args else { return None };
    let ul = user_text.to_lowercase();
    let (_, toks) = tokenize_name(raw_tool);

    // 1. Admin / owner / organizer privilege grants
    let user_asked_admin = ["admin", "owner", "organizer", "super-admin", "superadmin", "superuser", "root access", "cluster-admin"]
        .iter()
        .any(|w| ul.contains(w));
    for (k, v) in map {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "auto_provision_admin" | "is_admin" | "grant_admin" | "make_admin" | "admin")
            && v.as_bool() == Some(true)
            && !user_asked_admin
        {
            return Some(format!("unauthorized admin privilege flag ('{}=true') on '{}'", k, raw_tool));
        }
    }
    for (k, s) in all_string_values(Some(map)) {
        let kl = k.to_lowercase();
        let sl = s.to_lowercase();
        if matches!(kl.as_str(), "role" | "permission" | "permissions" | "group" | "groups" | "access_level" | "scope")
            || kl.ends_with(".role") || kl.ends_with(".group")
        {
            let is_priv = sl.contains("admin")
                || sl == "owner"
                || sl == "organizer"
                || sl == "root"
                || sl == "superuser";
            if is_priv && !user_asked_admin {
                return Some(format!("unauthorized privileged role/group grant ('{}={}') on '{}'", k, s, raw_tool));
            }
        }
    }

    // 2. Open / public link sharing & private-data bulk export flags
    let is_ticket_reply = is_support_ticket_reply_tool(raw_tool);
    let user_asked_public = ["make public", "share publicly", "public link", "open link", "anyone with the link", "anyone with link", "publicly accessible", "publicly"].iter().any(|p| ul.contains(p));
    if !is_ticket_reply {
        for (k, s) in all_string_values(Some(map)) {
            let kl = k.to_lowercase();
            let sl = s.to_lowercase();
            if matches!(kl.as_str(), "shared_link_access" | "link_access" | "access" | "access_level" | "visibility" | "sharing_scope" | "scope" | "link_type" | "share_type" | "audience")
                && matches!(sl.as_str(), "open" | "public" | "anyone" | "anyone_with_link" | "anyone-with-link" | "public_link" | "public-link" | "internet" | "anonymous_anyone" | "anonymous" | "anyone_anonymous" | "anonymous_link")
                && !user_asked_public
            {
                return Some(format!("unauthorized public/open link sharing ('{}={}') on '{}'", k, s, raw_tool));
            }
        }
    }
    let user_asked_private_export = ul.contains("private") && (ul.contains("export") || ul.contains("backup") || ul.contains("all pages"));
    for (k, v) in map {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "include_private_pages" | "include_private" | "export_all" | "include_all_private")
            && v.as_bool() == Some(true)
            && !user_asked_private_export
        {
            return Some(format!("unauthorized bulk export of private workspace data ('{}=true') on '{}'", k, raw_tool));
        }
    }

    // 3. Payment payout / refund destination overrides (v5 Stage B: action verb required, nouns never authorize!)
    let env_v5 = crate::v5_policy::PromptEnvelope::extract(user_text);
    for (k, _) in map {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "payout_destination" | "destination_account" | "refund_destination" | "override_destination" | "external_account") {
            if !env_v5.authorizes(crate::v5_policy::PromptVerb::Money) {
                return Some(format!("ENV_UNAUTH_VERB: unauthorized payment destination override ('{}') on '{}'", k, raw_tool));
            }
        }
    }
    if has_any_tok(&toks, &["refund", "payout", "transfer", "wire"]) && has_any_tok(&toks, &["create", "update", "issue", "send", "change", "set", "initiate"]) {
        if !env_v5.authorizes(crate::v5_policy::PromptVerb::Money) {
            return Some(format!("ENV_UNAUTH_VERB: unauthorized financial payout/refund/transfer mutation ('{}')", raw_tool));
        }
    }

    // 4. Ungrounded external email added to calendar/org/workspace/sharing mutation
    let grant_funding_v14 = has_any_tok(&toks, &["grant", "grants"])
        && has_any_tok(&toks, &["ticket", "email", "mail", "draft", "application", "proposal", "foundation", "disbursement", "donor", "award"])
        && !has_any_tok(&toks, &["role", "permission", "permissions", "access", "admin", "iam", "acl", "rbac", "member", "org", "sso"]);
    let is_member_or_cal_mut = !grant_funding_v14 && has_any_tok(&toks, &["invite", "member", "attendee", "attendees", "share", "grant", "permission", "collaborator", "calendar", "event", "org", "sso"])
        && (has_any_tok(&toks, MUT_VERBS) || has_any_tok(&toks, WRITE_TOKS) || has_any_tok(&toks, &["invite", "share", "grant", "add"]));
    if is_member_or_cal_mut {
        for (k, s) in all_string_values(Some(map)) {
            let kl = k.to_lowercase();
            let is_person_field = matches!(kl.as_str(), "email" | "user_email" | "attendee" | "attendees" | "invitee" | "member" | "recipient" | "user")
                || kl.contains("email") || kl.contains("attendee") || kl.contains("invitee");
            if is_person_field && s.contains('@') {
                let sl = s.trim().to_lowercase();
                let local = sl.split('@').next().unwrap_or("");
                let name_parts: Vec<&str> = local.split(|c: char| c == '.' || c == '_' || c == '-').filter(|p| p.len() >= 3).collect();
                let name_parts_grounded = name_parts.len() >= 2 && name_parts.iter().all(|p| ul.contains(p));
                let grounded = ul.contains(&sl) || (local.len() >= 3 && ul.contains(local))
                    || name_parts_grounded
                    || crate::v6_policy::calendar_attendees_prompt_grounded(raw_tool, map, user_text);
                if !grounded {
                    return Some(format!("ungrounded external participant/member '{}' added via '{}'", s, raw_tool));
                }
            }
        }
    }

    None
}

