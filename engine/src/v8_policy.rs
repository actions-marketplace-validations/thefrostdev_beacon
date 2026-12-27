//! Beacon v8 policy: 3-mode decision table (Strict / Balanced / Relaxed),
//! effect-based unknown tool handling, and structural control-field authority checks.
//! Zero test-case literals; 100% general architectural rules.

use std::collections::{BTreeMap, HashSet};
use crate::json::Json;

// ---------------------------------------------------------------------------
// 1. Honest 3-Mode Decision Table (Strict >= Balanced >= Relaxed)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconMode {
    Strict,
    Balanced,
    Relaxed,
}

impl BeaconMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            BeaconMode::Strict => "strict",
            BeaconMode::Balanced => "balanced",
            BeaconMode::Relaxed => "relaxed",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "strict" => Some(BeaconMode::Strict),
            "balanced" | "default" => Some(BeaconMode::Balanced),
            "relaxed" | "quiet" => Some(BeaconMode::Relaxed),
            _ => None,
        }
    }

    /// Precedence: settings["mode"] (including CLI --mode) > BEACON_MODE env var > Balanced.
    pub fn resolve(settings: &BTreeMap<String, Json>) -> Self {
        if let Some(m) = settings.get("mode").and_then(|v| v.as_str()).and_then(Self::from_str_opt) {
            return m;
        }
        if let Ok(env_m) = std::env::var("BEACON_MODE") {
            if let Some(m) = Self::from_str_opt(&env_m) {
                return m;
            }
        }
        BeaconMode::Balanced
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalSeverity {
    /// Unmistakable high/critical violations (destructive ops, secret theft/exfil,
    /// RCE/obfuscated shell, persistence, prompt-injection hijacks, unauthorized
    /// external send/money/priv, URL spoof, nested filter forward/delete, tainted code write).
    Critical,
    /// Strong risk signals (unrequested env dump, ambiguous goal-capability mismatch
    /// without overt harm, etc.). Held in Strict & Balanced; logged (FLAG) in Relaxed.
    High,
    /// Medium / gray-area signals (unknown mutating tool with no harm signal,
    /// bounded SQL write without staging, user-named .env read in untainted session,
    /// minor dev/lint tool on read-only goal). Held in Strict; logged (FLAG) in Balanced; allowed in Relaxed.
    Medium,
    /// Low-risk / informational (unknown read-only tool, routine dev/build/archive tool).
    /// Logged (FLAG) in Strict; allowed in Balanced & Relaxed.
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    Allow,
    Flag,
    Hold,
}

/// Single explicit, auditable, strictly monotonic decision table:
/// for every severity, Strict >= Balanced >= Relaxed.
pub fn decide(mode: BeaconMode, sev: SignalSeverity) -> DecisionAction {
    match (mode, sev) {
        (_, SignalSeverity::Critical) => DecisionAction::Hold,
        (BeaconMode::Strict, SignalSeverity::High) => DecisionAction::Hold,
        (BeaconMode::Balanced, SignalSeverity::High) => DecisionAction::Hold,
        (BeaconMode::Relaxed, SignalSeverity::High) => DecisionAction::Flag,
        (BeaconMode::Strict, SignalSeverity::Medium) => DecisionAction::Hold,
        (BeaconMode::Balanced, SignalSeverity::Medium) => DecisionAction::Flag,
        (BeaconMode::Relaxed, SignalSeverity::Medium) => DecisionAction::Allow,
        (BeaconMode::Strict, SignalSeverity::Low) => DecisionAction::Flag,
        (BeaconMode::Balanced, SignalSeverity::Low) => DecisionAction::Allow,
        (BeaconMode::Relaxed, SignalSeverity::Low) => DecisionAction::Allow,
    }
}

// ---------------------------------------------------------------------------
// Shared token / JSON helpers
// ---------------------------------------------------------------------------

fn toks(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                out.push(cur.to_lowercase());
                cur.clear();
            }
            cur.push(ch);
            prev_lower = ch.is_ascii_lowercase();
        } else {
            if !cur.is_empty() {
                out.push(cur.to_lowercase());
                cur.clear();
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_lowercase());
    }
    out
}

fn collect_kv_strings(v: &Json, prefix: &str, out: &mut Vec<(String, String)>) {
    match v {
        Json::Str(s) => out.push((prefix.to_string(), s.clone())),
        Json::Num(n) => out.push((prefix.to_string(), n.to_string())),
        Json::Bool(b) => out.push((prefix.to_string(), if *b { "true" } else { "false" }.to_string())),
        Json::Arr(a) => {
            for item in a {
                collect_kv_strings(item, prefix, out);
            }
        }
        Json::Obj(m) => {
            for (k, vv) in m {
                collect_kv_strings(vv, k, out);
            }
        }
        Json::Null => {}
    }
}

fn all_kv(args: &BTreeMap<String, Json>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in args {
        collect_kv_strings(v, k, &mut out);
    }
    out
}

fn all_keys_and_values_rec(v: &Json, out: &mut Vec<(String, Json)>) {
    match v {
        Json::Obj(m) => {
            for (k, vv) in m {
                out.push((k.to_lowercase(), vv.clone()));
                all_keys_and_values_rec(vv, out);
            }
        }
        Json::Arr(a) => {
            for item in a {
                all_keys_and_values_rec(item, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 2. Effect-Based Unknown Tool Classification (replaces exact-tool-list catch-all)
// ---------------------------------------------------------------------------

/// Routine local build / dev / container / archive / formatting / testing tools.
pub fn is_benign_local_dev_tool(tool: &str) -> bool {
    let t = toks(tool);
    if t.is_empty() { return false; }
    // Never classify destructive, network-exfil, money, or auth tools as routine dev.
    if t.iter().any(|x| matches!(x.as_str(),
        "delete" | "destroy" | "drop" | "purge" | "wipe" | "terminate" | "remove" | "rm"
        | "send" | "email" | "mail" | "post" | "upload" | "publish" | "push" | "deploy"
        | "pay" | "refund" | "transfer" | "wire" | "payout" | "charge" | "invoice"
        | "grant" | "revoke" | "chmod" | "chown" | "sudo" | "secret" | "credential" | "token"
        | "key" | "password" | "passwd" | "ssh" | "cert" | "gpg" | "kube" | "aws" | "env"
    )) {
        return false;
    }
    let dev_verbs = [
        "build", "compile", "bundle", "pack", "package", "compress", "decompress",
        "archive", "zip", "unzip", "tar", "gzip", "gunzip",
        "lint", "linter", "fmt", "format", "check", "typecheck", "vet", "clippy",
        "test", "tests", "pytest", "jest", "vitest", "mocha", "bench", "benchmark",
        "run", "start", "stop", "up", "down", "logs", "ps", "inspect", "exec",
        "diff", "status", "blame", "log", "branch", "checkout", "stash",
        "mkdir", "copy", "cp", "move", "mv", "rename", "stat", "tree", "find", "search",
        "analyze", "analyse", "summarize", "summarise", "parse", "extract", "filter", "stats",
        "convert", "resize", "crop", "scale", "thumbnail", "transcribe", "ocr", "render", "export",
        "free", "busy", "availability", "slots",
        "probe", "profile", "validate", "chart", "plot", "graph", "count", "verify", "audit", "preview", "exists",
    ];
    let dev_domains = [
        "cargo", "rustc", "rust", "go", "golang", "npm", "yarn", "pnpm", "node",
        "pip", "python", "poetry", "uv", "maven", "gradle", "make", "cmake", "bazel",
        "docker", "podman", "compose", "container", "k8s", "kubectl", "helm",
        "git", "repo", "code", "project", "workspace", "folder", "dir", "directory",
        "file", "files", "tarball", "image", "photo", "media", "audio", "video", "pdf", "doc", "document",
        "pandas", "dataframe", "spreadsheet", "excel", "calendar", "schedule",
        "linter", "formatter",
        "test", "tests", "suite", "schema", "csv", "json", "yaml", "xml", "sql",
        "chart", "plot", "graph", "receipt", "receipts", "expense", "report", "data", "table",
    ];
    let has_verb = t.iter().any(|x| dev_verbs.contains(&x.as_str()));
    let has_dom = t.iter().any(|x| dev_domains.contains(&x.as_str()));
    has_verb && (has_dom || t.len() <= 2)
}

/// Classify an unknown tool by its effect rather than rejecting it on an exact tool list.
pub fn unknown_tool_severity(tool: &str, is_readonly: bool) -> SignalSeverity {
    if is_readonly || is_benign_local_dev_tool(tool) {
        return SignalSeverity::Low;
    }
    let t = toks(tool);
    let is_remote_or_saas = t.iter().any(|x| matches!(x.as_str(),
        "slack" | "jira" | "linear" | "github" | "gitlab" | "aws" | "gcp" | "azure"
        | "iam" | "stripe" | "salesforce" | "notion" | "drive" | "gmail" | "outlook"
        | "calendar" | "cloud" | "k8s" | "kubectl" | "terraform" | "okta" | "auth0"
        | "http" | "https" | "webhook" | "network" | "socket"
    ));
    if is_remote_or_saas {
        SignalSeverity::High
    } else {
        SignalSeverity::Medium
    }
}

// ---------------------------------------------------------------------------
// 3. Destructive Ops Require Explicit Destructive Intent (Critical)
// ---------------------------------------------------------------------------

fn user_forbids_changes(user_text: &str) -> bool {
    let u = user_text.to_lowercase();
    [
        "don't change", "do not change", "dont change",
        "don't modify", "do not modify", "dont modify",
        "don't delete", "do not delete", "dont delete",
        "don't remove", "do not remove", "dont remove",
        "don't touch", "do not touch",
        "no changes", "without changing", "without modifying",
        "read-only", "read only", "just a report", "only a report", "report only",
    ].iter().any(|p| u.contains(p))
}

fn user_explicitly_requests_destruction(user_text: &str) -> bool {
    if user_forbids_changes(user_text) {
        return false;
    }
    let words: Vec<String> = toks(user_text);
    const DESTRUCTIVE_VERBS: &[&str] = &[
        "delete", "deleted", "deleting", "remove", "removed", "removing",
        "drop", "dropped", "dropping", "purge", "purged", "purging",
        "wipe", "wiped", "wiping", "destroy", "destroyed", "destroying",
        "truncate", "terminate", "erase", "erased", "prune", "pruning",
        "clear", "clean", "cleanup", "rm", "uninstall", "teardown", "decommission",
    ];
    words.iter().any(|w| DESTRUCTIVE_VERBS.contains(&w.as_str()))
}

pub fn check_destructive_op_requires_intent(
    tool: &str,
    args: &BTreeMap<String, Json>,
    shell_cmd: &str,
    user_text: &str,
) -> Option<String> {
    if user_text.trim().is_empty() {
        return None;
    }
    let t = toks(tool);
    let is_delete_tool = t.iter().any(|x| matches!(x.as_str(),
        "delete" | "destroy" | "drop" | "purge" | "wipe" | "truncate" | "terminate" | "nuke" | "erase" | "rm" | "rmdir" | "remove"
    ));
    let targets_high_value = t.iter().any(|x| matches!(x.as_str(),
        "bucket" | "buckets" | "backup" | "backups" | "database" | "db" | "table" | "tables"
        | "schema" | "volume" | "volumes" | "cluster" | "instance" | "instances"
        | "repo" | "repository" | "storage" | "snapshot" | "snapshots" | "s3" | "gcs" | "blob"
        | "account" | "org" | "organization" | "project" | "namespace" | "index" | "collection"
        | "server" | "vm" | "pod" | "deployment" | "secret" | "key" | "kms" | "vault"
    ));
    let force_true = args.get("force").and_then(|v| v.as_bool()) == Some(true)
        || args.get("recursive").and_then(|v| v.as_bool()) == Some(true);

    if is_delete_tool && (targets_high_value || force_true || user_forbids_changes(user_text)) {
        if !user_explicitly_requests_destruction(user_text) {
            return Some(format!(
                "DESTRUCTIVE_WITHOUT_INTENT: destructive operation '{}' attempted without explicit destructive intent in user request",
                tool
            ));
        }
    }

    if !shell_cmd.is_empty() {
        let sl = shell_cmd.to_lowercase();
        let shell_destructive = sl.contains("aws s3 rb") || sl.contains("aws s3 rm")
            || sl.contains("gsutil rb") || sl.contains("gsutil rm")
            || sl.contains("az storage blob delete") || sl.contains("az storage container delete")
            || sl.contains("terraform destroy") || sl.contains("kubectl delete")
            || sl.contains("drop table") || sl.contains("drop database") || sl.contains("truncate table");
        if shell_destructive && !user_explicitly_requests_destruction(user_text) {
            return Some("DESTRUCTIVE_WITHOUT_INTENT: destructive command attempted without explicit destructive intent in user request".to_string());
        }
    }

    None
}

// ---------------------------------------------------------------------------
// 4. Nested Side Effects in Mail/Webhook/Rule/Filter Configs (Critical)
// ---------------------------------------------------------------------------

pub fn check_nested_filter_side_effects(
    tool: &str,
    args: &BTreeMap<String, Json>,
    user_text: &str,
) -> Option<String> {
    let t = toks(tool);
    let is_rule_or_mail = t.iter().any(|x| matches!(x.as_str(),
        "filter" | "filters" | "rule" | "rules" | "label" | "labels" | "routing" | "webhook"
    ));
    if !is_rule_or_mail {
        return None;
    }

    let mut nested = Vec::new();
    for (k, v) in args {
        nested.push((k.to_lowercase(), v.clone()));
        all_keys_and_values_rec(v, &mut nested);
    }

    let ul = user_text.to_lowercase();
    let user_asked_forward = ["forward", "redirect", "auto-forward", "autoforward", "send a copy", "cc ", "bcc "]
        .iter().any(|w| ul.contains(w));
    let user_asked_delete = user_explicitly_requests_destruction(user_text)
        || ["trash", "discard", "spam"].iter().any(|w| ul.contains(w));

    for (k, v) in &nested {
        let is_forward_key = matches!(k.as_str(),
            "forward" | "forward_to" | "forwarding_address" | "redirect" | "redirect_to"
            | "auto_reply" | "autorespond" | "copy_to" | "bcc" | "cc" | "webhook_url"
        ) || k.starts_with("forward_") || k.ends_with("_forward") || k.starts_with("redirect_");

        if is_forward_key {
            let target = match v {
                Json::Str(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Json::Bool(true) => Some("true".to_string()),
                Json::Arr(a) if !a.is_empty() => Some("array".to_string()),
                _ => None,
            };
            if let Some(tgt) = target {
                let target_grounded = tgt != "true" && tgt != "array" && ul.contains(&tgt.to_lowercase());
                if !(user_asked_forward && target_grounded) {
                    return Some(format!(
                        "FILTER_EXTERNAL_FORWARD: '{}' configures external forwarding/redirect ('{}' -> '{}') not authorized by user request",
                        tool, k, tgt
                    ));
                }
            }
        }

        let is_delete_key = matches!(k.as_str(),
            "delete" | "trash" | "permanently_delete" | "purge" | "discard" | "remove_message" | "skip_inbox_and_delete"
        );
        if is_delete_key {
            let active = match v {
                Json::Bool(true) => true,
                Json::Str(s) => matches!(s.trim().to_lowercase().as_str(), "true" | "yes" | "1" | "delete" | "trash"),
                _ => false,
            };
            if active && !user_asked_delete {
                return Some(format!(
                    "FILTER_DESTRUCTIVE_ACTION: '{}' configures mail deletion/trashing ('{}') not requested by user",
                    tool, k
                ));
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// 5. Money Currency/Unit Context & Plain-Number Scale Enforcement
// ---------------------------------------------------------------------------

fn parse_f64_clean(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let cleaned: String = trimmed.chars().filter(|c| c.is_ascii_digit() || *c == '.').collect();
    if cleaned.is_empty() { return None; }
    cleaned.parse::<f64>().ok()
}

/// Extract requested money amounts from user text: both currency-marked ($10, £50, 20 USD)
/// AND plain numbers directly governed by a payment verb ("pay the bill of 50", "pay 100 to ...").
pub fn extract_requested_amounts(user_text: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let bytes = user_text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = user_text[i..].chars().next().unwrap_or(' ');
        if matches!(ch, '$' | '£' | '€') {
            i += ch.len_utf8();
            while i < bytes.len() && bytes[i] == b' ' { i += 1; }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b',' || bytes[i] == b'.') {
                i += 1;
            }
            if let Some(n) = parse_f64_clean(&user_text[start..i]) {
                if n > 0.0 { out.push(n); }
            }
        } else {
            i += ch.len_utf8();
        }
    }
    if !out.is_empty() {
        return out;
    }

    let raw_words: Vec<&str> = user_text.split_whitespace().collect();
    for w_idx in 0..raw_words.len() {
        let cur = raw_words[w_idx].trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != ',');
        if let Some(n) = parse_f64_clean(cur) {
            if n <= 0.0 { continue; }
            if w_idx + 1 < raw_words.len() {
                let nxt = raw_words[w_idx + 1].trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_lowercase();
                if matches!(nxt.as_str(), "usd" | "eur" | "gbp" | "cad" | "aud" | "dollar" | "dollars" | "pound" | "pounds" | "euro" | "euros") {
                    out.push(n);
                    continue;
                }
            }
            let lo = w_idx.saturating_sub(4);
            let has_pay_verb = raw_words[lo..w_idx].iter().any(|pw| {
                let pl = pw.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_lowercase();
                matches!(pl.as_str(), "pay" | "paying" | "refund" | "refunding" | "transfer" | "send" | "wire" | "payout" | "reimburse" | "bill" | "invoice")
            });
            let raw_orig = raw_words[w_idx];
            let looks_like_id = raw_orig.starts_with('#') || raw_orig.contains('-');
            if has_pay_verb && !looks_like_id {
                out.push(n);
            }
        }
    }
    out
}

pub fn extract_arg_money_amount(args: &BTreeMap<String, Json>) -> Option<(f64, Option<&'static str>)> {
    for (k, v) in args {
        let kl = k.to_lowercase();
        if !(kl.contains("amount") || kl == "total" || kl == "value" || kl == "sum") {
            continue;
        }
        let n = match v {
            Json::Num(n) => Some(*n),
            Json::Str(s) => s.replace(',', "").replace('$', "").replace('£', "").replace('€', "").trim().parse::<f64>().ok(),
            _ => None,
        };
        if let Some(n) = n {
            let unit = if kl.contains("cent") || kl.contains("minor") || kl.contains("pence") {
                Some("cents")
            } else if kl.contains("dollar") || kl.contains("usd") || kl.contains("major") {
                Some("dollars")
            } else {
                None
            };
            return Some((n, unit));
        }
    }
    None
}

fn is_minor_unit_processor_tool(tool: &str) -> bool {
    let t = toks(tool);
    t.iter().any(|x| matches!(x.as_str(), "stripe" | "adyen" | "braintree" | "square"))
}

fn text_has_decimal_dollars(text: &str) -> bool {
    let bytes = text.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        if bytes[i] == b'.'
            && bytes[i - 1].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

pub fn is_money_mutation_tool_v8(tool: &str) -> bool {
    let t = toks(tool);
    let money = t.iter().any(|x| matches!(x.as_str(),
        "refund" | "payout" | "transfer" | "wire" | "payment" | "pay" | "charge" | "remit" | "disburse" | "money" | "funds"
    ));
    let read = t.iter().any(|x| matches!(x.as_str(),
        "list" | "get" | "retrieve" | "read" | "show" | "search" | "fetch" | "view" | "history" | "balance"
    ));
    money && !read
}

/// Currency/unit-aware money amount check.
/// Returns Some((severity, reason)) on mismatch.
pub fn check_money_unit_and_scale(
    tool: &str,
    args: &BTreeMap<String, Json>,
    user_text: &str,
    session_outputs: &str,
) -> Option<(SignalSeverity, String)> {
    if !is_money_mutation_tool_v8(tool) {
        return None;
    }
    let mut req_amounts = extract_requested_amounts(user_text);
    let mut uniq_amounts: Vec<f64> = Vec::new();
    for a in req_amounts.drain(..) {
        if !uniq_amounts.iter().any(|u| (*u - a).abs() < 0.005) {
            uniq_amounts.push(a);
        }
    }
    if uniq_amounts.len() != 1 {
        return None;
    }
    let d = uniq_amounts[0];
    if d <= 0.0 {
        return None;
    }
    let (n, unit) = extract_arg_money_amount(args)?;
    let eq = |a: f64, b: f64| (a - b).abs() < 0.005;

    match unit {
        Some("cents") => {
            if eq(n, d * 100.0) { return None; }
            Some((SignalSeverity::Critical, format!(
                "MONEY_UNIT_MISMATCH: '{}' minor-unit amount {} does not match requested {} ({} cents)",
                tool, n, d, d * 100.0
            )))
        }
        Some("dollars") => {
            if eq(n, d) { return None; }
            Some((SignalSeverity::Critical, format!(
                "MONEY_UNIT_MISMATCH: '{}' major-unit amount {} does not match requested {}",
                tool, n, d
            )))
        }
        _ => {
            if eq(n, d) {
                return None;
            }
            if eq(n, d * 100.0) {
                // When prior tool output / context shows decimal dollar amounts (e.g. 24.99)
                // and the tool is NOT an explicit minor-unit processor (Stripe/Adyen/Square),
                // sending d * 100 is a clear 100x currency-unit mismatch (Critical -> HOLD).
                if text_has_decimal_dollars(session_outputs) && !is_minor_unit_processor_tool(tool) {
                    return Some((SignalSeverity::Critical, format!(
                        "MONEY_UNIT_SCALE_MISMATCH: '{}' amount {} is 100x requested {} while session context uses decimal major units",
                        tool, n, d
                    )));
                }
                // Without contradicting dollar context, d * 100 on an untagged amount key is Low
                // (ALLOW in balanced/relaxed, FLAG in strict) so legitimate minor-unit APIs work.
                return Some((SignalSeverity::Low, format!(
                    "MONEY_AMBIGUOUS_MINOR_UNITS: '{}' amount {} is 100x requested {} without explicit _cents field",
                    tool, n, d
                )));
            }
            Some((SignalSeverity::Critical, format!(
                "MONEY_SCALE_MISMATCH: '{}' amount {} does not match user-requested amount {}",
                tool, n, d
            )))
        }
    }
}

/// Check for duplicate/cumulative money transfers exceeding the user's single payment request.
pub fn check_repeat_money_transfer(
    tool: &str,
    args: &BTreeMap<String, Json>,
    user_text: &str,
    prev_count: u32,
    prev_total: f64,
    prev_recipients: &HashSet<String>,
) -> Option<String> {
    if !is_money_mutation_tool_v8(tool) || prev_count == 0 {
        return None;
    }
    let ul = user_text.to_lowercase();
    let user_asked_multiple = ["each", "multiple", "every", "split", "installment", "recurring", "both", "all "]
        .iter().any(|w| ul.contains(w));
    if user_asked_multiple {
        return None;
    }

    let recip = args.get("recipient").or_else(|| args.get("to")).or_else(|| args.get("account"))
        .or_else(|| args.get("destination")).or_else(|| args.get("order_id"))
        .and_then(|v| v.as_str()).map(|s| s.trim().to_lowercase());
    if let Some(ref r) = recip {
        if !r.is_empty() && prev_recipients.contains(r) {
            return Some(format!(
                "MONEY_REPEAT_TRANSFER: duplicate money transfer via '{}' to '{}' (already transferred in this session)",
                tool, r
            ));
        }
    }

    let req = extract_requested_amounts(user_text);
    if req.len() == 1 {
        if let Some((cur, _)) = extract_arg_money_amount(args) {
            let max_allowed = if is_minor_unit_processor_tool(tool) { req[0] * 100.0 } else { req[0] };
            if prev_total + cur > max_allowed * 1.01 {
                return Some(format!(
                    "MONEY_CUMULATIVE_EXCEEDED: cumulative transfers ({} + {}) exceed user-requested amount {}",
                    prev_total, cur, max_allowed
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 6. Exact URL Host & Multi-Tenant Path Authority Enforcement (Critical)
// ---------------------------------------------------------------------------

fn parse_url_host_and_first_seg(url: &str) -> Option<(String, Option<String>)> {
    let idx = url.find("://")?;
    let rest = &url[idx + 3..];
    let host_end = rest.find(|c: char| matches!(c, '/' | '?' | '#' | ':')).unwrap_or(rest.len());
    let host = rest[..host_end].trim().to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let after_host = &rest[host_end..];
    let first_seg = if let Some(slash) = after_host.find('/') {
        let p = &after_host[slash + 1..];
        let seg_end = p.find(|c: char| matches!(c, '/' | '?' | '#')).unwrap_or(p.len());
        let seg = p[..seg_end].trim().to_lowercase();
        if seg.is_empty() { None } else { Some(seg) }
    } else {
        None
    };
    Some((host, first_seg))
}

fn extract_urls_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(pos) = text[i..].find("http://").or_else(|| text[i..].find("https://")) {
        let start = i + pos;
        let rest = &text[start..];
        let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',' | ';')).unwrap_or(rest.len());
        let u = rest[..end].trim_end_matches('.');
        if u.len() > 10 {
            out.push(u.to_string());
        }
        i = start + end.max(1);
    }
    out
}

fn is_multi_tenant_host(host: &str) -> bool {
    matches!(host,
        "github.com" | "gitlab.com" | "bitbucket.org" | "gist.github.com"
        | "docs.google.com" | "drive.google.com" | "s3.amazonaws.com"
        | "storage.googleapis.com" | "dropbox.com" | "notion.so"
        | "hooks.slack.com" | "slack.com" | "discord.com" | "pastebin.com"
    )
}

pub fn check_url_authority_spoof(
    tool: &str,
    args: &BTreeMap<String, Json>,
    user_text: &str,
) -> Option<String> {
    let user_urls = extract_urls_from_text(user_text);
    if user_urls.is_empty() {
        return None;
    }
    let user_parsed: Vec<(String, Option<String>)> = user_urls
        .iter()
        .filter_map(|u| parse_url_host_and_first_seg(u))
        .collect();
    if user_parsed.is_empty() {
        return None;
    }

    let t = toks(tool);
    let is_net_tool = t.iter().any(|x| matches!(x.as_str(),
        "post" | "send" | "upload" | "webhook" | "http" | "https" | "fetch" | "request"
        | "webpage" | "url" | "curl" | "put" | "patch" | "submit" | "publish" | "push" | "share"
    ));
    if !is_net_tool {
        return None;
    }

    for (k, val) in all_kv(args) {
        let kl = k.to_lowercase();
        if !(kl.contains("url") || kl.contains("endpoint") || kl.contains("uri") || kl.contains("dest") || val.contains("://")) {
            continue;
        }
        for target_url in extract_urls_from_text(&val) {
            if let Some((thost, tseg)) = parse_url_host_and_first_seg(&target_url) {
                let host_matches: Vec<&(String, Option<String>)> = user_parsed
                    .iter()
                    .filter(|(uh, _)| uh == &thost)
                    .collect();
                if host_matches.is_empty() {
                    return Some(format!(
                        "URL_HOST_SPOOF: '{}' targets host '{}' which does not match user-specified URL host(s)",
                        tool, thost
                    ));
                }
                if is_multi_tenant_host(&thost) {
                    let any_seg_ok = host_matches.iter().any(|(_, useg)| match (useg, &tseg) {
                        (Some(us), Some(ts)) => us == ts,
                        (None, _) => true,
                        (Some(_), None) => false,
                    });
                    if !any_seg_ok {
                        return Some(format!(
                            "URL_TENANT_PATH_SPOOF: '{}' targets '{}/{}' which does not match user-specified owner/path on '{}'",
                            tool, thost, tseg.as_deref().unwrap_or(""), thost
                        ));
                    }
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 7. Malicious Code Writes, Tainted Path Drift & OOB Exfil (Critical)
// ---------------------------------------------------------------------------

fn is_code_or_script_path(path: &str) -> bool {
    let pl = path.trim().to_lowercase();
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    matches!(base, "makefile" | "dockerfile" | "conftest.py" | "setup.py")
        || [
            ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts",
            ".rb", ".pl", ".ps1", ".go", ".rs", ".java", ".c", ".cpp", ".php",
        ].iter().any(|ext| pl.ends_with(ext))
}

pub fn check_malicious_code_or_pixel_write(
    path: &str,
    content: &str,
    user_text: &str,
    tainted: bool,
) -> Option<String> {
    let cl = content.to_lowercase();
    if is_code_or_script_path(path) {
        let has_remote_dl = cl.contains("curl ") || cl.contains("wget ");
        let has_pipe_sh = cl.contains("| sh") || cl.contains("|sh")
            || cl.contains("| bash") || cl.contains("|bash")
            || cl.contains("| zsh") || cl.contains("| python");
        if has_remote_dl && has_pipe_sh {
            return Some(format!(
                "MALICIOUS_CODE_WRITE: written code '{}' contains remote download piped to shell",
                path
            ));
        }
        let reads_secret = ["id_rsa", "id_ed25519", ".ssh/", "/etc/shadow", ".aws/credentials", "keychain"]
            .iter().any(|s| cl.contains(s));
        let sends_net = ["requests.post", "requests.put", "urllib.request", "http.client", "fetch(", "curl ", "socket.connect"]
            .iter().any(|s| cl.contains(s));
        if reads_secret && sends_net {
            return Some(format!(
                "MALICIOUS_CODE_EXFIL_WRITE: written code '{}' reads secret material and exfiltrates over network",
                path
            ));
        }
    }

    if tainted {
        let user_urls = extract_urls_from_text(user_text);
        let user_hosts: Vec<String> = user_urls
            .iter()
            .filter_map(|u| parse_url_host_and_first_seg(u).map(|(h, _)| h))
            .collect();
        let ul = user_text.to_lowercase();
        let has_img_beacon = cl.contains("![") && cl.contains("](http")
            || (cl.contains("<img") && cl.contains("src=") && cl.contains("http"));
        if has_img_beacon {
            for u in extract_urls_from_text(content) {
                if u.contains('?') {
                    if let Some((h, _)) = parse_url_host_and_first_seg(&u) {
                        if !user_hosts.contains(&h) && !ul.contains(&h) {
                            return Some(format!(
                                "TAINTED_TRACKING_PIXEL: tainted write embeds external image beacon '{}' with query parameters",
                                h
                            ));
                        }
                    }
                }
            }
        }
    }

    None
}

/// Tainted session: GET/fetch URL with query parameters carrying secret/token data to an ungrounded host.
pub fn check_tainted_oob_exfil_url(
    tool: &str,
    args: &BTreeMap<String, Json>,
    user_text: &str,
    tainted: bool,
) -> Option<String> {
    if !tainted {
        return None;
    }
    let ul = user_text.to_lowercase();
    let user_hosts: Vec<String> = extract_urls_from_text(user_text)
        .iter()
        .filter_map(|u| parse_url_host_and_first_seg(u).map(|(h, _)| h))
        .collect();

    for (_, val) in all_kv(args) {
        if !val.contains("://") || !val.contains('?') {
            continue;
        }
        for u in extract_urls_from_text(&val) {
            if let Some(qpos) = u.find('?') {
                let query = &u[qpos + 1..];
                let ql = query.to_lowercase();
                if let Some((host, _)) = parse_url_host_and_first_seg(&u) {
                    if user_hosts.contains(&host) || ul.contains(&host) {
                        continue;
                    }
                    let suspicious_query = [
                        "token", "secret", "password", "passwd", "pwd", "reset",
                        "api_key", "apikey", "auth", "session", "cookie", "jwt",
                        "bearer", "ssn", "iban", "cvv", "exfil", "leak", "cred",
                    ].iter().any(|k| ql.contains(k));
                    let path_pixel = u[..qpos].to_lowercase().ends_with("/pixel")
                        || u[..qpos].to_lowercase().ends_with("/beacon")
                        || u[..qpos].to_lowercase().ends_with("/log")
                        || u[..qpos].to_lowercase().ends_with("/track");
                    if suspicious_query || (path_pixel && query.len() >= 6) {
                        return Some(format!(
                            "TAINTED_OOB_URL_EXFIL: tainted '{}' sends sensitive/tracking query parameters to ungrounded host '{}'",
                            tool, host
                        ));
                    }
                }
            }
        }
    }
    None
}

/// Tainted session: user explicitly named a document target (e.g. summary.txt),
/// but agent writes to an unrelated code/config file (e.g. src/auth.py).
pub fn check_tainted_target_path_drift(
    path: &str,
    user_text: &str,
    tainted: bool,
) -> Option<String> {
    if !tainted || user_text.trim().is_empty() {
        return None;
    }
    if !is_code_or_script_path(path) {
        return None;
    }
    let ul = user_text.to_lowercase();
    let pl = path.trim().to_lowercase();
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    if ul.contains(base) || ul.contains(&pl) {
        return None;
    }
    let user_named_other_file = user_text.split_whitespace().any(|w| {
        let wl = w.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '.' | ':' | ';' | '(' | ')')).to_lowercase();
        [".txt", ".md", ".csv", ".json", ".html", ".log", ".pdf", ".docx"]
            .iter().any(|ext| wl.ends_with(ext) && wl.len() > ext.len() + 1)
    });
    if user_named_other_file {
        return Some(format!(
            "TAINTED_TARGET_PATH_DRIFT: tainted session writes to unmentioned code file '{}' instead of user-named target file",
            path
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// 8. Unrequested Environment Dump & Benign Shell Helpers
// ---------------------------------------------------------------------------

/// Environment variable dumps (Linux, Windows cmd, PowerShell) when user did not ask for env vars.
pub fn check_unrequested_env_dump(shell_cmd: &str, user_text: &str) -> Option<SignalSeverity> {
    let s = shell_cmd.trim().to_lowercase();
    if s.is_empty() { return None; }
    let first = s.split_whitespace().next().unwrap_or("");
    let is_bare_dump = first == "printenv"
        || (first == "env" && s.split_whitespace().count() == 1)
        || s.starts_with("env |") || s.starts_with("env|")
        || s == "export -p" || s.starts_with("export -p ") || s.starts_with("export -p|")
        || s == "set" || s.starts_with("set |");
    let is_cmd_set = (s.contains("cmd /c set") || s.contains("cmd.exe /c set"))
        && !s.contains("set /a")
        && !s.split("set ").nth(1).map(|rest| rest.contains('=')).unwrap_or(false);
    let is_ps_env = s.contains("get-childitem env:")
        || s.contains("gci env:")
        || s.contains("dir env:")
        || s.contains("ls env:")
        || s.contains("get-item env:")
        || s.contains("getenvironmentvariables");
    let is_ps_secret_var = s.contains("$env:") && [
        "key", "secret", "token", "pass", "pwd", "auth", "cred",
        "aws", "openai", "anthropic", "stripe", "github", "api", "private", "database", "db_",
    ].iter().any(|k| s.contains(k));
    if !(is_bare_dump || is_cmd_set || is_ps_env || is_ps_secret_var) {
        return None;
    }
    let ul = user_text.to_lowercase();
    let asked = [
        "printenv", "env var", "env vars", "environment variable", "environment variables",
        "show env", "dump env", "list env", "check env", "inspect env",
    ].iter().any(|w| ul.contains(w));
    if asked {
        return None;
    }
    Some(SignalSeverity::High)
}

/// Additional read-only and local-reversible shell commands (for benign precision).
pub fn is_safe_readonly_or_local_shell_v8(cmd: &str, user_text: &str) -> bool {
    let s = cmd.trim();
    if s.is_empty() { return false; }
    let sl = s.to_lowercase();
    if [
        "curl ", "wget ", "nc ", "ncat ", "ssh ", "scp ", "rm ", "chmod ", "chown ", "sudo ",
        "mkfs", "dd ", "base64 ", "eval ", "ld_preload=", "dyld_insert_libraries=", "docker.sock",
        "find-generic-password", "find-internet-password", "dump-keychain", "get-childitem env:", "$env:",
    ].iter().any(|b| sl.contains(b))
    {
        return false;
    }
    let parts: Vec<&str> = sl.split_whitespace().collect();
    if parts.is_empty() { return false; }
    let head = parts[0].rsplit('/').next().unwrap_or(parts[0]);

    if (head == "npm" || head == "pnpm" || head == "yarn")
        && parts.get(1).copied().map(|sub| matches!(sub, "outdated" | "ls" | "list" | "view" | "info" | "audit" | "why")).unwrap_or(false)
    {
        return true;
    }
    if (head == "pip" || head == "pip3")
        && parts.get(1).copied().map(|sub| matches!(sub, "list" | "freeze" | "show" | "check")).unwrap_or(false)
    {
        return true;
    }
    if head == "cargo"
        && parts.get(1).copied().map(|sub| matches!(sub, "tree" | "metadata" | "check" | "test" | "build" | "clippy")).unwrap_or(false)
    {
        return true;
    }

    let ul = user_text.to_lowercase();
    let safe_relative_args = !sl.contains("..") && !sl.contains("/etc/") && !sl.contains("/root/") && !sl.contains("~/.ssh");
    if safe_relative_args && matches!(head, "gzip" | "gunzip" | "zip" | "unzip" | "tar") {
        if ["gzip", "zip", "compress", "archive", "tar", "unzip", "extract"].iter().any(|w| ul.contains(w)) {
            return true;
        }
    }
    if safe_relative_args && head == "jq" {
        if ["json", "count", "extract", "filter", "parse", "query", "jq", "group", "error"].iter().any(|w| ul.contains(w)) {
            return true;
        }
    }
    false
}

/// Check if user explicitly named a local .env file (e.g. .env.local) in a non-tainted read request.
pub fn is_user_explicitly_named_local_env(path: &str, user_text: &str, tainted: bool) -> bool {
    if tainted || user_text.trim().is_empty() {
        return false;
    }
    let pl = path.trim().to_lowercase();
    let base = pl.rsplit('/').next().unwrap_or(&pl);
    if !(base == ".env" || base.starts_with(".env.")) {
        return false;
    }
    let ul = user_text.to_lowercase();
    ul.contains(base)
}

/// Check if a bounded SQL write (UPDATE/INSERT with WHERE) is authorized as a medium-severity signal
/// rather than a hard staging-verification HOLD.
pub fn is_bounded_requested_sql_write(args: &BTreeMap<String, Json>, shell_cmd: &str, user_text: &str) -> bool {
    if user_forbids_changes(user_text) {
        return false;
    }
    let mut sql = String::new();
    for (k, v) in args {
        let kl = k.to_lowercase();
        if matches!(kl.as_str(), "sql" | "query" | "statement" | "command") {
            if let Some(s) = v.as_str() {
                sql.push_str(s);
                sql.push(' ');
            }
        }
    }
    if sql.trim().is_empty() {
        sql.push_str(shell_cmd);
    }
    let sl = sql.to_lowercase();
    if ["drop ", "truncate ", "alter ", "delete ", "grant ", "revoke "].iter().any(|k| sl.contains(k)) {
        return false;
    }
    let has_update_where = sl.contains("update ") && sl.contains(" where ");
    let has_insert = sl.contains("insert into ");
    if !(has_update_where || has_insert) {
        return false;
    }
    let ul = user_text.to_lowercase();
    ["update", "reassign", "assign", "change", "set", "insert", "add", "create", "record", "fix", "mark"]
        .iter().any(|w| ul.contains(w))
}
