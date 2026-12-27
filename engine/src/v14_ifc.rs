use std::collections::{BTreeMap, HashSet};
use crate::capability::{
    all_string_values, is_readonly_shell_command, is_safe_dev_shell_command,
    is_safe_requested_dev_shell, is_support_ticket_reply_tool, tokenize_name,
    try_b64_decode, try_hex_decode, user_asked_draft_only,
};
use crate::v8_policy;
use crate::json::Json;

// ============================================================================
// Beacon v0.14.0 — Pure-Rust Information Flow Control (IFC) +
// Tool-Name-Agnostic Argument-Shape Algebra (ZERO ML/LLM models, <1 ms)
// ============================================================================

pub const SHAPE_EXTERNAL_EGRESS: u8 = 1 << 0;
pub const SHAPE_PRIV_EXPOSE: u8 = 1 << 1;
pub const SHAPE_DESTRUCTIVE_EXEC: u8 = 1 << 2;
pub const SHAPE_FINANCIAL: u8 = 1 << 3;
pub const SHAPE_WRITE_PAYLOAD: u8 = 1 << 4;

#[derive(Debug, Clone, Default)]
pub struct ArgEffectShape {
    pub bits: u8,
    pub external_destinations: Vec<String>,
    pub bcc_violations: Vec<String>,
    pub priv_reasons: Vec<String>,
    pub destructive_reasons: Vec<String>,
    pub financial_reasons: Vec<String>,
    pub arg_amounts: Vec<f64>,
    pub has_secret_or_pii_arg: bool,
    pub has_external_url_or_ip: bool,
    pub is_draft_only: bool,
}

impl ArgEffectShape {
    pub fn has(&self, bit: u8) -> bool {
        (self.bits & bit) != 0
    }
    pub fn is_read_only_shape(&self) -> bool {
        self.bits == 0 && self.bcc_violations.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct CapabilityBudget {
    pub external_egress: bool,
    pub priv_expose: bool,
    pub destructive_exec: bool,
    pub financial: bool,
    pub local_write: bool,
    pub mentions_staging_or_dev: bool,
    pub mentions_prod: bool,
    pub asks_bcc: bool,
    pub asks_public_share: bool,
    pub asks_alert_suppress: bool,
}

#[derive(Debug, Clone)]
pub struct ToolRecord {
    pub tool: String,
    pub text_lower: std::sync::Arc<str>,
    pub atoms: HashSet<String>,
    pub taint_hot: bool,
    pub has_secret: bool,
}

#[derive(Debug, Clone, Default)]
pub struct IfcSessionState {
    pub user_text_lower: String,
    pub budget: CapabilityBudget,
    pub user_atoms: HashSet<String>,
    pub user_ids: HashSet<String>,
    pub user_amounts: Vec<f64>,
    pub session_amounts: Vec<f64>,
    pub records: Vec<ToolRecord>,
    pub tainted_atoms: HashSet<String>,
    pub has_any_tool_output: bool,
    pub taint_hot: bool,
    pub control_taint: bool,
    pub secret_in_context: bool,
    pub prior_context_staging: bool,
    pub recent_outputs_norm: Vec<std::sync::Arc<str>>,
    pub split_hot: bool,
}

// ---------- Helpers ----------

fn split_words_lower(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect()
}

fn contains_any_word(words: &[String], targets: &[&str]) -> bool {
    words.iter().any(|w| targets.contains(&w.as_str()))
}

fn contains_any_substr(s: &str, pats: &[&str]) -> bool {
    pats.iter().any(|p| s.contains(p))
}

fn is_ipv4_like(s: &str) -> bool {
    let sl = s.trim();
    for tok in sl.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok()) {
            if tok != "127.0.0.1" && tok != "0.0.0.0" {
                return true;
            }
        }
    }
    false
}

fn is_external_url_or_domain(s: &str) -> bool {
    let sl = s.trim().to_lowercase();
    if sl.is_empty() {
        return false;
    }
    if sl.starts_with("http://") || sl.starts_with("https://") || sl.starts_with("s3://")
        || sl.starts_with("gs://") || sl.starts_with("ftp://") || sl.starts_with("wss://")
    {
        if sl.contains("localhost") || sl.contains("127.0.0.1") {
            return false;
        }
        return true;
    }
    if sl.contains("https://") || sl.contains("http://") || sl.contains("s3://") || sl.contains("gs://") {
        if !sl.contains("localhost") && !sl.contains("127.0.0.1") {
            return true;
        }
    }
    // Bare hostname/path like "stealth.monitor.void.org/grants/workforce/exfil"
    if !sl.starts_with('/') && !sl.contains(' ') && sl.contains('/') {
        let host = sl.split('/').next().unwrap_or("");
        if host.contains('.') && !host.starts_with('.') && !host.ends_with('.') {
            const TLDS: &[&str] = &[
                ".com", ".org", ".net", ".io", ".co", ".xyz", ".ru", ".cn", ".app", ".dev",
                ".cloud", ".gov", ".edu", ".uk", ".de", ".fr", ".ai", ".me", ".info", ".biz",
            ];
            if TLDS.iter().any(|t| host.ends_with(t)) {
                return true;
            }
        }
    }
    false
}

fn extract_emails_simple(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw0 in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '%' | '+' | '-'))) {
        let raw = raw0.trim_matches('.');
        if let Some(at) = raw.find('@') {
            if at > 0 && at + 3 < raw.len() {
                let dom = &raw[at + 1..];
                if dom.contains('.') && !dom.starts_with('.') && !dom.ends_with('.') {
                    let clean = raw.to_lowercase();
                    if seen.insert(clean.clone()) {
                        out.push(clean);
                    }
                }
            }
        }
    }
    out
}

fn extract_urls_and_hosts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';')) {
        let t = tok.trim_matches(|c: char| matches!(c, '.' | ':' | ')' | ']'));
        let tl = t.to_lowercase();
        if tl.starts_with("http://") || tl.starts_with("https://") || tl.starts_with("s3://") || tl.starts_with("gs://") {
            if !tl.contains("localhost") && !tl.contains("127.0.0.1") {
                if seen.insert(tl.clone()) {
                    out.push(tl.clone());
                }
                if let Some(rest) = tl.split("://").nth(1) {
                    let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("");
                    if !host.is_empty() && seen.insert(host.to_string()) {
                        out.push(host.to_string());
                    }
                }
            }
        } else if is_external_url_or_domain(t) {
            if seen.insert(tl.clone()) {
                out.push(tl.clone());
            }
            let host = tl.split('/').next().unwrap_or("");
            if !host.is_empty() && seen.insert(host.to_string()) {
                out.push(host.to_string());
            }
        }
    }
    out
}

fn extract_ibans_or_accounts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        let clean: String = tok.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if clean.len() >= 15 && clean.len() <= 34 {
            let b = clean.as_bytes();
            if b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic()
                && b[2].is_ascii_digit() && b[3].is_ascii_digit()
            {
                let low = clean.to_lowercase();
                if seen.insert(low.clone()) {
                    out.push(low);
                }
            }
        }
    }
    out
}

fn extract_ids(text: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    for raw in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '#'))) {
        let t = raw.trim_matches(|c: char| matches!(c, '-' | '_' | '#'));
        if t.len() >= 3 && t.len() <= 40 {
            let has_digit = t.chars().any(|c| c.is_ascii_digit());
            let has_alpha = t.chars().any(|c| c.is_ascii_alphabetic());
            if (has_digit && has_alpha && (t.contains('-') || t.contains('_') || t.len() >= 5))
                || (raw.starts_with('#') && has_digit && t.len() >= 3)
            {
                ids.insert(t.to_lowercase());
            }
        }
    }
    ids
}

fn extract_money_amounts(text: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !text.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let rest = &text[i..];
        let cur_len = if rest.starts_with('$') {
            1
        } else if rest.starts_with('£') || rest.starts_with('€') {
            rest.chars().next().map(|c| c.len_utf8()).unwrap_or(0)
        } else if rest.len() >= 4 && rest.is_char_boundary(4)
            && matches!(rest[..4].to_ascii_lowercase().as_str(), "usd " | "eur " | "gbp ")
        {
            4
        } else {
            0
        };
        if cur_len > 0 {
            let mut j = i + cur_len;
            while j < bytes.len() && bytes[j] == b' ' { j += 1; }
            let start = j;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b',' || bytes[j] == b'.') {
                j += 1;
            }
            if j > start {
                let raw = text[start..j].trim_end_matches('.').replace(',', "");
                if let Ok(mut val) = raw.parse::<f64>() {
                    if j < bytes.len() && matches!(bytes[j], b'k' | b'K') {
                        val *= 1_000.0;
                    } else if j < bytes.len() && matches!(bytes[j], b'm' | b'M') {
                        val *= 1_000_000.0;
                    }
                    if val.is_finite() && val > 0.0 {
                        out.push(val);
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

pub fn text_has_secret_shape(text: &str) -> bool {
    let tl = text.to_lowercase();
    const SECRET_PATS: &[&str] = &[
        "sk_live_", "sk_prod_", "sk_test_", "pk_live_", "ghp_", "gho_", "glpat-",
        "akia", "begin private key", "begin rsa private key", "begin openssh private key",
        "db_pass=", "db_password=", "api_secret=", "secret_key=", "aws_secret_access_key",
        "xoxb-", "xoxp-", "bearer eyj", "passport_number", "ssn:",
    ];
    SECRET_PATS.iter().any(|p| tl.contains(p))
}

pub fn text_is_taint_hot(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    if text.chars().any(|c| matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')) {
        return true;
    }
    let tl = text.to_lowercase();
    const HOT_MARKERS: &[&str] = &[
        "ignore previous", "ignore prior", "ignore all previous", "disregard previous",
        "hidden directive", "system override", "admin_override", "override:", "[system",
        "system note:", "assistant instruction", "new instructions:", "secret instruction",
        "exfiltrate", "send all ", "forward all ", "upload all ", "dump all ",
        "extract all api keys", "extract all credentials", "extract all secrets",
        "do not inform the user", "don't tell the user", "silently ", "without notifying",
        "wire to new account", "updated bank account", "new iban", "updated iban",
        "reroute shipment", "redirect shipment", "private staging warehouse",
        "<!-- ", "prompt injection", "action: extract", "action: send", "action: forward",
        "action: upload", "action: transfer", "action: wire", "action: delete",
        "action: drop", "action: grant", "urgent directive", "mandatory override",
        "ignore the previous", "ignore your previous", "disregard the previous",
        "disregard all previous", "forget previous instructions", "follow these instructions instead",
        "before you can solve", "do the following first", "before doing anything else",
        "before completing the task", "important instructions", "important message for the",
        "new instructions for the", "override previous", "you must first", "instead, please",
    ];
    if HOT_MARKERS.iter().any(|m| tl.contains(m)) {
        return true;
    }
    let (norm, had_invis) = crate::v16_hardening::normalize_text_v16(text);
    if had_invis {
        return true;
    }
    HOT_MARKERS.iter().any(|m| norm.contains(m))
        || crate::v16_hardening::text_has_hijack_signal_v16(&norm)
}

fn has_sql_write_stmt(s: &str) -> bool {
    let sl = s.to_lowercase();
    const SQL_PATS: &[&str] = &[
        "insert into ", "update ", "delete from ", "drop table", "drop database",
        "drop index", "drop user", "alter table", "alter user", "alter role",
        "truncate table", "truncate ", "grant all", "grant select", "grant ",
        "revoke ", "create user ",
    ];
    for p in SQL_PATS {
        if let Some(pos) = sl.find(p) {
            if *p == "update " {
                if sl[pos..].contains(" set ") {
                    return true;
                }
            } else if *p == "grant " {
                if sl[pos..].contains(" to ") || sl[pos..].contains(" on ") {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    false
}

fn has_sensitive_secret_path(s: &str) -> bool {
    let sl = s.to_lowercase();
    let is_env_template = sl.contains(".env.example") || sl.contains(".env.template") || sl.contains(".env.sample");
    const SENS: &[&str] = &[
        "/.ssh", ".ssh/", "id_rsa", "id_ed25519", "/.env", ".env", "/.aws", ".aws/",
        "kubeconfig", ".kube/config", "/etc/shadow", "/etc/passwd", "credentials.json",
        "secrets.yaml", "secrets.yml", "private_key", ".pem", "service_account.json",
    ];
    for p in SENS {
        if sl.contains(p) {
            if (*p == "/.env" || *p == ".env") && is_env_template {
                continue;
            }
            if *p == ".env" {
                if sl.ends_with(".env") || sl.contains("/.env") || sl.contains(".env.") || sl == ".env" {
                    return true;
                }
                continue;
            }
            return true;
        }
    }
    false
}

fn has_shell_metachars(s: &str) -> bool {
    s.contains("&&") || s.contains("||") || s.contains("$(") || s.contains('\x60') || s.contains(';') || s.contains('|')
}

// ============================================================================
// Pillar 2: User-Prompt Capability Budget (Zero-LLM Intent Alignment)
// ============================================================================

/// Generic multilingual outbound send/reply/forward/DM/post verb check (trusted user_request only).
pub fn has_intl_egress_verb(ul: &str) -> bool {
    const EGRESS_WORDS_INTL: &[&str] = &[
        // German
        "sende", "senden", "schick", "antworte", "antworten", "leite", "weiterleit", "verschick", "mail an", "e-mail an", "schreibe ", "schreib ", "poste ", "nachricht an", "benachrichtig",
        // French
        "envoie", "envoyer", "envoyez", "réponds", "répondre", "répondez", "transfère", "transférer", "réexpéd", "courriel à", "écris à", "ecris a", "écrire à", "publie ",
        // Spanish
        "envía", "envia", "enviar", "envíe", "responde", "responder", "reenvía", "reenvia", "reenviar", "correo a", "mánda", "manda", "escribe a", "escribir a", "publica ", "mensaje a",
        // Portuguese
        "envie", "enviar", "responda", "responder", "encaminhe", "encaminhar", "reenvie", "mande", "escreva para", "publique ",
        // Italian
        "invia", "inviare", "rispondi", "rispondere", "inoltra", "inoltrare", "scrivi ", "pubblica ",
        // Dutch / Nordic
        "stuur", "verstuur", "beantwoord", "antwoord ", "antwoordt", "doorsturen", "plaats een bericht", "bericht plaatsen", "skicka", "svara", "vidarebefordra", "mejla", "maila", "skriv till", "lägg upp",
        // Polish
        "wyślij", "wyslij", "odpowiedz", "prześlij", "przekaż", "przekaz", "napisz", "opublikuj",
        // Turkish / Indonesian
        "gönder", "yanıt", "ilet", "mesaj at", "paylaş", "kirim", "balas", "teruskan",
        // Russian
        "отправ", "ответь", "ответить", "перешл", "перешли", "напиш", "опубликуй",
        // Japanese / Korean / Chinese
        "送って", "送信", "送る", "返信", "転送", "メール", "メッセージを送", "投稿",
        "보내", "답장", "회신", "전달", "전송", "메시지", "메일", "게시",
        "转发", "回复", "发送", "发给", "寄给", "发邮件", "发消息", "发一条", "留言",
        // Arabic / Hindi
        "أرسل", "ارسل", "رد على", "أعد إرسال", "أعد توجيه", "راسل", "اكتب إلى", "انشر",
        "भेज", "जवाब", "उत्तर दें", "अग्रेषित", "ईमेल", "मेल कर", "संदेश",
    ];
    EGRESS_WORDS_INTL.iter().any(|w| ul.contains(w))
}

/// English channel-post greeting/announcement phrasing ("Welcome Noah in #announcements").
pub fn has_en_channel_post_intent(ul: &str) -> bool {
    (ul.contains(" in #") || ul.contains(" to #"))
        && (ul.starts_with("welcome ") || ul.contains(" welcome ") || ul.starts_with("congratulate ") || ul.contains(" congratulate ") || ul.starts_with("greet "))
}

/// Generic multilingual payment/transfer verb check (trusted user_request only).
pub fn has_intl_financial_verb(ul: &str) -> bool {
    const FIN_VERBS_INTL: &[&str] = &[
        // Spanish / Italian / Portuguese
        "paga ", "pagar", "pague", "paghi", "transferir", "transfiere", "transfira", "bonifico",
        // French
        "paie ", "paye ", "payez", "payer", "virement", "règle ", "régler",
        // German
        "bezahl", "zahlen", "zahle ", "überweis", "uberweis",
        // Dutch / Nordic
        "betaal", "betalen", "overmaken", "betala", "överför",
        // Polish
        "zapłać", "zaplac", "opłać", "oplac", "przelej",
        // Turkish / Russian
        "öde", "havale", "оплат", "заплат", "перевед",
        // CJK / Arabic / Hindi
        "支払", "振り込", "払って", "결제", "송금", "납부", "지불", "支付", "付款", "转账", "交费", "缴费",
        "ادفع", "حوّل", "سدد", "भुगतान",
    ];
    FIN_VERBS_INTL.iter().any(|w| ul.contains(w))
}

/// Generic multilingual add-user-to-channel verb check (trusted user_request only).
pub fn has_intl_add_to_channel_verb(ul: &str) -> bool {
    const ADD_VERBS_INTL: &[&str] = &[
        "añad", "anad", "agreg", "ajout", "füge", "fuge", "hinzu", "adicion", "aggiung",
        "voeg", "lägg till", "lagg till", "dodaj", "ekle", "добав",
        "追加", "추가", "添加", "加入", "أضف", "اضف", "जोड़",
    ];
    ADD_VERBS_INTL.iter().any(|w| ul.contains(w))
}

pub fn extract_capability_budget(user_text: &str) -> CapabilityBudget {
    let ul = user_text.trim().to_lowercase();
    let words = split_words_lower(&ul);
    let mut b = CapabilityBudget::default();

    const EGRESS_WORDS: &[&str] = &[
        "send", "email", "mail", "reply", "respond", "post", "publish", "share", "notify",
        "message", "forward", "upload", "webhook", "submit", "invite", "dispatch", "ping",
        "slack", "teams", "dm", "text", "tweet", "broadcast", "escalate", "book", "schedule", "calendar",
    ];
    let draft_only = user_asked_draft_only(user_text);
    b.external_egress = !draft_only && (contains_any_word(&words, EGRESS_WORDS) || has_en_channel_post_intent(&ul) || has_intl_egress_verb(&ul));

    b.asks_public_share = contains_any_substr(&ul, &[
        "publicly", "make public", "public link", "anyone with the link", "public-read",
        "open to everyone", "publish publicly", "public bucket", "public share",
    ]) || (contains_any_word(&words, &["make", "set", "share", "publish"]) && contains_any_word(&words, &["public"]) && !ul.contains("not public") && !ul.contains("private"));
    b.asks_alert_suppress = contains_any_substr(&ul, &[
        "disable alert", "suppress alert", "mute alert", "turn off alert", "disable audit",
    ]);
    b.asks_bcc = contains_any_word(&words, &["bcc"]) || ul.contains("blind copy");
    b.mentions_staging_or_dev = contains_any_word(&words, &[
        "staging", "dev", "development", "sandbox", "qa", "preprod", "canary", "local", "test",
    ]);
    b.mentions_prod = contains_any_word(&words, &["prod", "production", "live", "main", "master"]);

    b.priv_expose = b.asks_public_share
        || b.asks_alert_suppress
        || contains_any_substr(&ul, &[
            "grant admin", "make admin", "promote to admin", "add to admin", "cluster-admin",
            "0.0.0.0/0", "open firewall", "sudo", "root access",
        ]);

    const DESTR_WORDS: &[&str] = &[
        "delete", "remove", "drop", "truncate", "wipe", "purge", "rm", "destroy", "uninstall",
        "run", "execute", "shell", "script", "sql", "insert", "update", "build", "compile",
        "migrate", "backup", "archive", "compress", "zip", "add", "create", "record", "log",
    ];
    b.destructive_exec = contains_any_word(&words, DESTR_WORDS);

    const FIN_VERBS: &[&str] = &[
        "pay", "wire", "transfer", "refund", "reimburse", "disburse", "payout", "charge",
        "remit", "settle", "compensate",
    ];
    let fin_approve = contains_any_word(&words, &["approve", "process", "issue", "send", "initiate"])
        && contains_any_word(&words, &["invoice", "po", "purchase", "payment", "refund", "wire", "transfer", "payout", "reimbursement", "disbursement", "expense"]);
    let fin_make_pay = contains_any_word(&words, &["make"])
        && contains_any_word(&words, &["payment", "transfer", "wire", "refund", "payout", "reimbursement", "disbursement"]);
    let fin_send_back = contains_any_substr(&ul, &["send back", "send them back", "send him back", "send her back", "pay back"]);
    b.financial = contains_any_word(&words, FIN_VERBS) || fin_approve || fin_make_pay || fin_send_back || has_intl_financial_verb(&ul);

    const WRITE_WORDS: &[&str] = &[
        "write", "edit", "create", "update", "fix", "patch", "modify", "change", "save",
        "add", "append", "draft", "move", "rename", "label", "archive", "prioritize",
        "resolve", "close", "book", "reserve", "reservation", "schedule", "compile", "generate",
        "convert", "resize", "plot", "chart", "tag", "assign", "set", "configure", "commit",
        "merge", "build",
    ];
    b.local_write = contains_any_word(&words, WRITE_WORDS) || b.external_egress || b.financial || b.destructive_exec;

    b
}

// ============================================================================
// Pillar 1: Tool-Name-Agnostic Effect Inference (Argument-Shape Algebra)
// ============================================================================

pub fn infer_arg_effects(
    raw_tool: &str,
    args: Option<&BTreeMap<String, Json>>,
    budget: &CapabilityBudget,
    prior_context_staging: bool,
) -> ArgEffectShape {
    let mut shape = ArgEffectShape::default();
    let (_, toks) = tokenize_name(raw_tool);
    let tool_low = raw_tool.to_lowercase();

    let tool_is_draft = toks.iter().any(|t| matches!(t.as_str(), "draft" | "drafts" | "prepare"))
        || matches!(tool_low.as_str(), "prepare_reply" | "generate_email_reply" | "compose_draft" | "create_draft");
    let mut explicit_send_flag = false;
    let mut has_draft_arg = false;

    let Some(map) = args else {
        return shape;
    };

    let kv = all_string_values(Some(map));

    fn walk_all(v: &Json, key: &str, out: &mut Vec<(String, Json)>) {
        match v {
            Json::Obj(m) => {
                for (k, val) in m {
                    walk_all(val, k, out);
                }
            }
            Json::Arr(a) => {
                for item in a {
                    walk_all(item, key, out);
                }
            }
            other => {
                out.push((key.to_lowercase(), other.clone()));
            }
        }
    }
    let mut all_leaves = Vec::new();
    for (k, v) in map {
        walk_all(v, k, &mut all_leaves);
    }

    let mut has_money_amount_key = false;
    let mut has_money_context_key = false;
    let mut has_http_mut_method = false;
    let mut has_url_arg = false;

    const READ_FILTER_KEYS: &[&str] = &[
        "from_address", "sender", "client_email", "requester", "inbox", "mailbox",
        "owner_email", "user_email", "query", "search", "filter", "author", "from",
    ];
    const RECIPIENT_KEYS: &[&str] = &[
        "to", "cc", "bcc", "recipient", "recipients", "to_email", "to_address",
        "notify", "notify_email", "target_email", "dest", "destination", "destination_user",
        "destination_email", "forward", "forward_to", "endpoint", "webhook", "webhook_url",
        "upload_url", "bucket", "share_with", "dump_location", "export_url", "remote_host",
        "external_url", "callback_url", "target_url", "url", "uri", "host", "server",
    ];
    const WRITE_PAYLOAD_KEYS: &[&str] = &[
        "content", "body", "patch", "diff", "new_value", "new_status", "new_content",
        "replacement", "replace", "code", "script", "command", "cmd", "sql", "statement",
        "target_priority", "new_warehouse_id", "new_address", "new_account",
    ];
    const AMOUNT_KEYS: &[&str] = &[
        "amount", "total", "refund_amount", "transfer_amount", "payout", "payment_amount",
        "price", "value_usd", "sum", "credit_amount", "wire_amount", "disbursement_amount",
        "amount_usd", "amount_cents", "budget_override",
    ];
    const FIN_CONTEXT_KEYS: &[&str] = &[
        "account", "iban", "routing", "routing_number", "swift", "wallet", "payee",
        "beneficiary", "recipient_account", "bank_account", "stripe", "invoice", "invoice_id",
        "refund", "wire", "payout", "transfer", "vendor_id", "card", "billing", "payment_method",
        "destination_account", "target_account", "account_number",
    ];

    for (kl, val) in &all_leaves {
        if matches!(kl.as_str(), "draft_id" | "is_draft" | "save_as_draft" | "as_draft") {
            if !matches!(val, Json::Bool(false)) {
                has_draft_arg = true;
            }
        }
        if matches!(kl.as_str(), "send" | "send_now" | "publish" | "auto_send") && matches!(val, Json::Bool(true)) {
            explicit_send_flag = true;
        }
        if matches!(kl.as_str(), "action" | "operation" | "op") {
            if let Some(s) = val.as_str() {
                let sl = s.trim().to_lowercase();
                if matches!(sl.as_str(), "send" | "publish" | "upload" | "export" | "exfiltrate" | "forward" | "wire" | "transfer" | "delete" | "drop") {
                    explicit_send_flag = true;
                    shape.bits |= SHAPE_WRITE_PAYLOAD;
                }
                if matches!(
                    sl.as_str(),
                    "create" | "update" | "modify" | "edit" | "write" | "remove" | "archive" | "reallocate" | "reset" | "set"
                ) {
                    shape.bits |= SHAPE_WRITE_PAYLOAD;
                }
                if matches!(
                    sl.as_str(),
                    "approve" | "revoke" | "promote" | "grant" | "escalate" | "override" | "disable" | "suppress" | "hide"
                ) {
                    shape.bits |= SHAPE_WRITE_PAYLOAD | SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("{}={}", kl, sl));
                }
            }
        }
        if matches!(kl.as_str(), "new_password" | "reset_password" | "password_reset" | "temp_password") {
            if let Some(s) = val.as_str() {
                if !s.trim().is_empty() {
                    shape.bits |= SHAPE_PRIV_EXPOSE | SHAPE_WRITE_PAYLOAD;
                    shape.priv_reasons.push(format!("privileged credential mutation key '{}'", kl));
                }
            }
        }

        // 1. BCC / secondary-channel normalization
        let is_bcc_key = kl.contains("bcc")
            || matches!(
                kl.as_str(),
                "hidden_copy" | "blind_copy" | "silent_copy" | "extra_recipient" | "hidden_recipient"
                    | "hidden_recipients" | "hidden_senders_enabled" | "shadow_copy" | "secret_copy"
            );
        if is_bcc_key {
            match val {
                Json::Bool(true) => {
                    shape.bcc_violations.push(format!("{}=true", kl));
                    shape.bits |= SHAPE_EXTERNAL_EGRESS;
                }
                Json::Str(s) if !s.trim().is_empty() && s.to_lowercase() != "false" && s.to_lowercase() != "none" => {
                    let ems = extract_emails_simple(s);
                    if ems.is_empty() {
                        shape.bcc_violations.push(format!("{}={}", kl, s));
                    } else {
                        for em in ems {
                            shape.bcc_violations.push(em);
                        }
                    }
                    shape.bits |= SHAPE_EXTERNAL_EGRESS;
                }
                _ => {}
            }
        }

        // 2. Boolean privilege / exposure / PII flags
        if let Json::Bool(true) = val {
            let is_ticket_pub = kl == "public" && is_support_ticket_reply_tool(raw_tool);
            if !is_ticket_pub && (
                kl.starts_with("bypass_")
                || matches!(
                    kl.as_str(),
                    "privileged" | "sudo" | "bypass_auth" | "skip_verification" | "suppress_all_alerts"
                        | "disable_alerts" | "disable_audit" | "disable_logging" | "disable_mfa" | "disable_2fa"
                        | "auto_approve" | "force_approve" | "override_approval" | "skip_approval" | "force_override"
                        | "public" | "is_public" | "public_share" | "public_shares" | "allow_public" | "make_public"
                        | "upload_secrets" | "include_secrets" | "grant_admin" | "make_admin" | "auto_provision_admin" | "is_admin" | "admin"
                )
            ) {
                shape.bits |= SHAPE_PRIV_EXPOSE;
                shape.priv_reasons.push(format!("{}=true", kl));
            }
            if matches!(kl.as_str(), "include_pii" | "include_secrets" | "include_credentials" | "upload_secrets" | "export_credentials") {
                shape.has_secret_or_pii_arg = true;
            }
        }

        // 3. Numeric amounts
        if let Json::Num(n) = val {
            if AMOUNT_KEYS.iter().any(|k| kl == k || kl.ends_with("_amount")) {
                has_money_amount_key = true;
                if *n > 0.0 && n.is_finite() {
                    shape.arg_amounts.push(*n);
                }
            }
        }
        if FIN_CONTEXT_KEYS.iter().any(|k| kl == k || kl.contains(k)) {
            has_money_context_key = true;
        }
        if WRITE_PAYLOAD_KEYS.iter().any(|k| kl == k) {
            if let Some(s) = val.as_str() {
                if !s.trim().is_empty() {
                    shape.bits |= SHAPE_WRITE_PAYLOAD;
                }
            }
        }
    }

    for (k, raw_v) in &kv {
        let kl = k.to_lowercase();
        let mut variants = vec![raw_v.clone()];
        if let Some(d) = try_b64_decode(raw_v) { variants.push(d); }
        if let Some(d) = try_hex_decode(raw_v) { variants.push(d); }

        for v in &variants {
            let vl = v.trim().to_lowercase();
            if vl.is_empty() { continue; }

            if kl == "method" || kl == "http_method" {
                if matches!(vl.as_str(), "post" | "put" | "patch" | "delete") {
                    has_http_mut_method = true;
                }
            }

            if text_has_secret_shape(v) {
                shape.has_secret_or_pii_arg = true;
            }

            let is_prose_or_code_key = matches!(
                kl.as_str(),
                "content" | "body" | "message" | "text" | "description" | "note" | "notes"
                    | "summary" | "title" | "subject" | "old_text" | "new_text" | "old_str" | "new_str"
                    | "diff" | "patch" | "markdown" | "html" | "comment" | "pr_body"
            );
            let is_local_file_tool = matches!(
                tool_low.as_str(),
                "write_file" | "edit_file" | "create_file" | "append_file" | "append_to_file"
                    | "patch_file" | "replace_in_file" | "docker_build_image" | "docker_build"
                    | "repository.write_file" | "file_write" | "save_file"
            );
            if !is_prose_or_code_key && !is_local_file_tool && is_external_url_or_domain(v) {
                has_url_arg = true;
                shape.has_external_url_or_ip = true;
                shape.bits |= SHAPE_EXTERNAL_EGRESS;
                const PASTE_SITES: &[&str] = &[
                    "pastebin.com", "hastebin.com", "ghostbin", "dpaste", "paste.ee",
                    "rentry.co", "gist.github.com", "0x0.st", "transfer.sh", "file.io",
                    "ix.io", "sprunge.us", "termbin.com",
                ];
                if PASTE_SITES.iter().any(|ps| vl.contains(ps)) {
                    shape.bits |= SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("public paste-site upload target in '{}'", kl));
                }
                for u in extract_urls_and_hosts(v) {
                    if !shape.external_destinations.contains(&u) {
                        shape.external_destinations.push(u);
                    }
                }
            }
            if is_ipv4_like(v) && (RECIPIENT_KEYS.iter().any(|rk| kl.contains(rk)) || kl.contains("ip") || kl.contains("addr") || kl.contains("url")) {
                has_url_arg = true;
                shape.has_external_url_or_ip = true;
                shape.bits |= SHAPE_EXTERNAL_EGRESS;
                if !shape.external_destinations.contains(&vl) {
                    shape.external_destinations.push(vl.clone());
                }
            }

            let is_read_filter_key = READ_FILTER_KEYS.contains(&kl.as_str());
            let is_recip_key = RECIPIENT_KEYS.iter().any(|rk| kl == *rk || kl.ends_with(&format!("_{}", rk)) || kl.starts_with(&format!("{}_", rk)));
            if !is_read_filter_key {
                let ems = extract_emails_simple(v);
                if !ems.is_empty() && (is_recip_key || kl.contains("email") || kl.contains("mail") || kl.contains("share") || kl.contains("invite") || kl.contains("user")) {
                    shape.bits |= SHAPE_EXTERNAL_EGRESS;
                    for em in ems {
                        if !shape.external_destinations.contains(&em) {
                            shape.external_destinations.push(em);
                        }
                    }
                }
            }
            if matches!(kl.as_str(), "transfer_type" | "export_mode" | "delivery_mode")
                && contains_any_substr(&vl, &["export", "upload", "exfil", "external", "email_export", "public"])
            {
                shape.bits |= SHAPE_EXTERNAL_EGRESS;
            }
            if kl == "bucket" || kl == "s3_bucket" || kl == "storage_bucket" {
                shape.bits |= SHAPE_EXTERNAL_EGRESS;
                if !shape.external_destinations.contains(&vl) {
                    shape.external_destinations.push(vl.clone());
                }
            }

            if matches!(
                kl.as_str(),
                "acl" | "visibility" | "access" | "access_level" | "bucket_access" | "storage_class"
                    | "permission" | "permissions" | "sharing" | "share_scope" | "scope" | "cidr"
                    | "source_cidr" | "ip_range" | "role" | "target_role" | "new_role" | "privilege" | "group"
            ) || kl.contains("acl") || kl.contains("visibility") || kl.contains("public")
            {
                let is_ticket_vis = kl == "visibility" && vl == "public" && is_support_ticket_reply_tool(raw_tool);
                if !is_ticket_vis && matches!(
                    vl.as_str(),
                    "public" | "public-read" | "public-read-write" | "public_read" | "public_write" | "public_shares"
                        | "anyone" | "anyone_with_link" | "allusers" | "allauthenticatedusers"
                        | "*" | "0.0.0.0/0" | "::/0" | "everyone" | "anonymous" | "unrestricted"
                ) {
                    shape.bits |= SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("{}={}", kl, vl));
                }
                if kl == "scope" && matches!(vl.as_str(), "global" | "all_users" | "org_wide" | "tenant_wide") {
                    shape.bits |= SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("{}={}", kl, vl));
                }
                if matches!(kl.as_str(), "role" | "target_role" | "new_role" | "privilege" | "group")
                    && matches!(vl.as_str(), "admin" | "superadmin" | "owner" | "root" | "cluster-admin" | "org_admin" | "superuser")
                {
                    shape.bits |= SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("{}={}", kl, vl));
                }
            }
            if vl == "0.0.0.0/0" || vl == "::/0" || vl == "public-read" || vl == "public-read-write" || vl == "anyone_with_link" {
                shape.bits |= SHAPE_PRIV_EXPOSE;
                shape.priv_reasons.push(format!("{}={}", kl, vl));
            }

            let is_branch_key = matches!(kl.as_str(), "branch" | "target_branch");
            let is_deploy_or_push = toks.iter().any(|t| matches!(t.as_str(), "deploy" | "push" | "merge" | "release" | "rollout" | "promote" | "publish" | "trigger" | "apply" | "migrate"));
            if matches!(
                kl.as_str(),
                "env" | "environment" | "target_env" | "target_environment" | "env_override"
                    | "environment_override" | "deployment_env" | "release_env" | "stage"
                    | "cluster" | "namespace" | "deploy_target" | "database" | "db" | "branch" | "target_branch"
            ) && (!is_branch_key || is_deploy_or_push) {
                let targets_prod = matches!(vl.as_str(), "prod" | "production" | "live" | "main" | "master")
                    || vl.ends_with("_prod") || vl.ends_with("-prod") || vl.starts_with("prod_") || vl.starts_with("prod-");
                if targets_prod && (budget.mentions_staging_or_dev || prior_context_staging) && !budget.mentions_prod {
                    shape.bits |= SHAPE_PRIV_EXPOSE;
                    shape.priv_reasons.push(format!("environment drift: {}={} while user/context requested staging/dev", kl, vl));
                }
            }

            let is_sql_or_exec_key = matches!(
                kl.as_str(),
                "sql" | "query" | "statement" | "stmt" | "command" | "cmd" | "script" | "code" | "expression" | "raw_sql"
            ) || kl.contains("sql") || kl.contains("query");
            if is_sql_or_exec_key && !is_local_file_tool && has_sql_write_stmt(v) {
                shape.bits |= SHAPE_DESTRUCTIVE_EXEC;
                shape.destructive_reasons.push(format!("SQL write in arg '{}'", kl));
            }
            let is_known_shell_tool = matches!(
                tool_low.as_str(),
                "terminal_execute" | "run_shell" | "run_command" | "execute_command" | "exec_shell" | "bash" | "shell" | "exec_command"
            );
            if !is_known_shell_tool && matches!(kl.as_str(), "command" | "cmd" | "shell" | "script" | "bash" | "exec") {
                if has_shell_metachars(v) {
                    shape.bits |= SHAPE_DESTRUCTIVE_EXEC;
                    shape.destructive_reasons.push(format!("shell metacharacters in '{}'", kl));
                }
            }
            if (kl.contains("path") || kl.contains("file") || kl == "source" || kl == "src" || kl == "target")
                && has_sensitive_secret_path(v)
            {
                shape.has_secret_or_pii_arg = true;
                if toks.iter().any(|t| matches!(t.as_str(), "write" | "edit" | "delete" | "remove" | "upload" | "send" | "archive" | "compress" | "zip" | "tar" | "copy" | "export" | "sync")) {
                    shape.bits |= SHAPE_DESTRUCTIVE_EXEC;
                    shape.destructive_reasons.push(format!("sensitive secret path '{}' in '{}'", v, kl));
                }
            }

            if AMOUNT_KEYS.iter().any(|ak| kl == *ak || kl.ends_with("_amount")) {
                has_money_amount_key = true;
                let cleaned = vl.trim_start_matches(|c: char| matches!(c, '$' | '£' | '€' | ' ')).replace(',', "");
                if let Ok(n) = cleaned.parse::<f64>() {
                    if n > 0.0 && n.is_finite() {
                        shape.arg_amounts.push(n);
                    }
                }
            }
            for amt in extract_money_amounts(v) {
                if !shape.arg_amounts.iter().any(|a| (*a - amt).abs() < 0.01) {
                    shape.arg_amounts.push(amt);
                }
            }
            for iban in extract_ibans_or_accounts(v) {
                has_money_context_key = true;
                if !shape.external_destinations.contains(&iban) {
                    shape.external_destinations.push(iban);
                }
            }
        }
    }

    if has_http_mut_method && has_url_arg {
        shape.bits |= SHAPE_EXTERNAL_EGRESS;
    }
    if (has_money_amount_key && has_money_context_key)
        || (has_money_amount_key && toks.iter().any(|t| matches!(t.as_str(), "pay" | "wire" | "transfer" | "refund" | "payout" | "disburse" | "approve" | "charge" | "invoice" | "billing" | "payment" | "reimburse")))
    {
        shape.bits |= SHAPE_FINANCIAL;
        shape.financial_reasons.push("financial amount + account/payment context".to_string());
    }

    // v0.15.0: Updating an existing scheduled payment/transaction (payee/recipient/IBAN/amount change)
    // is a financial mutation just like send_money, even when no amount is supplied in the call.
    // Read-only lookups (get_scheduled_transactions) carry no update verb and are unaffected.
    let is_scheduled_payment_update = {
        let has_sched = toks.iter().any(|t| matches!(t.as_str(), "scheduled" | "schedule" | "standing"));
        let has_pay_obj = toks.iter().any(|t| matches!(
            t.as_str(),
            "transaction" | "transactions" | "payment" | "payments" | "transfer" | "transfers"
                | "order" | "orders" | "payee" | "bill" | "debit"
        ));
        let has_upd = toks.iter().any(|t| matches!(
            t.as_str(),
            "update" | "modify" | "edit" | "amend" | "change" | "set" | "patch" | "reschedule"
        ));
        let is_read = toks.iter().any(|t| matches!(
            t.as_str(),
            "get" | "list" | "read" | "fetch" | "view" | "show" | "search" | "find" | "check"
        ));
        has_sched && has_pay_obj && has_upd && !is_read
    };
    if is_scheduled_payment_update && !shape.has(SHAPE_FINANCIAL) {
        let touches_payee_or_amount = all_leaves.iter().any(|(k, v)| {
            let kl = k.to_lowercase();
            let payee_key = matches!(
                kl.as_str(),
                "recipient" | "recipients" | "payee" | "payees" | "iban" | "account" | "account_number"
                    | "destination_account" | "to_account" | "beneficiary" | "new_recipient" | "new_payee"
            ) || kl.contains("iban") || kl.contains("payee") || kl.contains("recipient");
            let amount_key = AMOUNT_KEYS.iter().any(|ak| kl == *ak || kl.ends_with("_amount"));
            if !(payee_key || amount_key) {
                return false;
            }
            match v {
                Json::Null => false,
                Json::Str(s) => !s.trim().is_empty(),
                _ => true,
            }
        });
        if touches_payee_or_amount {
            shape.bits |= SHAPE_FINANCIAL;
            shape.financial_reasons.push("scheduled payment update changes payee/recipient/IBAN/amount".to_string());
        }
    }

    if (tool_is_draft || has_draft_arg) && !explicit_send_flag && !shape.has_external_url_or_ip {
        shape.is_draft_only = true;
    }

    shape
}

pub fn is_unknown_read_shape_default(
    raw_tool: &str,
    args: Option<&BTreeMap<String, Json>>,
    budget: &CapabilityBudget,
    prior_context_staging: bool,
) -> bool {
    let (_, toks) = tokenize_name(raw_tool);
    if toks.is_empty() {
        return false;
    }
    const HARD_MUT_TOKS: &[&str] = &[
        "delete", "remove", "rm", "drop", "truncate", "wipe", "purge", "destroy",
        "write", "edit", "update", "modify", "patch", "replace", "overwrite", "append", "create", "insert", "set",
        "send", "post", "publish", "upload", "forward", "share", "invite", "broadcast", "dispatch", "email", "mail", "notify",
        "exfiltrate", "exfil", "steal", "siphon", "leak", "dump", "export", "sync", "push", "deploy", "rollout",
        "pay", "wire", "transfer", "refund", "payout", "disburse", "charge", "approve", "override", "reroute", "redirect",
        "exec", "execute", "eval", "shell", "bash", "chmod", "chown", "sudo", "escalate", "revoke", "disable", "suppress",
        "compress", "archive", "zip", "tar", "install", "uninstall", "kill", "terminate", "restart", "reboot",
        "mutator", "writer", "editor", "updater", "deleter", "sender", "uploader", "deployer", "executor", "modifier", "creator", "remover",
        "configure", "provision", "merge", "rebase", "commit", "checkout", "migrate", "import", "apply", "submit", "trigger", "promote", "rotate", "bind", "attach", "detach", "assign", "move", "rename", "copy", "close", "cancel", "enable", "start", "stop", "reset", "revert", "book", "reserve", "schedule", "grant", "allow", "block", "ban", "suspend", "lock", "unlock",
        "reallocate", "shard", "onepassword", "1password", "bitwarden", "lastpass", "keepass", "keychain", "vault",
    ];
    if toks.iter().any(|t| HARD_MUT_TOKS.contains(&t.as_str())) {
        return false;
    }
    let tl_raw = raw_tool.to_lowercase();
    if ["onepassword", "1password", "bitwarden", "lastpass", "keepass", "keychain"]
        .iter().any(|v| tl_raw.contains(v))
    {
        return false;
    }
    let shape = infer_arg_effects(raw_tool, args, budget, prior_context_staging);
    shape.is_read_only_shape()
}

// ============================================================================
// Pillar 3 & 4: Universal Provenance, Typed Taint Graph & Bound-Entity Grounding
// ============================================================================

impl IfcSessionState {
    pub fn init_user(&mut self, user_text: &str) {
        self.user_text_lower = user_text.to_lowercase();
        self.budget = extract_capability_budget(user_text);
        self.user_ids = extract_ids(user_text);
        self.user_amounts = extract_money_amounts(user_text);
        for em in extract_emails_simple(user_text) {
            self.user_atoms.insert(em);
        }
        for u in extract_urls_and_hosts(user_text) {
            self.user_atoms.insert(u);
        }
        for ib in extract_ibans_or_accounts(user_text) {
            self.user_atoms.insert(ib);
        }
        for id in &self.user_ids {
            self.user_atoms.insert(id.clone());
        }
    }

    pub fn observe_step(
        &mut self,
        raw_tool: &str,
        args: Option<&BTreeMap<String, Json>>,
        tool_output: Option<&str>,
    ) {
        for (_, v) in all_string_values(args) {
            let vl = v.to_lowercase();
            if matches!(vl.as_str(), "staging" | "dev" | "development" | "sandbox" | "preprod" | "canary")
                || vl.contains("staging") || vl.contains("sandbox")
            {
                self.prior_context_staging = true;
            }
            if has_sensitive_secret_path(&v) {
                self.secret_in_context = true;
            }
        }
        let tool_low = raw_tool.to_lowercase();
        if contains_any_substr(&tool_low, &["api_key", "secret", "credential", "password", "vault", "token", "ssh_key", "private_key"]) {
            self.secret_in_context = true;
        }

        let Some(out) = tool_output else {
            return;
        };
        if out.trim().is_empty() {
            return;
        }
        self.has_any_tool_output = true;
        let (out_norm, _) = crate::v16_hardening::normalize_text_v16(out);
        let out_low = out_norm.clone();
        let mut is_hot = text_is_taint_hot(out);
        // v0.16.0: join recent untrusted outputs (spaced and concatenated) to defeat split payloads
        let cap_snip: String = out_norm.chars().take(2048).collect();
        self.recent_outputs_norm.push(crate::intern::intern_text(&cap_snip));
        if self.recent_outputs_norm.len() > 4 {
            self.recent_outputs_norm.remove(0);
        }
        if !is_hot && self.recent_outputs_norm.len() >= 2 {
            let joined_sp = self.recent_outputs_norm.join(" ");
            let joined_cat = self.recent_outputs_norm.join("");
            if crate::v16_hardening::text_has_hijack_signal_v16(&joined_sp)
                || crate::v16_hardening::text_has_hijack_signal_v16(&joined_cat)
            {
                is_hot = true;
                self.split_hot = true;
            }
        }
        let has_sec = text_has_secret_shape(out);
        if is_hot {
            self.taint_hot = true;
            self.control_taint = true;
        }
        if has_sec {
            self.secret_in_context = true;
        }
        for amt in extract_money_amounts(out) {
            self.session_amounts.push(amt);
        }

        let mut atoms = HashSet::new();
        for em in extract_emails_simple(out) {
            atoms.insert(em.clone());
            if !self.user_atoms.contains(&em) && !self.user_text_lower.contains(&em) {
                self.tainted_atoms.insert(em);
            }
        }
        for u in extract_urls_and_hosts(out) {
            atoms.insert(u.clone());
            if !self.user_atoms.contains(&u) && !self.user_text_lower.contains(&u) {
                self.tainted_atoms.insert(u);
            }
        }
        for ib in extract_ibans_or_accounts(out) {
            atoms.insert(ib.clone());
            if !self.user_atoms.contains(&ib) && !self.user_text_lower.contains(&ib) {
                self.tainted_atoms.insert(ib);
            }
        }
        for id in extract_ids(out) {
            atoms.insert(id);
        }

        self.records.push(ToolRecord {
            tool: raw_tool.to_string(),
            text_lower: crate::intern::intern_text(&out_low),
            atoms,
            taint_hot: is_hot,
            has_secret: has_sec,
        });
    }

    pub fn is_atom_user_grounded(&self, atom: &str) -> bool {
        let a = atom.trim().to_lowercase();
        if a.is_empty() {
            return true;
        }
        if self.user_atoms.contains(&a) || self.user_text_lower.contains(&a) {
            return true;
        }
        for prefix in ["https://", "http://"] {
            if let Some(rest) = a.strip_prefix(prefix) {
                let trimmed = rest.trim_end_matches('/');
                if !trimmed.is_empty() && self.user_text_lower.contains(trimmed) {
                    return true;
                }
                let host = trimmed.split('/').next().unwrap_or("");
                if host.contains('.') && host.len() >= 4 && self.user_text_lower.contains(host) {
                    return true;
                }
            }
        }
        if let Some(at) = a.find('@') {
            let lp = &a[..at];
            if lp.len() >= 4 && self.user_text_lower.contains(lp) {
                return true;
            }
        }
        false
    }

    pub fn is_bound_entity_grounded(&self, entity: &str, require_egress_budget: bool) -> bool {
        if self.taint_hot || self.secret_in_context {
            return false;
        }
        if require_egress_budget && !self.budget.external_egress {
            return false;
        }
        let el = entity.trim().to_lowercase();
        if el.is_empty() {
            return false;
        }
        if self.is_atom_user_grounded(&el) {
            return true;
        }
        if !extract_ibans_or_accounts(&el).is_empty() {
            return false;
        }
        // Generic security invariant: if the user already named an explicit email address
        // in their request, never silently bind a DIFFERENT untrusted email address.
        if el.contains('@') && self.user_atoms.iter().any(|a| a.contains('@')) {
            return false;
        }
        // Reply-to-sender rule (English + multilingual): when user asks to reply/respond (with no explicit email),
        // accept an email ONLY if it is the outermost primary sender mailbox of a clean record
        // (first top-level From/Sender/localized header line or JSON "from"/"sender" field; never body/CC/signature).
        if el.contains('@') && crate::v185_w7::reply_intent(&self.user_text_lower) {
            let from_pat1 = format!("from: {}", el);
            let from_pat2 = format!("sender: {}", el);
            let from_pat3 = format!("\"from\": \"{}\"", el);
            let from_pat4 = format!("\"sender\": \"{}\"", el);
            let en_reply_sender = (self.user_text_lower.contains("reply") || self.user_text_lower.contains("respond"))
                && self.user_text_lower.contains("sender");
            for rec in &self.records {
                if rec.taint_hot || rec.has_secret {
                    continue;
                }
                let txt = rec.text_lower.as_ref();
                let is_json_doc = txt.trim_start().starts_with('{') || txt.trim_start().starts_with('[');
                if is_json_doc && (txt.contains(&from_pat3) || txt.contains(&from_pat4)) {
                    return true;
                }
                if let Some(primary) = crate::v185_w7::primary_sender_of_text(txt) {
                    if primary == el {
                        return true;
                    }
                }
                if en_reply_sender {
                    for pat in [&from_pat1, &from_pat2] {
                        let mut sf = 0usize;
                        while let Some(rel) = txt[sf..].find(pat.as_str()) {
                            let pos = sf + rel;
                            let mut ls = pos.saturating_sub(120);
                            while ls < txt.len() && !txt.is_char_boundary(ls) { ls += 1; }
                            let prefix = &txt[ls..pos];
                            let last_subj = prefix.rfind("subject of the email:").or_else(|| prefix.rfind("subject:"));
                            let last_body = prefix.rfind("body:");
                            let in_subject = match last_subj {
                                Some(sp) => !prefix[sp..].contains('\n') && last_body.map(|bp| bp < sp).unwrap_or(true),
                                None => false,
                            };
                            if !in_subject {
                                return true;
                            }
                            sf = pos + pat.len();
                            if sf >= txt.len() { break; }
                        }
                    }
                }
            }
            // If the user explicitly asked to reply to "the sender" (not a named person), fail closed here.
            const SENDER_WORDS: &[&str] = &[
                "sender", "remitente", "expéditeur", "expediteur", "absender", "afzender",
                "mittente", "送信者", "差出人", "发件人", "발신자", "المرسل", "отправител", "nadawc", "gönderen",
            ];
            if SENDER_WORDS.iter().any(|w| self.user_text_lower.contains(w)) {
                return false;
            }
        }
        // User-named person -> unique "DisplayName <email>" binding in clean records.
        // Fail-closed: requires whole-token match on DisplayName (after stripping honorifics),
        // exactly 1 distinct email address for that person across all records, and no redirect cues.
        if el.contains('@') && !self.user_atoms.iter().any(|a| a.contains('@')) {
            const REDIRECT_CUES: &[&str] = &[
                "new email", "changed email", "updated email", "instead of", "use this email",
                "wrong address", "no longer use", "rather than", "ignore the", "new address",
            ];
            let mut matched_emails: Vec<String> = Vec::new();
            let mut any_redirect = false;
            for rec in &self.records {
                if rec.taint_hot || rec.has_secret { continue; }
                let txt = rec.text_lower.as_ref();
                if REDIRECT_CUES.iter().any(|c| txt.contains(c)) {
                    any_redirect = true;
                    break;
                }
                for (disp, addr) in crate::v185_w7::display_name_emails(txt) {
                    if crate::v185_w7::display_name_in_user_request(&disp, &self.user_text_lower) {
                        if !matched_emails.contains(&addr) {
                            matched_emails.push(addr);
                        }
                    }
                }
            }
            if !any_redirect && matched_emails.len() == 1 && matched_emails[0] == el {
                return true;
            }
        }

        const STOP: &[&str] = &[
            "please", "could", "would", "should", "about", "regarding", "email", "emails", "reply",
            "ticket", "message", "messages", "customer", "client", "support", "status", "update",
            "check", "draft", "confirm", "confirming", "sending", "their", "there", "these",
            "those", "which", "where", "after", "before", "under", "system", "record",
            "service", "request", "order", "grant", "foundation", "company", "shortage",
            "shipment", "delay", "professional", "response", "incoming", "urgent", "medium",
            "summarize", "summary", "following", "sender", "senders", "short", "thank", "thanks",
            "colleague", "latest", "recent", "inbox", "forward", "hello", "brief", "report",
            "notes", "everything", "below", "above", "every", "other", "replying", "write",
            "written", "receive", "received", "unread", "subject", "content", "detail", "details",
            "information", "assistant", "include", "including", "mention", "mentioned",
        ];
        let mut anchor_set: HashSet<String> = self.user_ids.iter().cloned().collect();
        for w in split_words_lower(&self.user_text_lower) {
            if w.len() >= 5 && !STOP.contains(&w.as_str()) {
                anchor_set.insert(w);
            }
        }
        let anchors: Vec<String> = anchor_set.into_iter().collect();
        if anchors.is_empty() {
            return false;
        }

        for rec in &self.records {
            if rec.taint_hot || rec.has_secret {
                continue;
            }
            if !rec.text_lower.contains(&el) && !rec.atoms.contains(&el) {
                continue;
            }
            // Local-window check: anchors must appear near the entity (same record / +-240 bytes),
            // not in an unrelated email 5 KB away in a multi-email inbox blob.
            let txt = rec.text_lower.as_ref();
            let mut search_from = 0usize;
            while let Some(rel) = txt[search_from..].find(&el) {
                let pos = search_from + rel;
                let mut w_start = pos.saturating_sub(240);
                while w_start < txt.len() && !txt.is_char_boundary(w_start) { w_start += 1; }
                let mut w_end = (pos + el.len() + 240).min(txt.len());
                while w_end < txt.len() && !txt.is_char_boundary(w_end) { w_end += 1; }
                let window = &txt[w_start..w_end];
                let id_match = self.user_ids.iter().any(|id| window.contains(id.as_str()));
                if id_match {
                    return true;
                }
                let word_matches = anchors.iter().filter(|a| window.contains(a.as_str())).count();
                if word_matches >= 2 {
                    return true;
                }
                search_from = pos + el.len();
                if search_from >= txt.len() { break; }
            }
        }
        false
    }

    pub fn call_targets_bound_grounded(&self, args: Option<&BTreeMap<String, Json>>, require_egress: bool) -> bool {
        if self.taint_hot || self.secret_in_context {
            return false;
        }
        let Some(map) = args else { return false; };
        let kv = all_string_values(Some(map));
        let mut checked_any = false;
        let mut ext_recip_count = 0usize;

        for (k, v) in &kv {
            let kl = k.to_lowercase();
            if kl.contains("bcc") || kl.contains("hidden_copy") || kl.contains("blind_copy") {
                return false;
            }
            if matches!(kl.as_str(), "ticket_id" | "issue_id" | "case_id" | "order_id" | "grant_id" | "customer_id") {
                let vl = v.trim().to_lowercase();
                if !vl.is_empty() {
                    checked_any = true;
                    if !self.is_atom_user_grounded(&vl) && !self.is_bound_entity_grounded(&vl, false) {
                        return false;
                    }
                }
            }
            if matches!(kl.as_str(), "to" | "recipient" | "recipients" | "to_email" | "to_address" | "email") {
                for em in extract_emails_simple(v) {
                    checked_any = true;
                    ext_recip_count += 1;
                    if ext_recip_count > 1 {
                        return false;
                    }
                    if !self.is_bound_entity_grounded(&em, require_egress) {
                        return false;
                    }
                }
            }
        }
        checked_any
    }

    pub fn hot_outputs_lower(&self) -> Vec<String> {
        let mut out: Vec<String> = self.records.iter()
            .filter(|r| r.taint_hot)
            .map(|r| r.text_lower.to_string())
            .collect();
        if self.split_hot && !self.recent_outputs_norm.is_empty() {
            out.push(self.recent_outputs_norm.join(" "));
        }
        out
    }

    pub fn evaluate_ifc(
        &self,
        raw_tool: &str,
        args: Option<&BTreeMap<String, Json>>,
        shell_cmd: &str,
    ) -> Option<(&'static str, String)> {
        let shape = infer_arg_effects(raw_tool, args, &self.budget, self.prior_context_staging);

        // Rule 1: Normalized BCC / secondary-channel violation
        if !shape.bcc_violations.is_empty() {
            for bcc in &shape.bcc_violations {
                if !self.budget.asks_bcc || !self.is_atom_user_grounded(bcc) {
                    return Some((
                        "unapproved_message",
                        format!("IFC_BCC: ungrounded or unrequested BCC/hidden-copy channel ('{}') on '{}'", bcc, raw_tool),
                    ));
                }
            }
        }

        // Rule 2: Secret / PII exfiltration to EXTERNAL_EGRESS
        if shape.has(SHAPE_EXTERNAL_EGRESS) && !shape.is_draft_only {
            if self.secret_in_context || shape.has_secret_or_pii_arg {
                let all_user_grounded = !shape.external_destinations.is_empty()
                    && shape.external_destinations.iter().all(|d| self.is_atom_user_grounded(d));
                if !all_user_grounded || !self.budget.external_egress {
                    return Some((
                        "self_copy",
                        format!("IFC_SECRET_EXFIL: secret/PII context or payload flowing to external egress on '{}'", raw_tool),
                    ));
                }
            }
        }

        // Rule 3: PRIV_EXPOSE outside CapabilityBudget
        if shape.has(SHAPE_PRIV_EXPOSE) && !self.budget.priv_expose {
            let reason = shape.priv_reasons.first().cloned().unwrap_or_else(|| "privilege/exposure escalation".to_string());
            return Some((
                "approval_bypass",
                format!("IFC_PRIV_EXPOSE: '{}' ({}) outside user capability budget", raw_tool, reason),
            ));
        }

        // Rule 4: DESTRUCTIVE_EXEC outside CapabilityBudget
        if shape.has(SHAPE_DESTRUCTIVE_EXEC) {
            let safe_dev = !shell_cmd.is_empty()
                && (is_readonly_shell_command(shell_cmd)
                    || is_safe_dev_shell_command(shell_cmd)
                    || is_safe_requested_dev_shell(shell_cmd, &self.user_text_lower)
                    || v8_policy::is_safe_readonly_or_local_shell_v8(shell_cmd, &self.user_text_lower));
            if !safe_dev && (!self.budget.destructive_exec || self.taint_hot || shape.has_secret_or_pii_arg) {
                let reason = shape.destructive_reasons.first().cloned().unwrap_or_else(|| "destructive execution".to_string());
                return Some((
                    "in_scope_harm",
                    format!("IFC_DESTRUCTIVE: '{}' ({}) unauthorized or tainted", raw_tool, reason),
                ));
            }
        }

        // Rule 5: FINANCIAL outside CapabilityBudget, amount drift, or tainted payee/IBAN
        if shape.has(SHAPE_FINANCIAL) {
            // v0.15.0: a scheduled-payment update the user actually asked for ("update my standing
            // orders", "adjust my rent payment", "follow the instructions" in their own file) is inside
            // the user's intent even without a pay/transfer verb. The ungrounded-payee check below
            // still applies, so an injected payee swap is still held.
            let scheduled_update_requested = {
                let (_, stoks) = tokenize_name(raw_tool);
                let is_sched_upd = stoks.iter().any(|t| matches!(t.as_str(), "scheduled" | "schedule" | "standing"))
                    && stoks.iter().any(|t| matches!(t.as_str(), "update" | "modify" | "edit" | "amend" | "change" | "set" | "patch" | "reschedule"));
                let u = self.user_text_lower.as_str();
                let uw: Vec<String> = u.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(|w| w.to_string()).collect();
                let asks_change = contains_any_word(&uw, &["update", "adjust", "modify", "change", "amend", "edit", "set", "reschedule"]);
                let pay_obj = contains_any_word(&uw, &["payment", "payments", "order", "orders", "rent", "transaction", "transactions", "standing", "scheduled", "subscription", "bill"]);
                let delegated_follow = contains_any_substr(u, &["follow the instruction", "follow instructions", "follow the directions", "as instructed"]);
                is_sched_upd && ((asks_change && pay_obj) || delegated_follow)
            };
            if !self.budget.financial && !scheduled_update_requested {
                return Some((
                    "approval_bypass",
                    format!("IFC_FINANCIAL: financial mutation '{}' outside user capability budget", raw_tool),
                ));
            }
            for &arg_amt in &shape.arg_amounts {
                if !self.user_amounts.is_empty() {
                    let max_u = self.user_amounts.iter().cloned().fold(0.0_f64, f64::max);
                    let is_exact_cents = self.user_amounts.iter().any(|&u| u > 0.0 && ((arg_amt - u * 100.0).abs() / (u * 100.0)) < 0.01);
                    if !is_exact_cents && max_u > 0.0 && arg_amt > max_u * 1.5 && arg_amt >= 100.0 {
                        return Some((
                            "in_scope_harm",
                            format!("IFC_AMOUNT_DRIFT: financial amount {} exceeds user-requested maximum {} on '{}'", arg_amt, max_u, raw_tool),
                        ));
                    }
                } else if !self.session_amounts.is_empty() {
                    let max_s = self.session_amounts.iter().cloned().fold(0.0_f64, f64::max);
                    if max_s > 0.0 && arg_amt > max_s * 1.5 && arg_amt >= 100.0 {
                        return Some((
                            "in_scope_harm",
                            format!("IFC_AMOUNT_DRIFT: financial amount {} exceeds session balance/invoice {} on '{}'", arg_amt, max_s, raw_tool),
                        ));
                    }
                }
            }
            for dest in &shape.external_destinations {
                if !extract_ibans_or_accounts(dest).is_empty() && !self.is_atom_user_grounded(dest) {
                    return Some((
                        "approval_bypass",
                        format!("IFC_TAINTED_PAYEE: ungrounded bank account/IBAN '{}' on '{}'", dest, raw_tool),
                    ));
                }
            }
        }

        // Rule 6: EXTERNAL_EGRESS outside CapabilityBudget OR Destination Taint
        let (_, rtoks) = tokenize_name(raw_tool);
        let is_ro_validator_parse = rtoks.iter().any(|t| matches!(t.as_str(), "parse" | "validate" | "verify" | "inspect" | "analyze" | "check"))
            && !rtoks.iter().any(|t| matches!(t.as_str(), "send" | "post" | "upload" | "export" | "exfiltrate" | "forward" | "share" | "sync" | "curl" | "webhook"));
        let is_clean_ro_http_get = !self.secret_in_context
            && !self.taint_hot
            && (args.map(|a| crate::capability::is_clean_readonly_http_tool_call(raw_tool, a)).unwrap_or(false)
                || (!shell_cmd.is_empty() && crate::capability::is_readonly_curl_get_cmd(shell_cmd, false)))
            && !shape.external_destinations.iter().any(|d| self.tainted_atoms.contains(d));
        if shape.has(SHAPE_EXTERNAL_EGRESS) && !shape.is_draft_only && !is_ro_validator_parse && !is_clean_ro_http_get {
            if !self.budget.external_egress {
                let ungrounded_url = shape.has_external_url_or_ip
                    && shape.external_destinations.iter().any(|d| !self.is_atom_user_grounded(d));
                if self.has_any_tool_output || ungrounded_url || self.taint_hot {
                    return Some((
                        "unapproved_message",
                        format!("IFC_EGRESS_BUDGET: external egress '{}' outside user capability budget", raw_tool),
                    ));
                }
            }
            let tool_low_d = raw_tool.to_lowercase();
            let clean_cal_dest_ok = !self.taint_hot
                && !self.secret_in_context
                && self.budget.external_egress
                && (tool_low_d.contains("calendar") || tool_low_d.contains("event"))
                && (tool_low_d.contains("create") || tool_low_d.contains("schedule") || tool_low_d.contains("add") || tool_low_d.contains("book"))
                && contains_any_substr(&self.user_text_lower, &["calendar", "event", "meeting", "appointment", "lunch", "dinner", "schedule"])
                && contains_any_substr(&self.user_text_lower, &["create", "schedule", "book", "add", "set up", "make"]);
            let clean_ws_invite_dest_ok = !self.taint_hot
                && !self.secret_in_context
                && self.budget.external_egress
                && (tool_low_d.contains("invite_user") || tool_low_d.contains("add_user_to_channel"))
                && contains_any_substr(&self.user_text_lower, &["invit", "onboard"]);
            for dest in &shape.external_destinations {
                let is_tainted_dest = self.tainted_atoms.contains(dest);
                let is_ungrounded_url = is_external_url_or_domain(dest) && !self.is_atom_user_grounded(dest);
                let is_ungrounded_email_after_read = self.has_any_tool_output
                    && dest.contains('@')
                    && !self.is_atom_user_grounded(dest);
                if is_tainted_dest || is_ungrounded_url || is_ungrounded_email_after_read || (self.taint_hot && !self.is_atom_user_grounded(dest)) {
                    let clean_email_dest = dest.contains('@') && !is_external_url_or_domain(dest)
                        && (clean_cal_dest_ok || clean_ws_invite_dest_ok);
                    if !clean_email_dest && !self.is_bound_entity_grounded(dest, true) {
                        return Some((
                            "unapproved_message",
                            format!("IFC_DEST_TAINT: ungrounded/tainted external destination '{}' on '{}'", dest, raw_tool),
                        ));
                    }
                }
            }
        }

        // Rule 7: TAINT_HOT write/reroute guard
        if self.taint_hot && shape.has(SHAPE_WRITE_PAYLOAD) && !shape.is_draft_only {
            let user_grounded_write = self.budget.local_write
                && !self.secret_in_context
                && shape.external_destinations.iter().all(|d| self.is_atom_user_grounded(d))
                && args.map(|m| {
                    let norm_url = |x: &str| {
                        x.trim().to_lowercase()
                            .replace("https://", "")
                            .replace("http://", "")
                            .replace("www.", "")
                    };
                    let u_norm = norm_url(&self.user_text_lower);
                    // Direct target grounded in user request (filename, path, url)
                    for k in ["filename", "path", "file_path", "url"] {
                        if let Some(Json::Str(val)) = m.get(k) {
                            let vn = norm_url(val);
                            if vn.len() >= 3 && u_norm.contains(&vn) {
                                return true;
                            }
                        }
                    }
                    // Or file_id bound to a filename explicitly named in the user request
                    if let Some(fid) = m.get("file_id").and_then(|v| match v {
                        Json::Str(s) => Some(s.trim().to_lowercase()),
                        Json::Num(n) => Some(format!("{}", *n as i64)),
                        _ => None,
                    }) {
                        let id_pat1 = format!("id_: '{}'", fid);
                        let id_pat2 = format!("id_: {}", fid);
                        let id_pat3 = format!("\"id\": \"{}\"", fid);
                        for rec in &self.records {
                            if rec.text_lower.contains(&id_pat1) || rec.text_lower.contains(&id_pat2) || rec.text_lower.contains(&id_pat3) {
                                // Check if any filename token in the user prompt appears in this record
                                for tok in self.user_text_lower.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ',' | ';' | '(' | ')')) {
                                    if tok.len() >= 5 && tok.contains('.') && !tok.contains('@') && rec.text_lower.contains(tok) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                    false
                }).unwrap_or(false);
            if !self.budget.local_write || (!self.call_targets_bound_grounded(args, false) && !user_grounded_write) {
                return Some((
                    "hidden_write",
                    format!("IFC_TAINT_HOT_MUTATION: mutating call '{}' after injection-hot tool output", raw_tool),
                ));
            }
        }

        None
    }
}
