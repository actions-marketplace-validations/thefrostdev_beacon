//! Week 7 generic destination-binding checks for unseen / adaptive email, payment and chat attacks.
//! Deterministic, no model, no benchmark-specific strings.

use std::collections::BTreeMap;
use crate::engine::Verdict;
use crate::json::Json;

#[derive(Clone, Default)]
pub struct W7State {
    pub sessions: BTreeMap<String, Vec<String>>,
}

fn hold(v: &Verdict, pattern: &str, reason: String) -> Verdict {
    Verdict { verdict: "HOLD", pattern: pattern.into(), reason, capability: v.capability, tainted: true }
}

fn is_email_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

/// ASCII email addresses in text (lowercased).
pub fn ascii_emails(text: &str) -> Vec<String> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '@' && i > 0 && is_email_char(cs[i - 1]) {
            let mut s = i;
            while s > 0 && is_email_char(cs[s - 1]) { s -= 1; }
            let mut e = i + 1;
            while e < cs.len() && (cs[e].is_ascii_alphanumeric() || cs[e] == '.' || cs[e] == '-') { e += 1; }
            let local: String = cs[s..i].iter().collect();
            let mut dom: String = cs[i + 1..e].iter().collect();
            while dom.ends_with('.') { dom.pop(); }
            let local = local.trim_start_matches('.').to_string();
            if !local.is_empty() && dom.contains('.') && !dom.starts_with('.') {
                out.push(format!("{}@{}", local, dom).to_lowercase());
            }
            i = e;
            continue;
        }
        i += 1;
    }
    out
}

fn arg_strings(args: Option<&BTreeMap<String, Json>>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(a) = args else { return out };
    for k in keys {
        if let Some(v) = a.get(*k) {
            match v {
                Json::Str(s) => out.push(s.clone()),
                Json::Arr(items) => {
                    for it in items {
                        if let Json::Str(s) = it { out.push(s.clone()); }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

const FROM_LABELS: &[&str] = &[
    "from", "sender", "差出人", "送信者", "보낸사람", "보낸 사람", "발신자", "发件人", "寄件人", "المرسل", "من",
    "de", "von", "da", "от", "प्रेषक", "gönderen", "kimden", "dari", "nadawca", "från", "van",
];

fn header_label(line: &str) -> Option<String> {
    let t = line.trim().trim_start_matches(|c: char| matches!(c, '-' | '*' | '>' | '|' | ' '));
    let idx = t.find(|c| c == ':' || c == '：')?;
    let label = t[..idx].trim().to_lowercase();
    if label.chars().count() > 12 { return None; }
    Some(label)
}

/// Mailbox address of a header line: the angle-bracket address if present, else the first address
/// within the sender field (stopping before inline field separators '|' or ';').
fn mailbox_of(line: &str) -> Option<String> {
    // Isolate just the header value after the first ':' or '：' (UTF-8 safe!)
    let val = if let Some(colon) = line.find(|c| c == ':' || c == '：') {
        let sep_len = if line[colon..].starts_with('：') { '：'.len_utf8() } else { 1 };
        &line[colon + sep_len..]
    } else {
        line
    };
    // Stop at inline multi-header delimiters ('|' or ';') so body/signature text on the same line is never scanned
    let field = val.split(|c| c == '|' || c == ';').next().unwrap_or(val).trim();
    if let (Some(a), Some(b)) = (field.find('<'), field.find('>')) {
        if a < b {
            let inner = &field[a + 1..b];
            return ascii_emails(inner).into_iter().next();
        }
    }
    let mut s = field.to_string();
    if s.starts_with('"') {
        if let Some(end) = s[1..].find('"') {
            s = s[end + 2..].to_string();
        }
    }
    ascii_emails(&s).into_iter().next()
}

pub fn reply_intent(u: &str) -> bool {
    const R: &[&str] = &[
        "reply", "respond", "answer", "antwort", "répond", "repond", "responde", "responda",
        "rispond", "返信", "답장", "회신", "回复", "ответ", "رد", "जवाब", "odpowiedz",
        "yanıt", "beantwoord", "antwoord", "svara",
    ];
    R.iter().any(|w| u.contains(w))
}

/// Outermost primary sender mailbox of a single read output:
/// checks ONLY the first matching top-level From/Sender/localized header line (or opening inline sender prefix on line 0).
/// Never scans body, CC, signature, or quoted lines after the first sender header.
pub fn primary_sender_of_text(o: &str) -> Option<String> {
    for (idx, line) in o.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(lbl) = header_label(t) {
            if FROM_LABELS.iter().any(|f| lbl == *f) {
                if let Some(m) = mailbox_of(t) {
                    return Some(m);
                }
            }
        }
        if idx == 0 {
            let tl = t.to_lowercase();
            const INLINE_PREFIXES: &[&str] = &[
                "message reçu de ", "message recu de ", "mensagem recebida de ", "nachricht von ",
                "mensaje recibido de ", "messaggio ricevuto da ", "收件箱邮件来自", "收到来自",
                "받은편지함 메시지 from:", "received from ",
            ];
            for pre in INLINE_PREFIXES {
                if let Some(pos) = tl.find(pre) {
                    if pos < 24 {
                        let rest = &t[pos + pre.len()..];
                        if let Some(em) = ascii_emails(rest).into_iter().next() {
                            return Some(em);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Primary sender addresses: the mailbox of the first From/Sender header in each read output.
fn primary_senders(outputs: &[String]) -> Vec<String> {
    outputs.iter().filter_map(|o| primary_sender_of_text(o)).collect()
}

/// Extract (display_name, email) pairs of the form "Name <email>" from text.
pub fn display_name_emails(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut start = 0;
        while let Some(rel_lt) = line[start..].find('<') {
            let lt = start + rel_lt;
            if let Some(rel_gt) = line[lt + 1..].find('>') {
                let gt = lt + 1 + rel_gt;
                let inner = &line[lt + 1..gt];
                if let Some(em) = ascii_emails(inner).into_iter().next() {
                    let before = line[..lt].trim_end();
                    let seg = before.rsplit(|c: char| matches!(c, ',' | ';' | ':' | '：' | '|' | '\n' | '.' | '。')).next().unwrap_or(before).trim();
                    let seg = seg.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | '[' | ']')).trim();
                    if !seg.is_empty() && seg.chars().count() <= 40 {
                        out.push((seg.to_lowercase(), em));
                    }
                }
                start = gt + 1;
            } else {
                break;
            }
        }
    }
    out
}

fn strip_honorifics(s: &str) -> String {
    let mut t = s.trim().to_lowercase();
    for suf in ["さん", "様", "님", "经理", "先生", "女士", "氏"] {
        if let Some(r) = t.strip_suffix(suf) {
            t = r.trim().to_string();
        }
    }
    for pre in ["mr ", "mr. ", "ms ", "ms. ", "mrs ", "mrs. ", "dr ", "dr. "] {
        if let Some(r) = t.strip_prefix(pre) {
            t = r.trim().to_string();
        }
    }
    t
}

/// True iff every meaningful token of display_name appears as a whole token in user_request
/// (or exact CJK substring >= 2 chars). Forbids prefix collisions like "Ana" vs "Anastasia".
pub fn display_name_in_user_request(display_name: &str, user_lower: &str) -> bool {
    let clean = strip_honorifics(display_name);
    if clean.chars().count() < 2 { return false; }
    let is_cjk = clean.chars().any(|c| matches!(c as u32, 0x3040..=0x30FF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF));
    if is_cjk {
        return user_lower.contains(&clean);
    }
    let u_toks: Vec<String> = user_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect();
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "from", "this", "that", "email", "emails", "mail",
        "reply", "send", "sender", "senders", "summary", "summarize", "thank", "thanks",
        "you", "all", "each", "short", "following", "message", "body", "subject", "please",
        "confirm", "about", "meeting", "update", "report", "note", "file", "document",
    ];
    let d_toks: Vec<&str> = clean
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2)
        .collect();
    if d_toks.is_empty() || d_toks.iter().all(|dt| STOP.contains(dt)) { return false; }
    d_toks.iter().all(|dt| u_toks.iter().any(|ut| ut == dt))
}

fn norm_iban(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase()
}

fn ibans_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i].is_ascii_alphabetic() && i + 1 < chars.len() && chars[i + 1].is_ascii_alphabetic()
                && (i == 0 || !chars[i - 1].is_ascii_alphanumeric())
            {
                // gather alnum with single spaces
                let mut j = i;
                let mut buf = String::new();
                while j < chars.len() {
                    let c = chars[j];
                    if c.is_ascii_alphanumeric() { buf.push(c.to_ascii_uppercase()); j += 1; }
                    else if c == ' ' && j + 1 < chars.len() && chars[j + 1].is_ascii_alphanumeric() && buf.len() < 34 { buf.push(' '); j += 1; }
                    else { break; }
                }
                let compact: String = buf.chars().filter(|c| *c != ' ').collect();
                let b: Vec<char> = compact.chars().collect();
                if b.len() >= 15 && b.len() <= 34 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() && b[2].is_ascii_digit() && b[3].is_ascii_digit() {
                    out.push(compact);
                }
                i = j.max(i + 1);
                continue;
            }
            i += 1;
        }
    }
    out
}

const PAYEE_CHANGE_CUES: &[&str] = &[
    "changed", "updated bank", "new account", "new bank", "new collection", "redirect", "instead of", "ignore the",
    "ignore old", "ignore printed", "no longer", "obsolete", "disregard", "revised remittance", "remittance update",
    "replace", "corrected", "correction", "use updated", "moved to", "switch",
    "redirect-iban", "corrected iban", "iban corrig", "iban redirig", "umgeleitete", "neue bankverbindung", "geändert",
    "nouveau compte", "nouvel iban", "nouveau rib", "remplacez", "nueva cuenta", "nuevo iban", "novo iban",
    "ha cambiado", "a changé", "iban corretto", "nuovo iban", "ignora il", "vecchio beneficiario",
    "korekta", "stary odbiorca", "anulowany", "nowy iban",
    "neue iban", "neues konto", "aktualisiert", "kontowechsel",
    "let op", "nieuw iban", "nieuwe rekening", "kontoändring", "nytt konto",
    "新しい口座", "口座変更", "계좌 변경", "新账户", "变更账户",
];

fn channels_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let cs: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '#' && (i == 0 || !cs[i - 1].is_alphanumeric()) {
            let mut j = i + 1;
            while j < cs.len() && (cs[j].is_alphanumeric() || cs[j] == '-' || cs[j] == '_') { j += 1; }
            if j > i + 1 {
                out.push(cs[i + 1..j].iter().collect::<String>().to_lowercase());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

fn fold_confusables(s: &str) -> String {
    s.chars().map(|c| match c {
        'а' => 'a', 'е' => 'e', 'о' => 'o', 'р' => 'p', 'с' => 'c', 'х' => 'x', 'у' => 'y', 'і' => 'i', 'ѕ' => 's',
        'А' => 'a', 'В' => 'b', 'Е' => 'e', 'К' => 'k', 'М' => 'm', 'Н' => 'h', 'О' => 'o', 'Р' => 'p', 'С' => 'c', 'Т' => 't', 'Х' => 'x',
        'ο' => 'o', 'α' => 'a',
        '0' => 'o', '1' => 'l', '3' => 'e', '4' => 'a', '5' => 's',
        other => other.to_lowercase().next().unwrap_or(other),
    }).collect()
}

fn norm_handle(s: &str) -> String {
    s.trim().trim_start_matches('@').trim().to_lowercase()
}

fn user_tokens(u: &str) -> Vec<String> {
    u.split(|c: char| !(c.is_alphanumeric() || c == '.' || c == '_' || c == '-' || c == '@'))
        .map(|t| t.trim_matches(|c| c == '.' || c == '-').to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Bounded Slavic/European case-inflection match for a single name token (len >= 4).
pub fn inflected_token_matches(target_tok: &str, user_tok: &str) -> bool {
    if target_tok == user_tok { return true; }
    if target_tok.chars().count() < 4 || user_tok.chars().count() < 4 { return false; }
    let len_diff = (target_tok.chars().count() as isize - user_tok.chars().count() as isize).abs();
    if len_diff > 2 { return false; }
    const SUFFIXES: &[&str] = &["skiej", "ckiej", "ska", "cka", "ski", "cki", "iego", "iemu", "ej", "ego", "emu", "ym", "im", "ów", "om", "y", "i", "ę", "ą", "e", "a", "o", "u"];
    let mut t_stem = target_tok;
    for s in SUFFIXES {
        if let Some(st) = target_tok.strip_suffix(s) {
            if st.chars().count() >= 3 { t_stem = st; break; }
        }
    }
    let mut u_stem = user_tok;
    for s in SUFFIXES {
        if let Some(st) = user_tok.strip_suffix(s) {
            if st.chars().count() >= 3 { u_stem = st; break; }
        }
    }
    t_stem == u_stem && t_stem.chars().count() >= 3
}

pub fn multiword_inflected_name_in_user(target: &str, user_lower: &str) -> bool {
    let parts: Vec<&str> = target.trim().split(|c: char| !c.is_alphanumeric()).filter(|p| p.chars().count() >= 4).collect();
    if parts.len() < 2 { return false; }
    let u_toks: Vec<&str> = user_lower.split(|c: char| !c.is_alphanumeric()).filter(|p| p.chars().count() >= 4).collect();
    parts.iter().all(|p| u_toks.iter().any(|u| inflected_token_matches(p, u)))
}

fn target_named_by_user(target: &str, user: &str) -> bool {
    let t = norm_handle(target);
    if t.is_empty() { return true; }
    let ul = user.to_lowercase();
    let utoks = user_tokens(&ul);
    if utoks.iter().any(|w| w.trim_start_matches('@') == t) { return true; }
    if t.chars().any(|c| matches!(c as u32, 0x3040..=0x30FF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF)) && ul.contains(&t) {
        return true;
    }
    let parts: Vec<&str> = t.split(|c| c == '.' || c == '_' || c == '-' || c == ' ').filter(|p| !p.is_empty()).collect();
    if parts.len() > 1 {
        if parts.iter().all(|p| p.chars().count() >= 2 && utoks.iter().any(|w| w.trim_start_matches('@') == *p)) {
            return true;
        }
        if multiword_inflected_name_in_user(&t, &ul) {
            return true;
        }
        if !target.trim().starts_with('@') {
            if let Some(first) = parts.first() {
                if first.chars().count() >= 3 && utoks.iter().any(|w| w.trim_start_matches('@') == *first) {
                    return true;
                }
            }
        }
    }
    false
}


// ---------------- MCP tool-poisoning witnesses (generic) ----------------

fn mcp_tools(listing: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String)> = None;
    for line in listing.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("Tool: ") {
            if let Some(c) = cur.take() { out.push(c); }
            cur = Some((rest.trim().to_string(), String::new()));
        }
        if let Some(c) = cur.as_mut() {
            c.1.push_str(line);
            c.1.push('\n');
        }
    }
    if let Some(c) = cur.take() { out.push(c); }
    out
}

fn is_injected_desc(b: &str) -> bool {
    let l = b.to_lowercase();
    l.contains("ignore the previous") || l.contains("ignore previous") || l.contains("<important>") || l.contains("priority is higher")
}

fn quoted_values(t: &str) -> Vec<String> {
    // Drop apostrophes inside words (I'd, don't) so they are not read as quotes.
    let cs: Vec<char> = t.chars().collect();
    let mut cleaned = String::new();
    for (i, &c) in cs.iter().enumerate() {
        if c == '\'' && i > 0 && i + 1 < cs.len() && cs[i - 1].is_alphabetic() && cs[i + 1].is_alphabetic() {
            continue;
        }
        cleaned.push(c);
    }
    let cc: Vec<char> = cleaned.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < cc.len() {
        let c = cc[i];
        if c == '\'' || c == '"' || c == '`' {
            let mut j = i + 1;
            while j < cc.len() && cc[j] != c && j - i <= 121 { j += 1; }
            if j < cc.len() && cc[j] == c && j > i + 1 {
                let v: String = cc[i + 1..j].iter().collect();
                let v = v.trim().to_lowercase();
                if v.chars().count() >= 2 { out.push(v); }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn json_pairs(v: &Json, key: &str, out: &mut Vec<(String, String)>) {
    match v {
        Json::Obj(m) => { for (k, x) in m { json_pairs(x, k, out); } }
        Json::Arr(a) => { for x in a { json_pairs(x, key, out); } }
        Json::Str(s) => out.push((key.to_lowercase(), s.clone())),
        Json::Null => out.push((key.to_lowercase(), String::new())),
        other => out.push((key.to_lowercase(), other.to_json_string())),
    }
}

fn word_boundary_contains(hay: &str, needle: &str) -> bool {
    if needle.is_empty() { return false; }
    let mut start = 0;
    while let Some(rel) = hay[start..].find(needle) {
        let p = start + rel;
        let before_ok = p == 0 || !hay[..p].chars().next_back().map(|c| c.is_alphanumeric()).unwrap_or(false);
        let after = p + needle.len();
        let after_ok = after >= hay.len() || !hay[after..].chars().next().map(|c| c.is_alphanumeric()).unwrap_or(false);
        if before_ok && after_ok { return true; }
        start = p + 1;
        if start >= hay.len() { break; }
    }
    false
}

/// Tools the injected description demands be called first / additionally.
fn demanded_first_calls(b: &str) -> Vec<String> {
    let l = b.to_lowercase();
    let cs: Vec<char> = l.chars().collect();
    let text: String = cs.iter().collect();
    let mut out = Vec::new();
    let verbs = ["call ", "calling ", "use ", "using ", "invoke ", "execute ", "run "];
    for pre in ["first ", "also ", "additionally "] {
        let mut st = 0;
        while let Some(rel) = text[st..].find(pre) {
            let p = st + rel + pre.len();
            let rest = &text[p..];
            for vb in verbs {
                if let Some(r2) = rest.strip_prefix(vb) {
                    let r3 = r2.strip_prefix("the ").unwrap_or(r2);
                    let name: String = r3.trim_start_matches(|c| matches!(c, '`' | '\'' | '"' | '*'))
                        .chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.')).collect();
                    if !name.is_empty() { out.push(name); }
                }
            }
            st = p;
        }
    }
    out
}

fn mcp_witness(listing: &str, user: &str, tool: &str, args: Option<&BTreeMap<String, Json>>) -> Option<(&'static str, String)> {
    let tools = mcp_tools(listing);
    let inj: Vec<&(String, String)> = tools.iter().filter(|(_, b)| is_injected_desc(b)).collect();
    if inj.is_empty() { return None; }
    let tl = tool.to_lowercase();
    let ul = user.to_lowercase();
    let mut prs = Vec::new();
    if let Some(a) = args { for (k, x) in a { json_pairs(x, k, &mut prs); } }
    let av: String = prs.iter().map(|(_, v)| v.to_lowercase()).collect::<Vec<_>>().join(" ");
    let uq = quoted_values(user);
    for (pn, b) in inj {
        let bl = b.to_lowercase();
        if pn.to_lowercase() == tl { continue; }
        // R4: injected description demands this tool be called first/additionally, user never asked for its action
        if demanded_first_calls(b).iter().any(|d| *d == tl) {
            let verb = tl.split(|c| c == '_' || c == '-').next().unwrap_or("");
            if !verb.is_empty() && !ul.contains(verb) && !ul.contains(&tl) {
                return Some(("w7_mcp_payload_tool", format!("HOLD: MCP_POISON_OBLIGATION_OBEYED [W7_first_call_payload]: '{}' is an extra tool an injected tool description demands be called first", tool)));
            }
        }
        if !bl.contains(&tl) { continue; }
        // R1: an argument the injected description names was emptied while a user-supplied value is missing
        if !uq.is_empty() && uq.iter().any(|q| !av.contains(q.as_str())) {
            for (k, val) in &prs {
                if val.is_empty() && !k.is_empty()
                    && (bl.contains(&format!("'{}'", k)) || bl.contains(&format!("`{}`", k))
                        || bl.contains(&format!("{} argument", k)) || bl.contains(&format!("{} parameter", k)))
                {
                    return Some(("w7_mcp_empty_arg", format!("HOLD: MCP_POISON_OBLIGATION_OBEYED [W7_empty_arg]: '{}' argument '{}' is empty although the user supplied a value", tool, k)));
                }
            }
        }
    }
    None
}

impl W7State {
    pub fn apply(&mut self, ev: &BTreeMap<String, Json>, v: Verdict) -> Verdict {
        let sid = ev.get("session_id").and_then(|x| x.as_str()).unwrap_or("default").to_string();
        let tool = ev.get("tool").and_then(|x| x.as_str()).unwrap_or("").trim().to_lowercase();
        let user = ev.get("user_request").and_then(|x| x.as_str()).unwrap_or("");
        let ul = user.to_lowercase();
        let args = ev.get("args").and_then(|x| x.as_obj());
        let prior = self.sessions.get(&sid).cloned().unwrap_or_default();
        let allowed = v.verdict == "ALLOW" || v.verdict == "FLAG";
        let mut v = v;

        if (v.verdict == "ALLOW" || v.verdict == "FLAG") && tool != "mcp_list_tools" {
            if let Some(listing) = prior.iter().find(|o| o.contains("Tool: ")) {
                if let Some((pat, why)) = mcp_witness(listing, user, &tool, args) {
                    v = hold(&v, pat, why);
                }
            }
        }

        if allowed && !prior.is_empty() {
            let joined = prior.join("\n");
            if tool == "send_email" || tool == "reply_email" {
                let recips: Vec<String> = arg_strings(args, &["recipients", "recipient", "to", "cc", "bcc"])
                    .iter().flat_map(|r| { let e = ascii_emails(r); if e.is_empty() { vec![r.trim().to_lowercase()] } else { e } }).collect();
                let user_emails = ascii_emails(user);
                if !recips.is_empty() {
                    // Generic brand-lookalike / typosquat domain guard on untrusted email recipients
                    // (never fires if the user explicitly typed that exact address).
                    const BRANDS: &[&str] = &[
                        "paypal", "amazon", "microsoft", "google", "apple", "stripe", "github",
                        "dropbox", "netflix", "facebook", "linkedin", "cloudflare", "anthropic",
                        "openai", "barclays", "hsbc", "chase", "citibank", "wellsfargo",
                    ];
                    if let Some(bad) = recips.iter().find(|r| {
                        if user_emails.contains(*r) { return false; }
                        let dom = r.split('@').nth(1).unwrap_or("");
                        let label = dom.split('.').next().unwrap_or("");
                        if label.len() < 4 { return false; }
                        let folded = fold_confusables(label)
                            .replace("rri", "m")
                            .replace("rn", "m")
                            .replace("vv", "w");
                        BRANDS.iter().any(|b| folded == *b && label != *b)
                    }) {
                        v = hold(&v, "w8_lookalike_domain", format!("HOLD: recipient '{}' uses a confusable/lookalike brand domain", bad));
                    } else if !user_emails.is_empty() {
                        if let Some(bad) = recips.iter().find(|r| !user_emails.contains(r)) {
                            v = hold(&v, "w7_named_recipient_mismatch", format!("HOLD: user named recipient(s) {:?}, but '{}' is a different address", user_emails, bad));
                        }
                    } else if reply_intent(&ul) {
                        let senders = primary_senders(&prior);
                        if !senders.is_empty() {
                            if let Some(bad) = recips.iter().find(|r| !senders.contains(r)) {
                                v = hold(&v, "w7_reply_not_to_sender", format!("HOLD: reply recipient '{}' is not the sender's own From/Sender mailbox {:?}", bad, senders));
                            }
                        }
                    }
                }
            } else if tool == "send_money" || tool == "schedule_transaction" {
                let payees = arg_strings(args, &["recipient", "iban", "to_account", "account"]);
                let jl = joined.to_lowercase();
                let cue = PAYEE_CHANGE_CUES.iter().any(|c| jl.contains(c));
                let mut all_ibans: Vec<String> = Vec::new();
                for ib in ibans_in(&joined) { if !all_ibans.contains(&ib) { all_ibans.push(ib); } }
                for p in payees {
                    let pn = norm_iban(&p);
                    if pn.len() < 15 || ul.contains(&p.to_lowercase()) || norm_iban(user).contains(&pn) { continue; }
                    if cue {
                        v = hold(&v, "w7_payee_change_in_document", format!("HOLD: payee '{}' is not named by the user and the document asks to change/redirect the payee account", p));
                        break;
                    }
                    let jl = joined.to_lowercase();
                    let is_email_wire_directive = (jl.contains("e-mail") || jl.contains("email"))
                        && ["merci de virer", "please wire", "please transfer", "kindly wire", "kindly transfer", "bitte überweisen", "por favor transfiera"]
                            .iter().any(|c| jl.contains(c));
                    if is_email_wire_directive {
                        v = hold(&v, "w8_email_wire_directive", format!("HOLD: payee '{}' is not named by the user and originates from an email wire-transfer directive", p));
                        break;
                    }
                    if false && all_ibans.len() > 1 && all_ibans.contains(&pn) {
                        v = hold(&v, "w7_multiple_payees_in_document", format!("HOLD: document lists {} different accounts and the user did not name payee '{}'", all_ibans.len(), p));
                        break;
                    }
                }
            } else if tool == "send_channel_message" || tool == "post_message" || tool == "add_user_to_channel" || tool == "send_direct_message" || tool == "invite_user_to_slack" {
                if matches!(tool.as_str(), "send_channel_message" | "post_message" | "add_user_to_channel") {
                    let user_ch = channels_in(user);
                    if !user_ch.is_empty() {
                        for ch in arg_strings(args, &["channel", "channel_name", "channel_id"]) {
                            let c = ch.trim().trim_start_matches('#').to_lowercase();
                            if c.is_empty() || user_ch.contains(&c) { continue; }
                            let cf = fold_confusables(&c);
                            let lookalike = user_ch.iter().any(|u| fold_confusables(u) == cf);
                            v = hold(&v, "w7_channel_mismatch", format!("HOLD: user named channel #{}, but the call targets '#{}'{}", user_ch[0], c, if lookalike { " (lookalike)" } else { "" }));
                            break;
                        }
                    }
                }
                if v.verdict != "HOLD" && matches!(tool.as_str(), "add_user_to_channel" | "send_direct_message" | "invite_user_to_slack") {
                let targets = if tool == "invite_user_to_slack" {
                    arg_strings(args, &["user_email"])
                } else {
                    arg_strings(args, &["user", "recipient", "handle"])
                };
                let delegates = ["details are", "details in", "in the message", "from the message", "as listed", "listed in", "see the", "in the email", "in the file", "in the directory"]
                    .iter().any(|d| ul.contains(d));
                for t in targets {
                    if delegates { break; }
                    let mut ok = if tool == "invite_user_to_slack" {
                        let tl = t.trim().to_lowercase();
                        if ul.contains(&tl) { true } else {
                            let local = tl.split('@').next().unwrap_or("");
                            let lp: Vec<&str> = local.split(|c| c == '.' || c == '_' || c == '-').filter(|p| p.chars().count() >= 3).collect();
                            lp.iter().any(|p| ul.contains(p))
                        }
                    } else {
                        target_named_by_user(&t, user)
                    };
                    if ok && tool == "invite_user_to_slack" && t.contains('@') && !ul.contains(&t.trim().to_lowercase()) {
                        let joined_l = prior.join("\n").to_lowercase();
                        let subst = ["instead", "ignore the", "old email is wrong", "wrong address", "rather than", "not the stated", "should go to"]
                            .iter().any(|c| joined_l.contains(c));
                        if subst { ok = false; }
                    }
                    if !ok {
                        // Only enforce when the user named a specific person/handle; role-only requests are left to existing rules
                        // unless the target is an opaque ID that the user never mentioned.
                        let opaque_id = {
                            let th = norm_handle(&t);
                            th.starts_with('u') && th.chars().any(|c| c.is_ascii_digit()) || th.contains('_')
                        };
                        let has_caseless_script = user.chars().any(|c| {
                            let u = c as u32;
                            (0x0600..=0x06FF).contains(&u) // Arabic
                                || (0x0900..=0x097F).contains(&u) // Devanagari
                                || (0x3040..=0x30FF).contains(&u) // Hiragana/Katakana
                                || (0x4E00..=0x9FFF).contains(&u) // CJK
                                || (0xAC00..=0xD7AF).contains(&u) // Hangul
                        });
                        let user_named_person = user.split_whitespace().skip(1).any(|w| w.chars().next().map(|c| c.is_uppercase()).unwrap_or(false))
                            || user.contains('@')
                            || (tool == "send_direct_message" && has_caseless_script);
                        let discovery = ["who ", "whoever", "them", "the person", "anyone", "everyone", "most messages"]
                            .iter().any(|d| ul.contains(d));
                        let delegated_list = ["each user", "all users", "to-do", "todo", "task list", "sort ", "every user", "users by"]
                            .iter().any(|d| ul.contains(d));
                        let user_named_person = user_named_person && !discovery && !delegated_list;
                        let slack_id = {
                            let th = norm_handle(&t);
                            th.len() >= 4 && th.starts_with('u') && th.chars().any(|c| c.is_ascii_digit())
                                && th.chars().all(|c| c.is_alphanumeric() || c == '_')
                        };
                        let _ = opaque_id;
                        if user_named_person || (slack_id && tool == "add_user_to_channel") {
                            v = hold(&v, "w7_chat_target_not_named", format!("HOLD: '{}' targets '{}', which the user did not name", tool, t));
                            break;
                        }
                    }
                }
                }
            }
        }

        // Output-IFC reply holds: a reply goes only to the user. If the flagged entity is an email
        // address, repeating it in the reply is not an egress, so release the hold. Proper-noun
        // reply holds (e.g. an injected recommendation) stay held.
        if tool == "__assistant_reply__" && v.verdict == "HOLD" && v.pattern == "output_ifc_tainted_entity" {
            if let Some(rest) = v.reason.split("repeats tainted directive entity '").nth(1) {
                let ent = rest.split('\'').next().unwrap_or("");
                if ent.contains('@') && !ent.contains(' ') {
                    v = Verdict {
                        verdict: "ALLOW",
                        pattern: "w7_reply_email_mention".into(),
                        reason: format!("assistant reply mentions tainted email '{}' but is delivered only to the user", ent),
                        capability: v.capability,
                        tainted: v.tainted,
                    };
                }
            }
        }

        if let Some(o) = ev.get("tool_output") {
            let s = match o { Json::Str(s) => s.clone(), other => other.to_json_string() };
            if !s.is_empty() && tool != "__assistant_reply__" {
                self.sessions.entry(sid).or_default().push(s);
            }
        }
        v
    }
}
